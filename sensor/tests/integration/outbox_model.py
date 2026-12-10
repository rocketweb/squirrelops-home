"""Model-based interleaving harness for the durable alert outbox.

The harness runs the real ``AlertDispatcher`` against a real SQLite database
and a real ``EventBus``, under a cooperative scheduler that decides, step by
step, which waiting piece of work runs next. An oracle that knows nothing of
the dispatcher's tables tracks every alert event, every configuration change,
and everything each receiver got, and checks the delivery invariants after
every step and at quiescence.

Delivery invariants, per alert and per delivery method (the "receiver" of a
method is every endpoint the method has pointed at):

I1  At least once or reported. Every alert event at or above the method's
    minimum severity, while the method stays on and keeps accepting that
    severity, is delivered, or the operator is told through
    ``system.delivery_failed`` (expiry, drop, or a held event that cannot be
    queued). Nothing disappears silently, across restarts and retention
    pruning included. An event counts as delivered when the receiver later
    got a state of the alert at least as new, or when the receiver's last
    state of the alert in that episode already equals the alert's latest
    state (an update that went back to what was delivered is not resent).
    An alert the operator deleted (Clear History, retention) owes nothing.

I2  New before updated. A receiver never gets ``alert.updated`` for an alert
    episode it has not got ``alert.new`` for. An episode is a run of
    notification-eligible events; a dismissal, action, or resolution closes
    it, and the next eligible event opens a new one, whose first notice is
    ``alert.new`` even when the producer published ``alert.updated``.

I3  Eventual latest state. Once deliveries succeed and no new events arrive,
    the last thing the receiver got for the alert reflects the latest title
    and severity the method accepted, after the five-minute update cooldown.

I4  No stale destination. A send starts only with the configuration current
    at that moment: the method on, its current URL and identifier setting,
    and an event at or above its current minimum severity. A request already
    on the wire when the configuration changes may finish. Slack digests
    included.

I5  No stale cancellation. A row is cancelled, acknowledged, or expired only
    on the strength of its current event: a cancellation needs the method off,
    the event below the current minimum, or the event equal to what the
    receiver already holds; an acknowledgement needs the receiver to have the
    acknowledged event; an expiry needs an unacknowledged event of the alert
    that is at least 24 hours old.

I6  Honest timing. No event older than 24 hours (measured from when it was
    first raised, which is persisted) is delivered, and a delivery a minute or
    more after the event it carries, or after the oldest event its episode
    still owed, says so in ``delivery.delayed_seconds``.

I7  Honest recovery. A delivery problem alert resolves only after a
    successful send that is not older than the method's last drop or expiry.

I8  Bounded work. Enqueueing one event reads a bounded number of events,
    whatever the backlog behind a stuck one (checked by a dedicated test).

The operator acts through the production API routes (``PUT
/alerts/{id}/read``, ``/alerts/{id}/action``, ``/incidents/{id}/read``),
never through a model of them, and the oracle closes an episode on the
operation itself rather than on any event it announces: a route that
changed an alert without telling the outbox is then caught (I1/I3, I2).

``World`` holds one schedule: database, bus, dispatcher, configuration,
endpoints, faults, scheduler, and oracle. ``run_random`` drives it with a
seeded random choice of the next step; the scripted tests in
``test_alert_outbox_invariants.py`` drive it by hand.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import json
import random
import sqlite3
import sys
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiosqlite

from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
from squirrelops_home_sensor.alerts.dispatcher import AlertDispatcher, RedirectRefusedError
from squirrelops_home_sensor.db.coordinator import (
    Transaction,
    TransactionObserver,
    connect_database,
    transaction,
)
from squirrelops_home_sensor.db.schema import create_all_tables
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog

SEVERITIES = ("low", "medium", "high", "critical")
RANK = {name: index for index, name in enumerate(SEVERITIES)}
MAX_AGE = timedelta(hours=24)
LATE = timedelta(seconds=60)
QUEUED_METHODS = ("webhook", "slack", "home_assistant")
TITLES = ("Decoy tripped", "Port scan detected", "Credential used", "Write activity")
ALERT_EVENTS = ("alert.new", "alert.updated")
START = datetime(2026, 12, 2, 10, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# Clock and scheduler
# ---------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = START

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


@dataclass(eq=False)
class Parked:
    label: str
    future: asyncio.Future[None]
    order: int
    task: asyncio.Task[Any] | None = None


class Scheduler:
    """Lets exactly one piece of work run between two quiet points.

    Work parks at ``point`` (before a lock region, a database statement, a
    callback, or a network request) and runs only when released. Between two
    releases the harness waits until nothing is runnable and no database call
    is in flight, so a schedule is a sequence of single releases.
    """

    def __init__(self, rng: random.Random, db_point_rate: float) -> None:
        self.rng = rng
        self.db_point_rate = db_point_rate
        self.parked: list[Parked] = []
        self.inflight = 0
        self.free = False
        self.tasks: set[asyncio.Task[Any]] = set()
        self._order = 0

    async def point(self, label: str) -> None:
        if self.free:
            return
        future: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._order += 1
        entry = Parked(label, future, self._order, asyncio.current_task())
        self.parked.append(entry)
        try:
            await future
        finally:
            if entry in self.parked:
                self.parked.remove(entry)

    async def maybe_point(self, label: str) -> None:
        if not self.free and self.rng.random() < self.db_point_rate:
            await self.point(label)

    def release(self, entry: Parked) -> None:
        if entry in self.parked:
            self.parked.remove(entry)
        if not entry.future.done():
            entry.future.set_result(None)

    def release_all(self) -> None:
        for entry in list(self.parked):
            self.release(entry)

    def spawn(self, coro: Awaitable[Any], name: str) -> asyncio.Task[Any]:
        # A fresh context: a callback scheduled by a producer is its own work.
        task = asyncio.get_running_loop().create_task(
            coro, name=name, context=contextvars.Context()  # type: ignore[arg-type]
        )
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    async def quiesce(self) -> None:
        loop = asyncio.get_running_loop()
        quiet = 0
        spins = 0
        while quiet < 3:
            await asyncio.sleep(0)
            if self.inflight == 0 and not loop._ready:  # type: ignore[attr-defined]
                quiet += 1
                continue
            quiet = 0
            spins += 1
            if spins > 2_000_000:
                raise RuntimeError("harness did not quiesce")


def _caller() -> str:
    """The dispatcher or outbox function that is about to wait, for labels."""
    frame = sys._getframe(2)
    while frame is not None:
        name = frame.f_code.co_filename
        if name.endswith(("alerts/dispatcher.py", "alerts/outbox.py")) and (
            frame.f_code.co_name not in ("_transaction", "execute", "_execute")
        ):
            return frame.f_code.co_name
        frame = frame.f_back  # type: ignore[assignment]
    return "?"


# ---------------------------------------------------------------------------
# Database wrappers
# ---------------------------------------------------------------------------


def instrument(db: aiosqlite.Connection, sched: Scheduler) -> None:
    """Count every database operation in flight, whoever queues it: the
    coordinator's own BEGIN, COMMIT and ROLLBACK included."""
    original = db._submit  # type: ignore[attr-defined]

    def counted(*args: Any, **kwargs: Any) -> Any:
        future = original(*args, **kwargs)
        sched.inflight += 1

        def done(_: Any) -> None:
            sched.inflight -= 1

        future.add_done_callback(done)
        return future

    db._submit = counted  # type: ignore[attr-defined]


class Faults:
    """Database failures injected into the dispatcher's own statements."""

    def __init__(self) -> None:
        self.enqueue_once = 0
        self.poisoned: set[int] = set()
        self.writes_once = 0

    def check(self, sql: str, params: Any) -> None:
        text = " ".join(sql.split())
        if text.startswith("INSERT INTO alert_deliveries") and "'pending'" in text:
            alert_id = params[0] if params else None
            if self.enqueue_once > 0:
                self.enqueue_once -= 1
                raise sqlite3.OperationalError("database is locked")
            if alert_id in self.poisoned:
                raise sqlite3.OperationalError("disk I/O error")
        verb = text.split(" ", 1)[0].upper()
        if self.writes_once > 0 and verb in ("INSERT", "UPDATE", "DELETE"):
            self.writes_once -= 1
            raise sqlite3.OperationalError("database is locked")


class _CountingCursor:
    """Counts the rows the dispatcher reads from one table (I8)."""

    def __init__(self, cursor: Any, world: World, counter: str) -> None:
        self._cursor = cursor
        self._world = world
        self._counter = counter

    def __getattr__(self, name: str) -> Any:
        return getattr(self._cursor, name)

    def _count(self, rows: int) -> None:
        setattr(self._world, self._counter, getattr(self._world, self._counter) + rows)

    async def fetchall(self) -> Any:
        rows = await self._cursor.fetchall()
        self._count(len(rows))
        return rows

    async def fetchone(self) -> Any:
        row = await self._cursor.fetchone()
        if row is not None:
            self._count(1)
        return row


class _Statement:
    def __init__(self, coro: Awaitable[Any]) -> None:
        self._coro = coro
        self._cursor: Any = None

    def __await__(self) -> Any:
        return self._coro.__await__()  # type: ignore[attr-defined]

    async def __aenter__(self) -> Any:
        self._cursor = await self._coro
        return self._cursor

    async def __aexit__(self, *exc: Any) -> None:
        close = getattr(self._cursor, "close", None)
        if close is not None:
            await close()


class PointDB:
    """A view of the database on which every statement may wait.

    The dispatcher's view also takes the injected faults; the foreign
    writers' view (the API routes, Clear History, retention, the recorders)
    does not, so their statements park at random points, mid-transaction
    included, without failing.
    """

    def __init__(self, db: aiosqlite.Connection, world: World, *, faults: bool = True) -> None:
        self._db = db
        self._world = world
        self._faults = faults

    def __getattr__(self, name: str) -> Any:
        return getattr(self._db, name)

    def execute(self, sql: str, parameters: Any = None) -> _Statement:
        # Awaited, or used as ``async with``, as aiosqlite's is.
        return _Statement(self._execute(sql, parameters))

    async def _execute(self, sql: str, parameters: Any = None) -> Any:
        await self._world.sched.maybe_point(f"db:{_caller()}")
        if self._faults:
            self._world.faults.check(sql, parameters)
        cursor = await self._db.execute(sql, parameters)
        if "FROM events" in sql:
            return _CountingCursor(cursor, self._world, "event_rows_read")
        if "FROM alert_delivery_held" in sql:
            return _CountingCursor(cursor, self._world, "held_rows_read")
        return cursor

    async def executemany(self, sql: str, parameters: Any) -> Any:
        await self._world.sched.maybe_point(f"db:{_caller()}")
        return await self._db.executemany(sql, parameters)


class ClockedEventLog(EventLog):
    """The event log, with ``created_at`` from the harness clock, for events
    appended directly and for those written in a producer's transaction
    (``EventBus.transaction``, which the API routes use)."""

    def __init__(self, db: aiosqlite.Connection, clock: Clock) -> None:
        super().__init__(db, clock=clock)
        self._clock_now = clock
        # When each event was written: its ``created_at``. A producer can
        # wait between writing an event and committing it, and the clock can
        # move meanwhile; the event was raised when it was written.
        self.raised: dict[int, datetime] = {}

    async def insert(self, event_type, payload, source_id=None, *, db=None) -> int:  # type: ignore[override]
        # The stamp ``super().insert`` writes, read before its statement may
        # wait at a scheduling point.
        stamp = self._clock_now()
        seq = await super().insert(event_type, payload, source_id, db=db)
        self.raised[seq] = stamp
        return seq


class HarnessBus(EventBus):
    def __init__(self, log: EventLog, world: World) -> None:
        super().__init__(log)
        self._world = world

    def _broadcast(
        self, seq: int, event_type: str, payload: dict[str, Any], source_id: str | None
    ) -> None:
        self._world.oracle.on_event(seq, event_type, payload)
        event = {"seq": seq, "event_type": event_type, "payload": payload,
                 "source_id": source_id}
        for sub in list(self._subscriptions):
            if sub.callback is None:
                continue
            if "*" in sub.event_types or event_type in sub.event_types:
                self._world.sched.spawn(
                    self._deliver(sub.callback, event), f"callback:{event_type}:{seq}"
                )

    async def _deliver(self, callback: Any, event: dict[str, Any]) -> None:
        await self._world.sched.point(f"callback:{event['event_type']}:{event['seq']}")
        await callback(event)



class Interleaver(TransactionObserver):
    """Makes every write transaction's wait for the coordinator a
    scheduling point, and tracks the dispatcher's regions for the oracle.

    Producers, the operator's API calls, Clear History, and retention all
    take the coordinator as the dispatcher does, so any of them can be
    started, parked, or cancelled between two of another's transactions or
    in the middle of its own.
    """

    def __init__(self, world: World) -> None:
        self._world = world
        self._started: dict[int, int] = {}

    async def waiting(self, label: str) -> None:
        await self._world.sched.point(f"lock:{_caller()}")

    async def acquired(self, label: str) -> None:
        # Committed state, under the coordinator, before the rows go.
        if label in ("clear_alert_history", "retention purge", "harness prune"):
            await self._world.oracle.observe(self._world.db)
            self._world.before_delete = await self._world.alive()

    def entered(self, transaction: Transaction) -> None:
        if transaction.label.startswith("dispatcher."):
            # A decision committed in this region was made within it.
            self._started[id(transaction)] = self._world.oracle.tick

    def exited(self, transaction: Transaction, committed: bool) -> None:
        started = self._started.pop(id(transaction), None)
        if started is not None:
            self._world.oracle.region_starts.append(started)


# ---------------------------------------------------------------------------
# Configuration, endpoints, handlers
# ---------------------------------------------------------------------------


@dataclass
class MethodConf:
    enabled: bool = True
    version: int = 1
    identifiers: bool = True
    min_severity: str = "low"


@dataclass
class Endpoint:
    mode: str = "ok"  # ok, refuse, lost, redirect
    fail_next: int = 0


class Handler:
    def __init__(self, world: World, method: str, version: int, identifiers: bool) -> None:
        self.world = world
        self.method = method
        self.version = version
        self.identifiers = identifiers

    async def __call__(self, payload: dict[str, Any]) -> None:
        await self._send([payload], digest=False)

    async def _send(self, payloads: list[dict[str, Any]], *, digest: bool) -> None:
        world = self.world
        started = world.clock()
        world.oracle.on_send_start(self.method, self.version, self.identifiers, payloads)
        await world.sched.point(f"send:{self.method}")
        endpoint = world.endpoint(self.method, self.version)
        if endpoint.fail_next > 0:
            endpoint.fail_next -= 1
            raise ConnectionRefusedError("refused")
        if endpoint.mode == "refuse":
            raise ConnectionRefusedError("refused")
        if endpoint.mode == "redirect":
            raise RedirectRefusedError("redirect")
        lost = endpoint.mode == "lost"
        for payload in payloads:
            world.oracle.on_receipt(self.method, payload, digest=digest, started=started)
        await world.sched.point(f"response:{self.method}")
        if lost:
            raise TimeoutError("response lost")
        world.oracle.on_success(self.method)


class DigestHandler(Handler):
    async def __call__(self, payloads: list[dict[str, Any]]) -> None:  # type: ignore[override]
        await self._send(list(payloads), digest=True)


async def _log_handler(payload: dict[str, Any]) -> None:
    return None


# ---------------------------------------------------------------------------
# Oracle
# ---------------------------------------------------------------------------


def _summary(payload: dict[str, Any]) -> tuple[str, str]:
    return (str(payload.get("severity", "")), str(payload.get("title", "")))


def _canonical(payload: dict[str, Any]) -> str:
    stripped = {k: v for k, v in payload.items() if k not in ("event_type", "delivery")}
    return json.dumps(stripped, sort_keys=True, default=str)


def _lifecycle(event_type: str, payload: dict[str, Any]) -> bool:
    detail = payload.get("detail")
    return event_type == "alert.updated" and bool(
        payload.get("read_at")
        or payload.get("actioned_at")
        or (isinstance(detail, dict) and detail.get("resolved_at"))
    )


@dataclass
class Ev:
    seq: int
    alert: tuple[int, int]  # (generation, alert id)
    event_type: str
    severity: str
    title: str
    lifecycle: bool
    episode: int
    raised: datetime
    delivery_method: str | None
    key: str
    tick: int

    @property
    def summary(self) -> tuple[str, str]:
        return (self.severity, self.title)


@dataclass
class Receipt:
    event: Ev
    event_type: str
    tick: int
    at: datetime


@dataclass
class Row:
    alert: tuple[int, int]
    method: str
    event_seq: int
    state: str
    error: str | None
    finished_at: str | None


class Oracle:
    def __init__(self, world: World) -> None:
        self.world = world
        self.tick = 0
        self.violations: list[str] = []
        self.generation: dict[int, int] = {}
        self.events: dict[tuple[int, int], list[Ev]] = {}
        self.by_seq: dict[int, Ev] = {}
        self.episodes: dict[tuple[int, int], tuple[int, bool]] = {}
        self.receipts: dict[tuple[str, tuple[int, int]], list[Receipt]] = {}
        self.successes: dict[str, list[datetime]] = {m: [] for m in QUEUED_METHODS}
        self.timeline: dict[str, list[tuple[int, MethodConf]]] = {}
        # Row ids are reused once Clear History or housekeeping removes the
        # newest rows; a finished row's event never changes.
        self.rows_seen: dict[tuple[int, tuple[int, int], str, int], str] = {}
        self.reported: list[tuple[tuple[int, int], str, int, int]] = []
        self.problem_times: dict[str, list[datetime]] = {m: [] for m in QUEUED_METHODS}
        self.problem_told: dict[str, list[int]] = {m: [] for m in QUEUED_METHODS}
        self.acked: dict[tuple[tuple[int, int], str], int] = {}
        self.resolutions: list[tuple[str, datetime]] = []
        self.last_observed_tick = 0
        # Where the dispatcher's lock regions since the last observation began.
        self.region_starts: list[int] = []
        self.first_receipt_checks: list[tuple[str, Receipt, dict[str, Any]]] = []

    # -- bookkeeping --------------------------------------------------------

    def bump(self) -> int:
        self.tick += 1
        return self.tick

    def fail(self, invariant: str, message: str) -> None:
        self.violations.append(f"{invariant}: {message} (tick {self.tick})")

    def record_config(self, method: str, conf: MethodConf) -> None:
        self.timeline.setdefault(method, []).append((self.bump(), replace(conf)))

    def conf_at(self, method: str, tick: int) -> MethodConf:
        current = self.timeline[method][0][1]
        for at, conf in self.timeline[method]:
            if at > tick:
                break
            current = conf
        return current

    def alert_key(self, alert_id: int) -> tuple[int, int]:
        return (self.generation.get(alert_id, 0), alert_id)

    def forget_alerts(self, deleted: set[int]) -> None:
        """Alerts the operator deleted owe nothing; their ids may be reused.

        A poisoned alert's fault goes with it: the fault models one alert
        that cannot be queued, not an id. Left on the id, it fell on the
        outbox's own delivery reports that reused it, each report's give-up
        raising another a day later, so the run could never quiesce.
        """
        for alert_id in deleted:
            self.generation[alert_id] = self.generation.get(alert_id, 0) + 1
        self.world.faults.poisoned -= deleted

    # -- events -------------------------------------------------------------

    def on_event(self, seq: int, event_type: str, payload: dict[str, Any]) -> None:
        if event_type not in ALERT_EVENTS:
            return
        alert_id = payload.get("id")
        if not isinstance(alert_id, int):
            return
        key = self.alert_key(alert_id)
        lifecycle = _lifecycle(event_type, payload)
        episode, open_ = self.episodes.get(key, (0, False))
        if lifecycle:
            open_ = False
        elif not open_:
            episode, open_ = episode + 1, True
        self.episodes[key] = (episode, open_)
        event = Ev(
            seq=seq, alert=key, event_type=event_type,
            severity=str(payload.get("severity", "")), title=str(payload.get("title", "")),
            lifecycle=lifecycle, episode=episode,
            raised=self.world.bus._log.raised.get(seq, self.world.clock()),
            delivery_method=payload.get("delivery_method"), key=_canonical(payload),
            tick=self.bump(),
        )
        self.events.setdefault(key, []).append(event)
        self.by_seq[seq] = event
        if payload.get("alert_type") == "system.delivery_failed":
            method = str(payload.get("delivery_method"))
            if method in self.problem_told:
                if lifecycle:
                    self.on_resolution(method)
                else:
                    self.problem_told[method].append(self.tick)

    def on_operator_close(self, alert_ids: list[int]) -> None:
        """The operator dismissed or actioned these alerts through the API.

        Ground truth from the operation itself, not from the event log: a
        dismissal closes the alert's episode whether or not the sensor
        announced it, so the next notifiable event is a new episode the
        receiver must hear as ``alert.new``.
        """
        for alert_id in alert_ids:
            key = self.alert_key(alert_id)
            episode, _ = self.episodes.get(key, (0, False))
            self.episodes[key] = (episode, False)
        self.bump()

    def obligated(self, event: Ev, method: str, until: int | None = None) -> bool:
        """The method must deliver this event, or report that it did not."""
        if event.lifecycle or event.delivery_method == method or event.severity not in RANK:
            return False
        entries = self.timeline[method]
        states = [self.conf_at(method, event.tick)]
        states += [conf for at, conf in entries if at > event.tick and (until is None or at <= until)]
        return all(c.enabled and RANK[c.min_severity] <= RANK[event.severity] for c in states)

    def match(self, payload: dict[str, Any]) -> Ev | None:
        alert_id = payload.get("id")
        if not isinstance(alert_id, int):
            return None
        canonical = _canonical(payload)
        for generation in range(self.generation.get(alert_id, 0), -1, -1):
            found = [e for e in self.events.get((generation, alert_id), []) if e.key == canonical]
            if found:
                return max(found, key=lambda e: e.seq)
        return None

    # -- sends --------------------------------------------------------------

    def on_send_start(
        self, method: str, version: int, identifiers: bool, payloads: list[dict[str, Any]]
    ) -> None:
        conf = self.world.conf[method]
        if not conf.enabled:
            self.fail("I4", f"{method} send started after the method was turned off")
        elif version != conf.version:
            self.fail("I4", f"{method} send started to a replaced destination (v{version})")
        elif identifiers != conf.identifiers:
            self.fail("I4", f"{method} send started with a stale identifier setting")
        for payload in payloads:
            if payload.get("event_type") == "alert.test":
                continue
            severity = str(payload.get("severity", ""))
            if severity in RANK and RANK[severity] < RANK[conf.min_severity]:
                self.fail(
                    "I4",
                    f"{method} send of a {severity} event below the current minimum "
                    f"{conf.min_severity}",
                )

    def on_success(self, method: str) -> None:
        self.successes[method].append(self.world.clock())

    def on_receipt(
        self, method: str, payload: dict[str, Any], *, digest: bool, started: datetime
    ) -> None:
        """A payload reached the receiver. Timing is judged as of when the
        send started: lateness is rendered then, and the wire is not ours."""
        event_type = str(payload.get("event_type"))
        if event_type == "alert.test":
            return
        event = self.match(payload)
        if event is None:
            self.fail("I1", f"{method} received a payload that matches no published event")
            return
        now = started
        receipt = Receipt(event=event, event_type=event_type, tick=self.bump(), at=now)
        history = self.receipts.setdefault((method, event.alert), [])
        if event_type == "alert.updated" and not any(
            r.event_type == "alert.new" and r.event.episode == event.episode for r in history
        ):
            self.fail(
                "I2",
                f"{method} got alert.updated for alert {event.alert[1]} episode "
                f"{event.episode} before any alert.new for that episode",
            )
        self._check_timing(method, event, now, payload, "carried event")
        if not any(r.event.episode >= event.episode for r in history):
            self.first_receipt_checks.append((method, receipt, payload))
        history.append(receipt)

    def _check_timing(
        self, method: str, event: Ev, now: datetime, payload: dict[str, Any], what: str
    ) -> None:
        age = now - event.raised
        if age > MAX_AGE:
            self.fail(
                "I6",
                f"{method} delivered alert {event.alert[1]} ({what} seq {event.seq}) "
                f"{age} after it was raised",
            )
        if age >= LATE:
            delivery = payload.get("delivery")
            delayed = delivery.get("delayed_seconds") if isinstance(delivery, dict) else None
            if not isinstance(delayed, int) or delayed < int(age.total_seconds()):
                self.fail(
                    "I6",
                    f"{method} delivered alert {event.alert[1]} ({what} seq {event.seq}) "
                    f"{int(age.total_seconds())}s late labelled delayed_seconds={delayed}",
                )

    # -- observation of the database -----------------------------------------

    async def observe(self, db: aiosqlite.Connection) -> None:
        """Check the dispatcher's committed decisions (I5, I7 bookkeeping)."""
        cursor = await db.execute(
            "SELECT id, alert_id, method, event_seq, state, last_error, finished_at "
            "FROM alert_deliveries"
        )
        rows = await cursor.fetchall()
        cursor = await db.execute("SELECT seq FROM events")
        present = {int(r[0]) for r in await cursor.fetchall()}
        window = (min([self.last_observed_tick, *self.region_starts]), self.tick)
        self.region_starts.clear()
        for raw in rows:
            seen_key = (int(raw[0]), self.alert_key(int(raw[1])), str(raw[2]), int(raw[3]))
            state = str(raw[4])
            if state in ("pending", "sending") or self.rows_seen.get(seen_key) == state:
                continue
            self.rows_seen[seen_key] = state
            row = Row(
                alert=self.alert_key(int(raw[1])), method=str(raw[2]), event_seq=int(raw[3]),
                state=state, error=raw[5], finished_at=raw[6],
            )
            if row.method not in QUEUED_METHODS:
                continue
            self._judge(row, present, window)
        cursor = await db.execute(
            """SELECT issue_key FROM home_alerts WHERE alert_type = 'system.delivery_failed'
               AND json_extract(detail, '$.resolved_at') IS NULL"""
        )
        for (issue_key,) in await cursor.fetchall():
            method = str(issue_key).removeprefix("delivery:")
            if method in self.problem_told:
                self.problem_told[method].append(self.tick)
        self._judge_resolutions()
        self.last_observed_tick = self.tick

    def _judge(self, row: Row, present: set[int], window: tuple[int, int]) -> None:
        method, event = row.method, self.by_seq.get(row.event_seq)
        receipts = self.receipts.get((method, row.alert), [])
        if row.state == "delivered":
            # Two events can carry identical payloads (a delivery problem
            # alert refreshed with the same summary); a receipt matches the
            # newest, so the acknowledged event counts as received when the
            # receiver got the same content.
            if not any(
                r.event.seq == row.event_seq or (event is not None and r.event.key == event.key)
                for r in receipts
            ):
                self.fail(
                    "I5",
                    f"{method} row for alert {row.alert[1]} acknowledged as of seq "
                    f"{row.event_seq}, which the receiver never got",
                )
            key = (row.alert, method)
            self.acked[key] = max(self.acked.get(key, 0), row.event_seq)
            return
        if row.state == "cancelled":
            if event is None:
                return
            confs = [self.conf_at(method, window[0])]
            confs += [c for at, c in self.timeline[method] if window[0] < at <= window[1]]
            if any(
                not c.enabled or RANK.get(event.severity, -1) < RANK[c.min_severity]
                for c in confs
            ):
                return
            if any(
                r.event.episode == event.episode and r.event.summary == event.summary
                for r in receipts
            ) or any(r.event.episode > event.episode for r in receipts):
                return
            self.fail(
                "I5",
                f"{method} cancelled alert {row.alert[1]} seq {row.event_seq} "
                f"({event.severity} {event.title!r}), which the method still takes",
            )
            return
        if row.state in ("expired", "dropped"):
            # The row finished inside this observation window; a report
            # published anywhere in the window may follow it.
            self.reported.append((row.alert, method, row.event_seq, window[0]))
            if row.finished_at:
                from squirrelops_home_sensor.alerts.outbox import parse_iso

                self.problem_times[method].append(parse_iso(row.finished_at))
        if row.state == "expired":
            acked = self.acked.get((row.alert, method), 0)
            now = self.world.clock()
            owed = [
                e for e in self.events.get(row.alert, [])
                if acked < e.seq <= row.event_seq and not e.lifecycle
            ]
            if owed and not any(now - e.raised >= MAX_AGE for e in owed):
                self.fail(
                    "I5",
                    f"{method} expired alert {row.alert[1]} seq {row.event_seq} before "
                    "any owed event of it was 24 hours old",
                )
        if row.state == "dropped" and row.error == "EventMissing" and row.event_seq in present:
            self.fail("I5", f"{method} dropped seq {row.event_seq} as missing while it exists")

    def on_resolution(self, method: str) -> None:
        self.resolutions.append((method, self.world.clock()))

    def _judge_resolutions(self) -> None:
        """Each resolution against the successes and problems up to the
        moment it was published. It is judged at the next observation, when
        a drop or expiry after it may already be recorded."""
        for method, at in self.resolutions:
            if method not in self.successes:
                continue
            successes = [when for when in self.successes[method] if when <= at]
            # A drop or expiry stamped the same instant as the resolution
            # came after it: resolving needs a success after the last
            # problem, and the two transactions are serialized, so one
            # recorded first would have stopped the resolution.
            problems = [when for when in self.problem_times[method] if when < at]
            if not successes:
                self.fail("I7", f"{method} delivery problem resolved without any success")
            elif problems and max(successes) < max(problems):
                self.fail(
                    "I7",
                    f"{method} delivery problem resolved on a success older than its "
                    "last drop or expiry",
                )
        self.resolutions.clear()

    def is_reported(self, alert: tuple[int, int], method: str, low: int, high: int) -> bool:
        for key, row_method, seq, tick in self.reported:
            if key == alert and row_method == method and low <= seq <= high and any(
                told >= tick for told in self.problem_told[method]
            ):
                return True
        return False

    # -- quiescence -----------------------------------------------------------

    def final(self, alive: set[int]) -> None:
        for method, receipt, payload in self.first_receipt_checks:
            event = receipt.event
            candidates = [
                e for e in self.events.get(event.alert, [])
                if e.episode == event.episode and e.seq <= event.seq
                and self.obligated(e, method, until=receipt.tick)
                and not self.is_reported(event.alert, method, e.seq, event.seq)
            ]
            if candidates:
                first = min(candidates, key=lambda e: e.seq)
                self._check_timing(method, first, receipt.at, payload, "oldest owed event")
        for key, events in self.events.items():
            generation, alert_id = key
            if alert_id not in alive or self.generation.get(alert_id, 0) != generation:
                continue
            for method in QUEUED_METHODS:
                owed = [e for e in events if self.obligated(e, method)]
                if not owed:
                    continue
                latest = max(owed, key=lambda e: e.seq)
                history = self.receipts.get((method, key), [])
                last = history[-1] if history else None
                if last is not None and last.event.seq >= latest.seq:
                    continue
                if (
                    last is not None
                    and last.event.episode == latest.episode
                    and last.event.summary == latest.summary
                ):
                    continue
                if self.is_reported(key, method, latest.seq, 1 << 62):
                    continue
                got = (
                    "nothing" if last is None
                    else f"seq {last.event.seq} episode {last.event.episode} {last.event.summary}"
                )
                self.fail(
                    "I1/I3",
                    f"{method} never got alert {alert_id} seq {latest.seq} episode "
                    f"{latest.episode} {latest.summary} and was not told (last got {got})",
                )


# ---------------------------------------------------------------------------
# The world
# ---------------------------------------------------------------------------


def _just(alert_id: int) -> Callable[[], Awaitable[list[int]]]:
    async def ids() -> list[int]:
        return [alert_id]

    return ids


_TEMPLATE: bytes | None = None


async def _template() -> bytes:
    """The migrated schema, built once and copied into each world."""
    global _TEMPLATE
    if _TEMPLATE is None:
        db = await connect_database(":memory:")
        try:
            await create_all_tables(db)
            _TEMPLATE = await db._execute(db._conn.serialize)
        finally:
            await db.close()
    return _TEMPLATE


# Work a random schedule may cancel wherever it waits: every writer of the
# shared connection, the dispatcher's delivery pass included.
_CANCELLABLE = (
    "raise", "change", "dismiss", "action", "read-incident", "group", "clear",
    "retention", "prune", "recorder", "drain",
)


class World:
    """One schedule: database, bus, dispatcher, configuration, and oracle."""

    def __init__(
        self,
        seed: int,
        *,
        db_point_rate: float = 0.15,
        max_pending: int = 6,
        digest_threshold: int = 3,
        tmp_path: Path | None = None,
    ) -> None:
        self.seed = seed
        self.rng = random.Random(seed)
        self.clock = Clock()
        self.sched = Scheduler(random.Random(seed * 7919 + 1), db_point_rate)
        self.faults = Faults()
        self.oracle = Oracle(self)
        self.max_pending = max_pending
        self.digest_threshold = digest_threshold
        self.tmp_path = tmp_path
        self.conf: dict[str, MethodConf] = {m: MethodConf() for m in QUEUED_METHODS}
        for method, conf in self.conf.items():
            self.oracle.record_config(method, conf)
        self.endpoints: dict[tuple[str, int], Endpoint] = {}
        self.event_rows_read = 0
        self.held_rows_read = 0
        self.writers = asyncio.Lock()
        self.before_delete: set[int] = set()
        self.recorder: DecoyAlertHandler | None = None
        self.token = 0
        self.drain_task: asyncio.Task[Any] | None = None
        self.subscriptions: list[Any] = []
        self.trace: list[str] = []

    async def open(self) -> None:
        self.db = await connect_database(":memory:")
        self.db.row_factory = aiosqlite.Row
        template = await _template()
        await self.db._execute(self.db._conn.deserialize, template)
        await self.db.execute("PRAGMA foreign_keys = ON")
        instrument(self.db, self.sched)
        self.db.coordinator.observers.append(Interleaver(self))
        # Producers, routes, Clear History, retention: every statement may
        # wait, mid-transaction included, and no fault is injected.
        self.fdb = PointDB(self.db, self, faults=False)
        self.bus = HarnessBus(ClockedEventLog(self.db, self.clock), self)
        self.dispatcher = self._new_dispatcher()
        await self._run_to_end(self.sched.spawn(self._start(self.dispatcher), "start"))

    async def close(self) -> None:
        for task in list(self.sched.tasks):
            task.cancel()
        await asyncio.gather(*list(self.sched.tasks), return_exceptions=True)
        await self.db.close()

    def _new_dispatcher(self) -> AlertDispatcher:
        dispatcher = AlertDispatcher(
            methods_provider=self.methods,
            db=PointDB(self.db, self),  # type: ignore[arg-type]
            clock=self.clock,
            max_pending_per_method=self.max_pending,
            digest_threshold=self.digest_threshold,
        )
        before = len(self.bus._subscriptions)
        dispatcher.subscribe_to(self.bus)
        self.subscriptions = self.bus._subscriptions[before:]
        return dispatcher

    @staticmethod
    async def _start(dispatcher: AlertDispatcher) -> None:
        await dispatcher.start()
        await dispatcher.stop()

    def methods(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = [
            {"name": "log", "handler": _log_handler, "min_severity": "low"}
        ]
        for name in QUEUED_METHODS:
            conf = self.conf[name]
            if not conf.enabled:
                continue
            entry: dict[str, Any] = {
                "name": name,
                "handler": Handler(self, name, conf.version, conf.identifiers),
                "min_severity": conf.min_severity,
            }
            if name == "slack":
                entry["digest_handler"] = DigestHandler(
                    self, name, conf.version, conf.identifiers
                )
            out.append(entry)
        return out

    def endpoint(self, method: str, version: int) -> Endpoint:
        return self.endpoints.setdefault((method, version), Endpoint())

    def current_endpoint(self, method: str) -> Endpoint:
        return self.endpoint(method, self.conf[method].version)

    def note(self, text: str) -> None:
        self.trace.append(f"[{self.oracle.tick}] {text}")

    # -- running ------------------------------------------------------------

    async def quiesce(self) -> None:
        await self.sched.quiesce()

    async def observe(self) -> None:
        # Only committed state: never while a transaction is open.
        if self.db.coordinator.locked():
            return
        await self.oracle.observe(self.db)

    async def _run_to_end(self, task: asyncio.Task[Any]) -> None:
        """Release work, oldest first, until ``task`` finishes."""
        while not task.done():
            await self.quiesce()
            if task.done():
                break
            if not self.sched.parked:
                await asyncio.sleep(0)
                continue
            self.sched.release(min(self.sched.parked, key=lambda p: p.order))
        await self.quiesce()
        await self.observe()

    async def run_until(self, predicate: Callable[[Parked], bool], limit: int = 5000) -> Parked:
        """Release work, oldest first, until something matching parks."""
        for _ in range(limit):
            await self.quiesce()
            await self.observe()
            match = [p for p in self.sched.parked if predicate(p)]
            if match:
                return min(match, key=lambda p: p.order)
            if not self.sched.parked:
                raise AssertionError("nothing left to run before the expected point")
            self.sched.release(min(self.sched.parked, key=lambda p: p.order))
        raise AssertionError("expected point never reached")

    async def run_only(self, predicate: Callable[[Parked], bool], limit: int = 5000) -> None:
        """Release only matching work, oldest first, until none of it is parked."""
        for _ in range(limit):
            await self.quiesce()
            await self.observe()
            match = [p for p in self.sched.parked if predicate(p)]
            if not match:
                return
            self.sched.release(min(match, key=lambda p: p.order))
        raise AssertionError("work kept parking")

    async def settle(self) -> None:
        """Run everything outstanding, oldest first, to completion."""
        for _ in range(100_000):
            await self.quiesce()
            await self.observe()
            if not self.sched.parked:
                if not [t for t in self.sched.tasks if not t.done()]:
                    return
                await asyncio.sleep(0)
                continue
            self.sched.release(min(self.sched.parked, key=lambda p: p.order))
        raise AssertionError("did not settle")

    async def do(self, coro: Awaitable[Any], name: str = "op") -> Any:
        """Run one operation to completion, letting everything else wait."""
        task = self.sched.spawn(coro, name)
        await self._run_to_end(task)
        return task.result()

    def start(self, coro: Awaitable[Any], name: str) -> asyncio.Task[Any]:
        return self.sched.spawn(coro, name)

    # -- producers ----------------------------------------------------------
    #
    # A producer writes its row and announces it in one write transaction,
    # as the recorders do (``EventBus.transaction``). Its statements may wait
    # mid-transaction, and it may be cancelled there: the transaction then
    # rolls back and nothing is announced, so the oracle, which learns of
    # events only once they are committed, never hears of it. The harness's
    # ``writers`` mutex keeps producers and operator calls apart from each
    # other so the oracle records each against the state it changed; the
    # dispatcher, retention, and Clear History interleave with them freely.

    def _token(self) -> str:
        self.token += 1
        return f"ev{self.token}"

    def _payload(self, alert_id: int, row: dict[str, Any], token: str) -> dict[str, Any]:
        detail = json.loads(row["detail"] or "{}")
        payload: dict[str, Any] = {
            "id": alert_id, "alert_type": "decoy.trip", "severity": row["severity"],
            "title": row["title"], "summary": token, "source_ip": "192.0.2.50",
            "source_mac": "00:00:5e:00:53:01", "created_at": row["created_at"],
            "read_at": row["read_at"], "actioned_at": row["actioned_at"],
        }
        if detail.get("resolved_at"):
            payload["detail"] = {"resolved_at": detail["resolved_at"]}
        return payload

    async def raise_alert(self, severity: str = "high", title: str = "Decoy tripped") -> int:
        async with self.writers, self.bus.transaction(self.fdb) as events:
            stamp = self.clock().strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            cursor = await self.fdb.execute(
                """INSERT INTO home_alerts (alert_type, severity, title, detail, source_ip,
                       created_at) VALUES ('decoy.trip', ?, ?, '{}', '192.0.2.50', ?)""",
                (severity, title, stamp),
            )
            alert_id = int(cursor.lastrowid or 0)
            row = await self._row(alert_id, self.fdb)
            await events.publish("alert.new", self._payload(alert_id, row, self._token()))
        self.note(f"raise alert {alert_id} {severity} {title!r}")
        return alert_id

    async def _row(self, alert_id: int, db: Any = None) -> dict[str, Any]:
        cursor = await (db or self.db).execute(
            "SELECT * FROM home_alerts WHERE id = ?", (alert_id,)
        )
        row = await cursor.fetchone()
        return dict(row) if row is not None else {}

    async def change(
        self,
        alert_id: int,
        *,
        severity: str | None = None,
        title: str | None = None,
        resolve: bool = False,
        reopen: bool = False,
    ) -> bool:
        """A producer's change, announced as ``alert.updated``, as the
        recorders do: an update, a resolution, or a reactivation (``reopen``
        clears what the operator set). The operator's own dismissal and
        action go through the API (``dismiss``, ``action``)."""
        async with self.writers, self.bus.transaction(self.fdb) as events:
            row = await self._row(alert_id, self.fdb)
            if not row:
                return False
            stamp = self.clock().strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            severity = severity or row["severity"]
            title = title or row["title"]
            read_at, actioned_at, detail = row["read_at"], row["actioned_at"], row["detail"]
            if resolve:
                read_at = read_at or stamp
                actioned_at = actioned_at or stamp
                detail = json.dumps({"resolved_at": stamp})
            if reopen:
                read_at, actioned_at, detail = None, None, "{}"
            await self.fdb.execute(
                """UPDATE home_alerts SET severity = ?, title = ?, read_at = ?,
                       actioned_at = ?, detail = ? WHERE id = ?""",
                (severity, title, read_at, actioned_at, detail, alert_id),
            )
            row = await self._row(alert_id, self.fdb)
            await events.publish("alert.updated", self._payload(alert_id, row, self._token()))
        self.note(
            f"change alert {alert_id} -> {severity} {title!r}"
            f"{' resolve' if resolve else ''}"
            f"{' reopen' if reopen else ''}"
        )
        return True

    async def record_credential_trip(self) -> int | None:
        """The real decoy recorder, given a credential-trip event: a Critical
        ``decoy.credential_trip`` alert, or a fold into the source's open
        one, written and announced in the recorder's own transaction."""
        if self.recorder is None:
            self.recorder = DecoyAlertHandler(db=self.fdb, event_bus=self.bus)  # type: ignore[arg-type]
        payload = {
            "source_ip": "192.0.2.66", "source_port": 40000, "dest_port": 445,
            "credential_used": "admin:hunter2", "request_path": "/passwords.txt",
            "timestamp": self.clock().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "detection_method": "decoy_http",
        }
        async with self.writers:
            seq = await self.bus._log.append("decoy.credential_trip", payload)
            await self.recorder._on_decoy_event(
                {"seq": seq, "event_type": "decoy.credential_trip", "payload": payload}
            )
        self.note("recorder: credential trip")
        return seq

    # -- the operator, through the production API routes --------------------

    async def dismiss(self, alert_id: int) -> bool:
        """The app's Dismiss: ``PUT /alerts/{id}/read``, the route itself."""
        from squirrelops_home_sensor.api.routes_alerts import mark_alert_read

        return await self._operator(
            _just(alert_id), "dismiss",
            lambda: mark_alert_read(alert_id, db=self.fdb, event_bus=self.bus, _auth={}),
        )

    async def action(self, alert_id: int) -> bool:
        """``PUT /alerts/{id}/action``."""
        from squirrelops_home_sensor.api.routes_alerts import ActionRequest, mark_alert_actioned

        return await self._operator(
            _just(alert_id), "action",
            lambda: mark_alert_actioned(
                alert_id, ActionRequest(note="handled"), db=self.fdb, event_bus=self.bus,
                _auth={},
            ),
        )

    async def read_incident(self, incident_id: int) -> bool:
        """``PUT /incidents/{id}/read``: every alert of the incident."""
        from squirrelops_home_sensor.api.routes_alerts import mark_incident_read

        async def members() -> list[int]:
            cursor = await self.db.execute(
                "SELECT id FROM home_alerts WHERE incident_id = ?", (incident_id,)
            )
            return [int(row[0]) for row in await cursor.fetchall()]

        return await self._operator(
            members, f"read incident {incident_id}",
            lambda: mark_incident_read(incident_id, db=self.fdb, event_bus=self.bus, _auth={}),
        )

    async def _operator(
        self,
        alert_ids: Callable[[], Awaitable[list[int]]],
        text: str,
        call: Callable[[], Awaitable[Any]],
    ) -> bool:
        from fastapi import HTTPException

        async with self.writers:
            # No producer runs from here to the oracle's note: the route
            # takes the coordinator itself, so the harness cannot hold it.
            closed = await alert_ids()
            try:
                await call()
            except HTTPException:
                return False  # Cleared or purged meanwhile.
            self.oracle.on_operator_close(closed)
        self.note(f"{text} {closed}")
        return True

    async def group_incident(self, alert_ids: list[int]) -> int:
        """Group alerts into an incident, as the incident grouper does: the
        alerts' rows change and no alert event is published."""
        async with self.writers, transaction(self.fdb):
            stamp = self.clock().strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            cursor = await self.fdb.execute(
                """INSERT INTO incidents (source_ip, severity, alert_count, first_alert_at,
                       last_alert_at) VALUES ('192.0.2.50', 'high', ?, ?, ?)""",
                (len(alert_ids), stamp, stamp),
            )
            incident_id = int(cursor.lastrowid or 0)
            await self.fdb.executemany(
                "UPDATE home_alerts SET incident_id = ? WHERE id = ?",
                [(incident_id, alert_id) for alert_id in alert_ids],
            )
        self.note(f"group alerts {alert_ids} into incident {incident_id}")
        return incident_id

    async def incidents(self) -> list[int]:
        cursor = await self.db.execute(
            "SELECT DISTINCT incident_id FROM home_alerts WHERE incident_id IS NOT NULL"
        )
        return sorted(int(row[0]) for row in await cursor.fetchall())

    async def alive(self) -> set[int]:
        cursor = await self.db.execute("SELECT id FROM home_alerts")
        return {int(r[0]) for r in await cursor.fetchall()}

    async def produced(self) -> set[int]:
        """Alerts the harness's producers own (not the outbox's own reports)."""
        cursor = await self.db.execute("SELECT id FROM home_alerts WHERE alert_type = 'decoy.trip'")
        return {int(r[0]) for r in await cursor.fetchall()}

    async def clear_history(self) -> None:
        """``DELETE /alerts``'s work, on the shared connection. The oracle
        observes the committed state and the alerts about to go once the
        clear holds the coordinator (``Interleaver.acquired``)."""
        from squirrelops_home_sensor.alerts.history import clear_alert_history

        assert self.tmp_path is not None
        async with self.writers:
            await clear_alert_history(
                self.fdb, backup_dir=self.tmp_path / "backups", event_bus=self.bus
            )
            self.oracle.forget_alerts(self.before_delete - await self.alive())
        self.note("clear history")

    async def retention_purge(self) -> None:
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        async with self.writers:
            service = AlertRetentionService(db=self.fdb, retention_days=1, clock=self.clock)
            await service.purge()
            self.oracle.forget_alerts(self.before_delete - await self.alive())
        self.note("retention purge")

    async def prune_finished(self) -> None:
        """Housekeeping that removes every finished row, as seven days would.
        The oracle judges the rows first (``Interleaver.acquired``)."""
        async with self.writers, transaction(self.fdb, label="harness prune"):
            await self.fdb.execute(
                """DELETE FROM alert_deliveries
                   WHERE state IN ('delivered', 'expired', 'dropped', 'cancelled')"""
            )
        self.note("prune finished delivery rows")

    async def delete_event(self, seq: int) -> None:
        async with self.writers, transaction(self.fdb):
            await self.fdb.execute("DELETE FROM events WHERE seq = ?", (seq,))

    # -- configuration ------------------------------------------------------

    def configure(self, method: str, **changes: Any) -> None:
        conf = self.conf[method]
        for name, value in changes.items():
            setattr(conf, name, value)
        self.oracle.record_config(method, conf)
        self.note(f"configure {method} {changes}")

    # -- restart ------------------------------------------------------------

    async def restart(self) -> None:
        """The process dies: every task stops and uncommitted writes vanish."""
        tasks = list(self.sched.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self.sched.parked.clear()
        await self.quiesce()
        # Every cancelled transaction rolled back; nothing is left open.
        assert not self.db.coordinator.locked() and not self.db.in_transaction
        for sub in self.subscriptions:
            self.bus.unsubscribe(sub)
        self.drain_task = None
        self.dispatcher = self._new_dispatcher()
        self.start(self._start(self.dispatcher), "start")
        self.note("restart")

    # -- random schedules ---------------------------------------------------

    async def run_random(self, steps: int) -> None:
        for _ in range(steps):
            await self.quiesce()
            await self.observe()
            if self.oracle.violations:
                return
            if self.sched.parked and self.rng.random() < 0.6:
                entry = self.rng.choice(self.sched.parked)
                self.sched.release(entry)
                continue
            await self._random_op()
        await self.quiesce()
        await self.observe()

    async def _random_op(self) -> None:
        rng = self.rng
        alive = sorted(await self.produced())
        ops: list[tuple[float, Callable[[], Awaitable[None]]]] = []

        def add(weight: float, op: Callable[[], Awaitable[None]]) -> None:
            ops.append((weight, op))

        if len(alive) < 8:
            add(10, self._op_raise)
        if alive:
            add(18, lambda: self._op_change(rng.choice(alive)))
            add(5, lambda: self._op_operator(rng.choice(alive)))
        if len(alive) >= 2:
            add(1, lambda: self._op_group(alive))
        incidents = await self.incidents()
        if incidents:
            add(1.5, lambda: self._op_read_incident(rng.choice(incidents)))
        if self.drain_task is None or self.drain_task.done():
            add(12, self._op_drain)
        add(10, self._op_configure)
        add(6, self._op_endpoint)
        add(3, self._op_fault)
        add(14, self._op_clock)
        add(2, self._op_restart)
        add(1, self._op_prune)
        add(1, self._op_retention)
        add(0.3, self._op_clear)
        add(1, self._op_test_send)
        add(2, self._op_recorder)
        if [p for p in self.sched.parked if self._cancellable(p)]:
            add(3, self._op_cancel)
        total = sum(w for w, _ in ops)
        pick = rng.random() * total
        for weight, op in ops:
            pick -= weight
            if pick <= 0:
                await op()
                return
        await ops[-1][1]()

    async def _op_raise(self) -> None:
        self.start(
            self.raise_alert(self.rng.choice(SEVERITIES), self.rng.choice(TITLES)), "raise"
        )

    async def _op_change(self, alert_id: int) -> None:
        rng = self.rng
        kind = rng.choice(["title", "severity", "escalate", "same", "resolve",
                           "reopen", "reopen"])
        if kind == "title":
            coro = self.change(alert_id, title=rng.choice(TITLES))
        elif kind == "severity":
            coro = self.change(alert_id, severity=rng.choice(SEVERITIES))
        elif kind == "escalate":
            coro = self.change(alert_id, severity="critical", title=rng.choice(TITLES))
        elif kind == "same":
            coro = self.change(alert_id)
        elif kind == "resolve":
            coro = self.change(alert_id, resolve=True)
        else:
            coro = self.change(alert_id, reopen=True, title=rng.choice(TITLES))
        self.start(coro, f"change:{kind}")

    async def _op_operator(self, alert_id: int) -> None:
        if self.rng.random() < 0.75:
            self.start(self.dismiss(alert_id), "dismiss")
        else:
            self.start(self.action(alert_id), "action")

    async def _op_group(self, alive: list[int]) -> None:
        members = self.rng.sample(alive, self.rng.randint(2, min(3, len(alive))))
        self.start(self.group_incident(members), "group")

    async def _op_read_incident(self, incident_id: int) -> None:
        self.start(self.read_incident(incident_id), "read-incident")

    async def _op_drain(self) -> None:
        self.drain_task = self.start(self.dispatcher.drain_once(), "drain")
        self.note("drain")

    async def _op_configure(self) -> None:
        rng = self.rng
        method = rng.choice(QUEUED_METHODS)
        kind = rng.choice(["enabled", "repoint", "identifiers", "min", "min"])
        conf = self.conf[method]
        if kind == "enabled":
            self.configure(method, enabled=not conf.enabled)
        elif kind == "repoint":
            self.configure(method, version=conf.version + 1)
        elif kind == "identifiers":
            self.configure(method, identifiers=not conf.identifiers)
        else:
            self.configure(method, min_severity=rng.choice(SEVERITIES))

    async def _op_endpoint(self) -> None:
        rng = self.rng
        method = rng.choice(QUEUED_METHODS)
        endpoint = self.current_endpoint(method)
        if rng.random() < 0.3:
            endpoint.fail_next += rng.randint(1, 3)
        else:
            endpoint.mode = rng.choice(["ok", "ok", "refuse", "lost", "redirect"])
        self.note(f"endpoint {method} {endpoint}")

    async def _op_fault(self) -> None:
        rng = self.rng
        kind = rng.choice(["enqueue_once", "writes_once", "poison"])
        if kind == "enqueue_once":
            self.faults.enqueue_once += 1
        elif kind == "writes_once":
            self.faults.writes_once += rng.randint(1, 2)
        else:
            alive = sorted(await self.produced())
            if self.faults.poisoned and rng.random() < 0.5:
                self.faults.poisoned.clear()
            elif alive:
                self.faults.poisoned.add(rng.choice(alive))
        self.note(f"fault {kind}")

    async def _op_clock(self) -> None:
        seconds = self.rng.choice([1, 5, 30, 61, 301, 301, 901, 3600, 6 * 3600, 25 * 3600])
        self.clock.advance(seconds)
        self.oracle.bump()
        self.note(f"clock +{seconds}s")

    async def _op_restart(self) -> None:
        await self.restart()

    async def _op_prune(self) -> None:
        self.start(self.prune_finished(), "prune")

    async def _op_retention(self) -> None:
        self.start(self.retention_purge(), "retention")

    async def _op_clear(self) -> None:
        if self.tmp_path is not None:
            self.start(self.clear_history(), "clear")

    async def _op_recorder(self) -> None:
        self.start(self.record_credential_trip(), "recorder")

    @staticmethod
    def _cancellable(parked: Parked) -> bool:
        task = parked.task
        return task is not None and not task.done() and task.get_name().split(":")[0] in (
            _CANCELLABLE
        )

    async def _op_cancel(self) -> None:
        """Cancel a writer where it waits: before its transaction, or in the
        middle of it. Its transaction rolls back whole."""
        entry = self.rng.choice([p for p in self.sched.parked if self._cancellable(p)])
        assert entry.task is not None
        entry.task.cancel()
        if entry.task is self.drain_task:
            self.drain_task = None
        self.note(f"cancel {entry.task.get_name()} at {entry.label}")

    async def _op_test_send(self) -> None:
        method = self.rng.choice(QUEUED_METHODS)
        self.start(self.dispatcher.send_test_event(method), f"test:{method}")

    # -- quiescence ---------------------------------------------------------

    async def finish(self, *, keep_poison: bool | None = None) -> None:
        """Heal what can heal, deliver everything owed, and judge the run."""
        self.sched.free = True
        self.sched.release_all()
        for task in list(self.sched.tasks):
            with contextlib.suppress(Exception, asyncio.CancelledError):
                await task
        for endpoint in self.endpoints.values():
            endpoint.mode, endpoint.fail_next = "ok", 0
        self.faults.enqueue_once = self.faults.writes_once = 0
        if keep_poison is None:
            keep_poison = self.rng.random() < 0.5
        if not keep_poison:
            self.faults.poisoned.clear()
        for _ in range(12):
            self.clock.advance(901)
            await self._free_drain()
        self.clock.advance(25 * 3600)
        await self._free_drain()
        for _ in range(6):
            self.clock.advance(901)
            await self._free_drain()
        self.oracle.final(await self.alive())

    async def _free_drain(self) -> None:
        await self.dispatcher.drain_once()
        for _ in range(20):
            pending = [t for t in self.sched.tasks if not t.done()]
            if not pending:
                break
            await asyncio.gather(*pending, return_exceptions=True)
        await self.quiesce()
        await self.observe()

    def report(self) -> str:
        lines = [f"seed {self.seed}: {len(self.oracle.violations)} violation(s)"]
        lines += self.oracle.violations[:10]
        lines.append("trace (last 60):")
        lines += self.trace[-60:]
        return "\n".join(lines)


@dataclass
class RunResult:
    seed: int
    violations: list[str] = field(default_factory=list)
    report: str = ""


async def run_schedule(
    seed: int, steps: int, tmp_path: Path, *, db_point_rate: float = 0.15
) -> RunResult:
    world = World(seed, tmp_path=tmp_path, db_point_rate=db_point_rate)
    await world.open()
    try:
        await world.run_random(steps)
        if not world.oracle.violations:
            await world.finish()
    finally:
        await world.close()
    return RunResult(seed, list(world.oracle.violations), world.report())
