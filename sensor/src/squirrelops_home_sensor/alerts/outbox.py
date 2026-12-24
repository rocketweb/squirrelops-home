"""Durable alert delivery queue (squirrelops/docs/home-specs/2026-12-02-durable-alert-outbox.md).

Every alert that passes a delivery method's minimum severity gets a row in
``alert_deliveries`` for that method. The row stores no payload, URL, or
secret: it points at the alert's latest ``events.seq``, and the event is
rendered from the event log at send time. Rendering from the log rather than
from the ``home_alerts`` row keeps every field the producer published (decoy
name, campaign stage, summary) and lets one pending row per alert and method
always carry the alert's latest state.

A row is a small state machine. Every transition names the row id and the
event sequence it expects, so no decision made on an older state of the row
can land on a newer one::

    pending --claim--> sending --acknowledge--> delivered
       |                  |
       |                  +--release (failure, crash)--> pending
       |                  +--cancel (configuration)----> cancelled
       +--fold (newer event of the alert: same row, newer seq)
       +--cancel (configuration, no-op update)--> cancelled
       +--expire (24 hours after its first event was raised)--> expired
       +--drop (queue full, event pruned)--> dropped

At most one row per alert and method is ``pending`` and at most one is
``sending``. A newer event that arrives during a send queues beside the
claimed row instead of moving it, so a send acknowledges exactly what it
carried. Every outcome of a send first checks that its claim is still there
as claimed (``still_claimed``): Clear History can delete it mid-send. Alert
and row ids are never reused (V26), so a gone claim matches no row.

Other state the queue needs lives in tables that only the alert's own
deletion removes, never housekeeping:

- ``alert_delivery_notified``: per alert and method, the episode and summary
  last delivered (the no-op and ``alert.new`` decisions, and the five-minute
  update cooldown).
- ``alert_delivery_episodes``: per alert, its episode number and whether it
  is open. A dismissal or resolution closes an episode; the next notifiable
  event opens a new one, whose first notice is ``alert.new``.
- ``alert_delivery_held``: alert events whose enqueue failed, with when they
  were raised, retried in order and reported when they age out. Only each
  alert's first held event is retried on its own time; the ones behind it
  follow once it is released.
- ``alert_delivery_methods``: per method, failures, backoff, last delivery,
  and the last drop or expiry with whether a send has succeeded since.

``alert_delivery_watermark`` is the enqueue cursor: every alert event at or
below it has been applied to the queue or is held. Events are read from the
log in order, once each.

This module only reads and writes those tables. ``AlertDispatcher`` decides
what to enqueue, sends, and commits.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import aiosqlite

PENDING = "pending"
SENDING = "sending"
DELIVERED = "delivered"
EXPIRED = "expired"
DROPPED = "dropped"
CANCELLED = "cancelled"

DELIVERY_MAX_AGE = timedelta(hours=24)
MAX_PENDING_PER_METHOD = 500
FINISHED_RETENTION = timedelta(days=7)
SLACK_DIGEST_THRESHOLD = 5
FAILING_ALERT_AFTER = timedelta(minutes=30)
# A delivery problem raised for dropped or expired rows, rather than for a
# failing method, resolves once the method has delivered since the last drop
# or expiry and none has happened for this long.
PROBLEM_QUIET_AFTER = timedelta(hours=1)
# 2 ** 64 times any sane base is far past any cap and still fits a float.
_MAX_BACKOFF_EXPONENT = 64
# How many alert events one enqueue pass reads from the log at a time.
EVENT_BATCH = 200

# The log method is synchronous and never queued.
UNQUEUED_METHODS = frozenset({"log"})

METHOD_LABELS = {
    "slack": "Slack",
    "webhook": "Automation Webhook",
    "home_assistant": "Home Assistant Events",
    "apns": "Push notifications",
}

_SEVERITY_RANK_SQL = (
    "CASE a.severity WHEN 'low' THEN 0 WHEN 'medium' THEN 1 "
    "WHEN 'high' THEN 2 WHEN 'critical' THEN 3 ELSE 0 END"
)

# Queue depth counts alerts from producers, not the outbox's own reports.
_COUNTED_SQL = "AND a.alert_type != 'system.delivery_failed'"

_ROW_COLUMNS = (
    "id, alert_id, method, event_type, event_seq, episode, state, attempts, "
    "raised_at, next_attempt_at"
)


def method_label(method: str) -> str:
    if method.startswith("phone:"):
        return "Phone " + method[6:12]
    return METHOD_LABELS.get(method, method.replace("_", " ").title())


def iso(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def backoff_delay(failures: int, base: float, cap: float) -> float:
    """``base`` doubling per failure, capped. The exponent is capped too:
    2 ** 1024 no longer converts to a float."""
    exponent = min(max(failures, 1) - 1, _MAX_BACKOFF_EXPONENT)
    return min(base * (2**exponent), cap)


@dataclass(frozen=True)
class LoggedEvent:
    """An alert event as persisted. ``payload`` is None if it is unreadable."""

    seq: int
    event_type: str
    payload: dict[str, Any] | None
    raised_at: str


@dataclass(frozen=True)
class Delivery:
    """One ``alert_deliveries`` row."""

    id: int
    alert_id: int
    method: str
    event_type: str
    event_seq: int
    episode: int
    state: str
    attempts: int
    raised_at: str
    next_attempt_at: str


@dataclass(frozen=True)
class HeldEvent:
    seq: int
    alert_id: int
    severity: str | None
    raised_at: str
    held_since: str
    attempts: int
    next_retry_at: str


@dataclass(frozen=True)
class Episode:
    number: int
    open: bool


@dataclass(frozen=True)
class Notified:
    """What a method was last told about an alert."""

    episode: int
    event_seq: int
    severity: str
    title: str
    notified_at: str
    renotified_at: str | None
    certain: bool


@dataclass(frozen=True)
class MethodHealth:
    method: str
    consecutive_failures: int = 0
    retry_after: str | None = None
    failing_since: str | None = None
    last_error: str | None = None
    last_delivered_at: str | None = None
    last_attempt_at: str | None = None
    last_problem_at: str | None = None
    delivered_since_problem: bool = False


# A claimed row as it was claimed. ``event_seq`` alone already names one
# event (``events.seq`` is never reused); the rest makes the check explicit.
_CLAIM_IDENTITY = (
    "id = ? AND state = 'sending' AND event_seq = ? AND alert_id = ? "
    "AND method = ? AND episode = ?"
)


def _claim_identity(row: Delivery) -> tuple[Any, ...]:
    return (row.id, row.event_seq, row.alert_id, row.method, row.episode)


_HELD_COLUMNS = (
    "h.seq, h.alert_id, h.severity, h.raised_at, h.held_since, h.attempts, h.next_retry_at"
)
# The first held event of each alert (idx_delivery_held_alert).
_HELD_HEADS = "SELECT MIN(seq) AS seq FROM alert_delivery_held GROUP BY alert_id"


def _held(row: Any) -> HeldEvent:
    return HeldEvent(
        int(row[0]), int(row[1]), row[2], str(row[3]), str(row[4]), int(row[5]), str(row[6])
    )


def _delivery(row: Any) -> Delivery:
    return Delivery(
        id=int(row[0]),
        alert_id=int(row[1]),
        method=str(row[2]),
        event_type=str(row[3]),
        event_seq=int(row[4]),
        episode=int(row[5]),
        state=str(row[6]),
        attempts=int(row[7]),
        raised_at=str(row[8]),
        next_attempt_at=str(row[9]),
    )


def normalized_time(raw: object, fallback: datetime) -> str:
    """``events.created_at`` in the queue's own format, or ``fallback``."""
    if isinstance(raw, str):
        try:
            return iso(parse_iso(raw))
        except ValueError:
            pass
    return iso(fallback)


class DeliveryOutbox:
    """Reads and writes the delivery queue. Callers own the transaction."""

    def __init__(self, db: aiosqlite.Connection) -> None:
        self._db = db

    # -- Enqueue cursor --------------------------------------------------

    async def watermark(self) -> int:
        cursor = await self._db.execute(
            "SELECT last_seq FROM alert_delivery_watermark WHERE id = 1"
        )
        row = await cursor.fetchone()
        return int(row[0]) if row is not None else 0

    async def advance_watermark(self, seq: int) -> None:
        await self._db.execute(
            """INSERT INTO alert_delivery_watermark (id, last_seq) VALUES (1, ?)
               ON CONFLICT(id) DO UPDATE SET last_seq = MAX(last_seq, excluded.last_seq)""",
            (seq,),
        )

    async def events_after(self, seq: int, limit: int, now: datetime) -> list[LoggedEvent]:
        """The next alert events after ``seq``, in order, at most ``limit``."""
        cursor = await self._db.execute(
            """SELECT seq, event_type, payload, created_at FROM events
               WHERE seq > ? AND event_type IN ('alert.new', 'alert.updated')
               ORDER BY seq LIMIT ?""",
            (seq, limit),
        )
        return [
            LoggedEvent(int(row[0]), str(row[1]), _load_object(row[2]),
                        normalized_time(row[3], now))
            for row in await cursor.fetchall()
        ]

    async def latest_event_seq(self) -> int:
        cursor = await self._db.execute("SELECT MAX(seq) FROM events")
        row = await cursor.fetchone()
        return int(row[0]) if row is not None and row[0] is not None else 0

    async def event(self, seq: int, now: datetime) -> LoggedEvent | None:
        cursor = await self._db.execute(
            "SELECT seq, event_type, payload, created_at FROM events WHERE seq = ?", (seq,)
        )
        row = await cursor.fetchone()
        if row is None:
            return None
        return LoggedEvent(int(row[0]), str(row[1]), _load_object(row[2]),
                           normalized_time(row[3], now))

    async def event_exists(self, seq: int) -> bool:
        """Whether an event is still in the log. Clear History deletes every
        alert event, and retention keeps those not yet read, so an event read
        earlier in a pass that is gone now belongs to a cleared alert, and
        is not applied."""
        cursor = await self._db.execute("SELECT 1 FROM events WHERE seq = ?", (seq,))
        return await cursor.fetchone() is not None

    async def alert_exists(self, alert_id: int) -> bool:
        cursor = await self._db.execute(
            "SELECT 1 FROM home_alerts WHERE id = ?", (alert_id,)
        )
        return await cursor.fetchone() is not None

    # -- Held events -------------------------------------------------------

    async def hold(
        self,
        *,
        seq: int,
        alert_id: int,
        severity: str | None,
        raised_at: str,
        now: datetime,
        error: str,
        retry_base: float,
        retry_max: float,
    ) -> None:
        """Keep an event that could not be applied, or count another failure."""
        cursor = await self._db.execute(
            "SELECT attempts FROM alert_delivery_held WHERE seq = ?", (seq,)
        )
        row = await cursor.fetchone()
        attempts = int(row[0]) + 1 if row is not None else 1
        # The first retry is on the next pass: most failures are a moment's
        # lock. After that the event backs off like a failing method.
        delay = 0.0 if attempts == 1 else backoff_delay(attempts - 1, retry_base, retry_max)
        next_retry = iso(now + timedelta(seconds=delay))
        if row is None:
            await self._db.execute(
                """INSERT INTO alert_delivery_held
                   (seq, alert_id, severity, raised_at, held_since, attempts,
                    next_retry_at, last_error)
                   VALUES (?, ?, ?, ?, ?, 1, ?, ?)""",
                (seq, alert_id, severity, raised_at, iso(now), next_retry, error),
            )
        else:
            await self._db.execute(
                """UPDATE alert_delivery_held
                   SET attempts = ?, next_retry_at = ?, last_error = ? WHERE seq = ?""",
                (attempts, next_retry, error, seq),
            )

    async def held_heads(self) -> list[HeldEvent]:
        """The first held event of each alert, in order.

        An alert's later held events wait behind its first and are retried
        only once it is released, so a pass never reads them before then.
        """
        cursor = await self._db.execute(
            f"""SELECT {_HELD_COLUMNS} FROM alert_delivery_held h
                JOIN ({_HELD_HEADS}) heads ON heads.seq = h.seq
                ORDER BY h.seq"""
        )
        return [_held(row) for row in await cursor.fetchall()]

    async def held_head(self, alert_id: int) -> HeldEvent | None:
        """The first held event of one alert, if any."""
        cursor = await self._db.execute(
            f"""SELECT {_HELD_COLUMNS} FROM alert_delivery_held h
                WHERE h.alert_id = ? ORDER BY h.seq LIMIT 1""",
            (alert_id,),
        )
        row = await cursor.fetchone()
        return _held(row) if row is not None else None

    async def has_held_before(self, alert_id: int, seq: int) -> bool:
        cursor = await self._db.execute(
            "SELECT 1 FROM alert_delivery_held WHERE alert_id = ? AND seq < ? LIMIT 1",
            (alert_id, seq),
        )
        return await cursor.fetchone() is not None

    async def release_held(self, seq: int) -> None:
        await self._db.execute("DELETE FROM alert_delivery_held WHERE seq = ?", (seq,))

    async def next_held_retry_at(self) -> str | None:
        """When the next held retry can happen: the earliest retry among the
        alerts' first held events. A later held event is retried right after
        its alert's first one is released, never on its own time."""
        cursor = await self._db.execute(
            f"""SELECT MIN(h.next_retry_at) FROM alert_delivery_held h
                JOIN ({_HELD_HEADS}) heads ON heads.seq = h.seq"""
        )
        row = await cursor.fetchone()
        return row[0] if row is not None else None

    # -- Episodes and what each method was told --------------------------

    async def episode(self, alert_id: int) -> Episode | None:
        cursor = await self._db.execute(
            "SELECT episode, open FROM alert_delivery_episodes WHERE alert_id = ?", (alert_id,)
        )
        row = await cursor.fetchone()
        return Episode(int(row[0]), bool(row[1])) if row is not None else None

    async def set_episode(self, alert_id: int, number: int, is_open: bool) -> None:
        await self._db.execute(
            """INSERT INTO alert_delivery_episodes (alert_id, episode, open) VALUES (?, ?, ?)
               ON CONFLICT(alert_id) DO UPDATE SET
                   episode = excluded.episode, open = excluded.open""",
            (alert_id, number, 1 if is_open else 0),
        )

    async def notified(self, alert_id: int, method: str) -> Notified | None:
        cursor = await self._db.execute(
            """SELECT episode, event_seq, severity, title, notified_at, renotified_at, certain
               FROM alert_delivery_notified WHERE alert_id = ? AND method = ?""",
            (alert_id, method),
        )
        row = await cursor.fetchone()
        if row is None:
            return None
        return Notified(
            episode=int(row[0]), event_seq=int(row[1]), severity=str(row[2]),
            title=str(row[3]), notified_at=str(row[4]), renotified_at=row[5],
            certain=bool(row[6]),
        )

    async def record_notified(
        self,
        *,
        alert_id: int,
        method: str,
        episode: int,
        event_seq: int,
        severity: str,
        title: str,
        event_type: str,
        now: str,
    ) -> None:
        """Record a delivery. An older one never overwrites a newer one."""
        current = await self.notified(alert_id, method)
        if current is not None and (current.episode, current.event_seq) > (episode, event_seq):
            return
        if event_type == "alert.updated":
            renotified: str | None = now
        elif current is not None and current.episode == episode:
            renotified = current.renotified_at
        else:
            renotified = None
        await self._db.execute(
            """INSERT INTO alert_delivery_notified
               (alert_id, method, episode, event_seq, severity, title, notified_at,
                renotified_at, certain)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
               ON CONFLICT(alert_id, method) DO UPDATE SET
                   episode = excluded.episode, event_seq = excluded.event_seq,
                   severity = excluded.severity, title = excluded.title,
                   notified_at = excluded.notified_at,
                   renotified_at = excluded.renotified_at, certain = 1""",
            (alert_id, method, episode, event_seq, severity, title, now, renotified),
        )

    async def mark_uncertain(self, alert_id: int, method: str) -> None:
        """A send may have reached the receiver without being acknowledged."""
        await self._db.execute(
            "UPDATE alert_delivery_notified SET certain = 0 WHERE alert_id = ? AND method = ?",
            (alert_id, method),
        )

    # -- Rows --------------------------------------------------------------

    async def get(self, delivery_id: int) -> Delivery | None:
        cursor = await self._db.execute(
            f"SELECT {_ROW_COLUMNS} FROM alert_deliveries WHERE id = ?", (delivery_id,)
        )
        row = await cursor.fetchone()
        return _delivery(row) if row is not None else None

    async def open_row(self, alert_id: int, method: str, state: str) -> Delivery | None:
        cursor = await self._db.execute(
            f"""SELECT {_ROW_COLUMNS} FROM alert_deliveries
                WHERE alert_id = ? AND method = ? AND state = ?""",
            (alert_id, method, state),
        )
        row = await cursor.fetchone()
        return _delivery(row) if row is not None else None

    async def insert_pending(
        self,
        *,
        alert_id: int,
        method: str,
        event_type: str,
        event_seq: int,
        episode: int,
        severity: str,
        raised_at: str,
        next_attempt_at: str,
        now: str,
    ) -> None:
        cursor = await self._db.execute(
            """INSERT INTO alert_deliveries
               (alert_id, method, event_type, event_seq, episode, state, attempts,
                next_attempt_at, raised_at, enqueued_at)
               VALUES (?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)""",
            (alert_id, method, event_type, event_seq, episode, next_attempt_at, raised_at, now),
        )
        delivery_id = cursor.lastrowid
        if delivery_id is None:
            raise RuntimeError("Delivery insert did not return an id")
        # Row ids are never reused (V26); a level left by a row a database
        # from before V26 reused is cleared all the same.
        await self._db.execute(
            "DELETE FROM alert_delivery_levels WHERE delivery_id = ?", (delivery_id,)
        )
        await self._set_level(int(delivery_id), severity, event_seq, episode)

    async def _set_level(
        self, delivery_id: int, severity: str, event_seq: int, episode: int
    ) -> None:
        await self._db.execute(
            """INSERT INTO alert_delivery_levels (delivery_id, severity, event_seq, episode)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(delivery_id, severity) DO UPDATE SET
                   event_seq = excluded.event_seq, episode = excluded.episode
               WHERE excluded.event_seq > alert_delivery_levels.event_seq""",
            (delivery_id, severity, event_seq, episode),
        )

    async def severity_of(self, row: Delivery) -> str | None:
        """The severity of the event a row carries now, as recorded when it
        was queued."""
        cursor = await self._db.execute(
            "SELECT severity FROM alert_delivery_levels WHERE delivery_id = ? AND event_seq = ?",
            (row.id, row.event_seq),
        )
        found = await cursor.fetchone()
        return str(found[0]) if found is not None else None

    async def latest_at_or_above(
        self, delivery_id: int, severities: list[str]
    ) -> tuple[int, int] | None:
        """The latest event this row carries at one of ``severities``, with
        its episode, or ``None``."""
        if not severities:
            return None
        placeholders = ",".join("?" for _ in severities)
        cursor = await self._db.execute(
            f"""SELECT event_seq, episode FROM alert_delivery_levels
                WHERE delivery_id = ? AND severity IN ({placeholders})
                ORDER BY event_seq DESC LIMIT 1""",
            (delivery_id, *severities),
        )
        row = await cursor.fetchone()
        return (int(row[0]), int(row[1])) if row is not None else None

    async def retarget(self, row: Delivery, *, event_seq: int, episode: int) -> bool:
        """Move a pending row back to an earlier event it carries: its later
        events fell below a raised minimum severity."""
        cursor = await self._db.execute(
            """UPDATE alert_deliveries SET event_seq = ?, episode = ?
               WHERE id = ? AND state = 'pending' AND event_seq = ?""",
            (event_seq, episode, row.id, row.event_seq),
        )
        if cursor.rowcount != 1:
            return False
        await self._db.execute(
            "DELETE FROM alert_delivery_levels WHERE delivery_id = ? AND event_seq > ?",
            (row.id, event_seq),
        )
        return True

    async def insert_finished(
        self,
        *,
        alert_id: int,
        method: str,
        event_type: str,
        event_seq: int,
        episode: int,
        raised_at: str,
        state: str,
        error: str,
        now: str,
    ) -> None:
        """A row born finished: an event given up before it could be queued."""
        await self._db.execute(
            """INSERT INTO alert_deliveries
               (alert_id, method, event_type, event_seq, episode, state, attempts,
                next_attempt_at, raised_at, enqueued_at, finished_at, last_error)
               VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)""",
            (alert_id, method, event_type, event_seq, max(episode, 1), state, now,
             raised_at, now, now, error),
        )

    async def fold(
        self,
        row: Delivery,
        *,
        event_seq: int,
        episode: int,
        severity: str,
        next_attempt_at: str,
    ) -> bool:
        """Move a pending row to a newer event of its alert.

        The row keeps when its first event was raised. A row moved into a new
        episode is due now: the method has not been told about that episode.
        """
        cursor = await self._db.execute(
            """UPDATE alert_deliveries
               SET event_seq = ?, episode = ?,
                   event_type = CASE WHEN ? > episode THEN 'alert.new' ELSE event_type END,
                   next_attempt_at = CASE WHEN ? > episode THEN ? ELSE next_attempt_at END
               WHERE id = ? AND state = 'pending' AND event_seq = ?""",
            (event_seq, episode, episode, episode, next_attempt_at, row.id, row.event_seq),
        )
        if cursor.rowcount != 1:
            return False
        await self._set_level(row.id, severity, event_seq, episode)
        return True

    async def transition(
        self,
        row: Delivery,
        *,
        to: str,
        now: str,
        error: str | None = None,
        expected: str = PENDING,
    ) -> bool:
        """Finish a row as of the event it carries now; False if it moved."""
        cursor = await self._db.execute(
            """UPDATE alert_deliveries
               SET state = ?, finished_at = ?, last_error = COALESCE(?, last_error)
               WHERE id = ? AND state = ? AND event_seq = ?""",
            (to, now, error, row.id, expected, row.event_seq),
        )
        return cursor.rowcount == 1

    async def reschedule(self, row: Delivery, next_attempt_at: str) -> bool:
        cursor = await self._db.execute(
            """UPDATE alert_deliveries SET next_attempt_at = ?
               WHERE id = ? AND state = 'pending' AND event_seq = ?""",
            (next_attempt_at, row.id, row.event_seq),
        )
        return cursor.rowcount == 1

    async def claim(self, row: Delivery, *, event_type: str, now: str) -> bool:
        """``pending`` to ``sending`` for one send of exactly this event."""
        cursor = await self._db.execute(
            """UPDATE alert_deliveries
               SET state = 'sending', event_type = ?, last_attempt_at = ?
               WHERE id = ? AND state = 'pending' AND event_seq = ?""",
            (event_type, now, row.id, row.event_seq),
        )
        return cursor.rowcount == 1

    async def still_claimed(self, row: Delivery) -> bool:
        """Whether this claim is still in the queue as it was claimed: the
        same row id, alert, method, episode, and event, still ``sending``.

        Clear History or retention can delete the claimed row while its send
        is in flight. Ids are never reused (V26), so the claim then matches no
        row; every outcome of a send checks this first, and a send from before
        the clear changes nothing.
        """
        cursor = await self._db.execute(
            f"SELECT 1 FROM alert_deliveries WHERE {_CLAIM_IDENTITY}", _claim_identity(row)
        )
        return await cursor.fetchone() is not None

    async def acknowledge(self, row: Delivery, *, now: str) -> bool:
        """``sending`` to ``delivered``: the receiver has this row's event."""
        cursor = await self._db.execute(
            f"""UPDATE alert_deliveries
                SET state = 'delivered', attempts = attempts + 1, delivered_at = ?,
                    finished_at = ?, last_error = NULL
                WHERE {_CLAIM_IDENTITY}""",
            (now, now, *_claim_identity(row)),
        )
        return cursor.rowcount == 1

    async def release(
        self, row: Delivery, *, now: str, error: str | None, attempted: bool
    ) -> bool:
        """``sending`` back to ``pending``, merged with any newer pending row.

        A newer event of the alert that arrived during the send is in its own
        pending row. The merged row carries that newer event, the attempt
        count, and the older time the first event was raised.

        Returns False, and changes nothing, if the claim is gone
        (``still_claimed``): the send's alert was cleared, and nothing of it
        is left to merge into.
        """
        if not await self.still_claimed(row):
            return False
        attempts = row.attempts + (1 if attempted else 0)
        newer = await self.open_row(row.alert_id, row.method, PENDING)
        if newer is not None:
            await self._db.execute(
                """UPDATE alert_deliveries
                   SET raised_at = MIN(raised_at, ?), attempts = MAX(attempts, ?),
                       last_error = COALESCE(?, last_error),
                       last_attempt_at = COALESCE(?, last_attempt_at)
                   WHERE id = ? AND state = 'pending'""",
                (row.raised_at, attempts, error, now if attempted else None, newer.id),
            )
            # The older row's events stay owed at their severities.
            await self._db.execute(
                """INSERT INTO alert_delivery_levels (delivery_id, severity, event_seq, episode)
                   SELECT ?, severity, event_seq, episode FROM alert_delivery_levels
                   WHERE delivery_id = ?
                   ON CONFLICT(delivery_id, severity) DO NOTHING""",
                (newer.id, row.id),
            )
            await self._db.execute(
                "DELETE FROM alert_delivery_levels WHERE delivery_id = ?", (row.id,)
            )
            await self._db.execute(
                f"DELETE FROM alert_deliveries WHERE {_CLAIM_IDENTITY}", _claim_identity(row)
            )
            return True
        cursor = await self._db.execute(
            f"""UPDATE alert_deliveries
                SET state = 'pending', attempts = ?, last_error = COALESCE(?, last_error)
                WHERE {_CLAIM_IDENTITY}""",
            (attempts, error, *_claim_identity(row)),
        )
        return cursor.rowcount == 1

    async def claimed(self) -> list[Delivery]:
        cursor = await self._db.execute(
            f"SELECT {_ROW_COLUMNS} FROM alert_deliveries WHERE state = 'sending' ORDER BY id"
        )
        return [_delivery(row) for row in await cursor.fetchall()]

    async def enforce_depth(self, method: str, limit: int, now: str) -> int:
        """Keep at most ``limit`` pending rows: drop the oldest, lowest first.

        Rows of ``system.delivery_failed`` alerts neither count nor are
        dropped. They report drops, so dropping one to make room would hide a
        loss, and with two full queues each drop's report would overflow the
        other queue without end. They are bounded already: one open alert per
        other method, folded into one pending row each.
        """
        cursor = await self._db.execute(
            f"""SELECT COUNT(*) FROM alert_deliveries d
                JOIN home_alerts a ON a.id = d.alert_id
                WHERE d.method = ? AND d.state = 'pending' {_COUNTED_SQL}""",
            (method,),
        )
        overflow = int((await cursor.fetchone())[0]) - limit
        if overflow <= 0:
            return 0
        cursor = await self._db.execute(
            f"""SELECT d.id FROM alert_deliveries d
                JOIN home_alerts a ON a.id = d.alert_id
                WHERE d.method = ? AND d.state = 'pending' {_COUNTED_SQL}
                ORDER BY {_SEVERITY_RANK_SQL} ASC, d.raised_at ASC, d.id ASC
                LIMIT ?""",
            (method, overflow),
        )
        ids = [int(row[0]) for row in await cursor.fetchall()]
        for delivery_id in ids:
            await self._db.execute(
                """UPDATE alert_deliveries
                   SET state = 'dropped', finished_at = ?, last_error = 'QueueFull'
                   WHERE id = ? AND state = 'pending'""",
                (now, delivery_id),
            )
        return len(ids)

    async def expire_old(self, method: str, cutoff: str, now: str) -> int:
        """Expire pending rows whose first event was raised before ``cutoff``."""
        cursor = await self._db.execute(
            """UPDATE alert_deliveries SET state = 'expired', finished_at = ?
               WHERE method = ? AND state = 'pending' AND raised_at < ?""",
            (now, method, cutoff),
        )
        return cursor.rowcount

    async def due_ids(self, method: str, now: str) -> list[int]:
        cursor = await self._db.execute(
            """SELECT id FROM alert_deliveries
               WHERE method = ? AND state = 'pending' AND next_attempt_at <= ?
               ORDER BY raised_at, id""",
            (method, now),
        )
        return [int(row[0]) for row in await cursor.fetchall()]

    async def cancel_methods_not_in(self, methods: set[str], now: str) -> int:
        """Pending rows for a method that is no longer configured are cancelled.

        Turning a method off is the operator's decision, not a delivery
        failure, so it never raises a delivery alert.
        """
        placeholders = ",".join("?" for _ in methods)
        condition = f"AND method NOT IN ({placeholders})" if methods else ""
        cursor = await self._db.execute(
            f"""UPDATE alert_deliveries SET state = 'cancelled', finished_at = ?
                WHERE state = 'pending' {condition}""",
            (now, *sorted(methods)),
        )
        return cursor.rowcount

    async def cancel_method(self, method: str, now: str) -> int:
        """Cancel every pending row of one method that was just turned off."""
        cursor = await self._db.execute(
            """UPDATE alert_deliveries SET state = 'cancelled', finished_at = ?
               WHERE state = 'pending' AND method = ?""",
            (now, method),
        )
        return cursor.rowcount

    async def next_due_at(self) -> str | None:
        """When the next send or held retry can happen: a row's own time, or
        its method's backoff if that is later. Without the backoff, an outage
        would wake the delivery loop every second only to find the method
        still paused."""
        cursor = await self._db.execute(
            """SELECT MIN(
                   CASE WHEN m.retry_after IS NOT NULL AND m.retry_after > d.next_attempt_at
                        THEN m.retry_after ELSE d.next_attempt_at END
               )
               FROM alert_deliveries d
               LEFT JOIN alert_delivery_methods m ON m.method = d.method
               WHERE d.state = 'pending'"""
        )
        row = await cursor.fetchone()
        rows_due = row[0] if row is not None else None
        held_due = await self.next_held_retry_at()
        candidates = [value for value in (rows_due, held_due) if value]
        return min(candidates) if candidates else None

    # -- Method health ---------------------------------------------------

    async def health(self, method: str) -> MethodHealth:
        cursor = await self._db.execute(
            """SELECT consecutive_failures, retry_after, failing_since, last_error,
                      last_delivered_at, last_attempt_at, last_problem_at,
                      delivered_since_problem
               FROM alert_delivery_methods WHERE method = ?""",
            (method,),
        )
        row = await cursor.fetchone()
        if row is None:
            return MethodHealth(method=method)
        return MethodHealth(
            method=method,
            consecutive_failures=int(row[0] or 0),
            retry_after=row[1],
            failing_since=row[2],
            last_error=row[3],
            last_delivered_at=row[4],
            last_attempt_at=row[5],
            last_problem_at=row[6],
            delivered_since_problem=bool(row[7]),
        )

    async def record_failure(
        self,
        method: str,
        error: str,
        now: datetime,
        *,
        backoff_base: float,
        backoff_max: float,
    ) -> tuple[MethodHealth, float]:
        """Back off the method, not the row: one dead endpoint is probed once
        per interval, not once per queued alert. Returns the new health and
        the backoff delay in seconds."""
        current = await self.health(method)
        failures = current.consecutive_failures + 1
        delay = backoff_delay(failures, backoff_base, backoff_max)
        now_iso = iso(now)
        await self._db.execute(
            """INSERT INTO alert_delivery_methods
               (method, consecutive_failures, retry_after, failing_since, last_error,
                last_attempt_at)
               VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(method) DO UPDATE SET
                   consecutive_failures = excluded.consecutive_failures,
                   retry_after = excluded.retry_after,
                   failing_since = COALESCE(alert_delivery_methods.failing_since,
                                            excluded.failing_since),
                   last_error = excluded.last_error,
                   last_attempt_at = excluded.last_attempt_at""",
            (
                method, failures, iso(now + timedelta(seconds=delay)),
                now_iso, error, now_iso,
            ),
        )
        return await self.health(method), delay

    async def record_success(self, method: str, now: str) -> MethodHealth:
        """Clear the method's failure state and note a success since any
        problem. Returns the state it had before."""
        previous = await self.health(method)
        await self._db.execute(
            """INSERT INTO alert_delivery_methods
               (method, consecutive_failures, retry_after, failing_since, last_error,
                last_attempt_at, last_delivered_at, delivered_since_problem)
               VALUES (?, 0, NULL, NULL, NULL, ?, ?, 1)
               ON CONFLICT(method) DO UPDATE SET
                   consecutive_failures = 0, retry_after = NULL, failing_since = NULL,
                   last_error = NULL, last_attempt_at = excluded.last_attempt_at,
                   last_delivered_at = excluded.last_delivered_at,
                   delivered_since_problem = 1""",
            (method, now, now),
        )
        return previous

    async def record_problem(self, method: str, now: str) -> None:
        """A row of this method was dropped or expired, or an event was given
        up. Stored with the method, so pruning finished rows cannot erase it,
        and marked as owing a report until ``report_done``."""
        await self._db.execute(
            """INSERT INTO alert_delivery_methods
               (method, consecutive_failures, last_problem_at, delivered_since_problem,
                report_due)
               VALUES (?, 0, ?, 0, 1)
               ON CONFLICT(method) DO UPDATE SET
                   last_problem_at = excluded.last_problem_at,
                   delivered_since_problem = 0, report_due = 1""",
            (method, now),
        )

    async def report_done(self, method: str) -> None:
        await self._db.execute(
            "UPDATE alert_delivery_methods SET report_due = 0 WHERE method = ?", (method,)
        )

    async def reports_due(self) -> list[str]:
        """Methods with a drop or expiry not yet reported (a restart came
        between the two)."""
        cursor = await self._db.execute(
            "SELECT method FROM alert_delivery_methods WHERE report_due = 1 ORDER BY method"
        )
        return [str(row[0]) for row in await cursor.fetchall()]

    # -- Visibility and housekeeping -------------------------------------

    async def counts(self, method: str, since: str) -> dict[str, int]:
        cursor = await self._db.execute(
            """SELECT
                   SUM(CASE WHEN state IN ('pending', 'sending') THEN 1 ELSE 0 END),
                   SUM(CASE WHEN state = 'expired' AND finished_at >= ? THEN 1 ELSE 0 END),
                   SUM(CASE WHEN state = 'dropped' AND finished_at >= ? THEN 1 ELSE 0 END)
               FROM alert_deliveries WHERE method = ?""",
            (since, since, method),
        )
        row = await cursor.fetchone()
        return {
            "pending": int(row[0] or 0),
            "expired_24h": int(row[1] or 0),
            "dropped_24h": int(row[2] or 0),
        }

    async def prune_finished(self, cutoff: str) -> int:
        # Levels matter only while a row is open.
        await self._db.execute(
            """DELETE FROM alert_delivery_levels WHERE delivery_id IN (
                   SELECT id FROM alert_deliveries WHERE state NOT IN ('pending', 'sending'))"""
        )
        cursor = await self._db.execute(
            """DELETE FROM alert_deliveries
               WHERE state NOT IN ('pending', 'sending')
                 AND finished_at IS NOT NULL AND finished_at < ?""",
            (cutoff,),
        )
        return cursor.rowcount


async def delivery_status(
    db: aiosqlite.Connection,
    methods: list[str],
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Per-method delivery state for ``GET /status``.

    ``methods`` are the methods configured now. A method that is no longer
    configured is not reported.
    """
    outbox = DeliveryOutbox(db)
    since = iso((now or datetime.now(UTC)) - DELIVERY_MAX_AGE)
    status: list[dict[str, Any]] = []
    for method in methods:
        if method in UNQUEUED_METHODS:
            continue
        health = await outbox.health(method)
        counts = await outbox.counts(method, since)
        status.append({
            "method": method,
            "label": method_label(method),
            "pending": counts["pending"],
            "failing_since": health.failing_since,
            "last_delivered_at": health.last_delivered_at,
            "expired_24h": counts["expired_24h"],
            "dropped_24h": counts["dropped_24h"],
        })
    return status


async def alert_delivery_state(db: aiosqlite.Connection, alert_id: int) -> list[dict[str, Any]]:
    """The latest delivery row per method for one alert, for ``GET /alerts/{id}``.

    A row being sent right now reads as ``pending``: it is not delivered yet.
    """
    cursor = await db.execute(
        """SELECT method, state, attempts, last_error, enqueued_at, delivered_at,
                  finished_at
           FROM alert_deliveries d
           WHERE alert_id = ?
             AND id = (SELECT MAX(id) FROM alert_deliveries x
                       WHERE x.alert_id = d.alert_id AND x.method = d.method)
           ORDER BY method""",
        (alert_id,),
    )
    return [
        {
            "method": row[0],
            "label": method_label(row[0]),
            "state": PENDING if row[1] == SENDING else row[1],
            "attempts": int(row[2] or 0),
            "last_error": row[3],
            "enqueued_at": row[4],
            "delivered_at": row[5],
            "finished_at": row[6],
        }
        for row in await cursor.fetchall()
    ]


def _load_object(raw: object) -> dict[str, Any] | None:
    try:
        decoded = json.loads(raw) if isinstance(raw, str) else None
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    return decoded if isinstance(decoded, dict) else None
