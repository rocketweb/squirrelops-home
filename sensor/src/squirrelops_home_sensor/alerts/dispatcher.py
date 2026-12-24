"""Alert dispatcher -- delivers alerts to configured delivery methods.

Each method is an async callable that receives an alert payload dict.
Methods can have a minimum severity threshold so that low-priority
alerts only go to the log, while critical alerts go everywhere.

Delivery is durable: alerts are queued per method in ``alert_deliveries``
(see ``alerts/outbox.py``) and delivered at least once within 24 hours, or
the operator is told they were not.

Built-in method factories:
  - ``create_slack_handler(webhook_url)`` -- POST to Slack webhook
  - ``create_log_handler(logger_name)`` -- structured JSON to Python logger
  - ``create_apns_handler(relay_url, ...)`` -- push via APNs relay
  - ``create_apns_stub_handler()`` -- no-op placeholder (kept for compat)
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from time import time
from typing import Any, Protocol
from urllib.parse import urlsplit

import aiosqlite

from squirrelops_home_sensor.alerts.identifiers import hide_addresses, hide_macs
from squirrelops_home_sensor.alerts.outbox import (
    CANCELLED,
    DELIVERY_MAX_AGE,
    DROPPED,
    EVENT_BATCH,
    EXPIRED,
    FAILING_ALERT_AFTER,
    FINISHED_RETENTION,
    MAX_PENDING_PER_METHOD,
    PENDING,
    PROBLEM_QUIET_AFTER,
    SENDING,
    SLACK_DIGEST_THRESHOLD,
    UNQUEUED_METHODS,
    Delivery,
    DeliveryOutbox,
    HeldEvent,
    LoggedEvent,
    MethodHealth,
    iso,
    method_label,
    parse_iso,
)
from squirrelops_home_sensor.alerts.types import AlertType, Severity, severity_emoji
from squirrelops_home_sensor.db.coordinator import coordinator_for, transaction

logger = logging.getLogger(__name__)


# -- Type aliases ----------------------------------------------------

AlertPayload = dict[str, Any]
AlertHandler = Callable[[AlertPayload], Awaitable[None]]


class EventBusProtocol(Protocol):
    def subscribe(self, event_types: list[str], callback: Any) -> None: ...


# -- Method configuration --------------------------------------------

DigestHandler = Callable[[list[AlertPayload]], Awaitable[None]]


class MethodConfig:
    """Wraps a method configuration dict for convenience."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.name: str = config["name"]
        self.after_seq = config.get("after_seq", 0)
        self.handler: AlertHandler = config["handler"]
        self.min_severity: Severity = Severity(config.get("min_severity", "low"))
        # Optional: one message when more than the digest threshold of rows
        # are due at once, after an outage or in a burst (Slack).
        self.digest_handler: DigestHandler | None = config.get("digest_handler")

    def accepts(self, severity: Severity) -> bool:
        """Return True if this method should receive alerts at the given
        severity level."""
        return severity >= self.min_severity

    def accepts_payload(self, payload: AlertPayload) -> bool:
        if self.name.startswith("phone:") and payload.get("alert_type") in (
            "system.phone_added", "system.phone_removed"
        ):
            return True
        try:
            return self.accepts(Severity(payload.get("severity")))
        except ValueError:
            return False


# The labelled event a tripwire self-test sends to each delivery method on
# demand. It names no source, device, or decoy, and its envelope event is
# ``alert.test``, so a receiver that automates a response on ``alert.new``
# (block a MAC, page someone) never acts on it.
TRIPWIRE_TEST_ALERT_TYPE = "system.tripwire_test"
TRIPWIRE_TEST_TITLE = "SquirrelOps test message: alert delivery check"
TEST_EVENT_TYPE = "alert.test"


class AlertDeliveryError(RuntimeError):
    """A credential-safe notification delivery failure."""


class RedirectRefusedError(AlertDeliveryError):
    """The endpoint answered with a redirect, which is never followed (#114).

    Following one would re-send the alert, and any signature or relay token,
    to a host the operator never configured. The class name is what the
    outbox stores and logs; the ``Location`` value is never recorded.
    """


class DeliveryNotConfiguredError(AlertDeliveryError):
    """The method lacks a setting it needs to send anything."""


def _is_lifecycle_update(payload: AlertPayload) -> bool:
    """A dismissed, actioned, or resolved alert is not notification eligible.

    ``alert.updated`` also carries lifecycle bookkeeping. Delivering it would
    turn closure into a page.
    """
    detail = payload.get("detail")
    return bool(
        payload.get("read_at")
        or payload.get("actioned_at")
        or (isinstance(detail, dict) and detail.get("resolved_at"))
    )


def _is_rename(payload: AlertPayload) -> bool:
    """A title that changed only because its device was named is not news.

    A device is usually first seen by ARP alone, so its alert is written with
    the hardware address; the title follows the name the device gets later.
    The app shows the new title. A receiver that was paged keeps the page it
    has: sending it again would page the operator for a label.
    """
    return payload.get("update_kind") == "renamed"


def _is_notifiable(event_type: str, payload: AlertPayload) -> bool:
    if event_type != "alert.updated":
        return True
    return not (_is_lifecycle_update(payload) or _is_rename(payload))


# -- Alert Dispatcher ------------------------------------------------

class AlertDispatcher:
    """Queues alerts per delivery method and delivers them at least once.

    Delivery invariants (squirrelops/docs/home-specs/2026-12-02-durable-alert-outbox.md, "As
    built"): an event a method takes is delivered or the operator is told
    (I1); a receiver hears ``alert.new`` before any ``alert.updated`` of an
    episode (I2) and ends on the alert's latest state (I3); a send uses the
    configuration current when it starts (I4); every row transition names the
    event it applies to (I5); lateness and the 24-hour limit count from when
    the event was first raised (I6); a delivery problem resolves only on a
    success after it (I7); and the work per event does not grow with the
    backlog (I8).

    Enqueue. Alert events are read from the event log in order, once each,
    by one consumer; the watermark is its cursor. Applying an event updates
    the alert's episode and, for every method that takes it, queues it or
    folds it into the alert's pending row, in one transaction with the
    watermark. An event that fails to apply is held (persisted, with when it
    was raised), and later events of the same alert are held behind it so an
    alert's events always apply in order. Held events are retried with
    backoff and reported through ``system.delivery_failed`` when they age
    out. An event bus callback only wakes the consumer.

    Send. One worker per method claims due rows (``pending`` to ``sending``),
    deciding the event type from what the method was last told: the first
    notice of an episode is ``alert.new``; an update equal to what the
    receiver holds is cancelled; an update inside the five-minute cooldown
    waits. The method's configuration is read immediately before each send,
    with no wait in between, and the send uses that configuration's handler.
    A success acknowledges exactly the claimed event; a newer event that
    arrived meanwhile is in its own pending row. A failure returns the row to
    ``pending``, merged with any newer one, and backs off the method (30 s
    doubling to 900 s), not the row. Every outcome first checks that the
    claim is still there as claimed: Clear History may have deleted it (ids
    are never reused, so a gone claim matches no row and is left alone).

    Bounds. Rows whose first event is 24 hours old expire; overflow beyond
    ``max_pending_per_method`` drops the oldest of the lowest severity. Both,
    a held event given up, and a method failing for ``failing_alert_after``
    raise a ``system.delivery_failed`` alert that is never queued for the
    method it is about. The ``log`` method is synchronous and never queued.

    Parameters
    ----------
    methods:
        Method config dicts with ``name``, ``handler``, ``min_severity`` and
        optional ``digest_handler``. Ignored when ``methods_provider`` is set.
    db:
        Open aiosqlite connection with schema V23+.
    methods_provider:
        Returns the current method dicts; called on every enqueue and before
        every send so configuration changes apply without a restart.
    unconfigured_provider:
        Returns the names of methods the configuration turns on but that lack
        a setting they need. They are never queued; a self-test of one
        reports ``MethodNotConfigured``.
    clock:
        Returns the current UTC time. Injected by tests.
    """

    def __init__(
        self,
        methods: list[dict[str, Any]] | None = None,
        *,
        db: aiosqlite.Connection,
        methods_provider: Callable[[], list[dict[str, Any]]] | None = None,
        unconfigured_provider: Callable[[], list[str]] | None = None,
        clock: Callable[[], datetime] | None = None,
        failure_backoff_base: float = 30.0,
        failure_backoff_max: float = 900.0,
        renotify_cooldown: float = 300.0,
        max_age: timedelta = DELIVERY_MAX_AGE,
        max_pending_per_method: int = MAX_PENDING_PER_METHOD,
        digest_threshold: int = SLACK_DIGEST_THRESHOLD,
        failing_alert_after: timedelta = FAILING_ALERT_AFTER,
        problem_quiet_after: timedelta = PROBLEM_QUIET_AFTER,
        poll_interval: float = 30.0,
    ) -> None:
        if max_pending_per_method < 1:
            raise ValueError("max_pending_per_method must be positive")
        self._static_methods = list(methods or [])
        self._methods_provider = methods_provider
        self._unconfigured_provider = unconfigured_provider
        self._db = db
        self._outbox = DeliveryOutbox(db)
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(UTC))
        self._failure_backoff_base = failure_backoff_base
        self._failure_backoff_max = failure_backoff_max
        self._renotify_cooldown = timedelta(seconds=renotify_cooldown)
        self._max_age = max_age
        self._max_pending = max_pending_per_method
        self._digest_threshold = digest_threshold
        self._failing_alert_after = failing_alert_after
        self._problem_quiet_after = problem_quiet_after
        self._poll_interval = poll_interval
        self._bus: Any | None = None
        self._consume_lock = asyncio.Lock()
        self._consume_requested = False
        self._drain_lock = asyncio.Lock()
        self._method_locks: dict[str, asyncio.Lock] = {}
        self._phone_tasks: dict[str, asyncio.Task[None]] = {}
        self._wake = asyncio.Event()
        # The log method runs once per event in this process.
        self._logged_through = 0
        # A new process retries every held event once, whatever its backoff.
        self._held_retried = False
        # Events for a bus that cannot publish inside a transaction.
        self._deferred: list[tuple[str, AlertPayload, str]] = []
        self._task: asyncio.Task[None] | None = None
        self._last_housekeeping: datetime | None = None

    # -- Wiring ------------------------------------------------------------

    def subscribe_to(self, event_bus: EventBusProtocol) -> None:
        """Subscribe to new alerts and to changes to open ones."""
        self._bus = event_bus
        event_bus.subscribe(["alert.new", "alert.updated"], self._on_alert_event)

    async def start(self) -> None:
        """Queue alert events the last run did not, then start delivering.

        Every alert event after the watermark was neither queued nor held
        when the process stopped, so it is applied now. A row a send had
        claimed when the process stopped goes back to ``pending`` on the
        first delivery pass.
        """
        await self._consume()
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="alert-delivery")

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is None:
            return
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        outstanding = list(self._phone_tasks.values())
        for worker in outstanding:
            worker.cancel()
        await asyncio.gather(*outstanding, return_exceptions=True)
        self._phone_tasks.clear()

    def _methods(self) -> list[MethodConfig]:
        raw = self._methods_provider() if self._methods_provider else self._static_methods
        return [MethodConfig(method) for method in raw]

    def _current_method(self, name: str) -> MethodConfig | None:
        """The method as configured right now, or ``None`` if it is off."""
        return next((m for m in self._methods() if m.name == name), None)

    def _unconfigured(self) -> list[str]:
        return list(self._unconfigured_provider()) if self._unconfigured_provider else []

    def _transaction(self) -> contextlib.AbstractAsyncContextManager[Any]:
        """One write transaction on the shared connection.

        The write coordinator gives it the connection to itself: no other
        writer commits into it or rolls it back, and Clear History cannot
        delete an alert between the existence check and the queue insert.
        Reads that decide a write are made inside it. Never send, sleep, or
        wait on another task inside it (``_send`` refuses to).
        """
        return transaction(self._db)

    # -- Enqueue -----------------------------------------------------------

    async def _on_alert_event(self, event: dict[str, Any]) -> None:
        """Event bus callback for ``alert.new`` and ``alert.updated``.

        The event is already in the log; the consumer reads it from there in
        order, so a callback that runs late or out of order changes nothing.
        """
        await self._consume()
        self._wake.set()

    async def _consume(self, *, retry_held: bool = False) -> None:
        """Apply new alert events from the log. One pass runs at a time; a
        request during a pass makes that pass look again."""
        self._consume_requested = True
        if self._consume_lock.locked() and not retry_held:
            return
        async with self._consume_lock:
            if retry_held:
                try:
                    await self._retry_held()
                except Exception as exc:
                    logger.error(
                        "Could not retry held alert events (error=%s)", type(exc).__name__
                    )
            while self._consume_requested:
                self._consume_requested = False
                try:
                    await self._consume_new()
                except Exception as exc:
                    # Type only: a database error can quote the statement's values.
                    logger.error(
                        "Could not read alert events for delivery (error=%s); "
                        "retrying on the next delivery pass",
                        type(exc).__name__,
                    )
                    return

    async def _consume_new(self) -> None:
        while True:
            now = self._clock()
            async with self._transaction():
                watermark = await self._outbox.watermark()
                batch = await self._outbox.events_after(watermark, EVENT_BATCH, now)
                latest = await self._outbox.latest_event_seq()
            for event in batch:
                if not await self._apply_logged(event):
                    return
            if len(batch) == EVENT_BATCH:
                continue
            # Every alert event up to ``latest`` was in the batch: move the
            # cursor past the events of other types too.
            if latest > (batch[-1].seq if batch else watermark):
                async with self._transaction():
                    await self._outbox.advance_watermark(latest)
            return

    async def _apply_logged(self, event: LoggedEvent) -> bool:
        """Apply one event from the log, or hold it. False stops the pass."""
        if event.seq > self._logged_through:
            self._logged_through = event.seq
            await self._run_log_methods(event)
        now = self._clock()
        try:
            async with self._transaction():
                problems = await self._apply(event, now)
                await self._outbox.advance_watermark(event.seq)
        except Exception as exc:
            # Held, the pass goes on; not even held, it stops here.
            return await self._hold(event, now, type(exc).__name__)
        await self._report_problems(problems)
        self._wake.set()
        return True

    async def _hold(self, event: LoggedEvent, now: datetime, error: str) -> bool:
        """Keep an event whose apply failed, past the watermark. False if
        even that failed: the event stays after the watermark."""
        payload = event.payload or {}
        alert_id = _int_or_none(payload.get("id"))
        try:
            async with self._transaction():
                if alert_id is not None and await self._outbox.alert_exists(alert_id):
                    await self._outbox.hold(
                        seq=event.seq, alert_id=alert_id,
                        severity=_severity_value(payload), raised_at=event.raised_at,
                        now=now, error=error, retry_base=self._failure_backoff_base,
                        retry_max=self._failure_backoff_max,
                    )
                await self._outbox.advance_watermark(event.seq)
        except Exception as exc:
            logger.error(
                "Alert event %d could not be queued for delivery (error=%s) or held "
                "(error=%s); retrying on the next delivery pass",
                event.seq, error, type(exc).__name__,
            )
            return False
        logger.error(
            "Alert event %d could not be queued for delivery (error=%s); "
            "retrying on the next delivery pass",
            event.seq, error,
        )
        return True

    async def _run_log_methods(self, event: LoggedEvent) -> None:
        payload = event.payload
        if payload is None or _severity_value(payload) is None:
            return
        if not _is_notifiable(event.event_type, payload):
            return
        severity = Severity(str(payload["severity"]))
        for method in self._methods():
            if method.name in UNQUEUED_METHODS and method.accepts(severity):
                try:
                    await method.handler({**payload, "event_type": event.event_type})
                except Exception as exc:
                    logger.error("Alert log method failed (error=%s)", type(exc).__name__)

    async def _apply(self, event: LoggedEvent, now: datetime) -> list[str]:
        """Apply one alert event to the queue, in the caller's write
        transaction. Returns the methods whose queue overflowed."""
        payload = event.payload
        if payload is None:
            logger.warning("Alert event %d is unreadable; not delivered", event.seq)
            return []
        alert_id = _int_or_none(payload.get("id"))
        if alert_id is None:
            logger.warning("Alert event %d has no alert id; not delivered", event.seq)
            return []
        severity_value = _severity_value(payload)
        if severity_value is None:
            logger.warning("Alert event %d has no valid severity; not delivered", event.seq)
            return []
        if not await self._outbox.event_exists(event.seq) or not await self._outbox.alert_exists(
            alert_id
        ):
            return []  # Cleared before it could be queued.
        if event.event_type == "alert.updated" and _is_rename(payload):
            # Neither delivered nor a lifecycle change: the episode, and any
            # delivery it has pending, stand as they are.
            return []
        if await self._outbox.has_held_before(alert_id, event.seq):
            # An alert's events apply in order: this one waits for the
            # earlier one that could not be queued.
            await self._outbox.hold(
                seq=event.seq, alert_id=alert_id, severity=severity_value,
                raised_at=event.raised_at, now=now, error="HeldBehindEarlierEvent",
                retry_base=self._failure_backoff_base, retry_max=self._failure_backoff_max,
            )
            return []
        episode = await self._advance_episode(alert_id, event, payload)
        if episode is None:
            return []
        severity = Severity(severity_value)
        summary = (severity.value, str(payload.get("title", "")))
        dropped: list[str] = []
        for method in self._methods():
            if method.name in UNQUEUED_METHODS or payload.get("delivery_method") == method.name:
                continue
            if event.seq <= method.after_seq or not method.accepts_payload(payload):
                continue
            if await self._queue(method.name, alert_id, event, episode, summary, now):
                dropped.append(method.name)
        return dropped

    async def _advance_episode(
        self, alert_id: int, event: LoggedEvent, payload: AlertPayload
    ) -> int | None:
        """Track the alert's episode. Returns the episode a notifiable event
        belongs to, or ``None`` for a dismissal, action, or resolution."""
        current = await self._outbox.episode(alert_id)
        number, is_open = (current.number, current.open) if current else (0, False)
        if event.event_type == "alert.updated" and _is_lifecycle_update(payload):
            if is_open:
                await self._outbox.set_episode(alert_id, number, False)
            return None
        if not is_open:
            number += 1
            await self._outbox.set_episode(alert_id, number, True)
        return number

    async def _queue(
        self,
        method: str,
        alert_id: int,
        event: LoggedEvent,
        episode: int,
        summary: tuple[str, str],
        now: datetime,
    ) -> bool:
        """Queue one event for one method, in the caller's write
        transaction. Returns True if the queue overflowed and dropped a row."""
        now_iso = iso(now)
        pending = await self._outbox.open_row(alert_id, method, PENDING)
        sending = await self._outbox.open_row(alert_id, method, SENDING)
        notified = await self._outbox.notified(alert_id, method)
        # With nothing in flight, the receiver holds exactly what was last
        # acknowledged; an event equal to it needs no send.
        unchanged = (
            sending is None
            and notified is not None
            and notified.certain
            and notified.episode == episode
            and (notified.severity, notified.title) == summary
        )
        if pending is not None:
            await self._outbox.fold(
                pending, event_seq=event.seq, episode=episode, severity=summary[0],
                next_attempt_at=now_iso,
            )
            if unchanged:
                moved = await self._outbox.get(pending.id)
                if moved is not None:
                    await self._outbox.transition(moved, to=CANCELLED, now=now_iso)
            return False
        if unchanged:
            return False
        update = notified is not None and notified.episode == episode
        next_attempt = now
        if update and notified is not None and notified.renotified_at:
            next_attempt = max(now, parse_iso(notified.renotified_at) + self._renotify_cooldown)
        await self._outbox.insert_pending(
            alert_id=alert_id, method=method,
            event_type="alert.updated" if update else "alert.new",
            event_seq=event.seq, episode=episode, severity=summary[0],
            raised_at=event.raised_at, next_attempt_at=iso(next_attempt), now=now_iso,
        )
        dropped = await self._outbox.enforce_depth(method, self._max_pending, now_iso)
        if dropped:
            await self._outbox.record_problem(method, now_iso)
        return bool(dropped)

    # -- Held events -------------------------------------------------------

    async def _retry_held(self) -> None:
        """Retry held events in order, giving up those 24 hours old.

        Time-driven, once per delivery pass, never per new event: a stuck
        event costs one retry per backoff interval, whatever arrives after.
        Only each alert's first held event is read; the ones behind it are
        read one at a time once the one ahead is released, and retried then
        whatever their own backoff, so a stuck event's successors cost
        nothing per pass.
        """
        now = self._clock()
        async with self._transaction():
            heads = await self._outbox.held_heads()
        force, self._held_retried = not self._held_retried, True
        for head in heads:
            entry: HeldEvent | None = head
            due_now = force
            while entry is not None and await self._retry_one(entry, now, due_now=due_now):
                due_now = True
                seq = entry.seq
                async with self._transaction():
                    entry = await self._outbox.held_head(entry.alert_id)
                if entry is not None and entry.seq <= seq:
                    break

    async def _retry_one(self, entry: HeldEvent, now: datetime, *, due_now: bool) -> bool:
        """Retry, or give up, one alert's first held event. True if it is no
        longer held, so the alert's next held event can go."""
        if parse_iso(entry.raised_at) < now - self._max_age:
            return await self._give_up(entry, now, EXPIRED, "NotQueued")
        if not due_now and parse_iso(entry.next_retry_at) > now:
            return False
        async with self._transaction():
            event = await self._outbox.event(entry.seq, now)
        if event is None:
            return await self._give_up(entry, now, DROPPED, "EventMissing")
        try:
            async with self._transaction():
                problems = await self._apply(event, now)
                await self._outbox.release_held(entry.seq)
        except Exception as exc:
            with contextlib.suppress(Exception):
                async with self._transaction():
                    await self._outbox.hold(
                        seq=entry.seq, alert_id=entry.alert_id, severity=entry.severity,
                        raised_at=entry.raised_at, now=now, error=type(exc).__name__,
                        retry_base=self._failure_backoff_base,
                        retry_max=self._failure_backoff_max,
                    )
            logger.error(
                "Alert event %d is still not queued (error=%s)",
                entry.seq, type(exc).__name__,
            )
            return False
        logger.info("Alert event %d queued for delivery on retry", entry.seq)
        await self._report_problems(problems)
        self._wake.set()
        return True

    async def _give_up(self, entry: HeldEvent, now: datetime, state: str, error: str) -> bool:
        """Report a held event as not delivered, for every method that takes it.

        Each such method gets a finished row (counted in its delivery problem
        alert) and a recorded problem. The alert's episode still advances, so
        its next event is news of the right kind. Returns False if it could
        not be recorded; the event stays held, ahead of the alert's later ones.
        """
        now_iso = iso(now)
        problems: list[str] = []
        try:
            async with self._transaction():
                event = await self._outbox.event(entry.seq, now)
                payload = event.payload if event is not None else None
                episode = 0
                if event is not None and payload is not None:
                    episode = await self._advance_episode(entry.alert_id, event, payload) or 0
                    if episode == 0:
                        await self._outbox.release_held(entry.seq)
                        return True
                severity = _severity_value(payload or {}) or entry.severity
                for method in self._methods():
                    if method.name in UNQUEUED_METHODS:
                        continue
                    if payload is not None and payload.get("delivery_method") == method.name:
                        continue
                    if entry.seq <= method.after_seq:
                        continue
                    if severity is not None and not method.accepts_payload(
                        {**(payload or {}), "severity": severity}
                    ):
                        continue
                    notified = await self._outbox.notified(entry.alert_id, method.name)
                    update = notified is not None and notified.episode == episode
                    await self._outbox.insert_finished(
                        alert_id=entry.alert_id, method=method.name,
                        event_type="alert.updated" if update else "alert.new",
                        event_seq=entry.seq, episode=episode, raised_at=entry.raised_at,
                        state=state, error=error, now=now_iso,
                    )
                    await self._outbox.record_problem(method.name, now_iso)
                    problems.append(method.name)
                await self._outbox.release_held(entry.seq)
        except Exception as exc:
            logger.error(
                "Alert event %d could not be reported as not delivered (error=%s)",
                entry.seq, type(exc).__name__,
            )
            return False
        logger.error(
            "Alert event %d could not be queued within %s and is not delivered",
            entry.seq, self._max_age,
        )
        await self._report_problems(problems)
        return True

    # -- Send --------------------------------------------------------------

    async def drain_once(self) -> None:
        """Deliver everything due now, every method in parallel."""
        async with self._drain_lock:
            await self._release_stranded_claims()
            await self._consume(retry_held=True)
            await self._report_due_problems()
            methods = [m for m in self._methods() if m.name not in UNQUEUED_METHODS]
            configured = {m.name for m in methods}
            try:
                async with self._transaction():
                    # Judged inside the transaction that cancels.
                    configured = {m.name for m in self._methods()} - UNQUEUED_METHODS
                    await self._outbox.cancel_methods_not_in(configured, iso(self._clock()))
            except Exception as exc:
                logger.error(
                    "Could not cancel the queues of methods turned off (error=%s)",
                    type(exc).__name__,
                )
            # A phone may wait several ten-second slots. Keep one worker per route
            # across passes so unrelated methods continue to drain during that wait.
            foreground = []
            for method in methods:
                name = method.name
                if self._task is not None and name.startswith("phone:"):
                    worker = self._phone_tasks.get(name)
                    if worker is None or worker.done():
                        self._phone_tasks[name] = asyncio.create_task(self._drain_method(name))
                else:
                    foreground.append(name)
            for name, worker in list(self._phone_tasks.items()):
                if name not in configured and worker.done():
                    del self._phone_tasks[name]
                    self._method_locks.pop(name, None)
            await asyncio.gather(*(self._drain_method(name) for name in foreground))
            try:
                await self._housekeeping()
            except Exception as exc:
                logger.error("Alert delivery housekeeping failed (error=%s)", type(exc).__name__)

    async def _release_stranded_claims(self) -> None:
        """Except for live phone workers, a claimed row between passes was
        stranded: by a crash, or by a failure to record a send's outcome. It
        goes back to ``pending``; the send may have reached the receiver."""
        try:
            async with self._transaction():
                now_iso = iso(self._clock())
                for row in await self._outbox.claimed():
                    worker = self._phone_tasks.get(row.method)
                    if worker is not None and not worker.done():
                        continue
                    if await self._outbox.release(
                        row, now=now_iso, error="Interrupted", attempted=True
                    ):
                        await self._outbox.mark_uncertain(row.alert_id, row.method)
        except Exception as exc:
            logger.error("Could not release interrupted sends (error=%s)", type(exc).__name__)

    async def _drain_method(self, name: str) -> None:
        lock = self._method_locks.setdefault(name, asyncio.Lock())
        async with lock:
            try:
                await self._drain_method_locked(name)
                await self._resolve_problem(name, after_failure=False)
            except Exception:
                logger.exception("Alert delivery for method %s failed", name)

    async def _drain_method_locked(self, name: str) -> None:
        now = self._clock()
        now_iso = iso(now)
        async with self._transaction():
            expired = await self._outbox.expire_old(name, iso(now - self._max_age), now_iso)
            if expired:
                await self._outbox.record_problem(name, now_iso)
            health = await self._outbox.health(name)
            due = await self._outbox.due_ids(name, now_iso)
        if expired:
            await self._report_delivery_problem(name)
        if health.retry_after is not None and parse_iso(health.retry_after) > now:
            await self._check_failing(name, health, now)
            return
        if not due:
            return
        current = self._current_method(name)
        if current is None:
            await self._method_off(name, [], now)
            return
        if current.digest_handler is not None and len(due) > self._digest_threshold:
            await self._send_batch(name, await self._claim(name, due, now), now)
            return
        for delivery_id in due:
            claims = await self._claim(name, [delivery_id], self._clock())
            if claims and not await self._send_each(name, claims):
                return

    async def _claim(self, name: str, delivery_ids: list[int], now: datetime) -> list[Claim]:
        """Claim due rows for one send and render them.

        Each row is judged by its current event: expired if its first event
        is 24 hours old, dropped if the event is gone, cancelled if the
        receiver already holds it, held back if an update is inside the
        cooldown. The event type is decided here, from what the method was
        last told: the first notice of an episode is ``alert.new``.
        """
        now_iso = iso(now)
        claims: list[Claim] = []
        problem = False
        async with self._transaction():
            for delivery_id in delivery_ids:
                row = await self._outbox.get(delivery_id)
                if row is None or row.state != PENDING or parse_iso(row.next_attempt_at) > now:
                    continue
                if parse_iso(row.raised_at) < now - self._max_age:
                    if await self._outbox.transition(row, to=EXPIRED, now=now_iso):
                        await self._outbox.record_problem(name, now_iso)
                        problem = True
                    continue
                row = await self._takeable(name, row, now_iso)
                if row is None:
                    continue
                event = await self._outbox.event(row.event_seq, now)
                if event is None or event.payload is None:
                    if await self._outbox.transition(
                        row, to=DROPPED, now=now_iso, error="EventMissing"
                    ):
                        await self._outbox.record_problem(name, now_iso)
                        problem = True
                    continue
                payload = event.payload
                summary = (str(payload.get("severity", "")), str(payload.get("title", "")))
                notified = await self._outbox.notified(row.alert_id, name)
                event_type = "alert.new"
                if notified is not None and notified.episode > row.episode:
                    await self._outbox.transition(
                        row, to=CANCELLED, now=now_iso, error="Superseded"
                    )
                    continue
                if notified is not None and notified.episode == row.episode:
                    if notified.certain and (notified.severity, notified.title) == summary:
                        await self._outbox.transition(row, to=CANCELLED, now=now_iso)
                        continue
                    if notified.renotified_at:
                        allowed = parse_iso(notified.renotified_at) + self._renotify_cooldown
                        if allowed > now:
                            await self._outbox.reschedule(row, iso(allowed))
                            continue
                    event_type = "alert.updated"
                if await self._outbox.claim(row, event_type=event_type, now=now_iso):
                    claims.append(Claim(row, event_type, {**payload, "event_type": event_type}))
        if problem:
            await self._report_delivery_problem(name)
        return claims

    async def _takeable(self, name: str, row: Delivery, now_iso: str) -> Delivery | None:
        """The row as the method takes it under its current minimum severity.

        A row carries, per severity, the latest event it folded in. If its
        latest event is now below the method's minimum, the row goes back to
        the latest event the method still takes: an alert the method accepted
        at a higher severity is still owed to it. With none left, the row is
        cancelled. Runs in the caller's write transaction.
        """
        current = self._current_method(name)
        if current is None:
            return row  # The send step cancels a method that is off.
        if name.startswith("phone:"):
            event = await self._outbox.event(row.event_seq, parse_iso(now_iso))
            if event and event.payload and current.accepts_payload(event.payload):
                return row
        severity = await self._outbox.severity_of(row)
        if severity is None:
            return row  # Judged by its payload at send time.
        try:
            if current.accepts(Severity(severity)):
                return row
        except ValueError:
            return row
        taken = [s.value for s in Severity if current.accepts(s)]
        earlier = await self._outbox.latest_at_or_above(row.id, taken)
        if earlier is None:
            await self._outbox.transition(row, to=CANCELLED, now=now_iso, error="BelowMinimum")
            return None
        event_seq, episode = earlier
        if not await self._outbox.retarget(row, event_seq=event_seq, episode=episode):
            return None
        return await self._outbox.get(row.id)

    def _stale(self, claim: Claim, now: datetime) -> bool:
        return parse_iso(claim.row.raised_at) < now - self._max_age

    def _render(self, claim: Claim, now: datetime) -> AlertPayload:
        """The payload as sent now: lateness is measured when the send
        starts, from when the row's first event was raised."""
        rendered = dict(claim.payload)
        if claim.row.method.startswith("phone:"):
            # Never add internal identifiers to webhooks or other public contracts.
            rendered["_revision"] = (claim.row.id, claim.row.event_seq)
            rendered["_raised"] = claim.row.raised_at
        attempt = claim.row.attempts + 1
        delayed = max(0, int((now - parse_iso(claim.row.raised_at)).total_seconds()))
        if attempt > 1 or delayed >= LATE_DELIVERY_SECONDS:
            rendered["delivery"] = {"attempt": attempt, "delayed_seconds": delayed}
        return rendered

    async def _send_batch(self, name: str, claims: list[Claim], now: datetime) -> None:
        """Send claimed rows as one digest if the method still digests them."""
        if not claims:
            return
        # Read the configuration and the clock, then send with nothing
        # awaited in between.
        current = self._current_method(name)
        now = self._clock()
        if current is None:
            await self._method_off(name, claims, now)
            return
        stale = [c for c in claims if self._stale(c, now)]
        refused = [c for c in claims if c not in stale and not current.accepts_payload(c.payload)]
        taken = [c for c in claims if c not in stale and c not in refused]
        digest = current.digest_handler
        if digest is not None and len(taken) > self._digest_threshold:
            await self._send(name, taken, digest, [self._render(c, now) for c in taken], now)
            await self._expire_claims(name, stale, now)
            # The minimum rose since the claim: the next claim judges again.
            await self._release_claims(refused, now)
            return
        await self._expire_claims(name, stale, now)
        await self._release_claims(refused, now)
        await self._send_each(name, taken)

    async def _send_each(self, name: str, claims: list[Claim]) -> bool:
        """Send claimed rows one by one. False once a send fails."""
        for index, claim in enumerate(claims):
            # Read the configuration and the clock, then send with nothing
            # awaited in between.
            current = self._current_method(name)
            now = self._clock()
            if current is None:
                await self._method_off(name, claims[index:], now)
                return False
            if self._stale(claim, now):
                await self._expire_claims(name, [claim], now)
                continue
            if not current.accepts_payload(claim.payload):
                # The minimum rose since the claim: the next claim judges again.
                await self._release_claims([claim], now)
                continue
            if not await self._send(
                name, [claim], current.handler, self._render(claim, now), now
            ):
                await self._release_claims(claims[index + 1:], now)
                return False
        return True

    async def _expire_claims(self, name: str, claims: list[Claim], now: datetime) -> None:
        """Claimed rows that turned 24 hours old before their send started."""
        if not claims:
            return
        try:
            async with self._transaction():
                for claim in claims:
                    await self._outbox.transition(
                        claim.row, to=EXPIRED, now=iso(now), expected=SENDING
                    )
                await self._outbox.record_problem(name, iso(now))
        except Exception as exc:
            # Left claimed; the next pass returns them to pending and expires them.
            logger.error("Could not expire claimed deliveries (error=%s)", type(exc).__name__)
            return
        await self._report_delivery_problem(name)

    async def _send(
        self,
        name: str,
        claims: list[Claim],
        send: Callable[[Any], Awaitable[None]],
        argument: Any,
        now: datetime,
    ) -> bool:
        """Send once and record the outcome for every row it carries.

        Nothing is awaited before ``send`` starts: the caller read the
        configuration ``send`` belongs to just before calling this. A send
        is never made inside a write transaction: every writer would wait
        for the network.
        """
        coordinator_for(self._db).require_no_transaction("an alert delivery send")
        try:
            await send(argument)
        except Exception as exc:
            if name.startswith("phone:") and self._current_method(name) is None:
                await self._method_off(name, claims, self._clock())
                return False
            await self._record_failure(name, claims, exc, self._clock())
            return False
        await self._record_success(name, claims, self._clock())
        return True

    async def _release_claims(self, claims: list[Claim], now: datetime) -> None:
        """Rows claimed but never sent go back to pending as they were."""
        if not claims:
            return
        try:
            async with self._transaction():
                for claim in claims:
                    await self._outbox.release(
                        claim.row, now=iso(now), error=None, attempted=False
                    )
        except Exception as exc:
            logger.error("Could not release claimed deliveries (error=%s)", type(exc).__name__)

    async def _method_off(self, name: str, claims: list[Claim], now: datetime) -> None:
        """Cancel the queue of a method that was turned off, claimed rows
        included.

        Decided again inside the transaction that cancels: if the method was
        turned back on meanwhile, nothing is cancelled and the claimed rows go
        back to pending.
        """
        now_iso = iso(now)
        try:
            async with self._transaction():
                if self._current_method(name) is not None:
                    for claim in claims:
                        await self._outbox.release(
                            claim.row, now=now_iso, error=None, attempted=False
                        )
                    return
                for claim in claims:
                    await self._outbox.transition(
                        claim.row, to=CANCELLED, now=now_iso, expected=SENDING
                    )
                await self._outbox.cancel_method(name, now_iso)
        except Exception as exc:
            # Left as they were; the next pass judges again.
            logger.error("Could not cancel a method's queue (error=%s)", type(exc).__name__)
            return
        logger.info("Alert method %s was turned off; its queue is cancelled", name)

    async def _record_failure(
        self, method: str, claims: list[Claim], exc: Exception, now: datetime
    ) -> None:
        error = type(exc).__name__
        now_iso = iso(now)
        try:
            async with self._transaction():
                for claim in claims:
                    # A claim Clear History deleted mid-send is left alone:
                    # the alert's id may belong to a new alert by now.
                    if await self._outbox.release(
                        claim.row, now=now_iso, error=error, attempted=True
                    ):
                        # The request may have reached the receiver.
                        await self._outbox.mark_uncertain(claim.row.alert_id, method)
                health, delay = await self._outbox.record_failure(
                    method,
                    error,
                    now,
                    backoff_base=self._failure_backoff_base,
                    backoff_max=self._failure_backoff_max,
                )
        except Exception as record_exc:
            logger.error(
                "Could not record a delivery failure for method %s (error=%s)",
                method, type(record_exc).__name__,
            )
            return
        # Do not interpolate exception text or retain a traceback here.
        # HTTP client exceptions commonly embed credential-bearing URLs.
        logger.error(
            "Alert delivery failed for method %s (error=%s); %d queued, retrying after %.0fs",
            method,
            error,
            len(claims),
            delay,
        )
        await self._check_failing(method, health, now)

    async def _record_success(self, method: str, claims: list[Claim], now: datetime) -> None:
        now_iso = iso(now)
        try:
            async with self._transaction():
                for claim in claims:
                    row = claim.row
                    if await self._outbox.acknowledge(row, now=now_iso):
                        await self._outbox.record_notified(
                            alert_id=row.alert_id, method=method, episode=row.episode,
                            event_seq=row.event_seq,
                            severity=str(claim.payload.get("severity", "")),
                            title=str(claim.payload.get("title", "")),
                            event_type=claim.event_type, now=now_iso,
                        )
                previous = await self._outbox.record_success(method, now_iso)
        except Exception as exc:
            # The rows stay claimed and are sent again: at least once.
            logger.error(
                "Could not record a delivery for method %s (error=%s)",
                method, type(exc).__name__,
            )
            return
        if previous.failing_since is not None:
            await self._resolve_problem(method, after_failure=True)

    # -- Self-test hooks ---------------------------------------------------

    def method_names(self) -> list[str]:
        """The delivery methods enabled now."""
        return [method.name for method in self._methods()]

    async def delivery_health(self) -> list[dict[str, Any]]:
        """Stored delivery state per enabled method. Sends nothing.

        Read from ``alert_delivery_methods``, so it survives a restart: a
        method that was failing before the sensor restarted still reads as
        failing. A method that has never been tried has no timestamps and is
        not reported as failing.
        """
        names = self.method_names()
        async with self._transaction():
            healths = [await self._outbox.health(name) for name in names]
        return [
            {
                "method": health.method,
                "last_success_at": health.last_delivered_at,
                "last_failure_at": (
                    health.last_attempt_at if health.consecutive_failures > 0 else None
                ),
                "last_error": health.last_error,
                "consecutive_failures": health.consecutive_failures,
                "failing": health.consecutive_failures > 0,
            }
            for health in healths
        ]

    async def send_test_event(self, method_name: str) -> tuple[bool, str | None]:
        """Send one labelled test event straight to a single method.

        Returns ``(accepted, error type)``. The test is not queued: it reports
        whether the endpoint accepts an event now. A success clears the
        method's backoff and wakes the queue, since the endpoint is evidently
        back. A failure changes nothing, so an on-demand test never delays
        real alerts. A method the configuration turns on without a setting it
        needs (push without a relay URL and device token) is never sent to and
        reports ``MethodNotConfigured``.
        """
        method = self._current_method(method_name)
        if method is None:
            if method_name in self._unconfigured():
                return False, "MethodNotConfigured"
            return False, "MethodNotEnabled"
        now = self._clock()
        now_iso = iso(now)
        payload: AlertPayload = {
            "id": None,
            "alert_type": TRIPWIRE_TEST_ALERT_TYPE,
            "severity": Severity.LOW.value,
            "title": TRIPWIRE_TEST_TITLE,
            "summary": (
                "This is a test from the SquirrelOps tripwire self-test. "
                "No action is needed."
            ),
            "source_ip": None,
            "source_mac": None,
            "created_at": now_iso,
            "incident_id": None,
            "read_at": None,
            "actioned_at": None,
            "alert_count": None,
            "event_type": TEST_EVENT_TYPE,
        }
        try:
            await method.handler(payload)
        except Exception as exc:
            # Exception text can carry credential-bearing URLs; log the type.
            logger.error(
                "Self-test delivery check failed for method %s (error=%s)",
                method.name,
                type(exc).__name__,
            )
            return False, type(exc).__name__
        if method.name not in UNQUEUED_METHODS:
            async with self._transaction():
                previous = await self._outbox.record_success(method.name, now_iso)
            if previous.failing_since is not None:
                await self._resolve_problem(method.name, after_failure=True)
            self._wake.set()
        return True, None

    # -- Loop and housekeeping ---------------------------------------------

    async def _run(self) -> None:
        while True:
            self._wake.clear()
            try:
                await self.drain_once()
            except Exception:
                logger.exception("Alert delivery pass failed")
            try:
                timeout = await self._seconds_until_next_due()
            except Exception:
                # The loop must outlive any one bad pass, or every later
                # alert stays queued until the sensor restarts.
                logger.exception("Alert delivery could not schedule its next pass")
                timeout = self._poll_interval
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), timeout)

    async def _seconds_until_next_due(self) -> float:
        try:
            async with self._transaction():
                next_due = await self._outbox.next_due_at()
            if next_due is None:
                return self._poll_interval
            seconds = (parse_iso(next_due) - self._clock()).total_seconds()
        except Exception:
            return self._poll_interval
        return min(self._poll_interval, max(1.0, seconds))

    async def _housekeeping(self) -> None:
        now = self._clock()
        if self._last_housekeeping is not None and now - self._last_housekeeping < timedelta(
            hours=1
        ):
            return
        self._last_housekeeping = now
        async with self._transaction():
            await self._outbox.prune_finished(iso(now - FINISHED_RETENTION))

    # -- Delivery problems -------------------------------------------------

    async def _report_problems(self, methods: list[str]) -> None:
        for method in dict.fromkeys(methods):
            await self._report_delivery_problem(method)

    async def _check_failing(self, method: str, health: MethodHealth, now: datetime) -> None:
        if health.failing_since is None:
            return
        if now - parse_iso(health.failing_since) >= self._failing_alert_after:
            await self._report_delivery_problem(method, only_if_failing=True)

    def _failing_long_enough(self, health: MethodHealth, now: datetime) -> bool:
        return (
            health.failing_since is not None
            and now - parse_iso(health.failing_since) >= self._failing_alert_after
        )

    async def _report_delivery_problem(
        self, method: str, *, only_if_failing: bool = False
    ) -> None:
        """Raise or refresh the one open ``system.delivery_failed`` for a method.

        The alert row, the event announcing it, and clearing the method's
        ``report_due`` are one transaction: a restart before it leaves the
        report due, and the next delivery pass makes it. ``only_if_failing``
        is a report for a method that has been failing too long: that is
        checked again in the transaction, since a success (a test send, say)
        may have been recorded after the caller read the method's health.
        """
        now = self._clock()
        now_iso = iso(now)
        label = method_label(method)
        try:
            async with self._transaction():
                health = await self._outbox.health(method)
                if only_if_failing and not self._failing_long_enough(health, now):
                    return
                counts = await self._outbox.counts(method, iso(now - DELIVERY_MAX_AGE))
                detail = {
                    "method": method,
                    "method_label": label,
                    "failing_since": health.failing_since,
                    "last_error": health.last_error,
                    **counts,
                }
                summary = _delivery_problem_summary(label, detail)
                title = f"{label} alert delivery failed"
                existing = await self._open_delivery_alert(method)
                await self._outbox.report_done(method)
                if existing is not None:
                    old = _load_detail(existing["detail"])
                    if {k: old.get(k) for k in detail} != detail:
                        await self._db.execute(
                            "UPDATE home_alerts SET detail = ? WHERE id = ?",
                            (json.dumps(detail, sort_keys=True), existing["id"]),
                        )
                        await self._publish_in_transaction(
                            "alert.updated",
                            _delivery_alert_payload(
                                existing["id"], title, summary, method,
                                existing["created_at"], existing["read_at"],
                            ),
                            method,
                        )
                else:
                    await self._raise_delivery_alert(method, title, summary, detail, now_iso)
        except Exception:
            self._deferred.clear()
            logger.exception("Could not record a delivery problem for %s", method)
            return
        await self._publish_deferred()

    async def _raise_delivery_alert(
        self, method: str, title: str, summary: str, detail: dict[str, Any], now_iso: str
    ) -> None:
        """Insert a method's delivery problem alert and its event. The caller
        holds the write transaction."""
        cursor = await self._db.execute(
            """INSERT INTO home_alerts
               (alert_type, severity, title, detail, issue_key,
                device_count, risk_description, remediation, created_at)
               VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)""",
            (
                AlertType.SYSTEM_DELIVERY_FAILED.value,
                Severity.MEDIUM.value,
                title,
                json.dumps(detail, sort_keys=True),
                _delivery_issue_key(method),
                DELIVERY_RISK,
                DELIVERY_REMEDIATION,
                now_iso,
            ),
        )
        alert_id = cursor.lastrowid
        if alert_id is None:
            raise RuntimeError("Delivery alert insert did not return an id")
        await self._publish_in_transaction(
            "alert.new",
            _delivery_alert_payload(alert_id, title, summary, method, now_iso, None),
            method,
        )

    async def _publish_in_transaction(
        self, event_type: str, payload: AlertPayload, method: str
    ) -> None:
        """Write the event in the caller's transaction; it is announced when
        that transaction commits. A bus without transactions (a test's
        recording fake) gets the event after the commit (``_publish_deferred``)."""
        open_transaction = getattr(self._bus, "transaction", None)
        if open_transaction is not None:
            async with open_transaction(self._db) as events:
                await events.publish(event_type, payload, source_id=f"delivery:{method}")
        elif self._bus is not None:
            self._deferred.append((event_type, payload, f"delivery:{method}"))

    async def _publish_deferred(self) -> None:
        deferred, self._deferred = self._deferred, []
        for event_type, payload, source_id in deferred:
            await self._bus.publish(event_type, payload, source_id=source_id)

    async def _report_due_problems(self) -> None:
        """Report drops and expiries whose report a restart interrupted."""
        try:
            async with self._transaction():
                due = await self._outbox.reports_due()
        except Exception as exc:
            logger.error("Could not read due delivery reports (error=%s)", type(exc).__name__)
            return
        await self._report_problems(due)

    async def _resolve_problem(self, method: str, *, after_failure: bool) -> None:
        """Resolve the method's delivery problem once the method has shown it
        works again.

        The evidence is stored per method, where retention cannot erase it:
        the method is not failing and has delivered since its last drop or
        expiry. A failing method's problem resolves on that first success
        (``after_failure``). A problem raised for drops or expiries while the
        method was otherwise working also waits ``problem_quiet_after`` with
        no new one, so the operator sees it. The check, the resolution, and its
        event are one transaction: a drop recorded in between keeps it open.
        """
        now = self._clock()
        now_iso = iso(now)
        try:
            async with self._transaction():
                existing = await self._open_delivery_alert(method)
                if existing is None:
                    return
                health = await self._outbox.health(method)
                if health.consecutive_failures or health.failing_since is not None:
                    return
                if not health.delivered_since_problem:
                    return
                if (
                    not after_failure
                    and health.last_problem_at is not None
                    and now - parse_iso(health.last_problem_at) < self._problem_quiet_after
                ):
                    return
                detail = _load_detail(existing["detail"])
                detail["resolved_at"] = now_iso
                await self._db.execute(
                    """UPDATE home_alerts
                       SET detail = ?, read_at = COALESCE(read_at, ?), actioned_at = ?,
                           action_note = 'Delivery recovered'
                       WHERE id = ?""",
                    (json.dumps(detail, sort_keys=True), now_iso, now_iso, existing["id"]),
                )
                await self._publish_in_transaction(
                    "alert.updated",
                    {
                        **_delivery_alert_payload(
                            existing["id"], existing["title"],
                            _delivery_problem_summary(method_label(method), detail),
                            method, existing["created_at"], existing["read_at"] or now_iso,
                        ),
                        "actioned_at": now_iso,
                        "detail": {"resolved_at": now_iso},
                    },
                    method,
                )
        except Exception:
            self._deferred.clear()
            logger.exception("Could not resolve the delivery problem for %s", method)
            return
        await self._publish_deferred()

    async def _open_delivery_alert(self, method: str) -> aiosqlite.Row | None:
        cursor = await self._db.execute(
            """SELECT * FROM home_alerts
               WHERE issue_key = ? AND alert_type = ?
                 AND json_extract(detail, '$.resolved_at') IS NULL
               ORDER BY id DESC LIMIT 1""",
            (_delivery_issue_key(method), AlertType.SYSTEM_DELIVERY_FAILED.value),
        )
        return await cursor.fetchone()


@dataclass(frozen=True, eq=False)
class Claim:
    """A row claimed for one send, with its event and the type it goes as."""

    row: Delivery
    event_type: str
    payload: AlertPayload


def _severity_value(payload: AlertPayload) -> str | None:
    try:
        return Severity(payload["severity"]).value
    except (KeyError, ValueError, TypeError):
        return None


# Delivered more than this long after its first event was raised, a send says so.
LATE_DELIVERY_SECONDS = 60

DELIVERY_RISK = (
    "SquirrelOps could not deliver alerts to one of your alert methods. Alerts are "
    "kept and retried for 24 hours, then dropped. Anyone who can make the endpoint "
    "fail could otherwise hide an alert from you."
)
DELIVERY_REMEDIATION = (
    "Check that the endpoint is reachable and its URL, token, or webhook is still "
    "valid in Settings > Alert Methods. Alerts raised meanwhile are listed in the "
    "app, which always receives them."
)


def _delivery_issue_key(method: str) -> str:
    return f"delivery:{method}"


def _delivery_problem_summary(label: str, detail: dict[str, Any]) -> str:
    parts = [f"{detail.get('pending', 0)} queued"]
    if detail.get("expired_24h"):
        parts.append(f"{detail['expired_24h']} expired in the last 24 hours")
    if detail.get("dropped_24h"):
        parts.append(f"{detail['dropped_24h']} dropped in the last 24 hours")
    failing_since = detail.get("failing_since")
    lead = f"{label} failing since {failing_since}" if failing_since else f"{label} delivery"
    return f"{lead}: " + ", ".join(parts)


def _delivery_alert_payload(
    alert_id: int,
    title: str,
    summary: str,
    method: str,
    created_at: str,
    read_at: str | None,
) -> AlertPayload:
    return {
        "id": alert_id,
        "alert_type": AlertType.SYSTEM_DELIVERY_FAILED.value,
        "severity": Severity.MEDIUM.value,
        "title": title,
        "source_ip": None,
        "created_at": created_at,
        "incident_id": None,
        "read_at": read_at,
        "actioned_at": None,
        "summary": summary,
        "issue_key": _delivery_issue_key(method),
        "alert_count": None,
        "device_count": 0,
        # The dispatcher never queues this alert for the method it is about.
        "delivery_method": method,
    }


def _load_detail(raw: object) -> dict[str, Any]:
    try:
        decoded = json.loads(raw) if isinstance(raw, str) else None
    except (json.JSONDecodeError, TypeError, ValueError):
        decoded = None
    return decoded if isinstance(decoded, dict) else {}


def build_methods_from_config(
    config: dict[str, Any],
    *,
    sensor_id: str | None = None,
    sensor_version: str | None = None,
) -> list[dict[str, Any]]:
    """Build alert delivery methods from the live sensor config."""
    methods: list[dict[str, Any]] = [
        {"name": "log", "handler": create_log_handler(), "min_severity": "low"},
    ]
    alert_methods = config.get("alert_methods", {})
    if not isinstance(alert_methods, dict):
        return methods

    slack_cfg = alert_methods.get("slack", {})
    if isinstance(slack_cfg, dict) and slack_cfg.get("enabled"):
        webhook_url = str(slack_cfg.get("webhook_url", "")).strip()
        if webhook_url:
            methods.append({
                "name": "slack",
                "handler": create_slack_handler(
                    webhook_url,
                    include_device_info=bool(slack_cfg.get("include_device_info", False)),
                ),
                "digest_handler": create_slack_digest_handler(
                    webhook_url,
                    include_device_info=bool(slack_cfg.get("include_device_info", False)),
                ),
                "min_severity": slack_cfg.get("min_severity", "low"),
            })
        else:
            _warn_unconfigured("slack", "Slack alert method enabled without a webhook_url")

    # push.enabled belongs to the Mac. Only separately confirmed phone
    # recipients can create sensor-side mobile deliveries.

    # The response contract: one documented JSON event per alert, for the
    # operator's own automation (router block, HA automation, SIEM).
    webhook_cfg = alert_methods.get("webhook", {})
    if isinstance(webhook_cfg, dict) and webhook_cfg.get("enabled"):
        webhook_url = str(webhook_cfg.get("webhook_url", "")).strip()
        if _is_http_url(webhook_url):
            methods.append({
                "name": "webhook",
                "handler": create_webhook_handler(
                    webhook_url,
                    signing_secret=str(webhook_cfg.get("signing_secret", "") or ""),
                    # Device identifiers are the point of this method: a MAC is
                    # what a controller blocks on. Still operator-controlled.
                    include_device_info=bool(webhook_cfg.get("include_device_info", True)),
                    sensor_id=sensor_id,
                    sensor_version=sensor_version,
                ),
                "min_severity": webhook_cfg.get("min_severity", "low"),
            })
        else:
            _warn_unconfigured(
                "webhook", "Webhook alert method enabled without an http(s) webhook_url"
            )

    ha_method = alert_methods.get("home_assistant", {})
    ha_cfg = config.get("home_assistant", {})
    if isinstance(ha_method, dict) and ha_method.get("enabled"):
        ha_url = str(ha_cfg.get("url", "")).strip() if isinstance(ha_cfg, dict) else ""
        ha_token = str(ha_cfg.get("token", "")) if isinstance(ha_cfg, dict) else ""
        if isinstance(ha_cfg, dict) and ha_cfg.get("enabled") and ha_url and ha_token:
            methods.append({
                "name": "home_assistant",
                "handler": create_home_assistant_event_handler(
                    ha_url,
                    ha_token,
                    include_device_info=bool(ha_method.get("include_device_info", True)),
                    sensor_id=sensor_id,
                    sensor_version=sensor_version,
                ),
                "min_severity": ha_method.get("min_severity", "low"),
            })
        else:
            _warn_unconfigured(
                "home_assistant",
                "Home Assistant alert method enabled without a configured, enabled "
                "Home Assistant integration",
            )

    return methods


def configured_method_names(config: dict[str, Any]) -> list[str]:
    """Names of the delivery methods the live config enables, log included."""
    return [method["name"] for method in build_methods_from_config(config)]


# Config key in ``alert_methods`` to delivery method name.
_METHOD_KEYS = (("slack", "slack"), ("push", "apns"), ("webhook", "webhook"),
                ("home_assistant", "home_assistant"))


def configured_min_severities(config: dict[str, Any]) -> dict[str, str]:
    """Each delivery method's minimum severity as the config sets it.

    Read from every method section, whether or not the method can send, as
    ``build_methods_from_config`` reads it (``low`` when unset). Schema
    migrations take it as the best evidence of which events a method
    queued before the upgrade.
    """
    minimums = {"log": "low"}
    alert_methods = config.get("alert_methods", {})
    if not isinstance(alert_methods, dict):
        return minimums
    for key, name in _METHOD_KEYS:
        if key == "push":
            section = alert_methods.get("push", alert_methods.get("apns", {}))
        else:
            section = alert_methods.get(key, {})
        if isinstance(section, dict):
            minimums[name] = str(section.get("min_severity", "low"))
    return minimums


def unconfigured_method_names(config: dict[str, Any]) -> list[str]:
    """Methods the config turns on that lack a setting they need to send.

    Push is a Mac preference. A legacy self-test request remains explicitly
    unconfigured even if an older configuration included relay credentials.
    """
    alert_methods = config.get("alert_methods", {})
    if not isinstance(alert_methods, dict):
        return []
    enabled = []
    for key, name in _METHOD_KEYS:
        section = alert_methods.get(key)
        if key == "push" and section is None:
            section = alert_methods.get("apns")
        if isinstance(section, dict) and section.get("enabled"):
            enabled.append(name)
    built = set(configured_method_names(config))
    return [name for name in enabled if name not in built]


# The method list is rebuilt for every enqueue, drain, and send. Say what is
# wrong with a method once an hour, not on every rebuild.
_UNCONFIGURED_WARNING_INTERVAL = 3600.0
_unconfigured_warned: dict[str, float] = {}


def _warn_unconfigured(method: str, message: str) -> None:
    now = time()
    if now - _unconfigured_warned.get(method, float("-inf")) < _UNCONFIGURED_WARNING_INTERVAL:
        return
    _unconfigured_warned[method] = now
    logger.warning("%s; it is not a delivery method until that is set", message)


def _is_http_url(value: str) -> bool:
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)


class ConfigurableAlertDispatcher(AlertDispatcher):
    """Alert dispatcher that resolves delivery methods from live config."""

    def __init__(
        self,
        config: dict[str, Any],
        *,
        db: aiosqlite.Connection,
        sensor_id: str | None = None,
        sensor_version: str | None = None,
        phone_methods: Callable[[], list[dict[str, Any]]] = list,
        **kwargs: Any,
    ) -> None:
        self._config = config
        self._sensor_id = sensor_id
        self._sensor_version = sensor_version
        super().__init__(
            db=db,
            methods_provider=lambda: build_methods_from_config(
                self._config,
                sensor_id=self._sensor_id,
                sensor_version=self._sensor_version,
            ) + phone_methods(),
            unconfigured_provider=lambda: unconfigured_method_names(self._config),
            **kwargs,
        )


# -- Response contract ------------------------------------------------
#
# The outbound event an operator automates against. Its shape is the
# contract: fields are added only with a schema bump, and nothing internal
# (event sequence numbers, read markers, detail blobs) ever rides along.

RESPONSE_EVENT_SCHEMA = "squirrelops.alert/1"

_TITLE_LIMIT = 256
_SUMMARY_LIMIT = 512
_NAME_LIMIT = 128


def _bounded_str(value: Any, limit: int) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return value[:limit]


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def format_response_event(
    alert_payload: AlertPayload,
    *,
    include_device_info: bool,
    sensor_id: str | None = None,
    sensor_version: str | None = None,
) -> dict[str, Any]:
    """Render an alert as the documented ``squirrelops.alert/1`` event."""
    source: dict[str, Any] = {"ip": _bounded_str(alert_payload.get("source_ip"), 64)}
    if include_device_info:
        mac = _bounded_str(alert_payload.get("source_mac"), 32)
        if mac:
            source["mac"] = mac
        device_id = _int_or_none(alert_payload.get("device_id"))
        if device_id is not None:
            source["device_id"] = device_id

    decoy: dict[str, Any] | None = None
    decoy_id = _int_or_none(alert_payload.get("decoy_id"))
    decoy_name = _bounded_str(alert_payload.get("decoy_name"), _NAME_LIMIT)
    dest_port = _int_or_none(alert_payload.get("dest_port"))
    if decoy_id is not None or decoy_name or dest_port is not None:
        decoy = {
            "id": decoy_id,
            "name": decoy_name,
            "port": dest_port,
            "protocol": _bounded_str(alert_payload.get("protocol"), 16),
        }

    campaign: dict[str, Any] | None = None
    intent = _bounded_str(alert_payload.get("intruder_intent"), 32)
    stage = _int_or_none(alert_payload.get("narrative_stage"))
    if intent or stage is not None:
        campaign = {
            "intent": intent,
            "stage": stage,
            "stage_label": _STAGE_LABELS.get(stage) if stage is not None else None,
        }

    event_type = alert_payload.get("event_type")
    event: dict[str, Any] = {
        "schema": RESPONSE_EVENT_SCHEMA,
        "event": (
            event_type
            if event_type in ("alert.new", "alert.updated", TEST_EVENT_TYPE)
            else "alert.new"
        ),
        "sent_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sensor": {"id": sensor_id, "version": sensor_version},
        "alert": {
            "id": _int_or_none(alert_payload.get("id")),
            "type": _bounded_str(alert_payload.get("alert_type"), 64),
            "severity": _bounded_str(alert_payload.get("severity"), 16),
            "title": _bounded_str(
                _outbound_title(alert_payload, include_device_info), _TITLE_LIMIT
            ),
            "summary": _bounded_str(
                _outbound_detail(alert_payload, include_device_info), _SUMMARY_LIMIT
            ),
            "created_at": _bounded_str(alert_payload.get("created_at"), 64),
        },
        "source": source,
        "decoy": decoy,
        "campaign": campaign,
    }
    # Present only on a late send: a retry, or a send held by an outage or
    # the update cooldown. ``sent_at`` stays the real send time.
    delivery = _delivery_info(alert_payload)
    if delivery is not None:
        event["delivery"] = delivery
    return event


def _delivery_info(alert_payload: AlertPayload) -> dict[str, int] | None:
    raw = alert_payload.get("delivery")
    if not isinstance(raw, dict):
        return None
    attempt = _int_or_none(raw.get("attempt"))
    delayed = _int_or_none(raw.get("delayed_seconds"))
    if attempt is None or delayed is None or attempt < 1 or delayed < 0:
        return None
    return {"attempt": attempt, "delayed_seconds": delayed}


def encode_response_event(event: dict[str, Any]) -> bytes:
    """Canonical bytes: compact, sorted keys, so a receiver can re-sign them."""
    return json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sign_response_event(body: bytes, *, secret: str, timestamp: int) -> str:
    """``t=<unix>,v1=<hex HMAC-SHA256(secret, "<unix>." + body)>``.

    The timestamp is inside the signed material so a captured event cannot
    be replayed later without the receiver noticing the age.
    """
    digest = hmac.new(
        secret.encode("utf-8"),
        f"{timestamp}.".encode() + body,
        hashlib.sha256,
    ).hexdigest()
    return f"t={timestamp},v1={digest}"


def create_webhook_handler(
    webhook_url: str,
    *,
    signing_secret: str = "",
    include_device_info: bool = True,
    sensor_id: str | None = None,
    sensor_version: str | None = None,
    session_factory: Callable | None = None,
    clock: Callable[[], float] = time,
) -> AlertHandler:
    """POST the response event to the operator's own endpoint."""

    async def _handler(alert_payload: AlertPayload) -> None:
        event = format_response_event(
            alert_payload,
            include_device_info=include_device_info,
            sensor_id=sensor_id,
            sensor_version=sensor_version,
        )
        body = encode_response_event(event)
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"squirrelops-home-sensor/{sensor_version or 'unknown'}",
            "X-SquirrelOps-Schema": RESPONSE_EVENT_SCHEMA,
            "X-SquirrelOps-Event": event["event"],
        }
        if signing_secret:
            headers["X-SquirrelOps-Signature"] = sign_response_event(
                body, secret=signing_secret, timestamp=int(clock())
            )

        await _post_alert(
            webhook_url,
            label="Webhook",
            session_factory=session_factory,
            data=body,
            headers=headers,
        )

    return _handler


def create_home_assistant_event_handler(
    ha_url: str,
    ha_token: str,
    *,
    include_device_info: bool = True,
    sensor_id: str | None = None,
    sensor_version: str | None = None,
    client_factory: Callable | None = None,
) -> AlertHandler:
    """Fire the same response event as a ``squirrelops_alert`` HA event."""

    async def _handler(alert_payload: AlertPayload) -> None:
        event = format_response_event(
            alert_payload,
            include_device_info=include_device_info,
            sensor_id=sensor_id,
            sensor_version=sensor_version,
        )
        if client_factory is not None:
            client = client_factory()
        else:
            from squirrelops_home_sensor.integrations.home_assistant import HomeAssistantClient

            client = HomeAssistantClient(ha_url, ha_token)
        try:
            delivered = await client.fire_event(HOME_ASSISTANT_EVENT_TYPE, event)
        except Exception as exc:
            raise AlertDeliveryError(
                f"Home Assistant event request failed ({type(exc).__name__})"
            ) from None
        if not delivered:
            raise AlertDeliveryError("Home Assistant did not accept the event")

    return _handler


HOME_ASSISTANT_EVENT_TYPE = "squirrelops_alert"


# -- Slack payload formatter -----------------------------------------

_STAGE_LABELS = {
    0: "discovery",
    1: "browsing",
    2: "credential access",
    3: "agent tool use",
    4: "write activity",
}


def _outbound_title(alert_payload: AlertPayload, include_device_info: bool) -> str:
    """The title as a method may receive it.

    With device identifiers off no MAC address leaves, whichever producer
    put one in the title (#113). IP addresses stay: the source IP is a
    documented field of every channel that has one.
    """
    title = alert_payload.get("title")
    if not isinstance(title, str):
        return ""
    return title if include_device_info else hide_macs(title)


def _outbound_detail(alert_payload: AlertPayload, include_device_info: bool) -> str:
    """The one line an outbound channel shows under the title.

    Producers that carry structured detail send a ``summary`` string
    alongside it. The dict is for the row and the app; rendered here it would
    reach an operator as a Python repr, so it is never used as text.

    With device identifiers off the line carries no MAC and no IP address,
    whatever the producer wrote (#113).
    """
    summary = alert_payload.get("summary")
    if isinstance(summary, str) and summary:
        text = summary[:512]
    else:
        detail = alert_payload.get("detail")
        text = detail[:512] if isinstance(detail, str) else ""
    return text if include_device_info else hide_addresses(text)


def format_slack_payload(
    alert_payload: AlertPayload,
    *,
    include_device_info: bool = False,
) -> dict[str, Any]:
    """Build a Slack Block Kit message from an alert payload.

    Returns a dict suitable for POST-ing to a Slack webhook URL.
    """
    severity_str = alert_payload["severity"]
    severity = Severity(severity_str)
    emoji = severity_emoji(severity)
    title = _outbound_title(alert_payload, include_device_info)
    detail = _outbound_detail(alert_payload, include_device_info)
    source_ip = alert_payload.get("source_ip")
    created_at = alert_payload.get("created_at", "")
    alert_type = alert_payload.get("alert_type", "")

    # Fallback plain text (Slack API requirement)
    text = f"{emoji} [{severity_str.upper()}] {title}"

    # Rich blocks
    blocks: list[dict[str, Any]] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{emoji} {title}",
            },
        },
        {
            "type": "section",
            "fields": [
                {
                    "type": "mrkdwn",
                    "text": f"*Severity:* {emoji} {severity_str.upper()}",
                },
                {
                    "type": "mrkdwn",
                    "text": f"*Type:* `{alert_type}`",
                },
            ],
        },
    ]

    # Source IP field (if present)
    if source_ip:
        blocks.append(
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Source IP:* `{source_ip}`",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Time:* {created_at}",
                    },
                ],
            }
        )
    else:
        blocks.append(
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*Time:* {created_at}",
                    },
                ],
            }
        )

    # Detail
    if detail:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"_{detail}_",
                },
            }
        )

    # Campaign context from the deep decoys, when the producer supplied it.
    intent = alert_payload.get("intruder_intent")
    stage = alert_payload.get("narrative_stage")
    context_fields: list[dict[str, Any]] = []
    if isinstance(intent, str) and intent:
        context_fields.append(
            {"type": "mrkdwn", "text": f"*Intent:* {intent.replace('_', ' ')[:32]}"}
        )
    if isinstance(stage, int) and not isinstance(stage, bool) and stage in _STAGE_LABELS:
        context_fields.append({"type": "mrkdwn", "text": f"*Stage:* {_STAGE_LABELS[stage]}"})
    if context_fields:
        blocks.append({"type": "section", "fields": context_fields})

    delivery = _delivery_info(alert_payload)
    if delivery is not None:
        minutes = delivery["delayed_seconds"] // 60
        when = f"{minutes} min after the alert" if minutes else "after a retry"
        blocks.append({
            "type": "context",
            "elements": [{
                "type": "mrkdwn",
                "text": f"Delivered late: attempt {delivery['attempt']}, {when}",
            }],
        })

    # Device identifiers (only if opted in)
    if include_device_info:
        device_fields: list[dict[str, Any]] = []
        source_mac = alert_payload.get("source_mac")
        device_id = alert_payload.get("device_id")
        if source_mac:
            device_fields.append({"type": "mrkdwn", "text": f"*MAC:* `{source_mac}`"})
        if device_id:
            device_fields.append({"type": "mrkdwn", "text": f"*Device ID:* {device_id}"})
        if device_fields:
            blocks.append({"type": "section", "fields": device_fields})

    return {"text": text, "blocks": blocks}


# -- Built-in handler factories --------------------------------------

def create_slack_handler(
    webhook_url: str,
    *,
    include_device_info: bool = False,
    session_factory: Callable | None = None,
) -> AlertHandler:
    """Create an async handler that POSTs formatted alerts to a Slack
    webhook URL.

    Parameters
    ----------
    webhook_url:
        Full Slack incoming webhook URL.
    session_factory:
        Optional callable that returns an async HTTP session (for testing).
        Defaults to creating an ``aiohttp.ClientSession``.
    """

    async def _handler(alert_payload: AlertPayload) -> None:
        slack_msg = format_slack_payload(alert_payload, include_device_info=include_device_info)
        await _post_slack(webhook_url, slack_msg, session_factory)

    return _handler


def create_slack_digest_handler(
    webhook_url: str,
    *,
    include_device_info: bool = False,
    session_factory: Callable | None = None,
) -> Callable[[list[AlertPayload]], Awaitable[None]]:
    """One Slack message for a backlog of alerts held during an outage."""

    async def _handler(alert_payloads: list[AlertPayload]) -> None:
        await _post_slack(
            webhook_url,
            format_slack_digest(alert_payloads, include_device_info=include_device_info),
            session_factory,
        )

    return _handler


_DIGEST_LINES = 20


def format_slack_digest(
    alert_payloads: list[AlertPayload],
    *,
    include_device_info: bool = False,
) -> dict[str, Any]:
    """List held alerts by severity and title. No detail, and no MAC unless opted in."""
    count = len(alert_payloads)
    text = f"{count} SquirrelOps alerts were held while Slack was unreachable"
    lines = []
    for payload in alert_payloads[:_DIGEST_LINES]:
        try:
            emoji = severity_emoji(Severity(payload.get("severity", "low")))
        except ValueError:
            emoji = ""
        title = _bounded_str(_outbound_title(payload, include_device_info), _TITLE_LIMIT) or "Alert"
        created = _bounded_str(payload.get("created_at"), 64) or ""
        lines.append(f"{emoji} *{title}* {created}".strip())
    if count > _DIGEST_LINES:
        lines.append(f"...and {count - _DIGEST_LINES} more. Open SquirrelOps to see them all.")
    return {
        "text": text,
        "blocks": [
            {"type": "header", "text": {"type": "plain_text", "text": text[:150]}},
            {"type": "section", "text": {"type": "mrkdwn", "text": "\n".join(lines)}},
        ],
    }


async def _post_slack(
    webhook_url: str,
    message: dict[str, Any],
    session_factory: Callable | None,
) -> None:
    await _post_alert(
        webhook_url, label="Slack webhook", session_factory=session_factory, json=message
    )


async def _post_alert(
    url: str,
    *,
    label: str,
    session_factory: Callable | None,
    ok_statuses: range = range(200, 300),
    **request: Any,
) -> None:
    """POST one alert to the configured URL and nowhere else (#114).

    Redirects are never followed: a 307 or 308 would re-send the body, with
    any signature, device identifiers, or device token, to the ``Location``
    host, and a 301 to 303 turns the send into a GET elsewhere. Any 3xx is a
    delivery failure, ``RedirectRefusedError``, retried under the method's
    backoff. Nothing from the response, ``Location`` included, is recorded,
    and client exceptions are replaced because they embed the request URL,
    which may carry a token.
    """
    if session_factory is not None:
        session = session_factory()
    else:
        import aiohttp

        session = aiohttp.ClientSession()
        request["timeout"] = aiohttp.ClientTimeout(total=10)
    try:
        async with session:
            resp = await session.post(url, allow_redirects=False, **request)
            status = int(getattr(resp, "status", 0))
            if 300 <= status < 400:
                raise RedirectRefusedError(
                    f"{label} answered with a redirect (HTTP {status}); "
                    "redirects are not followed"
                )
            if status not in ok_statuses:
                raise AlertDeliveryError(f"{label} returned HTTP {status}")
    except AlertDeliveryError:
        raise
    except Exception as exc:
        raise AlertDeliveryError(f"{label} request failed ({type(exc).__name__})") from None


def create_log_handler(
    logger_name: str = "squirrelops.alerts",
) -> AlertHandler:
    """Create an async handler that writes structured JSON to a Python logger.

    Every alert is logged at INFO level as a single JSON line containing
    the full alert payload.
    """
    log = logging.getLogger(logger_name)

    async def _handler(alert_payload: AlertPayload) -> None:
        log.info(json.dumps(alert_payload, default=str))

    return _handler


def create_apns_handler(
    relay_url: str,
    *,
    relay_token: str = "",
    device_token: str = "",
    session_factory: Callable | None = None,
) -> AlertHandler:
    """Create an async handler that sends push notifications via the APNs relay.

    Parameters
    ----------
    relay_url:
        Full URL of the APNs relay endpoint (e.g. a Vercel Edge Function).
    relay_token:
        Optional bearer token for authenticating with the relay.
    device_token:
        APNs device token for the target device. Without it, or without a
        relay URL, every send fails with ``DeliveryNotConfiguredError``: returning
        normally would record a delivery that never happened.
    session_factory:
        Optional callable that returns an async HTTP session (for testing).
        Defaults to creating an ``aiohttp.ClientSession``.
    """

    async def _handler(alert_payload: AlertPayload) -> None:
        if not relay_url or not device_token:
            raise DeliveryNotConfiguredError("Push relay URL or device token is not configured")

        # Push has no Include Device Identifiers setting and never carries
        # them: the text goes through a relay and Apple (#113).
        push_body = {
            "device_token": device_token,
            "title": _outbound_title(alert_payload, False) or "SquirrelOps Alert",
            "body": _outbound_detail(alert_payload, False),
            "category": alert_payload.get("alert_type", "ALERT"),
            "severity": alert_payload.get("severity", "low"),
        }

        headers: dict[str, str] = {"Content-Type": "application/json"}
        if relay_token:
            headers["Authorization"] = f"Bearer {relay_token}"

        # Raise on failure so the push is retried.
        await _post_alert(
            relay_url,
            label="APNs relay",
            session_factory=session_factory,
            ok_statuses=range(200, 201),
            json=push_body,
            headers=headers,
        )

    return _handler


def create_apns_stub_handler() -> AlertHandler:
    """Create a no-op APNs handler stub.

    This is a placeholder for future Apple Push Notification Service
    integration. It logs the alert at DEBUG level and returns.
    """

    async def _handler(alert_payload: AlertPayload) -> None:
        logger.debug(
            "APNs stub: would send push for alert_id=%s",
            alert_payload.get("alert_id"),
        )

    return _handler
