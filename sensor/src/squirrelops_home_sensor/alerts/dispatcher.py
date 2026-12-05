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
from datetime import UTC, datetime, timedelta
from time import time
from typing import Any, Protocol
from urllib.parse import urlsplit

import aiosqlite

from squirrelops_home_sensor.alerts.identifiers import hide_addresses, hide_macs
from squirrelops_home_sensor.alerts.outbox import (
    DELIVERY_MAX_AGE,
    FAILING_ALERT_AFTER,
    FINISHED_RETENTION,
    MAX_PENDING_PER_METHOD,
    PROBLEM_QUIET_AFTER,
    SLACK_DIGEST_THRESHOLD,
    UNQUEUED_METHODS,
    DeliveryOutbox,
    DueDelivery,
    MethodHealth,
    iso,
    method_label,
    parse_iso,
)
from squirrelops_home_sensor.alerts.types import AlertType, Severity, severity_emoji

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


# -- Alert Dispatcher ------------------------------------------------

class AlertDispatcher:
    """Queues alerts per delivery method and delivers them at least once.

    ``alert.new`` and ``alert.updated`` events are enqueued in
    ``alert_deliveries`` for every method whose minimum severity they meet;
    one worker loop drains each method's due rows, oldest first. A failed
    send backs off the method (30 s doubling to 900 s), not the row. Rows
    older than ``max_age`` expire and overflow beyond
    ``max_pending_per_method`` drops the oldest of the lowest severity; both,
    and a method failing for ``failing_alert_after``, raise a
    ``system.delivery_failed`` alert that is never queued for the method it
    is about. The ``log`` method is synchronous and never queued.

    An update is queued only when its severity or title differs from what the
    method last delivered for that alert, and at most once per
    ``renotify_cooldown`` after the last delivered update; a held update is
    sent when the cooldown ends.

    A send acknowledges only the event it rendered. A change that arrives
    while it is in flight stays owed and is queued as an update. The method's
    configuration is read again before every send, so turning a method off,
    repointing it, or changing what it includes applies to the next row.

    An event that fails to enqueue is retried on every delivery pass, and the
    watermark never passes it, so a restart replays it. A delivery problem
    raised for drops or expiries resolves once the method has delivered since
    and ``problem_quiet_after`` has passed with none.

    Parameters
    ----------
    methods:
        Method config dicts with ``name``, ``handler``, ``min_severity`` and
        optional ``digest_handler``. Ignored when ``methods_provider`` is set.
    db:
        Open aiosqlite connection with schema V20+.
    methods_provider:
        Returns the current method dicts; called on every enqueue, drain, and
        send so configuration changes apply without a restart.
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
        self._fallback_lock = asyncio.Lock()
        self._method_locks: dict[str, asyncio.Lock] = {}
        self._wake = asyncio.Event()
        self._replayed_through = 0
        self._watermark = 0
        # Alert events above the watermark that are queued, and those whose
        # enqueue failed (with when it first failed). Both stay small: the
        # watermark advances over every contiguous queued event.
        self._queued: set[int] = set()
        self._unqueued: dict[int, datetime] = {}
        # Rows being sent now, by row id, to their alert id and the event
        # sequence sent; and those whose alert was dismissed or resolved
        # (by a later event) while they were in flight.
        self._in_flight: dict[int, tuple[int, int]] = {}
        self._closed_in_flight: set[int] = set()
        self._task: asyncio.Task[None] | None = None
        self._last_housekeeping: datetime | None = None

    # -- Wiring ------------------------------------------------------------

    def subscribe_to(self, event_bus: EventBusProtocol) -> None:
        """Subscribe to new alerts and to changes to open ones."""
        self._bus = event_bus
        event_bus.subscribe(["alert.new", "alert.updated"], self._on_alert_event)

    async def start(self) -> None:
        """Enqueue alert events the last run did not, then start delivering.

        Every alert event at or below the watermark is queued. An event
        published before a crash but never enqueued, or one whose enqueue
        failed, is after it, so it is enqueued now; one that was queued after
        it is skipped per method, so nothing is sent twice. Live events at or
        below the replayed sequence are skipped: they are in the replay.
        """
        async with self._serialized():
            watermark = await self._outbox.watermark()
            events = await self._outbox.alert_events_after(watermark)
        self._watermark = watermark
        self._replayed_through = events[-1][0] if events else watermark
        for seq, event_type, payload in events:
            await self._enqueue_or_hold(seq, event_type, payload)
        if events:
            logger.info("Re-read %d alert events after restart", len(events))
        if self._task is None:
            self._task = asyncio.create_task(self._run(), name="alert-delivery")

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is None:
            return
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    def _methods(self) -> list[MethodConfig]:
        raw = self._methods_provider() if self._methods_provider else self._static_methods
        return [MethodConfig(method) for method in raw]

    def _current_method(self, name: str) -> MethodConfig | None:
        """The method as configured right now, or ``None`` if it is off."""
        return next((m for m in self._methods() if m.name == name), None)

    def _unconfigured(self) -> list[str]:
        return list(self._unconfigured_provider()) if self._unconfigured_provider else []

    @contextlib.asynccontextmanager
    async def _serialized(self):
        """Hold the event bus's ordering lock, as Clear History does.

        A clear cannot then delete an alert between the existence check and
        the queue insert. Never publish while holding it.
        """
        serialized = getattr(self._bus, "serialized", None)
        if serialized is not None:
            async with serialized():
                yield
        else:
            async with self._fallback_lock:
                yield

    # -- Enqueue -----------------------------------------------------------

    async def _on_alert_event(self, event: dict[str, Any]) -> None:
        """Event bus callback for ``alert.new`` and ``alert.updated``."""
        if not isinstance(event, dict):
            return
        seq = event.get("seq")
        event_type = event.get("event_type")
        payload = event.get("payload")
        if (
            event_type not in ("alert.new", "alert.updated")
            or not isinstance(payload, dict)
            or not isinstance(seq, int)
            or isinstance(seq, bool)
            or seq <= 0
        ):
            logger.warning("Alert dispatcher ignored a malformed %s event", event_type)
            return
        if seq <= self._replayed_through or seq <= self._watermark or seq in self._queued:
            # Already queued: by the replay, or by a retry pass that reached
            # it before this callback ran.
            return
        await self._enqueue_or_hold(seq, event_type, payload)

    async def _enqueue_or_hold(
        self, seq: int, event_type: str, payload: AlertPayload, *, run_log: bool = True
    ) -> bool:
        """Enqueue, or keep the event for the next delivery pass to retry."""
        try:
            await self.enqueue(seq, event_type, payload, run_log=run_log)
        except Exception as exc:
            first = seq not in self._unqueued
            self._unqueued.setdefault(seq, self._clock())
            # Type only: a database error can quote the statement's values.
            logger.error(
                "Alert event %d could not be queued for delivery (error=%s); %s",
                seq,
                type(exc).__name__,
                "retrying on the next delivery pass" if first else "still retrying",
            )
            return False
        return True

    async def _retry_unqueued(self) -> None:
        """Enqueue alert events above the watermark that were not queued.

        That is an event whose enqueue failed, or one a later event overtook
        without its own callback ever queueing it. A held event is given up
        after the delivery age limit, when it would expire anyway.
        """
        async with self._serialized():
            watermark = await self._outbox.watermark()
            events = await self._outbox.alert_events_after(watermark)
        latest_queued = max(self._queued, default=0)
        for seq, event_type, payload in events:
            if seq in self._queued:
                continue
            if seq not in self._unqueued and seq > latest_queued:
                # Most likely its callback has not run yet.
                continue
            held_since = self._unqueued.get(seq)
            if held_since is not None and self._clock() - held_since >= self._max_age:
                logger.error(
                    "Alert event %d could not be queued for %s and is not delivered",
                    seq, self._max_age,
                )
                try:
                    await self._mark_queued_without_sending(seq)
                except Exception as exc:
                    logger.error(
                        "Alert event %d is still held (error=%s)", seq, type(exc).__name__
                    )
                    return
                continue
            # The log method already ran for an event that failed to queue.
            if not await self._enqueue_or_hold(
                seq, event_type, payload, run_log=held_since is None
            ):
                return
            logger.info("Alert event %d queued for delivery on retry", seq)

    async def _mark_queued_without_sending(self, seq: int) -> None:
        async with self._serialized():
            try:
                watermark = await self._advance_watermark(seq)
                await self._db.commit()
            except Exception:
                await self._db.rollback()
                raise
        self._note_queued(seq, watermark)

    async def _advance_watermark(self, seq: int) -> int:
        """Advance over every contiguous queued alert event, ``seq`` included.

        The caller holds the ordering lock and commits. The watermark never
        passes an alert event that is not queued yet.
        """
        current = await self._outbox.watermark()
        queued = self._queued | {seq}
        top = max(queued)
        if top <= current:
            return current
        new = current
        for event_seq, _, _ in await self._outbox.alert_events_after(current, through=top):
            if event_seq not in queued:
                break
            new = event_seq
        else:
            new = top
        await self._outbox.advance_watermark(new)
        return new

    def _note_queued(self, seq: int, watermark: int) -> None:
        """After a commit: remember ``seq`` and forget what the watermark covers."""
        self._watermark = max(self._watermark, watermark)
        self._queued.add(seq)
        self._unqueued.pop(seq, None)
        self._queued = {queued for queued in self._queued if queued > watermark}
        for held in [held for held in self._unqueued if held <= watermark]:
            del self._unqueued[held]

    async def enqueue(
        self, seq: int, event_type: str, payload: AlertPayload, *, run_log: bool = True
    ) -> None:
        """Queue one persisted alert event for every method that takes it.

        Idempotent per method: an event at or below what a method already has
        queued for the alert is skipped, so a replay or retry never resends
        and a late, older event never overwrites newer state.
        """
        try:
            severity = Severity(payload["severity"])
        except (KeyError, ValueError):
            logger.warning("Alert event %d has no valid severity; not delivered", seq)
            await self._mark_queued_without_sending(seq)
            return
        methods = self._methods()
        lifecycle = event_type == "alert.updated" and _is_lifecycle_update(payload)

        if not lifecycle and run_log:
            for method in methods:
                if method.name in UNQUEUED_METHODS and method.accepts(severity):
                    try:
                        await method.handler({**payload, "event_type": event_type})
                    except Exception as exc:
                        logger.error(
                            "Alert log method failed (error=%s)", type(exc).__name__
                        )

        alert_id = _int_or_none(payload.get("id"))
        title = str(payload.get("title", ""))
        dropped: list[str] = []
        async with self._serialized():
            try:
                if alert_id is not None and await self._outbox.alert_exists(alert_id):
                    if lifecycle:
                        await self._outbox.forget_notified(alert_id, seq)
                        # A send of an earlier event of this alert in flight
                        # belongs to the episode that just closed.
                        self._closed_in_flight.update(
                            delivery_id
                            for delivery_id, (flight_alert, flight_seq)
                            in self._in_flight.items()
                            if flight_alert == alert_id and flight_seq < seq
                        )
                    else:
                        now = self._clock()
                        for method in methods:
                            if method.name in UNQUEUED_METHODS:
                                continue
                            if payload.get("delivery_method") == method.name:
                                continue
                            if await self._queue_for_method(
                                method, alert_id, event_type, seq, severity, title, now
                            ):
                                dropped.append(method.name)
                elif alert_id is None:
                    logger.warning("Alert event %d has no alert id; not delivered", seq)
                watermark = await self._advance_watermark(seq)
                await self._db.commit()
            except Exception:
                await self._db.rollback()
                raise
        self._note_queued(seq, watermark)

        for method_name in dropped:
            await self._report_delivery_problem(method_name)
        self._wake.set()

    async def _queue_for_method(
        self,
        method: MethodConfig,
        alert_id: int,
        event_type: str,
        seq: int,
        severity: Severity,
        title: str,
        now: datetime,
    ) -> bool:
        """Queue one event for one method. The caller holds the lock and commits.

        Returns True if the queue overflowed and dropped a row.
        """
        if not method.accepts(severity):
            return False
        if await self._outbox.queued_through(alert_id, method.name) >= seq:
            return False
        now_iso = iso(now)
        next_attempt = now
        if event_type == "alert.updated":
            last = await self._outbox.last_notified(alert_id, method.name)
            if last is not None and (last.severity, last.title) == (severity.value, title):
                await self._outbox.cancel_pending_update(alert_id, method.name, seq, now_iso)
                return False
            renotified = await self._outbox.last_renotified_at(alert_id, method.name)
            if renotified is not None:
                next_attempt = max(now, parse_iso(renotified) + self._renotify_cooldown)
        await self._outbox.upsert_pending(
            alert_id=alert_id,
            method=method.name,
            event_type=event_type,
            event_seq=seq,
            next_attempt_at=iso(next_attempt),
            now=now_iso,
        )
        return bool(await self._outbox.enforce_depth(method.name, self._max_pending, now_iso))

    # -- Send --------------------------------------------------------------

    async def drain_once(self) -> None:
        """Deliver everything due now, every method in parallel."""
        try:
            await self._retry_unqueued()
        except Exception as exc:
            logger.error("Could not retry unqueued alert events (error=%s)", type(exc).__name__)
        methods = [m for m in self._methods() if m.name not in UNQUEUED_METHODS]
        async with self._serialized():
            await self._outbox.cancel_methods_not_in(
                {m.name for m in methods}, iso(self._clock())
            )
            await self._db.commit()
        await asyncio.gather(*(self._drain_method(method) for method in methods))
        await self._housekeeping()

    async def _drain_method(self, method: MethodConfig) -> None:
        lock = self._method_locks.setdefault(method.name, asyncio.Lock())
        async with lock:
            try:
                await self._drain_method_locked(method)
                await self._resolve_settled_problem(method.name)
            except Exception:
                logger.exception("Alert delivery for method %s failed", method.name)

    async def _drain_method_locked(self, method: MethodConfig) -> None:
        now = self._clock()
        now_iso = iso(now)
        async with self._serialized():
            expired = await self._outbox.expire_old(
                method.name, iso(now - self._max_age), now_iso
            )
            health = await self._outbox.health(method.name)
            due = await self._outbox.due(method.name, now_iso)
            await self._db.commit()
        if expired:
            await self._report_delivery_problem(method.name)
        if health.retry_after is not None and parse_iso(health.retry_after) > now:
            await self._check_failing(method.name, health, now)
            return
        if not due:
            return

        rendered: list[tuple[DueDelivery, AlertPayload]] = []
        for delivery in due:
            payload = await self._render(delivery, now)
            if payload is None:
                async with self._serialized():
                    await self._outbox.mark_dropped(delivery.id, "EventMissing", now_iso)
                    await self._db.commit()
                await self._report_delivery_problem(method.name)
                continue
            rendered.append((delivery, payload))

        # Rendering awaited: read the configuration again before anything goes.
        current = await self._takes(method.name, rendered, now)
        if current is None or not rendered:
            return
        if current.digest_handler is not None and len(rendered) > self._digest_threshold:
            await self._send_digest(current, rendered, now)
            return

        for delivery, payload in rendered:
            # Each send awaits the endpoint, during which the operator can turn
            # the method off, repoint it, or change what it includes.
            current = await self._takes(method.name, [(delivery, payload)], now)
            if current is None:
                return
            if not current.accepts_payload(payload):
                continue
            if not await self._send(current, [(delivery, payload)], current.handler, payload, now):
                return

    async def _takes(
        self,
        name: str,
        rendered: list[tuple[DueDelivery, AlertPayload]],
        now: datetime,
    ) -> MethodConfig | None:
        """The method's current configuration, applied to rows about to go.

        A method turned off has its queue cancelled and ``None`` is returned.
        Rows below a raised minimum severity are cancelled and removed from
        ``rendered``. Neither is a delivery failure.
        """
        current = self._current_method(name)
        now_iso = iso(now)
        if current is None:
            async with self._serialized():
                await self._outbox.cancel_method(name, now_iso)
                await self._db.commit()
            logger.info("Alert method %s was turned off; its queue is cancelled", name)
            return None
        below = [delivery.id for delivery, payload in rendered
                 if not current.accepts_payload(payload)]
        if below:
            async with self._serialized():
                await self._outbox.cancel_rows(below, now_iso)
                await self._db.commit()
            rendered[:] = [(d, p) for d, p in rendered if d.id not in below]
        return current

    async def _send(
        self,
        method: MethodConfig,
        rows: list[tuple[DueDelivery, AlertPayload]],
        send: Callable[[Any], Awaitable[None]],
        argument: Any,
        now: datetime,
    ) -> bool:
        """Send once and record the outcome for every row it carries."""
        for delivery, _ in rows:
            self._in_flight[delivery.id] = (delivery.alert_id, delivery.event_seq)
        try:
            try:
                await send(argument)
            except Exception as exc:
                await self._record_failure(method.name, [d.id for d, _ in rows], exc, now)
                return False
            await self._record_success(method.name, rows, now)
            return True
        finally:
            for delivery, _ in rows:
                self._in_flight.pop(delivery.id, None)
                self._closed_in_flight.discard(delivery.id)

    async def _send_digest(
        self,
        method: MethodConfig,
        rendered: list[tuple[DueDelivery, AlertPayload]],
        now: datetime,
    ) -> None:
        """One message for a backlog instead of a burst after an outage."""
        digest_handler = method.digest_handler
        if digest_handler is None:
            raise RuntimeError(f"Method {method.name} has no digest handler")
        await self._send(
            method, rendered, digest_handler, [payload for _, payload in rendered], now
        )

    async def _render(self, delivery: DueDelivery, now: datetime) -> AlertPayload | None:
        async with self._serialized():
            payload = await self._outbox.event_payload(delivery.event_seq)
        if payload is None:
            return None
        payload = {**payload, "event_type": delivery.event_type}
        attempt = delivery.attempts + 1
        delayed = max(0, int((now - parse_iso(delivery.enqueued_at)).total_seconds()))
        if attempt > 1 or delayed >= LATE_DELIVERY_SECONDS:
            payload["delivery"] = {"attempt": attempt, "delayed_seconds": delayed}
        return payload

    async def _record_failure(
        self, method: str, delivery_ids: list[int], exc: Exception, now: datetime
    ) -> None:
        error = type(exc).__name__
        async with self._serialized():
            try:
                await self._outbox.mark_failed(delivery_ids, error, iso(now))
                health, delay = await self._outbox.record_failure(
                    method,
                    error,
                    now,
                    backoff_base=self._failure_backoff_base,
                    backoff_max=self._failure_backoff_max,
                )
                await self._db.commit()
            except Exception:
                await self._db.rollback()
                raise
        # Do not interpolate exception text or retain a traceback here.
        # HTTP client exceptions commonly embed credential-bearing URLs.
        logger.error(
            "Alert delivery failed for method %s (error=%s); %d queued, retrying after %.0fs",
            method,
            error,
            len(delivery_ids),
            delay,
        )
        await self._check_failing(method, health, now)

    async def _record_success(
        self,
        method: str,
        delivered: list[tuple[DueDelivery, AlertPayload]],
        now: datetime,
    ) -> None:
        now_iso = iso(now)
        dropped = False
        async with self._serialized():
            try:
                for delivery, payload in delivered:
                    closed = delivery.id in self._closed_in_flight
                    newer = await self._outbox.acknowledge(
                        delivery.id,
                        sent_seq=delivery.event_seq,
                        now=now_iso,
                        severity=None if closed else str(payload.get("severity", "")),
                        title=None if closed else str(payload.get("title", "")),
                    )
                    if newer is not None:
                        dropped |= await self._queue_owed_update(
                            method, delivery.alert_id, newer, now
                        )
                previous = await self._outbox.record_success(method, now_iso)
                await self._db.commit()
            except Exception:
                await self._db.rollback()
                raise
        if dropped:
            await self._report_delivery_problem(method)
        if previous.failing_since is not None:
            await self._resolve_delivery_problem(method)

    async def _queue_owed_update(
        self, method_name: str, alert_id: int, seq: int, now: datetime
    ) -> bool:
        """Queue the alert's newer state that arrived while a send was in flight.

        The receiver has the sent state, so the newer one goes as an update,
        under the same rules as any update: only if it differs from what was
        just delivered, and not within the update cooldown. The caller holds
        the lock and commits. Returns True if the queue overflowed.
        """
        method = self._current_method(method_name)
        payload = await self._outbox.event_payload(seq)
        if method is None or payload is None or _is_lifecycle_update(payload):
            return False
        try:
            severity = Severity(payload["severity"])
        except (KeyError, ValueError):
            return False
        return await self._queue_for_method(
            method, alert_id, "alert.updated", seq, severity,
            str(payload.get("title", "")), now,
        )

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
        async with self._serialized():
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
            async with self._serialized():
                previous = await self._outbox.record_success(method.name, now_iso)
                await self._db.commit()
            if previous.failing_since is not None:
                await self._resolve_delivery_problem(method.name)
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
            async with self._serialized():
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
        async with self._serialized():
            await self._outbox.prune_finished(iso(now - FINISHED_RETENTION))
            await self._db.commit()

    # -- Delivery problems -------------------------------------------------

    async def _check_failing(self, method: str, health: MethodHealth, now: datetime) -> None:
        if health.failing_since is None:
            return
        if now - parse_iso(health.failing_since) >= self._failing_alert_after:
            await self._report_delivery_problem(method)

    async def _report_delivery_problem(self, method: str) -> None:
        """Raise or refresh the one open ``system.delivery_failed`` for a method."""
        now = self._clock()
        now_iso = iso(now)
        label = method_label(method)
        pending_event: tuple[str, AlertPayload] | None = None
        async with self._serialized():
            try:
                counts = await self._outbox.counts(method, iso(now - DELIVERY_MAX_AGE))
                health = await self._outbox.health(method)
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
                if existing is not None:
                    old = _load_detail(existing["detail"])
                    if {k: old.get(k) for k in detail} == detail:
                        await self._db.commit()
                        return
                    await self._db.execute(
                        "UPDATE home_alerts SET detail = ? WHERE id = ?",
                        (json.dumps(detail, sort_keys=True), existing["id"]),
                    )
                    pending_event = (
                        "alert.updated",
                        _delivery_alert_payload(
                            existing["id"], title, summary, method,
                            existing["created_at"], existing["read_at"],
                        ),
                    )
                else:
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
                    pending_event = (
                        "alert.new",
                        _delivery_alert_payload(alert_id, title, summary, method, now_iso, None),
                    )
                await self._db.commit()
            except Exception:
                await self._db.rollback()
                logger.exception("Could not record a delivery problem for %s", method)
                return
        if pending_event is not None and self._bus is not None:
            event_type, payload = pending_event
            await self._bus.publish(event_type, payload, source_id=f"delivery:{method}")

    async def _resolve_delivery_problem(self, method: str) -> None:
        now_iso = iso(self._clock())
        pending_event: AlertPayload | None = None
        async with self._serialized():
            try:
                existing = await self._open_delivery_alert(method)
                if existing is None:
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
                await self._db.commit()
                pending_event = {
                    **_delivery_alert_payload(
                        existing["id"], existing["title"],
                        _delivery_problem_summary(method_label(method), detail),
                        method, existing["created_at"], existing["read_at"] or now_iso,
                    ),
                    "actioned_at": now_iso,
                    "detail": {"resolved_at": now_iso},
                }
            except Exception:
                await self._db.rollback()
                logger.exception("Could not resolve the delivery problem for %s", method)
                return
        if pending_event is not None and self._bus is not None:
            await self._bus.publish("alert.updated", pending_event, source_id=f"delivery:{method}")

    async def _resolve_settled_problem(self, method: str) -> None:
        """Resolve a delivery problem the method has delivered its way past.

        A failing method's problem resolves on its first success. A problem
        raised for dropped or expired rows while the method was healthy (queue
        overflow, an event pruned before it was sent) has no recovery to wait
        for, so it resolves once the method is not failing, has delivered since
        the last drop or expiry, and ``problem_quiet_after`` has passed with no
        new one. Until then it stays open so the operator sees it.
        """
        now = self._clock()
        async with self._serialized():
            existing = await self._open_delivery_alert(method)
            if existing is None:
                return
            health = await self._outbox.health(method)
            last_problem = await self._outbox.last_problem_at(method)
            await self._db.commit()
        if health.consecutive_failures or health.failing_since is not None:
            return
        if health.last_delivered_at is None:
            return
        if last_problem is not None:
            problem_at = parse_iso(last_problem)
            if parse_iso(health.last_delivered_at) < problem_at:
                return
            if now - problem_at < self._problem_quiet_after:
                return
        await self._resolve_delivery_problem(method)

    async def _open_delivery_alert(self, method: str) -> aiosqlite.Row | None:
        cursor = await self._db.execute(
            """SELECT * FROM home_alerts
               WHERE issue_key = ? AND alert_type = ?
                 AND json_extract(detail, '$.resolved_at') IS NULL
               ORDER BY id DESC LIMIT 1""",
            (_delivery_issue_key(method), AlertType.SYSTEM_DELIVERY_FAILED.value),
        )
        return await cursor.fetchone()


# Delivered more than this long after it was queued, a send says so.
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

    push_cfg = alert_methods.get("push", alert_methods.get("apns", {}))
    if isinstance(push_cfg, dict) and push_cfg.get("enabled"):
        relay_url, device_token = _push_relay(config, push_cfg)
        # The app's macOS Notifications toggle sets push.enabled on its own:
        # those banners come from the app over the WebSocket. Without a relay
        # and a device there is nothing for the sensor to send, so push is not
        # a delivery method; queueing for it would report sends that never
        # happened.
        if relay_url and device_token:
            methods.append({
                "name": "apns",
                "handler": create_apns_handler(
                    relay_url,
                    relay_token=str(
                        push_cfg.get("relay_token", config.get("apns_relay_token", ""))
                    ),
                    device_token=device_token,
                ),
                "min_severity": push_cfg.get("min_severity", "low"),
            })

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


def unconfigured_method_names(config: dict[str, Any]) -> list[str]:
    """Methods the config turns on that lack a setting they need to send.

    None of them is a delivery method. Push is here when it is on without a
    relay URL and device token, which is how the app's macOS Notifications
    toggle leaves it: those banners never go through the sensor.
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


def _push_relay(config: dict[str, Any], push_cfg: dict[str, Any]) -> tuple[str, str]:
    """The relay URL (only if it is http(s)) and device token push needs."""
    relay_url = str(push_cfg.get("relay_url", config.get("apns_relay_url", "")) or "").strip()
    device_token = str(push_cfg.get("device_token", "") or "").strip()
    return (relay_url if _is_http_url(relay_url) else ""), device_token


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
            ),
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
