"""Durable alert delivery queue (squirrelops/docs/home-specs/2026-12-02-durable-alert-outbox.md).

Every alert that passes a delivery method's minimum severity gets a row in
``alert_deliveries`` for that method. The row stores no payload, URL, or
secret: it points at the alert's latest ``events.seq``, and the event is
rendered from the event log at send time. Rendering from the log rather than
from the ``home_alerts`` row keeps every field the producer published (decoy
name, campaign stage, summary) and lets one pending row per alert and method
always carry the alert's latest state.

Per-method health (failures, backoff, last delivery) lives in
``alert_delivery_methods`` so a restart forgets neither. The watermark in
``alert_delivery_watermark`` is a sequence at or below which every alert event
has been enqueued; on startup the dispatcher re-reads alert events after it.
It never passes an event that is not queued yet, so one that failed to queue
is replayed after a restart.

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


def method_label(method: str) -> str:
    return METHOD_LABELS.get(method, method.replace("_", " ").title())


def iso(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


@dataclass(frozen=True)
class DueDelivery:
    id: int
    alert_id: int
    method: str
    event_type: str
    event_seq: int
    attempts: int
    enqueued_at: str


@dataclass(frozen=True)
class MethodHealth:
    method: str
    consecutive_failures: int = 0
    retry_after: str | None = None
    failing_since: str | None = None
    last_error: str | None = None
    last_delivered_at: str | None = None
    last_attempt_at: str | None = None


@dataclass(frozen=True)
class NotifiedSummary:
    severity: str
    title: str
    event_type: str
    delivered_at: str


class DeliveryOutbox:
    """Reads and writes the delivery queue. Callers own the transaction."""

    def __init__(self, db: aiosqlite.Connection) -> None:
        self._db = db

    # -- Watermark -------------------------------------------------------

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

    async def alert_events_after(
        self, seq: int, *, through: int | None = None
    ) -> list[tuple[int, str, dict[str, Any]]]:
        """Alert events after ``seq`` (and at or below ``through``), in order.

        An event whose stored payload is not a JSON object is left out: it can
        never be delivered, so it never holds the watermark back.
        """
        cursor = await self._db.execute(
            """SELECT seq, event_type, payload FROM events
               WHERE seq > ? AND seq <= ? AND event_type IN ('alert.new', 'alert.updated')
               ORDER BY seq""",
            (seq, through if through is not None else 2**63 - 1),
        )
        events: list[tuple[int, str, dict[str, Any]]] = []
        for row in await cursor.fetchall():
            payload = _load_object(row[2])
            if payload is not None:
                events.append((int(row[0]), str(row[1]), payload))
        return events

    # -- Enqueue ---------------------------------------------------------

    async def queued_through(self, alert_id: int, method: str) -> int:
        """The newest event sequence already queued for this alert and method.

        An event at or below it has been processed for the method: it is in a
        row, folded into a newer one, or was decided not to need a send. A
        replay or retry of it is then a no-op, and an older event that
        arrives late never overwrites newer state.
        """
        cursor = await self._db.execute(
            "SELECT MAX(event_seq) FROM alert_deliveries WHERE alert_id = ? AND method = ?",
            (alert_id, method),
        )
        row = await cursor.fetchone()
        return int(row[0]) if row is not None and row[0] is not None else 0

    async def alert_exists(self, alert_id: int) -> bool:
        cursor = await self._db.execute(
            "SELECT 1 FROM home_alerts WHERE id = ?", (alert_id,)
        )
        return await cursor.fetchone() is not None

    async def last_notified(self, alert_id: int, method: str) -> NotifiedSummary | None:
        """The summary this method last delivered in the current episode."""
        cursor = await self._db.execute(
            """SELECT notified_severity, notified_title, event_type, delivered_at
               FROM alert_deliveries
               WHERE alert_id = ? AND method = ? AND state = 'delivered'
                 AND notified_title IS NOT NULL
               ORDER BY delivered_at DESC, id DESC LIMIT 1""",
            (alert_id, method),
        )
        row = await cursor.fetchone()
        if row is None:
            return None
        return NotifiedSummary(
            severity=row[0] or "", title=row[1] or "", event_type=row[2], delivered_at=row[3]
        )

    async def last_renotified_at(self, alert_id: int, method: str) -> str | None:
        """When this method last delivered an update in the current episode."""
        cursor = await self._db.execute(
            """SELECT MAX(delivered_at) FROM alert_deliveries
               WHERE alert_id = ? AND method = ? AND state = 'delivered'
                 AND event_type = 'alert.updated' AND notified_title IS NOT NULL""",
            (alert_id, method),
        )
        row = await cursor.fetchone()
        return row[0] if row is not None else None

    async def forget_notified(self, alert_id: int, before_seq: int) -> None:
        """End a notification episode: the alert was dismissed or resolved.

        A later reactivation with an unchanged title and severity is then
        fresh news and is delivered again. Only deliveries of events before
        the closing event belong to the episode it closes.
        """
        await self._db.execute(
            """UPDATE alert_deliveries
               SET notified_severity = NULL, notified_title = NULL
               WHERE alert_id = ? AND state = 'delivered' AND event_seq < ?""",
            (alert_id, before_seq),
        )

    async def upsert_pending(
        self,
        *,
        alert_id: int,
        method: str,
        event_type: str,
        event_seq: int,
        next_attempt_at: str,
        now: str,
    ) -> None:
        """Queue the alert for the method, or fold it into the pending row.

        A pending ``alert.new`` stays ``alert.new``: a receiver never sees an
        update for an alert it was never told about. The pending row always
        points at the newest event, so one send carries the latest state.
        """
        cursor = await self._db.execute(
            """SELECT id, event_type FROM alert_deliveries
               WHERE alert_id = ? AND method = ? AND state = 'pending'""",
            (alert_id, method),
        )
        pending = await cursor.fetchone()
        if pending is not None:
            if pending[1] == "alert.new":
                # The first notice is still owed; an update does not delay it.
                await self._db.execute(
                    "UPDATE alert_deliveries SET event_seq = MAX(event_seq, ?) WHERE id = ?",
                    (event_seq, pending[0]),
                )
            else:
                await self._db.execute(
                    """UPDATE alert_deliveries
                       SET event_seq = MAX(event_seq, ?),
                           next_attempt_at = MAX(next_attempt_at, ?)
                       WHERE id = ?""",
                    (event_seq, next_attempt_at, pending[0]),
                )
            return
        await self._db.execute(
            """INSERT INTO alert_deliveries
               (alert_id, method, event_type, event_seq, state, attempts,
                next_attempt_at, enqueued_at)
               VALUES (?, ?, ?, ?, 'pending', 0, ?, ?)""",
            (alert_id, method, event_type, event_seq, next_attempt_at, now),
        )

    async def cancel_pending_update(
        self, alert_id: int, method: str, event_seq: int, now: str
    ) -> None:
        """Drop a held update whose summary went back to what was delivered.

        The row records the event that cancelled it. If that row was being
        sent at the time, the acknowledgement sees the newer event and queues
        it, since the receiver then holds the in-flight state, not this one.
        """
        await self._db.execute(
            """UPDATE alert_deliveries
               SET state = 'cancelled', finished_at = ?, event_seq = MAX(event_seq, ?)
               WHERE alert_id = ? AND method = ? AND state = 'pending'
                 AND event_type = 'alert.updated'""",
            (now, event_seq, alert_id, method),
        )

    async def enforce_depth(self, method: str, limit: int, now: str) -> int:
        """Keep at most ``limit`` pending rows: drop the oldest, lowest first."""
        cursor = await self._db.execute(
            "SELECT COUNT(*) FROM alert_deliveries WHERE method = ? AND state = 'pending'",
            (method,),
        )
        overflow = int((await cursor.fetchone())[0]) - limit
        if overflow <= 0:
            return 0
        cursor = await self._db.execute(
            f"""SELECT d.id FROM alert_deliveries d
                JOIN home_alerts a ON a.id = d.alert_id
                WHERE d.method = ? AND d.state = 'pending'
                ORDER BY {_SEVERITY_RANK_SQL} ASC, d.enqueued_at ASC, d.id ASC
                LIMIT ?""",
            (method, overflow),
        )
        ids = [int(row[0]) for row in await cursor.fetchall()]
        await self._finish(ids, DROPPED, now, error="QueueFull")
        return len(ids)

    # -- Send ------------------------------------------------------------

    async def cancel_methods_not_in(self, methods: set[str], now: str) -> int:
        """Pending rows for a method that is no longer configured are cancelled.

        Turning a method off is the operator's decision, not a delivery
        failure, so it never raises a delivery alert.
        """
        if not methods:
            cursor = await self._db.execute(
                """UPDATE alert_deliveries SET state = 'cancelled', finished_at = ?
                   WHERE state = 'pending'""",
                (now,),
            )
            return cursor.rowcount
        placeholders = ",".join("?" for _ in methods)
        cursor = await self._db.execute(
            f"""UPDATE alert_deliveries SET state = 'cancelled', finished_at = ?
                WHERE state = 'pending' AND method NOT IN ({placeholders})""",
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

    async def cancel_rows(self, delivery_ids: list[int], now: str) -> None:
        """Cancel rows the method no longer takes (its minimum severity rose)."""
        await self._finish(delivery_ids, CANCELLED, now, error=None)

    async def expire_old(self, method: str, cutoff: str, now: str) -> int:
        cursor = await self._db.execute(
            """SELECT id FROM alert_deliveries
               WHERE method = ? AND state = 'pending' AND enqueued_at < ?""",
            (method, cutoff),
        )
        ids = [int(row[0]) for row in await cursor.fetchall()]
        await self._finish(ids, EXPIRED, now, error=None)
        return len(ids)

    async def due(self, method: str, now: str) -> list[DueDelivery]:
        cursor = await self._db.execute(
            """SELECT id, alert_id, method, event_type, event_seq, attempts, enqueued_at
               FROM alert_deliveries
               WHERE method = ? AND state = 'pending' AND next_attempt_at <= ?
               ORDER BY enqueued_at, id""",
            (method, now),
        )
        return [
            DueDelivery(
                id=int(row[0]),
                alert_id=int(row[1]),
                method=row[2],
                event_type=row[3],
                event_seq=int(row[4]),
                attempts=int(row[5]),
                enqueued_at=row[6],
            )
            for row in await cursor.fetchall()
        ]

    async def next_due_at(self) -> str | None:
        """When the next send can happen: a row's own time, or its method's
        backoff if that is later. Without the backoff, an outage would wake
        the delivery loop every second only to find the method still paused."""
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
        return row[0] if row is not None else None

    async def event_payload(self, seq: int) -> dict[str, Any] | None:
        cursor = await self._db.execute("SELECT payload FROM events WHERE seq = ?", (seq,))
        row = await cursor.fetchone()
        return _load_object(row[0]) if row is not None else None

    async def acknowledge(
        self,
        delivery_id: int,
        *,
        sent_seq: int,
        now: str,
        severity: str | None,
        title: str | None,
    ) -> int | None:
        """Record that the event at ``sent_seq`` reached the method.

        The row is marked delivered as of the event that was sent, whatever
        happened to it while the send was in flight: an enqueue may have moved
        it to a newer event, cancelled it as a no-op update, or dropped it for
        depth, but the receiver has the sent state. Returns the newer event
        sequence the row had moved to, which is still owed, or ``None``.
        ``severity`` and ``title`` of ``None`` record a send whose episode was
        closed while it was in flight.
        """
        cursor = await self._db.execute(
            "SELECT state, event_seq FROM alert_deliveries WHERE id = ?", (delivery_id,)
        )
        row = await cursor.fetchone()
        if row is None or row[0] == DELIVERED:
            return None
        newer = int(row[1]) if int(row[1]) > sent_seq else None
        await self._db.execute(
            """UPDATE alert_deliveries
               SET state = 'delivered', event_seq = ?, attempts = attempts + 1,
                   delivered_at = ?, finished_at = ?, notified_severity = ?,
                   notified_title = ?
               WHERE id = ?""",
            (sent_seq, now, now, severity, title, delivery_id),
        )
        return newer

    async def mark_failed(self, delivery_ids: list[int], error: str, now: str) -> None:
        for delivery_id in delivery_ids:
            await self._db.execute(
                """UPDATE alert_deliveries
                   SET attempts = attempts + 1, last_error = ?, last_attempt_at = ?
                   WHERE id = ? AND state = 'pending'""",
                (error, now, delivery_id),
            )

    async def mark_dropped(self, delivery_id: int, error: str, now: str) -> None:
        await self._finish([delivery_id], DROPPED, now, error=error)

    async def _finish(
        self, ids: list[int], state: str, now: str, *, error: str | None
    ) -> None:
        for delivery_id in ids:
            await self._db.execute(
                """UPDATE alert_deliveries
                   SET state = ?, finished_at = ?, last_error = COALESCE(?, last_error)
                   WHERE id = ? AND state = 'pending'""",
                (state, now, error, delivery_id),
            )

    # -- Method health ---------------------------------------------------

    async def health(self, method: str) -> MethodHealth:
        cursor = await self._db.execute(
            """SELECT consecutive_failures, retry_after, failing_since, last_error,
                      last_delivered_at, last_attempt_at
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
        # Cap the exponent, not only the result: 2 ** 1024 no longer converts
        # to a float, and the retry time would never be stored.
        exponent = min(failures - 1, _MAX_BACKOFF_EXPONENT)
        delay = min(backoff_base * (2**exponent), backoff_max)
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
        """Clear the method's failure state. Returns the state it had before."""
        previous = await self.health(method)
        await self._db.execute(
            """INSERT INTO alert_delivery_methods
               (method, consecutive_failures, retry_after, failing_since, last_error,
                last_attempt_at, last_delivered_at)
               VALUES (?, 0, NULL, NULL, NULL, ?, ?)
               ON CONFLICT(method) DO UPDATE SET
                   consecutive_failures = 0, retry_after = NULL, failing_since = NULL,
                   last_error = NULL, last_attempt_at = excluded.last_attempt_at,
                   last_delivered_at = excluded.last_delivered_at""",
            (method, now, now),
        )
        return previous

    # -- Visibility and housekeeping -------------------------------------

    async def counts(self, method: str, since: str) -> dict[str, int]:
        cursor = await self._db.execute(
            """SELECT
                   SUM(CASE WHEN state = 'pending' THEN 1 ELSE 0 END),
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

    async def last_problem_at(self, method: str) -> str | None:
        """When a row of this method last expired or was dropped."""
        cursor = await self._db.execute(
            """SELECT MAX(finished_at) FROM alert_deliveries
               WHERE method = ? AND state IN ('expired', 'dropped')""",
            (method,),
        )
        row = await cursor.fetchone()
        return row[0] if row is not None else None

    async def prune_finished(self, cutoff: str) -> int:
        cursor = await self._db.execute(
            """DELETE FROM alert_deliveries
               WHERE state != 'pending' AND finished_at IS NOT NULL AND finished_at < ?""",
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
    """The latest delivery row per method for one alert, for ``GET /alerts/{id}``."""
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
            "state": row[1],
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
