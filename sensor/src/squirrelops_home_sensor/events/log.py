"""Persistent event log backed by SQLite.

Every event published through the event bus is persisted here with a
monotonic sequence number (AUTOINCREMENT). The WebSocket replay endpoint
reads from this log to catch clients up after reconnection.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime
from typing import Any

import aiosqlite

from squirrelops_home_sensor.db.coordinator import transaction


class EventLog:
    """Persistent, append-only event log stored in SQLite.

    Parameters
    ----------
    db:
        An open ``aiosqlite.Connection`` with the schema already applied.
    clock:
        Returns the current UTC time for ``created_at``. By default SQLite
        stamps the row. Injected by tests whose clock is not the wall clock:
        the alert outbox measures delivery age from ``created_at``.
    """

    def __init__(
        self, db: aiosqlite.Connection, *, clock: Callable[[], datetime] | None = None
    ) -> None:
        self._db = db
        self._clock = clock

    @property
    def db(self) -> aiosqlite.Connection:
        """The connection events are appended on."""
        return self._db

    async def append(
        self,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None = None,
    ) -> int:
        """Write an event in its own write transaction (or the caller's) and
        return its sequence number. Announces nothing: ``EventBus.publish``
        writes and announces."""
        async with transaction(self._db):
            return await self.insert(event_type, payload, source_id)

    async def insert(
        self,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None = None,
        *,
        db: aiosqlite.Connection | None = None,
    ) -> int:
        """Write an event in the caller's write transaction.

        ``db`` is the connection holding that transaction; by default the
        log's own. The event is stored if and only if the transaction commits.
        """
        connection = db or self._db
        payload_json = json.dumps(payload)
        if self._clock is None:
            cursor = await connection.execute(
                "INSERT INTO events (event_type, payload, source_id) VALUES (?, ?, ?)",
                (event_type, payload_json, source_id),
            )
        else:
            # The same text SQLite's default writes: milliseconds and a Z.
            stamp = self._clock().strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
            cursor = await connection.execute(
                "INSERT INTO events (event_type, payload, source_id, created_at) "
                "VALUES (?, ?, ?, ?)",
                (event_type, payload_json, source_id, stamp),
            )
        sequence = cursor.lastrowid
        if sequence is None:
            raise RuntimeError("Event append did not return a sequence number")
        return int(sequence)

    async def entity_exists_for_event(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        db: aiosqlite.Connection | None = None,
    ) -> bool:
        """Return false for an alert/incident event whose row was cleared.

        A producer that publishes after its own commit can lose its row to a
        history clear in between; suppressing the now-orphaned event prevents
        phantom alerts from reaching clients. ``db`` is the connection whose
        view to check, so an event staged in a transaction sees its own row.
        """
        db = db or self._db
        if event_type in {"alert.new", "alert.updated"}:
            table = "home_alerts"
            entity_id = payload.get("id")
        elif event_type in {"incident.new", "incident.updated"}:
            table = "incidents"
            # Incident producers historically publish ``incident_id`` while
            # alert producers use ``id``.  Check both so a clear that lands
            # between the row commit and event publication cannot replay a
            # now-orphaned incident.
            entity_id = payload.get("incident_id", payload.get("id"))
        else:
            return True

        source_event_seq = payload.get("source_event_seq")
        if (
            isinstance(source_event_seq, int)
            and not isinstance(source_event_seq, bool)
            and source_event_seq > 0
        ):
            cursor = await db.execute(
                """SELECT 1
                   FROM events
                   WHERE event_type = 'alerts.history_cleared'
                     AND seq >= ?
                   LIMIT 1""",
                (source_event_seq,),
            )
            if await cursor.fetchone() is not None:
                return False

        if not isinstance(entity_id, int):
            return True

        cursor = await db.execute(
            f"SELECT 1 FROM {table} WHERE id = ? LIMIT 1",
            (entity_id,),
        )
        return await cursor.fetchone() is not None

    async def replay(self, since_seq: int) -> list[dict[str, Any]]:
        """Return all events with seq > since_seq, ordered by seq ascending.

        Parameters
        ----------
        since_seq:
            The last sequence number the caller has seen. Pass 0 to get
            all events from the beginning.
        """
        cursor = await self._db.execute(
            "SELECT seq, event_type, payload, source_id, created_at "
            "FROM events WHERE seq > ? ORDER BY seq ASC",
            (since_seq,),
        )
        rows = await cursor.fetchall()
        return [
            {
                "seq": row[0],
                "event_type": row[1],
                "payload": json.loads(row[2]),
                "source_id": row[3],
                "created_at": row[4],
            }
            for row in rows
        ]

    async def get_latest_seq(self) -> int:
        """Return the highest sequence number, or 0 if the log is empty."""
        cursor = await self._db.execute("SELECT MAX(seq) FROM events")
        row = await cursor.fetchone()
        return row[0] if row and row[0] is not None else 0

    async def prune_orphaned_events(self) -> int:
        """Remove events that reference entities no longer in the database.

        This prevents WebSocket replay from delivering phantom events for
        alerts, decoys, or devices that have been deleted. Returns the number
        of events pruned.

        Device events carry the device id as their ``source_id``. Device ids
        are not AUTOINCREMENT, so SQLite can give a removed device's id to
        the next device, and a kept event would then describe the wrong one.
        An event another row still references is kept.
        """
        import logging

        logger = logging.getLogger(__name__)

        async with transaction(self._db):
            # Stale alert events (alert.new / alert.updated for deleted alerts)
            cursor = await self._db.execute(
                "DELETE FROM events WHERE event_type IN ('alert.new', 'alert.updated') "
                "AND json_extract(payload, '$.id') NOT IN (SELECT id FROM home_alerts)"
            )
            alert_pruned = cursor.rowcount

            # Stale decoy events (decoy.status_changed for deleted decoys)
            cursor = await self._db.execute(
                "DELETE FROM events WHERE event_type = 'decoy.status_changed' "
                "AND json_extract(payload, '$.id') NOT IN (SELECT id FROM decoys)"
            )
            decoy_pruned = cursor.rowcount

            # Stale device events (device.* for deleted devices)
            cursor = await self._db.execute(
                "DELETE FROM events WHERE event_type LIKE 'device.%' "
                "AND source_id NOT IN (SELECT CAST(id AS TEXT) FROM devices) "
                "AND seq NOT IN (SELECT event_seq FROM home_alerts "
                "WHERE event_seq IS NOT NULL) "
                "AND seq NOT IN (SELECT event_seq FROM decoy_connections "
                "WHERE event_seq IS NOT NULL) "
                "AND seq NOT IN (SELECT event_seq FROM canary_observations "
                "WHERE event_seq IS NOT NULL)"
            )
            device_pruned = cursor.rowcount

        total = alert_pruned + decoy_pruned + device_pruned
        if total > 0:
            logger.info(
                "Pruned %d orphaned events (%d alert, %d decoy, %d device)",
                total, alert_pruned, decoy_pruned, device_pruned,
            )
        return total
