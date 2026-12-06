"""Safe, explicit removal of persisted alert history."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sqlite3
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite

from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.events.bus import EventTransaction

logger = logging.getLogger(__name__)

_ALERT_EVENT_TYPES = (
    "alert.new",
    "alert.updated",
    "incident.new",
    "incident.updated",
)
_SQLITE_MAX_ROW_ID = (1 << 63) - 1
_PORT_RISK_ALERT_ROWS = """
    SELECT affected_devices, detail, device_id, issue_key
    FROM home_alerts
    WHERE alert_type = 'security.port_risk'
"""
_UPSERT_CLEARED_PORT_RISK = """
    INSERT INTO security_insight_state
        (device_id, insight_key, alert_id, created_at, resolved_at)
    SELECT id, ?, NULL, ?, NULL
    FROM devices
    WHERE id = ?
    ON CONFLICT(device_id, insight_key) DO UPDATE SET
        alert_id = NULL,
        resolved_at = NULL
"""


@dataclass(frozen=True)
class AlertHistoryClearResult:
    """Counts and recovery information from an alert-history purge."""

    alerts_deleted: int
    incidents_deleted: int
    replay_events_deleted: int
    backup_file: str
    cleared_at: str
    event_seq: int

    def marker_payload(self) -> dict[str, Any]:
        """The ``alerts.history_cleared`` event's payload."""
        return {
            "alerts_deleted": self.alerts_deleted,
            "incidents_deleted": self.incidents_deleted,
            "replay_events_deleted": self.replay_events_deleted,
            "backup_file": self.backup_file,
            "cleared_at": self.cleared_at,
        }


def _positive_int(value: object, *, maximum: int | None = None) -> int | None:
    """Return a strict positive integer from persisted JSON data."""
    upper_bound = maximum if maximum is not None else _SQLITE_MAX_ROW_ID
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, str) and value.strip().isascii():
        normalized = value.strip()
        if (
            not normalized.isdigit()
            or len(normalized) > len(str(upper_bound))
        ):
            return None
        parsed = int(normalized)
    else:
        return None
    if parsed < 1 or parsed > upper_bound:
        return None
    return parsed


def _json_value(value: object) -> object:
    """Decode a persisted JSON value without making history clearing fragile."""
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except (json.JSONDecodeError, TypeError, ValueError, RecursionError):
        return None


def _port_risk_tombstones(
    rows: Iterable[Sequence[object]],
) -> set[tuple[int, str]]:
    """Recover every affected device+port represented by grouped alerts."""
    tombstones: set[tuple[int, str]] = set()
    for row in rows:
        affected_raw, detail_raw, alert_device_raw, issue_key_raw = row
        detail = _json_value(detail_raw)
        default_port = (
            _positive_int(detail.get("port"), maximum=65535)
            if isinstance(detail, dict)
            else None
        )
        if default_port is None and isinstance(issue_key_raw, str):
            default_port = _positive_int(
                issue_key_raw.rsplit(":", 1)[-1],
                maximum=65535,
            )

        affected = _json_value(affected_raw)
        row_added = False
        if isinstance(affected, list):
            for device in affected:
                if not isinstance(device, dict):
                    continue
                device_id = _positive_int(device.get("device_id"))
                port = _positive_int(
                    device.get("port"),
                    maximum=65535,
                )
                if port is None:
                    port = default_port
                if device_id is None or port is None:
                    continue
                tombstones.add((device_id, f"risky_port:{port}"))
                row_added = True

        # Pre-grouping alerts stored their one affected device on the alert.
        if not row_added:
            device_id = _positive_int(alert_device_raw)
            if device_id is not None and default_port is not None:
                tombstones.add((device_id, f"risky_port:{default_port}"))
    return tombstones


async def _backfill_port_risk_tombstones(db: aiosqlite.Connection) -> None:
    """Persist clear tombstones for legacy alerts missing analyzer state."""
    cursor = await db.execute(_PORT_RISK_ALERT_ROWS)
    rows = await cursor.fetchall()
    created_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    for device_id, insight_key in _port_risk_tombstones(rows):
        await db.execute(
            _UPSERT_CLEARED_PORT_RISK,
            (insight_key, created_at, device_id),
        )


def _prepare_backup_path(backup_dir: Path) -> Path:
    """Create the private backup directory and return a unique target path."""
    backup_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)

    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    return backup_dir / f"alerts-before-clear-{timestamp}.sqlite3"


def _sidecars(path: Path) -> list[Path]:
    return [path.with_name(path.name + suffix) for suffix in ("-wal", "-shm", "-journal")]


def _check_backup(backup_path: Path) -> None:
    """Make a finished backup standalone and integrity-check it; remove it if
    it is unusable.

    The live database is in WAL mode and a backup keeps that mode. The copy
    is switched to rollback journal mode, so restoring it is copying one
    file: nothing it holds can be left behind in a ``-wal`` file.
    """
    target = sqlite3.connect(str(backup_path))
    try:
        mode = target.execute("PRAGMA journal_mode = DELETE").fetchone()
        check = target.execute("PRAGMA quick_check").fetchone()
    finally:
        target.close()
    if mode is None or str(mode[0]).lower() != "delete" or check is None or check[0] != "ok":
        backup_path.unlink(missing_ok=True)
        for sidecar in _sidecars(backup_path):
            sidecar.unlink(missing_ok=True)
        raise RuntimeError("Alert history backup failed SQLite integrity check")
    for sidecar in _sidecars(backup_path):
        sidecar.unlink(missing_ok=True)


async def _backup(db: aiosqlite.Connection, backup_path: Path) -> None:
    """Copy the database to a private file. Run with the write coordinator
    held and no transaction open (``before_begin``).

    The copy runs on the shared connection's thread and uses ``target``
    until it finishes, so ``target`` is closed only after it has, whatever
    arrives meanwhile: closing it under a running copy crashes the process
    inside SQLite. A cancellation is delivered once the copy has stopped
    and its file is removed.
    """
    target = sqlite3.connect(str(backup_path), check_same_thread=False)
    copy: asyncio.Future[None] | None = None
    cancelled = False
    try:
        os.chmod(backup_path, 0o600)
        copy = asyncio.ensure_future(db.backup(target))
        while not copy.done():
            try:
                await asyncio.shield(copy)
            except asyncio.CancelledError:
                cancelled = True
            except Exception:
                break
        if not cancelled:
            copy.result()
    except BaseException:
        if copy is not None and not copy.done():
            # Only an error before the copy was scheduled gets here with it
            # still running; wait for it all the same.
            await asyncio.wait([copy])
        target.close()
        _remove_backup(backup_path)
        raise
    target.close()
    if cancelled:
        _remove_backup(backup_path)
        raise asyncio.CancelledError
    await asyncio.to_thread(_check_backup, backup_path)


def _remove_backup(backup_path: Path) -> None:
    backup_path.unlink(missing_ok=True)
    for sidecar in _sidecars(backup_path):
        sidecar.unlink(missing_ok=True)


async def clear_alert_history(
    db: aiosqlite.Connection,
    *,
    backup_dir: Path,
    event_bus: Any | None = None,
) -> AlertHistoryClearResult:
    """Back up the live database, then atomically clear alert history.

    Device inventory, decoys, scout profiles, configuration, and raw decoy
    connection records are deliberately preserved. Alert and incident replay
    events are removed so a reconnect cannot repopulate the app with deleted
    history.

    The backup is taken with the write coordinator held, just before the
    write transaction that clears begins: no producer writes between the
    snapshot and the deletes, and a
    producer that read an alert before it finds the alert gone afterwards
    (ids are never reused, see migration V26). The ``alerts.history_cleared``
    marker is written in the same transaction and, given ``event_bus``,
    announced after it commits.

    This is the one long write transaction the sensor makes: an explicit
    operator action whose backup must match what it deletes.
    """
    backup_path = _prepare_backup_path(backup_dir)
    try:
        async with transaction(
            db,
            label="clear_alert_history",
            before_begin=lambda: _backup(db, backup_path),
        ) as tx:
            result = await _clear(db, backup_path)
            if event_bus is not None:
                EventTransaction(event_bus, tx, db).announce(
                    result.event_seq, "alerts.history_cleared", result.marker_payload()
                )
    except Exception:
        logger.exception(
            "Alert history clear failed; recovery backup, if taken, is at %s",
            backup_path,
        )
        raise
    logger.warning(
        "Cleared alert history: %d alerts, %d incidents, %d replay events; "
        "backup=%s",
        result.alerts_deleted,
        result.incidents_deleted,
        result.replay_events_deleted,
        backup_dir / result.backup_file,
    )
    return result


async def _clear(db: aiosqlite.Connection, backup_path: Path) -> AlertHistoryClearResult:
    placeholders = ", ".join("?" for _ in _ALERT_EVENT_TYPES)
    counts_cursor = await db.execute(
        f"""
        SELECT
            (SELECT COUNT(*) FROM home_alerts),
            (SELECT COUNT(*) FROM incidents),
            (SELECT COUNT(*) FROM events
             WHERE event_type IN ({placeholders}))
        """,
        _ALERT_EVENT_TYPES,
    )
    counts = await counts_cursor.fetchone()
    if counts is None:
        raise RuntimeError("Could not count alert history")

    event_ids = f"SELECT seq FROM events WHERE event_type IN ({placeholders})"
    await db.execute(
        f"UPDATE decoy_connections SET event_seq = NULL WHERE event_seq IN ({event_ids})",
        _ALERT_EVENT_TYPES,
    )
    await db.execute(
        f"UPDATE canary_observations SET event_seq = NULL WHERE event_seq IN ({event_ids})",
        _ALERT_EVENT_TYPES,
    )
    await _backfill_port_risk_tombstones(db)
    await db.execute(
        "UPDATE security_insight_state SET alert_id = NULL WHERE alert_id IS NOT NULL"
    )
    await db.execute("DELETE FROM home_alerts")
    await db.execute("DELETE FROM incidents")
    await db.execute(
        f"DELETE FROM events WHERE event_type IN ({placeholders})",
        _ALERT_EVENT_TYPES,
    )
    cleared_at = datetime.now(UTC).isoformat()
    result = AlertHistoryClearResult(
        alerts_deleted=int(counts[0]),
        incidents_deleted=int(counts[1]),
        replay_events_deleted=int(counts[2]),
        backup_file=backup_path.name,
        cleared_at=cleared_at,
        event_seq=0,
    )
    marker = await db.execute(
        """INSERT INTO events (event_type, payload, created_at)
           VALUES ('alerts.history_cleared', ?, ?)""",
        (json.dumps(result.marker_payload()), cleared_at),
    )
    if marker.lastrowid is None:
        raise RuntimeError("Alert clear marker was not persisted")
    return replace(result, event_seq=int(marker.lastrowid))
