"""Remove stored devices, and everything that references them.

The sensor had no device-removal path before this module. Its first use is
the startup cleanup of rows that the sighting rule now rejects: older
sensors inventoried the LAN broadcast entry from ``arp -an`` as a device
and raised a New Device alert for it.

Device ids are ``INTEGER PRIMARY KEY`` without AUTOINCREMENT, so SQLite may
give a removed device's id to the next device. Nothing may keep pointing at
a removed id: every reference is deleted or detached in the same write
transaction as the device row, and the replay events that describe it are
pruned with it.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass

import aiosqlite

from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.devices.sighting_filter import (
    device_sighting_rejection,
)
from squirrelops_home_sensor.events.log import EventLog

logger = logging.getLogger(__name__)

# References to devices(id) whose foreign key has no ON DELETE action, so the
# remover handles them. CASCADE and SET NULL references are left to SQLite.
# A test compares these with the schema, so a new table cannot be missed.
#
# Rows that only describe the device go with it.
_DELETED_WITH_DEVICE: tuple[tuple[str, str], ...] = (
    ("device_fingerprints", "device_id"),
    ("device_trust", "device_id"),
    ("device_open_ports", "device_id"),
    ("connection_baselines", "device_id"),
    ("security_insight_state", "device_id"),
    ("service_profiles", "device_id"),
)
# Records that exist in their own right lose only their link to the device.
# A decoy built from a scouted device keeps running without a source, as a
# template built without one does.
_DETACHED_FROM_DEVICE: tuple[tuple[str, str], ...] = (
    ("mimic_templates", "source_device_id"),
    ("decoy_hosts", "source_device_id"),
)
# Alerts about the device itself (``device.*``) are deleted. Any other alert
# attributed to it (a decoy trip, a bait follow) is evidence of something
# that happened, so it is kept and detached.
_ALERTS = ("home_alerts", "device_id")

HANDLED_DEVICE_REFERENCES = frozenset(
    _DELETED_WITH_DEVICE + _DETACHED_FROM_DEVICE + (_ALERTS,)
)

# References to home_alerts(id) without an ON DELETE action. The outbox
# tables cascade; port baselines, port mappings and exposure state set null.
HANDLED_ALERT_REFERENCES = frozenset({("security_insight_state", "alert_id")})


@dataclass(frozen=True)
class DeviceRemoval:
    """What one removal deleted."""

    devices: int = 0
    alerts: int = 0
    events: int = 0


async def remove_devices(
    db: aiosqlite.Connection,
    device_ids: Sequence[int],
    event_log: EventLog,
) -> DeviceRemoval:
    """Remove devices, their dependent rows, their alerts and their events.

    One write transaction (or part of the caller's). Announces nothing: no
    client is told a device left, so call it before the API serves, when
    every client's next connection loads a fresh snapshot.
    """
    ids = sorted(set(device_ids))
    if not ids:
        return DeviceRemoval()
    placeholders = ",".join("?" for _ in ids)
    async with transaction(db):
        alert_ids_sql = (
            f"SELECT id FROM home_alerts WHERE device_id IN ({placeholders}) "
            "AND alert_type LIKE 'device.%'"
        )
        await db.execute(
            f"UPDATE security_insight_state SET alert_id = NULL "
            f"WHERE alert_id IN ({alert_ids_sql})",
            ids,
        )
        cursor = await db.execute(
            f"DELETE FROM home_alerts WHERE id IN ({alert_ids_sql})", ids
        )
        alerts = max(cursor.rowcount, 0)
        await db.execute(
            f"UPDATE home_alerts SET device_id = NULL WHERE device_id IN ({placeholders})",
            ids,
        )
        for table, column in _DELETED_WITH_DEVICE:
            await db.execute(
                f"DELETE FROM {table} WHERE {column} IN ({placeholders})", ids
            )
        for table, column in _DETACHED_FROM_DEVICE:
            await db.execute(
                f"UPDATE {table} SET {column} = NULL WHERE {column} IN ({placeholders})",
                ids,
            )
        cursor = await db.execute(
            f"DELETE FROM devices WHERE id IN ({placeholders})", ids
        )
        devices = max(cursor.rowcount, 0)
        # The alert.* events of the deleted alerts and the device.* events of
        # the deleted devices, in this same transaction.
        events = await event_log.prune_orphaned_events()
    return DeviceRemoval(devices=devices, alerts=alerts, events=events)


async def remove_non_device_inventory(
    db: aiosqlite.Connection,
    event_log: EventLog,
) -> DeviceRemoval:
    """Remove every stored device whose address the sighting rule rejects.

    Removal deletes data, so it judges only what no network change can make
    wrong: the MAC and the kind of address. The subnet's network and
    broadcast addresses are left out. A device stored while the LAN was
    wider can hold one of them now; new sightings there are still refused.

    Idempotent: a second run finds nothing. The rows are read in the write
    transaction that removes them.
    """
    async with transaction(db):
        rows = await db.execute_fetchall(
            "SELECT id, ip_address, mac_address FROM devices ORDER BY id"
        )
        rejected: list[int] = []
        for row in rows:
            device_id, ip_address, mac_address = row[0], row[1], row[2]
            reason = device_sighting_rejection(ip_address, mac_address)
            if reason is not None:
                logger.debug(
                    "Removing stored device %d that cannot be a device (%s): ip=%s mac=%s",
                    device_id,
                    reason,
                    ip_address,
                    mac_address,
                )
                rejected.append(device_id)
        result = await remove_devices(db, rejected, event_log)
    if result.devices:
        logger.info(
            "Removed %d stored device(s) whose address cannot be a device, "
            "with %d alert(s) and %d replay event(s)",
            result.devices,
            result.alerts,
            result.events,
        )
    return result
