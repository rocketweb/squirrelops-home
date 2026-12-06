"""Startup removes stored devices that the sighting rule rejects.

Installs that ran an older sensor inventoried the LAN broadcast entry from
``arp -an`` as a device and raised a New Device alert for it. At startup
that row goes, with every row and replay event that references it, so the
bogus device and its alert do not come back. Normal devices are untouched.

Addresses are documentation ranges only (RFC 5737, RFC 7042).
"""

from __future__ import annotations

import json
from typing import Any

import aiosqlite
import pytest

from squirrelops_home_sensor.db.coordinator import connect_database
from squirrelops_home_sensor.db.migrations import apply_migrations
from squirrelops_home_sensor.devices.removal import (
    HANDLED_ALERT_REFERENCES,
    HANDLED_DEVICE_REFERENCES,
    remove_non_device_inventory,
)
from squirrelops_home_sensor.events.log import EventLog

NOW = "2026-12-01T00:00:00.000000Z"

BROADCAST_ID = 7
HOST_ID = 3


@pytest.fixture
async def db():
    conn = await connect_database(":memory:")
    conn.row_factory = aiosqlite.Row
    await conn.execute("PRAGMA foreign_keys = ON")
    await apply_migrations(conn)
    yield conn
    await conn.close()


async def _insert(db: aiosqlite.Connection, table: str, **values: Any) -> int:
    columns = ", ".join(values)
    placeholders = ", ".join("?" for _ in values)
    cursor = await db.execute(
        f"INSERT INTO {table} ({columns}) VALUES ({placeholders})",
        tuple(values.values()),
    )
    assert cursor.lastrowid is not None
    return cursor.lastrowid


async def _event(db: aiosqlite.Connection, event_type: str, payload: dict, source_id: str) -> int:
    return await _insert(
        db,
        "events",
        event_type=event_type,
        payload=json.dumps(payload),
        source_id=source_id,
        created_at=NOW,
    )


async def _seed_device(db: aiosqlite.Connection, device_id: int, ip: str, mac: str) -> dict:
    """A device as the sensor stores it, with its history and its New Device alert."""
    await _insert(
        db, "devices", id=device_id, ip_address=ip, mac_address=mac,
        device_type="unknown", first_seen=NOW, last_seen=NOW,
    )
    await _insert(
        db, "device_fingerprints", device_id=device_id, mac_address=mac,
        signal_count=1, confidence=0.5, first_seen=NOW, last_seen=NOW,
    )
    await _insert(db, "device_trust", device_id=device_id, status="unknown", updated_at=NOW)
    await _insert(
        db, "device_open_ports", device_id=device_id, port=80,
        first_seen=NOW, last_seen=NOW,
    )
    await _insert(
        db, "connection_baselines", device_id=device_id, dest_ip="198.51.100.1",
        dest_port=443, first_seen=NOW, last_seen=NOW,
    )
    await _insert(
        db, "service_profiles", device_id=device_id, ip_address=ip, port=80,
        scouted_at=NOW,
    )
    await _insert(
        db, "device_port_baselines", device_id=device_id,
        learning_started_at=NOW, updated_at=NOW,
    )
    await _insert(
        db, "device_port_events", device_id=device_id, port=80, change="opened",
        observed_at=NOW,
    )
    mapping_id = await _insert(
        db, "port_mappings", protocol="tcp", external_port=8080, internal_ip=ip,
        internal_port=80, device_id=device_id, first_seen=NOW, last_seen=NOW,
    )

    new_seq = await _event(
        db, "device.new", {"id": device_id, "ip_address": ip, "mac_address": mac},
        str(device_id),
    )
    online_seq = await _event(db, "device.online", {"device_id": device_id}, str(device_id))
    alert_id = await _insert(
        db, "home_alerts", alert_type="device.new", severity="medium",
        title=f"New device: {mac} ({ip})", detail="{}", source_ip=ip, source_mac=mac,
        device_id=device_id, issue_key=f"device:new:{device_id}", created_at=NOW,
    )
    alert_seq = await _event(
        db, "alert.new", {"id": alert_id, "alert_type": "device.new"},
        f"device:{device_id}",
    )
    await _insert(
        db, "security_insight_state", device_id=device_id, insight_key="port_risk:http:80",
        alert_id=alert_id, created_at=NOW,
    )
    return {
        "alert_id": alert_id,
        "mapping_id": mapping_id,
        "seqs": {new_seq, online_seq, alert_seq},
    }


async def _count(db: aiosqlite.Connection, sql: str, *params: Any) -> int:
    rows = await db.execute_fetchall(sql, params)
    return int(rows[0][0])


async def _device_row_counts(db: aiosqlite.Connection, device_id: int) -> dict[str, int]:
    tables = (
        "device_fingerprints", "device_trust", "device_open_ports", "connection_baselines",
        "service_profiles", "device_port_baselines", "device_port_events",
        "security_insight_state", "home_alerts",
    )
    return {
        table: await _count(db, f"SELECT COUNT(*) FROM {table} WHERE device_id = ?", device_id)
        for table in tables
    }


async def _event_seqs(db: aiosqlite.Connection) -> set[int]:
    return {row["seq"] for row in await db.execute_fetchall("SELECT seq FROM events")}


class TestStartupCleanup:
    async def test_broadcast_device_and_its_alert_and_events_are_removed(
        self, db: aiosqlite.Connection
    ) -> None:
        host = await _seed_device(db, HOST_ID, "192.0.2.10", "00:00:5E:00:53:0A")
        bogus = await _seed_device(db, BROADCAST_ID, "192.0.2.255", "FF:FF:FF:FF:FF:FF")
        host_counts = await _device_row_counts(db, HOST_ID)
        assert all(count == 1 for count in host_counts.values())

        result = await remove_non_device_inventory(db, EventLog(db))

        assert result.devices == 1
        assert result.alerts == 1
        assert result.events >= 3

        ids = [row["id"] for row in await db.execute_fetchall("SELECT id FROM devices")]
        assert ids == [HOST_ID]
        assert await _device_row_counts(db, BROADCAST_ID) == dict.fromkeys(host_counts, 0)
        assert await _count(
            db, "SELECT COUNT(*) FROM home_alerts WHERE id = ?", bogus["alert_id"]
        ) == 0
        mapping = await db.execute_fetchall(
            "SELECT device_id FROM port_mappings WHERE id = ?", (bogus["mapping_id"],)
        )
        assert mapping[0]["device_id"] is None

        remaining = await _event_seqs(db)
        assert not bogus["seqs"] & remaining
        # The normal device keeps every row, its alert and its events.
        assert await _device_row_counts(db, HOST_ID) == host_counts
        assert host["seqs"] <= remaining

    async def test_cleanup_is_idempotent(self, db: aiosqlite.Connection) -> None:
        await _seed_device(db, HOST_ID, "192.0.2.10", "00:00:5E:00:53:0A")
        await _seed_device(db, BROADCAST_ID, "192.0.2.255", "FF:FF:FF:FF:FF:FF")

        first = await remove_non_device_inventory(db, EventLog(db))
        before = await _event_seqs(db)
        second = await remove_non_device_inventory(db, EventLog(db))

        assert (first.devices, second.devices) == (1, 0)
        assert (second.alerts, second.events) == (0, 0)
        assert await _event_seqs(db) == before

    async def test_a_stored_device_at_a_subnet_edge_is_kept(
        self, db: aiosqlite.Connection
    ) -> None:
        """Removal deletes data, so it uses only what no network change can
        make wrong: the MAC and the kind of address. A device stored from a
        wider network earlier can sit at this subnet's first or last address;
        new sightings there are still refused."""
        await _seed_device(db, HOST_ID, "192.0.2.0", "00:00:5E:00:53:0B")

        result = await remove_non_device_inventory(db, EventLog(db))

        assert result.devices == 0

    async def test_multicast_and_link_local_rows(self, db: aiosqlite.Connection) -> None:
        await _seed_device(db, 11, "192.0.2.30", "01:00:5E:00:53:01")
        await _seed_device(db, 12, "169.254.10.20", "00:00:5E:00:53:0C")

        result = await remove_non_device_inventory(db, EventLog(db))

        assert result.devices == 1
        ids = [row["id"] for row in await db.execute_fetchall("SELECT id FROM devices")]
        assert ids == [12]

    async def test_attributed_security_alert_is_kept_but_detached(
        self, db: aiosqlite.Connection
    ) -> None:
        # A decoy trip attributed to the bogus row really happened; only the
        # attribution was wrong. Device lifecycle alerts go, evidence stays.
        await _seed_device(db, BROADCAST_ID, "192.0.2.255", "FF:FF:FF:FF:FF:FF")
        trip_id = await _insert(
            db, "home_alerts", alert_type="decoy.trip", severity="high",
            title="Decoy accessed", detail="{}", source_ip="192.0.2.255",
            device_id=BROADCAST_ID, created_at=NOW,
        )
        template_id = await _insert(
            db, "mimic_templates", source_device_id=BROADCAST_ID, source_ip="192.0.2.255",
            device_category="camera", routes_json="[]", created_at=NOW, updated_at=NOW,
        )
        host_id = await _insert(
            db, "decoy_hosts", hostname="cam-a", bind_address="192.0.2.200",
            source_device_id=BROADCAST_ID, template_id=template_id,
            created_at=NOW, updated_at=NOW,
        )

        result = await remove_non_device_inventory(db, EventLog(db))

        assert (result.devices, result.alerts) == (1, 1)
        trip = await db.execute_fetchall(
            "SELECT device_id FROM home_alerts WHERE id = ?", (trip_id,)
        )
        assert [row["device_id"] for row in trip] == [None]
        template = await db.execute_fetchall(
            "SELECT source_device_id FROM mimic_templates WHERE id = ?", (template_id,)
        )
        assert [row["source_device_id"] for row in template] == [None]
        decoy_host = await db.execute_fetchall(
            "SELECT source_device_id FROM decoy_hosts WHERE id = ?", (host_id,)
        )
        assert [row["source_device_id"] for row in decoy_host] == [None]

    async def test_normal_inventory_is_untouched(self, db: aiosqlite.Connection) -> None:
        await _seed_device(db, HOST_ID, "192.0.2.10", "00:00:5E:00:53:0A")
        before = await _event_seqs(db)

        result = await remove_non_device_inventory(db, EventLog(db))

        assert (result.devices, result.alerts, result.events) == (0, 0, 0)
        assert await _event_seqs(db) == before


class TestSchemaCoverage:
    """Every reference the schema leaves to the deleter is handled.

    A foreign key with ON DELETE CASCADE or SET NULL is applied by SQLite.
    One without (NO ACTION) makes the delete fail, or with enforcement off
    leaves a row pointing at a device id SQLite may hand to the next device.
    """

    @staticmethod
    async def _unhandled_references(db: aiosqlite.Connection, parent: str) -> set[tuple]:
        references = set()
        tables = await db.execute_fetchall(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )
        for table in tables:
            name = table["name"]
            for key in await db.execute_fetchall(f"PRAGMA foreign_key_list('{name}')"):
                if key["table"] == parent and key["on_delete"] == "NO ACTION":
                    references.add((name, key["from"]))
        return references

    async def test_every_device_reference_is_handled(self, db: aiosqlite.Connection) -> None:
        assert await self._unhandled_references(db, "devices") == HANDLED_DEVICE_REFERENCES

    async def test_every_alert_reference_is_handled(self, db: aiosqlite.Connection) -> None:
        assert await self._unhandled_references(db, "home_alerts") == HANDLED_ALERT_REFERENCES
