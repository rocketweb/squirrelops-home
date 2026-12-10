"""An alert row and its event are stored together, or not at all.

Outbound delivery replays the event log after a restart. An alert whose row
committed without its ``alert.new`` or ``alert.updated`` event would stay on
the sensor and never reach a receiver. Each test kills the process at the
point where the event leaves the recorder, after the alert row is stored,
then starts a fresh dispatcher on the same database file the way the sensor
starts after a crash.

Addresses are documentation addresses; MACs use the 00:00:5e:00:53 prefix.
"""

from __future__ import annotations

from typing import Any

import aiosqlite
import pytest

from squirrelops_home_sensor.alerts.bait_followed import BaitFollowedRecorder
from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
from squirrelops_home_sensor.alerts.device_handler import DeviceAlertHandler
from squirrelops_home_sensor.db.coordinator import connect_database
from squirrelops_home_sensor.db.schema import create_all_tables
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from tests.integration.outbox_harness import delivered_after_restart

SOURCE_IP = "192.0.2.60"
SOURCE_MAC = "00:00:5e:00:53:60"
NOW = "2026-12-05T10:00:00.000000Z"


class Crash(BaseException):
    """The sensor process dying at this point."""


@pytest.fixture
async def file_db(tmp_path):
    conn = await connect_database(str(tmp_path / "squirrelops.db"))
    conn.row_factory = aiosqlite.Row
    await conn.execute("PRAGMA foreign_keys = ON")
    await create_all_tables(conn)
    yield conn
    await conn.close()


@pytest.fixture
def crash_on_alert_fan_out(monkeypatch):
    """Kill the process wherever an alert event leaves the recorder.

    That is the event's own append, if it is written after the alert row,
    or the fan-out to subscribers after the commit that stored both.
    """
    append = EventLog.append
    broadcast = EventBus._broadcast

    async def crashing_append(self, event_type, payload, source_id=None):
        if event_type.startswith("alert."):
            raise Crash
        return await append(self, event_type, payload, source_id=source_id)

    def crashing_broadcast(self, seq, event_type, payload, source_id):
        if event_type.startswith("alert."):
            raise Crash
        return broadcast(self, seq, event_type, payload, source_id)

    armed = {"on": False}

    def arm() -> None:
        if not armed["on"]:
            monkeypatch.setattr(EventLog, "append", crashing_append)
            monkeypatch.setattr(EventBus, "_broadcast", crashing_broadcast)
            armed["on"] = True

    return arm


async def _trip(handler: DecoyAlertHandler, seq: int, port: int) -> None:
    await handler._on_decoy_event(
        {
            "seq": seq,
            "event_type": "decoy.trip",
            "payload": {
                "source_ip": SOURCE_IP,
                "source_port": 40000 + seq,
                "dest_port": port,
                "protocol": "tcp",
                "timestamp": NOW,
            },
        }
    )


async def _alert_ids(db) -> list[int]:
    cursor = await db.execute("SELECT id FROM home_alerts ORDER BY id")
    return [int(row["id"]) for row in await cursor.fetchall()]


@pytest.mark.asyncio
async def test_a_new_decoy_trip_alert_survives_a_crash_before_fan_out(
    file_db, crash_on_alert_fan_out
) -> None:
    handler = DecoyAlertHandler(db=file_db, event_bus=EventBus(EventLog(file_db)))
    crash_on_alert_fan_out()

    with pytest.raises(Crash):
        await _trip(handler, 1, 22)

    [alert_id] = await _alert_ids(file_db)
    sent = await delivered_after_restart(file_db)
    assert [(item["event_type"], item["id"]) for item in sent] == [("alert.new", alert_id)]


@pytest.mark.asyncio
async def test_a_folded_decoy_trip_escalation_survives_a_crash_before_fan_out(
    file_db, crash_on_alert_fan_out
) -> None:
    handler = DecoyAlertHandler(db=file_db, event_bus=EventBus(EventLog(file_db)))
    await _trip(handler, 1, 22)
    crash_on_alert_fan_out()

    with pytest.raises(Crash):
        await _trip(handler, 2, 80)

    [alert_id] = await _alert_ids(file_db)
    cursor = await file_db.execute("SELECT title FROM home_alerts")
    title = (await cursor.fetchone())["title"]
    assert title.startswith("Port scan")
    sent = await delivered_after_restart(file_db)
    # The receiver hears of the alert once, already showing the escalation.
    assert [(item["id"], item["title"]) for item in sent] == [(alert_id, title)]


@pytest.mark.asyncio
async def test_a_bait_followed_alert_survives_a_crash_before_fan_out(
    file_db, crash_on_alert_fan_out
) -> None:
    await file_db.execute(
        """INSERT INTO decoys (id, name, decoy_type, bind_address, port, status, config,
           created_at, updated_at)
           VALUES (9, 'Dev Server', 'dev_server', '192.0.2.10', 3000, 'active', '{}', ?, ?)""",
        (NOW, NOW),
    )
    cursor = await file_db.execute(
        """INSERT INTO planted_credentials (credential_type, credential_value,
           planted_location, decoy_id, created_at)
           VALUES ('env_file', 'example-only', '.env', 9, ?)""",
        (NOW,),
    )
    credential_id = int(cursor.lastrowid)
    # The lookup's own event, which the evidence row points to.
    await file_db.execute(
        "INSERT INTO events (seq, event_type, payload, created_at) "
        "VALUES (1, 'decoy.bait_followed', '{}', ?)",
        (NOW,),
    )
    await file_db.commit()
    recorder = BaitFollowedRecorder(db=file_db, event_bus=EventBus(EventLog(file_db)))
    crash_on_alert_fan_out()

    with pytest.raises(Crash):
        await recorder.record(
            {
                "source_ip": SOURCE_IP,
                "source_mac": SOURCE_MAC,
                "honey_name": "db-example-01",
                "credential_id": credential_id,
                "timestamp": NOW,
            },
            source_event_seq=1,
        )

    [alert_id] = await _alert_ids(file_db)
    sent = await delivered_after_restart(file_db)
    assert [(item["event_type"], item["id"]) for item in sent] == [("alert.new", alert_id)]


@pytest.mark.asyncio
async def test_a_device_alert_survives_a_crash_before_fan_out(
    file_db, crash_on_alert_fan_out
) -> None:
    cursor = await file_db.execute(
        """INSERT INTO devices (ip_address, mac_address, hostname, first_seen, last_seen)
           VALUES (?, ?, 'test-host-d', ?, ?)""",
        (SOURCE_IP, SOURCE_MAC, NOW, NOW),
    )
    device_id = int(cursor.lastrowid)
    await file_db.commit()
    bus = EventBus(EventLog(file_db))
    handler = DeviceAlertHandler(db=file_db, event_bus=bus)
    crash_on_alert_fan_out()

    with pytest.raises(Crash):
        await handler._on_device_event(
            {
                "seq": 1,
                "event_type": "device.new",
                "payload": _device_payload(device_id),
            }
        )

    [alert_id] = await _alert_ids(file_db)
    sent = await delivered_after_restart(file_db)
    assert [(item["event_type"], item["id"]) for item in sent] == [("alert.new", alert_id)]


def _device_payload(device_id: int) -> dict[str, Any]:
    return {
        "id": device_id,
        "trust_status": "unknown",
        "ip_address": SOURCE_IP,
        "mac_address": SOURCE_MAC,
        "hostname": "test-host-d",
    }
