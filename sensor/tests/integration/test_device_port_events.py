"""Every change to a device's open ports is recorded as an event.

``_persist_open_ports`` used to replace a device's rows and keep no record of
what changed. Drift evidence and the device page's history need that record,
including changes that never become an alert.
"""

from __future__ import annotations

import pathlib

import aiosqlite
import pytest

from squirrelops_home_sensor.devices.classifier import DeviceClassifier
from squirrelops_home_sensor.devices.manager import DeviceManager, ScanResult
from squirrelops_home_sensor.devices.signatures import SignatureDB
from squirrelops_home_sensor.scanner.port_scanner import PortResult

SENSOR_ROOT = pathlib.Path(__file__).resolve().parents[2]
SIGNATURES_PATH = SENSOR_ROOT / "signatures" / "device_signatures.json"
IP = "192.0.2.30"
MAC = "00:00:5E:00:53:30"


@pytest.fixture
def manager(db, event_bus) -> DeviceManager:
    classifier = DeviceClassifier(signature_db=SignatureDB.load(SIGNATURES_PATH), llm=None)
    return DeviceManager(db=db, event_bus=event_bus, classifier=classifier)


async def _device(manager: DeviceManager) -> int:
    device_id = await manager.process_scan_result(ScanResult(ip_address=IP, mac_address=MAC))
    assert device_id is not None
    return device_id


async def _events(db: aiosqlite.Connection, device_id: int) -> list[tuple]:
    cursor = await db.execute(
        "SELECT port, protocol, change, service_name, banner FROM device_port_events "
        "WHERE device_id = ? ORDER BY id",
        (device_id,),
    )
    return [tuple(row) for row in await cursor.fetchall()]


async def test_opened_closed_and_banner_changes_are_recorded(db, manager) -> None:
    device_id = await _device(manager)

    await manager.enrich_device_ports(
        IP,
        [PortResult(port=22, service_name="ssh", banner="SSH-2.0-OpenSSH_9.6")],
        device_id=device_id,
    )
    await manager.enrich_device_ports(
        IP,
        [
            PortResult(port=22, service_name="ssh", banner="SSH-2.0-dropbear_2022.83"),
            PortResult(port=80, service_name="http"),
        ],
        device_id=device_id,
    )
    await manager.enrich_device_ports(
        IP,
        [PortResult(port=80, service_name="http")],
        device_id=device_id,
    )

    assert await _events(db, device_id) == [
        (22, "tcp", "opened", "ssh", "SSH-2.0-OpenSSH_9.6"),
        (22, "tcp", "banner_changed", "ssh", "SSH-2.0-dropbear_2022.83"),
        (80, "tcp", "opened", "http", None),
        (22, "tcp", "closed", "ssh", "SSH-2.0-dropbear_2022.83"),
    ]


async def test_unchanged_ports_record_nothing(db, manager) -> None:
    device_id = await _device(manager)
    for _ in range(3):
        await manager.enrich_device_ports(
            IP, [PortResult(port=80, service_name="http")], device_id=device_id
        )
    assert await _events(db, device_id) == [(80, "tcp", "opened", "http", None)]


async def test_first_banner_on_a_known_port_is_not_a_change(db, manager) -> None:
    device_id = await _device(manager)
    await manager.enrich_device_ports(IP, [PortResult(port=22)], device_id=device_id)
    await manager.enrich_device_ports(
        IP, [PortResult(port=22, banner="SSH-2.0-OpenSSH_9.6")], device_id=device_id
    )
    assert [e[2] for e in await _events(db, device_id)] == ["opened"]


async def test_inconclusive_probe_records_no_event(db, manager) -> None:
    device_id = await _device(manager)
    await manager.enrich_device_ports(IP, [PortResult(port=22)], device_id=device_id)

    await manager.enrich_device_ports(
        IP, [], device_id=device_id, inconclusive_ports=frozenset({22})
    )

    assert [e[2] for e in await _events(db, device_id)] == ["opened"]
    cursor = await db.execute(
        "SELECT port FROM device_open_ports WHERE device_id = ?", (device_id,)
    )
    assert [row[0] for row in await cursor.fetchall()] == [22]


async def test_event_banner_is_bounded(db, manager) -> None:
    device_id = await _device(manager)
    await manager.enrich_device_ports(
        IP, [PortResult(port=22, banner="x" * 5000)], device_id=device_id
    )
    cursor = await db.execute("SELECT banner FROM device_port_events")
    assert len((await cursor.fetchone())[0]) <= 512


async def test_events_cascade_when_the_device_is_deleted(db, manager) -> None:
    device_id = await _device(manager)
    await manager.enrich_device_ports(IP, [PortResult(port=22)], device_id=device_id)

    for table in ("device_open_ports", "device_fingerprints", "device_trust"):
        await db.execute(f"DELETE FROM {table} WHERE device_id = ?", (device_id,))
    await db.execute("DELETE FROM home_alerts WHERE device_id = ?", (device_id,))
    await db.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    await db.commit()

    cursor = await db.execute("SELECT COUNT(*) FROM device_port_events")
    assert (await cursor.fetchone())[0] == 0
