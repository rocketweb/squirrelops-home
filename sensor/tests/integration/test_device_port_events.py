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
from squirrelops_home_sensor.scanner.port_scanner import (
    PortResult,
    _sanitize_banner,
    banner_identity,
)

SENSOR_ROOT = pathlib.Path(__file__).resolve().parents[2]
SIGNATURES_PATH = SENSOR_ROOT / "signatures" / "device_signatures.json"
IP = "192.0.2.30"
MAC = "00:00:5E:00:53:30"


@pytest.fixture
def manager(db, event_bus) -> DeviceManager:
    classifier = DeviceClassifier(signature_db=SignatureDB.load(SIGNATURES_PATH), llm=None)
    return DeviceManager(db=db, event_bus=event_bus, classifier=classifier)


def _seen(port: int, raw: bytes, service_name: str | None = None) -> PortResult:
    """A PortResult built from raw bytes the way the scanner builds one."""
    return PortResult(
        port=port,
        service_name=service_name,
        banner=_sanitize_banner(raw) or None,
        banner_identity=banner_identity(raw),
    )


def _http(date: str, server: str = "nginx/1.24.0") -> bytes:
    return (
        "HTTP/1.1 200 OK\r\n"
        f"Date: {date}\r\n"
        f"Server: {server}\r\n"
        "Content-Type: text/html\r\n\r\n"
    ).encode()


def _mysql_greeting(version: bytes, scramble: bytes, thread_id: int) -> bytes:
    body = (
        b"\x0a" + version + b"\x00" + thread_id.to_bytes(4, "little")
        + scramble[:8] + b"\x00" + b"\xff\xf7\x08\x02\x00\xff\x81\x15"
        + b"\x00" * 10 + scramble[8:] + b"\x00" + b"caching_sha2_password\x00"
    )
    return len(body).to_bytes(3, "little") + b"\x00" + body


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
        [_seen(22, b"SSH-2.0-OpenSSH_9.6\r\n", "ssh")],
        device_id=device_id,
    )
    await manager.enrich_device_ports(
        IP,
        [
            _seen(22, b"SSH-2.0-dropbear_2022.83\r\n", "ssh"),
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
        IP, [_seen(22, b"SSH-2.0-OpenSSH_9.6\r\n")], device_id=device_id
    )
    assert [e[2] for e in await _events(db, device_id)] == ["opened"]


async def test_http_date_alone_is_not_a_banner_change(db, manager) -> None:
    device_id = await _device(manager)
    for second in range(3):
        await manager.enrich_device_ports(
            IP,
            [_seen(80, _http(f"Fri, 04 Dec 2026 16:21:0{second} GMT"), "http")],
            device_id=device_id,
        )
    assert [e[2] for e in await _events(db, device_id)] == ["opened"]


async def test_http_server_change_is_a_banner_change(db, manager) -> None:
    device_id = await _device(manager)
    await manager.enrich_device_ports(
        IP, [_seen(80, _http("Fri, 04 Dec 2026 16:21:00 GMT"), "http")], device_id=device_id
    )
    await manager.enrich_device_ports(
        IP,
        [_seen(80, _http("Fri, 04 Dec 2026 16:22:00 GMT", "nginx/1.27.3"), "http")],
        device_id=device_id,
    )
    assert [e[2] for e in await _events(db, device_id)] == ["opened", "banner_changed"]


async def test_mysql_scramble_alone_is_not_a_banner_change(db, manager) -> None:
    device_id = await _device(manager)
    for thread_id, scramble in enumerate((b"A" * 20, b"B" * 20, b"C" * 20), start=7):
        await manager.enrich_device_ports(
            IP,
            [_seen(3306, _mysql_greeting(b"8.4.11", scramble, thread_id), "mysql")],
            device_id=device_id,
        )
    assert [e[2] for e in await _events(db, device_id)] == ["opened"]


async def test_mysql_version_change_is_a_banner_change(db, manager) -> None:
    device_id = await _device(manager)
    await manager.enrich_device_ports(
        IP, [_seen(3306, _mysql_greeting(b"8.0.46", b"A" * 20, 7), "mysql")], device_id=device_id
    )
    await manager.enrich_device_ports(
        IP, [_seen(3306, _mysql_greeting(b"8.4.11", b"B" * 20, 8), "mysql")], device_id=device_id
    )
    assert [e[2] for e in await _events(db, device_id)] == ["opened", "banner_changed"]


async def test_port_stored_before_identities_existed_records_no_change(db, manager) -> None:
    device_id = await _device(manager)
    await manager.enrich_device_ports(IP, [_seen(80, _http("x"), "http")], device_id=device_id)
    await db.execute(
        "UPDATE device_open_ports SET banner = 'old raw banner', banner_identity = NULL "
        "WHERE device_id = ?",
        (device_id,),
    )
    await db.commit()

    await manager.enrich_device_ports(IP, [_seen(80, _http("y"), "http")], device_id=device_id)

    assert [e[2] for e in await _events(db, device_id)] == ["opened"]
    cursor = await db.execute(
        "SELECT banner_identity FROM device_open_ports WHERE device_id = ?", (device_id,)
    )
    assert (await cursor.fetchone())[0] == "HTTP/1.1 200 OK | Server: nginx/1.24.0"


async def test_ports_verified_open_since_ignores_preserved_ports(db, manager) -> None:
    from datetime import UTC, datetime, timedelta

    device_id = await _device(manager)
    await manager.enrich_device_ports(IP, [_seen(3306, b"")], device_id=device_id)
    now = datetime.now(UTC)

    assert await manager.ports_verified_open_since([device_id], [3306], now - timedelta(hours=1)) == {
        device_id: frozenset({3306})
    }
    assert await manager.ports_verified_open_since([device_id], [3306], now + timedelta(seconds=1)) == {}
    assert await manager.ports_verified_open_since([device_id], [22], now - timedelta(hours=1)) == {}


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
