"""ARP entries that are not hosts never enter device inventory.

macOS ``arp -an`` lists the LAN's directed broadcast with MAC
ff:ff:ff:ff:ff:ff. Before the inventory boundary applied the sighting rule,
that entry became a device and raised "New device: FF:FF:FF:FF:FF:FF".

Addresses are documentation ranges only (RFC 5737, RFC 7042).
"""

from __future__ import annotations

import ipaddress
import pathlib
from unittest.mock import AsyncMock

import aiosqlite
import pytest

from squirrelops_home_sensor.alerts.device_handler import DeviceAlertHandler
from squirrelops_home_sensor.db.coordinator import connect_database
from squirrelops_home_sensor.db.migrations import apply_migrations
from squirrelops_home_sensor.devices.classifier import DeviceClassifier
from squirrelops_home_sensor.devices.manager import DeviceManager, ScanResult
from squirrelops_home_sensor.devices.signatures import SignatureDB
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from squirrelops_home_sensor.privileged.helper import PrivilegedOperations
from squirrelops_home_sensor.scanner.loop import ScanLoop
from squirrelops_home_sensor.scanner.mdns_browser import MDNSBrowser
from squirrelops_home_sensor.scanner.port_scanner import PortScanner
from squirrelops_home_sensor.scanner.ssdp_scanner import SSDPScanner
from tests.integration.outbox_harness import settle

SENSOR_ROOT = pathlib.Path(__file__).resolve().parents[2]
SIGNATURES_PATH = SENSOR_ROOT / "signatures" / "device_signatures.json"

SUBNET = "192.0.2.0/24"
HOST = ("192.0.2.10", "0:0:5e:0:53:a")
SENSOR_MAC = "00:00:5E:00:53:FE"
BROADCAST = ("192.0.2.255", "ff:ff:ff:ff:ff:ff")


@pytest.fixture
async def db():
    conn = await connect_database(":memory:")
    conn.row_factory = aiosqlite.Row
    await conn.execute("PRAGMA foreign_keys = ON")
    await apply_migrations(conn)
    yield conn
    await conn.close()


@pytest.fixture
def event_bus(db: aiosqlite.Connection) -> EventBus:
    return EventBus(EventLog(db))


@pytest.fixture
def alert_handler(db: aiosqlite.Connection, event_bus: EventBus) -> DeviceAlertHandler:
    handler = DeviceAlertHandler(db=db, event_bus=event_bus)
    handler.subscribe_to(event_bus)
    return handler


@pytest.fixture
def manager(db: aiosqlite.Connection, event_bus: EventBus) -> DeviceManager:
    classifier = DeviceClassifier(signature_db=SignatureDB.load(SIGNATURES_PATH), llm=None)
    return DeviceManager(db=db, event_bus=event_bus, classifier=classifier)


async def _settle() -> None:
    # The event bus delivers committed events to subscribers as tasks.
    await settle()


async def _device_ips(db: aiosqlite.Connection) -> list[str]:
    rows = await db.execute_fetchall("SELECT ip_address FROM devices ORDER BY id")
    return [row["ip_address"] for row in rows]


async def _alert_ips(db: aiosqlite.Connection) -> list[str]:
    rows = await db.execute_fetchall("SELECT source_ip FROM home_alerts ORDER BY id")
    return [row["source_ip"] for row in rows]


class TestInventoryBoundary:
    async def test_broadcast_sighting_creates_no_device_and_no_alert(
        self,
        db: aiosqlite.Connection,
        manager: DeviceManager,
        alert_handler: DeviceAlertHandler,
    ) -> None:
        assert await manager.process_scan_result(ScanResult(*BROADCAST)) is None
        await _settle()

        assert await _device_ips(db) == []
        assert manager.get_known_devices() == []
        assert await _alert_ips(db) == []
        events = await db.execute_fetchall("SELECT event_type FROM events")
        assert [row["event_type"] for row in events] == []

    async def test_normal_sighting_still_becomes_a_device_with_an_alert(
        self,
        db: aiosqlite.Connection,
        manager: DeviceManager,
        alert_handler: DeviceAlertHandler,
    ) -> None:
        # Guards the test above: the same pipeline does raise New Device.
        assert await manager.process_scan_result(ScanResult(*HOST)) is not None
        await _settle()

        assert await _device_ips(db) == [HOST[0]]
        assert await _alert_ips(db) == [HOST[0]]

    async def test_multicast_mac_sighting_is_not_a_device(
        self, db: aiosqlite.Connection, manager: DeviceManager
    ) -> None:
        sighting = ScanResult("192.0.2.20", "01:00:5e:00:53:01")
        assert await manager.process_scan_result(sighting) is None
        assert await _device_ips(db) == []

    async def test_subnet_broadcast_with_unicast_mac_is_not_a_device_once_subnet_known(
        self, db: aiosqlite.Connection, manager: DeviceManager
    ) -> None:
        sighting = ScanResult("192.0.2.255", "00:00:5E:00:53:20")
        manager.set_monitored_network(ipaddress.IPv4Network(SUBNET))
        assert await manager.process_scan_result(sighting) is None
        assert await _device_ips(db) == []

    async def test_known_device_is_not_moved_to_a_rejected_address(
        self, db: aiosqlite.Connection, manager: DeviceManager
    ) -> None:
        device_id = await manager.process_scan_result(ScanResult(*HOST))
        manager.set_monitored_network(ipaddress.IPv4Network(SUBNET))

        assert await manager.process_scan_result(ScanResult("192.0.2.255", HOST[1])) is None

        rows = await db.execute_fetchall("SELECT id, ip_address FROM devices")
        assert [(row["id"], row["ip_address"]) for row in rows] == [(device_id, HOST[0])]


def _scan_loop(
    manager: DeviceManager,
    event_bus: EventBus,
    arp_results: list[tuple[str, str]],
    *,
    subnet: str = SUBNET,
) -> tuple[ScanLoop, AsyncMock]:
    ops = AsyncMock(spec=PrivilegedOperations)
    ops.local_interface_macs.return_value = {SENSOR_MAC}
    ops.arp_scan.return_value = arp_results
    port_scanner = AsyncMock(spec=PortScanner)
    port_scanner.scan_with_banners.return_value = {}
    mdns = AsyncMock(spec=MDNSBrowser)
    mdns.browse.return_value = []
    ssdp = AsyncMock(spec=SSDPScanner)
    ssdp.scan.return_value = []
    loop = ScanLoop(
        device_manager=manager,
        event_bus=event_bus,
        privileged_ops=ops,
        subnet=subnet,
        scan_interval=60,
        port_scanner=port_scanner,
        mdns_browser=mdns,
        ssdp_scanner=ssdp,
    )
    return loop, port_scanner


class TestScanLoopBoundary:
    async def test_arp_snapshot_with_broadcast_and_multicast_inventories_only_hosts(
        self,
        db: aiosqlite.Connection,
        manager: DeviceManager,
        event_bus: EventBus,
        alert_handler: DeviceAlertHandler,
    ) -> None:
        loop, port_scanner = _scan_loop(
            manager,
            event_bus,
            [
                HOST,
                BROADCAST,
                ("192.0.2.0", "00:00:5E:00:53:21"),
                ("192.0.2.30", "1:0:5e:0:53:1"),
            ],
        )

        await loop.run_single_scan()
        await _settle()

        assert await _device_ips(db) == [HOST[0]]
        assert await _alert_ips(db) == [HOST[0]]
        assert port_scanner.scan_with_banners.call_args.kwargs["targets"] == [HOST[0]]

    def test_explicit_subnet_is_the_known_monitored_network(
        self, manager: DeviceManager, event_bus: EventBus
    ) -> None:
        loop, _ = _scan_loop(manager, event_bus, [], subnet=SUBNET)
        assert loop.monitored_network == ipaddress.IPv4Network(SUBNET)
        assert manager.monitored_network == ipaddress.IPv4Network(SUBNET)

    def test_auto_subnet_guess_is_not_a_known_monitored_network(
        self,
        manager: DeviceManager,
        event_bus: EventBus,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # "auto" without a helper-verified LAN assumes a /24. On a wider LAN
        # the /24's edges are real hosts, so they are not rejected.
        monkeypatch.setattr(
            "squirrelops_home_sensor.scanner.loop._resolve_subnet",
            lambda subnet: SUBNET if subnet == "auto" else subnet,
        )
        loop, _ = _scan_loop(manager, event_bus, [], subnet="auto")
        assert loop.subnet == SUBNET
        assert loop.monitored_network is None
        assert manager.monitored_network is None
