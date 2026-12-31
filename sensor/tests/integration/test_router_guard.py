"""Router Guard: gateway, DHCP, DNS and IPv6 router identity pins.

Addresses are documentation values only (192.0.2.0/24, 2001:db8::/32, MAC
prefix 00:00:5e:00:53).
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import aiosqlite
import pytest

from squirrelops_home_sensor.alerts.incidents import IncidentGrouper
from squirrelops_home_sensor.api.routes_alerts import mark_alert_read
from squirrelops_home_sensor.db.coordinator import connect_database, transaction
from squirrelops_home_sensor.db.migrations import apply_migrations
from squirrelops_home_sensor.db.schema import SCHEMA_VERSION
from squirrelops_home_sensor.devices.classifier import DeviceClassifier
from squirrelops_home_sensor.devices.manager import DeviceManager
from squirrelops_home_sensor.devices.signatures import SignatureDB
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from squirrelops_home_sensor.privileged.helper import PrivilegedOperations
from squirrelops_home_sensor.scanner.loop import ScanLoop
from squirrelops_home_sensor.scanner.mdns_browser import MDNSBrowser
from squirrelops_home_sensor.scanner.port_scanner import PortScanner
from squirrelops_home_sensor.scanner.ssdp_scanner import SSDPScanner
from squirrelops_home_sensor.security.analyzer import SecurityInsightAnalyzer
from squirrelops_home_sensor.security.network_identity import (
    DHCP_SERVER,
    DNS_RESOLVER,
    GATEWAY,
    IPV6_ROUTER,
    AcceptError,
    Claimant,
    HostSnapshot,
    NetworkIdentityMonitor,
    Observation,
    RouterAdvertisement,
    dhcp_value,
    dns_value,
    ipv6_value,
    observation_lifetime,
    snapshot_from_sidecar,
)
from tests.integration.outbox_harness import Clock, Endpoint, make_dispatcher, settle

from .test_scan_loop import SIGNATURES_PATH

SENSOR_MAC = "00:00:5E:00:53:FE"
GATEWAY_IP = "192.0.2.1"
ROUTER_MAC = "00:00:5E:00:53:01"
ATTACKER_IP = "192.0.2.66"
ATTACKER_MAC = "00:00:5E:00:53:66"
LAPTOP_IP = "192.0.2.20"
LAPTOP_MAC = "00:00:5E:00:53:20"
FINGERPRINT = "sha256:" + "ab" * 32


class FakeHostObserver:
    """A host observer whose answers the test sets directly."""

    def __init__(self, gateway_ip: str | None = GATEWAY_IP) -> None:
        self.snapshot = HostSnapshot.unknown("not set", gateway_ip=gateway_ip)

    async def observe(self, neighbors: Mapping[str, str]) -> HostSnapshot:
        return self.snapshot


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
def published(event_bus: EventBus) -> list[dict]:
    events: list[dict] = []

    async def record(event: dict) -> None:
        events.append(event)

    event_bus.subscribe(["alert.new", "alert.updated"], record)
    return events


@pytest.fixture
def host() -> FakeHostObserver:
    return FakeHostObserver()


@pytest.fixture
def monitor(db, event_bus, host) -> NetworkIdentityMonitor:
    return NetworkIdentityMonitor(db, event_bus, host)


@pytest.fixture
def mock_ops() -> AsyncMock:
    ops = AsyncMock(spec=PrivilegedOperations)
    ops.local_interface_macs.return_value = {SENSOR_MAC}
    ops.arp_scan.return_value = [
        (GATEWAY_IP, ROUTER_MAC),
        (LAPTOP_IP, LAPTOP_MAC),
    ]
    return ops


@pytest.fixture
def scan_loop(db, event_bus, mock_ops, monitor) -> ScanLoop:
    classifier = DeviceClassifier(signature_db=SignatureDB.load(SIGNATURES_PATH), llm=None)
    manager = DeviceManager(db=db, event_bus=event_bus, classifier=classifier)
    port_scanner = AsyncMock(spec=PortScanner)
    port_scanner.scan_with_banners.return_value = {}
    mdns = AsyncMock(spec=MDNSBrowser)
    mdns.browse.return_value = []
    ssdp = AsyncMock(spec=SSDPScanner)
    ssdp.scan.return_value = []
    return ScanLoop(
        device_manager=manager,
        event_bus=event_bus,
        privileged_ops=mock_ops,
        subnet="192.0.2.0/24",
        scan_interval=1,
        port_scanner=port_scanner,
        mdns_browser=mdns,
        ssdp_scanner=ssdp,
        security_analyzer=SecurityInsightAnalyzer(db=db, event_bus=event_bus),
        network_identity_monitor=monitor,
    )


async def _alerts(db: aiosqlite.Connection, alert_type: str) -> list[aiosqlite.Row]:
    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE alert_type = ? ORDER BY id", (alert_type,)
    )
    return list(await cursor.fetchall())


async def _active_pin(db: aiosqlite.Connection, kind: str) -> aiosqlite.Row | None:
    cursor = await db.execute(
        "SELECT * FROM network_identity_pins WHERE kind = ? AND superseded_at IS NULL",
        (kind,),
    )
    return await cursor.fetchone()


def _new_events(published: list[dict], alert_type: str) -> list[dict]:
    return [
        event
        for event in published
        if event["event_type"] == "alert.new" and event["payload"]["alert_type"] == alert_type
    ]


# -- Gateway ----------------------------------------------------------


class TestGateway:
    async def test_first_scan_pins_the_gateway_without_alerting(
        self, scan_loop, db, published
    ) -> None:
        await scan_loop.run_single_scan()

        pin = await _active_pin(db, GATEWAY)
        assert pin is not None
        assert json.loads(pin["value"]) == {"ip": GATEWAY_IP, "mac": ROUTER_MAC}
        assert pin["accepted_by"] is None
        assert await _alerts(db, "security.router_impersonation") == []

    async def test_gateway_mac_change_raises_one_critical_alert(
        self, scan_loop, db, mock_ops, published
    ) -> None:
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [
            (GATEWAY_IP, ATTACKER_MAC),
            (LAPTOP_IP, LAPTOP_MAC),
        ]

        await scan_loop.run_single_scan()
        await scan_loop.run_single_scan()

        alerts = await _alerts(db, "security.router_impersonation")
        assert len(alerts) == 1
        assert alerts[0]["severity"] == "critical"
        assert alerts[0]["issue_key"] == "netid:gateway"
        assert alerts[0]["source_mac"] == ATTACKER_MAC
        detail = json.loads(alerts[0]["detail"])
        assert detail["pinned"] == {"ip": GATEWAY_IP, "mac": ROUTER_MAC}
        assert detail["observed"] == {"ip": GATEWAY_IP, "mac": ATTACKER_MAC}
        assert len(_new_events(published, "security.router_impersonation")) == 1

    async def test_a_second_impersonator_changes_what_is_notified(
        self, scan_loop, db, mock_ops, published
    ) -> None:
        # The dispatcher re-notifies an updated alert only when its severity
        # or title changes. A different claimant is a material change, so it
        # must change the title, or the operator never hears about it.
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [(GATEWAY_IP, ATTACKER_MAC), (LAPTOP_IP, LAPTOP_MAC)]
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [
            (GATEWAY_IP, "00:00:5E:00:53:67"),
            (LAPTOP_IP, LAPTOP_MAC),
        ]
        await scan_loop.run_single_scan()

        events = [
            event["payload"]
            for event in published
            if event["event_type"] in ("alert.new", "alert.updated")
            and event["payload"]["alert_type"] == "security.router_impersonation"
        ]
        assert len(events) == 2
        assert events[0]["title"] != events[1]["title"]
        assert ATTACKER_MAC in events[0]["title"]
        assert "00:00:5E:00:53:67" in events[1]["title"]

    async def test_a_different_pair_of_gateway_claimants_changes_the_title(
        self, scan_loop, db, mock_ops, published
    ) -> None:
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [(GATEWAY_IP, ROUTER_MAC), (GATEWAY_IP, ATTACKER_MAC)]
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [
            (GATEWAY_IP, ROUTER_MAC),
            (GATEWAY_IP, "00:00:5E:00:53:67"),
        ]
        await scan_loop.run_single_scan()

        titles = [
            event["payload"]["title"]
            for event in published
            if event["event_type"] in ("alert.new", "alert.updated")
            and event["payload"]["alert_type"] == "security.router_impersonation"
        ]
        assert len(titles) == 2
        assert titles[0] != titles[1]

    async def test_same_change_after_accept_raises_nothing(
        self, scan_loop, db, mock_ops, monitor, published
    ) -> None:
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [
            (GATEWAY_IP, ATTACKER_MAC),
            (LAPTOP_IP, LAPTOP_MAC),
        ]
        await scan_loop.run_single_scan()

        result = await monitor.accept(
            GATEWAY, {"ip": GATEWAY_IP, "mac": ATTACKER_MAC}, accepted_by=FINGERPRINT
        )
        await scan_loop.run_single_scan()
        await scan_loop.run_single_scan()

        alerts = await _alerts(db, "security.router_impersonation")
        assert len(alerts) == 1
        assert result.resolved_alert_id == alerts[0]["id"]
        assert alerts[0]["device_count"] == 0
        assert alerts[0]["actioned_at"] is not None
        assert alerts[0]["action_note"] == "Accepted as an intended change"
        pin = await _active_pin(db, GATEWAY)
        assert pin["accepted_by"] == FINGERPRINT
        assert json.loads(pin["value"])["mac"] == ATTACKER_MAC
        history = await (
            await db.execute("SELECT COUNT(*) FROM network_identity_pins WHERE kind = 'gateway'")
        ).fetchone()
        assert history[0] == 2

    async def test_gateway_claimed_by_several_macs_is_split_from_arp_alert(
        self, scan_loop, db, mock_ops
    ) -> None:
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [
            (GATEWAY_IP, ROUTER_MAC),
            (GATEWAY_IP, ATTACKER_MAC),
            ("192.0.2.30", "00:00:5E:00:53:30"),
            ("192.0.2.30", "00:00:5E:00:53:31"),
        ]

        await scan_loop.run_single_scan()

        impersonation = await _alerts(db, "security.router_impersonation")
        assert len(impersonation) == 1
        assert impersonation[0]["severity"] == "critical"
        detail = json.loads(impersonation[0]["detail"])
        assert detail["observed"] == {
            "ip": GATEWAY_IP,
            "macs": [ROUTER_MAC, ATTACKER_MAC],
        }
        assert detail["acceptable"] is False
        assert detail["pinned_device"] is not None

        arp = await _alerts(db, "security.arp_conflict")
        assert len(arp) == 1
        conflicts = json.loads(arp[0]["detail"])["conflicts"]
        assert [c["ip_addresses"] for c in conflicts] == [["192.0.2.30"]]
        assert all(GATEWAY_IP not in c["ip_addresses"] for c in conflicts)

    async def test_poisoned_cache_names_the_claimant_by_its_own_address(
        self, scan_loop, db, mock_ops
    ) -> None:
        """A host ARP cache holds one MAC per IP, so a poisoned cache shows the
        attacker's MAC at the gateway IP and at its own IP."""
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [
            (GATEWAY_IP, ATTACKER_MAC),
            (ATTACKER_IP, ATTACKER_MAC),
            (LAPTOP_IP, LAPTOP_MAC),
        ]

        await scan_loop.run_single_scan()

        alerts = await _alerts(db, "security.router_impersonation")
        assert len(alerts) == 1
        assert alerts[0]["source_ip"] == ATTACKER_IP
        assert alerts[0]["source_mac"] == ATTACKER_MAC
        assert await _alerts(db, "security.arp_conflict") == []

    async def test_gateway_that_does_not_answer_neither_raises_nor_clears(
        self, scan_loop, db, mock_ops
    ) -> None:
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [(GATEWAY_IP, ATTACKER_MAC)]
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [(LAPTOP_IP, LAPTOP_MAC)]

        await scan_loop.run_single_scan()

        alerts = await _alerts(db, "security.router_impersonation")
        assert len(alerts) == 1
        assert alerts[0]["device_count"] == 1

    async def test_return_to_the_pinned_router_resolves_the_alert(
        self, scan_loop, db, mock_ops
    ) -> None:
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [(GATEWAY_IP, ATTACKER_MAC)]
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [(GATEWAY_IP, ROUTER_MAC)]

        await scan_loop.run_single_scan()

        alerts = await _alerts(db, "security.router_impersonation")
        assert alerts[0]["device_count"] == 0
        assert alerts[0]["title"].startswith("Resolved:")

    async def test_unknown_gateway_address_routes_everything_to_arp_alert(
        self, scan_loop, db, mock_ops, host
    ) -> None:
        host.snapshot = HostSnapshot.unknown("no route", gateway_ip=None)
        mock_ops.arp_scan.return_value = [
            (GATEWAY_IP, ROUTER_MAC),
            (GATEWAY_IP, ATTACKER_MAC),
        ]

        await scan_loop.run_single_scan()

        assert await _alerts(db, "security.router_impersonation") == []
        assert len(await _alerts(db, "security.arp_conflict")) == 1
        assert await _active_pin(db, GATEWAY) is None

    async def test_monitor_failure_keeps_gateway_conflicts_in_arp_alert(
        self, scan_loop, db, mock_ops, monitor, monkeypatch
    ) -> None:
        monkeypatch.setattr(monitor, "observe_cycle", AsyncMock(side_effect=RuntimeError("boom")))
        mock_ops.arp_scan.return_value = [
            (GATEWAY_IP, ROUTER_MAC),
            (GATEWAY_IP, ATTACKER_MAC),
        ]

        await scan_loop.run_single_scan()

        arp = await _alerts(db, "security.arp_conflict")
        assert len(arp) == 1
        conflicts = json.loads(arp[0]["detail"])["conflicts"]
        assert conflicts[0]["ip_addresses"] == [GATEWAY_IP]


# -- Host-observed identities ----------------------------------------


def _dns(*resolvers: str, macs: Mapping[str, str] | None = None) -> Observation:
    macs = macs or {}
    return Observation(
        kind=DNS_RESOLVER,
        value=dns_value(resolvers),
        claimants=tuple(Claimant(ip=r, mac=macs.get(r)) for r in resolvers),
    )


def _routers(*routers: tuple[str, str | None], absence_reliable: bool = True) -> Observation:
    return Observation(
        kind=IPV6_ROUTER,
        value=ipv6_value(routers),
        claimants=tuple(Claimant(ip=a, mac=m) for a, m in routers),
        absence_reliable=absence_reliable,
    )


def _dhcp(server: str, mac: str | None) -> Observation:
    return Observation(
        kind=DHCP_SERVER,
        value=dhcp_value([server]),
        claimants=(Claimant(ip=server, mac=mac),),
    )


class TestHostObservations:
    async def test_unknown_observation_neither_raises_nor_clears(self, monitor, db) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_dns("198.51.100.53"))
        assert len(await _alerts(db, "security.dns_changed")) == 1

        await monitor.evaluate(Observation.unknown(DNS_RESOLVER, "scutil failed"))

        alerts = await _alerts(db, "security.dns_changed")
        assert len(alerts) == 1
        assert alerts[0]["device_count"] == 1

    async def test_unknown_first_observation_does_not_pin(self, monitor, db) -> None:
        await monitor.evaluate(Observation.unknown(DHCP_SERVER, "no lease"))
        assert await _active_pin(db, DHCP_SERVER) is None

    async def test_resolved_upstream_change_raises_alert_behind_stable_stub(
        self, monitor, db, tmp_path
    ) -> None:
        from squirrelops_home_sensor.privileged.network_identity_probe import read_resolvers

        stub, upstream = tmp_path / "resolv.conf", tmp_path / "upstream"
        stub.write_text("nameserver 127.0.0.53\n")
        for resolver in (GATEWAY_IP, "198.51.100.53"):
            upstream.write_text(f"nameserver {resolver}\n")
            servers = read_resolvers(stub, upstream=upstream)
            assert servers is not None and servers == [resolver]
            await monitor.evaluate(_dns(*servers))
        (alert,) = await _alerts(db, "security.dns_changed")
        assert alert["severity"] == "high"
        assert alert["title"] == "DNS resolver changed to 198.51.100.53"

    async def test_resolver_change_raises_high_alert(self, monitor, db) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_dns("198.51.100.53"))

        alerts = await _alerts(db, "security.dns_changed")
        assert alerts[0]["severity"] == "high"
        assert alerts[0]["issue_key"] == "netid:dns"
        assert alerts[0]["title"] == "DNS resolver changed to 198.51.100.53"

    async def test_link_local_v6_resolver_on_v4_only_pin_is_called_out(self, monitor, db) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_dns(GATEWAY_IP, "fe80::66"))

        alerts = await _alerts(db, "security.dns_changed")
        assert "IPv6 link-local DNS resolver fe80::66" in alerts[0]["title"]
        assert "no IPv6 resolver" in alerts[0]["title"]

    async def test_subset_of_pinned_resolvers_is_not_a_change(self, monitor, db) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP, "198.51.100.53"))
        await monitor.evaluate(_dns(GATEWAY_IP))
        assert await _alerts(db, "security.dns_changed") == []

    async def test_ipv6_router_on_a_lan_that_had_none(self, monitor, db) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_routers(("fe80::66", ATTACKER_MAC)))

        alerts = await _alerts(db, "security.rogue_ipv6_router")
        assert len(alerts) == 1
        assert alerts[0]["title"] == (
            f"IPv6 router fe80::66 ({ATTACKER_MAC}) appeared on a network that had none"
        )
        assert alerts[0]["severity"] == "high"

    async def test_unreliable_empty_router_window_does_not_clear(self, monitor, db) -> None:
        # "No router" was pinned from a complete window; the source has since
        # restarted and is listening again from zero.
        await monitor.evaluate(_routers())
        await monitor.evaluate(_routers(("fe80::66", ATTACKER_MAC), absence_reliable=False))

        await monitor.evaluate(_routers(absence_reliable=False))

        alerts = await _alerts(db, "security.rogue_ipv6_router")
        assert alerts[0]["device_count"] == 1

    async def test_reliable_empty_router_list_clears(self, monitor, db) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_routers(("fe80::66", ATTACKER_MAC)))

        await monitor.evaluate(_routers())

        alerts = await _alerts(db, "security.rogue_ipv6_router")
        assert alerts[0]["device_count"] == 0

    async def test_pinned_router_with_new_mac_is_a_change(self, monitor, db) -> None:
        await monitor.evaluate(_routers(("fe80::1", ROUTER_MAC)))
        await monitor.evaluate(_routers(("fe80::1", None)))
        assert await _alerts(db, "security.rogue_ipv6_router") == []

        await monitor.evaluate(_routers(("fe80::1", ATTACKER_MAC)))
        assert len(await _alerts(db, "security.rogue_ipv6_router")) == 1

    async def test_rogue_dhcp_server(self, monitor, db) -> None:
        await monitor.evaluate(_dhcp(GATEWAY_IP, ROUTER_MAC))
        await monitor.evaluate(_dhcp(ATTACKER_IP, ATTACKER_MAC))

        alerts = await _alerts(db, "security.rogue_dhcp")
        assert alerts[0]["title"] == f"Unrecognized DHCP server {ATTACKER_IP}"
        assert alerts[0]["source_ip"] == ATTACKER_IP
        assert alerts[0]["source_mac"] == ATTACKER_MAC

    async def test_unchanged_claim_does_not_renotify(self, monitor, db, published) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_dns("198.51.100.53"))
        await monitor.evaluate(_dns("198.51.100.53"))
        await monitor.evaluate(_dns("198.51.100.53"))

        dns_events = [e for e in published if e["payload"]["alert_type"] == "security.dns_changed"]
        assert [e["event_type"] for e in dns_events] == ["alert.new"]

    async def test_material_change_reactivates_a_dismissed_alert(
        self, monitor, db, published
    ) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_dns("198.51.100.53"))
        alert_id = (await _alerts(db, "security.dns_changed"))[0]["id"]
        await db.execute(
            "UPDATE home_alerts SET read_at = 'x', actioned_at = 'x' WHERE id = ?",
            (alert_id,),
        )
        await db.commit()

        await monitor.evaluate(_dns("198.51.100.53"))
        assert (await _alerts(db, "security.dns_changed"))[0]["actioned_at"] == "x"

        await monitor.evaluate(_dns("203.0.113.53"))
        row = (await _alerts(db, "security.dns_changed"))[0]
        assert row["actioned_at"] is None
        assert row["read_at"] is None
        assert published[-1]["event_type"] == "alert.updated"


# -- Acceptance -------------------------------------------------------


class TestLinuxPassiveAnswers:
    """The Linux helper's passive answers, through the sensor's own parser."""

    @staticmethod
    def _routers(listening: float, *routers: tuple[str, str]) -> Observation:
        raw = {
            "ipv6_routers": [{"address": address, "mac": mac} for address, mac in routers],
            "ipv6_listening_seconds": listening,
        }
        return snapshot_from_sidecar(raw, {}).ipv6

    async def test_rogue_router_alert_waits_for_a_full_interval_before_clearing(
        self, monitor, db
    ) -> None:
        # A full quiet interval pins "no router". The helper then restarts and
        # listens again from zero.
        await monitor.evaluate(self._routers(1800.0))
        await monitor.evaluate(self._routers(300.0, ("fe80::66", ATTACKER_MAC)))

        # The rogue's sighting expired, but a quiet router may not have
        # announced yet: nothing clears.
        await monitor.evaluate(self._routers(1500.0))
        alerts = await _alerts(db, "security.rogue_ipv6_router")
        assert alerts[0]["device_count"] == 1

        await monitor.evaluate(self._routers(1800.0))
        alerts = await _alerts(db, "security.rogue_ipv6_router")
        assert alerts[0]["device_count"] == 0

    async def test_first_use_router_pin_waits_for_a_full_interval(self, monitor, db) -> None:
        # The router has not answered the solicitation and has not announced
        # yet. An empty list this early is not evidence of "no router".
        await monitor.evaluate(self._routers(2.0))
        assert await _active_pin(db, IPV6_ROUTER) is None

        # It announces late. It is the network's own router, not a new one.
        await monitor.evaluate(self._routers(600.0, ("fe80::1", ROUTER_MAC)))
        assert await _alerts(db, "security.rogue_ipv6_router") == []
        # A partial window is not pinned either: a second quiet router would
        # later look new.
        assert await _active_pin(db, IPV6_ROUTER) is None

        await monitor.evaluate(self._routers(1800.0, ("fe80::1", ROUTER_MAC)))
        pin = await _active_pin(db, IPV6_ROUTER)
        assert pin is not None
        assert json.loads(pin["value"]) == ipv6_value([("fe80::1", ROUTER_MAC)])
        assert await _alerts(db, "security.rogue_ipv6_router") == []

    async def test_no_router_is_pinned_after_a_full_quiet_interval(self, monitor, db) -> None:
        await monitor.evaluate(self._routers(1799.0))
        assert await _active_pin(db, IPV6_ROUTER) is None

        await monitor.evaluate(self._routers(1800.0))
        pin = await _active_pin(db, IPV6_ROUTER)
        assert pin is not None
        assert json.loads(pin["value"]) == {"routers": []}

    async def test_passively_seen_rogue_dhcp_server_raises_then_resolves(self, monitor, db) -> None:
        def dhcp(*servers: tuple[str, str]) -> Observation:
            raw = {"dhcp": {"servers": [{"server_id": s, "mac": m} for s, m in servers]}}
            return snapshot_from_sidecar(raw, {}).dhcp

        await monitor.evaluate(dhcp((GATEWAY_IP, ROUTER_MAC)))
        await monitor.evaluate(dhcp((GATEWAY_IP, ROUTER_MAC), (ATTACKER_IP, ATTACKER_MAC)))
        alerts = await _alerts(db, "security.rogue_dhcp")
        assert alerts[0]["source_mac"] == ATTACKER_MAC

        # Nothing seen at all is unknown, not a resolution.
        await monitor.evaluate(dhcp())
        assert (await _alerts(db, "security.rogue_dhcp"))[0]["device_count"] == 1

        await monitor.evaluate(dhcp((GATEWAY_IP, ROUTER_MAC)))
        assert (await _alerts(db, "security.rogue_dhcp"))[0]["device_count"] == 0


class TestAccept:
    async def test_accepting_a_value_the_sensor_does_not_see_is_refused(self, monitor, db) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_dns("198.51.100.53"))

        with pytest.raises(AcceptError):
            await monitor.accept(
                DNS_RESOLVER, {"resolvers": ["203.0.113.53"]}, accepted_by=FINGERPRINT
            )
        assert json.loads((await _active_pin(db, DNS_RESOLVER))["value"]) == {
            "resolvers": [GATEWAY_IP]
        }

    async def test_a_change_the_sensor_can_no_longer_see_cannot_be_accepted(
        self, scan_loop, db, mock_ops, monitor
    ) -> None:
        await scan_loop.run_single_scan()
        mock_ops.arp_scan.return_value = [(GATEWAY_IP, ATTACKER_MAC), (LAPTOP_IP, LAPTOP_MAC)]
        await scan_loop.run_single_scan()
        # The gateway stops answering ARP: the sensor cannot tell who has it.
        mock_ops.arp_scan.return_value = [(LAPTOP_IP, LAPTOP_MAC)]
        await scan_loop.run_single_scan()

        with pytest.raises(AcceptError, match="cannot see the gateway"):
            await monitor.accept(
                GATEWAY, {"ip": GATEWAY_IP, "mac": ATTACKER_MAC}, accepted_by=FINGERPRINT
            )

        # Unknown neither raised nor cleared anything, and nothing was pinned.
        [alert] = await _alerts(db, "security.router_impersonation")
        assert alert["device_count"] == 1
        assert alert["actioned_at"] is None
        assert json.loads((await _active_pin(db, GATEWAY))["value"]) == {
            "ip": GATEWAY_IP,
            "mac": ROUTER_MAC,
        }

        # Once the sensor sees the new router again, the change can be accepted.
        mock_ops.arp_scan.return_value = [(GATEWAY_IP, ATTACKER_MAC), (LAPTOP_IP, LAPTOP_MAC)]
        await scan_loop.run_single_scan()
        result = await monitor.accept(
            GATEWAY, {"ip": GATEWAY_IP, "mac": ATTACKER_MAC}, accepted_by=FINGERPRINT
        )
        assert result.resolved_alert_id == alert["id"]

    async def test_an_old_observation_cannot_be_accepted(self, db, event_bus) -> None:
        now = [datetime(2026, 12, 1, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        await monitor.evaluate(_dhcp(GATEWAY_IP, ROUTER_MAC), scan_interval=300)
        await monitor.evaluate(_dhcp(ATTACKER_IP, ATTACKER_MAC), scan_interval=300)
        # No scan has reported anything since: the scan loop stalled.
        now[0] += observation_lifetime(300) + timedelta(seconds=1)

        with pytest.raises(AcceptError, match="cannot see the DHCP servers"):
            await monitor.accept(DHCP_SERVER, {"servers": [ATTACKER_IP]}, accepted_by=FINGERPRINT)
        assert (await _alerts(db, "security.rogue_dhcp"))[0]["device_count"] == 1

    async def test_a_recent_observation_can_be_accepted(self, db, event_bus) -> None:
        now = [datetime(2026, 12, 1, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        await monitor.evaluate(_dhcp(GATEWAY_IP, ROUTER_MAC), scan_interval=300)
        await monitor.evaluate(_dhcp(ATTACKER_IP, ATTACKER_MAC), scan_interval=300)
        now[0] += observation_lifetime(300) - timedelta(seconds=1)

        result = await monitor.accept(
            DHCP_SERVER, {"servers": [ATTACKER_IP]}, accepted_by=FINGERPRINT
        )
        assert result.resolved_alert_id is not None

    async def test_confirming_the_pin_needs_no_current_observation_and_resolves_nothing(
        self, monitor, db
    ) -> None:
        await monitor.evaluate(_dhcp(GATEWAY_IP, ROUTER_MAC))
        await monitor.evaluate(_dhcp(ATTACKER_IP, ATTACKER_MAC))
        await monitor.evaluate(Observation.unknown(DHCP_SERVER, "lease unreadable"))

        result = await monitor.accept(
            DHCP_SERVER, {"servers": [GATEWAY_IP]}, accepted_by=FINGERPRINT
        )

        assert result.pin.confirmed
        assert result.resolved_alert_id is None
        assert (await _alerts(db, "security.rogue_dhcp"))[0]["device_count"] == 1

    async def test_contested_gateway_cannot_be_accepted(self, monitor) -> None:
        with pytest.raises(ValueError):
            await monitor.accept(
                GATEWAY,
                {"ip": GATEWAY_IP, "macs": [ROUTER_MAC, ATTACKER_MAC]},
                accepted_by=FINGERPRINT,
            )

    async def test_confirming_the_first_use_pin_records_who_confirmed(self, monitor, db) -> None:
        await monitor.evaluate(_dhcp(GATEWAY_IP, ROUTER_MAC))

        result = await monitor.accept(
            DHCP_SERVER, {"servers": [GATEWAY_IP]}, accepted_by=FINGERPRINT
        )

        assert result.pin.confirmed
        assert (await _active_pin(db, DHCP_SERVER))["accepted_by"] == FINGERPRINT

    async def test_confirming_the_old_pin_leaves_an_open_alert_open(self, monitor, db) -> None:
        await monitor.evaluate(_dhcp(GATEWAY_IP, ROUTER_MAC))
        await monitor.evaluate(_dhcp(ATTACKER_IP, ATTACKER_MAC))

        result = await monitor.accept(
            DHCP_SERVER, {"servers": [GATEWAY_IP]}, accepted_by=FINGERPRINT
        )

        assert result.resolved_alert_id is None
        assert (await _alerts(db, "security.rogue_dhcp"))[0]["device_count"] == 1

    async def test_accept_rejects_malformed_values(self, monitor) -> None:
        for kind, value in [
            (DNS_RESOLVER, {"resolvers": "192.0.2.1"}),
            (DNS_RESOLVER, {"resolvers": ["not-an-ip"]}),
            (IPV6_ROUTER, {"routers": [{"address": GATEWAY_IP, "mac": None}]}),
            (GATEWAY, {"ip": "2001:db8::1", "mac": ROUTER_MAC}),
            ("printer", {}),
        ]:
            with pytest.raises(ValueError):
                await monitor.accept(kind, value, accepted_by=FINGERPRINT)


# -- Escalation -------------------------------------------------------


class TestEscalation:
    async def test_resolver_and_ipv6_router_from_one_mac_escalate_to_critical(
        self, db, event_bus
    ) -> None:
        grouper = IncidentGrouper(db=db, event_bus=event_bus)
        monitor = NetworkIdentityMonitor(db, event_bus, incident_grouper=grouper)
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())

        await monitor.evaluate(_dns(GATEWAY_IP, "fe80::66", macs={"fe80::66": ATTACKER_MAC}))
        await monitor.evaluate(_routers(("fe80::66", ATTACKER_MAC)))

        dns = (await _alerts(db, "security.dns_changed"))[0]
        router = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert dns["severity"] == "high"
        assert router["severity"] == "critical"
        assert dns["incident_id"] is not None
        assert dns["incident_id"] == router["incident_id"]
        incident = await (
            await db.execute(
                "SELECT severity, alert_count FROM incidents WHERE id = ?", (dns["incident_id"],)
            )
        ).fetchone()
        assert incident["severity"] == "critical"
        assert incident["alert_count"] == 2

    async def test_different_macs_do_not_escalate(self, monitor, db) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_dns("198.51.100.53", macs={"198.51.100.53": LAPTOP_MAC}))
        await monitor.evaluate(_routers(("fe80::66", ATTACKER_MAC)))

        router = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert router["severity"] == "high"

    async def test_partner_outside_the_incident_window_does_not_escalate(
        self, db, event_bus
    ) -> None:
        now = [datetime(2026, 12, 1, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_dns("fe80::66", macs={"fe80::66": ATTACKER_MAC}))
        now[0] += timedelta(minutes=16)

        await monitor.evaluate(_routers(("fe80::66", ATTACKER_MAC)))

        router = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert router["severity"] == "high"


# -- Smart-home hub hint ----------------------------------------------

HUB_ADDRESS = "fe80::53:a"
HUB_MAC = "00:00:5E:00:53:0A"


def _hub_ad(address: str = HUB_ADDRESS, **changes: object) -> RouterAdvertisement:
    fields: dict = {
        "address": address,
        "prefixes": ("fd00:db8:a::/64",),
        "routes": ("fd00:db8:b::/64",),
        "default_route": False,
        "rdnss": None,
    }
    fields.update(changes)
    return RouterAdvertisement(**fields)


def _routers_with(
    routers: tuple[tuple[str, str | None], ...],
    advertisements: tuple[RouterAdvertisement, ...],
) -> Observation:
    return Observation(
        kind=IPV6_ROUTER,
        value=ipv6_value(routers),
        claimants=tuple(Claimant(ip=a, mac=m) for a, m in routers),
        advertisements=advertisements,
    )


def _hub_routers(**changes: object) -> Observation:
    return _routers_with(((HUB_ADDRESS, HUB_MAC),), (_hub_ad(**changes),))


def _two_hubs() -> Observation:
    return _routers_with(
        ((HUB_ADDRESS, HUB_MAC), ("fe80::53:b", "00:00:5E:00:53:0B")),
        (_hub_ad(), _hub_ad("fe80::53:b")),
    )


async def _dismiss(db: aiosqlite.Connection) -> None:
    async with transaction(db):
        await db.execute(
            """UPDATE home_alerts SET read_at = 'x', actioned_at = 'x'
               WHERE alert_type = 'security.rogue_ipv6_router'"""
        )


async def _strip_hub_fields(db: aiosqlite.Connection) -> None:
    """Make the open router alert look as an earlier release stored it."""
    row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
    detail = {
        key: value
        for key, value in json.loads(row["detail"]).items()
        if "smart_home_hub" not in key and key != "router_advertisements"
    }
    async with transaction(db):
        await db.execute(
            "UPDATE home_alerts SET detail = ? WHERE id = ?", (json.dumps(detail), row["id"])
        )


async def _detail(db: aiosqlite.Connection) -> dict:
    row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
    return json.loads(row["detail"])


class TestSmartHomeHubHint:
    async def test_a_border_router_is_explained_not_suppressed(
        self, monitor, db, published
    ) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers())

        alerts = await _alerts(db, "security.rogue_ipv6_router")
        assert len(alerts) == 1
        # Severity and title are those of any new IPv6 router.
        assert alerts[0]["severity"] == "high"
        assert alerts[0]["title"] == (
            f"IPv6 router {HUB_ADDRESS} ({HUB_MAC}) appeared on a network that had none"
        )
        detail = json.loads(alerts[0]["detail"])
        assert detail["likely_smart_home_hub"] is True
        assert detail["router_advertisements"] == [
            {
                "address": HUB_ADDRESS,
                "prefixes": ["fd00:db8:a::/64"],
                "routes": ["fd00:db8:b::/64"],
                "default_route": False,
                "rdnss": None,
                "likely_smart_home_hub": True,
            }
        ]
        # The observed value, and so what This was me pins, is unchanged.
        assert detail["observed"] == ipv6_value([(HUB_ADDRESS, HUB_MAC)])

        event = _new_events(published, "security.rogue_ipv6_router")[0]
        assert event["payload"]["detail"]["likely_smart_home_hub"] is True
        assert "smart-home hub" in event["payload"]["summary"]

    async def test_a_router_offering_a_default_route_is_not_a_hub(self, monitor, db) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers(default_route=True))

        detail = await _detail(db)
        assert detail["likely_smart_home_hub"] is False
        assert detail["router_advertisements"][0]["likely_smart_home_hub"] is False

    async def test_no_advertisement_detail_is_no_hint(self, monitor, db, published) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_routers((HUB_ADDRESS, HUB_MAC)))

        detail = await _detail(db)
        assert detail["likely_smart_home_hub"] is False
        assert detail["router_advertisements"] == []
        event = _new_events(published, "security.rogue_ipv6_router")[0]
        assert "smart-home hub" not in event["payload"]["summary"]

    async def test_every_new_router_must_look_like_a_hub(self, monitor, db) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(
            _routers_with(
                ((HUB_ADDRESS, HUB_MAC), ("fe80::66", ATTACKER_MAC)),
                (_hub_ad(), _hub_ad("fe80::66", default_route=True)),
            )
        )

        detail = await _detail(db)
        assert detail["likely_smart_home_hub"] is False
        assert [ad["likely_smart_home_hub"] for ad in detail["router_advertisements"]] == [
            True,
            False,
        ]

    async def test_only_new_routers_are_described(self, monitor, db) -> None:
        await monitor.evaluate(_routers(("fe80::1", ROUTER_MAC)))
        await monitor.evaluate(
            _routers_with(
                (("fe80::1", ROUTER_MAC), (HUB_ADDRESS, HUB_MAC)),
                (_hub_ad("fe80::1", default_route=True), _hub_ad()),
            )
        )

        detail = await _detail(db)
        assert detail["likely_smart_home_hub"] is True
        assert [ad["address"] for ad in detail["router_advertisements"]] == [HUB_ADDRESS]

    async def test_a_resolver_change_from_the_same_device_withholds_the_hint(
        self, monitor, db
    ) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_dns(GATEWAY_IP, HUB_ADDRESS, macs={HUB_ADDRESS: HUB_MAC}))

        await monitor.evaluate(_hub_routers())

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert row["severity"] == "critical"
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is False
        assert detail["router_advertisements"][0]["likely_smart_home_hub"] is True
        # Never shown on this alert, so there is nothing to take back.
        assert detail["smart_home_hub_ruled_out"] == "dns_resolver"
        assert "smart_home_hub_withdrawn" not in detail
        assert row["title"] == f"IPv6 router {HUB_ADDRESS} ({HUB_MAC}) appeared on a network that had none"

    async def test_an_escalated_alert_never_gains_the_hint(self, db, event_bus) -> None:
        now = [datetime(2026, 1, 1, 12, 0, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        changed = _dns(GATEWAY_IP, HUB_ADDRESS, macs={HUB_ADDRESS: HUB_MAC})
        await monitor.evaluate(changed)
        await monitor.evaluate(_hub_routers(rdnss=False))

        # The resolver change is accepted and the incident window passes.
        await monitor.accept(DNS_RESOLVER, changed.value, accepted_by="client")
        now[0] += timedelta(hours=1)
        # A second hub joins: the router set changes, so the alert is rewritten.
        await monitor.evaluate(
            _routers_with(
                ((HUB_ADDRESS, HUB_MAC), ("fe80::53:b", "00:00:5E:00:53:0B")),
                (_hub_ad(rdnss=False), _hub_ad("fe80::53:b", rdnss=False)),
            )
        )

        detail = await _detail(db)
        assert len(detail["router_advertisements"]) == 2
        assert detail["likely_smart_home_hub"] is False
        assert detail["smart_home_hub_ruled_out"] == "dns_resolver"

    async def test_an_open_dns_alert_withholds_a_hint_that_cannot_see_dns_options(
        self, monitor, db
    ) -> None:
        # macOS cannot tell which router named a resolver, so any unaccepted
        # resolver change stands in for it, whichever device answers there.
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_dns(GATEWAY_IP, ATTACKER_IP, macs={ATTACKER_IP: ATTACKER_MAC}))

        await monitor.evaluate(_hub_routers(rdnss=None))

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert row["severity"] == "high"
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is False
        assert "smart_home_hub_withdrawn" not in detail

    async def test_an_open_dns_alert_from_another_device_leaves_a_hint_that_saw_no_dns_options(
        self, monitor, db
    ) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_dns(GATEWAY_IP, ATTACKER_IP, macs={ATTACKER_IP: ATTACKER_MAC}))

        await monitor.evaluate(_hub_routers(rdnss=False))

        assert (await _detail(db))["likely_smart_home_hub"] is True

    async def test_a_later_resolver_change_from_any_device_withdraws_a_hint_that_cannot_see_dns(
        self, monitor, db
    ) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers(rdnss=None))

        await monitor.evaluate(_dns(GATEWAY_IP, ATTACKER_IP, macs={ATTACKER_IP: ATTACKER_MAC}))

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is False
        assert detail["smart_home_hub_withdrawn"] == "dns_resolver"
        assert row["title"].endswith(": smart-home hub note withdrawn")

    async def test_a_later_resolver_change_from_another_device_leaves_a_hint_that_saw_no_dns(
        self, monitor, db
    ) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers(rdnss=False))

        await monitor.evaluate(_dns(GATEWAY_IP, ATTACKER_IP, macs={ATTACKER_IP: ATTACKER_MAC}))

        detail = await _detail(db)
        assert detail["likely_smart_home_hub"] is True
        assert "smart_home_hub_withdrawn" not in detail

    async def test_a_resolver_change_from_the_same_device_withdraws_after_the_incident_window(
        self, db, event_bus
    ) -> None:
        now = [datetime(2026, 1, 1, 12, 0, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers(rdnss=False))

        now[0] += timedelta(hours=6)
        await monitor.evaluate(_dns(GATEWAY_IP, HUB_ADDRESS, macs={HUB_ADDRESS: HUB_MAC}))

        detail = await _detail(db)
        assert detail["likely_smart_home_hub"] is False
        assert detail["smart_home_hub_withdrawn"] == "dns_resolver"

    async def test_a_hub_that_joins_long_after_an_open_resolver_change_from_it_gets_no_hint(
        self, db, event_bus
    ) -> None:
        now = [datetime(2026, 1, 1, 12, 0, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_dns(GATEWAY_IP, HUB_ADDRESS, macs={HUB_ADDRESS: HUB_MAC}))

        now[0] += timedelta(hours=6)
        await monitor.evaluate(_hub_routers(rdnss=False))

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        # Outside the incident window the alert is not escalated.
        assert row["severity"] == "high"
        assert json.loads(row["detail"])["likely_smart_home_hub"] is False

    async def test_a_later_resolver_change_from_the_same_device_withdraws_the_hint(
        self, monitor, db, published
    ) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers())
        router_id = (await _alerts(db, "security.rogue_ipv6_router"))[0]["id"]
        await db.execute("UPDATE home_alerts SET read_at = 'x' WHERE id = ?", (router_id,))
        await db.commit()

        await monitor.evaluate(_dns(GATEWAY_IP, HUB_ADDRESS, macs={HUB_ADDRESS: HUB_MAC}))

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is False
        assert detail["smart_home_hub_withdrawn"] == "dns_resolver"
        assert row["read_at"] is None
        # The dispatcher notifies again only when the title or severity
        # changes, so taking the note back has to change the title.
        title = f"IPv6 router {HUB_ADDRESS} ({HUB_MAC}) appeared on a network that had none: smart-home hub note withdrawn"
        assert row["title"] == title
        withdrawn = [
            e
            for e in published
            if e["event_type"] == "alert.updated" and e["payload"]["id"] == router_id
        ]
        assert withdrawn[-1]["payload"]["detail"]["likely_smart_home_hub"] is False
        assert withdrawn[-1]["payload"]["title"] == title

    async def test_losing_the_hint_reactivates_the_alert(self, monitor, db, published) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers())
        router_id = (await _alerts(db, "security.rogue_ipv6_router"))[0]["id"]
        await db.execute(
            "UPDATE home_alerts SET read_at = 'x', actioned_at = 'x' WHERE id = ?", (router_id,)
        )
        await db.commit()

        # The same advertisement again changes nothing.
        await monitor.evaluate(_hub_routers())
        assert (await _alerts(db, "security.rogue_ipv6_router"))[0]["read_at"] == "x"

        # The same router now offers itself as the default router.
        await monitor.evaluate(_hub_routers(default_route=True))

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert row["read_at"] is None
        assert row["actioned_at"] is None
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is False
        assert detail["smart_home_hub_withdrawn"] == "advertisement"
        title = f"IPv6 router {HUB_ADDRESS} ({HUB_MAC}) appeared on a network that had none: smart-home hub note withdrawn"
        assert row["title"] == title
        assert published[-1]["event_type"] == "alert.updated"
        assert published[-1]["payload"]["title"] == title
        assert "no longer" in published[-1]["payload"]["summary"]

    async def test_a_withdrawn_hint_stays_withdrawn(self, monitor, db, published) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers())
        await monitor.evaluate(_hub_routers(default_route=True))
        # Reading the alert also lets the bus deliver its event.
        assert (await _detail(db))["smart_home_hub_withdrawn"] == "advertisement"
        events = len(published)

        # Advertising like a hub again changes nothing and notifies nobody.
        await monitor.evaluate(_hub_routers())
        assert (await _detail(db))["smart_home_hub_withdrawn"] == "advertisement"
        assert len(published) == events

        # A second router joins: the title changes, and still says so.
        await monitor.evaluate(
            _routers_with(
                ((HUB_ADDRESS, HUB_MAC), ("fe80::53:b", "00:00:5E:00:53:0B")),
                (_hub_ad(), _hub_ad("fe80::53:b")),
            )
        )
        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is False
        assert detail["smart_home_hub_withdrawn"] == "advertisement"
        assert row["title"] == (
            f"2 IPv6 routers appeared on a network that had none: {HUB_ADDRESS} ({HUB_MAC}), "
            "fe80::53:b (00:00:5E:00:53:0B): smart-home hub note withdrawn"
        )

    async def test_a_hint_the_sensor_can_no_longer_check_is_dropped_without_a_new_title(
        self, monitor, db, published
    ) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers())
        title = (await _alerts(db, "security.rogue_ipv6_router"))[0]["title"]

        # The sensor could not read what the router announces this time.
        await monitor.evaluate(_routers((HUB_ADDRESS, HUB_MAC)))

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is False
        assert "smart_home_hub_withdrawn" not in detail
        assert row["title"] == title

        # It can read it again, and the router now offers a default route.
        # The note was shown on this alert, so it is taken back out loud.
        await monitor.evaluate(_hub_routers(default_route=True))

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert json.loads(row["detail"])["smart_home_hub_withdrawn"] == "advertisement"
        assert row["title"] == title + ": smart-home hub note withdrawn"
        assert published[-1]["payload"]["title"] == title + ": smart-home hub note withdrawn"

    async def test_a_hub_that_stops_announcing_its_route_is_not_reported_as_changed(
        self, monitor, db
    ) -> None:
        # An unplugged hub's route expires before its router entry does.
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers())
        title = (await _alerts(db, "security.rogue_ipv6_router"))[0]["title"]

        await monitor.evaluate(_hub_routers(routes=()))

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is False
        assert "smart_home_hub_withdrawn" not in detail
        assert row["title"] == title

    async def test_an_alert_escalated_by_an_earlier_release_never_gains_the_hint(
        self, db, event_bus
    ) -> None:
        now = [datetime(2026, 1, 1, 12, 0, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        changed = _dns(GATEWAY_IP, HUB_ADDRESS, macs={HUB_ADDRESS: HUB_MAC})
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(changed)
        await monitor.evaluate(_hub_routers())
        # Earlier releases stored no hub fields.
        await _strip_hub_fields(db)
        await monitor.accept(DNS_RESOLVER, changed.value, accepted_by="client")
        now[0] += timedelta(hours=1)

        await monitor.evaluate(_hub_routers())
        await monitor.evaluate(_two_hubs())

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert row["severity"] == "critical"
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is False
        assert detail["smart_home_hub_ruled_out"] == "dns_resolver"

    async def test_an_open_alert_from_an_earlier_release_gains_the_hint_quietly(
        self, monitor, db, published
    ) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers())
        await _strip_hub_fields(db)
        await _dismiss(db)
        events = len(published)

        await monitor.evaluate(_hub_routers())

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert json.loads(row["detail"])["likely_smart_home_hub"] is True
        assert row["read_at"] == "x"
        assert len(published) == events

    @pytest.mark.parametrize("unreadable", [True, False])
    async def test_a_resolver_change_while_the_note_is_dropped_still_withdraws_it(
        self, monitor, db, unreadable: bool
    ) -> None:
        dropped = _routers((HUB_ADDRESS, HUB_MAC)) if unreadable else _hub_routers(routes=())
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers())
        await monitor.evaluate(dropped)
        await monitor.evaluate(_dns(GATEWAY_IP, ATTACKER_IP, macs={ATTACKER_IP: ATTACKER_MAC}))

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert json.loads(row["detail"])["smart_home_hub_withdrawn"] == "dns_resolver"
        assert row["title"].endswith(": smart-home hub note withdrawn")

        # The resolvers go back, the details return, and a router joins.
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_hub_routers())
        await monitor.evaluate(_two_hubs())
        assert (await _detail(db))["likely_smart_home_hub"] is False

    async def test_a_resolver_change_from_the_router_rules_out_a_hint_not_yet_shown(
        self, monitor, db, published
    ) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_routers((HUB_ADDRESS, HUB_MAC)))
        title = (await _alerts(db, "security.rogue_ipv6_router"))[0]["title"]
        await _dismiss(db)

        await monitor.evaluate(_dns(GATEWAY_IP, HUB_ADDRESS, macs={HUB_ADDRESS: HUB_MAC}))
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_hub_routers())

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is False
        assert detail["smart_home_hub_ruled_out"] == "dns_resolver"
        # Nothing was shown, so nothing is taken back.
        assert row["title"] == title
        assert row["read_at"] == "x"

    async def test_a_router_first_seen_as_no_hub_cannot_earn_the_hint_later(
        self, monitor, db
    ) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers(default_route=True))
        await monitor.evaluate(_hub_routers())
        await monitor.evaluate(_two_hubs())

        detail = await _detail(db)
        assert detail["likely_smart_home_hub"] is False
        assert detail["smart_home_hub_ruled_out"] == "advertisement"

    async def test_details_that_arrive_or_change_later_are_stored_quietly(
        self, monitor, db, published
    ) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_routers((HUB_ADDRESS, HUB_MAC)))
        changed_at = (await _detail(db))["changed_at"]
        await _dismiss(db)
        events = len(published)

        await monitor.evaluate(_hub_routers())
        assert (await _detail(db))["likely_smart_home_hub"] is True
        await monitor.evaluate(_hub_routers(routes=("fd00:db8:9::/64",)))

        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        detail = json.loads(row["detail"])
        assert detail["likely_smart_home_hub"] is True
        assert detail["router_advertisements"][0]["routes"] == ["fd00:db8:9::/64"]
        assert detail["changed_at"] == changed_at
        assert (row["read_at"], row["actioned_at"]) == ("x", "x")
        assert len(published) == events

    @pytest.mark.parametrize("withdrawn", [True, False])
    async def test_a_note_change_is_not_a_new_router_for_correlation(
        self, db, event_bus, withdrawn: bool
    ) -> None:
        now = [datetime(2026, 1, 1, 12, 0, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers())

        now[0] += timedelta(hours=1)
        await monitor.evaluate(
            _hub_routers(default_route=True) if withdrawn else _routers((HUB_ADDRESS, HUB_MAC))
        )
        now[0] += timedelta(minutes=1)
        await monitor.evaluate(_dns(GATEWAY_IP, HUB_ADDRESS, macs={HUB_ADDRESS: HUB_MAC}))

        # The router appeared an hour ago, outside the 15-minute window.
        assert (await _alerts(db, "security.dns_changed"))[0]["severity"] == "high"

    async def test_deliveries_follow_the_note_only_when_it_is_taken_back(
        self, db, event_bus
    ) -> None:
        clock, endpoint = Clock(), Endpoint()
        monitor = NetworkIdentityMonitor(db, event_bus, clock=clock)
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", endpoint)])

        async def scan(observation: Observation) -> int:
            await monitor.evaluate(observation)
            clock.advance(700)
            await settle()
            await dispatcher.drain_once()
            await settle()
            return len(endpoint.sent)

        await scan(_routers())
        assert await scan(_hub_routers()) == 1
        alert_id = (await _alerts(db, "security.rogue_ipv6_router"))[0]["id"]
        await mark_alert_read(alert_id, db, event_bus, {})

        # A source that comes and goes never brings a dismissed alert back.
        for _ in range(3):
            assert await scan(_routers((HUB_ADDRESS, HUB_MAC))) == 1
            assert await scan(_hub_routers()) == 1
        assert (await _alerts(db, "security.rogue_ipv6_router"))[0]["read_at"] is not None

        # Announcing what a hub never does brings it back, once.
        for _ in range(3):
            assert await scan(_hub_routers(default_route=True)) == 2
            assert await scan(_hub_routers()) == 2
        assert endpoint.sent[-1]["title"].endswith(": smart-home hub note withdrawn")

    async def test_accepting_a_hub_pins_only_its_address(self, monitor, db) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_hub_routers())

        result = await monitor.accept(
            IPV6_ROUTER, ipv6_value([(HUB_ADDRESS, HUB_MAC)]), accepted_by="client"
        )

        assert result.resolved_alert_id is not None
        pin = await _active_pin(db, IPV6_ROUTER)
        assert json.loads(pin["value"]) == ipv6_value([(HUB_ADDRESS, HUB_MAC)])


# -- Telling the operator about a further change ----------------------


def _mac(last: int) -> str:
    return f"00:00:5E:00:53:{last:02X}"


def _fe80(last: int) -> str:
    return f"fe80::53:{last:x}"


def _some_routers(*last: int) -> Observation:
    return _routers(*((_fe80(n), _mac(n)) for n in last))


def _some_servers(*last: int) -> Observation:
    servers = [f"192.0.2.{n}" for n in last]
    return Observation(
        kind=DHCP_SERVER,
        value=dhcp_value(servers),
        claimants=tuple(Claimant(ip=server, mac=None) for server in servers),
    )


def _contested(*last: int) -> Observation:
    macs = [_mac(n) for n in last]
    return Observation(
        kind=GATEWAY,
        value={"ip": GATEWAY_IP, "macs": macs},
        claimants=tuple(Claimant(ip=GATEWAY_IP, mac=mac) for mac in macs),
    )


class _Deliveries:
    """Scans with the real dispatcher behind the monitor."""

    def __init__(self, db: aiosqlite.Connection, event_bus: EventBus) -> None:
        self.clock, self.endpoint = Clock(), Endpoint()
        self.monitor = NetworkIdentityMonitor(db, event_bus, clock=self.clock)
        self.dispatcher = make_dispatcher(
            db, event_bus, self.clock, [("webhook", self.endpoint)]
        )

    async def scan(self, observation: Observation) -> int:
        """One scan and its deliveries; the number sent so far."""
        await self.monitor.evaluate(observation)
        self.clock.advance(700)
        await settle()
        await self.dispatcher.drain_once()
        await settle()
        return len(self.endpoint.sent)


class TestFurtherChangesNotify:
    @pytest.mark.parametrize(
        ("pinned", "first", "then"),
        [
            pytest.param(_routers(), _some_routers(1, 2), _some_routers(1, 3), id="router"),
            pytest.param(
                _some_routers(9), _some_routers(9, 1, 2), _some_routers(9, 1, 3), id="router-pinned"
            ),
            pytest.param(
                _routers(),
                _routers((_fe80(1), _mac(1))),
                _routers((_fe80(1), _mac(2))),
                id="router-mac",
            ),
            pytest.param(
                _routers(),
                _some_routers(1, 2, 3, 4, 5, 6),
                _some_routers(1, 2, 3, 4, 5, 7),
                id="router-beyond-the-title",
            ),
            pytest.param(_some_servers(1), _some_servers(1, 5, 6), _some_servers(1, 5, 7), id="dhcp"),
            pytest.param(
                _some_servers(1),
                _some_servers(1, 11, 12, 13, 14, 15, 16),
                _some_servers(1, 11, 12, 13, 14, 15, 17),
                id="dhcp-beyond-the-title",
            ),
            pytest.param(
                _dns(GATEWAY_IP),
                _dns(GATEWAY_IP, "fe80::66", "192.0.2.5"),
                _dns(GATEWAY_IP, "fe80::66", "192.0.2.6"),
                id="dns-beside-link-local",
            ),
            pytest.param(
                _dns(GATEWAY_IP),
                _dns(GATEWAY_IP, *(f"192.0.2.{n}" for n in (11, 12, 13, 14, 15, 16))),
                _dns(GATEWAY_IP, *(f"192.0.2.{n}" for n in (11, 12, 13, 14, 15, 17))),
                id="dns-beyond-the-title",
            ),
            pytest.param(
                Observation(
                    kind=GATEWAY,
                    value={"ip": GATEWAY_IP, "mac": _mac(1)},
                    claimants=(Claimant(ip=GATEWAY_IP, mac=_mac(1)),),
                ),
                _contested(1, 2, 3, 4, 5, 6),
                _contested(1, 2, 3, 4, 5, 7),
                id="gateway-beyond-the-title",
            ),
        ],
    )
    async def test_a_different_device_on_an_open_alert_notifies_once(
        self, db, event_bus, pinned: Observation, first: Observation, then: Observation
    ) -> None:
        deliveries = _Deliveries(db, event_bus)
        await deliveries.scan(pinned)
        assert await deliveries.scan(first) == 1
        assert await deliveries.scan(first) == 1
        assert await deliveries.scan(then) == 2
        for _ in range(3):
            assert await deliveries.scan(then) == 2
        sent = deliveries.endpoint.sent
        assert sent[0]["id"] == sent[1]["id"]
        assert sent[0]["title"] != sent[1]["title"]
        # A title longer than this is cut before it is sent.
        assert all(len(event["title"]) <= 256 for event in sent)

    async def test_a_mac_that_cannot_be_resolved_for_a_while_is_not_a_change(
        self, db, event_bus
    ) -> None:
        deliveries = _Deliveries(db, event_bus)
        resolved, unresolved = _routers((_fe80(1), _mac(1))), _routers((_fe80(1), None))
        await deliveries.scan(_routers())
        assert await deliveries.scan(unresolved) == 1
        await _dismiss(db)

        for observation in (resolved, unresolved, resolved, unresolved):
            assert await deliveries.scan(observation) == 1
        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        detail = json.loads(row["detail"])
        assert row["read_at"] == "x"
        assert _mac(1) in row["title"]
        assert row["source_mac"] == _mac(1)
        assert detail["claimant_macs"] == [_mac(1)]
        # What This was me sends is still what the sensor sees now.
        assert detail["observed"] == unresolved.value

        # Another device at the same address is a change all the same.
        assert await deliveries.scan(_routers((_fe80(1), _mac(2)))) == 2
        result = await deliveries.monitor.accept(
            IPV6_ROUTER, ipv6_value([(_fe80(1), _mac(2))]), accepted_by="client"
        )
        assert result.resolved_alert_id == row["id"]

    async def test_an_unresolved_mac_can_still_be_accepted(self, monitor, db) -> None:
        await monitor.evaluate(_routers())
        await monitor.evaluate(_routers((_fe80(1), _mac(1))))
        await monitor.evaluate(_routers((_fe80(1), None)))
        result = await monitor.accept(
            IPV6_ROUTER, (await _detail(db))["observed"], accepted_by="client"
        )
        assert result.resolved_alert_id is not None
        # The pin holds the MAC the alert showed, not "any MAC".
        assert result.pin.value == ipv6_value([(_fe80(1), _mac(1))])
        await monitor.evaluate(_routers((_fe80(1), _mac(2))))
        alert = (await _alerts(db, "security.rogue_ipv6_router"))[-1]
        assert not alert["title"].startswith("Resolved:")

    async def test_a_pinned_router_that_resolves_to_another_mac_joins_the_alert(
        self, db, event_bus
    ) -> None:
        deliveries = _Deliveries(db, event_bus)
        await deliveries.scan(_some_routers(1))
        # A new router raises the alert while the pinned one is unresolved.
        other = (_fe80(2), _mac(2))
        assert await deliveries.scan(_routers((_fe80(1), None), other)) == 1
        await _dismiss(db)

        assert await deliveries.scan(_routers((_fe80(1), _mac(3)), other)) == 2
        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert row["read_at"] is None
        assert json.loads(row["detail"])["new_entries"] == [_fe80(1), _fe80(2)]

    async def test_a_mac_learned_later_still_correlates_with_a_resolver_change(
        self, db, event_bus
    ) -> None:
        deliveries = _Deliveries(db, event_bus)
        await deliveries.scan(_dns(GATEWAY_IP))
        await deliveries.scan(_routers())
        await deliveries.monitor.evaluate(
            _dns(GATEWAY_IP, _fe80(1), macs={_fe80(1): _mac(1)})
        )
        await deliveries.monitor.evaluate(_routers((_fe80(1), None)))
        assert (await _alerts(db, "security.rogue_ipv6_router"))[0]["severity"] == "high"
        await _dismiss(db)

        await deliveries.monitor.evaluate(_routers((_fe80(1), _mac(1))))
        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert row["severity"] == "critical"
        assert row["read_at"] is None
        assert "escalated_with_alert_id" in json.loads(row["detail"])
        sent = await deliveries.scan(_routers((_fe80(1), _mac(1))))
        assert deliveries.endpoint.sent[-1]["severity"] == "critical"
        for observation in (_routers((_fe80(1), None)), _routers((_fe80(1), _mac(1)))):
            assert await deliveries.scan(observation) == sent

    async def test_accepting_a_new_router_keeps_the_mac_of_the_accepted_one(
        self, monitor, db
    ) -> None:
        await monitor.evaluate(_some_routers(1))
        # The accepted router cannot be resolved when the new one is accepted.
        await monitor.evaluate(_routers((_fe80(1), None), (_fe80(2), _mac(2))))
        result = await monitor.accept(
            IPV6_ROUTER, (await _detail(db))["observed"], accepted_by="client"
        )
        assert result.resolved_alert_id is not None
        assert result.pin.value == _some_routers(1, 2).value

        await monitor.evaluate(_routers((_fe80(1), _mac(3)), (_fe80(2), _mac(2))))
        alert = (await _alerts(db, "security.rogue_ipv6_router"))[-1]
        assert json.loads(alert["detail"])["new_entries"] == [_fe80(1)]

    @pytest.mark.parametrize(
        ("apart", "learned", "severity"), [(16, 1, "high"), (14, 30, "critical")]
    )
    async def test_correlation_measures_the_time_between_the_two_changes(
        self, db, event_bus, apart: int, learned: int, severity: str
    ) -> None:
        now = [datetime(2026, 1, 1, 12, 0, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_routers((_fe80(1), None)))
        now[0] += timedelta(minutes=apart)
        await monitor.evaluate(_dns(GATEWAY_IP, _fe80(1), macs={_fe80(1): _mac(1)}))
        # However long it takes until the router's MAC can be read.
        await monitor.evaluate(_routers((_fe80(1), None)))
        now[0] += timedelta(minutes=learned)
        await monitor.evaluate(_routers((_fe80(1), _mac(1))))
        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert row["severity"] == severity
        assert ("escalated_with_alert_id" in json.loads(row["detail"])) == (
            severity == "critical"
        )

    @pytest.mark.parametrize("kind", [DNS_RESOLVER, DHCP_SERVER])
    @pytest.mark.parametrize(("later", "severity"), [(20, "high"), (5, "critical")])
    async def test_another_device_at_the_same_address_is_timed_by_itself(
        self, db, event_bus, kind: str, later: int, severity: str
    ) -> None:
        def changed(mac: str) -> Observation:
            if kind == DNS_RESOLVER:
                return _dns(GATEWAY_IP, ATTACKER_IP, macs={ATTACKER_IP: mac})
            return _dhcp(ATTACKER_IP, mac)

        now = [datetime(2026, 1, 1, 12, 0, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        # DHCP is only tied to a resolver change, DNS to a router as well.
        first, second = (
            (_routers(), _routers((_fe80(1), _mac(1))))
            if kind == DNS_RESOLVER
            else (_dns(GATEWAY_IP), _dns(GATEWAY_IP, _fe80(1), macs={_fe80(1): _mac(1)}))
        )
        table = {DNS_RESOLVER: "security.dns_changed", DHCP_SERVER: "security.rogue_dhcp"}[kind]
        await monitor.evaluate(_dns(GATEWAY_IP) if kind == DNS_RESOLVER else _some_servers(1))
        await monitor.evaluate(first)
        await monitor.evaluate(second)
        # Close in time, but from a device that has nothing to do with it.
        await monitor.evaluate(changed(_mac(2)))
        assert (await _alerts(db, table))[0]["severity"] == "high"

        now[0] += timedelta(minutes=later)
        await monitor.evaluate(changed(_mac(1)))
        assert (await _alerts(db, table))[0]["severity"] == severity

    @pytest.mark.parametrize("second_leaves", [True, False])
    @pytest.mark.parametrize(("source", "severity"), [(1, "high"), (2, "critical")])
    async def test_each_router_on_an_alert_is_timed_by_itself(
        self, db, event_bus, second_leaves: bool, source: int, severity: str
    ) -> None:
        now = [datetime(2026, 1, 1, 12, 0, tzinfo=UTC)]
        monitor = NetworkIdentityMonitor(db, event_bus, clock=lambda: now[0])
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_some_routers(1))
        now[0] += timedelta(minutes=20)
        await monitor.evaluate(_some_routers(1, 2))
        if second_leaves:
            await monitor.evaluate(_some_routers(1))
            if source == 2:
                severity = "high"  # Gone, so there is nothing to tie it to.
        now[0] += timedelta(seconds=30)
        await monitor.evaluate(
            _dns(GATEWAY_IP, _fe80(source), macs={_fe80(source): _mac(source)})
        )
        assert (await _alerts(db, "security.dns_changed"))[0]["severity"] == severity

    async def test_a_second_address_of_the_same_device_correlates_when_identified(
        self, db, event_bus
    ) -> None:
        deliveries = _Deliveries(db, event_bus)
        monitor, clock = deliveries.monitor, deliveries.clock
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_some_routers(1))
        clock.advance(3600)
        # The same device at a second address, not identified yet.
        await monitor.evaluate(_routers((_fe80(1), _mac(1)), (_fe80(2), None)))
        await deliveries.scan(
            _dns(GATEWAY_IP, _fe80(2), macs={_fe80(2): _mac(1)})
        )
        await _dismiss(db)
        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert row["severity"] == "high"

        identified = _routers((_fe80(1), _mac(1)), (_fe80(2), _mac(1)))
        sent = await deliveries.scan(identified)
        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert row["severity"] == "critical"
        assert row["read_at"] is None
        assert deliveries.endpoint.sent[-1]["severity"] == "critical"
        assert await deliveries.scan(identified) == sent

    async def test_identifying_an_unrelated_router_does_not_escalate(
        self, db, event_bus
    ) -> None:
        deliveries = _Deliveries(db, event_bus)
        await deliveries.monitor.evaluate(_dns(GATEWAY_IP))
        await deliveries.monitor.evaluate(_routers())
        await deliveries.monitor.evaluate(_routers((_fe80(1), _mac(1)), (_fe80(2), None)))
        # The resolver change is the later of the two, so it carries Critical.
        sent = await deliveries.scan(
            _dns(GATEWAY_IP, _fe80(1), macs={_fe80(1): _mac(1)})
        )
        assert (await _alerts(db, "security.dns_changed"))[0]["severity"] == "critical"
        await _dismiss(db)

        assert await deliveries.scan(_some_routers(1, 2)) == sent
        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert (row["severity"], row["read_at"]) == ("high", "x")
        assert "escalated_with_alert_id" not in json.loads(row["detail"])

    async def test_an_escalated_alert_keeps_what_it_was_escalated_with(
        self, monitor, db
    ) -> None:
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_dns(GATEWAY_IP, _fe80(1), macs={_fe80(1): _mac(1)}))
        await monitor.evaluate(_some_routers(1))
        partner = (await _detail(db))["escalated_with_alert_id"]
        for observation in (_routers((_fe80(1), None)), _some_routers(1)):
            await monitor.evaluate(observation)
            assert (await _detail(db))["escalated_with_alert_id"] == partner

    async def test_correlation_with_an_alert_an_earlier_release_stored(
        self, db, event_bus
    ) -> None:
        monitor = NetworkIdentityMonitor(db, event_bus)
        await monitor.evaluate(_dns(GATEWAY_IP))
        await monitor.evaluate(_routers())
        await monitor.evaluate(_some_routers(1))
        row = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        detail = json.loads(row["detail"])
        for key in ("claims", "router_macs"):
            del detail[key]
        async with transaction(db):
            await db.execute("UPDATE home_alerts SET detail = ?", (json.dumps(detail),))
        await monitor.evaluate(_dns(GATEWAY_IP, _fe80(1), macs={_fe80(1): _mac(1)}))
        assert (await _alerts(db, "security.dns_changed"))[0]["severity"] == "critical"

    @pytest.mark.parametrize("kind", [DNS_RESOLVER, DHCP_SERVER])
    async def test_a_claimant_whose_mac_is_learned_later_correlates_for_every_kind(
        self, db, event_bus, kind: str
    ) -> None:
        def changed(mac: str | None) -> Observation:
            if kind == DNS_RESOLVER:
                return _dns(GATEWAY_IP, ATTACKER_IP, macs={ATTACKER_IP: mac} if mac else None)
            return _dhcp(ATTACKER_IP, mac)

        # The other half of the pair, from the same device, already known.
        other = (
            (_routers(), _routers((_fe80(1), ATTACKER_MAC)))
            if kind == DNS_RESOLVER
            else (_dns(GATEWAY_IP), _dns(GATEWAY_IP, _fe80(1), macs={_fe80(1): ATTACKER_MAC}))
        )
        table = {DNS_RESOLVER: "security.dns_changed", DHCP_SERVER: "security.rogue_dhcp"}[kind]
        deliveries = _Deliveries(db, event_bus)
        await deliveries.scan(_dns(GATEWAY_IP) if kind == DNS_RESOLVER else _some_servers(1))
        for observation in other:
            await deliveries.monitor.evaluate(observation)
        await deliveries.monitor.evaluate(changed(None))
        assert (await _alerts(db, table))[0]["severity"] == "high"

        await deliveries.monitor.evaluate(changed(ATTACKER_MAC))
        row = (await _alerts(db, table))[0]
        assert row["severity"] == "critical"
        assert row["source_mac"] == ATTACKER_MAC
        sent = await deliveries.scan(changed(ATTACKER_MAC))
        assert deliveries.endpoint.sent[-1]["severity"] == "critical"

        # The neighbor cache forgets it again: nothing is lost or repeated.
        for observation in (changed(None), changed(ATTACKER_MAC)):
            assert await deliveries.scan(observation) == sent
        detail = json.loads((await _alerts(db, table))[0]["detail"])
        assert detail["claimant_macs"] == [ATTACKER_MAC]

    @pytest.mark.parametrize(
        ("pinned", "alone", "together"),
        [
            pytest.param(
                _some_routers(1), _some_routers(2), _some_routers(1, 2), id="router"
            ),
            pytest.param(_some_servers(1), _some_servers(5), _some_servers(1, 5), id="dhcp"),
            pytest.param(
                _dns(GATEWAY_IP), _dns("192.0.2.5"), _dns(GATEWAY_IP, "192.0.2.5"), id="dns"
            ),
        ],
    )
    async def test_an_accepted_one_coming_and_going_is_not_a_change(
        self, db, event_bus, pinned: Observation, alone: Observation, together: Observation
    ) -> None:
        deliveries = _Deliveries(db, event_bus)
        await deliveries.scan(pinned)
        assert await deliveries.scan(together) == 1
        row = await (await db.execute("SELECT * FROM home_alerts")).fetchone()
        changed_at = json.loads(row["detail"])["changed_at"]
        async with transaction(db):
            await db.execute("UPDATE home_alerts SET read_at = 'x'")

        for observation in (alone, together, alone):
            assert await deliveries.scan(observation) == 1
        row = await (await db.execute("SELECT * FROM home_alerts")).fetchone()
        detail = json.loads(row["detail"])
        assert row["read_at"] == "x"
        assert detail["changed_at"] == changed_at
        # This was me sends what the sensor sees now.
        result = await deliveries.monitor.accept(
            alone.kind, detail["observed"], accepted_by="client"
        )
        assert result.resolved_alert_id == row["id"]

    async def test_the_newest_stay_first_in_a_long_title(self, db, event_bus) -> None:
        deliveries = _Deliveries(db, event_bus)

        def hubs(*last: int, **changes: object) -> Observation:
            return _routers_with(
                tuple((_fe80(n), _mac(n)) for n in last),
                tuple(_hub_ad(_fe80(n), **changes) for n in last),
            )

        async def title() -> str:
            return (await _alerts(db, "security.rogue_ipv6_router"))[0]["title"]

        await deliveries.scan(_routers())
        await deliveries.scan(hubs(2, 3, 4, 5))
        await deliveries.scan(hubs(2, 3, 4, 5, 9))
        newest = await title()
        assert f": {_fe80(9)} (" in newest
        # Quiet: another route, and a MAC that cannot be read for a while.
        await deliveries.scan(hubs(2, 3, 4, 5, 9, routes=("fd00:db8:9::/64",)))
        assert await title() == newest
        await deliveries.scan(_routers(*((_fe80(n), None) for n in (2, 3, 4, 5, 9))))
        assert await title() == newest

        await deliveries.scan(hubs(1, 2, 3, 4, 5, 9))
        assert f": {_fe80(1)} ({_mac(1)}), {_fe80(9)} (" in await title()
        await deliveries.scan(hubs(1, 2, 3, 4, 5, 9, default_route=True))
        assert f": {_fe80(1)} ({_mac(1)}), {_fe80(9)} (" in deliveries.endpoint.sent[-1]["title"]

    async def test_long_names_fit_what_a_delivery_carries(self, db, event_bus) -> None:
        deliveries = _Deliveries(db, event_bus)
        long = [f"fe80::1111:2222:3333:{n:04x}" for n in range(0x1001, 0x1021)]
        routers = tuple((address, _mac(n)) for n, address in enumerate(long))
        await deliveries.scan(_dns(GATEWAY_IP))
        await deliveries.scan(_routers())
        await deliveries.scan(
            _routers_with(routers, tuple(_hub_ad(address) for address, _ in routers))
        )
        # Resolvers with the longest addresses there are, and a withdrawal.
        await deliveries.scan(
            _dns(
                GATEWAY_IP,
                "fe80::1111:2222:3333:4444",
                *(f"2001:db8:1111:2222:3333:4444:5555:{n:04x}" for n in range(0x1001, 0x1009)),
            )
        )
        sent = deliveries.endpoint.sent
        assert len(sent) == 3
        assert all(len(event["title"]) <= 256 for event in sent)
        assert all(len(event["summary"]) <= 512 for event in sent)
        withdrawn = next(event for event in sent if "withdrawn" in event["title"])
        assert withdrawn["title"].endswith(" more: smart-home hub note withdrawn")
        assert withdrawn["summary"].endswith("no longer does")

    async def test_an_unresolved_mac_does_not_clear_an_impersonated_router(
        self, monitor, db
    ) -> None:
        await monitor.evaluate(_routers((_fe80(1), _mac(1))))
        await monitor.evaluate(_routers((_fe80(1), _mac(2))))
        await monitor.evaluate(_routers((_fe80(1), None)))
        alert = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert not alert["title"].startswith("Resolved:")

        await monitor.evaluate(_routers((_fe80(1), _mac(1))))
        alert = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert alert["title"].startswith("Resolved:")

    async def test_confirming_the_old_router_does_not_clear_its_impersonator(
        self, monitor, db
    ) -> None:
        await monitor.evaluate(_routers((_fe80(1), _mac(1))))
        await monitor.evaluate(_routers((_fe80(1), _mac(2))))
        await monitor.evaluate(_routers((_fe80(1), None)))
        result = await monitor.accept(
            IPV6_ROUTER, ipv6_value([(_fe80(1), _mac(1))]), accepted_by="client"
        )
        assert result.resolved_alert_id is None
        alert = (await _alerts(db, "security.rogue_ipv6_router"))[0]
        assert not alert["title"].startswith("Resolved:")

    async def test_a_delayed_notice_says_when_the_router_looked_like_a_hub(
        self, db, event_bus
    ) -> None:
        deliveries = _Deliveries(db, event_bus)
        await deliveries.scan(_routers())
        deliveries.endpoint.fail_times = 1
        assert await deliveries.scan(_hub_routers()) == 0
        assert await deliveries.scan(_routers((HUB_ADDRESS, HUB_MAC))) == 1
        # The note is gone by now, and the message does not claim otherwise.
        assert "When it appeared it looked like a smart-home hub" in (
            deliveries.endpoint.sent[0]["summary"]
        )


# -- Migration --------------------------------------------------------


async def test_migration_to_v17_keeps_existing_data(tmp_path) -> None:
    from squirrelops_home_sensor.db import migrations

    earlier = [m for m in migrations._MIGRATIONS if m[0] < 17]
    previous_version = earlier[-1][0]

    path = tmp_path / "sensor.db"
    async with connect_database(path) as conn:
        for _, migrate in earlier:
            # As apply_migrations runs each one: in its own write transaction.
            async with transaction(conn):
                await migrate(conn)
        await conn.execute(
            """INSERT INTO devices (ip_address, mac_address, first_seen, last_seen)
               VALUES (?, ?, ?, ?)""",
            (GATEWAY_IP, ROUTER_MAC, "2026-11-01T00:00:00Z", "2026-11-01T00:00:00Z"),
        )
        await conn.execute(
            """INSERT INTO home_alerts (alert_type, severity, title, detail, issue_key)
               VALUES ('security.arp_conflict', 'high', 't', '{}', 'arp:identity-conflict')"""
        )
        await conn.commit()
        version = await (await conn.execute("SELECT MAX(version) FROM schema_version")).fetchone()
        assert version[0] == previous_version

    async with connect_database(path) as conn:
        await apply_migrations(conn)
        version = await (await conn.execute("SELECT MAX(version) FROM schema_version")).fetchone()
        assert version[0] == SCHEMA_VERSION
        applied = await (await conn.execute("SELECT version FROM schema_version")).fetchall()
        assert 17 in {row[0] for row in applied}
        assert (await (await conn.execute("SELECT COUNT(*) FROM devices")).fetchone())[0] == 1
        assert (await (await conn.execute("SELECT COUNT(*) FROM home_alerts")).fetchone())[0] == 1

        await conn.execute(
            """INSERT INTO network_identity_pins (kind, value, accepted_at)
               VALUES ('gateway', '{}', 'now')"""
        )
        with pytest.raises(aiosqlite.IntegrityError):
            await conn.execute(
                """INSERT INTO network_identity_pins (kind, value, accepted_at)
                   VALUES ('gateway', '{}', 'now')"""
            )
        with pytest.raises(aiosqlite.IntegrityError):
            await conn.execute(
                """INSERT INTO network_identity_pins (kind, value, accepted_at)
                   VALUES ('printer', '{}', 'now')"""
            )
