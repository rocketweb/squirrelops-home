"""Linux network-helper probes for Router Guard.

The two properties that matter most are tested directly: probes are rate
limited with jitter, and no DHCP message other than DISCOVER ever leaves.
"""

from __future__ import annotations

import ipaddress
import random
from pathlib import Path
from unittest.mock import patch

import pytest
from scapy.all import BOOTP, DHCP, IP, UDP, Ether, ICMPv6ND_RA, IPv6

from squirrelops_home_sensor.privileged.linux_sidecar import LinuxNetworkHelperServer
from squirrelops_home_sensor.privileged.network_identity_probe import (
    DHCP_DISCOVER,
    DHCPProbeSchedule,
    NetworkIdentityProbe,
    _send_discover_only,
    build_dhcp_discover,
    dhcp_message_type,
    probe_dhcp,
    read_resolvers,
    solicit_routers,
)

SENSOR_MAC = "00:00:5e:00:53:fe"
ROUTER_MAC = "00:00:5e:00:53:01"
ROGUE_MAC = "00:00:5e:00:53:66"
LAN = ipaddress.IPv4Network("192.0.2.0/24")


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _offer(xid: int, server: str, mac: str) -> object:
    return (
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src=server, dst="255.255.255.255")
        / UDP(sport=67, dport=68)
        / BOOTP(op=2, xid=xid, yiaddr="192.0.2.99")
        / DHCP(options=[("message-type", "offer"), ("server_id", server), "end"])
    )


class FakeLink:
    """Stands in for scapy's sendp/sniff and records every packet sent."""

    def __init__(self, replies) -> None:
        self.sent: list[object] = []
        self._replies = replies

    def send(self, packet, iface, verbose) -> None:
        self.sent.append(packet)

    def sniff(self, *, iface, filter, lfilter, timeout, started_callback, store):
        started_callback()
        return [packet for packet in self._replies(self.sent[-1]) if lfilter(packet)]


class TestSchedule:
    def test_refuses_an_interval_under_one_hour(self) -> None:
        with pytest.raises(ValueError):
            DHCPProbeSchedule(min_interval=60.0)

    def test_at_most_once_per_hour_with_jitter(self) -> None:
        clock = Clock()
        schedule = DHCPProbeSchedule(clock=clock, rng=random.Random(7))
        clock.now += 121
        assert schedule.due()

        gaps = []
        for _ in range(20):
            schedule.record_probe()
            start = clock.now
            clock.now += 3599
            assert not schedule.due()
            while not schedule.due():
                clock.now += 1
            gaps.append(clock.now - start)
        assert min(gaps) >= 3600
        assert max(gaps) <= 3600 + 600 + 1
        assert len(set(gaps)) > 1, "probe gaps must be jittered"


class TestDhcpProbe:
    def test_discover_packet(self) -> None:
        packet = build_dhcp_discover(SENSOR_MAC, 0x1234)
        assert dhcp_message_type(packet) == DHCP_DISCOVER
        assert packet[Ether].src == SENSOR_MAC
        assert packet[BOOTP].flags == 0x8000
        assert packet[IP].src == "0.0.0.0"

    def test_collects_every_offer_and_sends_only_one_discover(self) -> None:
        def replies(discover):
            xid = discover[BOOTP].xid
            return [
                _offer(xid, "192.0.2.1", ROUTER_MAC),
                _offer(xid, "192.0.2.66", ROGUE_MAC),
                _offer(xid + 1, "192.0.2.77", ROGUE_MAC),
            ]

        link = FakeLink(replies)
        offers = probe_dhcp("eth9", SENSOR_MAC, send=link.send, sniff=link.sniff, xid=42)

        assert offers == [
            {"server_id": "192.0.2.1", "mac": ROUTER_MAC},
            {"server_id": "192.0.2.66", "mac": ROGUE_MAC},
        ]
        assert len(link.sent) == 1
        assert dhcp_message_type(link.sent[0]) == DHCP_DISCOVER

    def test_a_request_can_never_be_sent(self) -> None:
        request = build_dhcp_discover(SENSOR_MAC, 1)
        request[DHCP].options = [("message-type", "request"), "end"]
        sent = []
        with pytest.raises(RuntimeError, match="DISCOVER"):
            _send_discover_only(request, lambda *a, **k: sent.append(a), "eth9")
        assert sent == []

    async def test_repeated_observations_never_emit_a_request(self) -> None:
        clock = Clock()
        link = FakeLink(lambda discover: [_offer(discover[BOOTP].xid, "192.0.2.1", ROUTER_MAC)])
        probe = NetworkIdentityProbe(
            dhcp_schedule=DHCPProbeSchedule(clock=clock, initial_max_delay=0.0),
            clock=clock,
            dhcp_probe=lambda iface, mac: probe_dhcp(iface, mac, send=link.send, sniff=link.sniff),
            router_probe=lambda iface, mac: [],
            resolver_reader=lambda: ["192.0.2.1"],
            gateway_reader=lambda iface: "192.0.2.1",
            mac_reader=lambda iface: SENSOR_MAC,
        )

        results = []
        for _ in range(30):
            results.append(await probe.observe("eth9", LAN))
            clock.now += 300  # one scan cycle

        dhcp_types = [dhcp_message_type(p) for p in link.sent if DHCP in p]
        assert dhcp_types == [DHCP_DISCOVER] * len(dhcp_types)
        # 30 cycles of 5 minutes is 2.5 hours: at most three probes.
        assert 1 <= len(dhcp_types) <= 3
        assert all(
            r["dhcp"]["offers"] == [{"server_id": "192.0.2.1", "mac": ROUTER_MAC}] for r in results
        )

    async def test_offers_outside_the_lan_and_gateway_outside_the_lan_are_dropped(self) -> None:
        clock = Clock()
        probe = NetworkIdentityProbe(
            dhcp_schedule=DHCPProbeSchedule(clock=clock, initial_max_delay=0.0),
            clock=clock,
            dhcp_probe=lambda iface, mac: [
                {"server_id": "198.51.100.1", "mac": ROGUE_MAC},
                {"server_id": "192.0.2.1", "mac": ROUTER_MAC},
            ],
            router_probe=lambda iface, mac: [],
            resolver_reader=lambda: None,
            gateway_reader=lambda iface: "198.51.100.1",
            mac_reader=lambda iface: SENSOR_MAC,
        )
        result = await probe.observe("eth9", LAN)
        assert result["gateway_ip"] is None
        assert result["dhcp"]["offers"] == [{"server_id": "192.0.2.1", "mac": ROUTER_MAC}]

    async def test_failed_probe_is_unknown_and_still_counts_against_the_rate(self) -> None:
        clock = Clock()
        calls = []

        def failing(iface, mac):
            calls.append(1)
            raise OSError("no raw socket")

        probe = NetworkIdentityProbe(
            dhcp_schedule=DHCPProbeSchedule(clock=clock, initial_max_delay=0.0),
            clock=clock,
            dhcp_probe=failing,
            router_probe=lambda iface, mac: [],
            resolver_reader=lambda: None,
            gateway_reader=lambda iface: None,
            mac_reader=lambda iface: SENSOR_MAC,
        )
        first = await probe.observe("eth9", LAN)
        clock.now += 300
        await probe.observe("eth9", LAN)

        assert first["dhcp"]["offers"] is None
        assert len(calls) == 1


class TestRouterSolicitation:
    def test_keeps_only_valid_link_local_advertisements(self) -> None:
        def replies(_solicitation):
            return [
                Ether(src=ROUTER_MAC)
                / IPv6(src="fe80::1", dst="ff02::1", hlim=255)
                / ICMPv6ND_RA(),
                Ether(src=ROGUE_MAC)
                / IPv6(src="2001:db8::66", dst="ff02::1", hlim=255)
                / ICMPv6ND_RA(),
                Ether(src=ROGUE_MAC) / IPv6(src="fe80::66", dst="ff02::1", hlim=64) / ICMPv6ND_RA(),
            ]

        link = FakeLink(replies)
        routers = solicit_routers("eth9", SENSOR_MAC, send=link.send, sniff=link.sniff)

        assert routers == [{"address": "fe80::1", "mac": ROUTER_MAC}]
        assert len(link.sent) == 1
        assert link.sent[0][IPv6].src == "::"


def test_read_resolvers(tmp_path: Path) -> None:
    conf = tmp_path / "resolv.conf"
    conf.write_text("nameserver 192.0.2.1\nnameserver 127.0.0.53\n")
    assert read_resolvers(conf) == ["192.0.2.1"]
    assert read_resolvers(tmp_path / "missing") is None


async def test_helper_dispatch_rejects_parameters_and_uses_configured_interface() -> None:
    seen = {}

    class Probe:
        async def observe(self, interface, subnet):
            seen["interface"] = interface
            seen["subnet"] = subnet
            return {"gateway_ip": None, "resolvers": None, "ipv6_routers": None, "dhcp": {}}

    server = LinuxNetworkHelperServer(
        socket_path="/tmp/test-squirrelops-helper.sock",
        allowed_uid=10001,
        allowed_subnet="192.0.2.0/24",
        interface="eth9",
        network_identity=Probe(),
    )
    with pytest.raises(ValueError, match="does not accept"):
        await server.dispatch("observe_network_identity", {"interface": "eth0"})

    await server.dispatch("observe_network_identity", {})
    assert seen == {"interface": "eth9", "subnet": LAN}


async def test_client_validates_the_result_type() -> None:
    from squirrelops_home_sensor.privileged.linux_sidecar import (
        LinuxNetworkHelperClient,
        SidecarProtocolError,
    )

    client = LinuxNetworkHelperClient("/tmp/none.sock", sensor_ip="172.30.0.2")
    with patch.object(client, "_call", return_value=["not", "a", "dict"]):
        with pytest.raises(SidecarProtocolError):
            await client.observe_network_identity()
