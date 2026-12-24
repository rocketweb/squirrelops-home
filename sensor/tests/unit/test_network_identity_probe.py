"""Linux network-helper observations for Router Guard.

The properties that matter most are tested directly: the helper sends no
DHCP traffic at all, sends one Router Solicitation per run and only as a
host bringing its link up would, and keeps a passive sighting only as long
as it is still valid.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from unittest.mock import patch

import pytest
from scapy.all import (
    BOOTP,
    DHCP,
    IP,
    UDP,
    Ether,
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
    Raw,
)
from scapy.packet import Packet

from squirrelops_home_sensor.privileged.linux_sidecar import LinuxNetworkHelperServer
from squirrelops_home_sensor.privileged.network_identity_probe import (
    LISTENER_FILTER,
    MAX_DHCP_SERVERS,
    NetworkIdentityProbe,
    PassiveIdentityListener,
    build_router_solicitation,
    dhcp_server_answer,
    interface_link_local,
    read_resolvers,
    router_advertisement,
)

SENSOR_MAC = "00:00:5e:00:53:fe"
SENSOR_LINK_LOCAL = "fe80::200:5eff:fe00:53fe"
ROUTER_MAC = "00:00:5e:00:53:01"
ROGUE_MAC = "00:00:5e:00:53:66"
LAN = ipaddress.IPv4Network("192.0.2.0/24")


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _dhcp_answer(server: str, mac: str, message_type: str = "offer", op: int = 2) -> object:
    return (
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src=server, dst="255.255.255.255")
        / UDP(sport=67, dport=68)
        / BOOTP(op=op, xid=7, yiaddr="192.0.2.99")
        / DHCP(options=[("message-type", message_type), ("server_id", server), "end"])
    )


def _ra(source: str, mac: str, *, lifetime: int = 1800, hlim: int = 255) -> object:
    return (
        Ether(src=mac, dst="33:33:00:00:00:01")
        / IPv6(src=source, dst="ff02::1", hlim=hlim)
        / ICMPv6ND_RA(routerlifetime=lifetime)
    )


class FakeSniffer:
    """Stands in for scapy's AsyncSniffer."""

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.running = False
        self.stopped = False

    def start(self) -> None:
        self.running = True
        self.kwargs["started_callback"]()

    def stop(self, join: bool = True) -> None:
        self.running = False
        self.stopped = True

    def feed(self, packet: object) -> None:
        self.kwargs["prn"](packet)


class Rig:
    """A probe wired to a fake link, sniffer and clock."""

    def __init__(self, *, link_local: str | None = SENSOR_LINK_LOCAL) -> None:
        self.clock = Clock()
        self.sent: list[Packet] = []
        self.sniffers: list[FakeSniffer] = []
        self.probe = NetworkIdentityProbe(
            clock=self.clock,
            sniffer_factory=self._sniffer,
            send=lambda packet, iface, verbose: self.sent.append(packet),
            link_local_reader=lambda iface: link_local,
            resolver_reader=lambda: ["192.0.2.1"],
            gateway_reader=lambda iface: "192.0.2.1",
            mac_reader=lambda iface: SENSOR_MAC,
            settle_seconds=0.0,
        )

    def _sniffer(self, **kwargs) -> FakeSniffer:
        sniffer = FakeSniffer(**kwargs)
        self.sniffers.append(sniffer)
        return sniffer

    @property
    def sniffer(self) -> FakeSniffer:
        return self.sniffers[-1]

    async def observe(self) -> dict:
        return await self.probe.observe("eth9", LAN)


class TestParsing:
    @pytest.mark.parametrize("message_type", ["offer", "ack", "nak"])
    def test_server_answers_are_read(self, message_type: str) -> None:
        packet = _dhcp_answer("192.0.2.1", ROUTER_MAC, message_type)
        assert dhcp_server_answer(packet) == ("192.0.2.1", ROUTER_MAC)

    @pytest.mark.parametrize(
        "packet",
        [
            _dhcp_answer("192.0.2.1", ROUTER_MAC, "discover", op=1),
            _dhcp_answer("192.0.2.1", ROUTER_MAC, "request", op=1),
            _dhcp_answer("192.0.2.1", ROUTER_MAC, "ack", op=1),
            Ether(src=ROUTER_MAC)
            / IP(src="192.0.2.1")
            / UDP(sport=67, dport=68)
            / BOOTP(op=2)
            / DHCP(options=[("message-type", "offer"), "end"]),
            Ether(src=ROUTER_MAC) / IP(src="192.0.2.1") / UDP(sport=67, dport=68) / Raw(b"x"),
        ],
    )
    def test_client_messages_and_answers_without_a_server_id_are_ignored(self, packet) -> None:
        assert dhcp_server_answer(packet) is None

    def test_answers_read_off_the_wire_are_parsed(self) -> None:
        wire_dhcp = Ether(bytes(_dhcp_answer("192.0.2.1", ROUTER_MAC, "nak")))
        wire_ra = Ether(bytes(_ra("fe80::1", ROUTER_MAC, lifetime=900)))
        assert dhcp_server_answer(wire_dhcp) == ("192.0.2.1", ROUTER_MAC)
        assert router_advertisement(wire_ra) == ("fe80::1", ROUTER_MAC, 900)

    def test_the_listener_filter_compiles(self) -> None:
        from scapy.arch.common import compile_filter

        try:
            compile_filter("udp")
        except Exception:
            pytest.skip("libpcap is not available to compile filters here")
        assert compile_filter(LISTENER_FILTER) is not None

    def test_router_advertisements_follow_rfc_4861(self) -> None:
        assert router_advertisement(_ra("fe80::1", ROUTER_MAC, lifetime=600)) == (
            "fe80::1",
            ROUTER_MAC,
            600,
        )
        assert router_advertisement(_ra("2001:db8::66", ROGUE_MAC)) is None
        assert router_advertisement(_ra("fe80::66", ROGUE_MAC, hlim=64)) is None

    def test_link_local_address_comes_from_the_interface(self, tmp_path: Path) -> None:
        table = tmp_path / "if_inet6"
        table.write_text(
            # Tentative (flags 0x40) and another interface's address are skipped.
            "fe80000000000000020000fffe000001 02 40 20 40     eth9\n"
            "fe80000000000000020000fffe000002 03 40 20 80     eth8\n"
            "20010db8000000000000000000000001 02 40 00 80     eth9\n"
            "fe8000000000000002005efffe0053fe 02 40 20 80     eth9\n"
        )
        assert interface_link_local("eth9", table) == SENSOR_LINK_LOCAL
        assert interface_link_local("eth7", table) is None
        assert interface_link_local("eth9", tmp_path / "missing") is None


class TestListener:
    def test_dhcp_server_is_kept_for_the_retention_window(self) -> None:
        clock = Clock()
        listener = PassiveIdentityListener(clock=clock)
        listener.record(_dhcp_answer("192.0.2.66", ROGUE_MAC))
        listener.record(_dhcp_answer("192.0.2.1", ROUTER_MAC, "ack"))

        assert listener.dhcp_servers() == [
            {"server_id": "192.0.2.1", "mac": ROUTER_MAC},
            {"server_id": "192.0.2.66", "mac": ROGUE_MAC},
        ]
        clock.now += 24 * 3600 - 1
        assert len(listener.dhcp_servers()) == 2
        clock.now += 2
        assert listener.dhcp_servers() == []

    @pytest.mark.parametrize(
        ("lifetime", "kept_for"),
        [
            (1800, 1800),
            (0, 1800),  # not a default router; kept for the RFC 4861 default lifetime
            (30, 600),  # short lifetimes are held long enough to span scan cycles
            (65535, 9000),  # capped at the RFC 4861 maximum router lifetime
        ],
    )
    def test_router_is_kept_for_its_advertised_lifetime(self, lifetime: int, kept_for: int) -> None:
        clock = Clock()
        listener = PassiveIdentityListener(clock=clock)
        listener.record(_ra("fe80::1", ROUTER_MAC, lifetime=lifetime))

        clock.now += kept_for - 1
        assert listener.routers() == [{"address": "fe80::1", "mac": ROUTER_MAC}]
        clock.now += 2
        assert listener.routers() == []

    def test_a_new_advertisement_extends_the_sighting(self) -> None:
        clock = Clock()
        listener = PassiveIdentityListener(clock=clock)
        listener.record(_ra("fe80::1", ROUTER_MAC, lifetime=1800))
        clock.now += 1000
        listener.record(_ra("fe80::1", ROUTER_MAC, lifetime=1800))
        clock.now += 1700
        assert listener.routers() == [{"address": "fe80::1", "mac": ROUTER_MAC}]

    def test_the_table_is_bounded_and_drops_the_oldest(self) -> None:
        clock = Clock()
        listener = PassiveIdentityListener(clock=clock)
        for host in range(1, MAX_DHCP_SERVERS + 5):
            listener.record(_dhcp_answer(f"192.0.2.{host}", ROGUE_MAC))
            clock.now += 1
        servers = [entry["server_id"] for entry in listener.dhcp_servers()]
        assert len(servers) == MAX_DHCP_SERVERS
        assert "192.0.2.1" not in servers
        assert f"192.0.2.{MAX_DHCP_SERVERS + 4}" in servers

    @pytest.mark.parametrize(
        "packet",
        [
            None,
            b"\x00" * 40,
            Ether() / IP() / UDP(sport=67, dport=68) / Raw(b"\xff" * 300),
            Ether() / IPv6(src="fe80::1", hlim=255) / Raw(b"\x86\x00"),
        ],
    )
    def test_record_never_raises(self, packet) -> None:
        # An exception here would end scapy's sniffing thread.
        PassiveIdentityListener(clock=Clock()).record(packet)


class TestProbe:
    async def test_the_listener_is_passive_and_not_promiscuous(self) -> None:
        rig = Rig()
        await rig.observe()

        kwargs = rig.sniffer.kwargs
        assert kwargs["iface"] == "eth9"
        assert kwargs["filter"] == LISTENER_FILTER
        assert kwargs["store"] is False
        assert kwargs["promisc"] is False

    async def test_no_dhcp_packet_is_ever_sent(self) -> None:
        rig = Rig()
        for _ in range(50):
            await rig.observe()
            rig.clock.now += 300

        assert not any(BOOTP in packet or DHCP in packet for packet in rig.sent)

    async def test_one_router_solicitation_per_run_shaped_like_the_kernels(self) -> None:
        rig = Rig()
        for _ in range(50):
            await rig.observe()
            rig.clock.now += 300

        assert len(rig.sent) == 1
        solicitation = rig.sent[0]
        assert ICMPv6ND_RS in solicitation
        assert solicitation[Ether].src == SENSOR_MAC
        assert solicitation[Ether].dst == "33:33:00:00:00:02"
        assert solicitation[IPv6].src == SENSOR_LINK_LOCAL
        assert solicitation[IPv6].dst == "ff02::2"
        assert solicitation[IPv6].hlim == 255
        assert solicitation[ICMPv6NDOptSrcLLAddr].lladdr == SENSOR_MAC

    async def test_solicitation_is_sent_after_the_listener_starts(self) -> None:
        order: list[str] = []
        rig = Rig()
        original = rig._sniffer

        def sniffer(**kwargs):
            started = kwargs["started_callback"]
            kwargs["started_callback"] = lambda: (order.append("listening"), started())
            return original(**kwargs)

        rig.probe._sniffer_factory = sniffer
        rig.probe._send = lambda packet, iface, verbose: order.append("solicited")
        await rig.observe()
        assert order == ["listening", "solicited"]

    async def test_no_link_local_address_means_no_solicitation(self) -> None:
        rig = Rig(link_local=None)
        result = await rig.observe()
        assert rig.sent == []
        assert result["ipv6_routers"] == []

    async def test_a_restarted_listener_does_not_solicit_again(self) -> None:
        rig = Rig()
        await rig.observe()
        rig.clock.now += 5000
        first = await rig.observe()
        assert first["ipv6_listening_seconds"] == pytest.approx(5000)

        rig.sniffer.running = False  # the sniffing thread died
        rig.clock.now += 300
        result = await rig.observe()

        assert len(rig.sniffers) == 2
        assert len(rig.sent) == 1
        assert result["ipv6_listening_seconds"] == pytest.approx(0)

    async def test_a_listener_that_cannot_start_is_unknown(self) -> None:
        rig = Rig()

        def broken(**kwargs):
            raise OSError("no packet socket")

        rig.probe._sniffer_factory = broken
        result = await rig.observe()

        assert result["ipv6_routers"] is None
        assert result["ipv6_listening_seconds"] is None
        assert result["dhcp"]["servers"] is None
        assert rig.sent == []

    async def test_sightings_are_reported_and_filtered_to_the_lan(self) -> None:
        rig = Rig()
        await rig.observe()
        rig.sniffer.feed(_dhcp_answer("192.0.2.1", ROUTER_MAC, "ack"))
        rig.sniffer.feed(_dhcp_answer("198.51.100.1", ROGUE_MAC))
        rig.sniffer.feed(_ra("fe80::1", ROUTER_MAC))

        result = await rig.observe()

        assert result["dhcp"]["servers"] == [{"server_id": "192.0.2.1", "mac": ROUTER_MAC}]
        assert result["ipv6_routers"] == [{"address": "fe80::1", "mac": ROUTER_MAC}]
        assert result["gateway_ip"] == "192.0.2.1"
        assert result["resolvers"] == ["192.0.2.1"]

    async def test_gateway_outside_the_lan_is_dropped(self) -> None:
        rig = Rig()
        rig.probe._gateway_reader = lambda iface: "198.51.100.1"
        assert (await rig.observe())["gateway_ip"] is None

    async def test_stop_ends_the_listener(self) -> None:
        rig = Rig()
        await rig.observe()
        await rig.probe.stop()
        assert rig.sniffer.stopped


def test_router_solicitation_packet() -> None:
    packet = build_router_solicitation(SENSOR_MAC, SENSOR_LINK_LOCAL)
    assert packet[IPv6].tc == 0
    assert packet[IPv6].fl == 0
    assert packet[ICMPv6ND_RS].code == 0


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

        async def stop(self) -> None:
            seen["stopped"] = True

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

    await server.stop()
    assert seen["stopped"] is True


async def test_client_validates_the_result_type() -> None:
    from squirrelops_home_sensor.privileged.linux_sidecar import (
        LinuxNetworkHelperClient,
        SidecarProtocolError,
    )

    client = LinuxNetworkHelperClient("/tmp/none.sock", sensor_ip="172.30.0.2")
    with patch.object(client, "_call", return_value=["not", "a", "dict"]):
        with pytest.raises(SidecarProtocolError):
            await client.observe_network_identity()
