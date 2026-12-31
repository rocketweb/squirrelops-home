"""Parsers for the macOS and Linux network-identity sources.

Fixtures use documentation addresses only (192.0.2.0/24, 198.51.100.0/24,
2001:db8::/32, MAC prefix 00:00:5e:00:53).
"""

from __future__ import annotations

import asyncio
import os
import signal
import sys

import pytest

from squirrelops_home_sensor.security import network_identity
from squirrelops_home_sensor.security.network_identity import (
    DHCP_SERVER,
    DNS_RESOLVER,
    IPV6_ROUTER,
    MacOSHostObserver,
    compare,
    observe_gateway,
    parse_ipconfig_getpacket,
    parse_ndp_neighbors,
    parse_ndp_routers,
    parse_resolv_conf,
    parse_route_get,
    parse_scutil_dns,
    partition_gateway_conflicts,
    run_trusted_command,
    snapshot_from_sidecar,
)

IPCONFIG_GETPACKET = """\
op = BOOTREPLY
htype = 1
flags = 0
hlen = 6
hops = 0
xid = 0x2d1c5c0b
secs = 0
ciaddr = 0.0.0.0
yiaddr = 192.0.2.23
siaddr = 192.0.2.1
giaddr = 0.0.0.0
chaddr = 0:0:5e:0:53:17
sname =
file =
options:
Options count is 9
dhcp_message_type (uint8): ACK 0x5
server_identifier (ip): 192.0.2.1
lease_time (uint32): 0x15180
subnet_mask (ip): 255.255.255.0
router (ip_mult): {192.0.2.1}
domain_name_server (ip_mult): {192.0.2.1, 198.51.100.53}
domain_name (string): example
end (none):
"""

SCUTIL_DNS = """\
DNS configuration

resolver #1
  search domain[0] : example
  nameserver[0] : 192.0.2.1
  if_index : 6 (en0)
  flags    : Request A records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : local
  options  : mdns
  timeout  : 5
  flags    : Request A records
  reach    : 0x00000000 (Not Reachable)
  order    : 300000

resolver #3
  nameserver[0] : 198.51.100.200
  if_index : 21 (utun4)
  flags    : Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)

DNS configuration (for scoped queries)

resolver #1
  search domain[0] : example
  nameserver[0] : 192.0.2.1
  nameserver[1] : fe80::1%en0
  if_index : 6 (en0)
  flags    : Scoped, Request A records, Request AAAA records
  reach    : 0x00020002 (Reachable,Directly Reachable Address)

resolver #2
  domain   : corp.example
  nameserver[0] : 198.51.100.200
  if_index : 6 (en0)
  flags    : Scoped
  reach    : 0x00000003 (Reachable,Transient Connection)

resolver #3
  nameserver[0] : 198.51.100.200
  if_index : 21 (utun4)
  flags    : Scoped, Request A records
  reach    : 0x00000003 (Reachable,Transient Connection)
"""

NDP_RN = """\
Routing table
fe80::1%en0 if=en0, flags=, pref=medium, expire=21m
fe80::5efe:c000:201%utun4 if=utun4, flags=, pref=medium, expire=Never
"""

NDP_AN = """\
Neighbor                             Linklayer Address  Netif Expire    St Flgs Prbs
2001:db8::1                          0:0:5e:0:53:1        en0 23h59m58s S  R
fe80::1%en0                          0:0:5e:0:53:1        en0 23h59m58s S  R
fe80::20%en0                         (incomplete)         en0 expired   N
fe80::30%utun4                       0:0:5e:0:53:30     utun4 permanent R
"""

ROUTE_GET = """\
   route to: default
destination: default
       mask: default
    gateway: 192.0.2.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,IFSCOPE>
"""


class TestIpconfigGetpacket:
    def test_parses_server_router_and_dns(self) -> None:
        lease = parse_ipconfig_getpacket(IPCONFIG_GETPACKET)
        assert lease is not None
        assert lease.server_identifier == "192.0.2.1"
        assert lease.routers == ("192.0.2.1",)
        assert lease.dns_servers == ("192.0.2.1", "198.51.100.53")

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "garbage that is not a packet",
            IPCONFIG_GETPACKET.replace("server_identifier (ip): 192.0.2.1", ""),
            IPCONFIG_GETPACKET.replace("192.0.2.1\n", "not-an-ip\n", 1).replace(
                "server_identifier (ip): 192.0.2.1", "server_identifier (ip): bogus"
            ),
            IPCONFIG_GETPACKET.replace("{192.0.2.1}", "192.0.2.1 no braces"),
        ],
    )
    def test_unparseable_is_none(self, text: str) -> None:
        assert parse_ipconfig_getpacket(text) is None


class TestScutilDns:
    def test_uses_scoped_default_resolver_for_the_interface(self) -> None:
        assert parse_scutil_dns(SCUTIL_DNS, "en0") == ["192.0.2.1", "fe80::1"]

    def test_other_interface(self) -> None:
        assert parse_scutil_dns(SCUTIL_DNS, "utun4") == ["198.51.100.200"]

    @pytest.mark.parametrize(
        "text",
        [
            "",
            SCUTIL_DNS.split("DNS configuration (for scoped queries)")[0],
            SCUTIL_DNS.replace(
                "nameserver[0] : 192.0.2.1\n  nameserver[1]",
                "nameserver[0] : nope\n  nameserver[1]",
            ),
        ],
    )
    def test_unparseable_or_absent_is_none(self, text: str) -> None:
        assert parse_scutil_dns(text, "en0") is None

    def test_missing_interface_is_none(self) -> None:
        assert parse_scutil_dns(SCUTIL_DNS, "en7") is None


class TestNdp:
    def test_routers_on_interface(self) -> None:
        assert parse_ndp_routers(NDP_RN, "en0") == ["fe80::1"]

    def test_no_routers_is_an_empty_list(self) -> None:
        assert parse_ndp_routers("", "en0") == []
        assert parse_ndp_routers("Routing table\n", "en0") == []

    def test_unparseable_router_line_is_none(self) -> None:
        assert parse_ndp_routers(NDP_RN + "something unexpected\n", "en0") is None

    def test_neighbors_with_link_layer_addresses(self) -> None:
        assert parse_ndp_neighbors(NDP_AN, "en0") == {
            "2001:db8::1": "00:00:5E:00:53:01",
            "fe80::1": "00:00:5E:00:53:01",
            "fe80::20": None,
        }

    @pytest.mark.parametrize("text", ["", "no header here\n", "Neighbor x\nbroken\n"])
    def test_unparseable_neighbors_is_none(self, text: str) -> None:
        assert parse_ndp_neighbors(text, "en0") is None


class TestRouteAndResolvConf:
    def test_route_get(self) -> None:
        assert parse_route_get(ROUTE_GET) == "192.0.2.1"
        assert parse_route_get("route: writing to routing socket: not in table") is None
        assert parse_route_get("    gateway: fe80::1%en0\n") is None

    def test_resolv_conf(self) -> None:
        text = "# generated\nsearch example\nnameserver 192.0.2.1\nnameserver 2001:db8::53\n"
        assert parse_resolv_conf(text) == ["192.0.2.1", "2001:db8::53"]

    def test_loopback_stub_only_is_unknown(self) -> None:
        assert parse_resolv_conf("nameserver 127.0.0.53\noptions edns0\n") is None
        assert parse_resolv_conf("") is None


class TestMacOSObserver:
    async def test_full_observation(self) -> None:
        outputs = {
            "route": ROUTE_GET,
            "ipconfig": IPCONFIG_GETPACKET,
            "scutil": SCUTIL_DNS,
            "ndp -rn": NDP_RN,
            "ndp -an": NDP_AN,
        }

        async def runner(argv: list[str]) -> str | None:
            key = argv[0] if argv[0] != "ndp" else f"ndp {argv[1]}"
            # ndp -pn and netstat only explain routers; see test_smart_home_hub_hint.
            return outputs.get(key)

        observer = MacOSHostObserver(
            interface="en0", subnet="192.0.2.0/24", fallback_gateway_ip=None, runner=runner
        )
        snapshot = await observer.observe({"192.0.2.1": "00:00:5E:00:53:01"})

        assert snapshot.gateway_ip == "192.0.2.1"
        assert snapshot.dhcp.value == {"servers": ["192.0.2.1"]}
        assert snapshot.dhcp.claimants[0].mac == "00:00:5E:00:53:01"
        assert snapshot.dns.value == {"resolvers": ["192.0.2.1", "fe80::1"]}
        assert snapshot.ipv6.value == {
            "routers": [{"address": "fe80::1", "mac": "00:00:5E:00:53:01"}]
        }
        assert snapshot.ipv6.absence_reliable

    async def test_failed_commands_are_unknown_not_changed(self) -> None:
        async def runner(argv: list[str]) -> str | None:
            return None

        observer = MacOSHostObserver(
            interface="en0",
            subnet="192.0.2.0/24",
            fallback_gateway_ip="192.0.2.1",
            runner=runner,
        )
        snapshot = await observer.observe({})

        assert snapshot.gateway_ip == "192.0.2.1"
        assert not snapshot.dhcp.known
        assert not snapshot.dns.known
        assert not snapshot.ipv6.known

    async def test_gateway_outside_the_lan_falls_back(self) -> None:
        async def runner(argv: list[str]) -> str | None:
            return ROUTE_GET.replace("192.0.2.1", "198.51.100.1") if argv[0] == "route" else None

        observer = MacOSHostObserver(
            interface="en0",
            subnet="192.0.2.0/24",
            fallback_gateway_ip="192.0.2.1",
            runner=runner,
        )
        assert (await observer.observe({})).gateway_ip == "192.0.2.1"

    def test_rejects_unsafe_interface_names(self) -> None:
        with pytest.raises(ValueError):
            MacOSHostObserver(
                interface="en0; rm -rf /", subnet="192.0.2.0/24", fallback_gateway_ip=None
            )


class TestSidecarSnapshot:
    def test_valid_answer(self) -> None:
        snapshot = snapshot_from_sidecar(
            {
                "gateway_ip": "192.0.2.1",
                "resolvers": ["192.0.2.1"],
                "ipv6_routers": [{"address": "fe80::1", "mac": "00:00:5e:00:53:01"}],
                "ipv6_listening_seconds": 60.0,
                "dhcp": {"servers": [{"server_id": "192.0.2.1", "mac": "00:00:5e:00:53:01"}]},
            },
            {},
        )
        assert snapshot.gateway_ip == "192.0.2.1"
        assert snapshot.dns.value == {"resolvers": ["192.0.2.1"]}
        assert snapshot.dhcp.claimants[0].mac == "00:00:5E:00:53:01"
        assert snapshot.ipv6.value == {
            "routers": [{"address": "fe80::1", "mac": "00:00:5E:00:53:01"}]
        }
        assert snapshot.ipv6.absence_reliable is False

    def test_no_dhcp_servers_and_no_resolvers_are_unknown(self) -> None:
        snapshot = snapshot_from_sidecar(
            {"gateway_ip": None, "resolvers": None, "ipv6_routers": None, "dhcp": {"servers": []}},
            {},
        )
        assert snapshot.gateway_ip is None
        assert not snapshot.dhcp.known
        assert not snapshot.dns.known
        assert not snapshot.ipv6.known

    @pytest.mark.parametrize(
        "raw",
        [
            None,
            "nope",
            {"gateway_ip": "2001:db8::1"},
            {"resolvers": ["bogus"]},
            {"ipv6_routers": [{"address": "192.0.2.1", "mac": None}]},
            {"dhcp": {"servers": [{"server_id": "bogus"}]}},
        ],
    )
    def test_malformed_fields_are_unknown(self, raw: object) -> None:
        snapshot = snapshot_from_sidecar(raw, {})
        assert snapshot.gateway_ip is None
        assert not snapshot.dns.known
        assert not snapshot.ipv6.known
        assert not snapshot.dhcp.known

    @pytest.mark.parametrize(
        ("listening", "reliable"),
        [
            (None, False),
            (True, False),
            ("1800", False),
            (0.0, False),
            (1799.9, False),
            (1800.0, True),
            (86400, True),
        ],
    )
    def test_router_absence_is_reliable_after_a_full_advertisement_interval(
        self, listening: object, reliable: bool
    ) -> None:
        raw: dict = {"ipv6_routers": []}
        if listening is not None:
            raw["ipv6_listening_seconds"] = listening
        snapshot = snapshot_from_sidecar(raw, {})
        assert snapshot.ipv6.value == {"routers": []}
        assert snapshot.ipv6.absence_reliable is reliable


class TestCompareAndGateway:
    def test_partition_takes_both_conflict_shapes(self) -> None:
        conflicts = [
            {
                "kind": "ip_claimed_by_multiple_macs",
                "ip_addresses": ["192.0.2.1"],
                "mac_addresses": ["a", "b"],
            },
            {
                "kind": "mac_observed_at_multiple_ips",
                "ip_addresses": ["192.0.2.1", "192.0.2.66"],
                "mac_addresses": ["c"],
            },
            {
                "kind": "ip_claimed_by_multiple_macs",
                "ip_addresses": ["192.0.2.30"],
                "mac_addresses": ["d", "e"],
            },
        ]
        gateway, others = partition_gateway_conflicts(conflicts, "192.0.2.1")
        assert len(gateway) == 2
        assert others == [conflicts[2]]
        assert partition_gateway_conflicts(conflicts, None) == ([], conflicts)

    def test_gateway_absent_from_arp_is_unknown(self) -> None:
        assert not observe_gateway("192.0.2.1", [], [], arp_trusted=True).known
        assert not observe_gateway(
            "192.0.2.1", [("192.0.2.1", "00:00:5e:00:53:01")], [], arp_trusted=False
        ).known

    def test_set_comparisons(self) -> None:
        assert (
            compare(DHCP_SERVER, {"servers": ["192.0.2.1"]}, {"servers": ["192.0.2.1"]}).entries
            == ()
        )
        assert (
            compare(
                DNS_RESOLVER,
                {"resolvers": ["192.0.2.1", "2001:db8::53"]},
                {"resolvers": ["192.0.2.1", "fe80::66"]},
            ).title
            == "DNS resolver changed to fe80::66"
        )
        assert (
            compare(
                IPV6_ROUTER,
                {"routers": [{"address": "fe80::1", "mac": None}]},
                {"routers": [{"address": "fe80::1", "mac": "00:00:5E:00:53:01"}]},
            ).entries
            == ()
        )


class TestRunTrustedCommand:
    @pytest.fixture(autouse=True)
    def _python_is_trusted(self, monkeypatch) -> None:
        monkeypatch.setattr(
            "squirrelops_home_sensor.subprocess_security.trusted_executable",
            lambda name: sys.executable,
        )

    async def test_output_is_returned(self) -> None:
        assert await run_trusted_command(["ndp", "-c", "print('ok')"]) == "ok\n"

    async def test_no_output_is_not_a_failure(self) -> None:
        assert await run_trusted_command(["ndp", "-c", ""]) == ""

    async def test_a_failure_is_none(self) -> None:
        assert await run_trusted_command(["ndp", "-c", "print('x'); raise SystemExit(1)"]) is None

    async def test_endless_output_is_cut_off(self, monkeypatch) -> None:
        monkeypatch.setattr(network_identity, "_MAX_COMMAND_OUTPUT_BYTES", 100_000)
        endless = "import sys\nwhile True: sys.stdout.write('x' * 65536)"
        # Python 3.11 does not report a process as finished while its output
        # is unread, so stopping it must not wait for that.
        run = run_trusted_command(["ndp", "-c", endless], timeout=30)
        assert await asyncio.wait_for(run, timeout=10) is None

    async def test_a_command_that_writes_and_then_hangs_is_none(self) -> None:
        stuck = "import sys, time; sys.stdout.write('x' * 1_000_000); time.sleep(60)"
        run = run_trusted_command(["ndp", "-c", stuck], timeout=0.5)
        assert await asyncio.wait_for(run, timeout=10) is None

    @pytest.mark.parametrize(
        "child", ["import time; time.sleep(8)", "while True: print('x' * 65536)"]
    )
    @pytest.mark.parametrize("exits", [True, False])
    async def test_a_child_that_keeps_the_output_open_is_not_waited_for(
        self, child: str, exits: bool, tmp_path
    ) -> None:
        pid_file = tmp_path / "pid"
        command = (
            "import pathlib, subprocess, sys, time\n"
            f"child = subprocess.Popen([sys.executable, '-c', {child!r}])\n"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(child.pid))\n"
            + ("" if exits else "time.sleep(60)")
        )
        try:
            run = run_trusted_command(["ndp", "-c", command], timeout=0.7)
            assert await asyncio.wait_for(run, timeout=5) is None
        finally:
            os.kill(int(pid_file.read_text()), signal.SIGKILL)

    async def test_a_cancelled_command_is_killed(self, tmp_path) -> None:
        pid_file = tmp_path / "pid"
        command = (
            "import os, pathlib, time\n"
            f"pathlib.Path({str(pid_file)!r}).write_text(str(os.getpid()))\n"
            "time.sleep(60)"
        )
        task = asyncio.create_task(run_trusted_command(["ndp", "-c", command], timeout=30))
        for _ in range(1000):
            if pid_file.exists() and pid_file.read_text():
                break
            await asyncio.sleep(0.01)
        pid = int(pid_file.read_text())
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        for _ in range(500):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            await asyncio.sleep(0.01)
        os.kill(pid, signal.SIGKILL)
        pytest.fail("the cancelled command was still running")

    async def test_a_command_that_hangs_is_none(self) -> None:
        hang = "import time; time.sleep(60)"
        assert await run_trusted_command(["ndp", "-c", hang], timeout=0.5) is None
