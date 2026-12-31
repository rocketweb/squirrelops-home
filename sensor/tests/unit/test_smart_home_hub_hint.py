"""Router Guard's smart-home hub hint: parsers and classification.

A Matter/Thread border router (a smart-home hub) sends Router Advertisements
with a ULA on-link prefix and a Route Information Option for its Thread mesh
prefix, and does not offer itself as the default router. The hint explains a
Rogue IPv6 Router alert; it never suppresses one.

Fixtures use documentation-style values only: ULA prefixes under fd00:db8::,
2001:db8::/32 for global prefixes, and MAC prefix 00:00:5e:00:53.
"""

from __future__ import annotations

import ipaddress
import struct

import pytest

from squirrelops_home_sensor.security.network_identity import (
    MacOSHostObserver,
    RouterAdvertisement,
    looks_like_smart_home_hub,
    macos_router_advertisements,
    parse_ndp_prefixes,
    parse_netstat_inet6_routes,
    parse_sysctl_default_routers,
    smart_home_hub_verdict,
    snapshot_from_sidecar,
)

HUB = "fe80::53:a"
ROUTER = "fe80::1"

# ``ndp -pn``: prefixes learned from Router Advertisements, with the routers
# that advertised each one.
NDP_PN = """\
fd00:db8:a::/64 if=en0
flags=ALO vltime=1800, pltime=1800, expire=29m10s, ref=1
  advertised by
    fe80::53:a%en0 (reachable)
2001:db8:1::/64 if=en0
flags=LAO vltime=86400, pltime=14400, expire=23h59m, ref=1
  advertised by
    fe80::1%en0 (reachable)
    fe80::53:b%en0 (no neighbor state)
fe80::%en0/64 if=en0
flags=AILSO vltime=infinity, pltime=infinity, expire=Never, ref=0
  No advertising router
fd00:db8:7::/48 if=utun4
flags=LSO vltime=infinity, pltime=infinity, expire=Never, ref=1
  No advertising router
fd00:db8:c::/64 if=utun4
flags=ALO vltime=1800, pltime=1800, expire=29m10s, ref=1
  advertised by
    fe80::53:c%utun4 (reachable)
"""

# ``netstat -rnW -f inet6``: the hub's Route Information Option shows as a
# gateway route to its Thread prefix; the real router carries the default.
NETSTAT_RN = """\
Routing tables

Internet6:
Destination                                           Gateway                                               Flags               Netif Expire
default                                               fe80::1%en0                                           UGcg                  en0
default                                               fe80::%utun4                                          UGcIg               utun4
::1                                                   ::1                                                   UHL                   lo0
2001:db8:1::/64                                       link#6                                                UC                    en0
fd00:db8:a::/64                                       link#6                                                UC                    en0
fd00:db8:b::/64                                       fe80::53:a%en0                                        UGc                   en0
fd00:db8:a::200:5eff:fe00:5317                        0:0:5e:0:53:17                                        UHL                   lo0
fd00:db8:d::/64                                       fe80::53:c%utun4                                      UGc                 utun4
fe80::%en0/64                                         link#6                                                UCI                   en0
fe80::53:a%en0                                        0:0:5e:0:53:a                                         UHLWIi                en0
"""

NDP_RN = """\
Routing table
fe80::1%en0 if=en0, flags=, pref=medium, expire=21m
fe80::53:a%en0 if=en0, flags=, pref=medium, expire=1h58m
fe80::%utun4 if=utun4, flags=IST, pref=medium, expire=Never
"""

EN0 = 6
UTUN4 = 9
# stateflags of a kernel default-router record (netinet6/nd6.h).
INSTALLED = 0x01
INELIGIBLE = 0x10


def _drlist(*records: tuple[str, int, int]) -> str:
    """``sysctl -x net.inet6.icmp6.nd6_drlist`` for (address, if_index, stateflags).

    Each record is a 48-byte ``struct in6_defrouter``: a sockaddr_in6, the
    advertisement's flags, the kernel's state flags, the router lifetime, an
    expiry time and the interface index.
    """
    raw = b"".join(
        struct.pack(
            "<BBHI16sIBBHQH6x",
            28,
            30,
            0,
            0,
            ipaddress.IPv6Address(address).packed,
            index,
            0,
            state,
            7200 if state & INELIGIBLE else 1800,
            0,
            index,
        )
        for address, index, state in records
    )
    return (
        "net.inet6.icmp6.nd6_drlist: Format:S,in6_defrouter "
        f"Length:{len(raw)} Dump:0x{raw.hex()}\n"
    )


# The real router offers itself as the default router and is installed. The
# hub's advertisement had a router lifetime of zero, so the kernel keeps it
# as an entry that is never eligible to be the default router.
SYSCTL_DRLIST = _drlist(
    ("fe80::1", EN0, INSTALLED),
    ("fe80::53:a", EN0, INELIGIBLE),
    ("fe80::", UTUN4, 0x07),
)

NDP_AN = """\
Neighbor                             Linklayer Address  Netif Expire    St Flgs Prbs
fe80::1%en0                          0:0:5e:0:53:1        en0 23h59m58s S  R
fe80::53:a%en0                       0:0:5e:0:53:a        en0 23h59m58s S  R
"""


class TestNdpPrefixes:
    def test_prefixes_by_advertising_router_on_the_interface(self) -> None:
        assert parse_ndp_prefixes(NDP_PN, "en0") == {
            HUB: ["fd00:db8:a::/64"],
            ROUTER: ["2001:db8:1::/64"],
            "fe80::53:b": ["2001:db8:1::/64"],
        }

    def test_no_prefixes_is_empty(self) -> None:
        assert parse_ndp_prefixes("", "en0") == {}

    @pytest.mark.parametrize(
        "cut_off",
        [
            "2001:db8:2::/64 if=en0\n",
            "2001:db8:2::/64 if=en0\nflags=LAO vltime=1, pltime=1, expire=1s, ref=1\n",
            "2001:db8:2::/64 if=en0\nflags=LAO vltime=1, pltime=1, expire=1s, ref=1\n"
            "  advertised by\n",
        ],
    )
    def test_a_block_that_stops_short_is_none(self, cut_off: str) -> None:
        assert parse_ndp_prefixes(NDP_PN + cut_off, "en0") is None
        assert parse_ndp_prefixes(cut_off + NDP_PN, "en0") is None

    @pytest.mark.parametrize(
        "text",
        [
            NDP_PN + "something unexpected\n",
            "flags=ALO vltime=1800\n",
            "fd00:db8:a::/64 if=en0\nflags=ALO\n  advertised by\n    not-an-address\n",
            "fd00:db8:a::/999 if=en0\nflags=ALO\n  No advertising router\n",
        ],
    )
    def test_unparseable_is_none(self, text: str) -> None:
        assert parse_ndp_prefixes(text, "en0") is None


class TestNetstatRoutes:
    def test_gateway_routes_on_the_interface(self) -> None:
        assert parse_netstat_inet6_routes(NETSTAT_RN, "en0") == [
            ("default", ROUTER),
            ("fd00:db8:b::/64", HUB),
        ]

    def test_other_interface(self) -> None:
        assert parse_netstat_inet6_routes(NETSTAT_RN, "utun4") == [
            ("default", "fe80::"),
            ("fd00:db8:d::/64", "fe80::53:c"),
        ]

    def test_no_routes_on_the_interface_is_empty(self) -> None:
        assert parse_netstat_inet6_routes(NETSTAT_RN, "en9") == []

    def test_a_host_route_through_a_router_is_a_128_route(self) -> None:
        # A Route Information Option for one address, or a redirect, shows
        # as a host route. It is a route the router attracts all the same.
        text = NETSTAT_RN + (
            "2001:db8:9::5                                         "
            "fe80::53:a%en0                                        UGH                   en0\n"
        )
        assert parse_netstat_inet6_routes(text, "en0") == [
            ("default", ROUTER),
            ("fd00:db8:b::/64", HUB),
            ("2001:db8:9::5/128", HUB),
        ]

    def test_a_host_route_inside_the_routers_own_route_is_not_another_route(self) -> None:
        # Using a route clones a host route under it, through the same router.
        text = NETSTAT_RN + (
            "fd00:db8:b::17                                        "
            "fe80::53:a%en0                                        UGHW                  en0\n"
            "2001:db8:7::9                                         "
            "fe80::1%en0                                           UGHW                  en0\n"
        )
        assert parse_netstat_inet6_routes(text, "en0") == [
            ("default", ROUTER),
            ("fd00:db8:b::/64", HUB),
        ]

    def test_a_host_route_inside_another_routers_route_still_counts(self) -> None:
        text = NETSTAT_RN.replace(
            "fd00:db8:b::/64                                       fe80::53:a%en0",
            "fd00:db8:b::/64                                       fe80::53:b%en0",
        ) + (
            "fd00:db8:b::17                                        "
            "fe80::53:a%en0                                        UGH                   en0\n"
        )
        assert ("fd00:db8:b::17/128", HUB) in (parse_netstat_inet6_routes(text, "en0") or [])

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "Routing tables\n\nInternet6:\n",
            NETSTAT_RN + "broken\n",
            NETSTAT_RN.replace("fd00:db8:b::/64", "fd00:db8:b::/999"),
        ],
    )
    def test_unparseable_is_none(self, text: str) -> None:
        assert parse_netstat_inet6_routes(text, "en0") is None


class TestSysctlDefaultRouters:
    def test_whether_each_router_offers_a_default_route(self) -> None:
        assert parse_sysctl_default_routers(SYSCTL_DRLIST, EN0) == {ROUTER: True, HUB: False}

    def test_other_interface(self) -> None:
        assert parse_sysctl_default_routers(SYSCTL_DRLIST, UTUN4) == {"fe80::": True}

    def test_an_eligible_router_that_is_not_installed_still_offers(self) -> None:
        # A second default router waits its turn: it is in the list, not in
        # the routing table.
        text = _drlist(("fe80::1", EN0, INSTALLED), ("fe80::66", EN0, 0))
        assert parse_sysctl_default_routers(text, EN0) == {ROUTER: True, "fe80::66": True}

    def test_an_empty_list(self) -> None:
        assert parse_sysctl_default_routers(_drlist(), EN0) == {}

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "net.inet6.icmp6.nd6_drlist: Format:S,in6_defrouter Length:48 Dump:0x00",
            SYSCTL_DRLIST.replace("in6_defrouter", "in6_defrouter_v2"),
            SYSCTL_DRLIST.replace("Dump:0x1c1e", "Dump:0x1c02"),
            SYSCTL_DRLIST.strip() + "00\n",
            _drlist(("fe80::53:a", EN0, INELIGIBLE), ("fe80::53:a", EN0, 0)),
        ],
    )
    def test_unparseable_is_none(self, text: str) -> None:
        assert parse_sysctl_default_routers(text, EN0) is None


def _hub(**changes: object) -> RouterAdvertisement:
    fields: dict = {
        "address": HUB,
        "prefixes": ("fd00:db8:a::/64",),
        "routes": ("fd00:db8:b::/64",),
        "default_route": False,
        "rdnss": False,
    }
    fields.update(changes)
    return RouterAdvertisement(**fields)


class TestClassification:
    def test_a_border_router_looks_like_a_hub(self) -> None:
        assert looks_like_smart_home_hub(_hub())

    def test_rdnss_unknown_is_not_disqualifying(self) -> None:
        # macOS cannot attribute RDNSS to a router.
        assert looks_like_smart_home_hub(_hub(rdnss=None))

    def test_routes_only_without_an_on_link_prefix(self) -> None:
        # A border router joining a network that already has a usable prefix
        # advertises only its Thread route.
        assert looks_like_smart_home_hub(_hub(prefixes=()))

    def test_several_ula_routes(self) -> None:
        assert looks_like_smart_home_hub(_hub(routes=("fd00:db8:b::/64", "fd00:db8:e::/64")))

    @pytest.mark.parametrize(
        "changes",
        [
            {"default_route": True},
            {"default_route": None},
            {"rdnss": True},
            {"routes": ()},
            {"routes": ("fd00:db8:b::/48",)},
            {"routes": ("2001:db8:b::/64",)},
            {"routes": ("fd00:db8:b::/64", "::/0")},
            {"prefixes": ("2001:db8:1::/64",)},
            {"prefixes": ("fd00:db8:a::/64", "2001:db8:1::/64")},
        ],
    )
    def test_anything_else_is_not_a_hub(self, changes: dict) -> None:
        assert not looks_like_smart_home_hub(_hub(**changes))

    @pytest.mark.parametrize(
        "changes",
        [
            {"default_route": True},
            {"rdnss": True},
            {"routes": ("fd00:db8:b::/48",)},
            {"routes": ("2001:db8:b::/64",)},
            {"routes": ("fd00:db8:b::/64", "2001:db8:9::5/128")},
            # fc00::/8 is the half of fc00::/7 that RFC 4193 leaves undefined.
            {"routes": ("fc00:db8:b::/64",)},
            {"prefixes": ("fc00:db8:a::/64",)},
            {"prefixes": ("2001:db8:1::/64",)},
            # What a hub never announces outweighs what the source cannot see.
            {"default_route": None, "prefixes": ("2001:db8:1::/64",)},
            {"routes": (), "default_route": True},
            {"routes": None, "prefixes": None, "default_route": True},
            {"routes": None, "prefixes": ("2001:db8:1::/64",)},
        ],
    )
    def test_announcing_what_a_hub_never_does_is_definitely_not_a_hub(self, changes: dict) -> None:
        assert smart_home_hub_verdict(_hub(**changes)) is False

    @pytest.mark.parametrize(
        "changes",
        [{"default_route": None}, {"routes": ()}, {"routes": None}, {"prefixes": None}],
    )
    def test_too_little_to_go_on_is_no_verdict(self, changes: dict) -> None:
        assert smart_home_hub_verdict(_hub(**changes)) is None
        assert not looks_like_smart_home_hub(_hub(**changes))

    def test_a_border_router_is_a_hub_by_verdict(self) -> None:
        assert smart_home_hub_verdict(_hub()) is True
        assert smart_home_hub_verdict(_hub(rdnss=None)) is True

    def test_as_dict(self) -> None:
        assert _hub().as_dict() == {
            "address": HUB,
            "prefixes": ["fd00:db8:a::/64"],
            "routes": ["fd00:db8:b::/64"],
            "default_route": False,
            "rdnss": False,
            "likely_smart_home_hub": True,
        }


class TestMacOSAdvertisements:
    def test_composed_from_prefixes_and_routes(self) -> None:
        prefixes = parse_ndp_prefixes(NDP_PN, "en0")
        routes = parse_netstat_inet6_routes(NETSTAT_RN, "en0")
        assert prefixes is not None and routes is not None

        offers = parse_sysctl_default_routers(SYSCTL_DRLIST, EN0)
        advertisements = macos_router_advertisements([ROUTER, HUB], prefixes, routes, offers)

        assert advertisements == (
            RouterAdvertisement(
                address=ROUTER,
                prefixes=("2001:db8:1::/64",),
                routes=(),
                default_route=True,
                rdnss=None,
            ),
            RouterAdvertisement(
                address=HUB,
                prefixes=("fd00:db8:a::/64",),
                routes=("fd00:db8:b::/64",),
                default_route=False,
                rdnss=None,
            ),
        )
        assert not looks_like_smart_home_hub(advertisements[0])
        assert looks_like_smart_home_hub(advertisements[1])

    def test_a_default_router_that_is_not_installed_is_not_a_hub(self) -> None:
        # Another router holds the default route. This one offers itself too,
        # with a ULA prefix and route like a hub's, and takes over when the
        # first one goes away.
        prefixes = parse_ndp_prefixes(NDP_PN, "en0")
        routes = parse_netstat_inet6_routes(NETSTAT_RN, "en0")
        offers = parse_sysctl_default_routers(
            _drlist(("fe80::1", EN0, INSTALLED), ("fe80::53:a", EN0, 0)), EN0
        )
        assert prefixes is not None and routes is not None

        hub = macos_router_advertisements([HUB], prefixes, routes, offers)[0]

        assert hub.default_route is True
        assert not looks_like_smart_home_hub(hub)

    @pytest.mark.parametrize("offers", [None, {}, {ROUTER: True}])
    def test_without_the_kernels_record_the_default_route_is_unknown(
        self, offers: dict[str, bool] | None
    ) -> None:
        # No default route through a router does not mean it offers none.
        prefixes = parse_ndp_prefixes(NDP_PN, "en0")
        routes = parse_netstat_inet6_routes(NETSTAT_RN, "en0")
        assert prefixes is not None and routes is not None

        hub = macos_router_advertisements([HUB], prefixes, routes, offers)[0]

        assert hub.default_route is None
        assert not looks_like_smart_home_hub(hub)

    def test_an_installed_default_route_outranks_the_kernels_record(self) -> None:
        prefixes = parse_ndp_prefixes(NDP_PN, "en0")
        routes = parse_netstat_inet6_routes(NETSTAT_RN, "en0")
        assert prefixes is not None and routes is not None

        router = macos_router_advertisements([ROUTER], prefixes, routes, {ROUTER: False})[0]

        assert router.default_route is True

    async def test_observer_attaches_advertisements(self) -> None:
        outputs = {
            "ndp -rn": NDP_RN,
            "ndp -an": NDP_AN,
            "ndp -pn": NDP_PN,
            "netstat": NETSTAT_RN,
            "sysctl": SYSCTL_DRLIST,
        }
        calls: list[list[str]] = []

        async def runner(argv: list[str]) -> str | None:
            calls.append(argv)
            key = f"ndp {argv[1]}" if argv[0] == "ndp" else argv[0]
            return outputs.get(key)

        observer = MacOSHostObserver(
            interface="en0",
            subnet="192.0.2.0/24",
            fallback_gateway_ip=None,
            runner=runner,
            interface_index=EN0,
        )
        snapshot = await observer.observe({})

        assert ["netstat", "-rnW", "-f", "inet6"] in calls
        assert ["ndp", "-pn"] in calls
        assert ["sysctl", "-x", "net.inet6.icmp6.nd6_drlist"] in calls
        # The pinned value is unchanged: addresses and MACs only.
        assert snapshot.ipv6.value == {
            "routers": [
                {"address": ROUTER, "mac": "00:00:5E:00:53:01"},
                {"address": HUB, "mac": "00:00:5E:00:53:0A"},
            ]
        }
        hub = next(ad for ad in snapshot.ipv6.advertisements if ad.address == HUB)
        assert looks_like_smart_home_hub(hub)

    @staticmethod
    async def _advertisement(address: str, **outputs: str | None) -> RouterAdvertisement:
        """What the observer reports for a router, with some sources replaced."""
        sources = {"rn": NDP_RN, "an": NDP_AN, "pn": NDP_PN, "netstat": NETSTAT_RN}
        sources["sysctl"] = SYSCTL_DRLIST
        sources.update(outputs)

        async def runner(argv: list[str]) -> str | None:
            return sources.get(argv[1].lstrip("-") if argv[0] == "ndp" else argv[0])

        observer = MacOSHostObserver(
            interface="en0",
            subnet="192.0.2.0/24",
            fallback_gateway_ip=None,
            runner=runner,
            interface_index=EN0,
        )
        snapshot = await observer.observe({})
        assert snapshot.ipv6.known
        return next(ad for ad in snapshot.ipv6.advertisements if ad.address == address)

    @pytest.mark.parametrize("output", [None, "garbage that does not parse\n"])
    @pytest.mark.parametrize("failing", ["pn", "netstat", "sysctl"])
    async def test_a_failed_source_is_unknown_and_the_others_still_count(
        self, failing: str, output: str | None
    ) -> None:
        # Too little to call the hub a hub.
        assert smart_home_hub_verdict(await self._advertisement(HUB, **{failing: output})) is None
        # The real router announces a public prefix and a default route:
        # either one is enough, whichever source the other came from.
        router = await self._advertisement(ROUTER, **{failing: output})
        assert smart_home_hub_verdict(router) is False

    @pytest.mark.parametrize("empty", ["", "\n"])
    async def test_an_empty_prefix_table_is_an_answer(self, empty: str) -> None:
        hub = await self._advertisement(HUB, pn=empty)
        assert hub.prefixes == ()
        assert smart_home_hub_verdict(hub) is True

    @pytest.mark.parametrize("drlist", [None, "garbage that does not parse\n"])
    async def test_without_the_kernels_router_list_no_router_looks_like_a_hub(
        self, drlist: str | None
    ) -> None:
        outputs = {
            "ndp -rn": NDP_RN,
            "ndp -an": NDP_AN,
            "ndp -pn": NDP_PN,
            "netstat": NETSTAT_RN,
            "sysctl": drlist,
        }

        async def runner(argv: list[str]) -> str | None:
            key = f"ndp {argv[1]}" if argv[0] == "ndp" else argv[0]
            return outputs.get(key)

        observer = MacOSHostObserver(
            interface="en0",
            subnet="192.0.2.0/24",
            fallback_gateway_ip=None,
            runner=runner,
            interface_index=EN0,
        )
        snapshot = await observer.observe({})

        assert snapshot.ipv6.known
        hub = next(ad for ad in snapshot.ipv6.advertisements if ad.address == HUB)
        assert hub.default_route is None
        assert not looks_like_smart_home_hub(hub)


class TestSidecarAdvertisements:
    def _raw(self, advertisements: object) -> dict:
        return {
            "ipv6_routers": [
                {"address": HUB, "mac": "00:00:5e:00:53:0a"},
                {"address": ROUTER, "mac": "00:00:5e:00:53:01"},
            ],
            "ipv6_listening_seconds": 3600.0,
            "ipv6_router_advertisements": advertisements,
        }

    def test_advertisements_are_attached(self) -> None:
        snapshot = snapshot_from_sidecar(
            self._raw(
                [
                    {
                        "address": "FE80::53:A",
                        "prefixes": ["fd00:db8:a::/64"],
                        "routes": ["fd00:db8:b::/64"],
                        "router_lifetime": 0,
                        "rdnss": False,
                    },
                    {
                        "address": ROUTER,
                        "prefixes": ["2001:db8:1::/64"],
                        "routes": [],
                        "router_lifetime": 1800,
                        "rdnss": True,
                    },
                ]
            ),
            {},
        )
        assert snapshot.ipv6.known
        assert snapshot.ipv6.advertisements == (
            RouterAdvertisement(
                address=ROUTER,
                prefixes=("2001:db8:1::/64",),
                routes=(),
                default_route=True,
                rdnss=True,
            ),
            RouterAdvertisement(
                address=HUB,
                prefixes=("fd00:db8:a::/64",),
                routes=("fd00:db8:b::/64",),
                default_route=False,
                rdnss=False,
            ),
        )

    @pytest.mark.parametrize(
        "advertisements",
        [
            None,
            "nope",
            [{"address": HUB, "prefixes": ["bogus"], "routes": [], "router_lifetime": 0}],
            [{"address": HUB, "prefixes": [], "routes": "x", "router_lifetime": 0}],
            [{"address": HUB, "prefixes": [], "routes": [], "router_lifetime": "0"}],
            [{"address": HUB, "prefixes": [], "routes": [], "router_lifetime": True}],
            [{"address": "192.0.2.1", "prefixes": [], "routes": [], "router_lifetime": 0}],
            # An advertisement for a router the helper does not report.
            [
                {
                    "address": "fe80::99",
                    "prefixes": [],
                    "routes": ["fd00:db8:b::/64"],
                    "router_lifetime": 0,
                    "rdnss": False,
                }
            ],
        ],
    )
    def test_a_malformed_advertisement_is_dropped_not_the_routers(
        self, advertisements: object
    ) -> None:
        snapshot = snapshot_from_sidecar(self._raw(advertisements), {})
        assert snapshot.ipv6.known
        assert snapshot.ipv6.advertisements == ()
