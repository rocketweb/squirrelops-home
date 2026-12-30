"""Router Guard's smart-home hub hint: parsers and classification.

A Matter/Thread border router (a smart-home hub) sends Router Advertisements
with a ULA on-link prefix and a Route Information Option for its Thread mesh
prefix, and does not offer itself as the default router. The hint explains a
Rogue IPv6 Router alert; it never suppresses one.

Fixtures use documentation-style values only: ULA prefixes under fd00:db8::,
2001:db8::/32 for global prefixes, and MAC prefix 00:00:5e:00:53.
"""

from __future__ import annotations

import pytest

from squirrelops_home_sensor.security.network_identity import (
    MacOSHostObserver,
    RouterAdvertisement,
    looks_like_smart_home_hub,
    macos_router_advertisements,
    parse_ndp_prefixes,
    parse_netstat_inet6_routes,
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

        advertisements = macos_router_advertisements([ROUTER, HUB], prefixes, routes)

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

    async def test_observer_attaches_advertisements(self) -> None:
        outputs = {
            "ndp -rn": NDP_RN,
            "ndp -an": NDP_AN,
            "ndp -pn": NDP_PN,
            "netstat": NETSTAT_RN,
        }
        calls: list[list[str]] = []

        async def runner(argv: list[str]) -> str | None:
            calls.append(argv)
            key = f"ndp {argv[1]}" if argv[0] == "ndp" else argv[0]
            return outputs.get(key)

        observer = MacOSHostObserver(
            interface="en0", subnet="192.0.2.0/24", fallback_gateway_ip=None, runner=runner
        )
        snapshot = await observer.observe({})

        assert ["netstat", "-rnW", "-f", "inet6"] in calls
        assert ["ndp", "-pn"] in calls
        # The pinned value is unchanged: addresses and MACs only.
        assert snapshot.ipv6.value == {
            "routers": [
                {"address": ROUTER, "mac": "00:00:5E:00:53:01"},
                {"address": HUB, "mac": "00:00:5E:00:53:0A"},
            ]
        }
        hub = next(ad for ad in snapshot.ipv6.advertisements if ad.address == HUB)
        assert looks_like_smart_home_hub(hub)

    @pytest.mark.parametrize("failing", ["ndp -pn", "netstat"])
    async def test_a_failed_detail_source_leaves_the_routers_known(self, failing: str) -> None:
        outputs = {
            "ndp -rn": NDP_RN,
            "ndp -an": NDP_AN,
            "ndp -pn": NDP_PN,
            "netstat": NETSTAT_RN,
        }
        outputs[failing] = "garbage that does not parse\n"

        async def runner(argv: list[str]) -> str | None:
            key = f"ndp {argv[1]}" if argv[0] == "ndp" else argv[0]
            return outputs.get(key)

        observer = MacOSHostObserver(
            interface="en0", subnet="192.0.2.0/24", fallback_gateway_ip=None, runner=runner
        )
        snapshot = await observer.observe({})

        assert snapshot.ipv6.known
        assert snapshot.ipv6.advertisements == ()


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
