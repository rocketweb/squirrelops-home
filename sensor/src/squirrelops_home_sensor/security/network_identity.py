"""Router Guard: pin the network's own infrastructure and alert when it changes.

A visitor who touches a decoy is caught by the decoy. An attacker who never
touches one, and instead impersonates the default gateway, a DHCP server, the
DNS resolvers, or an IPv6 router, sits in the path of every device without
opening a single decoy connection. This module watches those four identities.

Each identity has one *pin*: the value the operator accepted, or the value the
sensor saw on first use. Every scan cycle produces an *observation* per kind.
The monitor compares the two:

* the observation matches the pin: any open alert for the kind is resolved;
* the observation differs: one alert per kind is raised or updated;
* the observation is unknown (a command failed, output did not parse, nothing
  answered): nothing is raised and nothing is cleared.

The last rule matters most. A missing tool or an empty probe window is not
evidence that the network changed, and it is not evidence that an attack
stopped either.

The operator's "This was me" accepts what the sensor sees *now*. A known
observation stays current until an unknown one for the same kind supersedes
it, or until no scan has reported the kind for ``observation_lifetime``.
Without a current observation only the active pin itself can be confirmed,
and nothing is resolved.

Platform sources:

* macOS runs read-only queries of the sensor host's own state in the sensor
  process, through ``trusted_executable``: ``route`` for the live gateway,
  ``ipconfig getpacket`` for the DHCP lease, ``scutil --dns`` for resolvers,
  and ``ndp`` for IPv6 routers and their link-layer addresses. No helper RPC
  is used; the helper is single-threaded and ARP scans already starve it.
* Linux asks the constrained network helper (the sidecar), which holds
  ``CAP_NET_RAW`` and sees the host network namespace.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import re
import socket
import struct
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

import aiosqlite

from squirrelops_home_sensor.alerts.types import (
    AlertType,
    Severity,
    severity_for_alert_type,
)
from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.fingerprint.signals import normalize_mac

logger = logging.getLogger(__name__)

# -- Kinds ------------------------------------------------------------

GATEWAY = "gateway"
DHCP_SERVER = "dhcp_server"
DNS_RESOLVER = "dns_resolver"
IPV6_ROUTER = "ipv6_router"

PIN_KINDS: tuple[str, ...] = (GATEWAY, DHCP_SERVER, DNS_RESOLVER, IPV6_ROUTER)

ALERT_TYPE_FOR_KIND: dict[str, AlertType] = {
    GATEWAY: AlertType.SECURITY_ROUTER_IMPERSONATION,
    DHCP_SERVER: AlertType.SECURITY_ROGUE_DHCP,
    DNS_RESOLVER: AlertType.SECURITY_DNS_CHANGED,
    IPV6_ROUTER: AlertType.SECURITY_ROGUE_IPV6_ROUTER,
}

ISSUE_KEY_FOR_KIND: dict[str, str] = {
    GATEWAY: "netid:gateway",
    DHCP_SERVER: "netid:dhcp",
    DNS_RESOLVER: "netid:dns",
    IPV6_ROUTER: "netid:ipv6-router",
}

# A resolver change together with a new DHCP server or IPv6 router from the
# same MAC is the shape of a DHCP or DHCPv6 takeover. Either half alone can be
# an ordinary reconfiguration.
_CORRELATED_KINDS: dict[str, frozenset[str]] = {
    DNS_RESOLVER: frozenset({DHCP_SERVER, IPV6_ROUTER}),
    DHCP_SERVER: frozenset({DNS_RESOLVER}),
    IPV6_ROUTER: frozenset({DNS_RESOLVER}),
}

_RISK_DESCRIPTION: dict[str, str] = {
    GATEWAY: (
        "The default gateway's address is answering from a device other than "
        "the router you accepted. A device that impersonates the gateway sits "
        "in the path of every device on the network."
    ),
    DHCP_SERVER: (
        "A DHCP server you have not accepted is handing out leases. A rogue "
        "DHCP server can give devices a malicious gateway or DNS resolver."
    ),
    DNS_RESOLVER: (
        "The sensor host is now told to use a DNS resolver you have not "
        "accepted. Whoever answers DNS can redirect any name lookup."
    ),
    IPV6_ROUTER: (
        "A device you have not accepted is advertising itself as an IPv6 "
        "router. Devices prefer IPv6 when it is offered, so a rogue router "
        "can take over traffic even on a network that never used IPv6."
    ),
}

_REMEDIATION: dict[str, str] = {
    GATEWAY: (
        "If you replaced or reconfigured your router, choose This was me. "
        "Otherwise find the device behind the new MAC address and disconnect "
        "it. Do not block the MAC automatically: if it is a legitimately "
        "replaced router, blocking it takes the network down."
    ),
    DHCP_SERVER: (
        "If you added or replaced a router, choose This was me. Otherwise "
        "find and disconnect the device behind the server address, then "
        "renew leases on affected devices."
    ),
    DNS_RESOLVER: (
        "If you changed your router's DNS settings, choose This was me. "
        "Otherwise check the router's DHCP and DNS settings and look for a "
        "rogue DHCP or IPv6 router alert from the same device."
    ),
    IPV6_ROUTER: (
        "If you enabled IPv6 or added a router, choose This was me. Otherwise "
        "find and disconnect the advertising device. Turning on RA Guard on "
        "managed switches stops rogue advertisements."
    ),
}

_INCIDENT_WINDOW = timedelta(minutes=15)

# RFC 4861: MaxRtrAdvInterval is at most 1800 seconds, so a live router
# announces itself at least that often.
IPV6_ROUTER_MAX_SILENCE_SECONDS = 1800.0

# The scan loop's default interval, used when a caller does not say how often
# it observes.
DEFAULT_SCAN_INTERVAL_SECONDS = 300.0
# A scan cycle that sweeps ports can run well past its interval.
_SLOW_CYCLE_ALLOWANCE = timedelta(minutes=10)

_KIND_LABELS: dict[str, str] = {
    GATEWAY: "gateway",
    DHCP_SERVER: "DHCP servers",
    DNS_RESOLVER: "DNS resolvers",
    IPV6_ROUTER: "IPv6 routers",
}


def observation_lifetime(scan_interval: float | None) -> timedelta:
    """How long a known observation stays current without a newer one.

    Every scan cycle reports every kind, known or unknown, so a current
    observation is normally replaced within one interval. Two intervals and
    an allowance for a slow cycle tolerate one late cycle; past that the scan
    loop has stalled and the observation no longer says what the network
    shows now.
    """
    if scan_interval is None or scan_interval <= 0:
        scan_interval = DEFAULT_SCAN_INTERVAL_SECONDS
    return 2 * timedelta(seconds=scan_interval) + _SLOW_CYCLE_ALLOWANCE


# -- Observations -----------------------------------------------------


@dataclass(frozen=True)
class RouterAdvertisement:
    """What one IPv6 router advertises, as far as the source can tell.

    ``prefixes`` are Prefix Information options, ``routes`` are Route
    Information options (more-specific routes through the router).
    ``default_route`` says whether the router offers itself as a default
    router, and ``rdnss`` whether it names DNS resolvers. For any of the
    four, None means the source cannot tell.

    Every field comes from the router's own advertisement, so a rogue router
    chooses all of it. It explains an alert and never decides one.
    """

    address: str
    prefixes: tuple[str, ...] | None = ()
    routes: tuple[str, ...] | None = ()
    default_route: bool | None = None
    rdnss: bool | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "prefixes": None if self.prefixes is None else list(self.prefixes),
            "routes": None if self.routes is None else list(self.routes),
            "default_route": self.default_route,
            "rdnss": self.rdnss,
            "likely_smart_home_hub": looks_like_smart_home_hub(self),
        }


# RFC 4193 defines only the fd00::/8 half of fc00::/7.
_ULA = ipaddress.IPv6Network("fd00::/8")
# A Thread mesh's off-mesh-routable prefix is a /64 (Thread 1.3).
_THREAD_PREFIX_LENGTH = 64


def _is_ula(prefix: str) -> bool:
    try:
        network = ipaddress.IPv6Network(prefix)
    except ValueError:
        return False
    return network.subnet_of(_ULA)


def smart_home_hub_verdict(advertisement: RouterAdvertisement) -> bool | None:
    """Whether a router advertises like a Matter/Thread border router.

    A border router (an Echo, Apple TV, HomePod or Nest hub) announces a
    route to its Thread mesh's ULA /64 and, when the network has no usable
    prefix, a ULA on-link prefix. It does not offer itself as the default
    router or name DNS resolvers.

    True when the advertisement is that and nothing more. False when it
    announces something a border router never does: a default route, DNS
    resolvers, a prefix that is not ULA, or a route that is not a ULA /64.
    None when there is too little to go on: the source could not read all
    of the above except the DNS resolvers, or the router announces no route.
    What a hub never announces outweighs what the source could not see.
    """
    if advertisement.default_route is True or advertisement.rdnss is True:
        return False
    for route in advertisement.routes or ():
        if not _is_ula(route):
            return False
        if ipaddress.IPv6Network(route).prefixlen != _THREAD_PREFIX_LENGTH:
            return False
    if not all(_is_ula(prefix) for prefix in advertisement.prefixes or ()):
        return False
    if advertisement.default_route is None or advertisement.prefixes is None:
        return None
    if not advertisement.routes:
        return None
    return True


def looks_like_smart_home_hub(advertisement: RouterAdvertisement) -> bool:
    """True only when the advertisement is positively a border router's."""
    return smart_home_hub_verdict(advertisement) is True


def _canonical_prefix(raw: str) -> str:
    """Compressed ``address/length`` text for an IPv6 prefix, or raise."""
    text = raw.strip()
    address, slash, length = text.partition("/")
    if not slash or not length.isdigit():
        raise ValueError(f"not an IPv6 prefix: {raw!r}")
    network = ipaddress.IPv6Network(
        f"{address.split('%', 1)[0]}/{int(length)}", strict=False
    )
    return network.compressed


@dataclass(frozen=True)
class Claimant:
    """One address that answered for an identity, as the sensor saw it."""

    ip: str | None
    mac: str | None

    def as_dict(self) -> dict[str, Any]:
        return {"ip": self.ip, "mac": self.mac}


@dataclass(frozen=True)
class Observation:
    """What one source said about one identity in this cycle.

    ``value`` is None when the observation is unknown. ``absence_reliable`` is
    False when the set may be incomplete because a member has not answered in
    time yet. Such an observation never establishes a first-use pin, and an
    empty one never resolves an open alert. A set member it does report is
    still compared with an existing pin.
    """

    kind: str
    value: dict[str, Any] | None
    claimants: tuple[Claimant, ...] = ()
    absence_reliable: bool = True
    reason: str | None = None
    # IPv6 routers only: what each router advertises, as far as the source
    # can tell. Never part of ``value``, so it is never pinned or compared.
    advertisements: tuple[RouterAdvertisement, ...] = ()

    @property
    def known(self) -> bool:
        return self.value is not None

    @classmethod
    def unknown(cls, kind: str, reason: str) -> Observation:
        return cls(kind=kind, value=None, reason=reason)


@dataclass(frozen=True)
class HostSnapshot:
    """Everything a host observer can say in one cycle."""

    gateway_ip: str | None
    dhcp: Observation
    dns: Observation
    ipv6: Observation
    host_replies: list = field(default_factory=list, repr=False, compare=False)

    @classmethod
    def unknown(cls, reason: str, gateway_ip: str | None = None) -> HostSnapshot:
        return cls(
            gateway_ip=gateway_ip,
            dhcp=Observation.unknown(DHCP_SERVER, reason),
            dns=Observation.unknown(DNS_RESOLVER, reason),
            ipv6=Observation.unknown(IPV6_ROUTER, reason),
        )


class HostObserver(Protocol):
    async def observe(self, neighbors: Mapping[str, str]) -> HostSnapshot: ...


# -- Canonical values -------------------------------------------------


def canonical_json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _canonical_ip(raw: str) -> str:
    """Compressed address text without an IPv6 zone suffix."""
    text = raw.strip().split("%", 1)[0]
    return ipaddress.ip_address(text).compressed


def _ip_sort_key(text: str) -> tuple[int, int]:
    address = ipaddress.ip_address(text)
    return (address.version, int(address))


def _canonical_ip_list(values: Iterable[str]) -> list[str]:
    return sorted({_canonical_ip(value) for value in values}, key=_ip_sort_key)


def _canonical_mac(raw: str | None) -> str | None:
    if raw is None:
        return None
    return normalize_mac(raw)


def gateway_value(ip: str, mac: str) -> dict[str, Any]:
    return {"ip": _canonical_ip(ip), "mac": normalize_mac(mac)}


def dhcp_value(servers: Iterable[str]) -> dict[str, Any]:
    return {"servers": _canonical_ip_list(servers)}


def dns_value(resolvers: Iterable[str]) -> dict[str, Any]:
    return {"resolvers": _canonical_ip_list(resolvers)}


def ipv6_value(routers: Iterable[tuple[str, str | None]]) -> dict[str, Any]:
    by_address: dict[str, str | None] = {}
    for address, mac in routers:
        canonical = _canonical_ip(address)
        if ipaddress.ip_address(canonical).version != 6:
            raise ValueError(f"not an IPv6 router address: {address!r}")
        normalized = _canonical_mac(mac)
        # A router seen once with and once without a link-layer address is
        # one router; keep the address that is known.
        by_address[canonical] = by_address.get(canonical) or normalized
    return {
        "routers": [
            {"address": address, "mac": by_address[address]}
            for address in sorted(by_address, key=_ip_sort_key)
        ]
    }


def validate_pin_value(kind: str, value: Any) -> dict[str, Any]:
    """Return the canonical form of a client-supplied value, or raise."""
    if not isinstance(value, dict):
        raise ValueError("value must be an object")
    if kind == GATEWAY:
        if set(value) != {"ip", "mac"}:
            raise ValueError("a gateway value has exactly ip and mac")
        if not isinstance(value["ip"], str) or not isinstance(value["mac"], str):
            raise ValueError("gateway ip and mac must be strings")
        canonical = gateway_value(value["ip"], value["mac"])
        if ipaddress.ip_address(canonical["ip"]).version != 4:
            raise ValueError("the gateway is an IPv4 address")
        return canonical
    if kind == DHCP_SERVER:
        if set(value) != {"servers"} or not _is_str_list(value["servers"]):
            raise ValueError("a DHCP value has exactly a servers list")
        return dhcp_value(value["servers"])
    if kind == DNS_RESOLVER:
        if set(value) != {"resolvers"} or not _is_str_list(value["resolvers"]):
            raise ValueError("a DNS value has exactly a resolvers list")
        return dns_value(value["resolvers"])
    if kind == IPV6_ROUTER:
        routers = value.get("routers") if set(value) == {"routers"} else None
        if not isinstance(routers, list) or len(routers) > 64:
            raise ValueError("an IPv6 router value has exactly a routers list")
        pairs: list[tuple[str, str | None]] = []
        for router in routers:
            if (
                not isinstance(router, dict)
                or set(router) != {"address", "mac"}
                or not isinstance(router["address"], str)
                or not (router["mac"] is None or isinstance(router["mac"], str))
            ):
                raise ValueError("each IPv6 router has exactly address and mac")
            pairs.append((router["address"], router["mac"]))
        return ipv6_value(pairs)
    raise ValueError(f"unknown pin kind: {kind!r}")


def _is_str_list(value: Any) -> bool:
    return (
        isinstance(value, list)
        and len(value) <= 64
        and all(isinstance(item, str) for item in value)
    )


# -- Comparison -------------------------------------------------------


@dataclass(frozen=True)
class Difference:
    """How an observation departs from its pin. Empty ``entries`` means none."""

    entries: tuple[str, ...]
    title: str


def compare(
    kind: str,
    pinned: Mapping[str, Any],
    observed: Mapping[str, Any],
    *,
    reported: Mapping[str, str] | None = None,
) -> Difference:
    """Return what in ``observed`` the pin does not account for.

    ``reported`` is what the open alert already covers (``_reported_names``).
    It only decides which names a long title shows.
    """
    reported = reported or {}
    if kind == GATEWAY:
        return _compare_gateway(pinned, observed, reported)
    if kind == DHCP_SERVER:
        new = sorted(set(observed["servers"]) - set(pinned["servers"]), key=_ip_sort_key)
        if not new:
            return Difference((), "")
        title = (
            f"Unrecognized DHCP server {new[0]}"
            if len(new) == 1
            else f"{len(new)} unrecognized DHCP servers: {_name_list(new, reported)}"
        )
        return Difference(tuple(new), title)
    if kind == DNS_RESOLVER:
        new = sorted(set(observed["resolvers"]) - set(pinned["resolvers"]), key=_ip_sort_key)
        if not new:
            return Difference((), "")
        pin_has_ipv6 = any(
            ipaddress.ip_address(resolver).version == 6 for resolver in pinned["resolvers"]
        )
        link_local_v6 = [
            resolver
            for resolver in new
            if ipaddress.ip_address(resolver).version == 6
            and ipaddress.ip_address(resolver).is_link_local
        ]
        if link_local_v6 and not pin_has_ipv6:
            # The signature of a DHCPv6 takeover: an attacker answers DHCPv6
            # on a network that never had an IPv6 resolver and names itself.
            title = (
                f"IPv6 link-local DNS resolver {link_local_v6[0]} appeared on a "
                "network with no IPv6 resolver"
            )
            others = [resolver for resolver in new if resolver != link_local_v6[0]]
            if others:
                title += f" (also new: {_name_list(others, reported)})"
        elif len(new) == 1:
            title = f"DNS resolver changed to {new[0]}"
        else:
            title = f"DNS resolvers changed to {_name_list(new, reported)}"
        return Difference(tuple(new), title)
    if kind == IPV6_ROUTER:
        pinned_routers = pinned["routers"]
        new = [
            router
            for router in observed["routers"]
            if not any(_router_matches(router, pin) for pin in pinned_routers)
        ]
        if not new:
            return Difference((), "")
        names = [_router_name(router) for router in new]
        if not pinned_routers:
            title = (
                f"IPv6 router {names[0]} appeared on a network that had none"
                if len(new) == 1
                else f"{len(new)} IPv6 routers appeared on a network that had none: "
                f"{_name_list(names, reported)}"
            )
        elif len(new) == 1:
            title = f"Unrecognized IPv6 router {names[0]}"
        else:
            title = (
                f"{len(new)} unrecognized IPv6 routers: "
                f"{_name_list(names, reported)}"
            )
        return Difference(tuple(router["address"] for router in new), title)
    raise ValueError(f"unknown pin kind: {kind!r}")


def _router_matches(observed: Mapping[str, Any], pinned: Mapping[str, Any]) -> bool:
    if observed["address"] != pinned["address"]:
        return False
    # An unresolved link-layer address on either side is not a difference.
    return observed["mac"] is None or pinned["mac"] is None or observed["mac"] == pinned["mac"]


# Titles name what is answering. The dispatcher re-notifies an open alert only
# when its title or severity changes, so a new claimant has to change the title
# or the operator is never told about it.
_TITLE_MAX_NAMES = 4
# A delivery carries 256 characters of a title. The longest text around the
# names, with a withdrawn hub note, leaves this much for them.
_TITLE_MAX_NAMES_LENGTH = 140


def _name_list(names: Sequence[str], reported: Mapping[str, str] | None = None) -> str:
    """``names`` for a title, or as many of them as fit and a count of the rest.

    When they do not all fit, the newest come first: the ones not yet
    ``reported``, then by the time ``reported`` gives. A new claimant so
    starts the title with a name the previous one could not have had, and
    replacing one the title had no room for still changes it.
    """
    everything = ", ".join(names)
    if len(names) <= _TITLE_MAX_NAMES and len(everything) <= _TITLE_MAX_NAMES_LENGTH:
        return everything
    since = reported or {}
    ordered = sorted(names, key=lambda name: since.get(name, ""), reverse=True)
    ordered.sort(key=lambda name: name in since)
    shown = 1
    while shown < min(_TITLE_MAX_NAMES, len(ordered) - 1) and (
        len(", ".join([*ordered[: shown + 1], f"{len(ordered)} more"])) <= _TITLE_MAX_NAMES_LENGTH
    ):
        shown += 1
    return ", ".join([*ordered[:shown], f"{len(ordered) - shown} more"])


def _router_name(router: Mapping[str, Any]) -> str:
    address, mac = router["address"], router["mac"]
    return f"{address} ({mac})" if mac else address


def _with_last_known_macs(
    observed: Mapping[str, Any], known: Mapping[str, str]
) -> dict[str, Any]:
    """An IPv6 router value with each unresolved MAC filled in from ``known``.

    The neighbor cache forgets a router's link-layer address between uses.
    That is not another router, and not this one gone back to its pin.
    """
    return {
        "routers": [
            {"address": router["address"], "mac": router["mac"] or known.get(router["address"])}
            for router in observed["routers"]
        ]
    }


def _known_router_macs(detail: object) -> dict[str, str]:
    """The last MAC seen for each router on an open IPv6 router alert."""
    if not isinstance(detail, dict):
        return {}
    known = detail.get("router_macs")
    if not isinstance(known, dict):
        # Stored by an earlier release.
        observed = detail.get("observed")
        routers = observed.get("routers") if isinstance(observed, dict) else None
        known = {
            router.get("address"): router.get("mac")
            for router in (routers if isinstance(routers, list) else [])
            if isinstance(router, dict)
        }
    return {a: m for a, m in known.items() if isinstance(a, str) and isinstance(m, str)}


def _known_claimant_macs(kind: str, detail: object) -> dict[str, str]:
    """The last MAC seen for each address behind an open alert."""
    if kind == IPV6_ROUTER:
        return _known_router_macs(detail)
    claimants = detail.get("claimants") if isinstance(detail, dict) else None
    known = {
        claimant.get("ip"): claimant.get("mac")
        for claimant in (claimants if isinstance(claimants, list) else [])
        if isinstance(claimant, dict)
    }
    return {a: m for a, m in known.items() if isinstance(a, str) and isinstance(m, str)}


def _claims(
    detail: object, entries: Sequence[str], macs: Mapping[str, str], now_iso: str
) -> dict[str, dict[str, str | None]]:
    """For each entry the pin does not cover: the device behind it, and since when.

    ``detail`` is the open alert's. Another device at an address starts anew;
    learning the MAC of the one already there does not. Correlation asks when
    each device appeared, which one time for the whole alert cannot answer.
    """
    before = _stored_claims(detail)
    claims: dict[str, dict[str, str | None]] = {}
    for entry in entries:
        mac = macs.get(entry)
        known = before.get(entry)
        same_device = known is not None and known["mac"] in (None, mac)
        claims[entry] = {"mac": mac, "since": known["since"] if same_device else now_iso}
    return claims


def _stored_claims(detail: object) -> dict[str, dict[str, str | None]]:
    """An open alert's ``claims``, or what an earlier release stored instead."""
    if not isinstance(detail, dict):
        return {}
    stored = detail.get("claims")
    if isinstance(stored, dict):
        return {
            entry: {"mac": claim.get("mac"), "since": claim.get("since")}
            for entry, claim in stored.items()
            if isinstance(claim, dict)
        }
    entries = detail.get("new_entries")
    known = _known_claimant_macs(str(detail.get("kind")), detail)
    return {
        entry: {"mac": known.get(entry), "since": detail.get("changed_at")}
        for entry in (entries if isinstance(entries, list) else [])
        if isinstance(entry, str)
    }


def _same_claim(
    kind: str, detail: object, observed: Mapping[str, Any], entries: Sequence[str]
) -> bool:
    """Whether the open alert already describes what the pin does not cover.

    That is ``entries``, and for an IPv6 router its last known MAC, which
    ``observed`` carries. An accepted router, server or resolver that comes
    or goes beside them is not another claim. Nor is learning a MAC that
    could not be resolved before, unless it adds an entry: a pinned router
    can turn out to be another device.
    """
    if not isinstance(detail, dict):
        return False
    if kind == GATEWAY:
        return detail.get("observed") == observed
    if detail.get("new_entries") != list(entries):
        return False
    if kind != IPV6_ROUTER:
        return True
    known = _known_router_macs(detail)
    return all(
        known.get(router["address"]) in (None, router["mac"])
        for router in observed["routers"]
        if router["address"] in entries
    )


def _reported_names(
    kind: str, detail: object, observed: Mapping[str, Any]
) -> dict[str, str]:
    """The names an open alert covers, shown in its title or not, and since when.

    A router whose MAC the alert did not know goes by the name it has now
    that ``observed`` gives it: it is not a new one.
    """
    claims = _stored_claims(detail)
    learned = (
        {router["address"]: router["mac"] for router in observed["routers"]}
        if kind == IPV6_ROUTER
        else {}
    )
    return {
        _router_name({"address": entry, "mac": claim["mac"] or learned.get(entry)})
        if kind == IPV6_ROUTER
        else entry: claim["since"] or ""
        for entry, claim in claims.items()
    }


def _contested_title(ip: str, macs: Sequence[str], reported: Mapping[str, str]) -> str:
    return (
        f"Gateway {ip} is answering from {len(macs)} MAC addresses: {_name_list(macs, reported)}"
    )


def _compare_gateway(
    pinned: Mapping[str, Any], observed: Mapping[str, Any], reported: Mapping[str, str]
) -> Difference:
    ip = observed["ip"]
    if "macs" in observed:
        macs = observed["macs"]
        return Difference(tuple(macs), _contested_title(ip, macs, reported))
    mac = observed["mac"]
    if observed["ip"] != pinned["ip"]:
        at = f" at {mac}" if mac else ""
        return Difference((mac,), f"Default gateway moved from {pinned['ip']} to {ip}{at}")
    if mac != pinned["mac"]:
        return Difference((mac,), f"Gateway {ip} now answers from unrecognized MAC {mac}")
    return Difference((), "")


def _contested_gateway_without_pin(
    observed: Mapping[str, Any], reported: Mapping[str, str]
) -> Difference:
    macs = observed["macs"]
    return Difference(tuple(macs), _contested_title(observed["ip"], macs, reported))


# -- Gateway observation from one ARP cycle --------------------------


def partition_gateway_conflicts(
    conflicts: list[dict[str, Any]],
    gateway_ip: str | None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split ARP conflicts into those that involve the gateway and the rest.

    Both conflict shapes count. Several MACs claiming the gateway IP is the
    broadcast spoof seen by an active ARP sweep. One MAC answering at the
    gateway IP and at its own address is what a poisoned host ARP cache looks
    like, because a cache holds one MAC per IP.
    """
    if gateway_ip is None:
        return [], list(conflicts)
    gateway: list[dict[str, Any]] = []
    others: list[dict[str, Any]] = []
    for conflict in conflicts:
        if gateway_ip in conflict.get("ip_addresses", []):
            gateway.append(conflict)
        else:
            others.append(conflict)
    return gateway, others


def observe_gateway(
    gateway_ip: str | None,
    inventory: list[tuple[str, str]],
    gateway_conflicts: list[dict[str, Any]],
    *,
    arp_trusted: bool,
) -> Observation:
    """Turn one cycle's ARP results into a gateway observation."""
    if gateway_ip is None:
        return Observation.unknown(GATEWAY, "gateway address is not known")
    if not arp_trusted:
        return Observation.unknown(GATEWAY, "ARP inventory is degraded this cycle")

    if gateway_conflicts:
        macs: set[str] = set()
        claimants: list[Claimant] = []
        for conflict in gateway_conflicts:
            for mac in conflict.get("mac_addresses", []):
                macs.add(normalize_mac(mac))
            if conflict.get("kind") == "mac_observed_at_multiple_ips":
                # The claimant's own address is the other IP it answered at.
                for ip in conflict.get("ip_addresses", []):
                    if ip != gateway_ip:
                        for mac in conflict.get("mac_addresses", []):
                            claimants.append(Claimant(ip=ip, mac=normalize_mac(mac)))
        for mac in sorted(macs):
            if not any(claimant.mac == mac for claimant in claimants):
                claimants.append(Claimant(ip=gateway_ip, mac=mac))
        if len(macs) == 1:
            # One MAC, several IPs: the gateway answers from a single MAC that
            # also owns another address. Compare that MAC with the pin.
            mac = next(iter(macs))
            return Observation(
                kind=GATEWAY,
                value=gateway_value(gateway_ip, mac),
                claimants=tuple(claimants),
            )
        return Observation(
            kind=GATEWAY,
            value={"ip": _canonical_ip(gateway_ip), "macs": sorted(macs)},
            claimants=tuple(claimants),
        )

    for ip, mac in inventory:
        if ip == gateway_ip:
            return Observation(
                kind=GATEWAY,
                value=gateway_value(ip, mac),
                claimants=(Claimant(ip=ip, mac=normalize_mac(mac)),),
            )
    return Observation.unknown(GATEWAY, "the gateway did not answer ARP this cycle")


# -- macOS command-output parsers -------------------------------------


@dataclass(frozen=True)
class LeaseInfo:
    server_identifier: str
    routers: tuple[str, ...]
    dns_servers: tuple[str, ...]


_OPTION_RE = re.compile(r"^(?P<name>[a-z_]+) \((?P<type>[a-z_0-9]+)\): ?(?P<value>.*)$")


def parse_ipconfig_getpacket(text: str) -> LeaseInfo | None:
    """Parse ``ipconfig getpacket <interface>``; None when there is no lease."""
    options: dict[str, str] = {}
    for line in text.splitlines():
        match = _OPTION_RE.match(line.strip())
        if match:
            options[match["name"]] = match["value"].strip()
    server = options.get("server_identifier")
    if not server:
        return None
    try:
        server_ip = _canonical_ip(server)
        routers = _ip_mult(options.get("router", ""))
        dns = _ip_mult(options.get("domain_name_server", ""))
    except ValueError:
        return None
    return LeaseInfo(server_identifier=server_ip, routers=routers, dns_servers=dns)


def _ip_mult(value: str) -> tuple[str, ...]:
    value = value.strip()
    if not value:
        return ()
    if not (value.startswith("{") and value.endswith("}")):
        raise ValueError(f"unexpected ip_mult value: {value!r}")
    inner = value[1:-1].strip()
    if not inner:
        return ()
    return tuple(_canonical_ip(part) for part in inner.split(","))


def parse_scutil_dns(text: str, interface: str) -> list[str] | None:
    """Return the scoped resolvers for ``interface`` from ``scutil --dns``.

    Only the "for scoped queries" section is used: it lists the resolvers
    each interface was configured with, so a VPN's resolvers on another
    interface do not mask a change on the LAN. A resolver block with a
    ``domain`` is a split-DNS or mDNS resolver, not the LAN default.
    """
    sections = re.split(r"^DNS configuration", text, flags=re.MULTILINE)
    scoped = [
        section for section in sections if section.lstrip().startswith("(for scoped queries)")
    ]
    if not scoped:
        return None
    resolvers: list[str] = []
    found_block = False
    for block in re.split(r"^resolver #\d+\s*$", scoped[0], flags=re.MULTILINE)[1:]:
        fields: list[tuple[str, str]] = []
        for line in block.splitlines():
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            fields.append((key.strip(), value.strip()))
        if_index = next((value for key, value in fields if key == "if_index"), "")
        if not if_index.endswith(f"({interface})"):
            continue
        if any(key == "domain" for key, _ in fields):
            continue
        found_block = True
        for key, value in fields:
            if key.startswith("nameserver["):
                try:
                    resolvers.append(_canonical_ip(value))
                except ValueError:
                    return None
    if not found_block or not resolvers:
        return None
    return _canonical_ip_list(resolvers)


_NDP_ROUTER_RE = re.compile(
    r"^(?P<address>[0-9a-fA-F:.]+)(?:%(?P<zone>\S+))? if=(?P<iface>[^,\s]+),"
)


def parse_ndp_routers(text: str, interface: str) -> list[str] | None:
    """Parse ``ndp -rn``: the kernel's default-router list."""
    routers: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.lower().startswith("routing table"):
            continue
        match = _NDP_ROUTER_RE.match(stripped)
        if match is None:
            return None
        if match["iface"] != interface:
            continue
        try:
            routers.append(_canonical_ip(match["address"]))
        except ValueError:
            return None
    return sorted(set(routers), key=_ip_sort_key)


def parse_ndp_neighbors(text: str, interface: str) -> dict[str, str | None] | None:
    """Parse ``ndp -an`` into address -> link-layer address on ``interface``."""
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines or not lines[0].lstrip().startswith("Neighbor"):
        return None
    neighbors: dict[str, str | None] = {}
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 3:
            return None
        address, linklayer, netif = fields[0], fields[1], fields[2]
        if netif != interface:
            continue
        try:
            canonical = _canonical_ip(address)
        except ValueError:
            return None
        if linklayer.startswith("("):
            neighbors[canonical] = None
            continue
        try:
            neighbors[canonical] = normalize_mac(linklayer)
        except ValueError:
            return None
    return neighbors


_NDP_PREFIX_RE = re.compile(r"^(?P<prefix>[0-9a-fA-F:]+(?:%\S+)?/\d+) if=(?P<iface>\S+)$")
_NDP_PREFIX_ROUTER_RE = re.compile(r"^(?P<address>[0-9a-fA-F:]+)(?:%\S+)?(?: \(.*\))?$")


def parse_ndp_prefixes(text: str, interface: str) -> dict[str, list[str]] | None:
    """Parse ``ndp -pn`` into router -> the prefixes it advertised on ``interface``.

    Each prefix block is a ``prefix/len if=<interface>`` line, a ``flags=``
    line, then either ``No advertising router`` or ``advertised by``
    followed by one router per line. Link-local prefixes are skipped.
    """
    by_router: dict[str, set[str]] = {}
    prefix: str | None = None
    on_interface = False
    in_routers = False
    # Whether the block so far says who advertises its prefix. One that stops
    # before that is output cut short, not a prefix nobody advertises.
    complete = True
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            if line.startswith("flags="):
                if prefix is None:
                    return None
                continue
            if not complete:
                return None
            complete = False
            match = _NDP_PREFIX_RE.match(line.strip())
            if match is None:
                return None
            try:
                prefix = _canonical_prefix(match["prefix"])
            except ValueError:
                return None
            on_interface = match["iface"] == interface and not ipaddress.IPv6Network(
                prefix
            ).is_link_local
            in_routers = False
            continue
        stripped = line.strip()
        if prefix is None:
            return None
        if stripped == "advertised by":
            in_routers = True
            continue
        if stripped == "No advertising router":
            in_routers = False
            complete = True
            continue
        router = _NDP_PREFIX_ROUTER_RE.match(stripped)
        if not in_routers or router is None:
            return None
        try:
            address = _canonical_ip(router["address"])
        except ValueError:
            return None
        complete = True
        if on_interface:
            by_router.setdefault(address, set()).add(prefix)
    if not complete:
        return None
    return {
        router: sorted(prefixes, key=_prefix_sort_key)
        for router, prefixes in sorted(by_router.items(), key=lambda item: _ip_sort_key(item[0]))
    }


def _prefix_sort_key(text: str) -> tuple[int, int]:
    network = ipaddress.IPv6Network(text)
    return (int(network.network_address), network.prefixlen)


def parse_netstat_inet6_routes(text: str, interface: str) -> list[tuple[str, str]] | None:
    """Parse ``netstat -rnW -f inet6`` for routes through a router on ``interface``.

    Returns (destination, router) pairs, where destination is ``default`` or
    a prefix, and router is the link-local gateway address without its zone.
    Routes to a link (``link#n``) or a link-layer address are not through a
    router and are skipped.

    A host route through a router is reported as a ``/128`` prefix: a Route
    Information Option for a single address, or a redirect, attracts traffic
    like any other route. The exception is a host route that lies inside a
    route through the same router. The kernel clones those when the wider
    route is used, and they send nothing anywhere new.
    """
    lines = text.splitlines()
    header = next(
        (index for index, line in enumerate(lines) if line.split()[:2] == ["Destination", "Gateway"]),
        None,
    )
    if header is None:
        return None
    # (destination, router, host address for a host route)
    found: list[tuple[str, str, ipaddress.IPv6Address | None]] = []
    for line in lines[header + 1 :]:
        fields = line.split()
        if not fields:
            continue
        if len(fields) < 4:
            return None
        destination, gateway, flags, netif = fields[:4]
        if netif != interface or "G" not in flags:
            continue
        try:
            router = ipaddress.IPv6Address(gateway.split("%", 1)[0])
        except ValueError:
            continue
        host: ipaddress.IPv6Address | None = None
        if destination == "default":
            target = "default"
        elif "/" in destination:
            try:
                target = _canonical_prefix(destination)
            except ValueError:
                return None
        else:
            try:
                host = ipaddress.IPv6Address(destination.split("%", 1)[0])
            except ValueError:
                return None
            target = f"{host.compressed}/128"
        found.append((target, router.compressed, host))

    def covered(host: ipaddress.IPv6Address, router: str) -> bool:
        return any(
            other_host is None
            and other_router == router
            and (target == "default" or host in ipaddress.IPv6Network(target))
            for target, other_router, other_host in found
        )

    return [
        (target, router)
        for target, router, host in found
        if host is None or not covered(host, router)
    ]


# ``struct in6_defrouter`` as a 64-bit kernel reports it (netinet6/nd6.h): a
# sockaddr_in6, the advertisement's flags, the kernel's state flags, the
# router lifetime, an expiry time and the interface index, padded to 48 bytes.
_DEFROUTER_RECORD = struct.Struct("<BBHI16sIBBHQH6x")
_AF_INET6_DARWIN = 30
# The kernel sets this on a router whose advertisement had a router lifetime
# of zero. It keeps the entry, never selects it as the default router, and
# ``ndp -rn`` lists it like any other.
_NDDRF_INELIGIBLE = 0x10
_SYSCTL_DRLIST_RE = re.compile(
    r"^net\.inet6\.icmp6\.nd6_drlist: Format:S,in6_defrouter "
    r"Length:(?P<length>\d+) Dump:0x(?P<dump>(?:[0-9a-fA-F]{2})*)$"
)
_MAX_DEFROUTER_RECORDS = 256


def parse_sysctl_default_routers(text: str, interface_index: int) -> dict[str, bool] | None:
    """Parse ``sysctl -x net.inet6.icmp6.nd6_drlist`` for one interface.

    Returns router address -> whether the router offers itself as a default
    router. False means its advertisement had a router lifetime of zero,
    which the kernel records as an entry ineligible for default router
    selection. ``ndp -rn`` prints the same list without that flag. None if
    the output is not the record layout this parser knows.
    """
    match = _SYSCTL_DRLIST_RE.match(text.strip())
    if match is None:
        return None
    raw = bytes.fromhex(match["dump"])
    size = _DEFROUTER_RECORD.size
    if len(raw) != int(match["length"]) or len(raw) % size:
        return None
    if len(raw) // size > _MAX_DEFROUTER_RECORDS:
        return None
    routers: dict[str, bool] = {}
    for offset in range(0, len(raw), size):
        (
            sa_len,
            family,
            _port,
            _flowinfo,
            packed,
            _scope,
            _ra_flags,
            state,
            _lifetime,
            _expire,
            index,
        ) = _DEFROUTER_RECORD.unpack_from(raw, offset)
        if sa_len != 28 or family != _AF_INET6_DARWIN:
            return None
        if index != interface_index:
            continue
        address = ipaddress.IPv6Address(packed).compressed
        offers = not state & _NDDRF_INELIGIBLE
        # Two records for one router that disagree are not a known answer.
        if routers.setdefault(address, offers) != offers:
            return None
    return routers


def macos_router_advertisements(
    routers: Sequence[str],
    prefixes: Mapping[str, Sequence[str]] | None,
    routes: Sequence[tuple[str, str]] | None,
    offers_default: Mapping[str, bool] | None,
) -> tuple[RouterAdvertisement, ...]:
    """What each default-list router advertises, rebuilt from kernel state.

    ``offers_default`` is the kernel's own record of whether each router's
    advertisement offered a default route (``parse_sysctl_default_routers``).
    A router with no default route in the routing table may still offer one:
    the kernel installs one default router per interface and keeps the rest
    waiting. So without the kernel's record for a router, ``default_route``
    is None, not False.

    Each source is None when it could not be read. That leaves its part of
    every advertisement unknown and says nothing about the others.

    macOS keeps no per-router record of DNS options, so ``rdnss`` is None.
    """

    def default_route(router: str) -> bool | None:
        if ("default", router) in (routes or ()):
            return True
        if offers_default is None:
            return None
        return offers_default.get(router)

    return tuple(
        RouterAdvertisement(
            address=router,
            prefixes=None if prefixes is None else tuple(prefixes.get(router, ())),
            routes=None
            if routes is None
            else tuple(
                destination
                for destination, gateway in routes
                if gateway == router and destination != "default"
            ),
            default_route=default_route(router),
            rdnss=None,
        )
        for router in routers
    )


_ROUTE_GATEWAY_RE = re.compile(r"^\s*gateway:\s*(\S+)\s*$", re.MULTILINE)


def parse_route_get(text: str) -> str | None:
    """Parse ``route -n get -ifscope <if> default`` for the gateway address."""
    match = _ROUTE_GATEWAY_RE.search(text)
    if match is None:
        return None
    try:
        address = ipaddress.ip_address(match[1])
    except ValueError:
        return None
    return address.compressed if address.version == 4 else None


def parse_resolv_conf(text: str) -> list[str] | None:
    """Nameservers from a resolv.conf; None when only loopback stubs are listed."""
    resolvers: list[str] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "nameserver":
            try:
                resolvers.append(_canonical_ip(fields[1]))
            except ValueError:
                continue
    useful = [r for r in resolvers if not ipaddress.ip_address(r).is_loopback]
    if not useful:
        return None
    return _canonical_ip_list(useful)


# -- Host observers ---------------------------------------------------

CommandRunner = Callable[[list[str]], Awaitable[str | None]]

_INTERFACE_RE = re.compile(r"^[a-z]{1,8}[0-9]{1,3}$")


# Far more than the kernel's neighbor, prefix and route tables ever print.
_MAX_COMMAND_OUTPUT_BYTES = 4 * 1024 * 1024
# How long to wait, in seconds, for a killed command to be gone.
_STOP_TIMEOUT = 1.0


async def _read_bounded(process: asyncio.subprocess.Process) -> bytes | None:
    """The process's whole output once it has exited, or None if it is too long."""
    if process.stdout is None:
        raise RuntimeError("the command was started without an output pipe")
    output = bytearray()
    while chunk := await process.stdout.read(65536):
        output += chunk
        if len(output) > _MAX_COMMAND_OUTPUT_BYTES:
            return None
    await process.wait()
    return bytes(output)


async def _stop(process: asyncio.subprocess.Process) -> None:
    """Kill the process and wait, for a moment at most, until it is gone.

    What it had already written is read and dropped: Python 3.11 does not
    report a process as finished while its output pipe is unread. A child of
    the process can keep that pipe open for as long as it likes, so neither
    the end of the output nor its size is relied on.
    """

    async def drain() -> None:
        while process.stdout is not None and await process.stdout.read(65536):
            pass
        await process.wait()

    with contextlib.suppress(ProcessLookupError):
        process.kill()
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(drain(), timeout=_STOP_TIMEOUT)


async def run_trusted_command(argv: list[str], *, timeout: float = 5.0) -> str | None:
    """Run an allow-listed tool and return stdout, or None on any failure."""
    from squirrelops_home_sensor.subprocess_security import trusted_executable

    try:
        executable = trusted_executable(argv[0])
        process = await asyncio.create_subprocess_exec(
            executable,
            *argv[1:],
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except (OSError, ValueError) as exc:
        logger.debug("Network identity command %s unavailable: %s", argv[0], exc)
        return None
    try:
        stdout = await asyncio.wait_for(_read_bounded(process), timeout=timeout)
    except TimeoutError:
        await _stop(process)
        logger.warning("Network identity command %s timed out", argv[0])
        return None
    except asyncio.CancelledError:
        with contextlib.suppress(ProcessLookupError):
            process.kill()
        raise
    if stdout is None:
        await _stop(process)
        logger.warning("Network identity command %s wrote too much output", argv[0])
        return None
    if process.returncode != 0:
        return None
    return stdout.decode("utf-8", errors="replace")


class MacOSHostObserver:
    """Read the sensor host's own network identity on macOS."""

    def __init__(
        self,
        *,
        interface: str,
        subnet: str,
        fallback_gateway_ip: str | None,
        runner: CommandRunner = run_trusted_command,
        interface_index: int | None = None,
    ) -> None:
        if not _INTERFACE_RE.match(interface):
            raise ValueError(f"invalid interface name: {interface!r}")
        self._interface = interface
        self._subnet = ipaddress.IPv4Network(subnet, strict=False)
        self._fallback_gateway_ip = fallback_gateway_ip
        self._run = runner
        # Tests name the index; the sensor asks the host on every scan,
        # because an interface that goes away and comes back gets a new one.
        self._interface_index = interface_index

    def _index(self) -> int | None:
        if self._interface_index is not None:
            return self._interface_index
        try:
            return socket.if_nametoindex(self._interface)
        except OSError:
            return None

    async def observe(self, neighbors: Mapping[str, str]) -> HostSnapshot:
        (
            route_out,
            lease_out,
            dns_out,
            routers_out,
            ndp_out,
            prefixes_out,
            routes_out,
            drlist_out,
        ) = await asyncio.gather(
            self._run(["route", "-n", "get", "-ifscope", self._interface, "default"]),
            self._run(["ipconfig", "getpacket", self._interface]),
            self._run(["scutil", "--dns"]),
            self._run(["ndp", "-rn"]),
            self._run(["ndp", "-an"]),
            self._run(["ndp", "-pn"]),
            self._run(["netstat", "-rnW", "-f", "inet6"]),
            self._run(["sysctl", "-x", "net.inet6.icmp6.nd6_drlist"]),
        )
        gateway_ip = self._gateway(route_out)

        ndp_neighbors = parse_ndp_neighbors(ndp_out, self._interface) if ndp_out else None
        lookup: dict[str, str | None] = dict(neighbors)
        if ndp_neighbors:
            lookup.update(ndp_neighbors)

        return HostSnapshot(
            gateway_ip=gateway_ip,
            dhcp=self._dhcp(lease_out, lookup),
            dns=self._dns(dns_out, lookup),
            ipv6=self._ipv6(
                routers_out, ndp_out, ndp_neighbors, prefixes_out, routes_out, drlist_out
            ),
        )

    def _gateway(self, route_out: str | None) -> str | None:
        live = parse_route_get(route_out) if route_out else None
        if live is not None and ipaddress.IPv4Address(live) in self._subnet:
            return live
        return self._fallback_gateway_ip

    @staticmethod
    def _dhcp(lease_out: str | None, lookup: Mapping[str, str | None]) -> Observation:
        if lease_out is None:
            return Observation.unknown(DHCP_SERVER, "ipconfig getpacket failed")
        lease = parse_ipconfig_getpacket(lease_out)
        if lease is None:
            return Observation.unknown(DHCP_SERVER, "no DHCP lease on the LAN interface")
        server = lease.server_identifier
        return Observation(
            kind=DHCP_SERVER,
            value=dhcp_value([server]),
            claimants=(Claimant(ip=server, mac=lookup.get(server)),),
        )

    def _dns(self, dns_out: str | None, lookup: Mapping[str, str | None]) -> Observation:
        if dns_out is None:
            return Observation.unknown(DNS_RESOLVER, "scutil --dns failed")
        resolvers = parse_scutil_dns(dns_out, self._interface)
        if resolvers is None:
            return Observation.unknown(DNS_RESOLVER, "no scoped resolvers for the LAN interface")
        return Observation(
            kind=DNS_RESOLVER,
            value=dns_value(resolvers),
            claimants=tuple(Claimant(ip=r, mac=lookup.get(r)) for r in resolvers),
        )

    def _ipv6(
        self,
        routers_out: str | None,
        ndp_out: str | None,
        ndp_neighbors: Mapping[str, str | None] | None,
        prefixes_out: str | None = None,
        routes_out: str | None = None,
        drlist_out: str | None = None,
    ) -> Observation:
        if routers_out is None or ndp_out is None or ndp_neighbors is None:
            return Observation.unknown(IPV6_ROUTER, "ndp failed or did not parse")
        routers = parse_ndp_routers(routers_out, self._interface)
        if routers is None:
            return Observation.unknown(IPV6_ROUTER, "ndp -rn did not parse")
        pairs = [(router, ndp_neighbors.get(router)) for router in routers]
        return Observation(
            kind=IPV6_ROUTER,
            value=ipv6_value(pairs),
            claimants=tuple(Claimant(ip=address, mac=mac) for address, mac in pairs),
            advertisements=self._advertisements(routers, prefixes_out, routes_out, drlist_out),
        )

    def _advertisements(
        self,
        routers: Sequence[str],
        prefixes_out: str | None,
        routes_out: str | None,
        drlist_out: str | None,
    ) -> tuple[RouterAdvertisement, ...]:
        """What each router advertises, as far as the sources could be read.

        The router list does not depend on these sources, so a failure here
        only means the alert cannot say what the router looks like.
        """
        prefixes = (
            parse_ndp_prefixes(prefixes_out, self._interface) if prefixes_out is not None else None
        )
        routes = (
            parse_netstat_inet6_routes(routes_out, self._interface)
            if routes_out is not None
            else None
        )
        index = self._index()
        offers_default = (
            parse_sysctl_default_routers(drlist_out, index)
            if drlist_out is not None and index is not None
            else None
        )
        if routers and (prefixes is None or routes is None or offers_default is None):
            logger.debug("Some IPv6 router advertisement details are unavailable")
        return macos_router_advertisements(routers, prefixes, routes, offers_default)


class SidecarHostObserver:
    """Ask the Linux network helper, which sees the host network namespace."""

    def __init__(self, privileged_ops: Any) -> None:
        self._ops = privileged_ops

    async def observe(self, neighbors: Mapping[str, str]) -> HostSnapshot:
        try:
            raw = await self._ops.observe_network_identity()
        except NotImplementedError:
            return HostSnapshot.unknown("network helper does not support identity observation")
        except Exception as exc:
            logger.warning("Network identity observation failed: %s", type(exc).__name__)
            return HostSnapshot.unknown("network helper call failed")
        snapshot = snapshot_from_sidecar(raw, neighbors)
        if isinstance(raw, dict) and isinstance(raw.get("host_replies"), list):
            snapshot = replace(snapshot, host_replies=raw["host_replies"])
        return snapshot


def snapshot_from_sidecar(raw: Any, neighbors: Mapping[str, str]) -> HostSnapshot:
    """Validate the sidecar's answer field by field; any bad field is unknown."""
    if not isinstance(raw, dict):
        return HostSnapshot.unknown("malformed network helper answer")

    gateway_ip: str | None = None
    if isinstance(raw.get("gateway_ip"), str):
        try:
            candidate = ipaddress.ip_address(raw["gateway_ip"])
            if candidate.version == 4:
                gateway_ip = candidate.compressed
        except ValueError:
            gateway_ip = None

    # Seen passively, so a quiet network reports nothing: no server seen is
    # unknown, never "no DHCP server".
    dhcp = Observation.unknown(DHCP_SERVER, "no DHCP server seen answering")
    raw_dhcp = raw.get("dhcp")
    if isinstance(raw_dhcp, dict) and isinstance(raw_dhcp.get("servers"), list):
        try:
            servers = [
                (entry["server_id"], entry.get("mac"))
                for entry in raw_dhcp["servers"]
                if isinstance(entry, dict) and isinstance(entry.get("server_id"), str)
            ]
            if servers:
                dhcp = Observation(
                    kind=DHCP_SERVER,
                    value=dhcp_value(server for server, _ in servers),
                    claimants=tuple(
                        Claimant(
                            ip=_canonical_ip(server),
                            mac=_canonical_mac(mac) if isinstance(mac, str) else None,
                        )
                        for server, mac in servers
                    ),
                )
        except (ValueError, KeyError):
            dhcp = Observation.unknown(DHCP_SERVER, "malformed DHCP servers")

    dns = Observation.unknown(DNS_RESOLVER, "no resolvers reported")
    if _is_str_list(raw.get("resolvers")) and raw["resolvers"]:
        try:
            value = dns_value(raw["resolvers"])
            dns = Observation(
                kind=DNS_RESOLVER,
                value=value,
                claimants=tuple(Claimant(ip=r, mac=neighbors.get(r)) for r in value["resolvers"]),
            )
        except ValueError:
            dns = Observation.unknown(DNS_RESOLVER, "malformed resolvers")

    ipv6 = Observation.unknown(IPV6_ROUTER, "the network helper is not listening for routers")
    raw_routers = raw.get("ipv6_routers")
    if isinstance(raw_routers, list):
        try:
            pairs = [
                (router["address"], router.get("mac"))
                for router in raw_routers
                if isinstance(router, dict) and isinstance(router.get("address"), str)
            ]
            value = ipv6_value(pairs)
            ipv6 = Observation(
                kind=IPV6_ROUTER,
                value=value,
                claimants=tuple(
                    Claimant(ip=router["address"], mac=router["mac"]) for router in value["routers"]
                ),
                # Until the helper has listened for longer than any router may
                # stay silent, the list may only be missing a router that has
                # not announced yet: it does not pin on first use, and an
                # empty one never clears an alert.
                absence_reliable=_listened_long_enough(raw.get("ipv6_listening_seconds")),
                advertisements=_sidecar_advertisements(
                    raw.get("ipv6_router_advertisements"),
                    {router["address"] for router in value["routers"]},
                ),
            )
        except (ValueError, KeyError):
            ipv6 = Observation.unknown(IPV6_ROUTER, "malformed router list")

    return HostSnapshot(gateway_ip=gateway_ip, dhcp=dhcp, dns=dns, ipv6=ipv6)


def _sidecar_advertisements(
    raw: Any, routers: set[str]
) -> tuple[RouterAdvertisement, ...]:
    """The helper's per-router advertisement options, validated one by one.

    A malformed entry, or one for a router the helper did not report, is
    dropped. Only the explanation is lost: the router list stands. A helper
    that does not report advertisements leaves every router unexplained.
    """
    if not isinstance(raw, list):
        return ()
    advertisements: dict[str, RouterAdvertisement] = {}
    for entry in raw[:64]:
        try:
            advertisement = _sidecar_advertisement(entry)
        except (ValueError, KeyError, TypeError):
            continue
        if advertisement is not None and advertisement.address in routers:
            advertisements[advertisement.address] = advertisement
    return tuple(advertisements[a] for a in sorted(advertisements, key=_ip_sort_key))


def _sidecar_advertisement(entry: Any) -> RouterAdvertisement | None:
    if not isinstance(entry, dict) or not isinstance(entry.get("address"), str):
        return None
    address = _canonical_ip(entry["address"])
    if ipaddress.ip_address(address).version != 6:
        return None
    lifetime = entry.get("router_lifetime")
    rdnss = entry.get("rdnss")
    if isinstance(lifetime, bool) or not isinstance(lifetime, int) or lifetime < 0:
        return None
    if not isinstance(rdnss, bool):
        return None
    prefixes = _sidecar_prefix_list(entry.get("prefixes"))
    routes = _sidecar_prefix_list(entry.get("routes"))
    if prefixes is None or routes is None:
        return None
    return RouterAdvertisement(
        address=address,
        prefixes=prefixes,
        routes=routes,
        # RFC 4861: a router lifetime of zero means "not a default router".
        default_route=lifetime > 0,
        rdnss=rdnss,
    )


def _sidecar_prefix_list(raw: Any) -> tuple[str, ...] | None:
    """Canonical, sorted prefixes from a helper list; None if it is not one."""
    if not isinstance(raw, list) or not _is_str_list(raw):
        return None
    return tuple(sorted({_canonical_prefix(item) for item in raw}, key=_prefix_sort_key))


def _listened_long_enough(seconds: Any) -> bool:
    if isinstance(seconds, bool) or not isinstance(seconds, int | float):
        return False
    return seconds >= IPV6_ROUTER_MAX_SILENCE_SECONDS


# -- Pin store --------------------------------------------------------


@dataclass(frozen=True)
class Pin:
    id: int
    kind: str
    value: dict[str, Any]
    accepted_by: str | None
    accepted_at: str

    @property
    def confirmed(self) -> bool:
        return self.accepted_by is not None


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class PinStore:
    """The accepted identity per kind, with superseded rows kept as history."""

    def __init__(self, db: aiosqlite.Connection) -> None:
        self._db = db

    async def active(self, kind: str) -> Pin | None:
        cursor = await self._db.execute(
            """SELECT id, kind, value, accepted_by, accepted_at
               FROM network_identity_pins
               WHERE kind = ? AND superseded_at IS NULL""",
            (kind,),
        )
        row = await cursor.fetchone()
        if row is None:
            return None
        try:
            value = validate_pin_value(kind, json.loads(row[2]))
        except (ValueError, TypeError, json.JSONDecodeError):
            # A corrupt pin must not silently become "no pin", which would
            # re-pin whatever is on the network now. Surface it instead.
            raise RuntimeError(f"stored {kind} pin is malformed") from None
        return Pin(id=row[0], kind=row[1], value=value, accepted_by=row[3], accepted_at=row[4])

    async def all_active(self) -> list[Pin]:
        pins: list[Pin] = []
        for kind in PIN_KINDS:
            pin = await self.active(kind)
            if pin is not None:
                pins.append(pin)
        return pins

    async def replace(
        self,
        kind: str,
        value: Mapping[str, Any],
        *,
        accepted_by: str | None,
    ) -> Pin:
        """Supersede the active pin for ``kind`` and record ``value``.

        One write transaction, or part of the caller's.
        """
        now = _now_iso()
        async with transaction(self._db):
            await self._db.execute(
                """UPDATE network_identity_pins
                   SET superseded_at = ?
                   WHERE kind = ? AND superseded_at IS NULL""",
                (now, kind),
            )
            cursor = await self._db.execute(
                """INSERT INTO network_identity_pins (kind, value, accepted_by, accepted_at)
                   VALUES (?, ?, ?, ?)""",
                (kind, canonical_json(value), accepted_by, now),
            )
        pin_id = cursor.lastrowid
        if pin_id is None:
            raise RuntimeError("pin insert did not return an id")
        return Pin(
            id=pin_id,
            kind=kind,
            value=dict(value),
            accepted_by=accepted_by,
            accepted_at=now,
        )


# -- Monitor ----------------------------------------------------------


class AcceptError(Exception):
    """An acceptance that does not match what the sensor currently sees."""


@dataclass
class _PendingEvent:
    event_type: str
    payload: dict[str, Any]
    issue_key: str
    alert_id: int
    source_ip: str | None
    is_new: bool
    # The event's sequence number once written with its alert row; 0 if a
    # history clear suppressed it.
    seq: int = 0


@dataclass(frozen=True)
class _Current:
    """A known observation and the time it stops being current."""

    observation: Observation
    expires_at: datetime


@dataclass
class AcceptResult:
    pin: Pin
    resolved_alert_id: int | None
    events: list[_PendingEvent] = field(default_factory=list)


class NetworkIdentityMonitor:
    """Owns the pins and the four netid alerts."""

    def __init__(
        self,
        db: aiosqlite.Connection,
        event_bus: Any,
        host_observer: HostObserver | None = None,
        *,
        incident_grouper: Any | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        incident_window: timedelta = _INCIDENT_WINDOW,
    ) -> None:
        self._db = db
        self._bus = event_bus
        self._host_observer = host_observer
        self._incident_grouper = incident_grouper
        self._clock = clock
        self._incident_window = incident_window
        self._store = PinStore(db)
        # The last known observation per kind, however old.
        self._latest: dict[str, Observation] = {}
        # The known observation per kind that still says what the network
        # shows now; see ``accept``.
        self._current: dict[str, _Current] = {}
        self._lock = asyncio.Lock()

    @property
    def store(self) -> PinStore:
        return self._store

    def set_incident_grouper(self, grouper: Any | None) -> None:
        self._incident_grouper = grouper

    def latest_observation(self, kind: str) -> Observation | None:
        return self._latest.get(kind)

    async def observe_cycle(
        self,
        *,
        inventory: list[tuple[str, str]],
        conflicts: list[dict[str, Any]],
        arp_trusted: bool,
        scan_interval: float | None = None,
    ) -> list[dict[str, Any]]:
        """Evaluate one scan cycle and return the ARP conflicts left for the
        grouped ARP alert (every conflict that does not involve the gateway).

        ``scan_interval`` is how often the caller runs a cycle, in seconds; it
        sets how long this cycle's observations stay current.
        """
        neighbors = {ip: normalize_mac(mac) for ip, mac in inventory}
        snapshot = await self._observe_host(neighbors)
        gateway_conflicts, others = partition_gateway_conflicts(conflicts, snapshot.gateway_ip)
        gateway = observe_gateway(
            snapshot.gateway_ip,
            inventory,
            gateway_conflicts,
            arp_trusted=arp_trusted,
        )
        for observation in (gateway, snapshot.dhcp, snapshot.dns, snapshot.ipv6):
            try:
                await self.evaluate(observation, scan_interval=scan_interval)
            except Exception:
                logger.exception("Network identity evaluation failed for %s", observation.kind)
        if arp_trusted and snapshot.host_replies:
            from squirrelops_home_sensor.network.host_policy import record_replies

            try:
                await record_replies(self._db, snapshot.host_replies, neighbors)
            except Exception:
                logger.exception("Could not store host reply observations")
        return others

    async def _observe_host(self, neighbors: Mapping[str, str]) -> HostSnapshot:
        if self._host_observer is None:
            return HostSnapshot.unknown("no host observer on this platform")
        try:
            return await self._host_observer.observe(neighbors)
        except Exception:
            logger.exception("Network identity host observation failed")
            return HostSnapshot.unknown("host observation raised")

    async def evaluate(
        self, observation: Observation, *, scan_interval: float | None = None
    ) -> None:
        """Compare one observation with its pin and raise or resolve.

        An unknown observation raises and clears nothing, but it ends the
        currency of the previous known one: the sensor no longer sees it.
        """
        if not observation.known:
            logger.debug("Network identity %s unknown: %s", observation.kind, observation.reason)
            async with self._lock:
                self._current.pop(observation.kind, None)
            return
        async with self._lock:
            self._latest[observation.kind] = observation
            self._current[observation.kind] = _Current(
                observation, self._clock() + observation_lifetime(scan_interval)
            )
            events = await self._evaluate_locked(observation)
        await self._emit(events)

    def _current_observation(self, kind: str) -> Observation | None:
        """The known observation of ``kind`` the sensor still sees, or None."""
        current = self._current.get(kind)
        if current is None or self._clock() > current.expires_at:
            return None
        return current.observation

    async def _evaluate_locked(self, observation: Observation) -> list[_PendingEvent]:
        """Judge one observation against its pin in one write transaction:
        the pin read, a first-use pin, and the alert raised or resolved."""
        async with transaction(self._db):
            kind = observation.kind
            observed = observation.value
            if observed is None:
                raise ValueError("cannot evaluate an unknown observation")
            pin = await self._store.active(kind)
            open_alert = await self._open_alert(kind)
            alerted = _load_json(open_alert["detail"]) if open_alert is not None else None
            if kind != GATEWAY:
                # An address whose MAC cannot be resolved right now still
                # belongs to the device last seen there.
                known = _known_claimant_macs(kind, alerted)
                observation = replace(
                    observation,
                    claimants=tuple(
                        replace(c, mac=c.mac or known.get(_safe_canonical(c.ip or "") or ""))
                        for c in observation.claimants
                    ),
                )
                if kind == IPV6_ROUTER:
                    observed = _with_last_known_macs(observed, known)
            reported = _reported_names(kind, alerted, observed)

            contested = kind == GATEWAY and "macs" in observed
            if pin is None:
                if contested:
                    # Nothing to pin: two devices claim the gateway on first use.
                    return await self._raise(
                        observation, None, _contested_gateway_without_pin(observed, reported), observed
                    )
                if not observation.absence_reliable:
                    # The source has not listened long enough for its list to be
                    # complete. Pinning it would make a router that simply had
                    # not announced yet look new later, and pinning an empty list
                    # would report it as appearing on a network that had none.
                    # Wait for a complete window, as an unseen DHCP server is
                    # left unknown rather than pinned as "none".
                    logger.debug("Deferring the first-use %s pin: listening window incomplete", kind)
                    return []
                await self._store.replace(kind, observed, accepted_by=None)
                logger.info(
                    "Pinned network identity %s on first use: %s", kind, canonical_json(observed)
                )
                return []

            difference = compare(kind, pin.value, observed, reported=reported)
            if difference.entries:
                return await self._raise(observation, pin, difference, observed)
            if not observation.absence_reliable and _is_empty(kind, observed):
                return []
            return await self._resolve(
                kind, note="Automatically resolved: the network matches the accepted identity again"
            )

    async def accept(
        self,
        kind: str,
        value: Any,
        *,
        accepted_by: str,
    ) -> AcceptResult:
        """Record the operator's acceptance of ``value`` for ``kind``.

        ``value`` must be what the sensor sees now, or the active pin itself
        (confirming a first-use pin). Accepting anything else would let a
        stale screen pin a value nobody is looking at. "Now" means a current
        observation: one no unknown observation has superseded and no stalled
        scan has left behind. Without one, a change the sensor last saw
        cannot be accepted, and confirming the pin resolves nothing.
        """
        if kind not in PIN_KINDS:
            raise ValueError(f"unknown pin kind: {kind!r}")
        canonical = validate_pin_value(kind, value)
        async with self._lock:
            pin = await self._store.active(kind)
            current = self._current_observation(kind)
            matches_current = current is not None and current.value == canonical
            matches_pin = pin is not None and pin.value == canonical
            if not (matches_current or matches_pin):
                if current is None:
                    raise AcceptError(
                        f"The sensor cannot see the {_KIND_LABELS[kind]} right now, so it "
                        "cannot confirm that this is what the network shows. Wait for a "
                        "scan that sees it, then review the latest alert before accepting."
                    )
                raise AcceptError(
                    "That value is not what the sensor currently observes. "
                    "Refresh and review the latest alert before accepting."
                )
            # The new pin and the resolution it brings are one write
            # transaction.
            async with transaction(self._db):
                known: dict[str, str] = {}
                if kind == IPV6_ROUTER:
                    open_alert = await self._open_alert(kind)
                    if open_alert is not None:
                        known = _known_router_macs(_load_json(open_alert["detail"]))
                    if not matches_pin:
                        # Pin the MAC the alert showed, or keep the one already
                        # accepted. A pin without one accepts any device at
                        # the address.
                        accepted = _known_router_macs({"observed": pin.value} if pin else None)
                        canonical = _with_last_known_macs(canonical, {**accepted, **known})
                new_pin = await self._store.replace(kind, canonical, accepted_by=accepted_by)
                events: list[_PendingEvent] = []
                # Resolve only if what the sensor sees now is covered by the
                # new pin. Confirming the old router while an impersonation
                # alert is open must leave that alert open, as must confirming
                # any pin while the sensor cannot see the kind.
                seen = current.value if current is not None else None
                if seen is not None and kind == IPV6_ROUTER:
                    seen = _with_last_known_macs(seen, known)
                if seen is not None and not compare(kind, canonical, seen).entries:
                    events = await self._resolve(kind, note="Accepted as an intended change")
        await self._emit(events)
        resolved_id = events[0].alert_id if events else None
        return AcceptResult(pin=new_pin, resolved_alert_id=resolved_id, events=events)

    # -- Alert rows ---------------------------------------------------

    async def _open_alert(self, kind: str) -> aiosqlite.Row | None:
        cursor = await self._db.execute(
            """SELECT * FROM home_alerts
               WHERE alert_type = ? AND issue_key = ? AND device_count > 0
               ORDER BY created_at DESC, id DESC
               LIMIT 1""",
            (ALERT_TYPE_FOR_KIND[kind].value, ISSUE_KEY_FOR_KIND[kind]),
        )
        return await cursor.fetchone()

    async def _raise(
        self,
        observation: Observation,
        pin: Pin | None,
        difference: Difference,
        claim: Mapping[str, Any],
    ) -> list[_PendingEvent]:
        """Raise the alert for a difference, or bring the open one up to date.

        ``claim`` is the observed value, with the last known MAC of an IPv6
        router that cannot be resolved right now.
        """
        kind = observation.kind
        alert_type = ALERT_TYPE_FOR_KIND[kind]
        issue_key = ISSUE_KEY_FOR_KIND[kind]
        observed = observation.value
        if observed is None:
            raise ValueError("cannot raise on an unknown observation")
        now = self._clock()
        now_iso = now.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        claimants = _relevant_claimants(kind, observation, difference)
        router_macs: dict[str, str] = {}
        if kind == IPV6_ROUTER:
            router_macs = {r["address"]: r["mac"] for r in claim["routers"] if r["mac"]}
        claimant_macs = sorted({c.mac for c in claimants if c.mac})
        source_ip = next((c.ip for c in claimants if c.ip), None)
        source_mac = claimant_macs[0] if claimant_macs else None

        # Read in the caller's write transaction, so the row stays as it is
        # until this alert is written.
        existing = await self._open_alert(kind)
        stored = _load_json(existing["detail"]) if existing is not None else None
        previous: dict[str, Any] = stored if isinstance(stored, dict) else {}
        same_claim = _same_claim(kind, previous, claim, difference.entries)
        claims = _claims(
            previous,
            difference.entries,
            {_safe_canonical(c.ip or "") or "": c.mac for c in claimants if c.mac},
            now_iso,
        )
        severity = severity_for_alert_type(alert_type)
        # On an alert that already describes this, only a device identified
        # just now can tie it to another alert. What was known before has been
        # judged: the later of two correlated alerts carries the escalation.
        before = _stored_claims(previous) if same_claim else {}
        partners = await self._correlated_partners(
            kind,
            {
                entry: claim
                for entry, claim in claims.items()
                if entry not in before or before[entry]["mac"] != claim["mac"]
            },
        )
        partner = partners[0] if partners else None
        if partner is not None:
            severity = Severity.CRITICAL
            source_ip = partner["source_ip"] or source_ip

        detail: dict[str, Any] = {
            "kind": kind,
            "issue_key": issue_key,
            "pinned": pin.value if pin else None,
            "pinned_at": pin.accepted_at if pin else None,
            "pinned_by_operator": pin.confirmed if pin else False,
            "observed": observed,
            "new_entries": list(difference.entries),
            "claimants": await self._with_known_devices(claimants),
            "claimant_macs": claimant_macs,
            "acceptable": not (kind == GATEWAY and "macs" in observed),
            "claims": claims,
            "changed_at": previous.get("changed_at", now_iso) if same_claim else now_iso,
        }
        if kind == GATEWAY and pin is not None:
            detail["pinned_device"] = await self._known_device(
                pin.value.get("ip"), pin.value.get("mac")
            )
        if kind == IPV6_ROUTER:
            detail["router_macs"] = router_macs
        if partner is not None:
            detail["escalated_with_alert_id"] = partner["id"]
        elif same_claim and "escalated_with_alert_id" in previous:
            detail["escalated_with_alert_id"] = previous["escalated_with_alert_id"]
        title = difference.title

        # The alert row and its event are one write transaction, which Clear
        # History cannot interleave with.
        async with self._bus.transaction(self._db) as transaction:
            # A resolver change can take back the smart-home hub note on an
            # open IPv6 router alert, or rule it out: together they are how
            # a rogue router redirects DNS.
            withdrawn: list[_PendingEvent] = []
            if kind == DNS_RESOLVER:
                withdrawn = await self._hub_note_meets_dns_change(claimant_macs)

            hub: dict[str, Any] = {}
            if kind == IPV6_ROUTER:
                # Severity never goes down, so a Critical alert was escalated
                # by a resolver change, also when an earlier release raised it.
                escalated = partner is not None or (
                    existing is not None and existing["severity"] == Severity.CRITICAL.value
                )
                hub = _hub_detail(
                    observation,
                    difference,
                    dns_change="same_device"
                    if escalated
                    else await self._open_dns_change(observation, difference, claimant_macs),
                    previous=previous,
                )
                detail.update(hub)
                if "smart_home_hub_withdrawn" in detail:
                    # The dispatcher notifies again only when the title or
                    # severity changes. Taking the note back is worth a
                    # second look, so it has to change the title.
                    title += _HUB_NOTE_WITHDRAWN_TITLE
            if existing is None:
                summary = _summary(kind, difference, claimants, detail)
                cursor = await self._db.execute(
                    """INSERT INTO home_alerts
                       (alert_type, severity, title, detail, issue_key,
                        device_count, risk_description, remediation,
                        source_ip, source_mac, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        alert_type.value,
                        severity.value,
                        title,
                        json.dumps(detail, sort_keys=True),
                        issue_key,
                        max(1, len(difference.entries)),
                        _RISK_DESCRIPTION[kind],
                        _REMEDIATION[kind],
                        source_ip,
                        source_mac,
                        now_iso,
                    ),
                )
                alert_id = cursor.lastrowid
                if alert_id is None:
                    raise RuntimeError("network identity alert insert did not return an id")
                events = [
                    _PendingEvent(
                        event_type="alert.new",
                        payload=_payload(
                            alert_id=alert_id,
                            alert_type=alert_type,
                            severity=severity.value,
                            title=title,
                            source_ip=source_ip,
                            source_mac=source_mac,
                            created_at=now_iso,
                            incident_id=None,
                            read_at=None,
                            actioned_at=None,
                            detail=detail,
                            summary=summary,
                            device_count=max(1, len(difference.entries)),
                            issue_key=issue_key,
                        ),
                        issue_key=issue_key,
                        alert_id=alert_id,
                        source_ip=source_ip,
                        is_new=True,
                    )
                ]
                return await self._stage(transaction, withdrawn + events)

            escalates = same_claim and severity > Severity(existing["severity"])
            if same_claim and not escalates and (
                "smart_home_hub_withdrawn" not in hub or "smart_home_hub_withdrawn" in previous
            ):
                # Same claim as last cycle. Nobody is notified again, and a
                # dismissed alert stays dismissed. What else is on the
                # network, what the routers advertise and which MACs can be
                # resolved may have changed: keep what the alert says current.
                refreshed = {**previous, **hub}
                if (
                    previous.get("observed") != observed
                    or previous.get("claims") != claims
                    or (kind == IPV6_ROUTER and previous.get("router_macs") != router_macs)
                ):
                    refreshed = {**previous, **detail}
                if refreshed != previous:
                    await self._db.execute(
                        "UPDATE home_alerts SET detail = ?, title = ?, source_mac = ? WHERE id = ?",
                        (
                            json.dumps(refreshed, sort_keys=True),
                            title,
                            source_mac,
                            existing["id"],
                        ),
                    )
                return await self._stage(transaction, withdrawn)
            # A material change: different claimants, or a smart-home hub
            # note that has just been taken back. Reactivate the alert even
            # if it was dismissed, because what it describes is no longer
            # what the operator dismissed.
            summary = _summary(kind, difference, claimants, detail)
            existing_severity = Severity(existing["severity"])
            new_severity = max(existing_severity, severity)
            await self._db.execute(
                """UPDATE home_alerts
                   SET title = ?, detail = ?, severity = ?, device_count = ?,
                       source_ip = ?, source_mac = ?,
                       read_at = NULL, actioned_at = NULL, action_note = NULL
                   WHERE id = ?""",
                (
                    title,
                    json.dumps(detail, sort_keys=True),
                    new_severity.value,
                    max(1, len(difference.entries)),
                    source_ip,
                    source_mac,
                    existing["id"],
                ),
            )
            events = [
                _PendingEvent(
                    event_type="alert.updated",
                    payload=_payload(
                        alert_id=existing["id"],
                        alert_type=alert_type,
                        severity=new_severity.value,
                        title=title,
                        source_ip=source_ip,
                        source_mac=source_mac,
                        created_at=existing["created_at"],
                        incident_id=existing["incident_id"],
                        read_at=None,
                        actioned_at=None,
                        detail=detail,
                        summary=summary,
                        device_count=max(1, len(difference.entries)),
                        issue_key=issue_key,
                    ),
                    issue_key=issue_key,
                    alert_id=existing["id"],
                    source_ip=source_ip,
                    is_new=False,
                )
            ]
            return await self._stage(transaction, withdrawn + events)

    async def _hub_note_meets_dns_change(
        self, dns_claimant_macs: Sequence[str]
    ) -> list[_PendingEvent]:
        """Judge the open IPv6 router alert's hub note against a resolver change.

        A note that has been shown, even one not showing now, is taken back
        and the alert reactivates. One never shown is ruled out, quietly,
        when the change comes from a device behind the router. Runs inside
        the caller's alert transaction; the caller stages the returned event.
        """
        row = await self._open_alert(IPV6_ROUTER)
        if row is None:
            return []
        detail = _load_json(row["detail"])
        if not isinstance(detail, dict) or _hub_note_settled(detail):
            return []
        entries = detail.get("router_advertisements")
        change = _dns_change_against_hub_note(
            detail.get("new_entries"),
            {
                entry.get("address"): entry.get("rdnss")
                for entry in (entries if isinstance(entries, list) else [])
                if isinstance(entry, dict)
            },
            detail.get("claimant_macs"),
            dns_claimant_macs,
        )
        if change is None:
            return []
        if not _hub_note_shown(detail):
            if change == "same_device":
                detail["likely_smart_home_hub"] = False
                detail["smart_home_hub_ruled_out"] = DNS_RESOLVER
                await self._db.execute(
                    "UPDATE home_alerts SET detail = ? WHERE id = ?",
                    (json.dumps(detail, sort_keys=True), row["id"]),
                )
            return []
        detail["likely_smart_home_hub"] = False
        detail["smart_home_hub_note_shown"] = True
        detail["smart_home_hub_withdrawn"] = DNS_RESOLVER
        # The title changes so that the dispatcher notifies again.
        title = row["title"] + _HUB_NOTE_WITHDRAWN_TITLE
        macs = detail.get("claimant_macs")
        summary = _hub_summary(
            row["title"], macs if isinstance(macs, list) and _is_str_list(macs) else [], detail
        )
        await self._db.execute(
            """UPDATE home_alerts
               SET title = ?, detail = ?,
                   read_at = NULL, actioned_at = NULL, action_note = NULL
               WHERE id = ?""",
            (title, json.dumps(detail, sort_keys=True), row["id"]),
        )
        issue_key = ISSUE_KEY_FOR_KIND[IPV6_ROUTER]
        return [
            _PendingEvent(
                event_type="alert.updated",
                payload=_payload(
                    alert_id=row["id"],
                    alert_type=ALERT_TYPE_FOR_KIND[IPV6_ROUTER],
                    severity=row["severity"],
                    title=title,
                    source_ip=row["source_ip"],
                    source_mac=row["source_mac"],
                    created_at=row["created_at"],
                    incident_id=row["incident_id"],
                    read_at=None,
                    actioned_at=None,
                    detail=detail,
                    summary=summary,
                    device_count=row["device_count"],
                    issue_key=issue_key,
                ),
                issue_key=issue_key,
                alert_id=row["id"],
                source_ip=row["source_ip"],
                is_new=False,
            )
        ]

    async def _open_dns_change(
        self,
        observation: Observation,
        difference: Difference,
        claimant_macs: Sequence[str],
    ) -> str | None:
        """How an open DNS Changed alert bears on the smart-home hub note.

        See ``_dns_change_against_hub_note``. Runs inside the caller's alert
        transaction.
        """
        row = await self._open_alert(DNS_RESOLVER)
        if row is None:
            return None
        detail = _load_json(row["detail"])
        return _dns_change_against_hub_note(
            difference.entries,
            {ad.address: ad.rdnss for ad in observation.advertisements},
            claimant_macs,
            detail.get("claimant_macs") if isinstance(detail, dict) else None,
        )

    async def _resolve(self, kind: str, *, note: str) -> list[_PendingEvent]:
        alert_type = ALERT_TYPE_FOR_KIND[kind]
        issue_key = ISSUE_KEY_FOR_KIND[kind]
        now_iso = self._clock().strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        async with self._bus.transaction(self._db) as transaction:
            existing = await self._open_alert(kind)
            if existing is None:
                return []
            detail = _load_json(existing["detail"])
            if not isinstance(detail, dict):
                detail = {}
            detail["resolved_at"] = now_iso
            title = f"Resolved: {existing['title']}"
            await self._db.execute(
                """UPDATE home_alerts
                   SET title = ?, detail = ?, device_count = 0,
                       read_at = COALESCE(read_at, ?),
                       actioned_at = COALESCE(actioned_at, ?),
                       action_note = COALESCE(action_note, ?)
                   WHERE id = ?""",
                (
                    title,
                    json.dumps(detail, sort_keys=True),
                    now_iso,
                    now_iso,
                    note,
                    existing["id"],
                ),
            )
            events = [
                _PendingEvent(
                    event_type="alert.updated",
                    payload=_payload(
                        alert_id=existing["id"],
                        alert_type=alert_type,
                        severity=existing["severity"],
                        title=title,
                        source_ip=existing["source_ip"],
                        source_mac=existing["source_mac"],
                        created_at=existing["created_at"],
                        incident_id=existing["incident_id"],
                        read_at=existing["read_at"] or now_iso,
                        actioned_at=existing["actioned_at"] or now_iso,
                        detail=detail,
                        summary=None,
                        device_count=0,
                        issue_key=issue_key,
                    ),
                    issue_key=issue_key,
                    alert_id=existing["id"],
                    source_ip=existing["source_ip"],
                    is_new=False,
                )
            ]
            return await self._stage(transaction, events)

    async def _correlated_partners(
        self, kind: str, claims: Mapping[str, Mapping[str, str | None]]
    ) -> list[aiosqlite.Row]:
        """Open alerts of a correlated kind that share a device with ``claims``,
        where it appeared on both within the incident window.

        In kind order; the first one is what an escalation names.
        """
        found: list[aiosqlite.Row] = []
        for partner_kind in sorted(_CORRELATED_KINDS.get(kind, ())):
            row = await self._open_alert(partner_kind)
            if row is None:
                continue
            theirs = _stored_claims(_load_json(row["detail"])).values()
            if any(self._correlated(a, b) for a in claims.values() for b in theirs):
                found.append(row)
        return found

    def _correlated(
        self, one: Mapping[str, str | None], other: Mapping[str, str | None]
    ) -> bool:
        if one["mac"] is None or one["mac"] != other["mac"]:
            return False
        since, others_since = _parse_time(one["since"]), _parse_time(other["since"])
        if since is None or others_since is None:
            return False
        return abs(since - others_since) <= self._incident_window

    @staticmethod
    async def _stage(
        transaction: Any, events: list[_PendingEvent]
    ) -> list[_PendingEvent]:
        """Write each event in the alert row's transaction."""
        for event in events:
            event.seq = await transaction.publish(
                event.event_type,
                event.payload,
                source_id=f"issue:{event.issue_key}",
            )
        return events

    async def _emit(self, events: list[_PendingEvent]) -> None:
        """After the commit: group new alerts into incidents."""
        for event in events:
            seq = event.seq
            if (
                event.is_new
                and event.source_ip
                and self._incident_grouper is not None
                and isinstance(seq, int)
                and not isinstance(seq, bool)
                and seq > 0
            ):
                try:
                    await self._incident_grouper.process_alert(event.alert_id, source_event_seq=seq)
                except Exception:
                    logger.exception("Incident grouping failed for network identity alert")

    # -- Enrichment ---------------------------------------------------

    async def _known_device(self, ip: str | None, mac: str | None) -> dict[str, Any] | None:
        devices = await self._devices_for([ip] if ip else [], [mac] if mac else [])
        if not devices:
            return None
        if mac:
            for device in devices:
                if (device["mac_address"] or "").upper() == mac.upper():
                    return device
        return devices[0]

    async def _with_known_devices(self, claimants: Iterable[Claimant]) -> list[dict[str, Any]]:
        enriched: list[dict[str, Any]] = []
        for claimant in claimants:
            known = await self._devices_for(
                [claimant.ip] if claimant.ip else [],
                [claimant.mac] if claimant.mac else [],
            )
            enriched.append({**claimant.as_dict(), "known_devices": known})
        return enriched

    async def _devices_for(self, ips: list[str], macs: list[str]) -> list[dict[str, Any]]:
        if not ips and not macs:
            return []
        upper_macs = [mac.upper() for mac in macs]
        ip_marks = ",".join("?" * len(ips)) or "NULL"
        mac_marks = ",".join("?" * len(upper_macs)) or "NULL"
        cursor = await self._db.execute(
            f"""SELECT id, ip_address, mac_address, hostname, vendor, custom_name
                FROM devices
                WHERE ip_address IN ({ip_marks})
                   OR UPPER(mac_address) IN ({mac_marks})
                ORDER BY id""",
            (*ips, *upper_macs),
        )
        devices: list[dict[str, Any]] = []
        for row in await cursor.fetchall():
            matched_on = []
            if row[1] in ips:
                matched_on.append("ip")
            if (row[2] or "").upper() in upper_macs:
                matched_on.append("mac")
            devices.append(
                {
                    "device_id": row[0],
                    "display_name": row[5] or row[3],
                    "vendor": row[4],
                    "ip_address": row[1],
                    "mac_address": row[2],
                    "matched_on": matched_on,
                }
            )
        return devices

    async def describe_pins(self) -> list[dict[str, Any]]:
        """Active pins with what the inventory knows about them, for the app."""
        described: list[dict[str, Any]] = []
        for pin in await self._store.all_active():
            entry: dict[str, Any] = {
                "kind": pin.kind,
                "value": pin.value,
                "accepted_at": pin.accepted_at,
                "confirmed": pin.confirmed,
                "device": None,
            }
            if pin.kind == GATEWAY:
                entry["device"] = await self._known_device(
                    pin.value.get("ip"), pin.value.get("mac")
                )
            described.append(entry)
        return described


def _is_empty(kind: str, value: Mapping[str, Any]) -> bool:
    key = {DHCP_SERVER: "servers", DNS_RESOLVER: "resolvers", IPV6_ROUTER: "routers"}.get(kind)
    return key is not None and not value.get(key)


def _relevant_claimants(
    kind: str,
    observation: Observation,
    difference: Difference,
) -> list[Claimant]:
    """The claimants behind the difference, not every answering address."""
    if kind == GATEWAY:
        new_macs = set(difference.entries)
        relevant = [c for c in observation.claimants if c.mac in new_macs]
        return relevant or list(observation.claimants)
    new = set(difference.entries)
    return [c for c in observation.claimants if c.ip and _safe_canonical(c.ip) in new]


def _safe_canonical(ip: str) -> str | None:
    try:
        return _canonical_ip(ip)
    except ValueError:
        return None


def _summary(
    kind: str,
    difference: Difference,
    claimants: list[Claimant],
    detail: Mapping[str, Any],
) -> str:
    """One line for Slack, push, and webhooks. Addresses only."""
    if kind == GATEWAY:
        # Gateway titles already name the claiming MAC addresses.
        return f"{difference.title}. Do not auto-block: a replaced router has a new MAC."
    return _hub_summary(difference.title, sorted({c.mac for c in claimants if c.mac}), detail)


def _hub_summary(title: str, macs: Sequence[str], detail: Mapping[str, Any]) -> str:
    unnamed = [mac for mac in macs if mac not in title]
    suffix = f" (MAC {_name_list(unnamed)})" if unnamed else ""
    if "smart_home_hub_withdrawn" in detail:
        suffix += ". It first looked like a smart-home hub and no longer does"
    elif detail.get("likely_smart_home_hub") is True:
        # A delivery can be delayed, and the note can go in the meantime.
        suffix += (
            ". When it appeared it looked like a smart-home hub (Matter/Thread border router)"
        )
    return f"{title}{suffix}"


# Appended to the title of an alert whose smart-home hub note was shown and
# then taken back.
_HUB_NOTE_WITHDRAWN_TITLE = ": smart-home hub note withdrawn"
# Why a note was taken back or ruled out, when it was the router's own
# advertisement. A resolver change records DNS_RESOLVER instead.
_HUB_NOTE_ADVERTISEMENT = "advertisement"


def _hub_note_shown(detail: Mapping[str, Any]) -> bool:
    """Whether the note has ever been shown on the alert, showing now or not."""
    return (
        detail.get("smart_home_hub_note_shown") is True
        or detail.get("likely_smart_home_hub") is True
        or "smart_home_hub_withdrawn" in detail
    )


def _hub_note_settled(detail: Mapping[str, Any]) -> bool:
    """Taken back or ruled out: the note cannot be shown on the alert again."""
    return "smart_home_hub_withdrawn" in detail or "smart_home_hub_ruled_out" in detail


def _dns_change_against_hub_note(
    new_routers: object,
    rdnss: Mapping[Any, Any],
    router_macs: object,
    dns_macs: object,
) -> str | None:
    """How an unaccepted resolver change bears on the smart-home hub note.

    ``same_device`` when it comes from a device behind one of the new
    routers, however far apart the two changes are: together they are how a
    rogue router redirects DNS. ``unattributed`` when it comes from
    elsewhere but the source could not see whether some new router names DNS
    resolvers (always so on macOS, and whenever its advertisement could not
    be read): the resolver change is then the only sign of it there is.
    None when it has nothing to do with the routers.
    """
    if isinstance(router_macs, list) and isinstance(dns_macs, list):
        if set(router_macs) & set(dns_macs):
            return "same_device"
    routers = new_routers if isinstance(new_routers, list | tuple) else ()
    if not routers or any(rdnss.get(address) is None for address in routers):
        return "unattributed"
    return None


def _hub_detail(
    observation: Observation,
    difference: Difference,
    *,
    dns_change: str | None,
    previous: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """The smart-home hub note for a new-IPv6-router alert.

    ``router_advertisements`` describes each new router the source could
    see the advertisement of. ``likely_smart_home_hub`` is True only when
    every new router was seen and each looks like a Matter/Thread border
    router, and no open resolver change stands against it (``dns_change``:
    see ``_dns_change_against_hub_note``). It explains the alert; severity
    is unchanged.

    Three more fields last for the life of the alert, carried from
    ``previous``, the alert's stored detail:

    * ``smart_home_hub_note_shown``: the note has been shown on this alert.
    * ``smart_home_hub_withdrawn``: it was shown and taken back, and why: a
      resolver change, or a router that began to announce what a hub never
      does. The title says so, which notifies again.
    * ``smart_home_hub_ruled_out``: it was never shown and never will be,
      because the same device changed the resolvers or a router announced
      what a hub never does.

    A note that merely cannot be checked any more (the source failed, or
    the router stopped announcing a route) is dropped with neither, and can
    return.
    """
    new = set(difference.entries)
    seen = [ad for ad in observation.advertisements if ad.address in new]
    verdicts = [smart_home_hub_verdict(ad) for ad in seen]
    previous = previous or {}
    lasting = {
        key: previous[key]
        for key in ("smart_home_hub_withdrawn", "smart_home_hub_ruled_out")
        if key in previous
    }
    shown = _hub_note_shown(previous)
    if not lasting:
        not_a_hub = any(verdict is False for verdict in verdicts)
        if shown and (dns_change is not None or not_a_hub):
            lasting["smart_home_hub_withdrawn"] = (
                DNS_RESOLVER if dns_change is not None else _HUB_NOTE_ADVERTISEMENT
            )
        elif dns_change == "same_device":
            lasting["smart_home_hub_ruled_out"] = DNS_RESOLVER
        elif not_a_hub:
            lasting["smart_home_hub_ruled_out"] = _HUB_NOTE_ADVERTISEMENT

    likely = (
        not lasting
        and dns_change is None
        and bool(seen)
        and {ad.address for ad in seen} == new
        and all(verdict is True for verdict in verdicts)
    )
    detail: dict[str, Any] = {
        "likely_smart_home_hub": likely,
        "router_advertisements": [ad.as_dict() for ad in seen],
        **lasting,
    }
    if shown or likely:
        detail["smart_home_hub_note_shown"] = True
    return detail


def _parse_time(raw: object) -> datetime | None:
    """A time as an alert's detail stores it, or None."""
    if not isinstance(raw, str):
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _load_json(raw: object) -> object:
    if not isinstance(raw, str):
        return raw
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError, ValueError, RecursionError):
        return None


def _payload(
    *,
    alert_id: int,
    alert_type: AlertType,
    severity: str,
    title: str,
    source_ip: str | None,
    source_mac: str | None,
    created_at: str,
    incident_id: int | None,
    read_at: str | None,
    actioned_at: str | None,
    detail: dict[str, Any],
    summary: str | None,
    device_count: int,
    issue_key: str,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": alert_id,
        "alert_type": alert_type.value,
        "severity": severity,
        "title": title,
        "source_ip": source_ip,
        "source_mac": source_mac,
        "created_at": created_at,
        "incident_id": incident_id,
        "read_at": read_at,
        "actioned_at": actioned_at,
        "detail": detail,
        "affected_devices": None,
        "alert_count": None,
        "device_count": device_count,
        "issue_key": issue_key,
    }
    if summary is not None:
        payload["summary"] = summary
    return payload
