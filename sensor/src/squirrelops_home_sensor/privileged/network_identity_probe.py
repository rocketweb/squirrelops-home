"""Linux network-helper side of Router Guard.

Runs inside the constrained network helper, which is the only Linux process
in the host network namespace with ``CAP_NET_RAW``. It answers one question
for the sensor: what are the gateway, DHCP servers, DNS resolvers, and IPv6
routers right now?

Active traffic is deliberately minimal:

* DHCP: one DHCPDISCOVER with the broadcast flag, from the helper's own MAC,
  collecting offers for a bounded window. Never a DHCPREQUEST, so no lease is
  ever taken. At most once per hour, with jitter. Between probes the last
  result is returned.
* IPv6: one Router Solicitation from the unspecified address, collecting
  Router Advertisements for a bounded window. Hosts send these at boot.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import random
import subprocess
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from squirrelops_home_sensor.subprocess_security import trusted_executable

logger = logging.getLogger(__name__)

DHCP_MIN_INTERVAL_SECONDS = 3600.0
DHCP_MAX_JITTER_SECONDS = 600.0
DHCP_INITIAL_MAX_DELAY_SECONDS = 120.0
DHCP_OFFER_WINDOW_SECONDS = 4.0
RS_MIN_INTERVAL_SECONDS = 240.0
RS_WINDOW_SECONDS = 2.0
MAX_OFFERS = 16
MAX_ROUTERS = 16

DHCP_DISCOVER = 1


class DHCPProbeSchedule:
    """When the next DHCPDISCOVER may be sent.

    The gap between probes is at least ``min_interval`` plus a random jitter,
    so probes from many sensors never align and a caller asking every scan
    cycle cannot raise the rate.
    """

    def __init__(
        self,
        *,
        min_interval: float = DHCP_MIN_INTERVAL_SECONDS,
        max_jitter: float = DHCP_MAX_JITTER_SECONDS,
        initial_max_delay: float = DHCP_INITIAL_MAX_DELAY_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        rng: random.Random | None = None,
    ) -> None:
        if min_interval < 3600.0:
            raise ValueError("DHCP probes are limited to at most one per hour")
        self._min_interval = min_interval
        self._max_jitter = max_jitter
        self._clock = clock
        self._rng = rng or random.SystemRandom()
        self._next_due = clock() + self._rng.uniform(0.0, initial_max_delay)

    def due(self) -> bool:
        return self._clock() >= self._next_due

    def record_probe(self) -> None:
        self._next_due = (
            self._clock() + self._min_interval + self._rng.uniform(0.0, self._max_jitter)
        )


def build_dhcp_discover(mac: str, xid: int) -> Any:
    """A DHCPDISCOVER from ``mac`` asking servers to broadcast their offer."""
    from scapy.all import BOOTP, DHCP, IP, UDP, Ether, mac2str

    return (
        Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
        / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67)
        / BOOTP(op=1, chaddr=mac2str(mac), xid=xid, flags=0x8000)
        / DHCP(
            options=[
                ("message-type", "discover"),
                # Subnet mask, router, DNS servers, server identifier.
                ("param_req_list", [1, 3, 6, 54]),
                "end",
            ]
        )
    )


def dhcp_message_type(packet: Any) -> int | None:
    from scapy.all import DHCP

    if DHCP not in packet:
        return None
    for option in packet[DHCP].options:
        if isinstance(option, tuple) and option[0] == "message-type":
            value = option[1]
            if isinstance(value, int):
                return value
            names = {"discover": 1, "offer": 2, "request": 3, "ack": 5}
            return names.get(str(value))
    return None


def _send_discover_only(packet: Any, send: Callable[..., Any], iface: str) -> None:
    """The one place a DHCP packet leaves this process. It must be a DISCOVER."""
    if dhcp_message_type(packet) != DHCP_DISCOVER:
        raise RuntimeError("refusing to send a DHCP message other than DISCOVER")
    send(packet, iface=iface, verbose=False)


def probe_dhcp(
    iface: str,
    mac: str,
    *,
    window: float = DHCP_OFFER_WINDOW_SECONDS,
    send: Callable[..., Any] | None = None,
    sniff: Callable[..., Any] | None = None,
    xid: int | None = None,
) -> list[dict[str, str | None]]:
    """Send one DISCOVER and return the offers seen within ``window``."""
    from scapy.all import BOOTP, DHCP, Ether
    from scapy.all import sendp as scapy_sendp
    from scapy.all import sniff as scapy_sniff

    send = send or scapy_sendp
    sniff = sniff or scapy_sniff
    xid = xid if xid is not None else random.SystemRandom().getrandbits(32)
    discover = build_dhcp_discover(mac, xid)

    def is_offer(packet: Any) -> bool:
        return (
            BOOTP in packet
            and packet[BOOTP].op == 2
            and packet[BOOTP].xid == xid
            and DHCP in packet
            and dhcp_message_type(packet) == 2
        )

    packets = sniff(
        iface=iface,
        filter="udp and src port 67 and dst port 68",
        lfilter=is_offer,
        timeout=window,
        started_callback=lambda: _send_discover_only(discover, send, iface),
        store=True,
    )
    offers: dict[str, str | None] = {}
    for packet in packets:
        server = None
        for option in packet[DHCP].options:
            if isinstance(option, tuple) and option[0] == "server_id":
                server = str(option[1])
        if server is None:
            continue
        try:
            server = ipaddress.IPv4Address(server).compressed
        except ValueError:
            continue
        offers.setdefault(server, packet[Ether].src if Ether in packet else None)
        if len(offers) >= MAX_OFFERS:
            break
    return [{"server_id": server, "mac": mac} for server, mac in sorted(offers.items())]


def solicit_routers(
    iface: str,
    mac: str,
    *,
    window: float = RS_WINDOW_SECONDS,
    send: Callable[..., Any] | None = None,
    sniff: Callable[..., Any] | None = None,
) -> list[dict[str, str | None]]:
    """Send one Router Solicitation and return the routers that advertise."""
    from scapy.all import Ether, ICMPv6ND_RA, ICMPv6ND_RS, IPv6
    from scapy.all import sendp as scapy_sendp
    from scapy.all import sniff as scapy_sniff

    send = send or scapy_sendp
    sniff = sniff or scapy_sniff
    solicitation = (
        Ether(src=mac, dst="33:33:00:00:00:02")
        / IPv6(src="::", dst="ff02::2", hlim=255)
        / ICMPv6ND_RS()
    )
    packets = sniff(
        iface=iface,
        filter="icmp6",
        lfilter=lambda packet: ICMPv6ND_RA in packet and IPv6 in packet,
        timeout=window,
        started_callback=lambda: send(solicitation, iface=iface, verbose=False),
        store=True,
    )
    routers: dict[str, str | None] = {}
    for packet in packets:
        source = packet[IPv6].src
        try:
            address = ipaddress.IPv6Address(source)
        except ValueError:
            continue
        # RFC 4861: a valid RA comes from a link-local address with hop limit 255.
        if not address.is_link_local or packet[IPv6].hlim != 255:
            continue
        routers.setdefault(address.compressed, packet[Ether].src if Ether in packet else None)
        if len(routers) >= MAX_ROUTERS:
            break
    return [{"address": address, "mac": mac} for address, mac in sorted(routers.items())]


def read_resolvers(path: Path = Path("/etc/resolv.conf")) -> list[str] | None:
    """Resolvers from the helper's resolv.conf.

    The helper runs with host networking, where the container runtime copies
    the host's resolver list (or, behind systemd-resolved, its upstream
    list). A list of loopback stubs only says nothing about the LAN.
    """
    from squirrelops_home_sensor.security.network_identity import parse_resolv_conf

    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:65536]
    except OSError:
        return None
    return parse_resolv_conf(text)


def default_gateway(interface: str) -> str | None:
    result = subprocess.run(
        [trusted_executable("ip"), "-4", "route", "show", "default", "dev", interface],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )
    if result.returncode != 0:
        return None
    tokens = result.stdout.split()
    if "via" not in tokens:
        return None
    try:
        return ipaddress.IPv4Address(tokens[tokens.index("via") + 1]).compressed
    except (IndexError, ValueError):
        return None


class NetworkIdentityProbe:
    """Rate-limited observations the helper returns to the sensor."""

    def __init__(
        self,
        *,
        dhcp_schedule: DHCPProbeSchedule | None = None,
        clock: Callable[[], float] = time.monotonic,
        dhcp_probe: Callable[[str, str], list[dict[str, str | None]]] = probe_dhcp,
        router_probe: Callable[[str, str], list[dict[str, str | None]]] = solicit_routers,
        resolver_reader: Callable[[], list[str] | None] = read_resolvers,
        gateway_reader: Callable[[str], str | None] = default_gateway,
        mac_reader: Callable[[str], str] | None = None,
    ) -> None:
        self._dhcp_schedule = dhcp_schedule or DHCPProbeSchedule()
        self._clock = clock
        self._dhcp_probe = dhcp_probe
        self._router_probe = router_probe
        self._resolver_reader = resolver_reader
        self._gateway_reader = gateway_reader
        self._mac_reader = mac_reader or _interface_mac
        self._offers: list[dict[str, str | None]] | None = None
        self._probed_at: str | None = None
        self._routers: list[dict[str, str | None]] | None = None
        self._routers_at: float | None = None

    async def observe(
        self, interface: str, allowed_subnet: ipaddress.IPv4Network
    ) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        gateway = await loop.run_in_executor(None, self._safe, self._gateway_reader, interface)
        if gateway is not None and ipaddress.IPv4Address(gateway) not in allowed_subnet:
            gateway = None
        resolvers = await loop.run_in_executor(None, self._safe, self._resolver_reader)
        mac = await loop.run_in_executor(None, self._safe, self._mac_reader, interface)

        if mac is not None and self._dhcp_schedule.due():
            # Record before sending, so a probe that raises still counts.
            self._dhcp_schedule.record_probe()
            offers = await loop.run_in_executor(None, self._safe, self._dhcp_probe, interface, mac)
            if offers is not None:
                self._offers = [
                    offer
                    for offer in offers
                    if ipaddress.IPv4Address(str(offer["server_id"])) in allowed_subnet
                ]
                self._probed_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        now = self._clock()
        if mac is not None and (
            self._routers_at is None or now - self._routers_at >= RS_MIN_INTERVAL_SECONDS
        ):
            self._routers_at = now
            routers = await loop.run_in_executor(
                None, self._safe, self._router_probe, interface, mac
            )
            # An empty window may only mean no advertisement arrived in time.
            # Report it as "nothing seen" and let the sensor treat absence as
            # unreliable; a failed probe keeps the previous answer.
            if routers is not None:
                self._routers = routers

        return {
            "gateway_ip": gateway,
            "resolvers": resolvers,
            "ipv6_routers": self._routers,
            "dhcp": {"probed_at": self._probed_at, "offers": self._offers},
        }

    @staticmethod
    def _safe(function: Callable[..., Any], *args: Any) -> Any:
        try:
            return function(*args)
        except Exception as exc:
            logger.warning(
                "Network identity probe %s failed: %s",
                getattr(function, "__name__", "probe"),
                type(exc).__name__,
            )
            return None


def _interface_mac(interface: str) -> str:
    from scapy.all import get_if_hwaddr

    return str(get_if_hwaddr(interface))
