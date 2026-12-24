"""Linux network-helper side of Router Guard.

Runs inside the constrained network helper, which is the only Linux process
in the host network namespace with ``CAP_NET_RAW``. It answers one question
for the sensor: what are the gateway, DHCP servers, DNS resolvers, and IPv6
routers right now?

DHCP servers and IPv6 routers are observed passively. A background listener
on the helper's interface records DHCP server answers (OFFER, ACK, NAK) and
Router Advertisements that reach this host: broadcasts to any client, the
host's own DHCP and router traffic, and routers' periodic announcements.

The helper sends no DHCP traffic at all. A timer-driven probe would repeat
on a rhythm no ordinary host has, and anyone on the segment could see it.
The only packet it sends is one Router Solicitation when the listener first
starts, from the host's link-local address with its source link-layer
address option, as the kernel does when a link comes up. That answer
arrives at once instead of at the next unsolicited advertisement.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import subprocess
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from squirrelops_home_sensor.subprocess_security import trusted_executable

logger = logging.getLogger(__name__)

# DHCP server answers to clients, and ICMPv6 Router Advertisements (type 134).
LISTENER_FILTER = "(udp and src port 67 and dst port 68) or (icmp6 and ip6[40] == 134)"

# A server stays in the answer this long after it was last seen answering.
# Passive sightings are sparse (a renewal every few hours, or another
# client joining), so the window spans a typical lease renewal.
DHCP_RETENTION_SECONDS = 24 * 3600.0

# RFC 4861: a router lifetime of zero means "not a default router", and the
# default AdvDefaultLifetime is 1800 seconds. The maximum lifetime is 9000.
RA_ZERO_LIFETIME_RETENTION_SECONDS = 1800.0
RA_MIN_RETENTION_SECONDS = 600.0
RA_MAX_RETENTION_SECONDS = 9000.0

RS_SETTLE_SECONDS = 2.0
LISTENER_START_TIMEOUT_SECONDS = 5.0
MAX_DHCP_SERVERS = 16
MAX_ROUTERS = 16

_DHCP_SERVER_ANSWERS = {"offer": 2, "ack": 5, "nak": 6}
_BOOTREPLY = 2
_IFA_F_TENTATIVE = 0x40
_IFA_F_DADFAILED = 0x08
_SCOPE_LINK = 0x20


# -- Parsing ----------------------------------------------------------


def dhcp_server_answer(packet: Any) -> tuple[str, str | None] | None:
    """(server identifier, source MAC) for a DHCP OFFER, ACK, or NAK."""
    from scapy.all import BOOTP, DHCP, Ether

    if BOOTP not in packet or DHCP not in packet or packet[BOOTP].op != _BOOTREPLY:
        return None
    message_type = None
    server = None
    for option in packet[DHCP].options:
        if not isinstance(option, tuple) or len(option) < 2:
            continue
        if option[0] == "message-type":
            message_type = option[1]
        elif option[0] == "server_id":
            server = option[1]
    # Scapy keeps the name for a packet built in memory and the number for a
    # packet read off the wire.
    if isinstance(message_type, str):
        message_type = _DHCP_SERVER_ANSWERS.get(message_type)
    if message_type not in _DHCP_SERVER_ANSWERS.values():
        return None
    try:
        server = ipaddress.IPv4Address(str(server)).compressed
    except ValueError:
        return None
    mac = str(packet[Ether].src).lower() if Ether in packet else None
    return server, mac


def router_advertisement(packet: Any) -> tuple[str, str | None, int] | None:
    """(router address, source MAC, router lifetime) for a valid RA.

    RFC 4861: a valid advertisement comes from a link-local address with a
    hop limit of 255.
    """
    from scapy.all import Ether, ICMPv6ND_RA, IPv6

    if ICMPv6ND_RA not in packet or IPv6 not in packet:
        return None
    try:
        address = ipaddress.IPv6Address(packet[IPv6].src)
    except ValueError:
        return None
    if not address.is_link_local or packet[IPv6].hlim != 255:
        return None
    mac = str(packet[Ether].src).lower() if Ether in packet else None
    return address.compressed, mac, int(packet[ICMPv6ND_RA].routerlifetime)


def interface_link_local(interface: str, path: Path = Path("/proc/net/if_inet6")) -> str | None:
    """The interface's usable link-local address, as the kernel would send from.

    The helper shares the host network namespace, so this table is the
    host's. Tentative addresses and addresses that failed duplicate address
    detection are not usable as a source.
    """
    try:
        lines = path.read_text(encoding="ascii", errors="replace").splitlines()[:4096]
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        if len(fields) != 6 or fields[5] != interface:
            continue
        try:
            scope = int(fields[3], 16)
            flags = int(fields[4], 16)
            address = ipaddress.IPv6Address(int(fields[0], 16))
        except ValueError:
            continue
        if scope != _SCOPE_LINK or not address.is_link_local:
            continue
        if flags & (_IFA_F_TENTATIVE | _IFA_F_DADFAILED):
            continue
        return address.compressed
    return None


def build_router_solicitation(mac: str, link_local: str) -> Any:
    """A Router Solicitation shaped like the Linux kernel's at link up."""
    from scapy.all import Ether, ICMPv6ND_RS, ICMPv6NDOptSrcLLAddr, IPv6

    return (
        Ether(src=mac, dst="33:33:00:00:00:02")
        / IPv6(src=link_local, dst="ff02::2", hlim=255)
        / ICMPv6ND_RS()
        / ICMPv6NDOptSrcLLAddr(lladdr=mac)
    )


# -- Passive sightings ------------------------------------------------


@dataclass
class _Sighting:
    mac: str | None
    expires_at: float


class _SightingTable:
    """A bounded, thread-safe table of sightings that expire."""

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._entries: OrderedDict[str, _Sighting] = OrderedDict()
        self._lock = threading.Lock()

    def record(self, key: str, mac: str | None, expires_at: float) -> None:
        with self._lock:
            self._entries.pop(key, None)
            self._entries[key] = _Sighting(mac=mac, expires_at=expires_at)
            # The least recently seen entry goes first: a flood of addresses
            # pushes out old sightings, and the flood itself is what remains.
            while len(self._entries) > self._limit:
                self._entries.popitem(last=False)

    def current(self, now: float) -> list[tuple[str, str | None]]:
        with self._lock:
            for key in [k for k, s in self._entries.items() if s.expires_at < now]:
                del self._entries[key]
            return [(key, sighting.mac) for key, sighting in self._entries.items()]


class PassiveIdentityListener:
    """Records DHCP server answers and Router Advertisements as they pass.

    ``record`` runs on scapy's sniffing thread. An exception there would end
    the thread, so it never raises.
    """

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._dhcp = _SightingTable(MAX_DHCP_SERVERS)
        self._routers = _SightingTable(MAX_ROUTERS)
        self.local_ipv4: str | None = None
        self._answers: OrderedDict[tuple[str,str,str],float] = OrderedDict()
        self._lock = threading.Lock()

    def record(self, packet: Any) -> None:
        try:
            self._record(packet)
        except Exception as exc:
            logger.debug("Ignored an unparseable packet: %s", type(exc).__name__)

    def _record(self, packet: Any) -> None:
        now = self._clock()
        if self.local_ipv4 and self._record_answer(packet, now):
            return
        answer = dhcp_server_answer(packet)
        if answer is not None:
            server, mac = answer
            self._dhcp.record(server, mac, now + DHCP_RETENTION_SECONDS)
            return
        advertisement = router_advertisement(packet)
        if advertisement is not None:
            address, mac, lifetime = advertisement
            self._routers.record(address, mac, now + _router_retention(lifetime))

    def _record_answer(self, packet: Any, now: float) -> bool:
        """Only replies to this sensor. Never retain payloads or quoted datagrams."""
        from scapy.all import ICMP, IP, Ether

        if Ether not in packet or IP not in packet:
            return False
        outer = packet[IP]
        reply = outer.payload
        if not isinstance(reply, ICMP) or outer.dst != self.local_ipv4:
            return False
        if (reply.type, reply.code) == (0, 0):
            kind = "echo"
        elif (reply.type, reply.code) == (3, 3):
            # Ignore gateway errors and messages about unrelated traffic.
            inner = reply.payload
            if not isinstance(inner, IP) or (
                inner.src != self.local_ipv4 or inner.dst != outer.src or inner.proto != 17
            ):
                return False
            kind = "udp"
        else:
            return False
        key = (str(outer.src), str(packet[Ether].src).lower(), kind)
        with self._lock:
            self._answers[key] = now
            self._answers.move_to_end(key)
            if len(self._answers) > 128:
                self._answers.popitem(last=False)
        return True

    def take_answers(self, subnet: ipaddress.IPv4Network) -> list[dict[str, str]]:
        with self._lock:
            answers, self._answers = self._answers, OrderedDict()
        cutoff = self._clock() - 600
        return [
            {"ip": ip, "mac": mac, "kind": kind}
            for (ip, mac, kind), stamp in answers.items()
            if stamp >= cutoff and ipaddress.IPv4Address(ip) in subnet and ip != self.local_ipv4
        ]

    def dhcp_servers(self) -> list[dict[str, str | None]]:
        current = self._dhcp.current(self._clock())
        ordered = sorted(current, key=lambda entry: ipaddress.IPv4Address(entry[0]))
        return [{"server_id": server, "mac": mac} for server, mac in ordered]

    def routers(self) -> list[dict[str, str | None]]:
        current = self._routers.current(self._clock())
        ordered = sorted(current, key=lambda entry: ipaddress.IPv6Address(entry[0]))
        return [{"address": address, "mac": mac} for address, mac in ordered]


def _router_retention(lifetime: int) -> float:
    if lifetime <= 0:
        return RA_ZERO_LIFETIME_RETENTION_SECONDS
    return min(max(float(lifetime), RA_MIN_RETENTION_SECONDS), RA_MAX_RETENTION_SECONDS)


# -- Host state -------------------------------------------------------


def read_resolvers(
    path: Path = Path("/etc/resolv.conf"), *, upstream: Path | None = None,
) -> list[str] | None:
    """Use resolved's upstream list only for a native systemd-resolved stub."""
    from squirrelops_home_sensor.security.network_identity import parse_resolv_conf

    try:
        with path.open(encoding="utf-8", errors="replace") as stream:
            text = stream.read(65536)
        direct = parse_resolv_conf(text)
        if direct or upstream is None:
            return direct
        servers = {parts[1] for line in text.splitlines()
                   if len(parts := line.split()) >= 2 and parts[0] == "nameserver"}
        if not servers or not servers <= {"127.0.0.53", "127.0.0.54"}:
            return None
        with upstream.open(encoding="utf-8", errors="replace") as stream:
            return parse_resolv_conf(stream.read(65536))
    except OSError:
        return None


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


def _async_sniffer(**kwargs: Any) -> Any:
    from scapy.all import AsyncSniffer

    return AsyncSniffer(**kwargs)


def _sendp(packet: Any, iface: str, verbose: bool) -> None:
    from scapy.all import sendp

    sendp(packet, iface=iface, verbose=verbose)


def _interface_mac(interface: str) -> str:
    from scapy.all import get_if_hwaddr

    return str(get_if_hwaddr(interface))


# -- The probe the helper serves --------------------------------------


class NetworkIdentityProbe:
    """Observations the helper returns to the sensor."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        sniffer_factory: Callable[..., Any] = _async_sniffer,
        send: Callable[..., Any] = _sendp,
        link_local_reader: Callable[[str], str | None] = interface_link_local,
        resolver_reader: Callable[[], list[str] | None] = read_resolvers,
        gateway_reader: Callable[[str], str | None] = default_gateway,
        mac_reader: Callable[[str], str] | None = None,
        settle_seconds: float = RS_SETTLE_SECONDS,
    ) -> None:
        self._clock = clock
        self._sniffer_factory = sniffer_factory
        self._send = send
        self._link_local_reader = link_local_reader
        self._resolver_reader = resolver_reader
        self._gateway_reader = gateway_reader
        self._mac_reader = mac_reader or _interface_mac
        self._settle_seconds = settle_seconds
        self._listener = PassiveIdentityListener(clock=clock)
        self._sniffer: Any = None
        self._listening_since: float | None = None
        self._solicited = False

    def limit_replies_to(self, address: str) -> None:
        # The helper supplies only its own verified primary interface IP.
        address = str(ipaddress.IPv4Address(address))
        if self._listener.local_ipv4 and self._listener.local_ipv4 != address:
            # The helper stopped the previous capture on a LAN address change.
            # Do not attribute buffered evidence to the new address.
            self._listener = PassiveIdentityListener(clock=self._clock)
        self._listener.local_ipv4 = address

    async def observe(
        self, interface: str, allowed_subnet: ipaddress.IPv4Network
    ) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        gateway = await loop.run_in_executor(None, self._safe, self._gateway_reader, interface)
        if gateway is not None and ipaddress.IPv4Address(gateway) not in allowed_subnet:
            gateway = None
        resolvers = await loop.run_in_executor(None, self._safe, self._resolver_reader)

        listening = await self._ensure_listening(interface)
        if not listening or self._listening_since is None:
            return {
                "gateway_ip": gateway,
                "resolvers": resolvers,
                "ipv6_routers": None,
                "ipv6_listening_seconds": None,
                "dhcp": {"servers": None},
            }

        servers = [
            server
            for server in self._listener.dhcp_servers()
            if ipaddress.IPv4Address(str(server["server_id"])) in allowed_subnet
        ]
        return {
            "gateway_ip": gateway,
            "resolvers": resolvers,
            "ipv6_routers": self._listener.routers(),
            **({"host_replies": self._listener.take_answers(allowed_subnet)}
               if self._listener.local_ipv4 else {}),
            "ipv6_listening_seconds": max(0.0, self._clock() - self._listening_since),
            "dhcp": {"servers": servers},
        }

    async def stop(self) -> None:
        sniffer, self._sniffer = self._sniffer, None
        self._listening_since = None
        if sniffer is not None and getattr(sniffer, "running", False):
            loop = asyncio.get_running_loop()
            await loop.run_in_executor(None, self._safe, sniffer.stop)

    async def _ensure_listening(self, interface: str) -> bool:
        if self._sniffer is not None and getattr(self._sniffer, "running", False):
            return True
        if self._sniffer is not None:
            error = getattr(self._sniffer, "exception", None)
            logger.warning(
                "Router Guard listener stopped (%s); restarting it",
                type(error).__name__ if error else "no error",
            )
            self._sniffer = None
            self._listening_since = None

        loop = asyncio.get_running_loop()
        started = threading.Event()
        try:
            expression = LISTENER_FILTER
            if self._listener.local_ipv4:
                expression += (
                    f" or (icmp and dst host {self._listener.local_ipv4}"
                    " and (icmp[0] == 0 or (icmp[0] == 3 and icmp[1] == 3)))"
                )
            sniffer = self._sniffer_factory(
                iface=interface,
                filter=expression,
                prn=self._listener.record,
                store=False,
                promisc=False,
                started_callback=started.set,
            )
            sniffer.start()
        except Exception as exc:
            logger.warning("Router Guard listener could not start: %s", type(exc).__name__)
            return False
        if not await loop.run_in_executor(None, started.wait, LISTENER_START_TIMEOUT_SECONDS):
            logger.warning("Router Guard listener did not start in time")
            await loop.run_in_executor(None, self._safe, sniffer.stop)
            return False
        self._sniffer = sniffer
        self._listening_since = self._clock()

        # One solicitation per helper run, never on a restart of the
        # listener: a host solicits when its link comes up, not again.
        if not self._solicited:
            self._solicited = True
            if await loop.run_in_executor(None, self._solicit, interface):
                await asyncio.sleep(self._settle_seconds)
        return True

    def _solicit(self, interface: str) -> bool:
        mac = self._safe(self._mac_reader, interface)
        link_local = self._safe(self._link_local_reader, interface)
        if mac is None or link_local is None:
            # Without a usable link-local address the kernel would not
            # solicit either; wait for unsolicited advertisements.
            return False
        try:
            self._send(build_router_solicitation(mac, link_local), interface, False)
        except Exception as exc:
            logger.warning("Router Solicitation failed: %s", type(exc).__name__)
            return False
        return True

    @staticmethod
    def _safe(function: Callable[..., Any], *args: Any) -> Any:
        try:
            return function(*args)
        except Exception as exc:
            logger.warning(
                "Network identity observation %s failed: %s",
                getattr(function, "__name__", "step"),
                type(exc).__name__,
            )
            return None
