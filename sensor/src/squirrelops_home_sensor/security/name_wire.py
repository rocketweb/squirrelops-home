"""Wire codec and transport for multicast name lookups.

Builds the queries an operating system's own resolver sends for a short host
name (mDNS, LLMNR, NetBIOS name service), sends them from this host, and
collects positive answers that carry an address for the queried name.
Negative answers, answers for other names, and queries seen on the multicast
group are discarded by the parsers; deciding what an answer means is the
caller's job.

Everything here is passive except the queries themselves, which carry exactly
what a resolver on this platform sends. The per-platform shape (questions,
ports, retransmission timing) is data in ``WireProfile`` so a capture review
can compare and adjust it without touching the codec.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import secrets
import socket
import struct
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

logger = logging.getLogger(__name__)

_T = TypeVar("_T")

PROTOCOL_MDNS = "mdns"
PROTOCOL_LLMNR = "llmnr"
PROTOCOL_NBNS = "nbns"
ALL_PROTOCOLS = frozenset({PROTOCOL_MDNS, PROTOCOL_LLMNR, PROTOCOL_NBNS})

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
MDNS_GROUP_V6 = "ff02::fb"
LLMNR_GROUP = "224.0.0.252"
LLMNR_PORT = 5355
LLMNR_GROUP_V6 = "ff02::1:3"
NBNS_PORT = 137

QTYPE_A = 1
QTYPE_AAAA = 28
QTYPE_NB = 0x0020
QCLASS_IN = 1
_QU_BIT = 0x8000
_CACHE_FLUSH_BIT = 0x8000

_MDNS_DOMAIN = "local"
_MAX_DATAGRAM = 9000
_MAX_NAME_JUMPS = 64
_MAX_RECORDS = 64
_NBNS_NAME_BYTES = 16
_NBNS_SPACE = 0x20


class WireFormatError(ValueError):
    """A datagram that does not parse as the expected protocol."""


@dataclass(frozen=True)
class NameAnswer:
    """One address another host returned for the queried name."""

    protocol: str
    source_ip: str
    address: str


@dataclass(frozen=True)
class RetransmitSchedule:
    """When a lookup's packets go out, in seconds from the start of the lookup.

    A resolver's timing is not always one fixed set of offsets: a timer that
    the event loop coalesces onto a coarse grid lands at one of a few points.
    Each choice is a weight and a set of offsets; every lookup draws one.
    """

    choices: tuple[tuple[int, tuple[float, ...]], ...]

    def __post_init__(self) -> None:
        for weight, offsets in self.choices:
            if weight < 1:
                raise ValueError("retransmit weights must be positive")
            if not offsets or offsets[0] != 0.0 or list(offsets) != sorted(offsets):
                raise ValueError("retransmit offsets must start at 0 and never go back")

    def __bool__(self) -> bool:
        return bool(self.choices)

    @property
    def longest(self) -> float:
        return max((offsets[-1] for _, offsets in self.choices), default=0.0)

    def draw(self) -> tuple[float, ...]:
        return weighted_choice(self.choices) if self.choices else ()


def weighted_choice(choices: tuple[tuple[int, _T], ...]) -> _T:
    """One value from (weight, value) pairs, drawn with the CSPRNG."""
    pick = secrets.randbelow(sum(weight for weight, _ in choices))
    for weight, value in choices:
        if pick < weight:
            return value
        pick -= weight
    raise AssertionError("unreachable")


def fixed_schedule(*offsets: float) -> RetransmitSchedule:
    """One set of offsets, used for every lookup. No offsets: never sent."""
    return RetransmitSchedule(((1, tuple(offsets)),) if offsets else ())


@dataclass(frozen=True)
class WireProfile:
    """What one platform's resolver puts on the wire for a short-name lookup.

    Offsets are seconds from the start of the lookup. Retransmission stops as
    soon as a positive answer arrives, as a resolver's does.

    The ``_v6`` question types are what the resolver asks over IPv6 on a link
    that has an IPv6 address; empty means it never does. mDNS sends both
    families as one transaction, IPv6 first. LLMNR runs one transaction per
    family, each with its own IDs and resend draw; ``llmnr_family_skew`` is
    how late one of them, picked at random, starts.
    """

    mdns_qtypes: tuple[int, ...]
    mdns_qtypes_v6: tuple[int, ...]
    mdns_from_responder_port: bool
    mdns_retransmit: RetransmitSchedule
    llmnr_qtypes: tuple[int, ...]
    llmnr_qtypes_v6: tuple[int, ...]
    llmnr_multicast_ttl: int
    llmnr_retransmit: RetransmitSchedule
    llmnr_family_skew: tuple[tuple[int, float], ...]
    nbns_suffix: int
    nbns_flags: int
    nbns_retransmit: RetransmitSchedule
    window_seconds: float
    # True where a real lookup uses one protocol: a name is either looked up
    # bare (LLMNR) or as NAME.local (mDNS), never both at once.
    one_protocol_per_lookup: bool

    def __post_init__(self) -> None:
        if not self.llmnr_family_skew or any(
            weight < 1 or skew < 0 for weight, skew in self.llmnr_family_skew
        ):
            raise ValueError("family skew needs positive weights and non-negative delays")
        latest_skew = max(skew for _, skew in self.llmnr_family_skew)
        for schedule, extra in (
            (self.mdns_retransmit, 0.0),
            (self.llmnr_retransmit, latest_skew),
            (self.nbns_retransmit, 0.0),
        ):
            if schedule.longest + extra >= self.window_seconds:
                raise ValueError("every send must fall inside the listen window")


# Values below follow the platform resolvers as documented and observed; the
# differential capture review (spec checklist item 5) is the authority and
# may change any of them. They are protocol behaviour, not identity.
# macOS over IPv6 is not measured yet, so it sends IPv4 only for now.
MACOS_WIRE = WireProfile(
    mdns_qtypes=(QTYPE_A, QTYPE_AAAA),
    mdns_qtypes_v6=(),
    mdns_from_responder_port=True,
    mdns_retransmit=fixed_schedule(0.0, 1.0, 3.0),
    llmnr_qtypes=(),
    llmnr_qtypes_v6=(),
    llmnr_multicast_ttl=1,
    llmnr_retransmit=fixed_schedule(),
    llmnr_family_skew=((1, 0.0),),
    nbns_suffix=0x20,
    nbns_flags=0x0110,
    nbns_retransmit=fixed_schedule(0.0, 0.75, 1.5),
    window_seconds=4.0,
    one_protocol_per_lookup=False,
)
# Programs that resolve through glibc reach Avahi through nss-mdns's
# mdns4_minimal, which asks one question per packet, A only. systemd-resolved
# asks LLMNR over IPv4 for A only, with a multicast TTL of 255, and its
# retransmit timer is coalesced onto a quarter-second grid: for lookups made
# through NSS the first resend lands 1.25 s after the query about nine times
# in ten and 1 s after it otherwise, and the second always 1.25 s later.
# On a link with IPv6, Avahi sends the same mDNS query to ff02::fb just before
# the IPv4 one, and resolved runs a second LLMNR transaction over IPv6 for
# AAAA, which about one time in ten starts a grid step after the other.
LINUX_WIRE = WireProfile(
    mdns_qtypes=(QTYPE_A,),
    mdns_qtypes_v6=(QTYPE_A,),
    mdns_from_responder_port=True,
    mdns_retransmit=fixed_schedule(0.0, 1.0, 3.0),
    llmnr_qtypes=(QTYPE_A,),
    llmnr_qtypes_v6=(QTYPE_AAAA,),
    llmnr_multicast_ttl=255,
    llmnr_retransmit=RetransmitSchedule(((9, (0.0, 1.25, 2.5)), (1, (0.0, 1.0, 2.25)))),
    llmnr_family_skew=((9, 0.0), (1, 0.25)),
    nbns_suffix=0x20,
    nbns_flags=0x0110,
    nbns_retransmit=fixed_schedule(),
    window_seconds=4.0,
    one_protocol_per_lookup=True,
)


# -- Encoding -----------------------------------------------------------------


def _check_label(label: str) -> bytes:
    encoded = label.encode("ascii")
    if not 1 <= len(encoded) <= 63:
        raise ValueError("DNS label length out of range")
    return encoded


def encode_dns_name(labels: Iterable[str]) -> bytes:
    out = bytearray()
    for label in labels:
        encoded = _check_label(label)
        out.append(len(encoded))
        out += encoded
    out.append(0)
    return bytes(out)


def mdns_fqdn(name: str) -> str:
    return f"{name}.{_MDNS_DOMAIN}"


def build_mdns_query(name: str, qtypes: Iterable[int], *, unicast_response: bool = False) -> bytes:
    """A one-packet mDNS query for ``<name>.local`` (transaction ID 0, RFC 6762)."""
    qtypes = tuple(qtypes)
    if not qtypes:
        raise ValueError("an mDNS query needs at least one question")
    header = struct.pack("!HHHHHH", 0, 0, len(qtypes), 0, 0, 0)
    qname = encode_dns_name((name, _MDNS_DOMAIN))
    qclass = QCLASS_IN | (_QU_BIT if unicast_response else 0)
    questions = b"".join(qname + struct.pack("!HH", qtype, qclass) for qtype in qtypes)
    return header + questions


def build_llmnr_query(name: str, qtype: int, txid: int) -> bytes:
    """An LLMNR query for a single-label name (RFC 4795)."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0, 1, 0, 0, 0)
    return header + encode_dns_name((name,)) + struct.pack("!HH", qtype, QCLASS_IN)


def nbns_encode_name(name: str, suffix: int) -> bytes:
    """First-level NetBIOS encoding (RFC 1001 section 14.1), no scope."""
    raw = name.upper().encode("ascii")
    if not 1 <= len(raw) <= 15:
        raise ValueError("NetBIOS names are 1 to 15 characters")
    padded = raw.ljust(15, b" ") + bytes((suffix & 0xFF,))
    encoded = bytearray((_NBNS_SPACE,))
    for byte in padded:
        encoded.append(ord("A") + (byte >> 4))
        encoded.append(ord("A") + (byte & 0x0F))
    encoded.append(0)
    return bytes(encoded)


def build_nbns_query(name: str, txid: int, *, suffix: int, flags: int) -> bytes:
    """A broadcast NetBIOS name query request, as RFC 1002 defines it."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, flags, 1, 0, 0, 0)
    return header + nbns_encode_name(name, suffix) + struct.pack("!HH", QTYPE_NB, QCLASS_IN)


# -- Decoding -----------------------------------------------------------------


def _read_name(data: bytes, offset: int) -> tuple[bytes, int]:
    """Read a possibly compressed DNS name. Returns (lowercase dotted, next offset)."""
    labels: list[bytes] = []
    jumps = 0
    end: int | None = None
    total = 0
    while True:
        if offset >= len(data):
            raise WireFormatError("name runs past the datagram")
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise WireFormatError("truncated compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if end is None:
                end = offset + 2
            jumps += 1
            if jumps > _MAX_NAME_JUMPS or pointer >= len(data):
                raise WireFormatError("bad compression pointer")
            offset = pointer
            continue
        if length & 0xC0:
            raise WireFormatError("unsupported label type")
        start = offset + 1
        stop = start + length
        if stop > len(data):
            raise WireFormatError("label runs past the datagram")
        labels.append(data[start:stop])
        total += length + 1
        if total > 255:
            raise WireFormatError("name too long")
        offset = stop
    return b".".join(labels).lower(), (end if end is not None else offset)


def _header(data: bytes) -> tuple[int, int, int, int, int, int]:
    if len(data) < 12:
        raise WireFormatError("datagram shorter than a DNS header")
    return struct.unpack("!HHHHHH", data[:12])


def _address_records(
    data: bytes, *, skip_authority: bool = True
) -> list[tuple[bytes, int, str]]:
    """Return (owner, type, address) for every A/AAAA record in a response."""
    _txid, _flags, qdcount, ancount, nscount, arcount = _header(data)
    if qdcount + ancount + nscount + arcount > _MAX_RECORDS:
        raise WireFormatError("too many records")
    offset = 12
    for _ in range(qdcount):
        _name, offset = _read_name(data, offset)
        offset += 4
        if offset > len(data):
            raise WireFormatError("truncated question")
    found: list[tuple[bytes, int, str]] = []
    sections = (("answer", ancount), ("authority", nscount), ("additional", arcount))
    for section, count in sections:
        for _ in range(count):
            owner, offset = _read_name(data, offset)
            if offset + 10 > len(data):
                raise WireFormatError("truncated resource record")
            rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
            offset += 10
            rdata = data[offset : offset + rdlength]
            if len(rdata) != rdlength:
                raise WireFormatError("truncated record data")
            offset += rdlength
            if section == "authority" and skip_authority:
                continue
            if rtype == QTYPE_A and rdlength == 4:
                found.append((owner, rtype, str(ipaddress.IPv4Address(rdata))))
            elif rtype == QTYPE_AAAA and rdlength == 16:
                found.append((owner, rtype, str(ipaddress.IPv6Address(rdata))))
    return found


def _is_positive_response(flags: int) -> bool:
    is_response = bool(flags & 0x8000)
    opcode = (flags >> 11) & 0x0F
    rcode = flags & 0x000F
    return is_response and opcode == 0 and rcode == 0


def parse_mdns_answers(data: bytes, source_ip: str, name: str) -> list[NameAnswer]:
    """Addresses a response gives for ``<name>.local``. Queries yield nothing."""
    try:
        _txid, flags, *_ = _header(data)
        if not _is_positive_response(flags):
            return []
        wanted = mdns_fqdn(name).lower().encode("ascii")
        return [
            NameAnswer(PROTOCOL_MDNS, source_ip, address)
            for owner, _rtype, address in _address_records(data)
            if owner == wanted
        ]
    except (WireFormatError, struct.error, ValueError):
        return []


def parse_llmnr_answers(
    data: bytes, source_ip: str, name: str, txids: Iterable[int]
) -> list[NameAnswer]:
    """Addresses an LLMNR response gives for ``name`` to one of our queries."""
    try:
        txid, flags, *_ = _header(data)
        if txid not in set(txids) or not _is_positive_response(flags):
            return []
        wanted = name.lower().encode("ascii")
        return [
            NameAnswer(PROTOCOL_LLMNR, source_ip, address)
            for owner, _rtype, address in _address_records(data)
            if owner == wanted
        ]
    except (WireFormatError, struct.error, ValueError):
        return []


def _decode_nbns_name(encoded: bytes) -> tuple[str, int] | None:
    if len(encoded) != 32:
        return None
    raw = bytearray()
    for index in range(0, 32, 2):
        high = encoded[index] - ord("A")
        low = encoded[index + 1] - ord("A")
        if not (0 <= high <= 15 and 0 <= low <= 15):
            return None
        raw.append((high << 4) | low)
    return raw[:15].decode("ascii", errors="replace").rstrip(" ").upper(), raw[15]


def _nbns_owner(data: bytes, offset: int) -> tuple[bytes, int]:
    """Read an RR_NAME: the full encoded name, or a pointer to one."""
    if offset >= len(data):
        raise WireFormatError("missing record name")
    start = offset
    after = offset
    if data[offset] & 0xC0 == 0xC0:
        if offset + 1 >= len(data):
            raise WireFormatError("truncated compression pointer")
        start = ((data[offset] & 0x3F) << 8) | data[offset + 1]
        after = offset + 2
    if start + 34 > len(data) or data[start] != _NBNS_SPACE or data[start + 33] != 0:
        raise WireFormatError("not a NetBIOS-encoded name")
    owner = data[start + 1 : start + 33]
    return owner, (after if after != offset else start + 34)


def parse_nbns_answers(
    data: bytes, source_ip: str, name: str, txid: int, suffix: int
) -> list[NameAnswer]:
    """Addresses a positive name query response gives for ``name<suffix>``."""
    try:
        rtxid, flags, qdcount, ancount, _ns, _ar = _header(data)
        if rtxid != txid or not _is_positive_response(flags) or ancount == 0:
            return []
        if qdcount + ancount > _MAX_RECORDS:
            return []
        offset = 12
        for _ in range(qdcount):
            _q, offset = _read_name(data, offset)
            offset += 4
        answers: list[NameAnswer] = []
        for _ in range(ancount):
            owner_raw, offset = _nbns_owner(data, offset)
            if offset + 10 > len(data):
                return []
            rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
            offset += 10
            rdata = data[offset : offset + rdlength]
            offset += rdlength
            decoded = _decode_nbns_name(bytes(owner_raw))
            if (
                rtype != QTYPE_NB
                or decoded is None
                or decoded != (name.upper(), suffix & 0xFF)
                or len(rdata) != rdlength
                or rdlength % 6
            ):
                continue
            for index in range(0, rdlength, 6):
                address = str(ipaddress.IPv4Address(rdata[index + 2 : index + 6]))
                answers.append(NameAnswer(PROTOCOL_NBNS, source_ip, address))
        return answers
    except (WireFormatError, struct.error, ValueError, IndexError):
        return []


# -- Transport ----------------------------------------------------------------


@dataclass(frozen=True)
class Destinations:
    """Where queries go. Tests point these at a local stub."""

    mdns: tuple[str, int] = (MDNS_GROUP, MDNS_PORT)
    llmnr: tuple[str, int] = (LLMNR_GROUP, LLMNR_PORT)
    nbns: tuple[str, int] | None = None
    mdns_v6: tuple[str, int] = (MDNS_GROUP_V6, MDNS_PORT)
    llmnr_v6: tuple[str, int] = (LLMNR_GROUP_V6, LLMNR_PORT)
    mdns_listen_port: int = MDNS_PORT
    join_groups: bool = True


class _Collector(asyncio.DatagramProtocol):
    """Parses what one socket receives.

    A collector that does not report still marks its transaction answered, so
    resends stop as a resolver's would, but keeps no answers.
    """

    def __init__(self, parse, answered: asyncio.Event, *, report: bool) -> None:
        self._parse = parse
        self._answered = answered
        self._report = report
        self.answers: list[NameAnswer] = []
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:  # type: ignore[override]
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
        if len(data) > _MAX_DATAGRAM or len(self.answers) >= _MAX_RECORDS:
            return
        found = self._parse(data, addr[0])
        if found:
            if self._report:
                self.answers.extend(found)
            self._answered.set()

    def error_received(self, exc: Exception) -> None:
        logger.debug("Name lookup socket error: %s", type(exc).__name__)


@dataclass
class _Channel:
    """One socket of a lookup and how to read what it receives."""

    sock: socket.socket
    parse: Callable[[bytes, str], list[NameAnswer]]
    answered: asyncio.Event
    # IPv6 answers are not attributed to a device yet (no neighbour lookup),
    # so they stop resends but are not reported.
    report: bool = True


@dataclass
class _Leg:
    """One resolver transaction: at each offset, every send in order, until answered."""

    offsets: tuple[float, ...]
    sends: list[tuple[int, list[bytes], tuple[Any, ...]]]
    answered: asyncio.Event
    delay: float = 0.0


@dataclass
class LocalNameProbeTransport:
    """Send lookups from this network namespace and collect positive answers.

    ``ipv6_scope_id`` is the index of the interface to also send over IPv6 on,
    for the protocols in ``ipv6_protocols``; without it, IPv4 only.
    """

    wire: WireProfile
    destinations: Destinations = field(default_factory=Destinations)
    interface_ip: str | None = None
    ipv6_scope_id: int | None = None
    ipv6_protocols: frozenset[str] = frozenset()

    async def probe(self, name: str, protocols: Iterable[str]) -> list[NameAnswer]:
        tasks = []
        for protocol in sorted(set(protocols) & ALL_PROTOCOLS):
            if protocol == PROTOCOL_MDNS and self.wire.mdns_qtypes:
                tasks.append(self._probe_mdns(name))
            elif protocol == PROTOCOL_LLMNR and self.wire.llmnr_qtypes:
                tasks.append(self._probe_llmnr(name))
            elif protocol == PROTOCOL_NBNS and self.destinations.nbns is not None:
                tasks.append(self._probe_nbns(name))
        results = await asyncio.gather(*tasks, return_exceptions=True)
        answers: list[NameAnswer] = []
        for result in results:
            if isinstance(result, BaseException):
                logger.warning("Name lookup failed: %s", type(result).__name__)
                continue
            answers.extend(result)
        return answers

    def _sends_ipv6(self, protocol: str) -> bool:
        return self.ipv6_scope_id is not None and protocol in self.ipv6_protocols

    def _v6_destination(self, destination: tuple[str, int]) -> tuple[str, int, int, int]:
        host, port = destination
        address = ipaddress.IPv6Address(host)
        scoped = address.is_link_local or address.is_multicast
        return (host, port, 0, self.ipv6_scope_id if scoped and self.ipv6_scope_id else 0)

    async def _exchange(self, channels: list[_Channel], legs: list[_Leg]) -> list[NameAnswer]:
        loop = asyncio.get_running_loop()
        opened: list[tuple[asyncio.DatagramTransport, _Collector]] = []
        try:
            for channel in channels:
                channel.sock.setblocking(False)
                transport, collector = await loop.create_datagram_endpoint(
                    lambda channel=channel: _Collector(
                        channel.parse, channel.answered, report=channel.report
                    ),
                    sock=channel.sock,
                )
                opened.append((transport, collector))
        except BaseException:
            for transport, _ in opened:
                transport.close()
            for channel in channels[len(opened) :]:
                channel.sock.close()
            raise
        try:
            started = loop.time()
            await asyncio.gather(*(self._run_leg(leg, opened, started) for leg in legs))
            remaining = started + self.wire.window_seconds - loop.time()
            if remaining > 0:
                await asyncio.sleep(remaining)
            return [answer for _, collector in opened for answer in collector.answers]
        finally:
            for transport, _ in opened:
                transport.close()

    @staticmethod
    async def _run_leg(
        leg: _Leg,
        opened: list[tuple[asyncio.DatagramTransport, _Collector]],
        started: float,
    ) -> None:
        loop = asyncio.get_running_loop()
        for offset in leg.offsets:
            delay = started + leg.delay + offset - loop.time()
            if delay > 0:
                try:
                    await asyncio.wait_for(leg.answered.wait(), timeout=delay)
                except TimeoutError:
                    pass
            if leg.answered.is_set():
                return
            for index, packets, destination in leg.sends:
                for packet in packets:
                    opened[index][0].sendto(packet, destination)

    def _multicast_socket(self, *, port: int, reuse_port: bool, ttl: int) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if reuse_port and hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
            if self.interface_ip:
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    socket.IP_MULTICAST_IF,
                    socket.inet_aton(self.interface_ip),
                )
            sock.bind(("", port))
        except OSError:
            sock.close()
            raise
        return sock

    def _multicast_socket_v6(
        self, *, port: int, reuse_port: bool, hops: int, join: str | None
    ) -> socket.socket:
        scope = self.ipv6_scope_id or 0
        sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if reuse_port and hasattr(socket, "SO_REUSEPORT"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, hops)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, scope)
            sock.bind(("::", port, 0, 0))
            if join is not None:
                membership = socket.inet_pton(socket.AF_INET6, join) + struct.pack("@I", scope)
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, membership)
        except OSError:
            sock.close()
            raise
        return sock

    def _optional_v6_socket(self, protocol: str, **options: Any) -> socket.socket | None:
        """The IPv6 socket for a lookup, or None if the host can't send one now.

        A lookup still goes out over IPv4 if the IPv6 socket fails: losing a
        whole lookup would cost detection, and the failure is logged.
        """
        if not self._sends_ipv6(protocol):
            return None
        try:
            return self._multicast_socket_v6(**options)
        except OSError as exc:
            logger.warning("Name lookup over IPv6 not sent: %s", type(exc).__name__)
            return None

    async def _probe_mdns(self, name: str) -> list[NameAnswer]:
        port = self.destinations.mdns_listen_port if self.wire.mdns_from_responder_port else 0
        sock = self._multicast_socket(port=port, reuse_port=True, ttl=255)
        if self.destinations.join_groups:
            # Answers may arrive on the group or unicast to this socket; both
            # land here because the socket is bound to the responder port.
            membership = socket.inet_aton(self.destinations.mdns[0]) + socket.inet_aton(
                self.interface_ip or "0.0.0.0"
            )
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            except OSError:
                sock.close()
                raise

        def parse(data: bytes, source: str) -> list[NameAnswer]:
            return parse_mdns_answers(data, source, name)

        answered = asyncio.Event()
        channels = [_Channel(sock, parse, answered)]
        sends: list[tuple[int, list[bytes], tuple[Any, ...]]] = [
            (0, [build_mdns_query(name, self.wire.mdns_qtypes)], self.destinations.mdns)
        ]
        v6 = (
            self._optional_v6_socket(
                PROTOCOL_MDNS,
                port=port,
                reuse_port=True,
                hops=255,
                join=self.destinations.mdns_v6[0] if self.destinations.join_groups else None,
            )
            if self.wire.mdns_qtypes_v6
            else None
        )
        if v6 is not None:
            # One transaction for both families, IPv6 first, as Avahi sends it.
            channels.append(_Channel(v6, parse, answered, report=False))
            sends.insert(
                0,
                (
                    1,
                    [build_mdns_query(name, self.wire.mdns_qtypes_v6)],
                    self._v6_destination(self.destinations.mdns_v6),
                ),
            )
        leg = _Leg(self.wire.mdns_retransmit.draw(), sends, answered)
        return await self._exchange(channels, [leg])

    def _llmnr_channel_and_leg(
        self, sock: socket.socket, index: int, name: str, qtypes: tuple[int, ...], destination
    ) -> tuple[_Channel, _Leg]:
        txids = [secrets.randbelow(0x10000) for _ in qtypes]
        packets = [
            build_llmnr_query(name, qtype, txid) for qtype, txid in zip(qtypes, txids, strict=True)
        ]

        def parse(data: bytes, source: str) -> list[NameAnswer]:
            return parse_llmnr_answers(data, source, name, txids)

        answered = asyncio.Event()
        # One query per question type, each with its own ID, sent together; a
        # retransmission repeats them with the same IDs.
        leg = _Leg(self.wire.llmnr_retransmit.draw(), [(index, packets, destination)], answered)
        return _Channel(sock, parse, answered), leg

    async def _probe_llmnr(self, name: str) -> list[NameAnswer]:
        sock = self._multicast_socket(port=0, reuse_port=False, ttl=self.wire.llmnr_multicast_ttl)
        channel, leg = self._llmnr_channel_and_leg(
            sock, 0, name, self.wire.llmnr_qtypes, self.destinations.llmnr
        )
        channels, legs = [channel], [leg]
        v6 = (
            self._optional_v6_socket(
                PROTOCOL_LLMNR,
                port=0,
                reuse_port=False,
                hops=self.wire.llmnr_multicast_ttl,
                join=None,
            )
            if self.wire.llmnr_qtypes_v6
            else None
        )
        if v6 is not None:
            # A separate transaction per family, in either order, one of them
            # sometimes a grid step late, as resolved runs them.
            channel6, leg6 = self._llmnr_channel_and_leg(
                v6,
                1,
                name,
                self.wire.llmnr_qtypes_v6,
                self._v6_destination(self.destinations.llmnr_v6),
            )
            channel6.report = False
            channels.append(channel6)
            legs.append(leg6)
            if secrets.randbelow(2):
                legs.reverse()
            legs[1].delay = weighted_choice(self.wire.llmnr_family_skew)
        return await self._exchange(channels, legs)

    async def _probe_nbns(self, name: str) -> list[NameAnswer]:
        destination = self.destinations.nbns
        if destination is None:
            return []
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind((self.interface_ip or "", 0))
        except OSError:
            sock.close()
            raise
        txid = secrets.randbelow(0x10000)
        packet = build_nbns_query(
            name, txid, suffix=self.wire.nbns_suffix, flags=self.wire.nbns_flags
        )

        def parse(data: bytes, source: str) -> list[NameAnswer]:
            return parse_nbns_answers(data, source, name, txid, self.wire.nbns_suffix)

        answered = asyncio.Event()
        leg = _Leg(self.wire.nbns_retransmit.draw(), [(0, [packet], destination)], answered)
        return await self._exchange([_Channel(sock, parse, answered)], [leg])


def subnet_broadcast(subnet: str) -> str | None:
    """The directed broadcast address of an IPv4 LAN, if it has one."""
    try:
        network = ipaddress.IPv4Network(subnet, strict=False)
    except (ValueError, TypeError):
        return None
    if network.prefixlen >= 31:
        return None
    return str(network.broadcast_address)


# -- Linux host resolver detection ---------------------------------------------


def _own_socket_inodes(proc_root: Path) -> set[str]:
    inodes: set[str] = set()
    fd_dir = proc_root / "self" / "fd"
    try:
        entries = list(fd_dir.iterdir())
    except OSError:
        return inodes
    for entry in entries:
        try:
            target = os.readlink(entry)
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            inodes.add(target[8:-1])
    return inodes


def linux_resolver_protocols(
    proc_root: Path = Path("/proc"), *, tables: tuple[str, ...] = ("udp", "udp6")
) -> frozenset[str]:
    """Protocols this Linux host's own resolver speaks, judged by its listeners.

    systemd-resolved listens on the LLMNR port when LLMNR is on; Avahi or
    resolved listen on the mDNS port when mDNS is on. Sockets this process
    owns (its own mDNS advertisement) do not count. ``tables=("udp6",)`` asks
    which of them the resolver also speaks over IPv6.
    """
    own = _own_socket_inodes(proc_root)
    ports: set[int] = set()
    for table in tables:
        try:
            lines = (proc_root / "net" / table).read_text("ascii").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 10:
                continue
            _addr, _, port_hex = fields[1].rpartition(":")
            try:
                port = int(port_hex, 16)
            except ValueError:
                continue
            if fields[9] in own:
                continue
            ports.add(port)
    protocols: set[str] = set()
    if LLMNR_PORT in ports:
        protocols.add(PROTOCOL_LLMNR)
    if MDNS_PORT in ports:
        protocols.add(PROTOCOL_MDNS)
    return frozenset(protocols)


_SIOCGIFADDR = 0x8915
_IPV6_SCOPE_LINK = 0x20
_IFA_F_DADFAILED = 0x08
_IFA_F_TENTATIVE = 0x40


def _linux_interface_index(interface_ip: str) -> int | None:
    """The index of the interface whose primary IPv4 address is ``interface_ip``."""
    import fcntl

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for index, name in socket.if_nameindex():
            request = struct.pack("256s", name.encode("ascii", "replace")[:15])
            try:
                reply = fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, request)
            except OSError:
                continue
            if socket.inet_ntoa(reply[20:24]) == interface_ip:
                return index
    return None


def linux_ipv6_scope_id(
    interface_ip: str | None,
    proc_root: Path = Path("/proc"),
    *,
    interface_index: Callable[[str], int | None] | None = None,
) -> int | None:
    """The interface to send IPv6 lookups on, if the sensor's interface can.

    That is the interface holding ``interface_ip``, and only if it has a
    usable IPv6 link-local address: without one, the host's own resolver
    sends nothing over IPv6 there either.
    """
    if not interface_ip:
        return None
    index = (interface_index or _linux_interface_index)(interface_ip)
    if index is None:
        return None
    try:
        lines = (proc_root / "net" / "if_inet6").read_text("ascii").splitlines()
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        if len(fields) < 6:
            continue
        try:
            ifindex, scope, flags = int(fields[1], 16), int(fields[3], 16), int(fields[4], 16)
        except ValueError:
            continue
        if (
            ifindex == index
            and scope == _IPV6_SCOPE_LINK
            and not flags & (_IFA_F_TENTATIVE | _IFA_F_DADFAILED)
        ):
            return index
    return None


def linux_local_transport(
    interface_ip: str | None, proc_root: Path = Path("/proc")
) -> LocalNameProbeTransport:
    """A transport that sends what this Linux host's resolver would send.

    Read on every lookup, so the host enabling or disabling IPv6, Avahi, or
    LLMNR takes effect without a restart.
    """
    return LocalNameProbeTransport(
        wire=LINUX_WIRE,
        interface_ip=interface_ip,
        ipv6_scope_id=linux_ipv6_scope_id(interface_ip, proc_root),
        ipv6_protocols=linux_resolver_protocols(proc_root, tables=("udp6",)),
    )
