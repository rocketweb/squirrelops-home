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
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

PROTOCOL_MDNS = "mdns"
PROTOCOL_LLMNR = "llmnr"
PROTOCOL_NBNS = "nbns"
ALL_PROTOCOLS = frozenset({PROTOCOL_MDNS, PROTOCOL_LLMNR, PROTOCOL_NBNS})

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
LLMNR_GROUP = "224.0.0.252"
LLMNR_PORT = 5355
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
        if not self.choices:
            return ()
        pick = secrets.randbelow(sum(weight for weight, _ in self.choices))
        for weight, offsets in self.choices:
            if pick < weight:
                return offsets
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
    """

    mdns_qtypes: tuple[int, ...]
    mdns_from_responder_port: bool
    mdns_retransmit: RetransmitSchedule
    llmnr_qtypes: tuple[int, ...]
    llmnr_multicast_ttl: int
    llmnr_retransmit: RetransmitSchedule
    nbns_suffix: int
    nbns_flags: int
    nbns_retransmit: RetransmitSchedule
    window_seconds: float
    # True where a real lookup uses one protocol: a name is either looked up
    # bare (LLMNR) or as NAME.local (mDNS), never both at once.
    one_protocol_per_lookup: bool

    def __post_init__(self) -> None:
        for schedule in (self.mdns_retransmit, self.llmnr_retransmit, self.nbns_retransmit):
            if schedule.longest >= self.window_seconds:
                raise ValueError("every send must fall inside the listen window")


# Values below follow the platform resolvers as documented and observed; the
# differential capture review (spec checklist item 5) is the authority and
# may change any of them. They are protocol behaviour, not identity.
MACOS_WIRE = WireProfile(
    mdns_qtypes=(QTYPE_A, QTYPE_AAAA),
    mdns_from_responder_port=True,
    mdns_retransmit=fixed_schedule(0.0, 1.0, 3.0),
    llmnr_qtypes=(),
    llmnr_multicast_ttl=1,
    llmnr_retransmit=fixed_schedule(),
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
LINUX_WIRE = WireProfile(
    mdns_qtypes=(QTYPE_A,),
    mdns_from_responder_port=True,
    mdns_retransmit=fixed_schedule(0.0, 1.0, 3.0),
    llmnr_qtypes=(QTYPE_A,),
    llmnr_multicast_ttl=255,
    llmnr_retransmit=RetransmitSchedule(((9, (0.0, 1.25, 2.5)), (1, (0.0, 1.0, 2.25)))),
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
    mdns_listen_port: int = MDNS_PORT
    join_groups: bool = True


class _Collector(asyncio.DatagramProtocol):
    def __init__(self, parse, answered: asyncio.Event) -> None:
        self._parse = parse
        self._answered = answered
        self.answers: list[NameAnswer] = []
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:  # type: ignore[override]
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
        if len(data) > _MAX_DATAGRAM or len(self.answers) >= _MAX_RECORDS:
            return
        found = self._parse(data, addr[0])
        if found:
            self.answers.extend(found)
            self._answered.set()

    def error_received(self, exc: Exception) -> None:
        logger.debug("Name lookup socket error: %s", type(exc).__name__)


@dataclass
class LocalNameProbeTransport:
    """Send lookups from this network namespace and collect positive answers."""

    wire: WireProfile
    destinations: Destinations = field(default_factory=Destinations)
    interface_ip: str | None = None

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

    async def _exchange(
        self,
        sock: socket.socket,
        parse,
        sends: list[tuple[float, list[bytes]]],
        destination: tuple[str, int],
    ) -> list[NameAnswer]:
        loop = asyncio.get_running_loop()
        answered = asyncio.Event()
        sock.setblocking(False)
        transport, collector = await loop.create_datagram_endpoint(
            lambda: _Collector(parse, answered), sock=sock
        )
        try:
            started = loop.time()
            for offset, packets in sends:
                delay = started + offset - loop.time()
                if delay > 0:
                    try:
                        await asyncio.wait_for(answered.wait(), timeout=delay)
                    except TimeoutError:
                        pass
                if answered.is_set():
                    break
                for packet in packets:
                    transport.sendto(packet, destination)
            remaining = started + self.wire.window_seconds - loop.time()
            if remaining > 0:
                await asyncio.sleep(remaining)
            return list(collector.answers)
        finally:
            transport.close()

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
        packet = build_mdns_query(name, self.wire.mdns_qtypes)
        sends = [(offset, [packet]) for offset in self.wire.mdns_retransmit.draw()]
        return await self._exchange(
            sock,
            lambda data, source: parse_mdns_answers(data, source, name),
            sends,
            self.destinations.mdns,
        )

    async def _probe_llmnr(self, name: str) -> list[NameAnswer]:
        sock = self._multicast_socket(port=0, reuse_port=False, ttl=self.wire.llmnr_multicast_ttl)
        txids = [secrets.randbelow(0x10000) for _ in self.wire.llmnr_qtypes]
        packets = [
            build_llmnr_query(name, qtype, txid)
            for qtype, txid in zip(self.wire.llmnr_qtypes, txids, strict=True)
        ]
        # One query per question type, each with its own ID, sent together;
        # a retransmission repeats them with the same IDs.
        sends = [(offset, packets) for offset in self.wire.llmnr_retransmit.draw()]
        return await self._exchange(
            sock,
            lambda data, source: parse_llmnr_answers(data, source, name, txids),
            sends,
            self.destinations.llmnr,
        )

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
        sends = [(offset, [packet]) for offset in self.wire.nbns_retransmit.draw()]
        return await self._exchange(
            sock,
            lambda data, source: parse_nbns_answers(
                data, source, name, txid, self.wire.nbns_suffix
            ),
            sends,
            destination,
        )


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


def linux_resolver_protocols(proc_root: Path = Path("/proc")) -> frozenset[str]:
    """Protocols this Linux host's own resolver speaks, judged by its listeners.

    systemd-resolved listens on the LLMNR port when LLMNR is on; Avahi or
    resolved listen on the mDNS port when mDNS is on. Sockets this process
    owns (its own mDNS advertisement) do not count.
    """
    own = _own_socket_inodes(proc_root)
    ports: set[int] = set()
    for table in ("udp", "udp6"):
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
