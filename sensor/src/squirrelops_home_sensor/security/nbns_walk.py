"""The addresses a macOS NetBIOS broadcast lookup is sent from, in order.

``smbutil`` and ``mount_smbfs`` resolve a NetBIOS name through SMBClient's
``nbns_rq_run``, which works through a list of the host's IPv4 addresses one
at a time: a socket bound to the address, its sends to that address's
directed broadcast, then the next address. ``nb_enum_if`` builds the list once
per process from ``SIOCGIFCONF``, and this module builds it the same way:

- one candidate per IPv4 record the kernel returns, in its order;
- skipped unless the interface is up and broadcast-capable, so loopback (where
  the helper keeps decoy addresses) and point-to-point tunnels never appear;
- the address and netmask are then read by interface name (``SIOCGIFADDR``,
  ``SIOCGIFNETMASK``), which returns the interface's first address, so a
  second address on one interface repeats the first instead of adding its own;
- each candidate goes to the head of the list, so the list runs in reverse.

Read-only: one UDP socket for the ioctls, nothing sent.
"""

from __future__ import annotations

import ctypes
import fcntl
import ipaddress
import logging
import socket
import struct
import sys
from collections.abc import Callable, Iterator

from squirrelops_home_sensor.security.name_wire import NbnsWalkEntry

logger = logging.getLogger(__name__)

# From <sys/sockio.h> and <net/if.h> on 64-bit macOS: struct ifconf is 12
# bytes (packed to 4), struct ifreq 32.
SIOCGIFCONF = 0xC00C6924
SIOCGIFFLAGS = 0xC0206911
SIOCGIFADDR = 0xC0206921
SIOCGIFNETMASK = 0xC0206925
IFF_UP = 0x1
IFF_BROADCAST = 0x2
_IFNAMSIZ = 16
_IFREQ_SIZE = 32
_AF_INET = 2
# nb_enum_if's own limit on records read.
_MAX_RECORDS = 100


def parse_ifconf(raw: bytes) -> Iterator[tuple[str, int]]:
    """(interface name, address family) for each record of a SIOCGIFCONF buffer.

    Records vary in length (``_SIZEOF_ADDR_IFREQ``): the name, then a sockaddr
    whose first byte is its length, never shorter than an ifreq.
    """
    offset = 0
    while offset + _IFNAMSIZ + 2 <= len(raw):
        name = raw[offset : offset + _IFNAMSIZ].split(b"\0", 1)[0].decode("ascii", "replace")
        sa_len, family = raw[offset + _IFNAMSIZ], raw[offset + _IFNAMSIZ + 1]
        yield name, family
        offset += max(_IFREQ_SIZE, _IFNAMSIZ + sa_len)


def build_walk(
    records: list[tuple[str, int]],
    flags: Callable[[str], int | None],
    address: Callable[[str], tuple[str, str] | None],
) -> list[NbnsWalkEntry]:
    """``nb_enum_if``'s list, in walk order, from SIOCGIFCONF records and per-name reads."""
    built: list[NbnsWalkEntry] = []
    for name, family in records:
        if family != _AF_INET:
            continue
        value = flags(name)
        if value is None or not value & IFF_UP or not value & IFF_BROADCAST:
            continue
        found = address(name)
        if found is None:
            continue
        addr, mask = found
        network = ipaddress.IPv4Network(f"{addr}/{mask}", strict=False)
        built.insert(
            0,
            NbnsWalkEntry(
                interface=name,
                address=addr,
                netmask=mask,
                destination=str(network.broadcast_address),
            ),
        )
    return built


def _ifreq(name: str) -> bytes:
    return name.encode("ascii")[:_IFNAMSIZ].ljust(_IFREQ_SIZE, b"\0")


def _records(sock: socket.socket) -> list[tuple[str, int]]:
    buf = ctypes.create_string_buffer(_MAX_RECORDS * _IFREQ_SIZE)
    request = struct.pack("=iQ", len(buf), ctypes.addressof(buf))
    length, _ = struct.unpack("=iQ", fcntl.ioctl(sock.fileno(), SIOCGIFCONF, request))
    return list(parse_ifconf(buf.raw[:length]))


def _flags(sock: socket.socket, name: str) -> int | None:
    try:
        reply = fcntl.ioctl(sock.fileno(), SIOCGIFFLAGS, _ifreq(name))
    except OSError:
        return None
    return int(struct.unpack_from("=H", reply, _IFNAMSIZ)[0])


def _address(sock: socket.socket, name: str) -> tuple[str, str] | None:
    try:
        reply = fcntl.ioctl(sock.fileno(), SIOCGIFADDR, _ifreq(name))
        if reply[_IFNAMSIZ + 1] != _AF_INET:
            return None
        addr = socket.inet_ntoa(reply[_IFNAMSIZ + 4 : _IFNAMSIZ + 8])
        # The netmask comes back without its family set: read its address bytes.
        mask_reply = fcntl.ioctl(sock.fileno(), SIOCGIFNETMASK, _ifreq(name))
        mask = socket.inet_ntoa(mask_reply[_IFNAMSIZ + 4 : _IFNAMSIZ + 8])
    except OSError:
        return None
    return addr, mask


def macos_nbns_walk() -> list[NbnsWalkEntry] | None:
    """This host's walk now, or None where it cannot be read (not macOS, or an ioctl failed)."""
    if sys.platform != "darwin":
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            records = _records(sock)
            return build_walk(records, lambda n: _flags(sock, n), lambda n: _address(sock, n))
    except OSError as exc:
        logger.debug("NetBIOS interface walk unreadable: %s", type(exc).__name__)
        return None
