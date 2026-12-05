"""Passive listener for lookups of honey names.

A honey name is a ``.local`` host that exists only inside one planted bait
file. A lookup for it goes out by mDNS to 224.0.0.251:5353, so every host on
the segment receives it, the sensor included, with no privileges and no
position in the path. This module joins that group, reads the question
section of each query, and reports the ones that ask for a honey name.

It never sends. Joining a group makes the kernel announce membership, which
for the mDNS group is what every Mac and most Linux hosts already do.

On a containerised Linux sensor the container is not on the host network, so
the host-network sidecar runs the same receiver and the sensor polls it.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
import time
from collections import deque
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from squirrelops_home_sensor.decoys.honey_names import (
    first_label,
    honey_name_rows,
    is_honey_name,
    normalise,
    vouched_labels,
)
from squirrelops_home_sensor.events.attribution import HardwareLookup, source_hardware
from squirrelops_home_sensor.security.name_wire import (
    MDNS_GROUP,
    MDNS_PORT,
    WireFormatError,
    _header,
    _read_name,
)

logger = logging.getLogger(__name__)

PROTOCOL_MDNS = "mdns"
EVENT_TYPE = "decoy.bait_followed"

MAX_DATAGRAM = 9000
MAX_QUESTIONS = 16
MAX_WATCHED_NAMES = 256
MAX_BUFFERED_QUERIES = 256
DEFAULT_REFRESH_SECONDS = 60.0
DEFAULT_POLL_SECONDS = 5.0
# A resolver asks several times per lookup (retries, A and AAAA). One lookup
# from one device is one event.
DEFAULT_REPEAT_WINDOW_SECONDS = 30.0
# Source and name pairs remembered for the repeat window. Past this the oldest
# is forgotten, so a flood of distinct pairs costs bounded memory and at worst
# lets a forgotten pair's repeat through as a new event.
_MAX_RECENT = 1024
# Lookups waiting to be published. One worker publishes them in order; past
# this a new lookup is dropped and counted rather than queued.
_MAX_QUEUED_PUBLISHES = 256
_QR_BIT = 0x8000
_OPCODE_MASK = 0x7800


@dataclass(frozen=True)
class NameQuery:
    """One question for a watched name, as received."""

    name: str
    source_ip: str
    protocol: str
    observed_at: str


def parse_mdns_query_names(data: bytes) -> list[str]:
    """The question names of a standard mDNS query.

    Responses, non-query opcodes, and probes (a host claiming a name for
    itself, which carries its proposed records in the authority section) yield
    nothing, as does anything malformed or oversized.
    """
    if len(data) > MAX_DATAGRAM:
        return []
    try:
        _txid, flags, questions, _answers, authority, _additional = _header(data)
    except WireFormatError:
        return []
    if flags & _QR_BIT or flags & _OPCODE_MASK or authority:
        return []
    names: list[str] = []
    offset = 12
    for _ in range(min(questions, MAX_QUESTIONS)):
        try:
            raw, offset = _read_name(data, offset)
        except WireFormatError:
            return names
        if offset + 4 > len(data):
            return names
        offset += 4
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            continue
        if text:
            names.append(normalise(text))
    return names


def open_mdns_listen_socket(interface_ip: str) -> socket.socket:
    """A non-blocking UDP socket on the mDNS port that has joined the group.

    Address reuse lets it share the port with the system responder and with
    the sensor's own zeroconf advertisement. It binds the group address, not
    the wildcard, so only datagrams sent to the group reach it: a unicast
    datagram on a shared port goes to one socket only, and a wildcard bind
    could take the system responder's unicast replies from it.
    """
    # macOS delivers nothing to a membership joined on the wildcard address,
    # and the default or multicast route can belong to a VPN tunnel, so the
    # group is joined on the sensor's own LAN address.
    interface = str(ipaddress.IPv4Address(interface_ip))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        sock.bind((MDNS_GROUP, MDNS_PORT))
        membership = socket.inet_aton(MDNS_GROUP) + socket.inet_aton(interface)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
        sock.setblocking(False)
    except Exception:
        sock.close()
        raise
    return sock


class QueryCollector:
    """Matches received queries against the watch list and keeps them in order.

    Used directly by the sidecar, which buffers matches for the sensor to poll,
    and by the in-process listener through a callback.
    """

    def __init__(
        self,
        *,
        own_addresses: Callable[[], Iterable[str]] = lambda: (),
        allowed_network: ipaddress.IPv4Network | None = None,
        on_query: Callable[[NameQuery], None] | None = None,
    ) -> None:
        self._names: frozenset[str] = frozenset()
        self._own_addresses = own_addresses
        self._allowed_network = allowed_network
        self._on_query = on_query
        self._buffer: deque[tuple[int, NameQuery]] = deque(maxlen=MAX_BUFFERED_QUERIES)
        self._seq = 0

    @property
    def names(self) -> frozenset[str]:
        return self._names

    def set_names(self, names: Iterable[str]) -> None:
        watched = {normalise(name) for name in names if is_honey_name(name)}
        if len(watched) > MAX_WATCHED_NAMES:
            raise ValueError("too many honey names to watch")
        self._names = frozenset(watched)

    def receive(self, data: bytes, source_ip: str) -> None:
        if not self._names:
            return
        try:
            source = ipaddress.ip_address(source_ip)
        except ValueError:
            return
        if (
            not isinstance(source, ipaddress.IPv4Address)
            or source.is_loopback
            or source.is_unspecified
            or source.is_multicast
        ):
            return
        if self._allowed_network is not None and source not in self._allowed_network:
            return
        matched = [name for name in parse_mdns_query_names(data) if name in self._names]
        if not matched or source_ip in set(self._own_addresses()):
            return
        observed_at = _now()
        for name in dict.fromkeys(matched):
            query = NameQuery(name, source_ip, PROTOCOL_MDNS, observed_at)
            self._seq += 1
            self._buffer.append((self._seq, query))
            if self._on_query is not None:
                self._on_query(query)

    def since(self, cursor: int) -> tuple[list[NameQuery], int]:
        """Matches after ``cursor``, oldest first, and the cursor to use next."""
        found = [query for seq, query in self._buffer if seq > cursor]
        return found, self._seq


class _Receiver(asyncio.DatagramProtocol):
    def __init__(self, collector: QueryCollector) -> None:
        self._collector = collector

    def datagram_received(self, data: bytes, addr: Any) -> None:  # type: ignore[override]
        try:
            self._collector.receive(data, str(addr[0]))
        except Exception:
            logger.exception("Failed to read an mDNS query")

    def error_received(self, exc: Exception) -> None:
        logger.debug("mDNS listener socket error: %s", type(exc).__name__)


class MdnsReceiver:
    """Owns the listening socket and feeds a collector. Never sends."""

    def __init__(
        self,
        collector: QueryCollector,
        *,
        interface_ip: str,
        socket_factory: Callable[[str], socket.socket] = open_mdns_listen_socket,
    ) -> None:
        self._collector = collector
        self._interface_ip = interface_ip
        self._socket_factory = socket_factory
        self._transport: asyncio.DatagramTransport | None = None

    @property
    def running(self) -> bool:
        return self._transport is not None

    async def start(self) -> None:
        if self._transport is not None:
            return
        sock = self._socket_factory(self._interface_ip)
        loop = asyncio.get_running_loop()
        try:
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _Receiver(self._collector), sock=sock
            )
        except Exception:
            sock.close()
            raise
        self._transport = transport

    async def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None


# -- Listener transports ----------------------------------------------------------


class NameQueryListener(Protocol):
    async def start(self, names: Iterable[str], on_query: Callable[[NameQuery], None]) -> None: ...

    async def set_names(self, names: Iterable[str]) -> None: ...

    async def stop(self) -> None: ...


class LocalNameQueryListener:
    """macOS, or Linux on the host network: receive in this process."""

    def __init__(
        self,
        *,
        interface_ip: str,
        socket_factory: Callable[[str], socket.socket] = open_mdns_listen_socket,
    ) -> None:
        self._interface_ip = interface_ip
        self._socket_factory = socket_factory
        self._collector: QueryCollector | None = None
        self._receiver: MdnsReceiver | None = None

    async def start(self, names: Iterable[str], on_query: Callable[[NameQuery], None]) -> None:
        self._collector = QueryCollector(on_query=on_query)
        self._collector.set_names(names)
        self._receiver = MdnsReceiver(
            self._collector,
            interface_ip=self._interface_ip,
            socket_factory=self._socket_factory,
        )
        await self._receiver.start()

    async def set_names(self, names: Iterable[str]) -> None:
        if self._collector is not None:
            self._collector.set_names(names)

    async def stop(self) -> None:
        if self._receiver is not None:
            await self._receiver.stop()
            self._receiver = None


class SidecarNameQueryListener:
    """A containerised Linux sensor: the host-network sidecar receives, we poll.

    The sidecar keeps the watch list in memory, so a sidecar restarted on its
    own comes back watching nothing. Each poll names the sidecar's listener;
    when it is not the one this sensor installed, the watch list goes back in
    and reading continues from the new listener's cursor, which is 0 for a
    listener just created.
    """

    def __init__(self, client: Any, *, poll_seconds: float = DEFAULT_POLL_SECONDS) -> None:
        self._client = client
        self._poll_seconds = poll_seconds
        self._names: list[str] = []
        self._listener: str | None = None
        self._cursor = 0
        self._task: asyncio.Task[None] | None = None
        self._on_query: Callable[[NameQuery], None] | None = None

    async def start(self, names: Iterable[str], on_query: Callable[[NameQuery], None]) -> None:
        self._on_query = on_query
        self._names = sorted(set(names))
        await self._install()
        self._task = asyncio.create_task(self._poll(), name="honey-name-sidecar-poll")

    async def set_names(self, names: Iterable[str]) -> None:
        self._names = sorted(set(names))
        await self._install()

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        try:
            await self._client.stop_name_listener()
        except Exception:
            logger.debug("Sidecar name listener did not stop cleanly", exc_info=True)

    async def _install(self) -> None:
        listener, cursor = await self._client.start_name_listener(self._names)
        if listener != self._listener:
            # Another listener's cursor counts its own lookups, so this one's is
            # meaningless there. A sidecar that outlived a sensor restart keeps
            # its listener, and the lookups before ``cursor`` were the previous
            # sensor process's to read.
            self._listener = listener
            self._cursor = cursor

    async def _poll(self) -> None:
        while True:
            await asyncio.sleep(self._poll_seconds)
            try:
                await self._read()
            except Exception:
                logger.warning("Could not read honey-name lookups from the sidecar", exc_info=True)

    async def _read(self) -> None:
        asked = (self._listener, self._cursor)
        queries, cursor, listener = await self._client.get_name_queries(asked[1])
        if (self._listener, self._cursor) != asked:
            # The watch list was reinstalled meanwhile; the answer is for the old cursor.
            return
        if listener != self._listener:
            logger.warning(
                "The network helper has lost the honey-name watch list, as after a restart; "
                "reinstalling it"
            )
            await self._install()
            return
        if cursor < self._cursor:
            raise ValueError("the sidecar's honey-name cursor went backwards")
        self._cursor = cursor
        for query in queries:
            if self._on_query is not None:
                self._on_query(query)


def create_name_query_listener(*, sensor_ip: str) -> NameQueryListener:
    helper_socket = os.environ.get("SQUIRRELOPS_NETWORK_HELPER_SOCKET", "")
    if helper_socket:
        from squirrelops_home_sensor.privileged.linux_sidecar import LinuxNetworkHelperClient

        return SidecarNameQueryListener(LinuxNetworkHelperClient(helper_socket))
    return LocalNameQueryListener(interface_ip=sensor_ip)


# -- Monitor ----------------------------------------------------------------------


class EventBus(Protocol):
    async def publish(
        self, event_type: str, payload: dict[str, Any], source_id: str | None = None
    ) -> int: ...


class HoneyNameMonitor:
    """Watches for lookups of this install's honey names and publishes each one.

    The watch list is read from ``planted_credentials`` at start and refreshed
    on a timer, so a newly planted decoy is covered without a restart. Lookups
    from the sensor's own addresses never count. Repeats of one lookup within
    a short window are one event.

    Each lookup records, as it arrives, the hardware address a recent ARP
    sweep saw at its source. Publishing can wait behind other work, and a
    sweep in between may give the address to another device.

    Work is bounded: the repeat memory forgets its oldest entries past
    ``_MAX_RECENT``, and one worker publishes from a queue of at most
    ``_MAX_QUEUED_PUBLISHES`` lookups. A lookup that finds the queue full is
    dropped, counted in ``dropped``, and logged.
    """

    def __init__(
        self,
        *,
        db: Any,
        event_bus: EventBus,
        listener: NameQueryListener,
        self_addresses: Callable[[], Iterable[str]],
        hardware_sighting: HardwareLookup,
        refresh_seconds: float = DEFAULT_REFRESH_SECONDS,
        repeat_window_seconds: float = DEFAULT_REPEAT_WINDOW_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._db = db
        self._bus = event_bus
        self._listener = listener
        self._self_addresses = self_addresses
        self._hardware_sighting = hardware_sighting
        self._refresh_seconds = refresh_seconds
        self._repeat_window = repeat_window_seconds
        self._clock = clock
        self._entries: dict[str, dict[str, Any]] = {}
        # Oldest first: an entry is only ever added at the end, with the
        # clock's current reading.
        self._recent: dict[tuple[str, str], float] = {}
        self._yielded: set[int] = set()
        self._queue: asyncio.Queue[
            tuple[NameQuery, dict[str, Any], dict[str, Any] | None]
        ] = asyncio.Queue(
            maxsize=_MAX_QUEUED_PUBLISHES
        )
        self._publisher: asyncio.Task[None] | None = None
        self._unlogged_drops = 0
        # Lookups dropped because the publishing queue was full.
        self.dropped = 0
        self._refresh_task: asyncio.Task[None] | None = None
        self._started = False

    async def start(self) -> None:
        if self._started:
            return
        try:
            await self._load()
        except Exception:
            # Never take the sensor down over the watch list; the refresh
            # loop tries again.
            logger.exception("Could not read honey names; retrying on the next refresh")
            self._entries = {}
        self._publisher = asyncio.create_task(self._publish_loop(), name="honey-name-publish")
        try:
            await self._listener.start(list(self._entries), self._on_query)
        except Exception:
            logger.exception("Honey-name listener did not start; lookups will not be seen")
            await self._stop_publisher()
            return
        self._started = True
        self._refresh_task = asyncio.create_task(self._refresh_loop(), name="honey-name-refresh")
        logger.info("Watching for lookups of %d honey names", len(self._entries))

    async def stop(self) -> None:
        if self._refresh_task is not None:
            self._refresh_task.cancel()
            try:
                await self._refresh_task
            except asyncio.CancelledError:
                pass
            self._refresh_task = None
        if self._started:
            await self._listener.stop()
            self._started = False
        await self._stop_publisher()

    async def _stop_publisher(self) -> None:
        """Publish what is queued, then end the worker."""
        if self._publisher is None:
            return
        if not self._publisher.done():
            await self._queue.join()
        self._publisher.cancel()
        try:
            await self._publisher
        except asyncio.CancelledError:
            pass
        self._publisher = None

    async def refresh(self) -> None:
        before = set(self._entries)
        await self._load()
        if set(self._entries) != before:
            await self._listener.set_names(list(self._entries))

    async def _load(self) -> None:
        # A name an approved device now uses is the LAN's, not bait: its
        # lookups are ordinary. The decoy moves to a new name on next start.
        vouched = await vouched_labels(self._db)
        entries: dict[str, dict[str, Any]] = {}
        for row in await honey_name_rows(self._db):
            if first_label(row["name"]) not in vouched:
                entries[row["name"]] = row
            elif row["credential_id"] not in self._yielded:
                self._yielded.add(row["credential_id"])
                logger.warning(
                    "Stopped watching the honey name on planted credential %d: an approved "
                    "device now uses it, so its decoy draws a new one on next start",
                    row["credential_id"],
                )
        self._entries = entries

    async def _refresh_loop(self) -> None:
        while True:
            await asyncio.sleep(self._refresh_seconds)
            try:
                await self.refresh()
            except Exception:
                logger.warning("Could not refresh the honey-name watch list", exc_info=True)

    def _on_query(self, query: NameQuery) -> None:
        entry = self._entries.get(query.name)
        if entry is None:
            return
        if query.source_ip in {str(address) for address in self._self_addresses()}:
            return
        now = self._clock()
        key = (query.source_ip, query.name)
        last = self._recent.get(key)
        if last is not None and now - last < self._repeat_window:
            return
        hardware = source_hardware(self._hardware_sighting, query.source_ip)
        try:
            self._queue.put_nowait((query, entry, hardware))
        except asyncio.QueueFull:
            # Not remembered, so a repeat after the backlog clears is published.
            self.dropped += 1
            self._unlogged_drops += 1
            if self._unlogged_drops == 1:
                logger.warning(
                    "Honey-name lookups are arriving faster than they can be recorded; "
                    "dropping new ones until the backlog clears"
                )
            return
        self._remember(key, now)

    def _remember(self, key: tuple[str, str], now: float) -> None:
        self._recent.pop(key, None)
        self._recent[key] = now
        cutoff = now - self._repeat_window
        while self._recent:
            oldest = next(iter(self._recent))
            if self._recent[oldest] >= cutoff and len(self._recent) <= _MAX_RECENT:
                break
            del self._recent[oldest]

    async def _publish_loop(self) -> None:
        while True:
            query, entry, hardware = await self._queue.get()
            try:
                await self._publish(query, entry, hardware)
            finally:
                self._queue.task_done()
            if self._unlogged_drops and self._queue.empty():
                logger.warning(
                    "Dropped %d honey-name lookups while the backlog cleared (%d since start)",
                    self._unlogged_drops,
                    self.dropped,
                )
                self._unlogged_drops = 0

    async def _publish(
        self, query: NameQuery, entry: dict[str, Any], hardware: dict[str, Any] | None
    ) -> None:
        payload: dict[str, Any] = {
            "source_ip": query.source_ip,
            "source_mac": hardware["mac"] if hardware is not None else None,
            "honey_name": query.name,
            "credential_id": entry["credential_id"],
            "planted_location": entry["planted_location"],
            "decoy_id": entry["decoy_id"],
            "decoy_name": entry["decoy_name"],
            "protocol": query.protocol,
            "timestamp": query.observed_at,
        }
        if hardware is not None:
            payload["source_hardware"] = hardware
        try:
            await self._bus.publish(EVENT_TYPE, payload, source_id=query.source_ip)
        except Exception:
            logger.exception("Failed to publish a honey-name lookup")


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
