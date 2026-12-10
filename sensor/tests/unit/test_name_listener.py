"""The passive honey-name listener: parser fixtures, matching, and no sends.

Addresses are documentation addresses (RFC 5737).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
from typing import Any

import pytest

from squirrelops_home_sensor.decoys.name_listener import (
    EVENT_TYPE,
    MAX_DATAGRAM,
    HoneyNameMonitor,
    LocalNameQueryListener,
    MdnsReceiver,
    NameQuery,
    NameQueryBatch,
    QueryCollector,
    SidecarNameQueryListener,
    open_mdns_listen_socket,
    parse_mdns_query_names,
    watch_digest,
)
from squirrelops_home_sensor.events.attribution import HardwareSighting
from squirrelops_home_sensor.security.name_wire import encode_dns_name

PEER = "192.0.2.40"
OTHER_PEER = "192.0.2.41"
SENSOR = "192.0.2.10"
LAN = ipaddress.IPv4Network("192.0.2.0/24")
HONEY = "pg-01.local"


def query(*names: str, flags: int = 0, authority: int = 0, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0, flags, len(names), 0, authority, 0)
    body = b"".join(
        encode_dns_name(name.split(".")) + struct.pack("!HH", qtype, 1) for name in names
    )
    return header + body


class TestParser:
    def test_reads_one_question(self) -> None:
        assert parse_mdns_query_names(query("pg-01.local")) == ["pg-01.local"]

    def test_reads_several_questions_and_folds_case(self) -> None:
        assert parse_mdns_query_names(query("PG-01.local", "printer.local")) == [
            "pg-01.local",
            "printer.local",
        ]

    def test_follows_compression_pointers(self) -> None:
        first = encode_dns_name(["pg-01", "local"])
        # Second question: "db" + pointer to "local" inside the first name.
        local_offset = 12 + 1 + len("pg-01")
        second = b"\x02db" + struct.pack("!H", 0xC000 | local_offset)
        packet = (
            struct.pack("!HHHHHH", 0, 0, 2, 0, 0, 0)
            + first
            + struct.pack("!HH", 1, 1)
            + second
            + struct.pack("!HH", 28, 1)
        )
        assert parse_mdns_query_names(packet) == ["pg-01.local", "db.local"]

    def test_ignores_responses(self) -> None:
        assert parse_mdns_query_names(query("pg-01.local", flags=0x8400)) == []

    def test_ignores_non_query_opcodes(self) -> None:
        assert parse_mdns_query_names(query("pg-01.local", flags=0x2800)) == []

    def test_ignores_probes_for_a_name(self) -> None:
        assert parse_mdns_query_names(query("pg-01.local", authority=1)) == []

    @pytest.mark.parametrize(
        "packet",
        [
            b"",
            b"\x00" * 11,
            struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + b"\x05pg-0",
            struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01",
            struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + b"\x40abc\x00\x00\x01\x00\x01",
            struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + encode_dns_name(["pg-01", "local"]),
        ],
        ids=["empty", "short-header", "truncated-label", "pointer-loop", "bad-label-type",
             "no-type-and-class"],
    )
    def test_malformed_packets_yield_nothing(self, packet: bytes) -> None:
        assert parse_mdns_query_names(packet) == []

    def test_oversized_datagrams_are_dropped(self) -> None:
        packet = query("pg-01.local") + b"\x00" * MAX_DATAGRAM
        assert parse_mdns_query_names(packet) == []

    def test_question_count_is_bounded(self) -> None:
        packet = query(*(f"host{index}.local" for index in range(40)))
        assert len(parse_mdns_query_names(packet)) == 16


class TestCollector:
    def collector(self, seen: list[NameQuery]) -> QueryCollector:
        collector = QueryCollector(
            own_addresses=lambda: {SENSOR},
            allowed_network=LAN,
            on_query=seen.append,
        )
        collector.set_names([HONEY, "0123456789abcdef0123456789abcdef.canary.local"])
        return collector

    def test_matches_a_watched_name(self) -> None:
        seen: list[NameQuery] = []
        self.collector(seen).receive(query("PG-01.local", "printer.local"), PEER)
        assert [(item.name, item.source_ip, item.protocol) for item in seen] == [
            (HONEY, PEER, "mdns")
        ]

    def test_retired_form_is_never_watched(self) -> None:
        seen: list[NameQuery] = []
        collector = self.collector(seen)
        assert collector.names == frozenset({HONEY})
        collector.receive(query("0123456789abcdef0123456789abcdef.canary.local"), PEER)
        assert seen == []

    @pytest.mark.parametrize("source", [SENSOR, "127.0.0.1", "0.0.0.0", "198.51.100.7", "2001:db8::1"])
    def test_ignores_own_local_and_foreign_sources(self, source: str) -> None:
        seen: list[NameQuery] = []
        self.collector(seen).receive(query(HONEY), source)
        assert seen == []

    def test_other_bait_names_do_not_match(self) -> None:
        seen: list[NameQuery] = []
        self.collector(seen).receive(query("db-prod-01.internal", "postgres.local"), PEER)
        assert seen == []

    def test_buffer_hands_out_each_match_once_by_cursor(self) -> None:
        collector = self.collector([])
        collector.receive(query(HONEY), PEER)
        first, cursor, dropped = collector.since(0)
        assert [item.source_ip for item in first] == [PEER]
        assert dropped == 0
        collector.receive(query(HONEY), OTHER_PEER)
        second, cursor, _dropped = collector.since(cursor)
        assert [item.source_ip for item in second] == [OTHER_PEER]
        assert collector.since(cursor)[0] == []

    def test_watch_digest_ignores_order_case_duplicates_and_unwatched_forms(self) -> None:
        collector = QueryCollector()
        collector.set_names([HONEY, "coredb-old.local"])
        assert collector.watch == watch_digest(
            ["CoreDB-Old.local", "0123456789abcdef0123456789abcdef.canary.local", "PG-01.local.",
             HONEY]
        )
        assert collector.watch != watch_digest([HONEY])

    def test_watch_list_is_bounded(self) -> None:
        names = [f"pg-{index:02d}x.local" for index in range(300)]
        with pytest.raises(ValueError):
            QueryCollector().set_names(names)


class _RecordingSocket(socket.socket):
    """A real UDP socket that records any attempt to send."""

    sends: list[Any]

    def sendto(self, *args: Any) -> int:  # type: ignore[override]
        self.sends.append(args)
        return super().sendto(*args)

    def send(self, *args: Any) -> int:  # type: ignore[override]
        self.sends.append(args)
        return super().send(*args)


class _OptionSocket:
    """Records what the listener socket is asked to do, without a real socket."""

    def __init__(self, *_args: Any) -> None:
        self.options: list[tuple[int, int, Any]] = []
        self.bound: tuple[str, int] | None = None
        self.closed = False

    def setsockopt(self, level: int, option: int, value: Any) -> None:
        self.options.append((level, option, value))

    def bind(self, address: tuple[str, int]) -> None:
        self.bound = address

    def setblocking(self, _flag: bool) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class TestListenSocket:
    def test_binds_the_group_so_unicast_stays_with_the_system_responder(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        made: list[_OptionSocket] = []

        def factory(*args: Any) -> _OptionSocket:
            made.append(_OptionSocket(*args))
            return made[-1]

        monkeypatch.setattr("squirrelops_home_sensor.decoys.name_listener.socket.socket", factory)
        open_mdns_listen_socket("192.0.2.10")
        sock = made[0]
        assert sock.bound == ("224.0.0.251", 5353)
        membership = socket.inet_aton("224.0.0.251") + socket.inet_aton("192.0.2.10")
        assert (socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership) in sock.options
        assert (socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) in sock.options

    def test_refuses_an_interface_that_is_not_an_address(self) -> None:
        with pytest.raises(ValueError):
            open_mdns_listen_socket("en0")


class TestReceiver:
    async def test_receives_and_never_sends(self) -> None:
        listening = _RecordingSocket(socket.AF_INET, socket.SOCK_DGRAM)
        listening.sends = []
        listening.bind(("127.0.0.1", 0))
        listening.setblocking(False)
        port = listening.getsockname()[1]
        received: list[tuple[bytes, str]] = []

        class Recording(QueryCollector):
            def receive(self, data: bytes, source_ip: str) -> None:
                received.append((data, source_ip))

        receiver = MdnsReceiver(
            Recording(), interface_ip=SENSOR, socket_factory=lambda _ip: listening
        )
        await receiver.start()
        sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for _ in range(3):
                sender.sendto(query(HONEY), ("127.0.0.1", port))
            for _ in range(50):
                if len(received) == 3:
                    break
                await asyncio.sleep(0.01)
        finally:
            sender.close()
            await receiver.stop()
        assert len(received) == 3
        assert listening.sends == []


class TestLocalListener:
    def udp_socket(self, _ip: str) -> socket.socket:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        return sock

    async def test_confirms_only_the_watch_list_it_holds_while_running(self) -> None:
        listener = LocalNameQueryListener(interface_ip=SENSOR, socket_factory=self.udp_socket)
        assert listener.watching() is None
        with pytest.raises(RuntimeError):
            await listener.set_names([HONEY])
        await listener.start(["PG-01.local"], lambda _query: None)
        assert listener.watching() == {HONEY}
        await listener.set_names([HONEY, "coredb-old.local"])
        assert listener.watching() == {HONEY, "coredb-old.local"}
        await listener.stop()
        assert listener.watching() is None

    async def test_a_failed_start_leaves_nothing_running(self) -> None:
        def refuse(_ip: str) -> socket.socket:
            raise OSError("address in use")

        listener = LocalNameQueryListener(interface_ip=SENSOR, socket_factory=refuse)
        with pytest.raises(OSError):
            await listener.start([HONEY], lambda _query: None)
        assert listener.watching() is None
        with pytest.raises(RuntimeError):
            await listener.set_names([HONEY])


class _Bus:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    async def publish(
        self, event_type: str, payload: dict[str, Any], source_id: str | None = None
    ) -> int:
        self.events.append((event_type, payload))
        return len(self.events)


class _Listener:
    def __init__(self) -> None:
        self.names: list[str] = []
        self.on_query: Any = None
        self.stopped = False
        self.running = False
        self.starts = 0
        # Calls of each kind still to fail, as a helper that cannot be reached does.
        self.fail_starts = 0
        self.fail_updates = 0

    async def start(self, names: Any, on_query: Any) -> None:
        self.starts += 1
        if self.fail_starts:
            self.fail_starts -= 1
            raise OSError("listener unavailable")
        self.names = sorted(names)
        self.on_query = on_query
        self.running = True

    async def set_names(self, names: Any) -> None:
        if self.fail_updates:
            self.fail_updates -= 1
            raise OSError("helper unavailable")
        self.names = sorted(names)

    def watching(self) -> frozenset[str] | None:
        return frozenset(self.names) if self.running else None

    async def stop(self) -> None:
        self.stopped = True
        self.running = False


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def honey_rows(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    rows = [
        {
            "credential_id": 7,
            "name": HONEY,
            "planted_location": ".env",
            "decoy_id": 3,
            "decoy_name": "Dev Server",
        }
    ]

    async def fake_rows(_db: Any) -> list[dict[str, Any]]:
        return list(rows)

    monkeypatch.setattr("squirrelops_home_sensor.decoys.name_listener.honey_name_rows", fake_rows)
    return rows


@pytest.fixture(autouse=True)
def vouched(monkeypatch: pytest.MonkeyPatch) -> set[str]:
    labels: set[str] = set()

    async def fake_vouched(_db: Any) -> set[str]:
        return set(labels)

    monkeypatch.setattr(
        "squirrelops_home_sensor.decoys.name_listener.vouched_labels", fake_vouched
    )
    return labels


SEEN_AT = "2026-12-03T09:58:00.000000Z"


class TestMonitor:
    async def started(self, clock: _Clock) -> tuple[HoneyNameMonitor, _Bus, _Listener]:
        bus = _Bus()
        listener = _Listener()
        monitor = HoneyNameMonitor(
            db=None,
            event_bus=bus,
            listener=listener,
            self_addresses=lambda: {SENSOR},
            hardware_sighting=lambda ip: (
                HardwareSighting("00:00:5e:00:53:40", SEEN_AT) if ip == PEER else None
            ),
            clock=clock,
            refresh_seconds=3600,
        )
        await monitor.start()
        return monitor, bus, listener

    async def test_publishes_one_event_per_lookup(self, honey_rows: list[dict[str, Any]]) -> None:
        clock = _Clock()
        monitor, bus, listener = await self.started(clock)
        assert listener.names == [HONEY]
        for _ in range(4):  # retries and A/AAAA pairs of one lookup
            listener.on_query(NameQuery(HONEY, PEER, "mdns", "2026-12-03T10:00:00.000000Z"))
        await asyncio.sleep(0)
        await monitor.stop()
        assert len(bus.events) == 1
        event_type, payload = bus.events[0]
        assert event_type == EVENT_TYPE
        assert payload["credential_id"] == 7
        assert payload["source_mac"] == "00:00:5e:00:53:40"
        assert payload["source_hardware"] == {"mac": "00:00:5e:00:53:40", "seen_at": SEEN_AT}
        assert payload["planted_location"] == ".env"
        assert listener.stopped

    async def test_a_later_lookup_is_a_new_event(self, honey_rows: list[dict[str, Any]]) -> None:
        clock = _Clock()
        monitor, bus, listener = await self.started(clock)
        listener.on_query(NameQuery(HONEY, PEER, "mdns", "t1"))
        clock.now += 31
        listener.on_query(NameQuery(HONEY, PEER, "mdns", "t2"))
        listener.on_query(NameQuery(HONEY, OTHER_PEER, "mdns", "t3"))
        await asyncio.sleep(0)
        await monitor.stop()
        assert [payload["timestamp"] for _, payload in bus.events] == ["t1", "t2", "t3"]

    async def test_own_lookups_and_unknown_names_are_ignored(
        self, honey_rows: list[dict[str, Any]]
    ) -> None:
        monitor, bus, listener = await self.started(_Clock())
        listener.on_query(NameQuery(HONEY, SENSOR, "mdns", "t"))
        listener.on_query(NameQuery("coredb-old.local", PEER, "mdns", "t"))
        await asyncio.sleep(0)
        await monitor.stop()
        assert bus.events == []

    async def test_refresh_watches_newly_planted_names(
        self, honey_rows: list[dict[str, Any]]
    ) -> None:
        monitor, _bus, listener = await self.started(_Clock())
        honey_rows.append(
            {
                "credential_id": 8,
                "name": "coredb-old.local",
                "planted_location": ".env",
                "decoy_id": 4,
                "decoy_name": "Dev Server",
            }
        )
        await monitor.refresh()
        await monitor.stop()
        assert listener.names == ["coredb-old.local", HONEY]

    async def test_a_failed_watch_list_update_is_retried_until_the_listener_has_it(
        self, honey_rows: list[dict[str, Any]]
    ) -> None:
        monitor, bus, listener = await self.started(_Clock())
        honey_rows.append(
            {
                "credential_id": 8,
                "name": "coredb-old.local",
                "planted_location": ".env",
                "decoy_id": 4,
                "decoy_name": "Dev Server",
            }
        )
        listener.fail_updates = 1
        with pytest.raises(OSError):
            await monitor.refresh()
        assert listener.names == [HONEY]
        # The monitor's record of what is watched waits for the listener's acknowledgement.
        assert monitor._watching == {HONEY}
        # Nothing changed in the database since, but the listener still lacks the new name.
        await monitor.refresh()
        assert listener.names == ["coredb-old.local", HONEY]
        assert monitor._watching == {HONEY, "coredb-old.local"}
        listener.on_query(NameQuery("coredb-old.local", PEER, "mdns", "t"))
        await monitor.stop()
        assert [payload["credential_id"] for _, payload in bus.events] == [8]

    async def test_a_listener_that_lost_its_watch_list_gets_it_back(
        self, honey_rows: list[dict[str, Any]]
    ) -> None:
        monitor, _bus, listener = await self.started(_Clock())
        listener.names = []  # the listener's own state, not anything the monitor did
        await monitor.refresh()
        await monitor.stop()
        assert listener.names == [HONEY]

    async def test_a_listener_that_failed_to_start_is_started_by_a_retry(
        self, honey_rows: list[dict[str, Any]]
    ) -> None:
        bus = _Bus()
        listener = _Listener()
        listener.fail_starts = 2
        monitor = HoneyNameMonitor(
            db=None,
            event_bus=bus,
            listener=listener,
            self_addresses=lambda: {SENSOR},
            hardware_sighting=lambda ip: None,
            clock=_Clock(),
            refresh_seconds=0.01,
        )
        await monitor.start()
        await _until(lambda: listener.running)
        assert listener.starts == 3
        assert listener.names == [HONEY]
        listener.on_query(NameQuery(HONEY, PEER, "mdns", "t"))
        await monitor.stop()
        assert len(bus.events) == 1
        assert listener.stopped

    async def test_a_name_an_approved_device_takes_is_no_longer_watched(
        self,
        honey_rows: list[dict[str, Any]],
        vouched: set[str],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        monitor, bus, listener = await self.started(_Clock())
        vouched.add(HONEY.split(".")[0])
        with caplog.at_level("WARNING"):
            await monitor.refresh()
            await monitor.refresh()
        assert listener.names == []
        listener.on_query(NameQuery(HONEY, PEER, "mdns", "2026-12-03T10:00:00Z"))
        await asyncio.sleep(0)
        await monitor.stop()
        assert bus.events == []
        warnings = [r for r in caplog.records if "approved device" in r.getMessage()]
        assert len(warnings) == 1
        assert HONEY not in warnings[0].getMessage()

    async def test_a_failed_first_read_does_not_stop_startup(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def broken(_db: Any) -> list[dict[str, Any]]:
            raise RuntimeError("database unavailable")

        monkeypatch.setattr("squirrelops_home_sensor.decoys.name_listener.honey_name_rows", broken)
        monitor, _bus, listener = await self.started(_Clock())
        await monitor.stop()
        assert listener.names == []
        assert listener.stopped

    async def test_the_repeat_memory_is_bounded(
        self, honey_rows: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("squirrelops_home_sensor.decoys.name_listener._MAX_RECENT", 8)
        clock = _Clock()
        monitor, bus, listener = await self.started(clock)
        for host in range(1, 41):  # all inside one repeat window
            listener.on_query(NameQuery(HONEY, f"198.51.100.{host}", "mdns", "t"))
            assert len(monitor._recent) <= 8
        await monitor.stop()
        assert len(bus.events) == 40

    async def test_the_oldest_remembered_lookup_is_forgotten_first(
        self, honey_rows: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("squirrelops_home_sensor.decoys.name_listener._MAX_RECENT", 2)
        clock = _Clock()
        monitor, bus, listener = await self.started(clock)
        for host in (1, 2, 3, 3, 2):
            listener.on_query(NameQuery(HONEY, f"198.51.100.{host}", "mdns", "t"))
            clock.now += 1
        listener.on_query(NameQuery(HONEY, "198.51.100.1", "mdns", "t"))
        await monitor.stop()
        assert [payload["source_ip"] for _, payload in bus.events] == [
            "198.51.100.1",
            "198.51.100.2",
            "198.51.100.3",
            "198.51.100.1",
        ]

    async def test_publishing_work_is_bounded_and_drops_are_counted(
        self,
        honey_rows: list[dict[str, Any]],
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.name_listener._MAX_QUEUED_PUBLISHES", 4, raising=False
        )
        release = asyncio.Event()

        class _SlowBus(_Bus):
            async def publish(
                self, event_type: str, payload: dict[str, Any], source_id: str | None = None
            ) -> int:
                await release.wait()
                return await super().publish(event_type, payload, source_id)

        bus = _SlowBus()
        listener = _Listener()
        monitor = HoneyNameMonitor(
            db=None,
            event_bus=bus,
            listener=listener,
            self_addresses=lambda: {SENSOR},
            hardware_sighting=lambda ip: None,
            clock=_Clock(),
            refresh_seconds=3600,
        )
        await monitor.start()
        tasks_before = len(asyncio.all_tasks())
        with caplog.at_level("WARNING"):
            for host in range(1, 51):
                listener.on_query(NameQuery(HONEY, f"198.51.100.{host}", "mdns", "t"))
            await asyncio.sleep(0)
            assert len(asyncio.all_tasks()) - tasks_before <= 1
            release.set()
            for _ in range(100):
                await asyncio.sleep(0)
            # A dropped lookup was not remembered, so its repeat is published.
            listener.on_query(NameQuery(HONEY, "198.51.100.50", "mdns", "t"))
            await monitor.stop()
        published = [payload["source_ip"] for _, payload in bus.events]
        assert len(published) <= 4 + 1 + 1
        assert published[-1] == "198.51.100.50"
        assert monitor.dropped == 50 - (len(published) - 1)
        drops = [r.getMessage() for r in caplog.records if "dropped" in r.getMessage().lower()]
        assert drops
        assert any(str(monitor.dropped) in message for message in drops)


LISTENER = "0123456789abcdef" * 2


class _SidecarClient:
    def __init__(self) -> None:
        self.watch: list[list[str]] = []
        self.batches = [
            ([NameQuery(HONEY, PEER, "mdns", "t1")], 1, LISTENER),
            ([], 1, LISTENER),
        ]
        self.stopped = False
        self.listener = LISTENER

    def holding(self) -> str | None:
        return watch_digest(self.watch[-1]) if self.watch else None

    async def start_name_listener(self, names: list[str]) -> tuple[str, int, str]:
        self.watch.append(names)
        return self.listener, 0, watch_digest(names)

    async def get_name_queries(self, cursor: int) -> NameQueryBatch:
        if self.batches:
            queries, next_cursor, listener = self.batches.pop(0)
            watch = self.holding() if listener is not None else None
            return NameQueryBatch(queries, next_cursor, listener, watch, 0)
        return NameQueryBatch([], cursor, self.listener, self.holding(), 0)

    async def stop_name_listener(self) -> None:
        self.stopped = True


async def _until(condition: Any) -> None:
    for _ in range(200):
        if condition():
            return
        await asyncio.sleep(0.005)


class TestSidecarListener:
    async def test_polls_the_sidecar_and_hands_on_each_query(self) -> None:
        client = _SidecarClient()
        seen: list[NameQuery] = []
        listener = SidecarNameQueryListener(client, poll_seconds=0.001)
        await listener.start([HONEY], seen.append)
        await _until(lambda: seen)
        await listener.set_names([HONEY, "coredb-old.local"])
        await listener.stop()
        assert [item.source_ip for item in seen] == [PEER]
        assert client.watch == [[HONEY], ["coredb-old.local", HONEY]]
        assert client.stopped

    async def test_a_changed_watch_list_keeps_unread_lookups(self) -> None:
        client = _SidecarClient()
        client.batches = []
        cursors: list[int] = []
        original = client.get_name_queries

        async def get(cursor: int) -> NameQueryBatch:
            cursors.append(cursor)
            return await original(cursor)

        client.get_name_queries = get  # type: ignore[method-assign]
        listener = SidecarNameQueryListener(client, poll_seconds=0.001)
        await listener.start([HONEY], lambda _query: None)
        await _until(lambda: cursors)
        await listener.set_names([HONEY, "coredb-old.local"])
        await _until(lambda: len(cursors) > 2)
        await listener.stop()
        assert set(cursors) == {0}

    async def test_a_sidecar_without_the_watch_list_gets_it_back(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        client = _SidecarClient()
        restarted = "fedcba9876543210" * 2
        client.batches = [([NameQuery(HONEY, PEER, "mdns", "t1")], 5, LISTENER), ([], 5, None)]
        listeners = [LISTENER, restarted]

        async def start(names: list[str]) -> tuple[str, int, str]:
            client.watch.append(names)
            listener_id = client.listener = listeners.pop(0)
            if listener_id == restarted:
                # The new listener numbers from 1, below the old cursor of 5.
                client.batches = [([NameQuery(HONEY, OTHER_PEER, "mdns", "t2")], 1, restarted)]
            return listener_id, 0, watch_digest(names)

        client.start_name_listener = start  # type: ignore[method-assign]
        seen: list[NameQuery] = []
        listener = SidecarNameQueryListener(client, poll_seconds=0.001)
        with caplog.at_level("WARNING"):
            await listener.start([HONEY], seen.append)
            await _until(lambda: len(seen) > 1)
        await listener.stop()
        assert client.watch == [[HONEY], [HONEY]]
        assert [item.source_ip for item in seen] == [PEER, OTHER_PEER]
        assert any("lost the honey-name watch list" in r.getMessage() for r in caplog.records)
