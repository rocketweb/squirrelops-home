"""The macOS NetBIOS walk: which addresses a lookup goes out from, in what order.

SMBClient's nbns_rq_run sends a broadcast lookup from each of the host's
addresses in turn, so a Mac with two addresses on its LAN sends each lookup
from both. These tests pin the enumerator that rebuilds that list, the plan
that keeps only the LAN's addresses, and the lookup that walks it.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import struct
import sys
import time
from dataclasses import replace

import pytest

from squirrelops_home_sensor.security import name_wire, nbns_walk
from squirrelops_home_sensor.security.name_wire import (
    LINUX_WIRE,
    MACOS_WIRE,
    PROTOCOL_NBNS,
    Destinations,
    LocalNameProbeTransport,
    NbnsWalkEntry,
    fixed_schedule,
    nbns_encode_name,
    plan_nbns_walk,
)

LAN = "192.0.2.0/24"
POISON = "192.0.2.66"


def _entry(interface: str, address: str, netmask: str = "255.255.255.0") -> NbnsWalkEntry:
    network = ipaddress.IPv4Network(f"{address}/{netmask}", strict=False)
    return NbnsWalkEntry(interface, address, netmask, str(network.broadcast_address))


# -- The enumerator -------------------------------------------------------------


def _record(name: str, family: int, sa_len: int) -> bytes:
    body = bytes([sa_len, family]) + bytes(max(0, sa_len - 2))
    return (name.encode().ljust(16, b"\0") + body).ljust(max(32, 16 + sa_len), b"\0")


def test_ifconf_records_of_every_length_are_read_in_order() -> None:
    raw = (
        _record("lo0", 2, 16)
        + _record("en0", 18, 20)
        + _record("en0", 2, 16)
        + _record("en0", 30, 28)
        + _record("en1", 2, 16)
    )
    assert list(nbns_walk.parse_ifconf(raw)) == [
        ("lo0", 2),
        ("en0", 18),
        ("en0", 2),
        ("en0", 30),
        ("en1", 2),
    ]


def test_the_walk_is_built_as_nb_enum_if_builds_it() -> None:
    records = [
        ("lo0", 2),
        ("lo0", 2),
        ("en0", 18),
        ("en0", 2),
        ("utun3", 2),
        ("en1", 2),
        ("en1", 2),
    ]
    flags = {"lo0": 0x8049, "en0": 0x8863, "utun3": 0x8051, "en1": 0x8863}
    addresses = {
        "lo0": ("127.0.0.1", "255.0.0.0"),
        "en0": ("192.0.2.10", "255.255.255.0"),
        "en1": ("192.0.2.11", "255.255.255.0"),
        "utun3": ("100.64.0.1", "255.255.255.255"),
    }
    walk = nbns_walk.build_walk(records, flags.get, addresses.get)
    # Loopback and tunnels are not broadcast-capable; IPv4 records only; each
    # entry goes to the head, so the walk runs in reverse; a second record on
    # one interface repeats its first address.
    assert [(e.interface, e.address) for e in walk] == [
        ("en1", "192.0.2.11"),
        ("en1", "192.0.2.11"),
        ("en0", "192.0.2.10"),
    ]
    assert walk[0].destination == "192.0.2.255"


def test_an_interface_that_is_down_or_unreadable_is_left_out() -> None:
    records = [("en0", 2), ("en1", 2), ("en2", 2)]
    flags = {"en0": 0x8862, "en1": 0x8863, "en2": 0x8863}  # en0 is not up
    addresses = {"en1": ("192.0.2.11", "255.255.255.0")}  # en2 has no address
    walk = nbns_walk.build_walk(records, flags.get, addresses.get)
    assert [e.interface for e in walk] == ["en1"]


def test_the_walk_is_not_read_off_macos(monkeypatch) -> None:
    monkeypatch.setattr(nbns_walk.sys, "platform", "linux")
    assert nbns_walk.macos_nbns_walk() is None


@pytest.mark.skipif(sys.platform != "darwin", reason="reads this Mac's interfaces")
def test_this_macs_walk_has_no_loopback_and_only_ipv4() -> None:
    walk = nbns_walk.macos_nbns_walk()
    assert walk is not None
    for entry in walk:
        assert not entry.interface.startswith("lo")
        ipaddress.IPv4Address(entry.address)


# -- The plan ---------------------------------------------------------------------


def test_only_the_lans_addresses_send_and_the_walk_is_trimmed_to_them() -> None:
    wifi, ethernet = _entry("en1", "192.0.2.11"), _entry("en0", "192.0.2.10")
    elsewhere = _entry("bridge100", "203.0.113.1")
    lab = _entry("en7", "198.51.100.1")
    plan = plan_nbns_walk([lab, wifi, elsewhere, ethernet, lab], LAN, "192.0.2.10")
    # Off the LAN before the first or after the last LAN address: unseen, dropped.
    # Between them: a turn taken without sending, which keeps the gap.
    assert plan == [wifi, None, ethernet]


def test_no_plan_without_the_sensors_own_address() -> None:
    assert plan_nbns_walk([_entry("en1", "192.0.2.11")], LAN, "192.0.2.10") is None
    assert plan_nbns_walk([], LAN, "192.0.2.10") is None
    assert plan_nbns_walk([_entry("en0", "192.0.2.10")], "not a subnet", "192.0.2.10") is None


def test_macos_walks_and_linux_does_not() -> None:
    assert MACOS_WIRE.nbns_walk is True
    assert LINUX_WIRE.nbns_walk is False


def test_a_walk_needs_a_gap_to_repeat() -> None:
    with pytest.raises(ValueError, match="two sends"):
        replace(MACOS_WIRE, nbns_retransmit=fixed_schedule(0.0))


# -- The lookup -------------------------------------------------------------------


class _Seen(asyncio.DatagramProtocol):
    def __init__(self, reply) -> None:
        self.reply = reply
        self.received: list[tuple[float, int, bytes]] = []
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:  # type: ignore[override]
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
        self.received.append((time.monotonic(), addr[1], data))
        response = self.reply(len(self.received), data)
        if response is not None and self.transport is not None:
            self.transport.sendto(response, addr)


async def _stub(reply=lambda count, data: None) -> tuple[asyncio.DatagramTransport, _Seen, int]:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: _Seen(reply), local_addr=("127.0.0.1", 0)
    )
    return transport, protocol, transport.get_extra_info("sockname")[1]


def _answer(query: bytes, address: str) -> bytes:
    txid = struct.unpack("!H", query[:2])[0]
    raw = bytes(((query[13 + i] - 65) << 4) | (query[14 + i] - 65) for i in range(0, 32, 2))
    name = raw[:15].decode().rstrip()
    header = struct.pack("!HHHHHH", txid, 0x8500, 0, 1, 0, 0)
    record = nbns_encode_name(name, 0x20) + struct.pack("!HHIH", 0x20, 1, 165, 6)
    return header + record + b"\x00\x00" + socket.inet_aton(address)


# Loopback stands in for the LAN: every address that sends is 127.0.0.1,
# which a socket can bind any number of times.
LOOP = "127.0.0.0/8"
WALK_WIRE = replace(
    MACOS_WIRE,
    nbns_retransmit=fixed_schedule(0.0, 0.1),
    window_seconds=0.4,
    prime_local_network=False,
    prime_settle_seconds=0.0,
)


def _here(interface: str = "lo0") -> NbnsWalkEntry:
    return NbnsWalkEntry(interface, "127.0.0.1", "255.0.0.0", "127.0.0.1")


def _transport(port: int, walk, wire=WALK_WIRE) -> LocalNameProbeTransport:
    return LocalNameProbeTransport(
        wire=wire,
        destinations=Destinations(nbns=("127.0.0.1", port), join_groups=False),
        interface_ip="127.0.0.1",
        lan=LOOP,
        nbns_walk_source=lambda: walk,
    )


async def test_each_address_sends_the_whole_schedule_in_turn_from_its_own_socket() -> None:
    stub_t, stub, port = await _stub()
    try:
        start = time.monotonic()
        assert (
            await _transport(port, [_here("en1"), _here("en0")]).probe("files", {PROTOCOL_NBNS})
            == []
        )
    finally:
        stub_t.close()
    times = [t - start for t, _, _ in stub.received]
    ports = [p for _, p, _ in stub.received]
    assert len(times) == 4
    # A pair from each address, the second address one gap after the first's
    # last send; a wait may run late by timer slack, never early.
    for got, due in zip(times, (0.0, 0.1, 0.2, 0.3), strict=True):
        assert due - 0.005 <= got < due + 0.08
    assert ports[0] == ports[1] != ports[2] == ports[3]
    # One transaction throughout.
    assert len({data for _, _, data in stub.received}) == 1


async def test_an_address_off_the_lan_takes_its_turn_without_sending(monkeypatch) -> None:
    sent_to: list[tuple] = []
    real_send = name_wire._send

    def recording(sock, packet, destination) -> None:
        sent_to.append(destination)
        real_send(sock, packet, destination)

    monkeypatch.setattr(name_wire, "_send", recording)
    stub_t, stub, port = await _stub()
    try:
        start = time.monotonic()
        walk = [_here("en1"), _entry("bridge100", "203.0.113.1"), _here("en0")]
        await _transport(port, walk).probe("files", {PROTOCOL_NBNS})
    finally:
        stub_t.close()
    times = [t - start for t, _, _ in stub.received]
    assert len(times) == 4
    assert times[2] >= 0.4 - 0.005  # the third turn: two turns of 0.2 s after the first
    assert {destination[0] for destination in sent_to} == {"127.0.0.1"}


async def test_an_answer_to_the_second_address_ends_the_walk() -> None:
    stub_t, stub, port = await _stub(lambda count, q: _answer(q, POISON) if count == 3 else None)
    try:
        answers = await _transport(port, [_here("en1"), _here("en0")]).probe(
            "files", {PROTOCOL_NBNS}
        )
    finally:
        stub_t.close()
    assert [a.address for a in answers] == [POISON]
    assert len(stub.received) == 3


async def test_the_window_runs_on_past_the_last_address(monkeypatch) -> None:
    stub_t, _stub_proto, port = await _stub()
    try:
        loop = asyncio.get_running_loop()
        started = loop.time()
        await _transport(port, [_here("en1"), _here("en0")]).probe("files", {PROTOCOL_NBNS})
        took = loop.time() - started
    finally:
        stub_t.close()
    # Last send at 0.3 s, then as long as a single lookup listens after its last send.
    assert took >= 0.3 + (WALK_WIRE.window_seconds - 0.1) - 0.01


async def test_an_address_that_cannot_be_bound_ends_the_walk_there(caplog) -> None:
    stub_t, stub, port = await _stub()
    caplog.set_level(logging.WARNING)
    try:
        walk = [_here("en1"), _entry("en0", "192.0.2.77", "255.0.0.0")]
        transport = _transport(port, walk)
        transport.lan = "0.0.0.0/0"
        await transport.probe("files", {PROTOCOL_NBNS})
    finally:
        stub_t.close()
    assert len(stub.received) == 2
    assert "fewer addresses" in caplog.text


async def test_one_address_on_the_lan_is_a_single_lookup() -> None:
    stub_t, stub, port = await _stub()
    try:
        walk = [_entry("en7", "198.51.100.1"), _here("en0")]
        await _transport(port, walk).probe("files", {PROTOCOL_NBNS})
    finally:
        stub_t.close()
    assert len(stub.received) == 2
    assert len({p for _, p, _ in stub.received}) == 1


async def test_without_a_walk_the_lookup_goes_from_the_sensors_address() -> None:
    stub_t, stub, port = await _stub()
    try:
        await _transport(port, None).probe("files", {PROTOCOL_NBNS})
    finally:
        stub_t.close()
    assert len(stub.received) == 2


async def test_a_connection_never_goes_to_any_address_of_the_walk(monkeypatch) -> None:
    from squirrelops_home_sensor.security.name_connect import ConnectPlan

    made = []

    class _Follow:
        def __init__(self, plan, profile, lan) -> None:
            made.append(plan)

        def offer(self, source_ip: str, address: str) -> None:
            pass

        async def finish(self) -> str:
            return "skipped"

        def cancel(self) -> None:
            pass

    async def no_lookup(self, name, on_answer=None, walk=None):
        return []

    monkeypatch.setattr(LocalNameProbeTransport, "_probe_nbns", no_lookup)
    transport = LocalNameProbeTransport(
        wire=MACOS_WIRE,
        destinations=Destinations(nbns=("192.0.2.255", 137)),
        interface_ip="192.0.2.10",
        lan=LAN,
        nbns_walk_source=lambda: [_entry("en1", "192.0.2.11"), _entry("en0", "192.0.2.10")],
        connect_factory=_Follow,
    )
    monkeypatch.setattr(
        LocalNameProbeTransport, "_prime_local_network", lambda self: asyncio.sleep(0)
    )
    plan = ConnectPlan(
        kind="http",
        host="files.local",
        delay=0.0,
        hold=0.0,
        salt=bytes(32),
        client_guid=bytes(16),
        own=frozenset(),
    )
    await transport.probe("files", {PROTOCOL_NBNS}, plan)
    assert made[0].own == frozenset({"192.0.2.10", "192.0.2.11"})
