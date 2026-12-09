"""Codec and transport for the name-probe's multicast lookups.

Responses are built here the way a poisoning responder builds them. Addresses
are documentation values only.
"""

from __future__ import annotations

import asyncio
import os
import socket
import struct
import sys
import time
from dataclasses import replace
from pathlib import Path

import pytest

from squirrelops_home_sensor.security import name_wire
from squirrelops_home_sensor.security.name_wire import (
    LINUX_WIRE,
    MACOS_WIRE,
    PROTOCOL_LLMNR,
    PROTOCOL_MDNS,
    PROTOCOL_NBNS,
    QTYPE_A,
    QTYPE_AAAA,
    RESEND_WAIT_EVENT_LOOP,
    RESEND_WAIT_SELECT,
    Destinations,
    LocalNameProbeTransport,
    ResolvedLlmnrHost,
    RetransmitSchedule,
    build_llmnr_query,
    build_mdns_query,
    build_nbns_query,
    encode_dns_name,
    fixed_schedule,
    linux_ipv6_scope_id,
    linux_local_transport,
    linux_resolver_protocols,
    nbns_encode_name,
    parse_llmnr_answers,
    parse_mdns_answers,
    parse_nbns_answers,
    subnet_broadcast,
)
from squirrelops_home_sensor.security.resolved_timing import (
    SYSTEMD_V255_LLMNR,
    LlmnrLoopTiming,
    boottime_ns,
    boottime_usec,
)

RESPONDER = "192.0.2.66"
POISON = "192.0.2.66"


# -- Responder-side builders ---------------------------------------------------


def _ip(address: str) -> bytes:
    return bytes(int(part) for part in address.split("."))


def mdns_answer(fqdn_labels: tuple[str, ...], address: str, *, flags: int = 0x8400) -> bytes:
    header = struct.pack("!HHHHHH", 0, flags, 0, 1, 0, 0)
    record = encode_dns_name(fqdn_labels) + struct.pack("!HHIH", QTYPE_A, 0x8001, 120, 4)
    return header + record + _ip(address)


def llmnr_answer(query: bytes, address: str, *, rcode: int = 0) -> bytes:
    txid = struct.unpack("!H", query[:2])[0]
    question = query[12:]
    header = struct.pack("!HHHHHH", txid, 0x8000 | rcode, 1, 1, 0, 0)
    qtype = struct.unpack("!H", question[-4:-2])[0]
    rdata = _ip(address) if qtype == QTYPE_A else bytes(15) + b"\x01"
    record = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 30, len(rdata)) + rdata
    return header + question + record


def nbns_answer(txid: int, name: str, address: str, *, suffix: int = 0x20, rcode: int = 0) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x8500 | rcode, 0, 1, 0, 0)
    record = nbns_encode_name(name, suffix) + struct.pack("!HHIH", 0x20, 1, 165, 6)
    return header + record + b"\x00\x00" + _ip(address)


# -- Encoding ------------------------------------------------------------------


def test_mdns_query_matches_rfc6762_shape() -> None:
    packet = build_mdns_query("hostname", (QTYPE_A, QTYPE_AAAA))
    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    assert (txid, flags, qdcount, ancount, nscount, arcount) == (0, 0, 2, 0, 0, 0)
    assert packet[12:].startswith(b"\x08hostname\x05local\x00")


def test_mdns_unicast_bit_only_when_asked() -> None:
    qm = build_mdns_query("hostname", (QTYPE_A,))
    qu = build_mdns_query("hostname", (QTYPE_A,), unicast_response=True)
    assert struct.unpack("!H", qm[-2:])[0] == 1
    assert struct.unpack("!H", qu[-2:])[0] == 0x8001


def test_nbns_name_is_first_level_encoded_upper_case() -> None:
    encoded = nbns_encode_name("files", 0x20)
    assert len(encoded) == 34 and encoded[0] == 0x20 and encoded[-1] == 0
    # "F" is 0x46, encoded as "E" (4) and "G" (6).
    assert encoded[1:3] == b"EG"
    # Space padding (0x20) is "CA"; the suffix byte 0x20 also encodes as "CA".
    assert encoded[-3:-1] == b"CA"


def test_nbns_query_is_a_broadcast_query_for_the_file_server_name() -> None:
    packet = build_nbns_query("files", 0x1234, suffix=0x20, flags=0x0110)
    txid, flags, qdcount = struct.unpack("!HHH", packet[:6])
    assert (txid, flags, qdcount) == (0x1234, 0x0110, 1)
    assert packet[-4:] == struct.pack("!HH", 0x20, 1)


@pytest.mark.parametrize("bad", ["", "x" * 16])
def test_nbns_rejects_names_outside_the_netbios_length(bad: str) -> None:
    with pytest.raises(ValueError):
        nbns_encode_name(bad, 0x20)


# -- Decoding ------------------------------------------------------------------


def test_mdns_positive_answer_for_the_name_is_reported() -> None:
    answers = parse_mdns_answers(mdns_answer(("Files", "local"), POISON), RESPONDER, "files")
    assert [(a.protocol, a.source_ip, a.address) for a in answers] == [
        (PROTOCOL_MDNS, RESPONDER, POISON)
    ]


def test_mdns_answer_for_another_name_is_ignored() -> None:
    assert parse_mdns_answers(mdns_answer(("printer", "local"), POISON), RESPONDER, "files") == []


def test_mdns_query_seen_on_the_group_is_not_an_answer() -> None:
    query = build_mdns_query("files", (QTYPE_A,))
    assert parse_mdns_answers(query, RESPONDER, "files") == []


def test_llmnr_answer_must_carry_one_of_our_transaction_ids() -> None:
    query = build_llmnr_query("files", QTYPE_A, 0x4242)
    response = llmnr_answer(query, POISON)
    assert parse_llmnr_answers(response, RESPONDER, "files", [0x4242])[0].address == POISON
    assert parse_llmnr_answers(response, RESPONDER, "files", [0x4243]) == []


def test_llmnr_aaaa_answer_is_an_address() -> None:
    query = build_llmnr_query("files", QTYPE_AAAA, 7)
    [answer] = parse_llmnr_answers(llmnr_answer(query, POISON), RESPONDER, "files", [7])
    assert answer.address == "::1"


def test_llmnr_error_response_is_not_positive() -> None:
    query = build_llmnr_query("files", QTYPE_A, 9)
    assert parse_llmnr_answers(llmnr_answer(query, POISON, rcode=3), RESPONDER, "files", [9]) == []


def test_nbns_positive_response_is_reported() -> None:
    [answer] = parse_nbns_answers(nbns_answer(77, "files", POISON), RESPONDER, "files", 77, 0x20)
    assert (answer.protocol, answer.address) == (PROTOCOL_NBNS, POISON)


def test_nbns_negative_response_is_not_positive() -> None:
    negative = nbns_answer(77, "files", POISON, rcode=3)
    assert parse_nbns_answers(negative, RESPONDER, "files", 77, 0x20) == []


def test_nbns_answer_for_another_suffix_or_name_is_ignored() -> None:
    assert (
        parse_nbns_answers(
            nbns_answer(5, "files", POISON, suffix=0x00), RESPONDER, "files", 5, 0x20
        )
        == []
    )
    assert parse_nbns_answers(nbns_answer(5, "other", POISON), RESPONDER, "files", 5, 0x20) == []


def test_nbns_answer_may_point_back_to_the_question() -> None:
    question = nbns_encode_name("files", 0x20) + struct.pack("!HH", 0x20, 1)
    header = struct.pack("!HHHHHH", 3, 0x8500, 1, 1, 0, 0)
    record = b"\xc0\x0c" + struct.pack("!HHIH", 0x20, 1, 165, 6) + b"\x00\x00" + _ip(POISON)
    [answer] = parse_nbns_answers(header + question + record, RESPONDER, "files", 3, 0x20)
    assert answer.address == POISON


@pytest.mark.parametrize(
    "garbage",
    [
        b"",
        b"\x00" * 11,
        struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0) + b"\xc0\x0c",  # pointer loop
        struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0) + b"\x3f" + b"a" * 10,  # runs past end
        struct.pack("!HHHHHH", 0, 0x8400, 0, 60000, 0, 0),  # absurd count
        b"\xff" * 9000,
    ],
)
def test_malformed_datagrams_yield_nothing(garbage: bytes) -> None:
    assert parse_mdns_answers(garbage, RESPONDER, "files") == []
    assert parse_llmnr_answers(garbage, RESPONDER, "files", [0]) == []
    assert parse_nbns_answers(garbage, RESPONDER, "files", 0, 0x20) == []


def test_subnet_broadcast() -> None:
    assert subnet_broadcast("192.0.2.0/24") == "192.0.2.255"
    assert subnet_broadcast("192.0.2.7/32") is None
    assert subnet_broadcast("auto") is None


def test_platform_profiles_follow_the_platform_table() -> None:
    # macOS: NetBIOS only. Linux: no NetBIOS.
    assert MACOS_WIRE.mdns_qtypes == () and MACOS_WIRE.llmnr_qtypes == ()
    assert MACOS_WIRE.nbns_retransmit
    assert not LINUX_WIRE.nbns_retransmit and LINUX_WIRE.llmnr_qtypes


def test_macos_netbios_follows_its_smb_clients() -> None:
    # smbutil, mount_smbfs and Finder each send two broadcasts, 0.5 s apart.
    # A real lookup uses one protocol.
    assert MACOS_WIRE.nbns_retransmit.choices == ((1, (0.0, 0.5)),)
    assert MACOS_WIRE.nbns_suffix == 0x20 and MACOS_WIRE.nbns_flags == 0x0110
    assert MACOS_WIRE.one_protocol_per_lookup is True
    # smbutil and mount_smbfs send transaction ID 0 on every query.
    assert MACOS_WIRE.nbns_zero_txid is True
    # macOS holds a non-system program's first local-network packet for its
    # privacy check; the sensor takes that check before it sends.
    assert MACOS_WIRE.prime_local_network is True
    assert LINUX_WIRE.prime_local_network is False
    # The pause after the prime, long enough for the check to finish before
    # the first query.
    assert MACOS_WIRE.prime_settle_seconds == 0.05
    assert LINUX_WIRE.prime_settle_seconds == 0.0
    # smbutil and mount_smbfs wait for an answer in select() between sends;
    # Linux resolvers' waits are not select() timers.
    assert MACOS_WIRE.resend_wait == RESEND_WAIT_SELECT
    assert LINUX_WIRE.resend_wait == RESEND_WAIT_EVENT_LOOP


def test_an_unknown_resend_wait_is_refused() -> None:
    with pytest.raises(ValueError, match="resend wait"):
        replace(MACOS_WIRE, resend_wait="poll")


def test_linux_llmnr_follows_systemd_resolved() -> None:
    # One A question per packet over IPv4, multicast TTL 255, timed by
    # replaying resolved's event loop rather than by a drawn schedule.
    assert LINUX_WIRE.llmnr_qtypes == (QTYPE_A,)
    assert LINUX_WIRE.llmnr_multicast_ttl == 255
    assert LINUX_WIRE.llmnr_loop is SYSTEMD_V255_LLMNR
    assert not LINUX_WIRE.llmnr_retransmit


def test_schedule_draws_every_choice_in_proportion() -> None:
    schedule = RetransmitSchedule(((9, (0.0, 1.25, 2.5)), (1, (0.0, 1.0, 2.25))))
    draws = [schedule.draw() for _ in range(4000)]
    rare = draws.count((0.0, 1.0, 2.25))
    assert set(draws) == {(0.0, 1.25, 2.5), (0.0, 1.0, 2.25)}
    assert 250 < rare < 550
    assert schedule.longest == 2.5


def test_fixed_schedule_and_empty_schedule() -> None:
    assert fixed_schedule(0.0, 1.0).draw() == (0.0, 1.0)
    assert fixed_schedule().draw() == ()
    assert not fixed_schedule() and fixed_schedule(0.0)


@pytest.mark.parametrize(
    "choices",
    [((0, (0.0, 1.0)),), ((1, ()),), ((1, (0.5, 1.0)),), ((1, (0.0, 2.0, 1.0)),)],
)
def test_schedule_rejects_bad_choices(choices) -> None:
    with pytest.raises(ValueError):
        RetransmitSchedule(choices)


def test_profile_rejects_a_send_outside_the_window() -> None:
    with pytest.raises(ValueError):
        replace(LINUX_WIRE, mdns_retransmit=fixed_schedule(0.0, 4.0))
    with pytest.raises(ValueError):
        replace(LINUX_WIRE, window_seconds=2.0)


@pytest.mark.parametrize(
    "timing",
    [
        {"llmnr_retransmit": fixed_schedule(0.0, 1.0)},  # both
        {"llmnr_loop": None},  # neither
    ],
)
def test_profile_times_llmnr_exactly_one_way(timing) -> None:
    with pytest.raises(ValueError):
        replace(LINUX_WIRE, **timing)


def test_linux_mdns_asks_one_a_question_like_nss_mdns() -> None:
    packet = build_mdns_query("hostname", LINUX_WIRE.mdns_qtypes)
    assert struct.unpack("!H", packet[4:6])[0] == 1
    assert packet[12:] == b"\x08hostname\x05local\x00" + struct.pack("!HH", QTYPE_A, 1)


def test_linux_mdns_query_is_answerable_by_an_echoing_responder() -> None:
    # A responder that copies the question's name into its answer, without
    # parsing it: everything after the header except the terminator, type and
    # class, then its own terminator.
    query = build_mdns_query("hostname", LINUX_WIRE.mdns_qtypes)
    echoed_name = query[12:-5]
    answer = (
        struct.pack("!HHHHHH", 0, 0x8400, 0, 1, 0, 0)
        + echoed_name
        + b"\x00"
        + struct.pack("!HHIH", QTYPE_A, 1, 120, 4)
        + _ip(POISON)
    )
    assert [a.address for a in parse_mdns_answers(answer, RESPONDER, "hostname")] == [POISON]


# -- Linux resolver detection --------------------------------------------------


def _proc(tmp_path: Path, ports: list[tuple[int, str]], own_inodes: list[str]) -> Path:
    (tmp_path / "net").mkdir()
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
    lines = [
        f"  {i}: 00000000:{port:04X} 00000000:0000 07 00000000:00000000 00:00000000 00000000   101        0 {inode} 2 0000000000000000 0\n"
        for i, (port, inode) in enumerate(ports)
    ]
    (tmp_path / "net" / "udp").write_text(header + "".join(lines))
    fd = tmp_path / "self" / "fd"
    fd.mkdir(parents=True)
    for index, inode in enumerate(own_inodes):
        (fd / str(index)).symlink_to(f"socket:[{inode}]")
    return tmp_path


def test_linux_detection_reads_host_listeners(tmp_path: Path) -> None:
    proc = _proc(tmp_path, [(5355, "100"), (5353, "200")], [])
    assert linux_resolver_protocols(proc) == {PROTOCOL_LLMNR, PROTOCOL_MDNS}


def test_linux_detection_ignores_this_process_own_mdns_socket(tmp_path: Path) -> None:
    proc = _proc(tmp_path, [(5353, "300")], ["300"])
    assert linux_resolver_protocols(proc) == frozenset()


# -- Transport against a local stub responder ---------------------------------


class _Stub(asyncio.DatagramProtocol):
    def __init__(self, reply) -> None:
        self.reply = reply
        self.received: list[bytes] = []
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:  # type: ignore[override]
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
        self.received.append(data)
        response = self.reply(data)
        if response is not None and self.transport is not None:
            self.transport.sendto(response, addr)


async def _stub(reply) -> tuple[asyncio.DatagramTransport, _Stub, int]:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: _Stub(reply), local_addr=("127.0.0.1", 0)
    )
    return transport, protocol, transport.get_extra_info("sockname")[1]


def _qname(query: bytes) -> str:
    length = query[12]
    return query[13 : 13 + length].decode()


# Over loopback stubs, unprivileged: LLMNR from an ordinary socket, with the
# host's default don't-fragment handling.
FAST_WIRE = replace(
    LINUX_WIRE,
    mdns_from_responder_port=False,
    llmnr_from_responder_port=False,
    llmnr_ipv4_pmtu_discovery=True,
    mdns_retransmit=fixed_schedule(0.0, 0.1),
    llmnr_retransmit=fixed_schedule(0.0, 0.1),
    nbns_retransmit=fixed_schedule(0.0, 0.1, 0.2),
    llmnr_loop=None,
    window_seconds=0.6,
)


def _decode_nbns_query_name(query: bytes) -> str:
    raw = bytes(((query[13 + i] - 65) << 4) | (query[14 + i] - 65) for i in range(0, 32, 2))
    return raw[:15].decode().rstrip()


@pytest.mark.asyncio
async def test_poisoning_stub_is_seen_over_every_protocol() -> None:
    mdns_t, mdns_stub, mdns_port = await _stub(lambda q: mdns_answer((_qname(q), "local"), POISON))
    llmnr_t, llmnr_stub, llmnr_port = await _stub(lambda q: llmnr_answer(q, POISON))
    nbns_t, nbns_stub, nbns_port = await _stub(
        lambda q: nbns_answer(struct.unpack("!H", q[:2])[0], _decode_nbns_query_name(q), POISON)
    )
    try:
        transport = LocalNameProbeTransport(
            wire=FAST_WIRE,
            destinations=Destinations(
                mdns=("127.0.0.1", mdns_port),
                llmnr=("127.0.0.1", llmnr_port),
                nbns=("127.0.0.1", nbns_port),
                mdns_listen_port=0,
                join_groups=False,
            ),
        )
        answers = await transport.probe("files", {PROTOCOL_MDNS, PROTOCOL_LLMNR, PROTOCOL_NBNS})
    finally:
        for t in (mdns_t, llmnr_t, nbns_t):
            t.close()
    assert {a.protocol for a in answers if a.address == POISON} == {
        PROTOCOL_MDNS,
        PROTOCOL_LLMNR,
        PROTOCOL_NBNS,
    }
    # Retransmission stops once answered, as a resolver's does.
    assert len(nbns_stub.received) == 1
    assert len(mdns_stub.received) == 1


@pytest.mark.asyncio
async def test_silent_network_sees_full_retransmission_and_no_answers() -> None:
    nbns_t, nbns_stub, nbns_port = await _stub(lambda q: None)
    try:
        transport = LocalNameProbeTransport(
            wire=FAST_WIRE,
            destinations=Destinations(nbns=("127.0.0.1", nbns_port), join_groups=False),
        )
        answers = await transport.probe("files", {PROTOCOL_NBNS})
    finally:
        nbns_t.close()
    assert answers == []
    assert len(nbns_stub.received) == len(FAST_WIRE.nbns_retransmit.draw())
    # Every retransmission repeats the same transaction.
    assert len({packet for packet in nbns_stub.received}) == 1


@pytest.mark.asyncio
async def test_netbios_sends_transaction_id_zero_where_the_platform_does() -> None:
    nbns_t, nbns_stub, nbns_port = await _stub(
        lambda q: nbns_answer(struct.unpack("!H", q[:2])[0], _decode_nbns_query_name(q), POISON)
    )
    try:
        transport = LocalNameProbeTransport(
            wire=replace(FAST_WIRE, nbns_zero_txid=True),
            destinations=Destinations(nbns=("127.0.0.1", nbns_port), join_groups=False),
        )
        answers = await transport.probe("files", {PROTOCOL_NBNS})
    finally:
        nbns_t.close()
    assert [struct.unpack("!H", q[:2])[0] for q in nbns_stub.received] == [0]
    # The answer echoes ID 0 and still counts.
    assert [a.address for a in answers] == [POISON]


@pytest.mark.asyncio
async def test_resends_are_timed_from_when_the_first_send_went_out(monkeypatch) -> None:
    # A first send that leaves late (on macOS a new socket's first packet does)
    # must not pull the resends earlier: a resolver starts its timer once it
    # has sent.
    real_send = name_wire._send
    sent_at: list[float] = []

    def slow_first_send(sock, packet, destination) -> None:
        if not sent_at:
            time.sleep(0.03)
        real_send(sock, packet, destination)
        sent_at.append(time.monotonic())

    monkeypatch.setattr(name_wire, "_send", slow_first_send)
    nbns_t, _stub_proto, nbns_port = await _stub(lambda q: None)
    try:
        transport = LocalNameProbeTransport(
            wire=FAST_WIRE,
            destinations=Destinations(nbns=("127.0.0.1", nbns_port), join_groups=False),
        )
        await transport.probe("files", {PROTOCOL_NBNS})
    finally:
        nbns_t.close()
    assert len(sent_at) == 3
    gaps = [later - sent_at[0] for later in sent_at[1:]]
    assert gaps[0] == pytest.approx(0.1, abs=0.01)
    assert gaps[1] == pytest.approx(0.2, abs=0.01)


SELECT_WIRE = replace(FAST_WIRE, resend_wait=RESEND_WAIT_SELECT)


def _slow_sends(monkeypatch, seconds: float) -> list[float]:
    """Make every send take SECONDS; returns when each send began."""
    real_send = name_wire._send
    began: list[float] = []

    def slow(sock, packet, destination) -> None:
        began.append(time.monotonic())
        real_send(sock, packet, destination)
        time.sleep(seconds)

    monkeypatch.setattr(name_wire, "_send", slow)
    return began


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("wire", "third_after_first", "late"),
    [
        # The event loop counts every resend from when the first send returned.
        (FAST_WIRE, 0.03 + 0.2, 0.025),
        # select() counts each wait from when the previous send returned, as
        # nbns_rq_run does: a slow second send delays the third.
        (SELECT_WIRE, 0.03 + 0.1 + 0.03 + 0.1, 0.08),
    ],
)
async def test_where_each_resend_is_counted_from(
    monkeypatch, wire, third_after_first, late
) -> None:
    # A wait may end late, never early: select() by its kernel timer slack,
    # which grows on a busy host, so it gets the wider margin. The lower
    # bounds are what tell the two apart: the select() third send can never
    # come before the event loop's latest.
    began = _slow_sends(monkeypatch, 0.03)
    nbns_t, _stub_proto, nbns_port = await _stub(lambda q: None)
    try:
        transport = LocalNameProbeTransport(
            wire=wire, destinations=Destinations(nbns=("127.0.0.1", nbns_port), join_groups=False)
        )
        await transport.probe("files", {PROTOCOL_NBNS})
    finally:
        nbns_t.close()
    assert len(began) == 3
    assert 0.13 - 0.002 <= began[1] - began[0] < 0.13 + late
    assert third_after_first - 0.002 <= began[2] - began[0] < third_after_first + late


@pytest.mark.asyncio
async def test_a_select_resend_waits_in_select_for_the_gap(monkeypatch) -> None:
    real_select = name_wire.select.select
    timeouts: list[float] = []

    def recording_select(rlist, wlist, xlist, timeout=None):
        timeouts.append(timeout)
        return real_select(rlist, wlist, xlist, timeout)

    monkeypatch.setattr(name_wire.select, "select", recording_select)
    nbns_t, nbns_stub, nbns_port = await _stub(lambda q: None)
    try:
        transport = LocalNameProbeTransport(
            wire=SELECT_WIRE,
            destinations=Destinations(nbns=("127.0.0.1", nbns_port), join_groups=False),
        )
        await transport.probe("files", {PROTOCOL_NBNS})
    finally:
        nbns_t.close()
    assert len(nbns_stub.received) == 3
    # The first send is due at once; each wait after a send is the gap to the
    # next offset.
    assert [t for t in timeouts if t > 0.001] == [pytest.approx(0.1), pytest.approx(0.1)]


@pytest.mark.asyncio
async def test_an_answer_ends_a_select_resend_at_once() -> None:
    nbns_t, nbns_stub, nbns_port = await _stub(
        lambda q: nbns_answer(struct.unpack("!H", q[:2])[0], _decode_nbns_query_name(q), POISON)
    )
    try:
        transport = LocalNameProbeTransport(
            wire=replace(SELECT_WIRE, nbns_retransmit=fixed_schedule(0.0, 0.3), window_seconds=0.5),
            destinations=Destinations(nbns=("127.0.0.1", nbns_port), join_groups=False),
        )
        answers = await transport.probe("files", {PROTOCOL_NBNS})
    finally:
        nbns_t.close()
    assert [a.address for a in answers] == [POISON]
    assert len(nbns_stub.received) == 1


@pytest.mark.asyncio
async def test_a_cancelled_select_resend_sends_nothing_more_and_closes_its_pipe() -> None:
    def open_fds() -> int:
        return len(os.listdir("/dev/fd"))

    nbns_t, nbns_stub, nbns_port = await _stub(lambda q: None)
    try:
        transport = LocalNameProbeTransport(
            wire=replace(SELECT_WIRE, nbns_retransmit=fixed_schedule(0.0, 0.3), window_seconds=0.5),
            destinations=Destinations(nbns=("127.0.0.1", nbns_port), join_groups=False),
        )
        before = open_fds()
        task = asyncio.create_task(transport.probe("files", {PROTOCOL_NBNS}))
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.4)
    finally:
        nbns_t.close()
    assert len(nbns_stub.received) == 1
    assert open_fds() <= before


@pytest.mark.asyncio
async def test_priming_goes_to_this_host_first_and_never_off_it(monkeypatch) -> None:
    real_send = name_wire._send
    sent_to: list[tuple] = []
    sent_at: list[float] = []

    def record(sock, packet, destination) -> None:
        sent_to.append(tuple(destination))
        sent_at.append(time.monotonic())
        real_send(sock, packet, destination)

    monkeypatch.setattr(name_wire, "_send", record)
    nbns_t, nbns_stub, nbns_port = await _stub(lambda q: None)
    try:
        primed = LocalNameProbeTransport(
            wire=replace(FAST_WIRE, prime_local_network=True, prime_settle_seconds=0.2),
            destinations=Destinations(nbns=("127.0.0.1", nbns_port), join_groups=False),
            interface_ip="127.0.0.1",
        )
        await primed.probe("files", {PROTOCOL_NBNS})
        first, rest = sent_to[0], sent_to[1:]
        settled = sent_at[1] - sent_at[0]
        sent_to.clear()
        unaddressed = LocalNameProbeTransport(
            wire=replace(FAST_WIRE, prime_local_network=True, prime_settle_seconds=0.2),
            destinations=Destinations(nbns=("127.0.0.1", nbns_port), join_groups=False),
        )
        await unaddressed.probe("files", {PROTOCOL_NBNS})
    finally:
        nbns_t.close()
    # One datagram to this host's own address, before any query.
    assert first == ("127.0.0.1", name_wire.PRIME_PORT)
    assert rest and all(destination[1] == nbns_port for destination in rest)
    # The first query waits out the profile's settle time after the prime.
    assert settled >= 0.2
    # Without an interface address there is nothing safe to prime: no prime.
    assert all(destination[1] == nbns_port for destination in sent_to)


@pytest.mark.asyncio
async def test_priming_never_leaves_this_host_for_an_address_it_no_longer_has(
    monkeypatch, caplog
) -> None:
    # A stale interface address (the LAN moved and the sensor has not caught
    # up) is not this host's. A byte sent to it would go out on the network,
    # and nothing a Mac sends looks like it. The prime and the lookup are
    # skipped instead. 192.0.2.10 is a documentation address no host has.
    sent_to: list[tuple] = []
    exchanges: list[object] = []

    def record(sock, packet, destination) -> None:
        sent_to.append(tuple(destination))  # Recorded, never sent.

    async def exchange(self, channels, legs, on_answer=None):
        exchanges.append(legs)
        return []

    monkeypatch.setattr(name_wire, "_send", record)
    monkeypatch.setattr(LocalNameProbeTransport, "_exchange", exchange)
    stale = LocalNameProbeTransport(
        wire=replace(FAST_WIRE, prime_local_network=True, prime_settle_seconds=0.01),
        destinations=Destinations(nbns=("192.0.2.255", 137), join_groups=False),
        interface_ip="192.0.2.10",
    )
    assert await stale.probe("files", {PROTOCOL_NBNS}) == []
    assert sent_to == []
    assert exchanges == []
    # Logged the way any lookup that could not send is.
    assert "Name lookup failed" in caplog.text


@pytest.mark.asyncio
async def test_negative_nbns_answers_are_not_reported() -> None:
    nbns_t, _stub_proto, nbns_port = await _stub(
        lambda q: nbns_answer(struct.unpack("!H", q[:2])[0], "files", POISON, rcode=3)
    )
    try:
        transport = LocalNameProbeTransport(
            wire=FAST_WIRE,
            destinations=Destinations(nbns=("127.0.0.1", nbns_port), join_groups=False),
        )
        assert await transport.probe("files", {PROTOCOL_NBNS}) == []
    finally:
        nbns_t.close()


# -- IPv6 on Linux --------------------------------------------------------------


def test_linux_sends_each_lookup_over_ipv6_too() -> None:
    # Avahi asks the same A question over IPv6; resolved asks AAAA over IPv6.
    assert LINUX_WIRE.mdns_qtypes_v6 == (QTYPE_A,)
    assert LINUX_WIRE.llmnr_qtypes_v6 == (QTYPE_AAAA,)
    assert MACOS_WIRE.mdns_qtypes_v6 == () and MACOS_WIRE.llmnr_qtypes_v6 == ()


def _if_inet6(tmp_path: Path, rows: list[tuple[int, int, int]]) -> Path:
    (tmp_path / "net").mkdir(exist_ok=True)
    lines = [
        f"fe800000000000000000000000000001 {index:08x} 40 {scope:02x} {flags:02x}     eth{index}\n"
        for index, scope, flags in rows
    ]
    (tmp_path / "net" / "if_inet6").write_text("".join(lines))
    return tmp_path


@pytest.mark.parametrize(
    ("rows", "expected"),
    [
        ([(3, 0x20, 0x80)], 3),  # usable link-local address
        ([(3, 0x20, 0xC0)], None),  # still tentative
        ([(3, 0x20, 0x88)], None),  # failed duplicate address detection
        ([(3, 0x00, 0x00)], None),  # global address only
        ([(4, 0x20, 0x80)], None),  # link-local on another interface
        ([(3, 0x00, 0x00), (3, 0x20, 0x80)], 3),
    ],
)
def test_linux_ipv6_scope_needs_a_usable_link_local_address(tmp_path: Path, rows, expected) -> None:
    proc = _if_inet6(tmp_path, rows)
    assert linux_ipv6_scope_id("192.0.2.10", proc, interface_index=lambda ip: 3) == expected


def test_linux_ipv6_scope_without_an_interface(tmp_path: Path) -> None:
    proc = _if_inet6(tmp_path, [(3, 0x20, 0x80)])
    assert linux_ipv6_scope_id(None, proc, interface_index=lambda ip: 3) is None
    assert linux_ipv6_scope_id("192.0.2.10", proc, interface_index=lambda ip: None) is None
    assert (
        linux_ipv6_scope_id("192.0.2.10", tmp_path / "missing", interface_index=lambda ip: 3)
        is None
    )


def test_linux_detection_reads_one_family_when_asked(tmp_path: Path) -> None:
    proc = _proc(tmp_path, [(5353, "200")], [])
    udp = (proc / "net" / "udp").read_text().splitlines()
    (proc / "net" / "udp6").write_text(
        udp[0]
        + "\n   0: 00000000000000000000000000000000:14EB 00000000000000000000000000000000:0000 07 "
        "00000000:00000000 00:00000000 00000000   101        0 100 2 0000000000000000 0\n"
    )
    assert linux_resolver_protocols(proc) == {PROTOCOL_LLMNR, PROTOCOL_MDNS}
    assert linux_resolver_protocols(proc, tables=("udp6",)) == {PROTOCOL_LLMNR}


@pytest.mark.asyncio
async def test_linux_local_transport_reads_the_host(tmp_path: Path) -> None:
    proc = _if_inet6(_proc(tmp_path, [(5353, "200")], []), [(3, 0x20, 0x80)])
    (proc / "net" / "udp6").write_text((proc / "net" / "udp").read_text())
    host = ResolvedLlmnrHost(perturb=7, transactions=4, link_ipv4=True, link_ipv6=False)
    asked: list[int | None] = []

    async def read_llmnr_host(index, **_kwargs):
        asked.append(index)
        return host

    root = tmp_path / "root"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "nsswitch.conf").write_text("hosts: files resolve [!UNAVAIL=return] dns\n")
    (root / "usr" / "lib64").mkdir(parents=True)
    (root / "usr" / "lib64" / "libnss_resolve.so.2").write_bytes(b"")

    def build(protocols, host_root=root):
        return linux_local_transport(
            "192.0.2.10",
            protocols,
            proc,
            interface_index=lambda ip: 3,
            read_llmnr_host=read_llmnr_host,
            host_root=host_root,
        )

    transport = await build({PROTOCOL_MDNS})
    assert transport.wire is LINUX_WIRE
    assert transport.interface_ip == "192.0.2.10"
    assert transport.ipv6_scope_id == 3
    assert transport.ipv6_protocols == {PROTOCOL_MDNS}
    # resolved is asked only for a lookup that uses LLMNR.
    assert transport.llmnr_host is None and asked == []
    assert not transport.llmnr_answer_ends_both
    llmnr = await build({PROTOCOL_LLMNR})
    assert llmnr.llmnr_host is host
    assert asked == [3]
    assert llmnr.llmnr_answer_ends_both
    # Where the host's files cannot be seen, each family stops on its own.
    assert not (await build({PROTOCOL_LLMNR}, host_root=None)).llmnr_answer_ends_both


class _DualStub(asyncio.DatagramProtocol):
    """One socket for both families, so arrival order is send order."""

    def __init__(self, reply) -> None:
        self.reply = reply
        self.received: list[tuple[int, float, bytes]] = []
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:  # type: ignore[override]
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
        family = 4 if addr[0].startswith("::ffff:") else 6
        self.received.append((family, asyncio.get_running_loop().time(), data))
        response = self.reply(family, data)
        if response is not None and self.transport is not None:
            self.transport.sendto(response, addr)

    def sent(self, family: int) -> list[bytes]:
        return [data for fam, _, data in self.received if fam == family]

    def first(self, family: int) -> float:
        return next(when for fam, when, _ in self.received if fam == family)


async def _dual_stub(reply) -> tuple[asyncio.DatagramTransport, _DualStub, int]:
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    sock.bind(("::", 0))
    sock.setblocking(False)
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(lambda: _DualStub(reply), sock=sock)
    return transport, protocol, sock.getsockname()[1]


def _v6_transport(port: int, protocols: frozenset[str], wire=FAST_WIRE) -> LocalNameProbeTransport:
    return LocalNameProbeTransport(
        wire=wire,
        destinations=Destinations(
            mdns=("127.0.0.1", port),
            llmnr=("127.0.0.1", port),
            mdns_v6=("::1", port),
            llmnr_v6=("::1", port),
            mdns_listen_port=0,
            join_groups=False,
        ),
        ipv6_scope_id=socket.if_nametoindex("lo0" if sys.platform == "darwin" else "lo"),
        ipv6_protocols=protocols,
    )


def _qtype(query: bytes) -> int:
    offset = 12
    while query[offset]:
        offset += query[offset] + 1
    return struct.unpack("!H", query[offset + 1 : offset + 3])[0]


@pytest.mark.asyncio
async def test_mdns_goes_out_over_ipv6_first_in_one_transaction() -> None:
    t, stub, port = await _dual_stub(lambda family, q: None)
    try:
        answers = await _v6_transport(port, frozenset({PROTOCOL_MDNS})).probe(
            "files", {PROTOCOL_MDNS}
        )
    finally:
        t.close()
    assert answers == []
    assert [family for family, _, _ in stub.received] == [6, 4, 6, 4]
    assert stub.sent(6) == stub.sent(4)
    assert {_qtype(q) for q in stub.sent(6)} == {QTYPE_A}


@pytest.mark.asyncio
async def test_an_ipv6_mdns_answer_stops_resends_but_is_not_reported() -> None:
    t, stub, port = await _dual_stub(
        lambda family, q: mdns_answer((_qname(q), "local"), POISON) if family == 6 else None
    )
    try:
        answers = await _v6_transport(port, frozenset({PROTOCOL_MDNS})).probe(
            "files", {PROTOCOL_MDNS}
        )
    finally:
        t.close()
    assert answers == []
    assert len(stub.sent(6)) == len(stub.sent(4)) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(("ends_both", "v4_sends"), [(False, 2), (True, 1)])
async def test_llmnr_runs_one_transaction_per_family(ends_both, v4_sends) -> None:
    t, stub, port = await _dual_stub(
        lambda family, q: llmnr_answer(q, "2001:db8::66") if family == 6 else None
    )
    try:
        transport = replace(
            _v6_transport(port, frozenset({PROTOCOL_LLMNR})), llmnr_answer_ends_both=ends_both
        )
        answers = await transport.probe("files", {PROTOCOL_LLMNR})
    finally:
        t.close()
    assert answers == []
    v4, v6 = stub.sent(4), stub.sent(6)
    # Through resolved's stub, A and AAAA are separate queries and the IPv6
    # answer ends only AAAA; through nss-resolve it ends the one query.
    assert len(v6) == 1
    assert len(v4) == v4_sends
    assert {_qtype(q) for q in v4} == {QTYPE_A}
    assert {_qtype(q) for q in v6} == {QTYPE_AAAA}
    assert v4[0][:2] != v6[0][:2]


# A short loop on the real wake grid: the grid points are a quarter second
# apart, so a resend timeout of 0.1 s lands on the next one.
GRID_LOOP = LlmnrLoopTiming(
    jitter_usec=100_000,
    resend_timeout_usec=100_000,
    accuracy_usec=250_000,
    attempts=3,
    first_send_usec=(300, 900),
    next_send_usec=(30, 450),
)
GRID_WIRE = replace(
    FAST_WIRE, llmnr_retransmit=fixed_schedule(), llmnr_loop=GRID_LOOP, window_seconds=1.4
)


class _ClockedStub(_DualStub):
    """Records arrivals on the clock resolved's timers use."""

    def datagram_received(self, data: bytes, addr) -> None:  # type: ignore[override]
        super().datagram_received(data, addr)
        family, _, data = self.received[-1]
        self.received[-1] = (family, boottime_usec() / 1e6, data)


@pytest.mark.asyncio
async def test_llmnr_lands_on_the_hosts_wake_grid() -> None:
    perturb = 171_400
    loop = asyncio.get_running_loop()
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    sock.bind(("::", 0))
    sock.setblocking(False)
    t, stub = await loop.create_datagram_endpoint(
        lambda: _ClockedStub(lambda f, q: None), sock=sock
    )
    port = sock.getsockname()[1]
    try:
        transport = replace(
            _v6_transport(port, frozenset({PROTOCOL_LLMNR}), GRID_WIRE),
            llmnr_host=ResolvedLlmnrHost(
                perturb=perturb, transactions=4, link_ipv4=True, link_ipv6=True
            ),
        )
        await transport.probe("files", {PROTOCOL_LLMNR})
    finally:
        t.close()
    assert len(stub.sent(4)) == len(stub.sent(6)) == 3
    for _, when, _ in stub.received:
        past_grid = (when * 1e6 - perturb) % 250_000
        # The loop's own latency plus this test host's scheduling.
        assert past_grid < 15_000, past_grid
    # Each family moves from grid point to grid point. Whether the two share
    # a wake depends on where they started; the replay tests cover that.
    for family in (4, 6):
        sends = sorted(when for fam, when, _ in stub.received if fam == family)
        for gap in (b - a for a, b in zip(sends, sends[1:])):
            steps = round(gap / 0.25)
            assert steps >= 1 and abs(gap - steps * 0.25) < 0.015, gap


async def _grid_lookup() -> list:
    t, stub, port = await _dual_stub(lambda family, q: None)
    try:
        transport = replace(
            _v6_transport(port, frozenset({PROTOCOL_LLMNR}), GRID_WIRE),
            llmnr_host=ResolvedLlmnrHost(perturb=0, transactions=2, link_ipv4=True, link_ipv6=True),
        )
        await transport.probe("files", {PROTOCOL_LLMNR})
    finally:
        t.close()
    return stub.received


@pytest.mark.asyncio
async def test_grid_timed_lookups_go_out_from_their_own_process(monkeypatch) -> None:
    started = []
    real_start = name_wire.PreciseSendProcess.start.__func__

    async def start(cls, fds):
        process = await real_start(cls, fds)
        started.append(process)
        return process

    monkeypatch.setattr(name_wire.PreciseSendProcess, "start", classmethod(start))
    thread_sends = []
    monkeypatch.setattr(name_wire._PreciseSender, "run", lambda self: thread_sends.append(self))
    received = await _grid_lookup()

    assert len(started) == 1 and started[0] is not None
    assert started[0]._process.returncode is not None
    assert thread_sends == []
    assert len(received) == 2 * GRID_LOOP.attempts


@pytest.mark.asyncio
async def test_grid_timed_lookups_fall_back_to_a_thread(monkeypatch) -> None:
    async def refuse(cls, fds):
        return None

    monkeypatch.setattr(name_wire.PreciseSendProcess, "start", classmethod(refuse))
    received = await _grid_lookup()
    assert len(received) == 2 * GRID_LOOP.attempts


@pytest.mark.asyncio
async def test_an_ipv4_answer_leaves_the_ipv6_resends_on_the_grid() -> None:
    # A lookup answered over IPv4 at once while its AAAA query went on resending over IPv6.
    t, stub, port = await _dual_stub(
        lambda family, q: llmnr_answer(q, POISON) if family == 4 else None
    )
    try:
        transport = replace(
            _v6_transport(port, frozenset({PROTOCOL_LLMNR}), GRID_WIRE),
            llmnr_host=ResolvedLlmnrHost(perturb=0, transactions=2, link_ipv4=True, link_ipv6=True),
        )
        answers = await transport.probe("files", {PROTOCOL_LLMNR})
    finally:
        t.close()
    assert [answer.address for answer in answers] == [POISON]
    assert len(stub.sent(4)) == 1
    assert len(stub.sent(6)) == GRID_LOOP.attempts


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("link_ipv4", "link_ipv6", "families"),
    [(True, False, {4}), (False, True, {6}), (False, False, set())],
)
async def test_llmnr_only_in_the_families_resolved_runs_on_this_link(
    link_ipv4, link_ipv6, families
) -> None:
    t, stub, port = await _dual_stub(lambda family, q: None)
    try:
        transport = replace(
            _v6_transport(port, frozenset({PROTOCOL_LLMNR}), GRID_WIRE),
            llmnr_host=ResolvedLlmnrHost(
                perturb=0, transactions=2, link_ipv4=link_ipv4, link_ipv6=link_ipv6
            ),
        )
        assert await transport.probe("files", {PROTOCOL_LLMNR}) == []
    finally:
        t.close()
    assert {family for family, _, _ in stub.received} == families


@pytest.mark.asyncio
async def test_ipv6_only_for_the_protocols_the_host_speaks_over_it() -> None:
    t, stub, port = await _dual_stub(lambda family, q: None)
    try:
        await _v6_transport(port, frozenset({PROTOCOL_MDNS})).probe("files", {PROTOCOL_LLMNR})
        no_scope = replace(_v6_transport(port, frozenset({PROTOCOL_MDNS})), ipv6_scope_id=None)
        await no_scope.probe("files", {PROTOCOL_MDNS})
    finally:
        t.close()
    assert stub.sent(6) == []
    assert stub.sent(4)


@pytest.mark.asyncio
async def test_lookup_still_goes_out_over_ipv4_if_ipv6_fails(monkeypatch, caplog) -> None:
    def refuse(self, **options):
        raise OSError("no IPv6 here")

    monkeypatch.setattr(LocalNameProbeTransport, "_multicast_socket_v6", refuse)
    t, stub, port = await _dual_stub(lambda family, q: None)
    try:
        await _v6_transport(port, frozenset({PROTOCOL_MDNS, PROTOCOL_LLMNR})).probe(
            "files", {PROTOCOL_MDNS, PROTOCOL_LLMNR}
        )
    finally:
        t.close()
    assert stub.sent(6) == []
    assert len(stub.sent(4)) == 4
    assert "over IPv6 not sent" in caplog.text


# -- Precise sends ------------------------------------------------------------------


class _RecordingSocket:
    def __init__(self, name: str) -> None:
        self.name = name
        self.sent: list[tuple[int, str, bytes]] = []

    def sendto(self, packet: bytes, destination) -> None:
        self.sent.append((boottime_ns(), self.name, packet))


def _precise_leg(offsets: tuple[float, ...], index: int, packet: bytes) -> name_wire._Leg:
    return name_wire._Leg(offsets, [(index, [packet], ("192.0.2.1", 5355))], asyncio.Event(), True)


@pytest.mark.asyncio
async def test_precise_legs_go_out_in_moment_order_on_their_moments() -> None:
    socks = [_RecordingSocket("v4"), _RecordingSocket("v6")]
    legs = [_precise_leg((0.02, 0.06), 0, b"a"), _precise_leg((0.020030, 0.04), 1, b"aaaa")]
    start = boottime_ns()
    await name_wire._PreciseSender(legs, socks, start).run()
    sent = sorted(socks[0].sent + socks[1].sent)
    assert [packet for _, _, packet in sent] == [b"a", b"aaaa", b"aaaa", b"a"]
    moments = [start + round(offset * 1e9) for offset in (0.02, 0.02003, 0.04, 0.06)]
    # macOS coalesces timers by several milliseconds (see test_precise_send.py),
    # and no macOS lookup is timed to a grid, so there the bound only shows
    # the sender never runs early and keeps moment order.
    late_bound = 5_000_000 if sys.platform == "linux" else 30_000_000
    for (when, _, _), moment in zip(sent, moments, strict=True):
        # Never early; late only by what this test host's scheduler adds.
        assert 0 <= when - moment < late_bound, when - moment


@pytest.mark.asyncio
async def test_precise_sender_skips_an_answered_leg() -> None:
    socks = [_RecordingSocket("v4"), _RecordingSocket("v6")]
    legs = [_precise_leg((0.0, 0.05), 0, b"a"), _precise_leg((0.0, 0.05), 1, b"aaaa")]
    asyncio.get_running_loop().call_later(0.02, legs[1].answered.set)
    await name_wire._PreciseSender(legs, socks, boottime_ns()).run()
    assert [packet for _, _, packet in socks[0].sent] == [b"a", b"a"]
    assert [packet for _, _, packet in socks[1].sent] == [b"aaaa"]


@pytest.mark.asyncio
async def test_precise_sender_sends_nothing_after_it_is_cancelled() -> None:
    socks = [_RecordingSocket("v4")]
    sender = name_wire._PreciseSender(
        [_precise_leg((0.0, 0.1, 0.2), 0, b"a")], socks, boottime_ns()
    )
    task = asyncio.create_task(sender.run())
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    await asyncio.sleep(0.25)
    assert [packet for _, _, packet in socks[0].sent] == [b"a"]


# -- LLMNR from the responder port ------------------------------------------------


def _ones_complement_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _ipv4_header(source: str, destination: str, length: int, *, options: bytes = b"") -> bytes:
    words = 5 + len(options) // 4
    return (
        struct.pack("!BBHHHBBH", 0x40 | words, 0, length, 1, 0, 255, 17, 0)
        + socket.inet_aton(source)
        + socket.inet_aton(destination)
        + options
    )


def test_linux_sends_llmnr_from_its_port_with_fragmenting_allowed() -> None:
    # resolved's LLMNR sockets send from 5355 and clear don't-fragment.
    assert LINUX_WIRE.llmnr_from_responder_port is True
    assert LINUX_WIRE.llmnr_ipv4_pmtu_discovery is False


def test_ipv4_udp_header_carries_a_checksum_a_receiver_accepts() -> None:
    query = build_llmnr_query("files", QTYPE_A, 0x4242)
    datagram = name_wire.udp_ipv4(
        query, ports=(5355, 5355), source="192.0.2.10", destination="224.0.0.252"
    )
    source_port, destination_port, length, checksum = struct.unpack("!HHHH", datagram[:8])
    assert (source_port, destination_port, length) == (5355, 5355, 8 + len(query))
    assert datagram[8:] == query
    assert checksum != 0
    pseudo = (
        socket.inet_aton("192.0.2.10")
        + socket.inet_aton("224.0.0.252")
        + struct.pack("!BBH", 0, 17, length)
    )
    # A receiver sums the pseudo-header and the datagram, checksum included.
    assert _ones_complement_sum(pseudo + datagram) == 0xFFFF


def test_ipv6_udp_header_leaves_the_checksum_to_the_kernel() -> None:
    query = build_llmnr_query("files", QTYPE_AAAA, 7)
    datagram = name_wire.udp_ipv6(query, ports=(5355, 5355))
    assert struct.unpack("!HHHH", datagram[:8]) == (5355, 5355, 8 + len(query), 0)
    assert datagram[8:] == query


def test_a_zero_sum_is_sent_as_all_ones() -> None:
    # 0 would mean "no checksum" over IPv4.
    assert name_wire.internet_checksum(b"\xff\xff") == 0xFFFF


@pytest.mark.parametrize("options", [b"", b"\x01\x01\x01\x00"])
def test_raw_ipv4_read_yields_the_payload_sent_to_the_port(options: bytes) -> None:
    payload = b"answer"
    udp = struct.pack("!HHHH", 40000, 5355, 8 + len(payload), 0) + payload
    data = _ipv4_header(RESPONDER, "192.0.2.10", 20 + len(options) + len(udp), options=options)
    assert name_wire.raw_udp_payload(data + udp, port=5355, ip_header=True) == payload


@pytest.mark.parametrize(
    "udp",
    [
        struct.pack("!HHHH", 40000, 5353, 14, 0) + b"answer",  # another port
        struct.pack("!HHHH", 40000, 5355, 99, 0) + b"answer",  # length past the data
        struct.pack("!HHHH", 40000, 5355, 7, 0) + b"answer",  # length under a header
        b"\x14\xeb",  # truncated header
    ],
)
def test_raw_reads_not_for_the_port_are_dropped(udp: bytes) -> None:
    assert name_wire.raw_udp_payload(udp, port=5355, ip_header=False) is None
    data = _ipv4_header(RESPONDER, "192.0.2.10", 20 + len(udp)) + udp
    assert name_wire.raw_udp_payload(data, port=5355, ip_header=True) is None


def test_raw_ipv4_read_must_be_ipv4() -> None:
    assert name_wire.raw_udp_payload(b"\x60" + b"\0" * 47, port=5355, ip_header=True) is None


def _run_classic_bpf(program: bytes, packet: bytes) -> int:
    """The few classic BPF instructions udp_port_filter uses."""
    instructions = [struct.unpack("=HBBI", program[i : i + 8]) for i in range(0, len(program), 8)]
    a = x = pc = 0
    while True:
        code, jt, jf, k = instructions[pc]
        if code == 0xB1:  # ldxb 4*([k]&0xf)
            x = (packet[k] & 0x0F) * 4
        elif code == 0x48:  # ldh [x+k]
            a = struct.unpack_from("!H", packet, x + k)[0]
        elif code == 0x28:  # ldh [k]
            a = struct.unpack_from("!H", packet, k)[0]
        elif code == 0x15:  # jeq #k
            pc += jt if a == k else jf
        elif code == 0x06:  # ret #k
            return k
        else:
            raise AssertionError(f"unexpected opcode {code:#x}")
        pc += 1


@pytest.mark.parametrize("options", [b"", b"\x01\x01\x01\x00"])
def test_ipv4_filter_keeps_only_datagrams_for_the_port(options: bytes) -> None:
    program = name_wire.udp_port_filter(5355, ip_header=True)
    for port, kept in ((5355, True), (5353, False), (53, False)):
        udp = struct.pack("!HHHH", 5355 if port != 5355 else 40000, port, 8, 0)
        packet = _ipv4_header(RESPONDER, "192.0.2.10", 28 + len(options), options=options) + udp
        assert bool(_run_classic_bpf(program, packet)) is kept


def test_ipv6_filter_reads_from_the_udp_header() -> None:
    program = name_wire.udp_port_filter(5355, ip_header=False)
    assert _run_classic_bpf(program, struct.pack("!HHHH", 40000, 5355, 8, 0))
    assert not _run_classic_bpf(program, struct.pack("!HHHH", 5355, 5353, 8, 0))


def test_collector_reads_only_what_the_channel_unwraps() -> None:
    query = build_llmnr_query("files", QTYPE_A, 0x4242)
    answered = asyncio.Event()
    channel = name_wire._Channel(
        sock=None,  # type: ignore[arg-type]
        parse=lambda data, source: parse_llmnr_answers(data, source, "files", [0x4242]),
        answered=answered,
        unwrap=lambda data: name_wire.raw_udp_payload(data, port=5355, ip_header=True),
    )
    collector = name_wire._Collector(channel)
    answer = llmnr_answer(query, POISON)
    elsewhere = struct.pack("!HHHH", 40000, 5353, 8 + len(answer), 0) + answer
    collector.datagram_received(
        _ipv4_header(RESPONDER, "192.0.2.10", 28 + len(answer)) + elsewhere, RESPONDER
    )
    assert not answered.is_set()
    ours = struct.pack("!HHHH", 40000, 5355, 8 + len(answer), 0) + answer
    collector.datagram_received(
        _ipv4_header(RESPONDER, "192.0.2.10", 28 + len(answer)) + ours, RESPONDER
    )
    assert answered.is_set()
    assert [a.address for a in collector.answers] == [POISON]


@pytest.mark.parametrize(("raw", "expected"), [(True, {"llmnr", "mdns"}), (False, {"mdns"})])
def test_llmnr_is_offered_only_where_it_can_leave_from_its_port(
    tmp_path: Path, raw: bool, expected: set[str]
) -> None:
    proc = _proc(tmp_path, [(5355, "100"), (5353, "200")], [])
    assert name_wire.linux_probe_protocols(proc, raw_available=lambda: raw) == expected


def test_raw_permission_is_only_asked_about_for_llmnr(tmp_path: Path) -> None:
    proc = _proc(tmp_path, [(5353, "200")], [])

    def never() -> bool:
        raise AssertionError("asked without LLMNR")

    assert name_wire.linux_probe_protocols(proc, raw_available=never) == {"mdns"}


@pytest.mark.asyncio
async def test_llmnr_without_raw_sockets_sends_nothing_from_another_port(monkeypatch) -> None:
    opened: list[tuple[int, int]] = []

    class _Refusing:
        def __getattr__(self, name):
            return getattr(socket, name)

        def socket(self, family, kind, proto=0):
            opened.append((family, kind))
            if kind == socket.SOCK_RAW:
                raise PermissionError("no CAP_NET_RAW")
            raise AssertionError("an ordinary socket was opened for LLMNR")

    monkeypatch.setattr(name_wire, "socket", _Refusing())
    transport = LocalNameProbeTransport(
        wire=replace(FAST_WIRE, llmnr_from_responder_port=True),
        interface_ip="192.0.2.10",
    )
    assert await transport.probe("files", {PROTOCOL_LLMNR}) == []
    assert opened == [(socket.AF_INET, socket.SOCK_RAW)]


# -- Connecting to an answer ------------------------------------------------------


class _RecordingFollow:
    """Stands in for a lookup's connection: records when and what it was offered."""

    def __init__(self, plan, profile, lan) -> None:
        self.plan, self.profile, self.lan = plan, profile, lan
        self.offers: list[tuple[float, str, str]] = []
        self.finished_at: float | None = None
        self.cancelled = False

    def offer(self, source_ip: str, address: str) -> None:
        self.offers.append((asyncio.get_running_loop().time(), source_ip, address))

    async def finish(self) -> str:
        self.finished_at = asyncio.get_running_loop().time()
        return "skipped"

    def cancel(self) -> None:
        self.cancelled = True


def _connect_plan():
    from squirrelops_home_sensor.security.name_connect import ConnectPlan

    return ConnectPlan(
        kind="http",
        host="files.local",
        delay=0.0,
        hold=0.0,
        salt=bytes(32),
        client_guid=bytes(16),
        own=frozenset({"192.0.2.10"}),
    )


@pytest.mark.asyncio
async def test_an_answer_is_offered_for_connection_the_moment_it_arrives() -> None:
    mdns_t, _stub_proto, mdns_port = await _stub(
        lambda q: mdns_answer((_qname(q), "local"), POISON)
    )
    made: list[_RecordingFollow] = []

    def factory(plan, profile, lan):
        made.append(_RecordingFollow(plan, profile, lan))
        return made[-1]

    try:
        transport = LocalNameProbeTransport(
            wire=FAST_WIRE,
            destinations=Destinations(
                mdns=("127.0.0.1", mdns_port), mdns_listen_port=0, join_groups=False
            ),
            lan="192.0.2.0/24",
            connect_factory=factory,
        )
        loop = asyncio.get_running_loop()
        started = loop.time()
        answers = await transport.probe("files", {PROTOCOL_MDNS}, _connect_plan())
        ended = loop.time()
    finally:
        mdns_t.close()
    [follow] = made
    assert follow.lan == "192.0.2.0/24"
    assert follow.profile is FAST_WIRE.connect_back
    assert [(source, address) for _, source, address in follow.offers] == [
        (answer.source_ip, answer.address) for answer in answers
    ]
    # Offered while the lookup was still listening, long before its window ended,
    # and the lookup waited for the connection before it returned.
    assert follow.offers[0][0] - started < FAST_WIRE.window_seconds / 2
    assert follow.finished_at is not None and follow.finished_at <= ended
    assert follow.cancelled


@pytest.mark.asyncio
async def test_no_plan_no_connection_and_unreported_answers_are_never_offered() -> None:
    t, _stub_proto, port = await _dual_stub(
        lambda family, q: mdns_answer((_qname(q), "local"), POISON) if family == 6 else None
    )
    made: list[_RecordingFollow] = []

    def factory(plan, profile, lan):
        made.append(_RecordingFollow(plan, profile, lan))
        return made[-1]

    try:
        transport = replace(
            _v6_transport(port, frozenset({PROTOCOL_MDNS})), connect_factory=factory
        )
        assert await transport.probe("files", {PROTOCOL_MDNS}) == []
        assert made == []
        await transport.probe("files", {PROTOCOL_MDNS}, _connect_plan())
    finally:
        t.close()
    [follow] = made
    # An IPv6 answer stops the resends but is not reported, so not offered.
    assert follow.offers == []


@pytest.mark.asyncio
async def test_the_transport_never_connects_to_its_own_interface() -> None:
    made: list[_RecordingFollow] = []

    def factory(plan, profile, lan):
        made.append(_RecordingFollow(plan, profile, lan))
        return made[-1]

    transport = LocalNameProbeTransport(
        wire=FAST_WIRE, interface_ip="192.0.2.11", lan="192.0.2.0/24", connect_factory=factory
    )
    assert await transport.probe("files", set(), _connect_plan()) == []
    assert made[0].plan.own == {"192.0.2.10", "192.0.2.11"}
