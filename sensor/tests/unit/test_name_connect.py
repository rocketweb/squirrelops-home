"""The connection an answered lookup may lead to: where it may go, what it may
send, and how long it may take. Addresses are documentation values."""

from __future__ import annotations

import asyncio
import plistlib
import struct
import time
from dataclasses import replace
from pathlib import Path

import pytest

from squirrelops_home_sensor.security.name_connect import (
    KIND_HTTP,
    KIND_SMB,
    LINUX_CLIENTS,
    MACOS_CLIENTS,
    OUTCOME_DONE,
    OUTCOME_NO_REPLY,
    OUTCOME_SKIPPED,
    OUTCOME_TIMED_OUT,
    OUTCOME_UNREACHABLE,
    ConnectBack,
    ConnectBackProfile,
    ConnectPlan,
    HttpClientProfile,
    build_http_request,
    build_smb1_negotiate,
    build_smb2_negotiate,
    client_version,
    connect_back,
    connect_target,
)

LAN = "192.0.2.0/24"
SENSOR = "192.0.2.10"
POISONER = "192.0.2.66"
SALT = bytes(32)
GUID = bytes(range(16))


def _plan(kind: str = KIND_HTTP, *, own: frozenset[str] = frozenset({SENSOR}), **kw) -> ConnectPlan:
    fields = dict(
        kind=kind,
        host="old-nas.local",
        delay=0.0,
        hold=0.0,
        salt=SALT,
        client_guid=GUID,
        own=own,
    )
    fields.update(kw)
    return ConnectPlan(**fields)


# -- Where a connection may go -----------------------------------------------------


def test_only_the_answering_host_inside_the_lan() -> None:
    assert connect_target(POISONER, POISONER, lan=LAN, own={SENSOR}) == POISONER


@pytest.mark.parametrize(
    ("source", "address", "lan"),
    [
        # The answer names some other host: never connect there.
        (POISONER, "192.0.2.77", LAN),
        # Off the LAN, either side.
        ("198.51.100.66", "198.51.100.66", LAN),
        (POISONER, "198.51.100.66", LAN),
        # The LAN's own network and broadcast addresses.
        ("192.0.2.0", "192.0.2.0", LAN),
        ("192.0.2.255", "192.0.2.255", LAN),
        # No configured LAN: never.
        (POISONER, POISONER, None),
        ("", "", LAN),
        # IPv6 answers are not connected to.
        ("2001:db8::66", "2001:db8::66", LAN),
        ("fe80::1", "fe80::1", LAN),
        # Loopback and unspecified, even inside a LAN that holds them.
        ("127.0.0.1", "127.0.0.1", "127.0.0.0/8"),
        ("0.0.0.0", "0.0.0.0", "0.0.0.0/0"),
        ("garbage", "garbage", LAN),
    ],
)
def test_nowhere_else(source: str, address: str, lan: str | None) -> None:
    assert connect_target(source, address, lan=lan, own={SENSOR}) is None


def test_never_the_sensors_own_addresses() -> None:
    alias = "192.0.2.200"
    for own in ({SENSOR}, {SENSOR, alias}):
        for address in own:
            assert connect_target(address, address, lan=LAN, own=own) is None
    assert connect_target(alias, alias, lan=LAN, own={SENSOR}) == alias


def test_a_connection_starts_on_the_first_usable_answer_only() -> None:
    started: list[str] = []

    async def scenario() -> None:
        async def opener(host: str, port: int):
            started.append(host)
            raise ConnectionRefusedError

        async def no_wait(_seconds: float) -> None:
            pass

        follow = ConnectBack(
            _plan(), LINUX_CLIENTS, lan=LAN, open_connection=opener, sleep=no_wait
        )
        follow.offer(POISONER, "192.0.2.77")  # names someone else
        follow.offer(SENSOR, SENSOR)  # this host
        follow.offer("198.51.100.66", "198.51.100.66")  # off the LAN
        assert follow.target is None
        follow.offer(POISONER, POISONER)
        follow.offer("192.0.2.88", "192.0.2.88")  # a second answerer
        assert await follow.finish() == OUTCOME_UNREACHABLE

    asyncio.run(scenario())
    assert started == [POISONER]


def test_no_connection_without_an_answer_or_without_the_client() -> None:
    async def scenario() -> None:
        follow = ConnectBack(_plan(), LINUX_CLIENTS, lan=LAN)
        assert await follow.finish() == OUTCOME_SKIPPED
        # Linux has no SMB client.
        smb = ConnectBack(_plan(KIND_SMB), LINUX_CLIENTS, lan=LAN)
        smb.offer(POISONER, POISONER)
        assert smb.target is None
        assert await smb.finish() == OUTCOME_SKIPPED

    asyncio.run(scenario())


# -- What a connection may send ------------------------------------------------------

_CREDENTIAL_MARKERS = (
    b"NTLMSSP",
    b"Authorization",
    b"authorization",
    b"Proxy-Authorization",
    b"Cookie",
    b"\x60\x82",  # an SPNEGO/GSS-API token
    b"\xa1\x82",
)


def _everything_sent() -> list[tuple[str, bytes]]:
    sent: list[tuple[str, bytes]] = []
    for platform, clients in (("macos", MACOS_CLIENTS), ("linux", LINUX_CLIENTS)):
        if clients.smb is not None:
            sent.append((platform, build_smb1_negotiate(clients.smb)))
            for message_id in (0, 1):
                sent.append(
                    (
                        platform,
                        build_smb2_negotiate(
                            clients.smb, message_id=message_id, client_guid=GUID, salt=SALT
                        ),
                    )
                )
        if clients.http is not None:
            for host in ("old-nas", "old-nas.local"):
                sent.append(
                    (platform, build_http_request(clients.http, host=host, version="1.0"))
                )
    return sent


def test_no_credentials_in_any_byte() -> None:
    for platform, data in _everything_sent():
        for marker in _CREDENTIAL_MARKERS:
            assert marker not in data, (platform, marker)


def test_smb_sends_only_negotiates() -> None:
    """No session setup, no tree connect: an SMB connection never authenticates."""
    smb = MACOS_CLIENTS.smb
    assert smb is not None
    first = build_smb1_negotiate(smb)[4:]
    assert first[:4] == b"\xffSMB" and first[4] == 0x72  # SMB_COM_NEGOTIATE
    second = build_smb2_negotiate(smb, message_id=1, client_guid=GUID, salt=SALT)[4:]
    assert second[:4] == b"\xfeSMB"
    assert struct.unpack_from("<H", second, 12)[0] == 0x0000  # SMB2 NEGOTIATE
    assert struct.unpack_from("<Q", second, 40)[0] == 0  # no session
    assert second[48:64] == bytes(16)  # unsigned


def test_smb2_negotiate_follows_the_311_layout() -> None:
    smb = MACOS_CLIENTS.smb
    assert smb is not None
    message = build_smb2_negotiate(smb, message_id=1, client_guid=GUID, salt=SALT)
    assert int.from_bytes(message[1:4], "big") == len(message) - 4
    body = message[4 + 64 :]
    size, count = struct.unpack_from("<HH", body, 0)
    assert (size, count) == (36, len(smb.dialects))
    assert body[12:28] == GUID
    offset, contexts = struct.unpack_from("<IH", body, 28)
    assert offset % 8 == 0 and contexts == 3
    salt_at = message.index(SALT)
    assert message[4 + offset : 4 + offset + 2] == b"\x01\x00"  # preauth first
    assert salt_at > 4 + offset


def test_http_request_is_the_clients_plain_get() -> None:
    http = MACOS_CLIENTS.http
    assert http is not None
    request = build_http_request(http, host="Old-NAS.local", version="26.1").decode("ascii")
    lines = request.split("\r\n")
    assert lines[0] == "GET / HTTP/1.1"
    assert lines[1] == "Host: old-nas.local"  # Safari lowercases the host
    assert "Version/26.1 Safari/" in request
    assert request.endswith("\r\n\r\n")


def test_client_version_reads_the_hosts_safari(tmp_path: Path) -> None:
    http = MACOS_CLIENTS.http
    assert http is not None
    info = tmp_path / "Info.plist"
    info.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "26.0.1"}))
    assert client_version(http, safari_info=info) == "26.0.1"
    info.write_bytes(plistlib.dumps({"CFBundleShortVersionString": "26; rm -rf"}))
    assert client_version(http, safari_info=info) == http.version_fallback
    assert client_version(http, safari_info=tmp_path / "missing") == http.version_fallback
    linux = LINUX_CLIENTS.http
    assert linux is not None
    assert client_version(linux, safari_info=info) == linux.version_fallback


# -- How long it may take ---------------------------------------------------------------


def _quick(clients: ConnectBackProfile) -> ConnectBackProfile:
    return replace(
        clients,
        connect_timeout_seconds=0.2,
        reply_timeout_seconds=0.2,
        deadline_seconds=1.0,
        delay_seconds=(0.0, 0.0),
        smb=None if clients.smb is None else replace(clients.smb, hold_seconds=(0.0, 0.0)),
        http=None if clients.http is None else replace(clients.http, hold_seconds=(0.0, 0.0)),
    )


def test_profiles_keep_every_step_inside_the_deadline() -> None:
    with pytest.raises(ValueError):
        replace(MACOS_CLIENTS, deadline_seconds=5.0)
    with pytest.raises(ValueError):
        replace(MACOS_CLIENTS, max_reply_bytes=0)
    for clients in (MACOS_CLIENTS, LINUX_CLIENTS):
        assert clients.deadline_seconds <= 20.0
        assert clients.max_reply_bytes <= 64 * 1024


async def test_a_connect_that_never_completes_gives_up() -> None:
    async def hangs(host: str, port: int):
        await asyncio.sleep(60)

    started = time.monotonic()
    outcome = await connect_back(POISONER, _plan(), _quick(LINUX_CLIENTS), open_connection=hangs)
    assert outcome == OUTCOME_UNREACHABLE
    assert time.monotonic() - started < 1.0


async def test_the_deadline_bounds_a_server_that_trickles() -> None:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(4096)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
        try:
            for _ in range(200):
                writer.write(b"x")
                await writer.drain()
                await asyncio.sleep(0.01)
        except (ConnectionError, OSError):
            pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    clients = _quick(LINUX_CLIENTS)
    clients = replace(
        clients,
        reply_timeout_seconds=0.3,
        deadline_seconds=0.9,
        http=replace(clients.http, port=port, hold_seconds=(0.0, 0.0)),
    )
    started = time.monotonic()
    async with server:
        outcome = await connect_back("127.0.0.1", _plan(), clients)
    assert outcome in (OUTCOME_DONE, OUTCOME_TIMED_OUT)
    assert time.monotonic() - started < 1.5


async def _serve(reply: bytes):
    received: list[bytes] = []
    closed = asyncio.Event()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        data = await reader.read(65536)
        received.append(data)
        writer.write(reply)
        await writer.drain()
        await reader.read()  # until the client closes
        closed.set()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1], received, closed


async def test_a_real_http_exchange_sends_the_request_and_closes() -> None:
    reply = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n"
    server, port, received, closed = await _serve(reply)
    clients = _quick(MACOS_CLIENTS)
    clients = replace(clients, http=replace(clients.http, port=port))
    async with server:
        outcome = await connect_back("127.0.0.1", _plan(), clients, version="26.1")
        await asyncio.wait_for(closed.wait(), 1.0)
    assert outcome == OUTCOME_DONE
    assert received == [build_http_request(clients.http, host="old-nas.local", version="26.1")]


async def test_an_oversized_smb_reply_is_not_read() -> None:
    huge = b"\x00" + (0x01FFFF).to_bytes(3, "big") + b"\xfeSMB"
    server, port, received, _closed = await _serve(huge)
    clients = _quick(MACOS_CLIENTS)
    clients = replace(clients, max_reply_bytes=1024, smb=replace(clients.smb, port=port))
    async with server:
        outcome = await connect_back("127.0.0.1", _plan(KIND_SMB), clients)
    assert outcome == OUTCOME_NO_REPLY
    # It stopped after the first negotiate: nothing more was sent.
    assert received == [build_smb1_negotiate(clients.smb)]


async def test_nothing_listening_ends_it_quietly() -> None:
    probe = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    port = probe.sockets[0].getsockname()[1]
    probe.close()
    await probe.wait_closed()
    clients = _quick(LINUX_CLIENTS)
    clients = replace(clients, http=replace(clients.http, port=port))
    assert await connect_back("127.0.0.1", _plan(), clients) == OUTCOME_UNREACHABLE


async def test_the_hold_comes_from_the_plan_and_the_profile() -> None:
    pauses: list[float] = []
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    server, port, _received, _closed = await _serve(reply)
    http = replace(LINUX_CLIENTS.http, port=port, hold_seconds=(1.0, 3.0))
    clients = replace(_quick(LINUX_CLIENTS), http=http, deadline_seconds=5.0)

    async def sleep(seconds: float) -> None:
        pauses.append(seconds)

    async with server:
        await connect_back("127.0.0.1", _plan(hold=0.5), clients, sleep=sleep)
    assert pauses == [2.0]


# -- The plan over the helper's RPC -----------------------------------------------------


def test_a_plan_round_trips_through_rpc_params() -> None:
    plan = _plan(own=frozenset({SENSOR, "192.0.2.200"}))
    assert ConnectPlan.from_params(plan.to_params()) == plan


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "ftp"},
        {"delay": 1.0},
        {"delay": True},
        {"hold": -0.1},
        {"salt": "00"},
        {"salt": "zz" * 32},
        {"client_guid": "00" * 15},
        {"own": ["not-an-address"]},
        {"own": [SENSOR] * 65},
        {"host": "x" * 65},
        {"extra": 1},
    ],
)
def test_rpc_params_out_of_shape_are_rejected(change: dict) -> None:
    params = {**_plan().to_params(), **change}
    with pytest.raises(ValueError):
        ConnectPlan.from_params(params)


def test_http_profile_has_no_template_but_host_and_version() -> None:
    for clients in (MACOS_CLIENTS, LINUX_CLIENTS):
        http: HttpClientProfile | None = clients.http
        assert http is not None
        for _name, value in http.headers:
            value.format(host="h", version="v")  # raises on any other field
