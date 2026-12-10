"""Deception review: what the sensor sends to an answering host must keep its shape.

Each golden file pins one platform's connection with one client against one
kind of server: the address and port it connects to, every byte it writes in
order, each reply it waits for, the pause before it closes, and how it ends.
The server side is scripted and the random fields are fixed, so the file is
exact. The profile goldens in ``test_name_wire_golden.py`` pin each
platform's whole client profile as part of its wire profile. A diff here is a
required deception review of what an attacker on the LAN sees, not a failure
to silence.

To accept a reviewed change, rerun with SQUIRRELOPS_UPDATE_WIRE_GOLDEN=1 and
commit the golden diff together with the code change.
"""

from __future__ import annotations

import asyncio
import json
import os
import struct
from pathlib import Path
from typing import Any

import pytest

from squirrelops_home_sensor.security.name_connect import (
    KIND_HTTP,
    KIND_SMB,
    LINUX_CLIENTS,
    MACOS_CLIENTS,
    ConnectBackProfile,
    ConnectPlan,
    connect_back,
)
from squirrelops_home_sensor.security.name_wire import LINUX_WIRE, MACOS_WIRE

GOLDEN_DIR = Path(__file__).resolve().parents[1] / "golden" / "name_connect"
UPDATE_ENV = "SQUIRRELOPS_UPDATE_WIRE_GOLDEN"

TARGET = "192.0.2.66"
NAME = "old-nas"
SALT = bytes(range(32))
CLIENT_GUID = bytes(range(0x40, 0x50))
DRAW = 0.25
SAFARI_VERSION = "26.1"


# -- A scripted server -------------------------------------------------------------


def _smb2_negotiate_reply(dialect: int) -> bytes:
    header = struct.pack(
        "<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, b"\x00" * 16
    )
    body = struct.pack("<HHHH", 65, 1, dialect, 0) + b"\x00" * 56
    message = header + body
    return b"\x00" + len(message).to_bytes(3, "big") + message


def _smb1_negotiate_reply() -> bytes:
    message = b"\xffSMB\x72" + b"\x00" * 27 + b"\x11" + b"\x00" * 34 + b"\x00\x00"
    return b"\x00" + len(message).to_bytes(3, "big") + message


HTTP_401 = (
    b"HTTP/1.1 401 Unauthorized\r\nServer: Microsoft-IIS/7.5\r\n"
    b"WWW-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n"
)
HTTP_200 = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>"

SERVERS: dict[str, list[bytes] | None] = {
    # Answers the SMB1 negotiate with the SMB2 wildcard, then picks 3.1.1.
    "smb2": [_smb2_negotiate_reply(0x02FF), _smb2_negotiate_reply(0x0311)],
    # Answers the SMB1 negotiate in SMB1.
    "smb1": [_smb1_negotiate_reply()],
    "http-401": [HTTP_401],
    "http-200": [HTTP_200],
    # Accepts the connection and says nothing.
    "silent": [],
    # Refuses the connection.
    "refused": None,
}


class _ScriptedConnection:
    def __init__(self, replies: list[bytes], events: list[dict[str, Any]]) -> None:
        self._replies = list(replies)
        self._events = events
        self.reader = asyncio.StreamReader()

    # StreamWriter's surface, as connect_back uses it.
    def write(self, data: bytes) -> None:
        self._events.append({"write": data.hex()})
        if self._replies:
            reply = self._replies.pop(0)
            self._events.append({"reply_bytes": len(reply)})
            self.reader.feed_data(reply)

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        self._events.append({"close": True})
        self.reader.feed_eof()

    async def wait_closed(self) -> None:
        pass


def _recorder(server: str, events: list[dict[str, Any]]):
    async def open_connection(host: str, port: int):
        events.append({"connect": [host, port]})
        replies = SERVERS[server]
        if replies is None:
            raise ConnectionRefusedError
        connection = _ScriptedConnection(replies, events)
        return connection.reader, connection

    async def sleep(seconds: float) -> None:
        events.append({"pause_usec": round(seconds * 1_000_000)})

    return open_connection, sleep


def _fast(profile: ConnectBackProfile) -> ConnectBackProfile:
    # A silent server would otherwise hold the test for the reply timeout.
    from dataclasses import replace

    return replace(profile, reply_timeout_seconds=0.05)


CASES: dict[str, tuple[ConnectBackProfile, str, str, str]] = {
    # case: (platform clients, kind, host as the client was given it, server)
    "macos-smb": (MACOS_CLIENTS, KIND_SMB, f"{NAME}.local", "smb2"),
    "macos-smb-smb1-reply": (MACOS_CLIENTS, KIND_SMB, f"{NAME}.local", "smb1"),
    "macos-smb-silent": (MACOS_CLIENTS, KIND_SMB, f"{NAME}.local", "silent"),
    "macos-smb-refused": (MACOS_CLIENTS, KIND_SMB, f"{NAME}.local", "refused"),
    "macos-http-mdns": (MACOS_CLIENTS, KIND_HTTP, f"{NAME}.local", "http-401"),
    "macos-http-mdns-200": (MACOS_CLIENTS, KIND_HTTP, f"{NAME}.local", "http-200"),
    "linux-http-mdns": (LINUX_CLIENTS, KIND_HTTP, f"{NAME}.local", "http-401"),
    "linux-http-llmnr": (LINUX_CLIENTS, KIND_HTTP, NAME, "http-401"),
    "linux-http-silent": (LINUX_CLIENTS, KIND_HTTP, NAME, "silent"),
}


def test_every_client_a_platform_has_a_golden_case() -> None:
    covered = {(case.split("-")[0], kind) for case, (_, kind, _, _) in CASES.items()}
    expected = {
        (platform, kind)
        for platform, wire in (("macos", MACOS_WIRE), ("linux", LINUX_WIRE))
        for kind in (KIND_SMB, KIND_HTTP)
        if wire.connect_back.client(kind) is not None
    }
    assert covered == expected


def _check_golden(case: str, actual: dict[str, Any]) -> None:
    actual = json.loads(json.dumps(actual))
    path = GOLDEN_DIR / f"{case}.json"
    if os.environ.get(UPDATE_ENV) == "1":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(actual, indent=2) + "\n", encoding="utf-8")
    assert path.exists(), f"No golden file for {case}; generate it with {UPDATE_ENV}=1"
    expected = json.loads(path.read_text(encoding="utf-8"))
    assert actual == expected, (
        f"Decoy-visible output changed for {case}: what the sensor sends to a host that "
        f"answered its lookup is different. Confirm it is intentional and has had a "
        f"deception review, then rerun with {UPDATE_ENV}=1 and commit the golden diff "
        f"with the change."
    )


@pytest.mark.parametrize("case", sorted(CASES))
async def test_connection_matches_its_golden(case: str) -> None:
    profile, kind, host, server = CASES[case]
    events: list[dict[str, Any]] = []
    open_connection, sleep = _recorder(server, events)
    plan = ConnectPlan(
        kind=kind,
        host=host,
        delay=DRAW,
        hold=DRAW,
        salt=SALT,
        client_guid=CLIENT_GUID,
        own=frozenset(),
    )
    outcome = await connect_back(
        TARGET,
        plan,
        _fast(profile),
        version=SAFARI_VERSION if profile is MACOS_CLIENTS else profile.http.version_fallback,
        open_connection=open_connection,
        sleep=sleep,
    )
    _check_golden(
        case,
        {"kind": kind, "host": host, "server": server, "events": events, "outcome": outcome},
    )


def test_http_requests_read_as_text() -> None:
    """A readable copy of each request, so a review can see it at a glance."""
    for case in ("macos-http-mdns", "linux-http-mdns", "linux-http-llmnr"):
        recorded = json.loads((GOLDEN_DIR / f"{case}.json").read_text(encoding="utf-8"))
        request = bytes.fromhex(recorded["events"][1]["write"]).decode("ascii")
        assert request.startswith("GET / HTTP/1.1\r\nHost: ")
        assert request.endswith("\r\n\r\n")
