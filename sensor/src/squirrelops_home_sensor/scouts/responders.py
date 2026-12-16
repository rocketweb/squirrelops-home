"""Bounded, transport-independent exchanges over approved local samples."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Protocol

from squirrelops_home_sensor.scouts.captures import GREETING

MAX_INPUT = 8192
MAX_REPLY = 8192
MAX_STEPS = 8
FTP_FEAT = "ftp:FEAT"
FTP_SYST = "ftp:SYST"
FTP_QUIT = "ftp:QUIT"
OPTIONS = "rtsp:OPTIONS"
DESCRIBE = "rtsp:DESCRIBE"
_CSEQ = re.compile(rb"(?im)^(cseq:[ \t]*)([0-9]{1,10})(?=\r$)")


@dataclass(frozen=True)
class State:
    pending: bytes = b""
    consumed: int = 0
    steps: int = 0
    closed: bool = False


@dataclass(frozen=True)
class GateResult:
    accepted: bool
    reason: str


class Responder(Protocol):
    protocol: str
    required_probes: tuple[str, ...]

    def gate(self, captures: Mapping[str, bytes]) -> GateResult: ...

    def step(self, state: State, data: bytes) -> tuple[State, bytes, list[str]]: ...


def _ftp(data: bytes, code: bytes) -> bool:
    if not data.endswith(b"\r\n") or not 0 < len(data) <= MAX_REPLY:
        return False
    lines = data[:-2].split(b"\r\n")
    return (
        lines[-1].startswith(code + b" ")
        and (len(lines) == 1 or lines[0].startswith(code + b"-"))
        and not any(line.startswith(code + b" ") for line in lines[:-1])
        and all(b"\n" not in line and b"\r" not in line and len(line) <= 510 for line in lines)
    )


_SSH_IDENT = re.compile(rb"SSH-(?:2\.0|1\.99)-[!-~]+(?: [ -~]*)?\r?\n")


def greeting_frame(data: bytes) -> bytes:
    """SSH identification ends at LF even when another packet shares the read."""
    if data.startswith(b"SSH-"):
        first, end, _ = data[:255].partition(b"\n")
        return first + end if end and _SSH_IDENT.fullmatch(first + end) else b""
    if b"SSH-".startswith(data):
        return b""
    return data


def complete_greeting(data: bytes) -> bool:
    """A continued 220 must include its terminator, even when TCP fragments it."""
    if data != greeting_frame(data):
        return False
    if data.startswith((b"220-", b"220 ")):
        return _ftp(data, b"220")
    return 0 < len(data) <= 512


async def greeting(reader, *, ftp: bool) -> bytes:
    """Read at most one greeting from an existing stream. Send nothing."""
    data = bytearray()
    limit = MAX_REPLY if ftp else 512
    while len(data) < limit:
        piece = await reader.read(min(512, limit - len(data)))
        if not piece:
            break
        data.extend(piece)
        if data.startswith(b"SSH-") or b"SSH-".startswith(data):
            if b"\n" in data or len(data) >= 255:
                return greeting_frame(bytes(data))
            continue
        if not ftp:
            break
        if b"\r\n" in data:
            if not data.startswith(b"220-") or b"\r\n220 " in data:
                if data.endswith(b"\r\n"):
                    break
    return greeting_frame(bytes(data))


def _headers(data: bytes) -> dict[bytes, bytes] | None:
    if not data.endswith(b"\r\n\r\n") or len(data) > MAX_REPLY:
        return None
    fields = {}
    for line in data[:-4].split(b"\r\n")[1:]:
        key, sep, value = line.partition(b":")
        key = key.lower()
        if (
            not sep
            or key in fields
            or not re.fullmatch(rb"[\w-]+", key)
            or b"\n" in value
            or b"\r" in value
        ):
            return None
        fields[key] = value.strip()
    if fields.get(b"content-length", b"0") != b"0" or b"transfer-encoding" in fields:
        return None
    if not re.fullmatch(rb"[0-9]{1,10}", fields.get(b"cseq", b"")):
        return None
    return fields


def valid_sample(probe: str, data: bytes) -> bool:
    if probe in (FTP_FEAT, FTP_SYST, FTP_QUIT):
        return _ftp(data, {FTP_FEAT: b"211", FTP_SYST: b"215", FTP_QUIT: b"221"}[probe])
    if probe not in (OPTIONS, DESCRIBE):
        return False
    fields = _headers(data)
    if not fields or len(_CSEQ.findall(data)) != 1:
        return False
    if probe == OPTIONS:
        return data.startswith(b"RTSP/1.0 200 ") and bool(fields.get(b"public"))
    # A captured challenge with a nonce cannot be reused.
    return data.startswith(b"RTSP/1.0 401 ") and bool(
        re.fullmatch(rb'(?i)Basic realm="[^"\r\n]{1,128}"', fields.get(b"www-authenticate", b""))
    )


@dataclass(frozen=True)
class Exchange:
    protocol: str
    required_probes: tuple[str, ...]
    replies: Mapping[str, bytes]

    def gate(self, captures: Mapping[str, bytes]) -> GateResult:
        for key in self.required_probes:
            raw = captures.get(key)
            if not raw:
                return GateResult(False, "missing sample")
            if not (_ftp(raw, b"220") if key == GREETING else valid_sample(key, raw)):
                return GateResult(False, "unsupported sample")
        return GateResult(True, "matched")

    def step(self, state: State, data: bytes) -> tuple[State, bytes, list[str]]:
        if state.closed or len(data) > MAX_INPUT - state.consumed:
            return replace(state, pending=b"", closed=True), b"", []
        pending = state.pending + data
        consumed = state.consumed + len(data)
        steps = state.steps
        output = bytearray()
        events = []
        end = b"\r\n" if self.protocol == "ftp" else b"\r\n\r\n"
        while end in pending and steps < MAX_STEPS:
            message, _, pending = pending.partition(end)
            steps += 1
            if self.protocol == "ftp":
                key = {b"FEAT": FTP_FEAT, b"SYST": FTP_SYST, b"QUIT": FTP_QUIT}.get(message.upper())
                reply = self.replies.get(key) if key else None
            else:
                header = _headers(message + end)
                line = message.partition(b"\r\n")[0].split(b" ")
                if (
                    not header
                    or len(line) != 3
                    or line[2] != b"RTSP/1.0"
                    or b"authorization" in header
                ):
                    break
                key = {b"OPTIONS": OPTIONS, b"DESCRIBE": DESCRIBE}.get(line[0])
                reply = self.replies.get(key) if key else None
                if reply:
                    reply = _CSEQ.sub(lambda m, seq=header[b"cseq"]: m[1] + seq, reply, count=1)
            if not reply or not key:
                break
            output.extend(reply)
            events.append(key)
            if key == FTP_QUIT or b"\r\nconnection: close\r\n" in reply.lower():
                break
        else:
            if consumed < MAX_INPUT and steps < MAX_STEPS:
                return State(pending, consumed, steps), bytes(output), events
        return State(b"", consumed, steps, True), bytes(output), events


def select(captures: Mapping[str, bytes]) -> Exchange | None:
    if GREETING in captures:
        exchange = Exchange("ftp", (GREETING, FTP_FEAT, FTP_SYST, FTP_QUIT), captures)
    else:
        exchange = Exchange("rtsp", (OPTIONS, DESCRIBE), captures)
    return exchange if exchange.gate(captures).accepted else None


@dataclass(frozen=True)
class MQTT:
    """A CONNECT-only endpoint. Never buffer or inspect the client payload."""

    protocol: str = "mqtt"
    required_probes: tuple[str, ...] = ()

    def gate(self, captures: Mapping[str, bytes]) -> GateResult:
        return GateResult(not captures, "No greeting expected")

    def step(self, state: State, data: bytes) -> tuple[State, bytes, list[str]]:
        consumed = state.consumed + len(data)
        closed = State(consumed=min(consumed, MAX_INPUT), steps=1, closed=True)
        if state.closed or consumed > MAX_INPUT:
            return closed, b"", []
        # Only the fixed header, protocol name, level and flags survive
        # fragmentation. Remaining Length fits two bytes within the budget.
        header = state.pending + data[: max(0, 11 - len(state.pending))]
        incomplete = State(pending=header, consumed=consumed)
        if not header:
            return incomplete, b"", []
        if header[0] != 0x10:
            return closed, b"", []
        if len(header) < 2:
            return incomplete, b"", []
        length = header[1] & 127
        start = 2
        if header[1] & 128:
            if len(header) < 3:
                return incomplete, b"", []
            if not 1 <= header[2] < 128:
                return closed, b"", []
            length += header[2] * 128
            start = 3
        if length < 12 or start + length > MAX_INPUT or consumed > start + length:
            return closed, b"", []
        if len(header) < start + 8:
            return incomplete, b"", []
        if header[start : start + 6] != b"\x00\x04MQTT":
            return closed, b"", []
        level, flags = header[start + 6 : start + 8]
        if level not in (4, 5) or flags & 1 or (level == 5 and length < 13):
            return closed, b"", []
        if (flags & 0x18) == 0x18 or (not flags & 4 and flags & 0x38):
            return closed, b"", []
        if consumed < start + length:
            return incomplete, b"", []
        # MQTT 3.1.1 and 5.0, section 3.2. A refusal never creates a session.
        reply = b"\x20\x02\x00\x05" if level == 4 else b"\x20\x03\x00\x87\x00"
        return closed, reply, ["mqtt:CONNECT"]
