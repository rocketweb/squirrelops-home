"""What the tripwire's host does after one of its lookups is answered.

A host that looks a name up usually wants to reach it: once an address comes
back, the program that asked connects to it. Now and then, at a per-install
rate drawn before the lookup goes out, the sensor does the same with the
client a lookup like its own comes from: an SMB client for a lookup that
includes NetBIOS, a web browser for the others.

The connection only ever goes to the host that answered, at the address it
gave for itself, inside the configured LAN, and never to one of the sensor's
own addresses. It carries no credentials and no secrets: an SMB client
negotiates and stops before any session setup, and a browser asks for the
page and reads the reply. Every step has a timeout and a size limit, every
failure ends it quietly, and nothing it receives is kept or reported.

The bytes are data in ``ClientProfile`` so a capture review can compare and
adjust them per platform without touching the code that sends them.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import plistlib
import struct
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

KIND_SMB = "smb"
KIND_HTTP = "http"
KINDS = frozenset({KIND_SMB, KIND_HTTP})

GUID_BYTES = 16
SALT_BYTES = 32

# What a connection's run ended with, for tests and debug logs. Never stored.
OUTCOME_SKIPPED = "skipped"
OUTCOME_UNREACHABLE = "unreachable"
OUTCOME_NO_REPLY = "no_reply"
OUTCOME_DONE = "done"
OUTCOME_TIMED_OUT = "timed_out"

_NBSS_SESSION_MESSAGE = 0x00
_NBSS_MAX_LENGTH = 0x01FFFF
_SMB1_MAGIC = b"\xffSMB"
_SMB2_MAGIC = b"\xfeSMB"
_SMB1_NEGOTIATE = 0x72
_SMB1_DIALECT_MARKER = 0x02
_SMB2_HEADER_BYTES = 64
_SMB2_NEGOTIATE = 0x0000
_SMB2_NEGOTIATE_BODY = 36
_SMB2_WILDCARD_DIALECT = 0x02FF
_SMB2_DIALECT_311 = 0x0311
_CONTEXT_PREAUTH = 0x0001
_CONTEXT_ENCRYPTION = 0x0002
_CONTEXT_SIGNING = 0x0008
_HTTP_HEADER_END = b"\r\n\r\n"
_READ_CHUNK = 4096


# -- Profiles -----------------------------------------------------------------


@dataclass(frozen=True)
class SmbClientProfile:
    """The negotiate an SMB client sends before it authenticates.

    ``multi_protocol_dialects`` non-empty means the client opens with an SMB1
    negotiate offering those dialect strings, and sends its SMB2 negotiate
    only when the server answers with the SMB2 wildcard dialect. Empty means
    it opens with the SMB2 negotiate.
    """

    port: int
    multi_protocol_dialects: tuple[str, ...]
    smb1_flags: int
    smb1_flags2: int
    smb1_pid: int
    smb1_tid: int
    smb1_uid: int
    smb1_mid: int
    dialects: tuple[int, ...]
    security_mode: int
    capabilities: int
    process_id: int
    credit_charge: int
    credit_request: int
    preauth_hashes: tuple[int, ...]
    ciphers: tuple[int, ...]
    signing_algorithms: tuple[int, ...]
    # Seconds from the last reply to the close, low and high.
    hold_seconds: tuple[float, float]


@dataclass(frozen=True)
class HttpClientProfile:
    """The first request a program sends to ``http://HOST/``.

    Header values may hold ``{host}`` and ``{version}``. ``version_source``
    names where the client's version is read on this host (``safari``), or
    is empty to always use ``version_fallback``.
    """

    port: int
    request_line: str
    headers: tuple[tuple[str, str], ...]
    lowercase_host: bool
    version_source: str
    version_fallback: str
    hold_seconds: tuple[float, float]


@dataclass(frozen=True)
class ConnectBackProfile:
    """A platform's clients, with the timing and limits every connection keeps."""

    smb: SmbClientProfile | None
    http: HttpClientProfile | None
    # Seconds from the answer to the connection attempt, low and high.
    delay_seconds: tuple[float, float]
    connect_timeout_seconds: float
    reply_timeout_seconds: float
    deadline_seconds: float
    max_reply_bytes: int

    def __post_init__(self) -> None:
        low, high = self.delay_seconds
        if not 0 <= low <= high:
            raise ValueError("connect delay must be a non-negative range")
        holds = [client.hold_seconds for client in (self.smb, self.http) if client]
        if any(not 0 <= h_low <= h_high for h_low, h_high in holds):
            raise ValueError("hold must be a non-negative range")
        longest = high + self.connect_timeout_seconds + 2 * self.reply_timeout_seconds
        longest += max((h_high for _, h_high in holds), default=0.0)
        if longest > self.deadline_seconds:
            raise ValueError("every step must fit inside the deadline")
        if not 0 < self.max_reply_bytes <= _NBSS_MAX_LENGTH:
            raise ValueError("reply limit out of range")

    def client(self, kind: str) -> SmbClientProfile | HttpClientProfile | None:
        if kind == KIND_SMB:
            return self.smb
        if kind == KIND_HTTP:
            return self.http
        return None


# -- Per platform ---------------------------------------------------------------

# What a Mac's own clients send to an answered name. The SMB client is
# smbfs: with the default settings it opens with an SMB1 negotiate that
# offers SMB2, then sends its SMB2 negotiate, with the host's client GUID and
# the 3.1.1 contexts (SHA-512 preauth, its ciphers, AES-GMAC signing listed
# before AES-CMAC); compression is off by default, so it sends no
# compression context. The browser is Safari, at the host's installed
# version. Pending the macOS capture, which may change any value here.
MACOS_CLIENTS = ConnectBackProfile(
    smb=SmbClientProfile(
        port=445,
        multi_protocol_dialects=("NT LM 0.12", "SMB 2.002", "SMB 2.???"),
        smb1_flags=0x08,
        smb1_flags2=0xC801,
        smb1_pid=1,
        smb1_tid=0xFFFF,
        smb1_uid=0xFFFF,
        smb1_mid=0,
        dialects=(0x0202, 0x0210, 0x0300, 0x0302, 0x0311),
        security_mode=0x0001,
        capabilities=0x0000007F,
        process_id=0xFEFF,
        credit_charge=0,
        credit_request=0,
        preauth_hashes=(0x0001,),
        ciphers=(0x0002, 0x0001, 0x0004, 0x0003),
        signing_algorithms=(0x0002, 0x0001),
        hold_seconds=(0.05, 0.6),
    ),
    http=HttpClientProfile(
        port=80,
        request_line="GET / HTTP/1.1",
        headers=(
            ("Host", "{host}"),
            ("Upgrade-Insecure-Requests", "1"),
            ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            (
                "User-Agent",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                "(KHTML, like Gecko) Version/{version} Safari/605.1.15",
            ),
            ("Accept-Language", "en-US,en;q=0.9"),
            ("Accept-Encoding", "gzip, deflate"),
            ("Connection", "keep-alive"),
        ),
        lowercase_host=True,
        version_source="safari",
        version_fallback="26.1",
        hold_seconds=(1.0, 4.0),
    ),
    delay_seconds=(0.002, 0.025),
    connect_timeout_seconds=6.0,
    reply_timeout_seconds=4.0,
    deadline_seconds=20.0,
    max_reply_bytes=64 * 1024,
)
# A Linux host's lookups come from programs that resolve through glibc; the
# common one to fetch a page by name is curl. Linux sends no NetBIOS, so it
# has no SMB client here.
LINUX_CLIENTS = ConnectBackProfile(
    smb=None,
    http=HttpClientProfile(
        port=80,
        request_line="GET / HTTP/1.1",
        headers=(
            ("Host", "{host}"),
            ("User-Agent", "curl/{version}"),
            ("Accept", "*/*"),
        ),
        lowercase_host=False,
        version_source="",
        version_fallback="8.5.0",
        hold_seconds=(0.0, 0.01),
    ),
    delay_seconds=(0.001, 0.01),
    connect_timeout_seconds=6.0,
    reply_timeout_seconds=4.0,
    deadline_seconds=20.0,
    max_reply_bytes=64 * 1024,
)


# -- The plan a lookup carries ------------------------------------------------


@dataclass(frozen=True)
class ConnectPlan:
    """A connection drawn before its lookup is sent, used only if answered.

    ``delay`` and ``hold`` are uniform draws in [0, 1) that the transport
    maps onto the platform's ranges. ``salt`` fills the per-connection random
    fields, and ``client_guid`` is the install's own stable client ID.
    ``own`` holds the sensor's addresses, which are never connected to.
    """

    kind: str
    host: str
    delay: float
    hold: float
    salt: bytes
    client_guid: bytes
    own: frozenset[str]

    def __post_init__(self) -> None:
        if self.kind not in KINDS:
            raise ValueError("unknown connect kind")
        if not 0.0 <= self.delay < 1.0 or not 0.0 <= self.hold < 1.0:
            raise ValueError("connect draws must be in [0, 1)")
        if len(self.salt) != SALT_BYTES or len(self.client_guid) != GUID_BYTES:
            raise ValueError("connect random fields have the wrong length")

    def to_params(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "host": self.host,
            "delay": self.delay,
            "hold": self.hold,
            "salt": self.salt.hex(),
            "client_guid": self.client_guid.hex(),
            "own": sorted(self.own),
        }

    @classmethod
    def from_params(cls, params: Any, *, max_own: int = 64) -> ConnectPlan:
        """Rebuild a plan from RPC params, rejecting anything out of shape."""
        if not isinstance(params, dict) or set(params) != {
            "kind",
            "host",
            "delay",
            "hold",
            "salt",
            "client_guid",
            "own",
        }:
            raise ValueError("invalid connect plan")
        kind, host, own = params["kind"], params["host"], params["own"]
        delay, hold = params["delay"], params["hold"]
        salt, guid = params["salt"], params["client_guid"]
        if not isinstance(kind, str) or not isinstance(host, str) or len(host) > 64:
            raise ValueError("invalid connect plan")
        if any(isinstance(v, bool) or not isinstance(v, (int, float)) for v in (delay, hold)):
            raise ValueError("invalid connect plan")
        if not isinstance(salt, str) or not isinstance(guid, str):
            raise ValueError("invalid connect plan")
        if not isinstance(own, list) or len(own) > max_own:
            raise ValueError("invalid connect plan")
        addresses = set()
        for item in own:
            if not isinstance(item, str):
                raise ValueError("invalid connect plan")
            addresses.add(str(ipaddress.ip_address(item)))
        try:
            salt_bytes, guid_bytes = bytes.fromhex(salt), bytes.fromhex(guid)
        except ValueError as exc:
            raise ValueError("invalid connect plan") from exc
        return cls(
            kind=kind,
            host=host,
            delay=float(delay),
            hold=float(hold),
            salt=salt_bytes,
            client_guid=guid_bytes,
            own=frozenset(addresses),
        )


def connect_target(
    source_ip: str, address: str, *, lan: str | None, own: Iterable[str]
) -> str | None:
    """The address to connect to for one answer, or None to stay away.

    Only the host that answered, at the address it gave for itself, inside
    the configured IPv4 LAN, not the LAN's network or broadcast address, and
    never one of the sensor's own addresses.
    """
    if not lan:
        return None
    try:
        network = ipaddress.IPv4Network(lan, strict=False)
        target = ipaddress.IPv4Address(address)
        source = ipaddress.IPv4Address(source_ip)
    except (ValueError, TypeError):
        return None
    if target != source or target not in network:
        return None
    if network.prefixlen < 31 and target in (network.network_address, network.broadcast_address):
        return None
    if target.is_loopback or target.is_multicast or target.is_unspecified or target.is_reserved:
        return None
    mine = set()
    for item in own:
        try:
            mine.add(ipaddress.ip_address(item))
        except (ValueError, TypeError):
            continue
    if target in mine:
        return None
    return str(target)


# -- Bytes --------------------------------------------------------------------


def nbss_frame(message: bytes) -> bytes:
    """A NetBIOS session service message, as SMB over TCP 445 frames it."""
    if len(message) > _NBSS_MAX_LENGTH:
        raise ValueError("SMB message too long")
    return bytes([_NBSS_SESSION_MESSAGE]) + len(message).to_bytes(3, "big")


def build_smb1_negotiate(client: SmbClientProfile) -> bytes:
    """The SMB1 negotiate that offers SMB2, framed for TCP."""
    dialects = b"".join(
        bytes([_SMB1_DIALECT_MARKER]) + dialect.encode("ascii") + b"\x00"
        for dialect in client.multi_protocol_dialects
    )
    header = struct.pack(
        "<4sBIBHH8sHHHHH",
        _SMB1_MAGIC,
        _SMB1_NEGOTIATE,
        0,
        client.smb1_flags,
        client.smb1_flags2,
        0,
        b"\x00" * 8,
        0,
        client.smb1_tid,
        client.smb1_pid,
        client.smb1_uid,
        client.smb1_mid,
    )
    message = header + b"\x00" + struct.pack("<H", len(dialects)) + dialects
    return nbss_frame(message) + message


def _pad8(data: bytes) -> bytes:
    return data + b"\x00" * (-len(data) % 8)


def _negotiate_context(kind: int, data: bytes) -> bytes:
    return struct.pack("<HHI", kind, len(data), 0) + data


def build_smb2_negotiate(
    client: SmbClientProfile, *, message_id: int, client_guid: bytes, salt: bytes
) -> bytes:
    """The SMB2 negotiate, with 3.1.1 negotiate contexts when 3.1.1 is offered."""
    if len(client_guid) != GUID_BYTES or len(salt) != SALT_BYTES:
        raise ValueError("SMB negotiate random fields have the wrong length")
    header = struct.pack(
        "<4sHHIHHIIQIIQ16s",
        _SMB2_MAGIC,
        _SMB2_HEADER_BYTES,
        client.credit_charge,
        0,
        _SMB2_NEGOTIATE,
        client.credit_request,
        0,
        0,
        message_id,
        client.process_id,
        0,
        0,
        b"\x00" * 16,
    )
    dialects = b"".join(struct.pack("<H", dialect) for dialect in client.dialects)
    contexts: list[bytes] = []
    if _SMB2_DIALECT_311 in client.dialects:
        contexts.append(
            _negotiate_context(
                _CONTEXT_PREAUTH,
                struct.pack("<HH", len(client.preauth_hashes), len(salt))
                + b"".join(struct.pack("<H", h) for h in client.preauth_hashes)
                + salt,
            )
        )
        if client.ciphers:
            contexts.append(
                _negotiate_context(
                    _CONTEXT_ENCRYPTION,
                    struct.pack("<H", len(client.ciphers))
                    + b"".join(struct.pack("<H", c) for c in client.ciphers),
                )
            )
        if client.signing_algorithms:
            contexts.append(
                _negotiate_context(
                    _CONTEXT_SIGNING,
                    struct.pack("<H", len(client.signing_algorithms))
                    + b"".join(struct.pack("<H", s) for s in client.signing_algorithms),
                )
            )
    fixed_length = _SMB2_HEADER_BYTES + _SMB2_NEGOTIATE_BODY + len(dialects)
    if contexts:
        context_offset = fixed_length + (-fixed_length % 8)
        tail = struct.pack("<IHH", context_offset, len(contexts), 0)
    else:
        tail = struct.pack("<Q", 0)
    body = (
        struct.pack(
            "<HHHHI16s",
            _SMB2_NEGOTIATE_BODY,
            len(client.dialects),
            client.security_mode,
            0,
            client.capabilities,
            client_guid,
        )
        + tail
        + dialects
    )
    message = header + body
    if contexts:
        message = _pad8(message) + b"".join(_pad8(c) for c in contexts[:-1]) + contexts[-1]
    return nbss_frame(message) + message


def http_host(client: HttpClientProfile, host: str) -> str:
    return host.lower() if client.lowercase_host else host


def build_http_request(client: HttpClientProfile, *, host: str, version: str) -> bytes:
    """The client's first request for ``http://HOST/``."""
    values = {"host": http_host(client, host), "version": version}
    lines = [client.request_line]
    lines += [f"{name}: {value.format(**values)}" for name, value in client.headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")


# -- Client versions ------------------------------------------------------------

_SAFARI_INFO = Path("/Applications/Safari.app/Contents/Info.plist")


def client_version(client: HttpClientProfile, *, safari_info: Path = _SAFARI_INFO) -> str:
    """The version this host's own client would report, else the fallback."""
    if client.version_source == "safari":
        try:
            with safari_info.open("rb") as handle:
                info = plistlib.load(handle)
            version = info.get("CFBundleShortVersionString")
        except (OSError, ValueError, plistlib.InvalidFileException):
            version = None
        if isinstance(version, str) and version.replace(".", "").isdigit() and len(version) <= 16:
            return version
    return client.version_fallback


# -- Connecting -----------------------------------------------------------------

OpenConnection = Callable[..., Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]
Sleep = Callable[[float], Awaitable[Any]]


def _span(bounds: tuple[float, float], draw: float) -> float:
    low, high = bounds
    return low + (high - low) * draw


async def _read_nbss(
    reader: asyncio.StreamReader, *, timeout: float, limit: int
) -> bytes | None:
    """One SMB reply, or None if none came, it was too long, or it was not one."""
    try:
        async with asyncio.timeout(timeout):
            head = await reader.readexactly(4)
            if head[0] != _NBSS_SESSION_MESSAGE:
                return None
            length = int.from_bytes(head[1:], "big")
            if length > limit:
                return None
            return await reader.readexactly(length)
    except (TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
        return None


def _wants_smb2_negotiate(reply: bytes) -> bool:
    """Whether an SMB1 negotiate's reply asks the client for an SMB2 negotiate."""
    if len(reply) < _SMB2_HEADER_BYTES + 6 or reply[:4] != _SMB2_MAGIC:
        return False
    (dialect,) = struct.unpack_from("<H", reply, _SMB2_HEADER_BYTES + 4)
    return dialect == _SMB2_WILDCARD_DIALECT


async def _read_http_reply(
    reader: asyncio.StreamReader, *, timeout: float, limit: int
) -> bool:
    """Read one reply up to the limit; True if anything came back."""
    received = bytearray()
    try:
        async with asyncio.timeout(timeout):
            while len(received) < limit:
                chunk = await reader.read(min(_READ_CHUNK, limit - len(received)))
                if not chunk:
                    break
                received += chunk
                if _http_reply_complete(bytes(received)):
                    break
    except (TimeoutError, ConnectionError, OSError):
        pass
    return bool(received)


def _http_reply_complete(data: bytes) -> bool:
    end = data.find(_HTTP_HEADER_END)
    if end < 0:
        return False
    head = data[:end].decode("latin-1", "replace").lower().split("\r\n")
    body = len(data) - end - len(_HTTP_HEADER_END)
    for line in head[1:]:
        name, _, value = line.partition(":")
        if name.strip() == "content-length":
            try:
                return body >= int(value.strip())
            except ValueError:
                return True
        if name.strip() == "transfer-encoding" and "chunked" in value:
            return data.endswith(b"0\r\n\r\n")
    status = head[0].split(" ")
    # A reply with no length and no chunks runs to the close; 1xx, 204 and
    # 304 have no body at all.
    return len(status) > 1 and (status[1].startswith("1") or status[1] in ("204", "304"))


async def connect_back(
    target: str,
    plan: ConnectPlan,
    profile: ConnectBackProfile,
    *,
    version: str = "",
    open_connection: OpenConnection = asyncio.open_connection,
    sleep: Sleep = asyncio.sleep,
) -> str:
    """Connect to ``target`` as the plan's client would, then close.

    Bounded by the profile's deadline in all; any failure ends it quietly.
    """
    client = profile.client(plan.kind)
    if client is None:
        return OUTCOME_SKIPPED
    try:
        async with asyncio.timeout(profile.deadline_seconds):
            return await _connect(target, plan, profile, client, version, open_connection, sleep)
    except TimeoutError:
        return OUTCOME_TIMED_OUT


async def _connect(
    target: str,
    plan: ConnectPlan,
    profile: ConnectBackProfile,
    client: SmbClientProfile | HttpClientProfile,
    version: str,
    open_connection: OpenConnection,
    sleep: Sleep,
) -> str:
    try:
        async with asyncio.timeout(profile.connect_timeout_seconds):
            reader, writer = await open_connection(target, client.port)
    except (TimeoutError, ConnectionError, OSError):
        return OUTCOME_UNREACHABLE
    replied = False
    try:
        limit = profile.max_reply_bytes
        wait = profile.reply_timeout_seconds
        if isinstance(client, SmbClientProfile):
            message_id = 0
            if client.multi_protocol_dialects:
                writer.write(build_smb1_negotiate(client))
                await writer.drain()
                reply = await _read_nbss(reader, timeout=wait, limit=limit)
                replied = reply is not None
                go_on = reply is not None and _wants_smb2_negotiate(reply)
                message_id = 1
            else:
                go_on = True
            if go_on:
                writer.write(
                    build_smb2_negotiate(
                        client,
                        message_id=message_id,
                        client_guid=plan.client_guid,
                        salt=plan.salt,
                    )
                )
                await writer.drain()
                replied = await _read_nbss(reader, timeout=wait, limit=limit) is not None
        else:
            writer.write(build_http_request(client, host=plan.host, version=version))
            await writer.drain()
            replied = await _read_http_reply(reader, timeout=wait, limit=limit)
        if replied:
            await sleep(_span(client.hold_seconds, plan.hold))
    except (ConnectionError, OSError):
        pass
    finally:
        writer.close()
        try:
            async with asyncio.timeout(profile.reply_timeout_seconds):
                await writer.wait_closed()
        except (TimeoutError, ConnectionError, OSError):
            pass
    return OUTCOME_DONE if replied else OUTCOME_NO_REPLY


class ConnectBack:
    """One lookup's connection: started by its first usable answer, at most once."""

    def __init__(
        self,
        plan: ConnectPlan,
        profile: ConnectBackProfile,
        *,
        lan: str | None,
        version: Callable[[HttpClientProfile], str] = client_version,
        open_connection: OpenConnection = asyncio.open_connection,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._plan = plan
        self._profile = profile
        self._lan = lan
        self._version = version
        self._open = open_connection
        self._sleep = sleep
        self._task: asyncio.Task[str] | None = None
        self.target: str | None = None

    def offer(self, source_ip: str, address: str) -> None:
        """An answer arrived: connect to it if it is the first one that may be."""
        if self._task is not None or self._profile.client(self._plan.kind) is None:
            return
        target = connect_target(source_ip, address, lan=self._lan, own=self._plan.own)
        if target is None:
            return
        self.target = target
        self._task = asyncio.get_running_loop().create_task(self._run(target))

    async def _run(self, target: str) -> str:
        await self._sleep(_span(self._profile.delay_seconds, self._plan.delay))
        client = self._profile.client(self._plan.kind)
        version = self._version(client) if isinstance(client, HttpClientProfile) else ""
        return await connect_back(
            target,
            self._plan,
            self._profile,
            version=version,
            open_connection=self._open,
            sleep=self._sleep,
        )

    async def finish(self) -> str:
        """Wait for the connection, if one started, and say how it ended."""
        if self._task is None:
            return OUTCOME_SKIPPED
        try:
            outcome = await self._task
        except asyncio.CancelledError:
            if not self._task.cancelled():
                raise
            return OUTCOME_SKIPPED
        except Exception as exc:  # A failure here must never reach the round.
            logger.debug("Name-probe connection failed: %s", type(exc).__name__)
            return OUTCOME_UNREACHABLE
        logger.debug("Name-probe connection ended: %s", outcome)
        return outcome

    def cancel(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
