"""Node's ``http`` server, as the emulator's transport for an Express app.

Parsing, errors, connection reuse, and timeouts follow what Node 24 and 26
(llhttp in strict mode) were captured doing on 2026-12-04. The app decides the
response; this module frames it, adds ``Date`` and the connection headers, and
answers the requests Node answers itself: a bare 400 for anything llhttp
rejects, 431 past its header limits, 413 past its chunk extension limit,
Node's own 400 for an HTTP/1.1 request without ``Host``, 417 for an unknown
``Expect``, a dropped socket for ``CONNECT``, and 408 when a request does not
arrive in time.

Timeouts are Node's defaults. ``headersTimeout`` (60 s) and ``requestTimeout``
(300 s) are enforced by a check that runs every 30 s from when the server
started listening, so a 408 lands on that grid. A kept-alive connection whose
next request has not finished its headers 6 s after the last response is closed
without an answer.

Every request is reported to the emulator's callback once, with bounded
metadata, as the stdlib transport reports it: when it completes, when its body
reaches the kept prefix, when it fails to parse, or when it is still incomplete
``REQUEST_TIMEOUT_SECONDS`` after it started, whichever comes first. That last
report does not close the connection; Node would not. A kept-alive connection
that closes with nothing sent after a response reports nothing.
"""

from __future__ import annotations

import logging
import re
import socket
import socketserver
import threading
import time
from dataclasses import dataclass, field
from email.utils import formatdate
from typing import TYPE_CHECKING

from clownpeanuts.services.http import emulator as _emulator

if TYPE_CHECKING:
    from clownpeanuts.services.http.express import ExpressApp, Response

logger = logging.getLogger(__name__)

# Node's http.METHODS; any other method is a parse error.
NODE_METHODS = frozenset(
    {
        "ACL",
        "BIND",
        "CHECKOUT",
        "CONNECT",
        "COPY",
        "DELETE",
        "GET",
        "HEAD",
        "LINK",
        "LOCK",
        "M-SEARCH",
        "MERGE",
        "MKACTIVITY",
        "MKCALENDAR",
        "MKCOL",
        "MOVE",
        "NOTIFY",
        "OPTIONS",
        "PATCH",
        "POST",
        "PROPFIND",
        "PROPPATCH",
        "PURGE",
        "PUT",
        "QUERY",
        "REBIND",
        "REPORT",
        "SEARCH",
        "SOURCE",
        "SUBSCRIBE",
        "TRACE",
        "UNBIND",
        "UNLINK",
        "UNLOCK",
        "UNSUBSCRIBE",
    }
)
# The URL plus every header name and value must stay under this many bytes.
NODE_MAX_HEADER_SIZE = 16384
NODE_MAX_HEADERS = 1000
# The bytes of one chunk's extension names and values may not pass this.
NODE_MAX_CHUNK_EXTENSIONS_SIZE = 16384
NODE_KEEP_ALIVE_ADVERTISED_SECONDS = 5
# Node 24 and 26 close an idle kept-alive connection about a second after the
# advertised timeout, and partial data does not extend it.
NODE_KEEP_ALIVE_IDLE_SECONDS = 6
NODE_HEADERS_TIMEOUT_SECONDS = 60
NODE_REQUEST_TIMEOUT_SECONDS = 300
NODE_CHECK_INTERVAL_SECONDS = 30
# Node accepts every connection. A decoy still needs a ceiling, so it is set
# well above what an idle-connection hold can cheaply reach; with Node's
# timeouts a connection can keep its slot for about five and a half minutes.
# The sensor raises its open-file limit at startup to make room for it.
NODE_MAX_CONNECTIONS = 256
# Node's default listen backlog.
NODE_LISTEN_BACKLOG = 511
_ACCEPTED_VERSIONS = {(0, 9), (1, 0), (1, 1), (2, 0)}

_BAD_REQUEST = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"
_TOO_LARGE = b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n"
_TIMED_OUT = b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n"
_EXTENSIONS_TOO_LARGE = b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\n\r\n"

_REQUEST_LINE = re.compile(rb"^([A-Z][A-Z-]*) +([\x21-\x7e]+)(?: (?:HTTP/(\d)\.(\d)))?\r\n$")
_HEADER_LINE = re.compile(
    rb"^([!#$%&'*+.^_`|~0-9A-Za-z-]+):[ \t]*"
    rb"((?:[\t\x20-\x7e\x80-\xff]*[\x21-\x7e\x80-\xff])?)[ \t]*\r\n$"
)
_METHOD_PREFIX = re.compile(rb"[A-Za-z-]{1,32}")
# llhttp's URL grammar: origin form, "*", or an absolute URL whose authority
# holds only these characters and is not followed directly by a fragment.
_AUTHORITY = rb"[A-Za-z0-9\-._~!$&'()*+,;=:@\[\]%]*"
_ABSOLUTE_TARGET = re.compile(rb"[A-Za-z]+://" + _AUTHORITY + rb"(?:[/?]|$)")
# CONNECT names a host and port instead.
_AUTHORITY_TARGET = re.compile(_AUTHORITY)
_METHOD_PREFIXES = frozenset(
    method[:length].encode("ascii") for method in NODE_METHODS for length in range(len(method) + 1)
)
_BAD_TARGET_BYTE = re.compile(rb"[^\x21-\x7e ]")
_DIGITS = re.compile(r"\d+")
_CONTINUE = re.compile(r"(?:^|\W)100-continue(?:$|\W)", re.IGNORECASE)
_CHUNKED = re.compile(r"(?:^|\W)chunked(?:$|\W)", re.IGNORECASE)
_HEX_RUN = re.compile(rb"[0-9A-Fa-f]+")
_TOKEN_RUN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
# A quoted chunk extension value: qdtext, and the byte after a backslash.
_QDTEXT_RUN = re.compile(rb"[\t \x21\x23-\x5b\x5d-\x7e\x80-\xff]+")
_QUOTED_PAIR_BYTES = frozenset(b"\t" + bytes(range(0x20, 0x7F)) + bytes(range(0x80, 0x100)))
_OWS_RUN = re.compile(rb"[ \t]+")
# The runs each chunk extension state consumes in one step.
_EXTENSION_RUNS = {
    "name-start": _TOKEN_RUN,
    "name": _TOKEN_RUN,
    "value": _TOKEN_RUN,
    "quoted": _QDTEXT_RUN,
}
_FIELD_VALUE_RUN = re.compile(rb"[\t\x20-\x7e\x80-\xff]+")
_CR, _LF = 0x0D, 0x0A
# llhttp keeps Content-Length and each chunk size in an unsigned 64-bit field
# and rejects a value that overflows it. Leading zeros never overflow.
_LLHTTP_LENGTH_LIMIT = 2**64 - 1
_LLHTTP_LENGTH_DIGITS = {10: len(str(_LLHTTP_LENGTH_LIMIT)), 16: len(f"{_LLHTTP_LENGTH_LIMIT:x}")}


class _PeerClosedError(Exception):
    """The peer closed or reset the connection."""


class _DeadlineError(Exception):
    """The current phase's deadline passed."""


class _ParseError(Exception):
    def __init__(self, response: bytes) -> None:
        super().__init__(response)
        self.response = response


@dataclass
class _Request:
    method: str = ""
    target: str = ""
    version: tuple[int, int] = (1, 1)
    headers: list[tuple[str, str]] = field(default_factory=list)
    header_bytes: int = 0
    body: bytearray = field(default_factory=bytearray)
    started: float | None = None
    """When the request began: the connection's start for the first, else its first byte."""

    def header(self, name: str) -> str | None:
        values = [value for key, value in self.headers if key.lower() == name]
        return ", ".join(values) if values else None

    def lower_headers(self) -> dict[str, str]:
        merged: dict[str, str] = {}
        for key, value in self.headers:
            lowered = key.lower()
            merged[lowered] = f"{merged[lowered]}, {value}" if lowered in merged else value
        return merged

    def keep_alive(self) -> bool:
        tokens = {token.strip().lower() for token in (self.header("connection") or "").split(",")}
        if "close" in tokens:
            return False
        if self.version == (1, 1):
            return True
        return "keep-alive" in tokens


def _llhttp_length(digits: str, base: int) -> int:
    """A length as llhttp reads it, or a parse error where its field overflows.

    Python's ``int`` also refuses a decimal string longer than
    ``sys.get_int_max_str_digits()``, which a header can exceed; dropping the
    leading zeros first keeps every value llhttp accepts within that limit.
    """
    significant = digits.lstrip("0") or "0"
    if len(significant) > _LLHTTP_LENGTH_DIGITS[base]:
        raise _ParseError(_BAD_REQUEST)
    value = int(significant, base)
    if value > _LLHTTP_LENGTH_LIMIT:
        raise _ParseError(_BAD_REQUEST)
    return value


def _chunk_size(size: int, digits: bytes) -> int:
    """Add a run of hex digits to a chunk size, as llhttp does, refusing an overflow."""
    if size == 0:
        digits = digits.lstrip(b"0")
    if not digits:
        return size
    if len(digits) > _LLHTTP_LENGTH_DIGITS[16]:
        raise _ParseError(_BAD_REQUEST)
    size = (size << (4 * len(digits))) | int(digits, 16)
    if size > _LLHTTP_LENGTH_LIMIT:
        raise _ParseError(_BAD_REQUEST)
    return size


def _valid_target(method: str, target: bytes) -> bool:
    if method == "CONNECT":
        return _AUTHORITY_TARGET.fullmatch(target) is not None
    return target[:1] in (b"/", b"*") or _ABSOLUTE_TARGET.match(target) is not None


# Node's http.STATUS_CODES (Node 26). Several phrases differ from Python's
# HTTPStatus, 416's among them.
_NODE_REASONS = {
    100: "Continue",
    101: "Switching Protocols",
    102: "Processing",
    103: "Early Hints",
    200: "OK",
    201: "Created",
    202: "Accepted",
    203: "Non-Authoritative Information",
    204: "No Content",
    205: "Reset Content",
    206: "Partial Content",
    207: "Multi-Status",
    208: "Already Reported",
    226: "IM Used",
    300: "Multiple Choices",
    301: "Moved Permanently",
    302: "Found",
    303: "See Other",
    304: "Not Modified",
    305: "Use Proxy",
    307: "Temporary Redirect",
    308: "Permanent Redirect",
    400: "Bad Request",
    401: "Unauthorized",
    402: "Payment Required",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    406: "Not Acceptable",
    407: "Proxy Authentication Required",
    408: "Request Timeout",
    409: "Conflict",
    410: "Gone",
    411: "Length Required",
    412: "Precondition Failed",
    413: "Payload Too Large",
    414: "URI Too Long",
    415: "Unsupported Media Type",
    416: "Range Not Satisfiable",
    417: "Expectation Failed",
    418: "I'm a Teapot",
    421: "Misdirected Request",
    422: "Unprocessable Entity",
    423: "Locked",
    424: "Failed Dependency",
    425: "Too Early",
    426: "Upgrade Required",
    428: "Precondition Required",
    429: "Too Many Requests",
    431: "Request Header Fields Too Large",
    451: "Unavailable For Legal Reasons",
    500: "Internal Server Error",
    501: "Not Implemented",
    502: "Bad Gateway",
    503: "Service Unavailable",
    504: "Gateway Timeout",
    505: "HTTP Version Not Supported",
    506: "Variant Also Negotiates",
    507: "Insufficient Storage",
    508: "Loop Detected",
    509: "Bandwidth Limit Exceeded",
    510: "Not Extended",
    511: "Network Authentication Required",
}


def _reason(status: int) -> str:
    return _NODE_REASONS.get(status, "unknown")


def _connection_headers(keep_alive: bool) -> str:
    if keep_alive:
        return f"Connection: keep-alive\r\nKeep-Alive: timeout={NODE_KEEP_ALIVE_ADVERTISED_SECONDS}"
    return "Connection: close"


def frame_response(
    response: Response,
    *,
    version: tuple[int, int],
    te: str | None,
    keep_alive: bool,
    date: str,
) -> tuple[bytes, bool]:
    """Frame an app's response as Node's ``ServerResponse`` does.

    Returns the bytes to send and whether the connection stays open. A body
    written without a length goes out chunked, one chunk per write, when the
    client can take chunks: HTTP/1.1, or HTTP/1.0 asking for them in ``TE``.
    Any other HTTP/1.0 client gets the bytes as they are, and the connection
    closes after them.
    """
    lines = [f"HTTP/1.1 {response.status} {_reason(response.status)}"]
    lines += [f"{name}: {value}" for name, value in response.headers]
    lines.append(f"Date: {date}")
    body = response.body
    chunked = False
    if response.stream is not None:
        chunked = version == (1, 1) or bool(_CHUNKED.search(te or ""))
        if not chunked:
            keep_alive = False
    lines.append(_connection_headers(keep_alive))
    if chunked:
        lines.append("Transfer-Encoding: chunked")
        body = b"".join(
            b"%x\r\n%s\r\n" % (len(chunk), chunk) for chunk in response.stream or () if chunk
        )
        body += b"0\r\n\r\n"
    elif response.stream is not None:
        body = b"".join(response.stream)
    return "\r\n".join(lines).encode("latin-1") + b"\r\n\r\n" + body, keep_alive


class NodeHandler(socketserver.BaseRequestHandler):
    """One connection, served the way Node's http server serves it."""

    def setup(self) -> None:
        self._buffer = bytearray()
        self._destroy = False
        self._reported = False
        self._early_due: float | None = None
        self._deadline = 0.0
        self._deadline_reply: bytes | None = None
        self._started = time.monotonic()
        server = self.server
        self._app: ExpressApp = server._emulator._node_app  # type: ignore[attr-defined]
        self._listening_since: float = server._listening_since  # type: ignore[attr-defined]
        with server._connections_lock:  # type: ignore[attr-defined]
            server._connections.add(self.request)  # type: ignore[attr-defined]

    def finish(self) -> None:
        with self.server._connections_lock:  # type: ignore[attr-defined]
            self.server._connections.discard(self.request)  # type: ignore[attr-defined]
        if self._destroy:
            # socket.destroy(): close at once, so data still arriving is reset.
            self.request.close()
            return
        try:
            self.request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    # -- deadlines ------------------------------------------------------------

    def _checked_after(self, overdue: float) -> float:
        """When Node's periodic check first finds a request past ``overdue``."""
        interval = NODE_CHECK_INTERVAL_SECONDS
        checks = max(1, -(-(overdue - self._listening_since) // interval))
        return self._listening_since + checks * interval

    def _set_deadline(self, when: float, reply: bytes | None) -> None:
        self._deadline = when
        self._deadline_reply = reply

    # -- reading ------------------------------------------------------------

    def _fill(self, request: _Request) -> None:
        while True:
            now = time.monotonic()
            if self._early_due is not None and now >= self._early_due:
                self._report(request)
                continue
            if now >= self._deadline:
                raise _DeadlineError
            due = (
                self._deadline if self._early_due is None else min(self._deadline, self._early_due)
            )
            self.request.settimeout(max(due - now, 0.001))
            try:
                chunk = self.request.recv(65536)
            except TimeoutError:
                continue
            except OSError as error:
                raise _PeerClosedError from error
            if not chunk:
                raise _PeerClosedError
            if request.started is None:
                self._begin(request, now)
            self._buffer += chunk
            return

    def _begin(self, request: _Request, now: float) -> None:
        request.started = now
        self._early_due = now + _emulator.REQUEST_TIMEOUT_SECONDS

    def _read_line(self, request: _Request, limit: int, *, request_line: bool = False) -> bytes:
        while True:
            index = self._buffer.find(b"\n")
            if index != -1:
                if index + 1 > limit:
                    raise _ParseError(_TOO_LARGE)
                line = bytes(self._buffer[: index + 1])
                del self._buffer[: index + 1]
                return line
            if request_line and not self._viable_request_line(bytes(self._buffer)):
                self._keep_partial_request_line(request, bytes(self._buffer))
                raise _ParseError(_BAD_REQUEST)
            if len(self._buffer) > limit:
                raise _ParseError(_TOO_LARGE)
            self._fill(request)

    @staticmethod
    def _viable_request_line(partial: bytes) -> bool:
        """Whether llhttp would still be reading this unfinished request line.

        llhttp rejects a byte as soon as it cannot continue a known method or a
        valid target, without waiting for the end of the line.
        """
        method, space, rest = partial.lstrip(b"\r").partition(b" ")
        if not space:
            return method in _METHOD_PREFIXES
        if method.decode("ascii", errors="replace") not in NODE_METHODS:
            return False
        target = rest.lstrip(b" ").split(b" ", 1)[0].rstrip(b"\r")
        if target and not (target[:1] in (b"/", b"*") or target[:1].isalpha()):
            return False
        return _BAD_TARGET_BYTE.search(target) is None

    def _peek(self, request: _Request) -> int:
        """The next byte, reading more when none is buffered."""
        while not self._buffer:
            self._fill(request)
        return self._buffer[0]

    def _next(self, request: _Request) -> int:
        byte = self._peek(request)
        del self._buffer[:1]
        return byte

    def _skip_run(self, request: _Request, pattern: re.Pattern[bytes]) -> None:
        """Consume the bytes ``pattern`` matches from here on.

        Reads more while the run reaches the end of what arrived, so an
        unbounded run is consumed without being kept.
        """
        while True:
            self._peek(request)
            run = pattern.match(self._buffer)
            if run is None:
                return
            del self._buffer[: run.end()]

    def _consume_body(self, request: _Request, length: int) -> None:
        """Read ``length`` body bytes, keeping the prefix an alert can carry."""
        while length:
            if not self._buffer:
                self._fill(request)
            take = min(length, len(self._buffer))
            room = _emulator.MAX_REQUEST_BODY_BYTES - len(request.body)
            if room > 0:
                request.body += self._buffer[: min(take, room)]
                if len(request.body) >= _emulator.MAX_REQUEST_BODY_BYTES:
                    self._report(request)
            del self._buffer[:take]
            length -= take

    # -- parsing ------------------------------------------------------------

    def _read_head(self, request: _Request) -> None:
        line = self._read_line(request, NODE_MAX_HEADER_SIZE + 32, request_line=True)
        while line == b"\r\n":
            line = self._read_line(request, NODE_MAX_HEADER_SIZE + 32, request_line=True)
        match = _REQUEST_LINE.match(line)
        if match is None:
            self._keep_partial_request_line(request, line)
            raise _ParseError(_BAD_REQUEST)
        request.method = match.group(1).decode("ascii")
        request.target = match.group(2).decode("ascii")
        request.header_bytes = len(match.group(2))
        if request.method not in NODE_METHODS or not _valid_target(request.method, match.group(2)):
            raise _ParseError(_BAD_REQUEST)
        if request.header_bytes >= NODE_MAX_HEADER_SIZE:
            raise _ParseError(_TOO_LARGE)
        if match.group(3) is None:
            request.version = (0, 9)
            return
        request.version = (int(match.group(3)), int(match.group(4)))
        if request.version not in _ACCEPTED_VERSIONS:
            raise _ParseError(_BAD_REQUEST)
        while True:
            remaining = NODE_MAX_HEADER_SIZE - request.header_bytes
            line = self._read_line(request, remaining + 64)
            if line == b"\r\n":
                return
            header = _HEADER_LINE.match(line)
            if header is None:
                raise _ParseError(_BAD_REQUEST)
            request.header_bytes += len(header.group(1)) + len(header.group(2))
            if request.header_bytes >= NODE_MAX_HEADER_SIZE:
                raise _ParseError(_TOO_LARGE)
            request.headers.append(
                (header.group(1).decode("ascii"), header.group(2).decode("latin-1"))
            )
            if len(request.headers) > NODE_MAX_HEADERS:
                raise _ParseError(_TOO_LARGE)

    @staticmethod
    def _keep_partial_request_line(request: _Request, line: bytes) -> None:
        """Keep what an alert can use from a request line llhttp rejects."""
        parts = line.rstrip(b"\r\n").split(b" ")
        if parts and _METHOD_PREFIX.fullmatch(parts[0]):
            request.method = parts[0].decode("ascii")
        if len(parts) > 1:
            request.target = parts[1][: _emulator.MAX_ALERT_REQUEST_TARGET_CHARS].decode("latin-1")

    @staticmethod
    def _framing(request: _Request) -> tuple[str, int]:
        """How the body is framed: ("none", 0), ("length", n) or ("chunked", 0)."""
        lengths = [value for key, value in request.headers if key.lower() == "content-length"]
        encoding = request.header("transfer-encoding")
        if len(lengths) > 1:
            raise _ParseError(_BAD_REQUEST)
        if encoding is not None:
            if lengths:
                raise _ParseError(_BAD_REQUEST)
            codings = [coding.strip().lower() for coding in encoding.split(",")]
            if codings[-1] != "chunked":
                raise _ParseError(_BAD_REQUEST)
            return "chunked", 0
        if lengths:
            if not _DIGITS.fullmatch(lengths[0]):
                raise _ParseError(_BAD_REQUEST)
            return "length", _llhttp_length(lengths[0], 10)
        return "none", 0

    def _read_body(self, request: _Request, framing: tuple[str, int]) -> None:
        kind, length = framing
        if kind == "length":
            self._consume_body(request, length)
            return
        if kind != "chunked":
            return
        while True:
            size = self._read_chunk_size(request)
            if size == 0:
                self._read_trailers(request)
                return
            self._consume_body(request, size)
            if self._next(request) != _CR or self._next(request) != _LF:
                raise _ParseError(_BAD_REQUEST)

    # llhttp reads chunked framing a byte at a time and refuses a byte the
    # moment it cannot continue the grammar, without waiting for the line to
    # end. A chunk-size line has no length limit of its own: any number of
    # leading zeros is fine. What Node bounds is the extensions (413) and the
    # trailers (431). Captured from Node 26.12.0, llhttp 9.4.3, on 2026-12-05.

    def _read_chunk_size(self, request: _Request) -> int:
        """One chunk-size line: hex digits, optional extensions, then CRLF."""
        if _HEX_RUN.match(bytes((self._peek(request),))) is None:
            raise _ParseError(_BAD_REQUEST)
        size = 0
        while True:
            self._peek(request)
            run = _HEX_RUN.match(self._buffer)
            if run is None:
                break
            size = _chunk_size(size, bytes(run.group(0)))
            del self._buffer[: run.end()]
        byte = self._next(request)
        if byte == ord(";"):
            self._read_chunk_extensions(request)
        elif byte != _CR or self._next(request) != _LF:
            raise _ParseError(_BAD_REQUEST)
        return size

    def _read_chunk_extensions(self, request: _Request) -> None:
        """A chunk's extensions after its first ``;``, through the line's CRLF.

        Each extension is a token name, optionally ``=`` and a token or quoted
        value, with no whitespace outside the quotes. Node counts every byte of the
        names and values, quotes and backslashes included, but not the ``;``
        or ``=`` between them, and answers 413 once one chunk's count passes
        16 KiB, even if a byte llhttp would refuse comes later. The refused
        byte itself is not counted.
        """
        counted = 0

        def count(length: int) -> None:
            nonlocal counted
            counted += length
            if counted > NODE_MAX_CHUNK_EXTENSIONS_SIZE:
                raise _ParseError(_EXTENSIONS_TOO_LARGE)

        state = "name-start"
        while True:
            self._peek(request)
            run_pattern = _EXTENSION_RUNS.get(state)
            run = run_pattern.match(self._buffer) if run_pattern is not None else None
            if run is not None:
                del self._buffer[: run.end()]
                count(run.end())
                if state == "name-start":
                    state = "name"
                continue
            byte = self._next(request)
            if state == "quoted":
                if byte == ord('"'):
                    state = "quoted-done"
                elif byte == ord("\\"):
                    state = "quoted-pair"
                else:
                    raise _ParseError(_BAD_REQUEST)
                count(1)
            elif state == "quoted-pair":
                if byte not in _QUOTED_PAIR_BYTES:
                    raise _ParseError(_BAD_REQUEST)
                count(1)
                state = "quoted"
            elif byte == ord(";"):
                state = "name-start"
            elif byte == ord("=") and state in ("name-start", "name"):
                state = "value"
            elif byte == ord('"') and state == "value":
                count(1)
                state = "quoted"
            elif byte == _CR and state in ("name", "value", "quoted-done"):
                if self._next(request) != _LF:
                    raise _ParseError(_BAD_REQUEST)
                return
            else:
                raise _ParseError(_BAD_REQUEST)

    def _read_trailers(self, request: _Request) -> None:
        """The trailer section after the last chunk, through its empty line.

        Trailers are header fields with a fresh budget: their names and values
        may total under 16 KiB, trailing whitespace included and the leading
        whitespace of a value not, and there may be at most 1000 of them; past
        either Node answers 431. A value's bytes count as they arrive. A
        name's count, like the field count, is checked when the name ends or
        when what has arrived runs out in the middle of it, so a byte llhttp
        refuses inside a name that arrived with it gets a 400 instead.
        """
        counted = 0
        fields = 0

        def check(total: int) -> None:
            if total >= NODE_MAX_HEADER_SIZE or fields > NODE_MAX_HEADERS:
                raise _ParseError(_TOO_LARGE)

        while True:
            byte = self._next(request)
            if byte == _CR:
                if self._next(request) != _LF:
                    raise _ParseError(_BAD_REQUEST)
                return
            if _TOKEN_RUN.match(bytes((byte,))) is None:
                raise _ParseError(_BAD_REQUEST)
            fields += 1
            name = 1
            while True:
                if not self._buffer:
                    check(counted + name)
                    self._fill(request)
                    continue
                run = _TOKEN_RUN.match(self._buffer)
                if run is None:
                    break
                del self._buffer[: run.end()]
                name += run.end()
            if self._next(request) != ord(":"):
                raise _ParseError(_BAD_REQUEST)
            counted += name
            check(counted)
            self._skip_run(request, _OWS_RUN)
            while True:
                self._peek(request)
                run = _FIELD_VALUE_RUN.match(self._buffer)
                if run is None:
                    break
                del self._buffer[: run.end()]
                counted += run.end()
                check(counted)
            if self._next(request) != _CR or self._next(request) != _LF:
                raise _ParseError(_BAD_REQUEST)

    # -- reporting ------------------------------------------------------------

    def _report(self, request: _Request) -> None:
        """Report a request to the emulator, once."""
        self._early_due = None
        if self._reported:
            return
        self._reported = True
        if self.server._stopping:  # type: ignore[attr-defined]
            return
        path, _ = _emulator._safe_request_path(request.target)
        body = bytes(request.body).decode("utf-8", errors="replace") if request.body else None
        self.server._emulator._notify_connection(  # type: ignore[attr-defined]
            self.client_address,
            method=request.method or "UNKNOWN",
            path=path,
            headers=_emulator._headers_for_alert(request.headers),
            body=body,
        )

    # -- writing ------------------------------------------------------------

    def _send(self, data: bytes) -> bool:
        try:
            self.request.sendall(data)
        except OSError:
            return False
        return True

    def _respond(self, request: _Request, response: Response, keep_alive: bool) -> bool:
        data, keep_alive = frame_response(
            response,
            version=request.version,
            te=request.header("te"),
            keep_alive=keep_alive,
            date=formatdate(usegmt=True),
        )
        return self._send(data) and keep_alive

    def _empty_chunked(self, status_line: str, keep_alive: bool, *, date_first: bool) -> bool:
        """Node's own error answers: an empty chunked body, headers in Node's order."""
        date = f"Date: {formatdate(usegmt=True)}"
        connection = _connection_headers(keep_alive)
        first, second = (date, connection) if date_first else (connection, date)
        return self._send(
            f"HTTP/1.1 {status_line}\r\n{first}\r\n{second}\r\n"
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode("ascii")
        )

    # -- the connection -------------------------------------------------------

    def handle(self) -> None:
        first = True
        idle_since = self._started
        while True:
            request = _Request()
            self._reported = False
            self._early_due = None
            if first:
                self._begin(request, self._started)
                self._set_deadline(
                    self._checked_after(self._started + NODE_HEADERS_TIMEOUT_SECONDS), _TIMED_OUT
                )
            else:
                self._set_deadline(idle_since + NODE_KEEP_ALIVE_IDLE_SECONDS, None)
                if self._buffer:
                    self._begin(request, time.monotonic())
            try:
                keep_open = self._serve(request)
            except Exception:
                # A fault here is a bug in this module, not something Node
                # does. The contact still counts: report it, then drop the
                # connection rather than guess at an answer.
                logger.exception("Node transport failed while serving a request")
                if request.started is not None:
                    self._report(request)
                self._destroy = True
                return
            if not keep_open:
                return
            first = False
            idle_since = time.monotonic()

    def _serve(self, request: _Request) -> bool:
        """Serve one request. Returns whether to keep the connection open."""
        try:
            self._read_head(request)
        except (_PeerClosedError, _DeadlineError) as error:
            if request.started is not None:
                self._report(request)
                if isinstance(error, _DeadlineError) and self._deadline_reply is not None:
                    self._send(self._deadline_reply)
                    self._destroy = True
            return False
        except _ParseError as error:
            self._report(request)
            self._send(error.response)
            self._destroy = True
            return False

        if request.method == "CONNECT":
            self._report(request)
            self._destroy = True
            return False
        try:
            framing = self._framing(request)
        except _ParseError as error:
            self._report(request)
            self._send(error.response)
            self._destroy = True
            return False

        keep_alive = request.keep_alive()
        if request.version == (1, 1) and request.header("host") is None:
            self._report(request)
            self._empty_chunked("400 Bad Request", False, date_first=False)
            return False

        started = request.started if request.started is not None else time.monotonic()
        self._set_deadline(self._checked_after(started + NODE_REQUEST_TIMEOUT_SECONDS), _TIMED_OUT)
        expect = request.header("expect")
        if expect is not None and request.version == (1, 1):
            if not _CONTINUE.search(expect):
                self._report(request)
                if not self._empty_chunked("417 Expectation Failed", keep_alive, date_first=True):
                    return False
                return keep_alive and self._read_body_or_report(request, framing, answer=False)
            if not self._send(b"HTTP/1.1 100 Continue\r\n\r\n"):
                self._report(request)
                return False

        if not self._read_body_or_report(request, framing, answer=True):
            return False
        self._report(request)
        response = self._app.respond(request.method, request.target, request.lower_headers())
        return self._respond(request, response, keep_alive)

    def _read_body_or_report(
        self, request: _Request, framing: tuple[str, int], *, answer: bool
    ) -> bool:
        """Read the body. On failure, report the request and, if asked, answer as Node does."""
        try:
            self._read_body(request, framing)
        except (_PeerClosedError, _DeadlineError) as error:
            self._report(request)
            if answer and isinstance(error, _DeadlineError) and self._deadline_reply is not None:
                self._send(self._deadline_reply)
                self._destroy = True
            return False
        except _ParseError as error:
            self._report(request)
            if answer:
                self._send(error.response)
                self._destroy = True
            return False
        return True


def mark_listening(server: socketserver.BaseServer) -> None:
    """Record what the Node handler needs from its server: start time and connections."""
    server._listening_since = time.monotonic()  # type: ignore[attr-defined]
    server._connections = set()  # type: ignore[attr-defined]
    server._connections_lock = threading.Lock()  # type: ignore[attr-defined]
    server._stopping = False  # type: ignore[attr-defined]


def close_connections(server: socketserver.BaseServer) -> None:
    """End every open connection without reporting it."""
    server._stopping = True  # type: ignore[attr-defined]
    with server._connections_lock:  # type: ignore[attr-defined]
        connections = list(server._connections)  # type: ignore[attr-defined]
    for connection in connections:
        try:
            connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
