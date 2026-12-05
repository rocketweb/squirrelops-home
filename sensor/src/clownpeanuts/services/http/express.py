"""What an Express application answers, for the emulator's Node transport.

Everything here reproduces behaviour captured from Express 4.22.1 and 5.2.1 on
Node 24 and 26 (2026-12-04): routing (case-insensitive, one optional trailing
slash, ``GET`` routes also answer ``HEAD``), ``res.send``'s weak ETag and 304,
the automatic ``OPTIONS`` answer, which differs between Express 4 and 5, and
finalhandler's 404 page. The transport adds ``Date`` and the connection
headers; nothing here knows about sockets.
"""

from __future__ import annotations

import base64
import hashlib
import html
import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime, parsedate_to_datetime
from urllib.parse import quote, urlsplit

_NO_CACHE = re.compile(r"(?:^|,)\s*?no-cache\s*?(?:,|$)")
_CONTENT_HEADERS = frozenset({"content-type", "content-length", "transfer-encoding"})
# encodeurl: characters outside this set, and a "%" that does not start a
# percent-escape, are encoded the way encodeURI encodes them.
_ENCODE_RUN = re.compile(
    r"(?:[^\x21\x23-\x3B\x3D\x3F-\x5F\x61-\x7A\x7C\x7E]"
    r"|%(?:[^0-9A-Fa-f]|[0-9A-Fa-f][^0-9A-Fa-f]|$))+"
)
_ENCODE_URI_SAFE = ";,/?:@&=+$-_.!~*'()#"
_NOT_FOUND_PAGE = (
    '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
    "<title>Error</title>\n</head>\n<body>\n<pre>{message}</pre>\n</body>\n</html>\n"
)


def express_etag(body: bytes) -> str:
    """The weak ETag Express's ``res.send`` puts on a body (the ``etag`` package).

    Byte length in hex, then the first 27 characters of the base64 SHA-1. SHA-1
    here reproduces Express's format; it protects nothing.
    """
    if not body:
        return 'W/"0-2jmj7l5rSw0yVb/vlWAYkK/YBwk"'
    digest = hashlib.sha1(body, usedforsecurity=False).digest()
    return f'W/"{len(body):x}-{base64.b64encode(digest).decode("ascii")[:27]}"'


def send_headers(content_type: str, body: bytes, *, charset: bool = True) -> list[tuple[str, str]]:
    """Headers in the order ``res.send`` writes them, after ``X-Powered-By``."""
    return [
        ("X-Powered-By", "Express"),
        ("Content-Type", f"{content_type}; charset=utf-8" if charset else content_type),
        ("Content-Length", str(len(body))),
        ("ETag", express_etag(body)),
    ]


def encode_url(url: str) -> str:
    """The ``encodeurl`` package, as finalhandler applies it to a path."""
    return _ENCODE_RUN.sub(lambda match: quote(match.group(0), safe=_ENCODE_URI_SAFE), url)


def pathname(target: str) -> str:
    """``parseurl``'s pathname: the path without query or fragment, from any target form."""
    if target.startswith("/"):
        end = len(target)
        for mark in ("?", "#"):
            index = target.find(mark)
            if index != -1:
                end = min(end, index)
        return target[:end]
    if "://" in target:
        return urlsplit(target).path or "/"
    return target.split("?", 1)[0].split("#", 1)[0]


def is_fresh(request_headers: dict[str, str], etag: str | None) -> bool:
    """Express's freshness test (the ``fresh`` package) for an ETag-only response."""
    none_match = request_headers.get("if-none-match")
    if not none_match:
        return False
    if _NO_CACHE.search(request_headers.get("cache-control", "")):
        return False
    if none_match.strip() == "*":
        return True
    if etag is None:
        return False
    return any(
        token in (etag, f"W/{etag}") or f"W/{token}" == etag
        for token in (part.strip() for part in none_match.split(","))
    )


@dataclass(frozen=True)
class Response:
    status: int
    headers: list[tuple[str, str]]
    body: bytes = b""
    stream: tuple[bytes, ...] | None = None
    """Set when the app writes the body without a length: the chunks Node sends."""


@dataclass(frozen=True)
class Route:
    """One ``app.<method>(path, handler)`` that always answers the same way."""

    path: str
    method: str
    status: int
    headers: list[tuple[str, str]]
    body: bytes
    conditional: bool = True
    """Whether ``res.send``'s freshness check applies (it does for ``res.send``)."""
    render: Callable[[], tuple[list[tuple[str, str]], bytes]] | None = None
    """For a handler whose body changes per request (``process.uptime()``):
    returns that request's headers and body, used instead of the fixed ones."""

    def matches(self, path: str) -> bool:
        if self.path == "/":
            return path == "/"
        candidate = path[:-1] if path.endswith("/") else path
        return candidate.casefold() == self.path.casefold()

    def answers(self, method: str) -> bool:
        return self.method == method or (self.method == "GET" and method == "HEAD")


# finalhandler's development page for an error ``send`` raises, by Express major:
# the stack names send's own lines (send 0.19.2 under Express 4.22.1, send 1.2.1
# under 5.2.1) and Node 26's.
_SEND_STACKS = {
    (4, 412): ("PreconditionFailedError: Precondition Failed", (978, 12), (627, 12)),
    (4, 416): ("RangeNotSatisfiableError: Range Not Satisfiable", (983, 7), (665, 19)),
    (5, 412): ("PreconditionFailedError: Precondition Failed", (861, 12), (516, 12)),
    (5, 416): ("RangeNotSatisfiableError: Range Not Satisfiable", (866, 7), (554, 19)),
}
_SEND_FRAMES = {4: ((270, 31), (724, 10)), 5: ((168, 31), (615, 10))}
_ERROR_PAGE = (
    '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
    "<title>Error</title>\n</head>\n<body>\n<pre>{message}</pre>\n</body>\n</html>\n"
)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
_UP_PATH = re.compile(r"(?:^|[\\/])\.\.(?:[\\/]|$)")
_BYTES_RANGE = re.compile(r"^ *bytes=")
_ASCII_DIGITS = re.compile(r"[0-9]+")
# JavaScript's WhiteSpace and LineTerminator characters: what String#trim and
# parseInt skip. Python's str.strip and regex \s also skip U+0085 and U+001C to
# U+001F, which JavaScript keeps; a latin-1 header value can carry U+0085.
_JS_WHITESPACE = (
    "\t\n\x0b\x0c\r \xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)


def _http_date(value: str | None) -> float | None:
    """Date.parse for the HTTP dates clients send; None where JavaScript gives NaN."""
    if not value:
        return None
    try:
        return parsedate_to_datetime(value).timestamp()
    except (TypeError, ValueError, IndexError):
        return None


# A range bound with more significant digits than this is past any file size,
# and range-parser only compares bounds with the size and with zero. JavaScript
# reads any number of digits (a large one loses precision or becomes Infinity,
# and still compares as a number); Python's int refuses a string longer than
# sys.get_int_max_str_digits().
_RANGE_DIGITS = 20


def _digits_value(digits: str) -> int:
    significant = digits.lstrip("0") or "0"
    return int(significant) if len(significant) <= _RANGE_DIGITS else 10**_RANGE_DIGITS


def _js_parse_int(text: str) -> int | None:
    """parseInt(text, 10): None where JavaScript gives NaN."""
    text = text.lstrip(_JS_WHITESPACE)
    negative = text[:1] == "-"
    if text[:1] in ("+", "-"):
        text = text[1:]
    match = _ASCII_DIGITS.match(text)
    if match is None:
        return None
    value = _digits_value(match.group(0))
    return -value if negative else value


def _range_position(text: str) -> int | None:
    """range-parser 1.3.0's parsePos: digits only, else None (NaN)."""
    return _digits_value(text) if _ASCII_DIGITS.fullmatch(text) else None


def _ranges_1_2_1(size: int, spec: str) -> list[tuple[int, int]]:
    """range-parser 1.2.1 (Express 4): each bound read with parseInt."""
    ranges: list[tuple[int, int]] = []
    for part in spec.split(","):
        bounds = part.split("-")
        start = _js_parse_int(bounds[0])
        end = _js_parse_int(bounds[1]) if len(bounds) > 1 else None
        if start is None:
            if end is None:
                continue
            start, end = size - end, size - 1
        elif end is None:
            end = size - 1
        end = min(end, size - 1)
        if start > end or start < 0:
            continue
        ranges.append((start, end))
    return ranges


def _ranges_1_3_0(size: int, spec: str) -> list[tuple[int, int]] | int:
    """range-parser 1.3.0 (Express 5): one malformed range refuses the header."""
    ranges: list[tuple[int, int]] = []
    for part in spec.split(","):
        dash = part.find("-")
        if dash == -1:
            return -2
        start_text = part[:dash].strip(_JS_WHITESPACE)
        end_text = part[dash + 1 :].strip(_JS_WHITESPACE)
        start = _range_position(start_text)
        end = _range_position(end_text)
        if not start_text:
            # size - NaN is NaN.
            start = None if end is None else size - end
            end = size - 1
        elif not end_text:
            end = size - 1
        if end is not None:
            end = min(end, size - 1)
        if start is None or end is None:
            return -2
        if start > end or start < 0:
            continue
        ranges.append((start, end))
    return ranges


def _combine(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """range-parser's combineRanges: merge overlapping and adjacent ranges.

    Array#sort is stable, and a merged range keeps the lower request index only
    when it grows, as the JavaScript does.
    """
    ordered = sorted(
        ([start, end, index] for index, (start, end) in enumerate(ranges)),
        key=lambda item: item[0],
    )
    merged = ordered[:1]
    for current in ordered[1:]:
        last = merged[-1]
        if current[0] > last[1] + 1:
            merged.append(current)
        elif current[1] > last[1]:
            last[1] = current[1]
            last[2] = min(last[2], current[2])
    return [(start, end) for start, end, _ in sorted(merged, key=lambda item: item[2])]


def parse_range(size: int, header: str, *, major: int) -> list[tuple[int, int]] | int:
    """range-parser with ``combine``: ranges, -1 when unsatisfiable, -2 when malformed.

    Express 4 bundles range-parser 1.2.1 and Express 5 bundles 1.3.0, which
    read the same header differently: ``bytes=x-3`` is a suffix range to 1.2.1
    and malformed to 1.3.0, and ``bytes=-<huge>-1`` is unsatisfiable to 1.2.1
    and malformed to 1.3.0.
    """
    index = header.find("=")
    if index == -1:
        return -2
    spec = header[index + 1 :]
    ranges = _ranges_1_3_0(size, spec) if major >= 5 else _ranges_1_2_1(size, spec)
    if isinstance(ranges, int):
        return ranges
    if not ranges:
        return -1
    return _combine(ranges)


@dataclass(frozen=True)
class StaticFile:
    """One file ``express.static`` serves from a directory with dotfiles allowed.

    The answers are ``send``'s: Last-Modified and a weak ETag from the file's
    size and modification time, byte ranges, conditional requests, and
    finalhandler's development error page for a 412 or 416. Anything send
    cannot serve falls through to the next middleware. ``root`` is the project
    directory the error page's stack names.
    """

    name: str
    body: bytes
    modified: datetime
    root: str

    @property
    def _millis(self) -> int:
        # Node's fs.Stats rounds the modification time to the nearest millisecond.
        micros = (self.modified - _EPOCH) // timedelta(microseconds=1)
        return (micros + 500) // 1000

    @property
    def _seconds(self) -> int:
        """The modification time as Last-Modified states it, in whole seconds."""
        return self._millis // 1000

    @property
    def etag(self) -> str:
        return f'W/"{len(self.body):x}-{self._millis:x}"'

    @property
    def last_modified(self) -> str:
        return format_datetime(_EPOCH + timedelta(seconds=self._seconds), usegmt=True)

    def matches(self, target: str) -> bool:
        """Whether send would open this file for the request target."""
        try:
            decoded = _decode_uri_component(pathname(target))
        except ValueError:
            return False
        if "\x00" in decoded:
            return False
        relative = posixpath.normpath("./" + decoded)
        if _UP_PATH.search(relative) or decoded.endswith("/"):
            return False
        # The volume is case-insensitive, as macOS's is by default.
        return relative.casefold() == self.name.casefold()

    def serve(self, method: str, headers: dict[str, str], major: int) -> Response:
        size = len(self.body)
        base = [
            ("X-Powered-By", "Express"),
            ("Accept-Ranges", "bytes"),
            ("Cache-Control", "public, max-age=0"),
            ("Last-Modified", self.last_modified),
            ("ETag", self.etag),
        ]
        conditional = any(
            name in headers
            for name in ("if-match", "if-unmodified-since", "if-none-match", "if-modified-since")
        )
        if conditional:
            if self._precondition_failed(headers):
                return self._error(412, base, major, [], method)
            if self._fresh(headers):
                return Response(304, base)
        typed = [*base, ("Content-Type", "application/octet-stream")]
        body = self.body
        range_header = headers.get("range", "")
        if _BYTES_RANGE.match(range_header):
            ranges = parse_range(size, range_header, major=major)
            if not self._range_fresh(headers):
                ranges = -2
            if ranges == -1:
                return self._error(416, base, major, [("Content-Range", f"bytes */{size}")], method)
            if isinstance(ranges, list) and len(ranges) == 1:
                start, end = ranges[0]
                body = self.body[start : end + 1]
                typed.append(("Content-Range", f"bytes {start}-{end}/{size}"))
                typed.append(("Content-Length", str(len(body))))
                return Response(206, typed, b"" if method == "HEAD" else body)
        typed.append(("Content-Length", str(size)))
        return Response(200, typed, b"" if method == "HEAD" else body)

    def _precondition_failed(self, headers: dict[str, str]) -> bool:
        match = headers.get("if-match")
        if match:
            etag = self.etag
            tokens = [token.strip() for token in match.split(",") if token.strip()]
            if match.strip() != "*" and all(
                token not in (etag, f"W/{etag}") and f"W/{token}" != etag for token in tokens
            ):
                return True
        since = _http_date(headers.get("if-unmodified-since"))
        return since is not None and self._seconds > since

    def _fresh(self, headers: dict[str, str]) -> bool:
        none_match = headers.get("if-none-match")
        modified_since = headers.get("if-modified-since")
        if not none_match and not modified_since:
            return False
        if _NO_CACHE.search(headers.get("cache-control", "")):
            return False
        if (
            none_match
            and none_match.strip() != "*"
            and not is_fresh({"if-none-match": none_match}, self.etag)
        ):
            return False
        if modified_since:
            since = _http_date(modified_since)
            if since is None or not self._seconds <= since:
                return False
        return True

    def _range_fresh(self, headers: dict[str, str]) -> bool:
        if_range = headers.get("if-range")
        if not if_range:
            return True
        if '"' in if_range:
            return self.etag in if_range
        since = _http_date(if_range)
        return since is not None and self._seconds <= since

    def _error(
        self,
        status: int,
        base: list[tuple[str, str]],
        major: int,
        extra: list[tuple[str, str]],
        method: str,
    ) -> Response:
        family = 5 if major >= 5 else 4
        message, create, send = _SEND_STACKS[(family, status)]
        error_frame, onstat = _SEND_FRAMES[family]
        index = html.escape(f"{self.root}/node_modules/send/index.js", quote=True)
        frames = [
            f"createHttpError ({index}:{create[0]}:{create[1]})",
            f"SendStream.error ({index}:{error_frame[0]}:{error_frame[1]})",
            f"SendStream.send ({index}:{send[0]}:{send[1]})",
            f"onstat ({index}:{onstat[0]}:{onstat[1]})",
            "FSReqCallback.oncomplete (node:fs:197:5)",
            "FSReqCallback.callbackTrampoline (node:internal/async_hooks:132:14)",
        ]
        stack = message + "".join(f"<br> &nbsp; &nbsp;at {frame}" for frame in frames)
        body = _ERROR_PAGE.format(message=stack).encode("utf-8")
        headers = [
            *base,
            ("Content-Type", "text/html; charset=utf-8"),
            *extra,
            ("Content-Security-Policy", "default-src 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Length", str(len(body))),
        ]
        return Response(status, headers, b"" if method == "HEAD" else body)


def _decode_uri_component(text: str) -> str:
    """decodeURIComponent: ValueError where JavaScript throws a URIError."""
    data = bytearray()
    index = 0
    while index < len(text):
        if text[index] == "%":
            pair = text[index + 1 : index + 3]
            if len(pair) != 2 or any(char not in "0123456789abcdefABCDEF" for char in pair):
                raise ValueError("malformed percent-escape")
            data.append(int(pair, 16))
            index += 3
        else:
            data += text[index].encode("utf-8")
            index += 1
    return data.decode("utf-8")


@dataclass
class ExpressApp:
    """A fixed Express application: its routes, version, and default handlers.

    ``static`` is an ``express.static`` middleware mounted after the routes,
    and ``fallback`` a final ``app.use`` handler (a Next.js request handler,
    say) that answers everything else. Without a fallback, Express's own
    automatic OPTIONS answer and finalhandler's 404 apply.
    """

    routes: list[Route] = field(default_factory=list)
    version: str = "4.21.2"
    static: StaticFile | None = None
    fallback: Callable[[str, str, dict[str, str]], Response] | None = None

    @classmethod
    def from_route_dicts(cls, routes: list[dict], *, version: str = "4.21.2") -> ExpressApp:
        """Build an app from emulator route dicts, writing ``res.send``'s length header."""
        built = []
        for route in routes:
            body = route.get("body", "")
            encoded = body.encode("utf-8") if isinstance(body, str) else bytes(body)
            headers = list(route.get("headers", {}).items())
            if not any(name.lower() == "content-length" for name, _ in headers):
                headers.append(("Content-Length", str(len(encoded))))
            built.append(
                Route(
                    path=route["path"],
                    method=route["method"].upper(),
                    status=int(route["status"]),
                    headers=headers,
                    body=encoded,
                    conditional=any(name.lower() == "etag" for name, _ in headers),
                )
            )
        return cls(routes=built, version=version)

    @property
    def major(self) -> int:
        return int(self.version.split(".", 1)[0])

    def respond(self, method: str, target: str, headers: dict[str, str]) -> Response:
        """Answer one parsed request. ``headers`` has lower-case names."""
        try:
            path = pathname(target)
        except ValueError:
            # Node's url.parse throws, so no route matches and finalhandler
            # names the resource generically.
            return self._not_found(method, None)
        for route in self.routes:
            if route.matches(path) and route.answers(method):
                route_headers, body = (
                    route.render() if route.render is not None else (route.headers, route.body)
                )
                return self._send(
                    route.status,
                    route_headers,
                    body,
                    method,
                    headers,
                    conditional=route.conditional,
                )
        if self.static is not None and method in ("GET", "HEAD") and self.static.matches(target):
            return self.static.serve(method, headers, self.major)
        if self.fallback is not None:
            return self.fallback(method, target, headers)
        allowed = [route for route in self.routes if route.matches(path)]
        if method == "OPTIONS" and allowed:
            return self._options(allowed, method, headers)
        return self._not_found(method, path)

    def _send(
        self,
        status: int,
        route_headers: list[tuple[str, str]],
        body: bytes,
        method: str,
        request_headers: dict[str, str],
        *,
        conditional: bool,
    ) -> Response:
        if conditional and method in ("GET", "HEAD") and (200 <= status < 300 or status == 304):
            etag = next((value for name, value in route_headers if name.lower() == "etag"), None)
            if is_fresh(request_headers, etag):
                kept = [(n, v) for n, v in route_headers if n.lower() not in _CONTENT_HEADERS]
                return Response(304, kept)
        return Response(status, list(route_headers), b"" if method == "HEAD" else body)

    def _options(self, routes: list[Route], method: str, headers: dict[str, str]) -> Response:
        methods: list[str] = []
        for route in routes:
            for name in (route.method, "HEAD") if route.method == "GET" else (route.method,):
                if name not in methods:
                    methods.append(name)
        if self.major >= 5:
            allow = ", ".join(methods)
            body = allow.encode("ascii")
            return Response(
                200,
                [
                    ("X-Powered-By", "Express"),
                    ("Allow", allow),
                    ("Content-Length", str(len(body))),
                    ("Content-Type", "text/plain"),
                    ("X-Content-Type-Options", "nosniff"),
                ],
                body,
            )
        allow = ",".join(methods)
        body = allow.encode("ascii")
        route_headers = [("X-Powered-By", "Express"), ("Allow", allow)] + send_headers(
            "text/html", body
        )[1:]
        return self._send(200, route_headers, body, method, headers, conditional=True)

    @staticmethod
    def _not_found(method: str, path: str | None) -> Response:
        resource = "resource" if path is None else encode_url(path)
        message = html.escape(f"Cannot {method} {resource}", quote=True).replace("&#x27;", "&#39;")
        body = _NOT_FOUND_PAGE.format(message=message).encode("utf-8")
        return Response(
            404,
            [
                ("X-Powered-By", "Express"),
                ("Content-Security-Policy", "default-src 'none'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Content-Type", "text/html; charset=utf-8"),
                ("Content-Length", str(len(body))),
            ],
            b"" if method == "HEAD" else body,
        )
