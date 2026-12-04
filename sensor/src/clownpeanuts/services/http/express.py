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
import re
from dataclasses import dataclass, field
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

    def matches(self, path: str) -> bool:
        if self.path == "/":
            return path == "/"
        candidate = path[:-1] if path.endswith("/") else path
        return candidate.casefold() == self.path.casefold()

    def answers(self, method: str) -> bool:
        return self.method == method or (self.method == "GET" and method == "HEAD")


@dataclass
class ExpressApp:
    """A fixed Express application: its routes, version, and default handlers."""

    routes: list[Route] = field(default_factory=list)
    version: str = "4.21.2"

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
                return self._send(route.status, route.headers, route.body, method, headers,
                                  conditional=route.conditional)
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
        message = html.escape(f"Cannot {method} {resource}", quote=True).replace(
            "&#x27;", "&#39;"
        )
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
