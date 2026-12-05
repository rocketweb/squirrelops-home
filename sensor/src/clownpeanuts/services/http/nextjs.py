"""What a Next.js 16 development server answers behind an Express custom server.

Everything here reproduces behaviour captured from Next 16.2.1, 16.2.11,
16.3.0, 16.3.4 and 16.3.8 (Turbopack, the default) under ``next({dev: true})``
in an Express 4.22.1 and 5.2.1 custom server on Node 26 (2026-12-04). The app
has a root layout and a ``/`` page that throws, so ``/`` answers with the
development 500 page and every other path with the 404 page.

Both pages are React Server Components output streamed into HTML. The captured
pages are stored per version as templates (``nextjs_templates/``): the HTML
head, then the flight data React flushed, which this module cuts into
4096-byte views and wraps in ``self.__next_f.push`` scripts exactly as Next
does. Per request it fills in the random ``__next_r`` id and the request's
path and query, which Next reflects in three different encodings. Per install
it fills in the project directory and the error digest Next derives from it.

Known limits: a path or query longer than 1024 characters makes React outline
the string as a separate text row, which these templates do not model; React
Server Component requests (``RSC: 1``) and the HMR websocket get the HTML
page; the ``/_next/static`` chunk files a page references answer 404.
"""

from __future__ import annotations

import codecs
import json
import re
import secrets
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from functools import cache
from importlib import resources

from clownpeanuts.services.http.express import Response

NEXT_VERSIONS = ("16.2.1", "16.2.11", "16.3.0", "16.3.4", "16.3.8")

_VIEW_SIZE = 4096
_PUSH_ZERO = "<script>(self.__next_f=self.__next_f||[]).push([0])</script>"
_DOCUMENT_END = "</body></html>"
_NANOID_ALPHABET = "useandom-26T198340PX75pxJACKVERYMINDBUSHWOLF_GQZbfghjklqvwyzrict"
_NO_STORE = "private, no-cache, no-store, max-age=0, must-revalidate"
_ROUTER_VARY = "rsc, next-router-state-tree, next-router-prefetch, next-router-segment-prefetch"
_COMPRESSION_THRESHOLD = 1024
# WHATWG URL: the path percent-encode set, for the ASCII a request target can carry.
_PATH_ENCODE = frozenset(' "#<>?^`{}') | frozenset(chr(code) for code in range(0x20)) | {"\x7f"}
_SINGLE_DOT = frozenset({".", "%2e"})
_DOUBLE_DOT = frozenset({"..", ".%2e", "%2e.", "%2e%2e"})
# Node's querystring.escape leaves these alone; URLSearchParams leaves fewer.
_QS_SAFE = "-_.!~*'()"
_FORM_SAFE = "*-._"
_ARRAY_INDEX = re.compile(r"0|[1-9][0-9]{0,9}")
_PERCENT = re.compile(r"%([0-9A-Fa-f]{2})")
_ABSOLUTE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://")


@dataclass(frozen=True)
class NextPage:
    """One captured page: its first write, then React's flushes of flight data."""

    head: str
    flushes: tuple[str, ...]
    split_head: bool
    headers: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class NextTemplate:
    version: str
    error: NextPage
    not_found: NextPage
    status_page: str
    digest_input: str
    """What Next hashes into the 500 page's digest: the error's message and stack."""


@cache
def load_template(version: str) -> NextTemplate:
    """The captured templates for one Next.js version."""
    if version not in NEXT_VERSIONS:
        raise ValueError(f"no captured Next.js template for {version!r}")
    raw = resources.files(__package__).joinpath("nextjs_templates", f"{version}.json")
    data = json.loads(raw.read_text("utf-8"))

    def page(entry: dict) -> NextPage:
        return NextPage(
            head=entry["head"],
            flushes=tuple(entry["flushes"]),
            split_head=bool(entry["split_head"]),
            headers=tuple((name, value) for name, value in entry["headers"]),
        )

    return NextTemplate(
        version=version,
        error=page(data["error"]),
        not_found=page(data["not_found"]),
        status_page=data["status_page"],
        digest_input=data["digest_input"],
    )


@cache
def _release_times() -> dict[str, datetime]:
    raw = resources.files(__package__).joinpath("nextjs_templates", "released.json")
    return {
        version: datetime.fromisoformat(stamp)
        for version, stamp in json.loads(raw.read_text("utf-8")).items()
    }


def released_at(version: str) -> datetime:
    """When this Next.js version was published, for each version a template exists for.

    ``nextjs_templates/released.json`` records the npm registry's publish time
    for each version: the ``time`` field of the ``next`` package document
    (``npm view next time --json``), read 2026-12-05. A project cannot have
    been set up on a version before it was published, so the dev server's
    file times are drawn after it.
    """
    if version not in NEXT_VERSIONS:
        raise ValueError(f"no captured Next.js template for {version!r}")
    return _release_times()[version]


def string_hash(text: str) -> int:
    """The ``string-hash`` package Next uses for error digests, over UTF-16 code units."""
    units = text.encode("utf-16-le")
    value = 5381
    for index in range(len(units) - 2, -1, -2):
        value = ((value * 33) ^ int.from_bytes(units[index : index + 2], "little")) & 0xFFFFFFFF
    return value


# -- URLs ---------------------------------------------------------------------


def whatwg_pathname(raw_path: str) -> str:
    """The pathname ``new URL()`` gives for an ``http:`` URL with this path."""
    encoded = "".join(f"%{ord(char):02X}" if char in _PATH_ENCODE else char for char in raw_path)
    segments: list[str] = []
    parts = re.split(r"[/\\]", encoded)[1:] if encoded[:1] in "/\\" else [encoded]
    for index, part in enumerate(parts):
        last = index == len(parts) - 1
        lowered = part.lower()
        if lowered in _DOUBLE_DOT:
            if segments:
                segments.pop()
            if last:
                segments.append("")
        elif lowered in _SINGLE_DOT:
            if last:
                segments.append("")
        else:
            segments.append(part)
    return "/" + "/".join(segments)


def _unescape(value: str) -> str:
    """Node's querystring.unescape: decodeURIComponent, else byte-wise decoding."""
    if "%" not in value:
        return value
    data = bytearray()
    strict = True
    index = 0
    while index < len(value):
        match = _PERCENT.match(value, index)
        if match:
            data.append(int(match.group(1), 16))
            index = match.end()
            continue
        if value[index] == "%":
            strict = False
        data += value[index].encode("utf-8")
        index += 1
    if strict:
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            pass
    return data.decode("utf-8", "replace")


def parse_query(query: str) -> dict[str, str | list[str]]:
    """Node's querystring.parse, keys in the order a JavaScript object keeps them."""
    parsed: dict[str, str | list[str]] = {}
    for piece in query.split("&")[:1000]:
        if not piece:
            continue
        key, _, value = piece.partition("=")
        key = _unescape(key.replace("+", " "))
        value = _unescape(value.replace("+", " "))
        current = parsed.get(key)
        if current is None:
            parsed[key] = value
        elif isinstance(current, list):
            current.append(value)
        else:
            parsed[key] = [current, value]
    indexed = sorted(
        (key for key in parsed if _ARRAY_INDEX.fullmatch(key) and int(key) < 2**32 - 1),
        key=int,
    )
    ordered = {key: parsed[key] for key in indexed}
    ordered.update((key, value) for key, value in parsed.items() if key not in ordered)
    return ordered


def _percent(text: str, safe: str, *, space_plus: bool = False) -> str:
    out = []
    for char in text:
        if char.isascii() and (char.isalnum() or char in safe):
            out.append(char)
        elif char == " " and space_plus:
            out.append("+")
        else:
            out.extend(f"%{byte:02X}" for byte in char.encode("utf-8", "surrogatepass"))
    return "".join(out)


def _pairs(query: dict[str, str | list[str]]) -> list[tuple[str, str]]:
    return [
        (key, item)
        for key, value in query.items()
        for item in (value if isinstance(value, list) else [value])
    ]


def querystring_stringify(query: dict[str, str | list[str]]) -> str:
    """Node's querystring.stringify."""
    return "&".join(f"{_percent(k, _QS_SAFE)}={_percent(v, _QS_SAFE)}" for k, v in _pairs(query))


def form_urlencode(query: dict[str, str | list[str]]) -> str:
    """``new URLSearchParams(query).toString()``."""
    return "&".join(
        f"{_percent(k, _FORM_SAFE, space_plus=True)}={_percent(v, _FORM_SAFE, space_plus=True)}"
        for k, v in _pairs(query)
    )


def _js_json(value: object) -> str:
    """JSON.stringify: no spacing, non-ASCII left as is."""
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


@dataclass(frozen=True)
class Reflection:
    """How Next writes the request URL into a page's flight data."""

    segments: str
    query: str
    page_key: str

    @classmethod
    def of(cls, pathname: str, raw_query: str) -> Reflection:
        query = parse_query(raw_query)
        segments = pathname.split("/")
        if query:
            segments[-1] += "?" + form_urlencode(query)
        stringified = querystring_stringify(query)
        return cls(
            segments=_js_json(segments),
            query=_js_json(f"?{stringified}" if stringified else ""),
            page_key=_js_json(f"__PAGE__?{_js_json(query)}" if query else "__PAGE__"),
        )


# -- Pages --------------------------------------------------------------------


def _html_escape_json(text: str) -> str:
    """Next's htmlEscapeJsonString, applied to a JSON-encoded string."""
    return (
        text.replace("&", "\\u0026")
        .replace(">", "\\u003e")
        .replace("<", "\\u003c")
        .replace(" ", "\\u2028")
        .replace(" ", "\\u2029")
    )


def render_page(
    page: NextPage, *, next_r: str, root: str, digest: str, reflection: Reflection
) -> list[str]:
    """The writes Next makes for one page, in order."""
    writes = [page.head.replace("⟦R⟧", next_r), _PUSH_ZERO]
    decoder = codecs.getincrementaldecoder("utf-8")("replace")
    for flush in page.flushes:
        text = (
            flush.replace("⟦ROOT⟧", json.dumps(root)[1:-1])
            .replace("⟦DIGEST⟧", digest)
            .replace("⟦C⟧", reflection.segments)
            .replace("⟦Q⟧", reflection.query)
            .replace("⟦PAGE⟧", reflection.page_key)
        )
        data = text.encode("utf-8")
        for start in range(0, len(data), _VIEW_SIZE):
            view = decoder.decode(data[start : start + _VIEW_SIZE])
            literal = _html_escape_json(_js_json(view))
            writes.append(f"<script>self.__next_f.push([1,{literal}])</script>")
    writes.append(_DOCUMENT_END)
    return writes


def new_request_id() -> str:
    """A nanoid like the ``__next_r`` value Next draws per request."""
    return "".join(_NANOID_ALPHABET[byte & 63] for byte in secrets.token_bytes(21))


# -- Compression (the ``compression`` package Next uses) -----------------------


def _parse_accept_encoding(header: str) -> list[tuple[str, float, int]]:
    accepts: list[tuple[str, float, int]] = []
    has_identity = False
    minimum = 1.0
    for index, item in enumerate(header.split(",")):
        match = re.match(r"^\s*([^\s;]+)\s*(?:;(.*))?$", item)
        if not match:
            continue
        quality = 1.0
        for param in (match.group(2) or "").split(";"):
            name, _, value = param.strip().partition("=")
            if name == "q":
                try:
                    quality = float(value)
                except ValueError:
                    quality = 1.0
        coding = match.group(1)
        accepts.append((coding, quality, index))
        has_identity = has_identity or coding.lower() in ("identity", "*")
        minimum = min(minimum, quality or 1.0)
    if not has_identity:
        accepts.append(("identity", minimum, len(accepts)))
    return accepts


def _negotiate(header: str, provided: tuple[str, ...]) -> str | None:
    """negotiator's preferredEncodings, first choice."""
    accepts = _parse_accept_encoding(header)
    ranked = []
    for provided_index, coding in enumerate(provided):
        best: tuple[int, float, int] | None = None
        for accepted, quality, order in accepts:
            if accepted.lower() == coding.lower():
                spec = (1, quality, order)
            elif accepted == "*":
                spec = (0, quality, order)
            else:
                continue
            if best is None or spec > best:
                best = spec
        if best is not None and best[1] > 0:
            ranked.append((-best[1], -best[0], best[2], provided_index, coding))
    ranked.sort()
    return ranked[0][4] if ranked else None


def content_coding(accept_encoding: str | None) -> str:
    """The coding ``compression`` picks: gzip whenever it is acceptable at all."""
    header = accept_encoding or ""
    method = _negotiate(header, ("gzip", "deflate", "identity"))
    if method == "deflate" and _negotiate(header, ("gzip",)):
        method = _negotiate(header, ("gzip", "identity"))
    return method or "identity"


def compress_writes(writes: list[bytes], coding: str) -> list[bytes]:
    """One output chunk per write, as ``compression`` streams them.

    Next flushes the response after each write, and the zlib stream's
    ``flush()`` defaults to a full flush, so no chunk refers back to another.
    """
    gzip = coding == "gzip"
    compressor = zlib.compressobj(6, zlib.DEFLATED, -15, 8)
    chunks = [b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x13" if gzip else b"\x78\x9c"]
    crc, adler, size = 0, 1, 0
    for index, data in enumerate(writes):
        crc, adler, size = zlib.crc32(data, crc), zlib.adler32(data, adler), size + len(data)
        if index < len(writes) - 1:
            chunks.append(compressor.compress(data) + compressor.flush(zlib.Z_FULL_FLUSH))
            continue
        tail = compressor.compress(data) + compressor.flush(zlib.Z_FINISH)
        if gzip:
            tail += crc.to_bytes(4, "little") + (size & 0xFFFFFFFF).to_bytes(4, "little")
        else:
            tail += adler.to_bytes(4, "big")
        chunks.append(tail)
    return chunks


# -- ETags Next computes itself -----------------------------------------------


def fnv1a52(text: str) -> int:
    """Next's fnv1a52 hash, over UTF-16 code units as JavaScript sees them."""
    data = text.encode("utf-16-le")
    t0, v0, t1, v1, t2, v2, t3, v3 = 0, 0x2325, 0, 0x8422, 0, 0x9CE4, 0, 0xCBF2
    for index in range(0, len(data), 2):
        v0 ^= data[index] | (data[index + 1] << 8)
        t0 = v0 * 435
        t1 = v1 * 435
        t2 = v2 * 435
        t3 = v3 * 435
        t2 += v0 << 8
        t3 += v1 << 8
        t1 += t0 >> 16
        v0 = t0 & 65535
        t2 += t1 >> 16
        v1 = t1 & 65535
        v3 = (t3 + (t2 >> 16)) & 65535
        v2 = t2 & 65535
    return ((v3 & 15) * 281474976710656) + (v2 * 4294967296) + (v1 * 65536) + (v0 ^ (v3 >> 4))


def _base36(number: int) -> str:
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while True:
        number, remainder = divmod(number, 36)
        out = digits[remainder] + out
        if not number:
            return out


def next_etag(body: str) -> str:
    """The ETag Next's generateETag puts on a body it sends whole."""
    return f'"{_base36(fnv1a52(body))}{_base36(len(body))}"'


# -- The application ----------------------------------------------------------

_STATUS_TEXT = {400: "Bad Request", 405: "Method Not Allowed"}
_ACTION_NOT_FOUND = b"Server action not found."


@dataclass
class NextApp:
    """A Next.js 16 dev server whose only page, ``/``, throws.

    ``root`` is the project directory the 500 page names, and the error
    digest follows from it as Next computes it: a hash of the error's message
    and stack, which names the project directory. ``public_files`` are the
    names under ``public/`` (Next refuses to serve dotfiles from it).
    """

    version: str
    root: str
    hostname: str = "localhost"
    public_files: tuple[str, ...] = ()
    request_id: Callable[[], str] = new_request_id

    def __post_init__(self) -> None:
        self._template = load_template(self.version)
        self.digest = str(string_hash(self._template.digest_input.replace("⟦ROOT⟧", self.root)))

    def respond(self, method: str, target: str, headers: dict[str, str]) -> Response:
        if target == "*":
            return _chunked(
                500,
                [("X-Powered-By", "Express"), ("Cache-Control", _NO_STORE)],
                b"Internal Server Error",
                method,
            )
        url = target.split("#", 1)[0]
        if _ABSOLUTE.match(url):
            after = url.split("://", 1)[1]
            slash = after.find("/")
            url = after[slash:] if slash != -1 else "/" + after[len(after.split("?", 1)[0]) :]
        raw_path, has_query, raw_query = url.partition("?")
        if "\\" in raw_path or "//" in raw_path:
            location = re.sub(r"//+", "/", raw_path.replace("\\", "/"))
            return _redirect(location + (f"?{raw_query}" if raw_query else ""), method)
        if raw_path != "/" and raw_path.endswith("/"):
            return _redirect(raw_path[:-1] + (f"?{raw_query}" if raw_query else ""), method)

        pathname = whatwg_pathname(raw_path)
        if pathname.startswith("/_next/static/"):
            return _chunked(
                404,
                [
                    ("X-Powered-By", "Express"),
                    ("Cache-Control", _NO_STORE),
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("Vary", "Accept-Encoding"),
                ],
                b"Not Found",
                method,
            )
        if pathname == "/_next/image":
            return _chunked(400, [("X-Powered-By", "Express")], _image_error(raw_query), method)
        if pathname in ("/__nextjs_launch-editor", "/__nextjs_source-map"):
            return _chunked(400, [("X-Powered-By", "Express")], b"", method)
        if pathname == "/__nextjs_devtools_config" and method == "GET":
            return _chunked(405, [("X-Powered-By", "Express")], b"Method Not Allowed", method)
        if pathname == "/favicon.ico":
            return _chunked(
                404, [("X-Powered-By", "Express"), ("Cache-Control", _NO_STORE)], b"", method
            )
        if method == "POST" and "next-action" in headers:
            return _action_not_found(method, route_exists=pathname == "/")
        if pathname.lower() in (f"/{name.lower()}" for name in self.public_files):
            return self._public_file(method, headers)
        if method == "OPTIONS" and pathname == "/":
            return _chunked(400, [("X-Powered-By", "Express"), ("vary", _ROUTER_VARY)], b"", method)

        query = raw_query if has_query else ""
        if pathname == "/_next/data/development/index.json":
            # A pages-router data request for "/": the 404 page, for the route that exists.
            not_found = self._template.not_found
            page = NextPage(
                not_found.head,
                not_found.flushes,
                not_found.split_head,
                self._template.error.headers,
            )
            return self._page(404, page, Reflection.of("/", query), method, headers)
        reflection = Reflection.of(pathname, query)
        if pathname == "/":
            return self._page(500, self._template.error, reflection, method, headers)
        return self._page(404, self._template.not_found, reflection, method, headers)

    def _page(
        self,
        status: int,
        page: NextPage,
        reflection: Reflection,
        method: str,
        request_headers: dict[str, str],
    ) -> Response:
        headers = list(page.headers)
        if method == "HEAD":
            return Response(status, headers)
        writes = [
            write.encode("utf-8")
            for write in render_page(
                page,
                next_r=self.request_id(),
                root=self.root,
                digest=self.digest,
                reflection=reflection,
            )
        ]
        coding = content_coding(request_headers.get("accept-encoding"))
        if coding != "identity":
            headers.append(("Content-Encoding", coding))
            return Response(status, headers, stream=tuple(compress_writes(writes, coding)))
        if page.split_head:
            return Response(status, headers, stream=(writes[0], b"".join(writes[1:])))
        return Response(status, headers, stream=(b"".join(writes),))

    def _public_file(self, method: str, request_headers: dict[str, str]) -> Response:
        allow = [("Allow", "GET"), ("Allow", "HEAD")]
        if method == "OPTIONS":
            return _chunked(
                400,
                [("X-Powered-By", "Express"), *allow, ("Cache-Control", _NO_STORE)],
                b"",
                method,
            )
        # Next refuses dotfiles in public/: a 400 for a read, a 405 otherwise.
        status = 400 if method in ("GET", "HEAD") else 405
        body = (
            self._template.status_page.replace("⟦CODE⟧", str(status))
            .replace("⟦TEXT⟧", _STATUS_TEXT[status])
            .replace("⟦HOST⟧", _js_json(self.hostname))
        )
        encoded = body.encode("utf-8")
        headers = [("X-Powered-By", "Next.js"), *(allow if status == 405 else [])]
        headers += [
            ("Cache-Control", "no-cache, must-revalidate"),
            ("ETag", next_etag(body)),
            ("Content-Type", "text/html; charset=utf-8"),
        ]
        coding = content_coding(request_headers.get("accept-encoding"))
        if method != "HEAD" and coding != "identity" and len(encoded) >= _COMPRESSION_THRESHOLD:
            headers += [("Vary", "Accept-Encoding"), ("Content-Encoding", coding)]
            return Response(status, headers, stream=tuple(compress_writes([encoded], coding)))
        headers += [("Content-Length", str(len(encoded))), ("Vary", "Accept-Encoding")]
        return Response(status, headers, b"" if method == "HEAD" else encoded)


def _chunked(status: int, headers: list[tuple[str, str]], body: bytes, method: str) -> Response:
    """A body Next ends in one write, sent chunked (Node knows no length)."""
    if method == "HEAD":
        return Response(status, headers)
    return Response(status, headers, stream=(body,) if body else ())


def _redirect(location: str, method: str) -> Response:
    headers = [
        ("X-Powered-By", "Express"),
        ("location", location),
        ("Refresh", f"0;url={location}"),
    ]
    return _chunked(308, headers, location.encode("latin-1"), method)


def _action_not_found(method: str, *, route_exists: bool) -> Response:
    # Next sets Cache-Control early for a path no route matches, late otherwise.
    cache_control = [("Cache-Control", "no-cache, must-revalidate")]
    headers = [
        ("X-Powered-By", "Express"),
        *([] if route_exists else cache_control),
        ("Vary", f"{_ROUTER_VARY}, Accept-Encoding"),
        ("x-nextjs-action-not-found", "1"),
        ("content-type", "text/plain"),
        *(cache_control if route_exists else []),
        ("ETag", next_etag(_ACTION_NOT_FOUND.decode())),
        ("Content-Length", str(len(_ACTION_NOT_FOUND))),
    ]
    return Response(404, headers, b"" if method == "HEAD" else _ACTION_NOT_FOUND)


def _image_error(raw_query: str) -> bytes:
    query = parse_query(raw_query)
    url = query.get("url")
    if not url:
        return b'"url" parameter is required'
    first = url[0] if isinstance(url, list) else url
    if not first.startswith("/") or first.startswith("//"):
        return b'"url" parameter is not allowed'
    return b"The requested resource isn't a valid image."
