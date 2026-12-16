"""Bounded response rendering. No socket or client request can reach the source."""

from __future__ import annotations

import base64
import json
import re
import secrets
import string
import time
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from email.utils import formatdate

import httpx

from squirrelops_home_sensor.decoys.tls_shape import TLS_SHAPE, Shape
from squirrelops_home_sensor.scouts.captures import GREETING, ICON, MAX_RESOURCE_BYTES

Span = tuple[int, int, str]
_DATE = rb"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT"
_WORD = re.compile(_DATE + rb"|[A-Za-z0-9+/]+={0,2}")
_FIELD = re.compile(rb"[!#$%&'*+.^_" + bytes([96]) + rb"|~a-zA-Z0-9-]+")
_STATUS = re.compile(rb"HTTP/1\.[01] ([2-5][0-9]{2}) [^\x00-\x1f\x7f]*")
_MAX_SPANS = 64
_ALPHABETS = {
    "hex": string.digits + "abcdef",
    "HEX": string.digits + "ABCDEF",
    "digits": string.digits,
}


def _shape(token: bytes) -> str | None:
    if re.fullmatch(_DATE, token):
        return "date"
    if not 8 <= len(token) <= 256:
        return None
    if token.isdigit():
        return "digits"
    if re.fullmatch(rb"[a-f0-9]+", token):
        return "hex"
    if re.fullmatch(rb"[A-F0-9]+", token):
        return "HEX"
    if len(token) >= 16 and len(token) % 4 == 0 and not token.isalpha():
        try:
            if base64.b64encode(base64.b64decode(token, validate=True)) == token:
                return "base64"
        except ValueError:
            pass
    return None


def _fresh(token: bytes, shape: str) -> bytes:
    if shape == "date":
        return formatdate(usegmt=True).encode("ascii")
    if shape == "base64":
        return base64.b64encode(secrets.token_bytes(len(base64.b64decode(token, validate=True))))
    alphabet = _ALPHABETS[shape]
    return "".join(secrets.choice(alphabet) for _ in token).encode("ascii")


def _differences(a: bytes, b: bytes, offset: int) -> list[Span] | None:
    if a == b:
        return []
    if len(a) != len(b):
        return None
    spans = []
    end = 0
    for match in _WORD.finditer(a):
        left, right = match.span()
        if a[end:left] != b[end:left]:
            return None
        end = right
        if a[left:right] == b[left:right]:
            continue
        shape = _shape(match.group())
        if not shape or shape != _shape(b[left:right]) or len(spans) >= _MAX_SPANS:
            return None
        spans.append((offset + left, offset + right, shape))
    return spans if a[end:] == b[end:] else None


def http_sample(response: httpx.Response, body: bytes, *, head: bool = False) -> bytes | None:
    """Keep the status, raw field order and complete entity, never a partial read."""
    if response.http_version not in ("HTTP/1.0", "HTTP/1.1"):
        return None
    status = f"{response.http_version} {response.status_code} ".encode("ascii")
    reason = response.extensions.get(
        "reason_phrase", response.reason_phrase.encode("ascii", "replace")
    )
    lines = [status + reason]
    for key, value in response.headers.raw:
        field = key.lower()
        if field in (b"authorization", b"proxy-authorization", b"authentication-info", b"cookie"):
            return None
        if field == b"set-cookie":
            # Preserve cookie structure only. Never retain a device's session value.
            pair, semi, attributes = value.partition(b";")
            name, equals, secret = pair.partition(b"=")
            shape = _shape(secret)
            if not equals or shape not in ("hex", "HEX", "base64", "digits"):
                return None
            value = name + equals + _fresh(secret, shape) + semi + attributes
        lines.append(key + b": " + value)
    raw = b"\r\n".join(lines) + b"\r\n\r\n" + body
    if len(raw) > MAX_RESOURCE_BYTES or _parse(raw, head_only=head) is None:
        return None
    return raw


def _encoding(fields: bytes) -> bytes:
    encodings = [
        line.partition(b":")[2].strip().lower()
        for line in fields.split(b"\r\n")
        if line.lower().startswith(b"content-encoding:")
    ]
    if not encodings:
        return b"identity"
    if len(encodings) != 1 or encodings[0] not in (b"identity", b"gzip", b"deflate"):
        raise ValueError("Unsupported content encoding")
    return encodings[0]


def decoded_entity(fields: bytes, body: bytes) -> bytes:
    """Require a single complete stream with a hard limit on expanded bytes."""
    encoding = _encoding(fields)
    if encoding == b"identity":
        return body
    decoder = zlib.decompressobj(31 if encoding == b"gzip" else 15)
    try:
        plain = decoder.decompress(body, MAX_RESOURCE_BYTES + 1)
    except zlib.error as exc:
        raise ValueError("Invalid encoded entity") from exc
    if (
        not decoder.eof
        or decoder.unused_data
        or decoder.unconsumed_tail
        or len(plain) > MAX_RESOURCE_BYTES
    ):
        raise ValueError("Incomplete or over-budget encoded entity")
    return plain


def rewritten_entity(fields: bytes, body: bytes, rewrite: Callable[[bytes], bytes]) -> bytes:
    if not body:
        return body
    plain = decoded_entity(fields, body)
    updated = rewrite(plain)
    if updated == plain:
        return body
    if len(updated) > MAX_RESOURCE_BYTES:
        raise ValueError("Rewritten entity too large")
    encoding = _encoding(fields)
    if encoding == b"identity":
        return updated
    encoder = zlib.compressobj(wbits=31 if encoding == b"gzip" else 15)
    return encoder.compress(updated) + encoder.flush()


def _parse(data: bytes, *, head_only: bool = False) -> tuple[list[bytes], bytes] | None:
    head, separator, body = data.partition(b"\r\n\r\n")
    if not separator or len(head) > 32768 or len(data) > MAX_RESOURCE_BYTES:
        return None
    lines = head.split(b"\r\n")
    if len(lines) > 128 or not _STATUS.fullmatch(lines[0]):
        return None
    seen_length = chunked = False
    for line in lines[1:]:
        name, sep, value = line.partition(b": ")
        if not sep or not _FIELD.fullmatch(name) or re.search(rb"[\x00-\x08\x0a-\x1f\x7f]", value):
            return None
        key = name.lower()
        if key == b"content-length":
            if (
                seen_length
                or not re.fullmatch(rb"[0-9]{1,18}", value)
                or (not head_only and value != str(len(body)).encode())
            ):
                return None
            seen_length = True
        if key == b"transfer-encoding":
            if chunked or value.lower() != b"chunked":
                return None
            chunked = True
        if key in (b"trailer", b"upgrade"):
            return None
    if head_only and body:
        return None
    if chunked and seen_length:
        return None
    if lines[0][9:12] in (b"204", b"304") and body:
        return None
    try:
        if head_only or lines[0][9:12] in (b"204", b"304"):
            _encoding(head)
        else:
            decoded_entity(head, body)
    except ValueError:
        return None
    return lines, body


_PARAM = re.compile(
    rb'([a-zA-Z][a-zA-Z0-9_-]{0,31})[ \t]*=[ \t]*(?:"([^"\\\r\n]{1,256})"|([a-zA-Z0-9._-]{1,128}))[ \t]*'
)


def _challenge_range(value: bytes) -> tuple[int, int] | None:
    """Locate one supported quoted nonce. All other challenge fields stay fixed."""
    if len(value) > 2048 or not value.lower().startswith(b"digest "):
        return None
    fields = set()
    nonce = None
    pos = 7
    while len(fields) < 16:
        while value[pos : pos + 1] in (b" ", b"\t"):
            pos += 1
        match = _PARAM.match(value, pos)
        if not match or match[1].lower() in fields:
            return None
        key = match[1].lower()
        fields.add(key)
        if key == b"realm" and not match[2]:
            return None
        if key == b"nonce":
            if not match[2] or _shape(match[2]) not in ("hex", "HEX", "base64", "digits"):
                return None
            nonce = match.span(2)
        pos = match.end()
        if pos == len(value):
            return nonce if b"realm" in fields else None
        if value[pos : pos + 1] != b",":
            return None
        pos += 1
    return None


_CLOCK_FIELD = re.compile(rb"x-[a-z0-9-]{0,40}timestamp[a-z0-9-]{0,16}", re.I)
_CLOCK_DIGITS = re.compile(rb"[1-9][0-9]{7,12}")


def _millis(stamp: str | None) -> int | None:
    try:
        instant = datetime.fromisoformat(stamp or "")
        return int(instant.timestamp() * 1000) if instant.tzinfo else None
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _tracks_clock(first: bytes, second: bytes, times: tuple[str, str] | None) -> bool:
    if not times or not _CLOCK_DIGITS.fullmatch(first) or not _CLOCK_DIGITS.fullmatch(second):
        return False
    start, end = map(_millis, times)
    if start is None or end is None or len(first) != len(second):
        return False
    elapsed = end - start
    # Allow probe deadlines and modest drift, never just a pair of numeric IDs.
    return (
        elapsed >= 3_600_000 and abs(int(second) - int(first) - elapsed) <= 10_000 + elapsed // 1000
    )


def compare(
    probe: str,
    a: bytes,
    b: bytes,
    *,
    times: tuple[str, str] | None = None,
) -> list[Span] | None:
    """Approve a stable response or a bounded set of explainable variations."""
    if probe == TLS_SHAPE:
        return [] if a == b and Shape.read(a) else None
    if probe == GREETING:
        from squirrelops_home_sensor.scouts.responders import complete_greeting

        return [] if a == b and complete_greeting(a) else None
    if probe.startswith(("ftp:", "rtsp:")):
        from squirrelops_home_sensor.scouts.responders import valid_sample

        return [] if a == b and valid_sample(probe, a) else None
    head = probe.startswith("http:HEAD ")
    first, second = _parse(a, head_only=head), _parse(b, head_only=head)
    if not first or not second:
        return None
    lines, body = first
    other, other_body = second
    if len(lines) != len(other) or lines[0] != other[0]:
        return None
    fields = b"\r\n".join(lines)
    encoded = _encoding(fields) != b"identity"
    spans: list[Span] = []
    offset = len(lines[0]) + 2
    for left, right in zip(lines[1:], other[1:], strict=True):
        key, _, value = left.partition(b": ")
        start = offset + len(key) + 2
        offset += len(left) + 2
        if key.lower() == b"date" and re.fullmatch(_DATE, value):
            if not right.startswith(key + b": ") or not re.fullmatch(_DATE, right[len(key) + 2 :]):
                return None
            spans.append((start, start + len(value), "date"))
            continue
        if key.lower() == b"set-cookie":
            pair, _, suffix = value.partition(b";")
            name, _, token = pair.partition(b"=")
            prefix = key + b": " + name + b"="
            peer, _, peer_suffix = right.partition(b";")
            shape = _shape(token)
            if (
                shape is None
                or not peer.startswith(prefix)
                or suffix != peer_suffix
                or len(left) != len(right)
                or _shape(peer[len(prefix) :]) != shape
            ):
                return None
            spans.append((start + len(name) + 1, start + len(pair), shape))
        elif key.lower() == b"etag" and left != right:
            # A validator may vary independently of a stable page. Do not
            # confuse a changed weak/strong prefix or syntax with a token.
            tag = re.fullmatch(rb'(?:W/)?"([a-zA-Z0-9+/=]+)"', value)
            if not tag or not right.startswith(key + b": " + value[: tag.start(1)]):
                return None
            peer = right[len(key) + 2 :]
            shape = _shape(tag[1])
            if (
                len(peer) != len(value)
                or not peer.endswith(b'"')
                or shape is None
                or _shape(peer[tag.start(1) : -1]) != shape
            ):
                return None
            spans.append((start + tag.start(1), start + tag.end(1), shape))
        elif key.lower() == b"www-authenticate" and left != right:
            if lines[0][9:12] != b"401" or not right.startswith(key + b": "):
                return None
            peer = right[len(key) + 2 :]
            nonce = _challenge_range(value)
            if not nonce or nonce != _challenge_range(peer):
                return None
            a_start, a_end = nonce
            shape = _shape(value[a_start:a_end])
            if (
                not shape
                or shape != _shape(peer[a_start:a_end])
                or value[:a_start] != peer[:a_start]
                or value[a_end:] != peer[a_end:]
            ):
                return None
            spans.append((start + a_start, start + a_end, shape))
        elif left != right and _CLOCK_FIELD.fullmatch(key):
            if not right.startswith(key + b": ") or not _tracks_clock(
                value, right[len(key) + 2 :], times
            ):
                return None
            spans.append((start, start + len(value), "clock-ms"))
        elif left != right:
            # Compressed lengths can differ for same-width plaintext. Both
            # lengths have already been checked against their actual entities.
            if (
                encoded
                and not head
                and key.lower() == b"content-length"
                and right.startswith(key + b": ")
            ):
                continue
            if key.lower() not in (b"date", b"x-request-id", b"x-correlation-id"):
                return None
            if not right.startswith(key + b": "):
                return None
            delta = _differences(value, right[len(key) + 2 :], start)
            if delta is None:
                return None
            spans.extend(delta)
    if body != other_body:
        # Offsets always count from the start of the first sample, with
        # the body expanded. Never splice generated bytes into a bitstream.
        if encoded:
            body = decoded_entity(fields, body)
            other_body = decoded_entity(b"\r\n".join(other), other_body)
            if body == other_body:
                return spans if len(spans) <= _MAX_SPANS else None
        if probe == ICON or not any(
            line.lower().startswith((b"content-type: text/", b"content-type: application/json"))
            for line in lines
        ):
            return None
        delta = _differences(body, other_body, offset + 2)
        if delta is None:
            return None
        spans.extend(delta)
    return spans if len(spans) <= _MAX_SPANS else None


def _span_buffer(data: bytes, *, head_only: bool) -> bytes:
    """Expand only when the sample has a compressed entity, preserving raw headers."""
    fields, sep, body = data.partition(b"\r\n\r\n")
    if not sep or head_only or not body or _encoding(fields) == b"identity":
        return data
    return fields + sep + decoded_entity(fields, body)


@dataclass(frozen=True)
class Resource:
    data: bytes
    spans: tuple[Span, ...]
    head_only: bool = False
    cache_content_type: bool = False
    persistence: str | None = None
    clock_origin_ms: int | None = None

    @classmethod
    def restore(
        cls,
        probe: str,
        data: bytes,
        metadata: str,
        *,
        captured_at: str | None = None,
    ) -> Resource | None:
        try:
            spans = tuple(tuple(span) for span in json.loads(metadata))
            required = compare(probe, data, data)
            if (
                required is None
                or len(spans) > _MAX_SPANS
                or not all(span in spans for span in required)
            ):
                return None
            clear = _span_buffer(data, head_only=probe.startswith("http:HEAD ")) if spans else data
            previous = 0
            clock_origin = None
            for start, end, kind in spans:
                if not (
                    isinstance(kind, str)
                    and type(start) is int
                    and type(end) is int
                    and previous <= start < end <= len(clear)
                ):
                    return None
                if kind == "clock-ms":
                    clock_origin = _millis(captured_at)
                    field = clear[clear.rfind(b"\r\n", 0, start) + 2 : start]
                    if (
                        clock_origin is None
                        or not probe.startswith("http:")
                        or not field.endswith(b": ")
                        or not _CLOCK_FIELD.fullmatch(field[:-2])
                        or not _CLOCK_DIGITS.fullmatch(clear[start:end])
                        or clear[end : end + 2] != b"\r\n"
                        or end > clear.find(b"\r\n\r\n")
                    ):
                        return None
                elif _shape(clear[start:end]) != kind:
                    return None
                previous = end
            return cls(data, spans, probe.startswith("http:HEAD "), clock_origin_ms=clock_origin)
        except (ValueError, TypeError, RecursionError):
            return None

    def render(self) -> bytes:
        if not self.spans:
            return self.data
        clear = _span_buffer(self.data, head_only=self.head_only)
        output = bytearray(clear)
        values: dict[tuple[str, bytes], bytes] = {}
        # A clock can gain a digit between observations. Render back to
        # front so every offset still addresses the original bytes.
        now = time.time_ns() // 1_000_000 if self.clock_origin_ms is not None else None
        for start, end, shape in reversed(self.spans):
            token = clear[start:end]
            if shape == "clock-ms":
                if now is None or self.clock_origin_ms is None:
                    raise ValueError("Unverified clock")
                output[start:end] = str(int(token) + max(0, now - self.clock_origin_ms)).encode()
                continue
            if (shape, token) not in values:
                values[shape, token] = _fresh(token, shape)
            output[start:end] = values[shape, token]
        if clear is self.data:
            if len(output) > MAX_RESOURCE_BYTES:
                raise ValueError("Rendered response exceeds the resource budget")
            return bytes(output)
        fields, _, updated = bytes(output).partition(b"\r\n\r\n")
        original = self.data.partition(b"\r\n\r\n")[2]
        encoded = rewritten_entity(fields, original, lambda _: updated)
        fields = re.sub(
            rb"(?im)^(content-length: )\d+(?=\r?$)",
            lambda m: m[1] + str(len(encoded)).encode(),
            fields,
        )
        result = fields + b"\r\n\r\n" + encoded
        if len(result) > MAX_RESOURCE_BYTES:
            raise ValueError("Encoded response exceeds the resource budget")
        return result

    @property
    def _challenge(self) -> bytes | None:
        """Only an observed, unambiguous challenge can authorize the client check."""
        head = self.data.partition(b"\r\n\r\n")[0]
        if self.head_only or head[9:12] != b"401":
            return None
        challenges = [
            line.partition(b": ")[2]
            for line in head.split(b"\r\n")[1:]
            if line.lower().startswith(b"www-authenticate:")
        ]
        return challenges[0] if len(challenges) == 1 else None

    @property
    def basic_challenge(self) -> bool:
        challenge = self._challenge
        return challenge is not None and bool(
            re.fullmatch(rb'(?i)Basic +realm="[^"\\\r\n]{1,256}"(?:, *charset="UTF-8")?', challenge)
        )

    @property
    def supported_challenge(self) -> bool:
        return self.basic_challenge or _challenge_range(self._challenge or b"") is not None

    @property
    def denied(self) -> bool:
        return self.data.startswith((b"HTTP/1.0 401 ", b"HTTP/1.1 401 "))

    def reusable(self) -> bool:
        """Only reviewed HTTP/1.1 profiles with unambiguous message boundaries."""
        if not self.persistence or not self.data.startswith(b"HTTP/1.1 "):
            return False
        fields = self.data.partition(b"\r\n\r\n")[0].lower().split(b"\r\n")[1:]
        policy = [field for field in fields if field.startswith(b"connection:")]
        if policy != [b"connection: keep-alive"] and (policy or self.persistence != "implicit"):
            return False
        return self.head_only or any(
            f.startswith((b"content-length: ", b"transfer-encoding: chunked")) for f in fields
        )

    def http_reply(
        self,
        *,
        head: bool,
        representation: Resource | None = None,
        rewrite: Callable[[bytes], bytes],
        matches: Callable[[str | None], bool],
        persistent: bool = False,
    ) -> bytes:
        parsed = _parse(self.render(), head_only=self.head_only)
        if parsed is None:
            raise ValueError("Invalid local representation")
        lines, body = parsed
        fields = [line.partition(b": ") for line in lines[1:]]
        if any(
            name.lower() == b"content-type"
            and value.lower().startswith(
                (
                    b"text/",
                    b"application/json",
                    b"application/xml",
                    b"application/javascript",
                )
            )
            for name, _, value in fields
        ):
            body = rewritten_entity(b"\r\n".join(lines), body, rewrite)
        status = lines[0]
        tag = next((v for k, _, v in fields if k.lower() == b"etag"), None)
        cached = status[9:12] == b"200" and matches(tag.decode("latin1") if tag else None)
        if cached:
            status = status[:9] + b"304 Not Modified"
        output = [status]
        add_close = (
            self.persistence == "implicit"
            and not persistent
            and not any(name.lower() == b"connection" for name, _, _ in fields)
        )
        chunked = False
        for name, sep, value in fields:
            key = name.lower()
            if (
                cached
                and not (self.cache_content_type and key == b"content-type")
                and key
                not in (
                    b"cache-control",
                    b"content-location",
                    b"date",
                    b"etag",
                    b"expires",
                    b"last-modified",
                    b"vary",
                    b"server",
                    b"connection",
                )
            ):
                continue
            if key == b"content-length" and self.head_only and representation:
                paired = _parse(representation.data)
                if paired and paired[0][0] == lines[0] and value == str(len(paired[1])).encode():
                    rendered = representation.http_reply(
                        head=True, rewrite=rewrite, matches=lambda _: False
                    )
                    result = re.search(rb"(?im)^content-length: (\d+)\r$", rendered)
                    if result:
                        value = result[1]
            elif key == b"content-length" and not self.head_only:
                value = str(len(body)).encode()
            elif key == b"transfer-encoding":
                chunked = True
            elif key == b"connection":
                if persistent and self.persistence == "implicit":
                    continue
                if not persistent:
                    value = b"close"
            elif key == b"date" and add_close:
                output.append(b"Connection: close")
                add_close = False
            elif key in (
                b"location",
                b"content-location",
                b"refresh",
                b"link",
                b"www-authenticate",
            ):
                value = rewrite(value)
            output.append(name + sep + value)
        if cached or head or self.head_only or status[9:12] in (b"204", b"304"):
            body = b""
        elif chunked:
            body = (b"%x\r\n" % len(body) + body + b"\r\n" if body else b"") + b"0\r\n\r\n"
        return b"\r\n".join(output) + b"\r\n\r\n" + body
