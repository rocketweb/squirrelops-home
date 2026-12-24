"""Fixed local replicas and wire checks. All sockets bind loopback only."""

import asyncio
import re
from unittest.mock import patch

import httpx
import pytest

from squirrelops_home_sensor.decoys.types.mimic import _MimicEndpoint
from squirrelops_home_sensor.scouts import captures as cap
from squirrelops_home_sensor.scouts.engine import ScoutEngine
from squirrelops_home_sensor.scouts.replay import Resource, compare, http_sample


def response(body=b"example", **kwargs):
    return httpx.Response(
        200,
        headers=[
            (b"x-Example", b"one"),
            (b"X-Example", b"two"),
            (b"Content-Type", b"text/plain"),
            (b"Content-Length", str(len(body)).encode()),
        ],
        extensions={"reason_phrase": b"Custom"},
        **kwargs,
    )


def test_header_order_case_duplicate_and_reason_are_retained():
    raw = http_sample(response(), b"example")
    assert raw == (
        b"HTTP/1.1 200 Custom\r\nx-Example: one\r\nX-Example: two\r\n"
        b"Content-Type: text/plain\r\nContent-Length: 7\r\n\r\nexample"
    )
    assert http_sample(response(), b"short") is None
    assert http_sample(response(), b"extra payload") is None
    assert compare(cap.ROOT, raw, raw) == []
    assert compare(cap.ROOT, raw, raw.replace(b"example", b"changed")) is None


@pytest.mark.parametrize(
    "header,value",
    [
        ("content-encoding", "gzip"),
        ("transfer-encoding", "chunked"),
        ("set-cookie", "session=opaque"),
        ("upgrade", "websocket"),
        ("authorization", "synthetic"),
        ("x-test", "one\r\ntwo"),
    ],
)
def test_unsupported_framing_and_private_headers_are_ineligible(header, value):
    r = response()
    r.headers[header] = value
    assert http_sample(r, b"example") is None


def test_values_are_regenerated_without_copying_session_material():
    samples = []
    for n, letter in enumerate((b"a", b"b"), 1):
        body = b"nonce=" + letter * 16
        original = response(body)
        original.headers["set-cookie"] = "sid=" + str(n) * 20 + "; Path=/; HttpOnly"
        raw = http_sample(original, body)
        assert raw and str(n).encode() * 20 not in raw
        samples.append(raw)
    spans = compare(cap.ROOT, *samples)
    assert len(spans) == 2
    resource = Resource(samples[0], tuple(spans))
    one, two = resource.render(), resource.render()
    assert one != two
    for data in (one, two):
        assert re.search(rb"sid=\d{20}; Path=/; HttpOnly\r\n", data)
        assert re.search(rb"nonce=[a-f0-9]{16}$", data)
        assert len(data) == len(samples[0])


def test_sample_rejects_ambiguous_changes_and_invalid_metadata():
    raw = http_sample(response(), b"example")
    assert compare(cap.ROOT, raw, raw.replace(b"x-Example", b"X-Example")) is None
    assert compare(cap.ROOT, raw, raw.replace(b"example", b"other")) is None
    assert Resource.restore(cap.ROOT, raw, "[[0,30,null]]") is None
    assert Resource.restore(cap.ROOT, raw, "[]") is not None
    assert Resource.restore(cap.ROOT, raw, '[[10,1,"digits"]]') is None


async def exchange(endpoint, message):
    reader, writer = await asyncio.open_connection("127.0.0.1", endpoint.bind_port)
    try:
        writer.write(message)
        await writer.drain()
        if not message:
            writer.write_eof()
        return await asyncio.wait_for(reader.read(), 3)
    finally:
        writer.close()
        await writer.wait_closed()


async def test_binary_greeting_is_not_recoded_or_line_terminated():
    raw = b"\xff\x00\xfe\n"
    assert compare(cap.GREETING, raw, raw) == []
    events = []
    endpoint = _MimicEndpoint(
        "127.0.0.1",
        1234,
        [],
        None,
        "old",
        events.append,
        set(),
        bind_port=0,
    )
    endpoint.resources = {cap.GREETING: Resource(raw, ())}
    await endpoint.start()
    try:
        assert await exchange(endpoint, b"") == raw
        assert len(events) == 1
    finally:
        await endpoint.stop()


async def test_full_entity_from_existing_requests_only():
    calls = []
    body = b"\xe9" + b"a" * 6000

    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield body

    def handler(request):
        calls.append((request.method, request.url.path))
        assert "Cookie" not in request.headers
        if request.url.path == "/":
            resp = response(body, stream=Stream())
            resp.headers["Set-Cookie"] = "id=0123456789123456"
            return resp
        return httpx.Response(404, stream=Stream())

    client = httpx.AsyncClient
    with patch(
        "httpx.AsyncClient", lambda **kw: client(transport=httpx.MockTransport(handler), **kw)
    ):
        profile = await ScoutEngine(db=None)._scout_port(1, "192.0.2.1", 80, capture=True)
    assert calls == [("GET", "/"), ("GET", "/favicon.ico")]
    assert len(profile.http_body_snippet) <= 2048
    assert profile.http_headers is not None
    assert "set-cookie" not in profile.http_headers
    raw = profile._samples[cap.ROOT]
    assert raw is not None
    assert raw.endswith(body)
    assert b"0123456789123456" not in raw
    assert profile._samples[cap.ICON] is None


async def test_published_response_and_visitor_input_are_independent():
    events = []
    endpoint = _MimicEndpoint(
        "127.0.0.1",
        80,
        [
            {"path": "/", "body": "summary", "_source_hostname": "source.local"},
            {"path": "/local", "body": "local-only"},
        ],
        None,
        None,
        events.append,
        set(),
        bind_port=0,
        advertised_hostname="office.local",
    )
    data = b"\xffsource.local" + b" " * 6000
    raw = http_sample(response(data), data)
    missing = b"HTTP/1.0 404 Absent\r\nX-Original: yes\r\n\r\nmissing"
    endpoint.resources = {cap.ROOT: Resource(raw, ()), cap.NOT_FOUND: Resource(missing, ())}
    await endpoint.start()
    try:
        with patch.object(httpx.AsyncClient, "send", side_effect=AssertionError("outbound")):
            result = await exchange(endpoint, b"GET / HTTP/1.1\r\n\r\n")
            assert result == raw.replace(b"source.local", b"office.local")
            head = await exchange(endpoint, b"HEAD / HTTP/1.1\r\n\r\n")
            assert head == result.split(b"\r\n\r\n")[0] + b"\r\n\r\n"
            assert await exchange(endpoint, b"GET /other HTTP/1.1\r\n\r\n") == missing
            assert (await exchange(endpoint, b"GET /local HTTP/1.1\r\n\r\n")).endswith(
                b"local-only"
            )
        assert len(events) == 4
    finally:
        await endpoint.stop()
