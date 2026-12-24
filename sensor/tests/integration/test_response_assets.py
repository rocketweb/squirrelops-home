"""Synthetic sources for the local, bounded asset loader."""

import asyncio

import httpx
import pytest

from squirrelops_home_sensor.scouts import captures as cap
from squirrelops_home_sensor.scouts.assets import page_bundle, references
from squirrelops_home_sensor.scouts.replay import Resource, compare, http_sample

ORIGIN = "http://192.0.2.1:80"
MISS = "/" + "a" * 24


def test_only_automatic_same_origin_static_resources():
    html = b"""
        <img src="/a.png"><img src="/a.png"><link href="main.css" rel="stylesheet">
        <script src="http://192.0.2.1/lib.js?v=8"></script>
        <a href="/admin.js">link</a><link rel="prefetch" href="/pre.js">
        <form action="/config.js"></form><img src="data:image/png,foo">
        <script src="//192.0.2.2/out.js"></script><img src="http://192.0.2.1:81/p.png">
        <img src="http://name@192.0.2.1/a.jpg"><img src="/a.js?session=bad">
        <img src="/danger"><img src="/a%0d.png"><img src="http://[broken/x.js">
        <img src="/a.png?test=2"><img src="//other.invalid/p.svg">
    """
    assert references(ORIGIN, "/", html) == ["/a.png", "/main.css", "/lib.js?v=8"]
    assert references(ORIGIN, "/", b"<base href='//elsewhere.invalid'>" + html) == []
    assert references(
        ORIGIN, "/assets/a.css", b"/*url(b.png)*/url(../fonts/c.woff2)", css=True
    ) == ["/fonts/c.woff2"]


def test_head_length_is_metadata_and_never_creates_a_get_body():
    raw = http_sample(
        httpx.Response(200, headers={"Content-Length": "4096", "X-From": "head"}), b"", head=True
    )
    assert raw
    assert compare("http:HEAD /", raw, raw) == []
    assert compare(cap.ROOT, raw, raw) is None
    obj = Resource.restore("http:HEAD /", raw, "[]")
    assert obj.http_reply(head=True, rewrite=lambda b: b, matches=lambda _: False) == raw


@pytest.mark.asyncio
async def test_source_close_stops_additional_requests():
    connections = []

    async def respond(r, w):
        connections.append(True)
        await r.readuntil(b"\r\n\r\n")
        w.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        )
        await w.drain()
        w.close()

    async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
        base = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        async with httpx.AsyncClient(trust_env=False) as client:
            r = await client.get(base)
            samples = {cap.ROOT: http_sample(r, r.content)}
            await page_bundle(client, base, samples, MISS)
    assert len(connections) == 1


@pytest.mark.asyncio
async def test_real_loopback_bundle():
    calls = []

    async def respond(r, w):
        try:
            while True:
                try:
                    packet = await r.readuntil(b"\r\n\r\n")
                except asyncio.IncompleteReadError:
                    return
                method, url, _ = packet.split(b"\r\n", 1)[0].decode().split()
                calls.append((method, url, b"cookie:" in packet.lower()))
                status = b"200 OK"
                extra = b"Set-Cookie: sid=1234567890123456\r\n"
                media = b"text/html"
                body = b'<script src="site.js"></script><link rel="stylesheet" href="dir/site.css"><img src="redirect.png"><a href="/never.js">link</a>'
                if url == MISS:
                    status = b"404 Gone here"
                    body = b"fixture missing"
                elif url == "/dir/site.css":
                    media = b"text/css"
                    body = b"body{background:url(bg.png)}"
                elif url == "/dir/bg.png":
                    media = b"image/png"
                    body = b"\x00\xff\x18"
                elif url == "/site.js":
                    media = b"text/javascript"
                    body = b"void 0"
                elif url == "/redirect.png":
                    status = b"302 Found"
                    extra = b"Location: /never.js\r\n"
                if method == "HEAD":
                    extra = b"X-Origin: metadata\r\n"
                w.write(
                    b"HTTP/1.1 "
                    + status
                    + b"\r\nContent-Type: "
                    + media
                    + b"\r\n"
                    + extra
                    + b"Content-Length: "
                    + str(len(body)).encode()
                    + b"\r\n\r\n"
                    + (body if method == "GET" else b"")
                )
                await w.drain()
        finally:
            w.close()

    async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
        base = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
        async with httpx.AsyncClient(trust_env=False) as client:
            r = await client.get(base)
            samples = {cap.ROOT: http_sample(r, r.content)}
            await page_bundle(client, base, samples, MISS)
    assert not any(
        cookie or url == "/never.js" or verb not in {"GET", "HEAD"} for verb, url, cookie in calls
    )
    assert samples[cap.NOT_FOUND].endswith(b"fixture missing")
    assert samples["http:GET /dir/bg.png"].endswith(b"\x00\xff\x18")
    head = samples["http:HEAD /site.js"]
    assert head is not None and b"X-Origin: metadata" in head
    assert samples["http:GET /redirect.png"] is None
    assert len(calls) == 10


async def test_connection_close_also_prevents_a_favicon_reconnect():
    from squirrelops_home_sensor.scouts.engine import ScoutEngine, ServiceProfile

    requests = []

    async def respond(reader, writer):
        requests.append(await reader.readline())
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async with await asyncio.start_server(respond, "127.0.0.1", 0) as server:
        port = server.sockets[0].getsockname()[1]
        profile = ServiceProfile(device_id=1, ip_address="127.0.0.1", port=port)
        profile._samples = {}
        engine = ScoutEngine(db=None, deployment_secret=b"x" * 32)
        await engine._probe_http(profile, "127.0.0.1", port, use_tls=False)
    assert requests == [b"GET / HTTP/1.1\r\n"]
    assert profile._samples[cap.ROOT]
