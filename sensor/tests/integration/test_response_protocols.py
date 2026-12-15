"""Synthetic protocol and representation fixtures. All listeners use loopback."""

import asyncio
import random
import zlib

import httpx
import pytest

from squirrelops_home_sensor.scouts import responders
from squirrelops_home_sensor.scouts.captures import GREETING, MAX_RESOURCE_BYTES, ROOT
from squirrelops_home_sensor.scouts.fidelity import _round_trip, check
from squirrelops_home_sensor.scouts.replay import Resource, compare, http_sample
from tests.integration.test_response_exchange import make_endpoint

CONNECT4 = b"\x10\x0c\x00\x04MQTT\x04\x02\x00\x00\x00\x00"
CONNECT5 = b"\x10\x0d\x00\x04MQTT\x05\x02\x00\x00\x00\x00\x00"


def test_mqtt_fragmented_bounded_denial():
    broker = responders.MQTT()
    for packet, reply in [(CONNECT4, b"\x20\x02\x00\x05"), (CONNECT5, b"\x20\x03\x00\x87\x00")]:
        for cut in range(len(packet)):
            state, out, events = broker.step(responders.State(), packet[:cut])
            assert not state.closed and not out and not events
            state, out, events = broker.step(state, packet[cut:])
            assert state.closed and out == reply and events == ["mqtt:CONNECT"]
            assert not state.pending and not broker.step(state, packet)[1]
    for malformed in (
        b"GET / HTTP/1.1\r\n\r\n",
        b"\x10\xff\xff",
        b"\x10\x80\x00",
        CONNECT4 + b"x",
        CONNECT4.replace(b"MQTT", b"Mqtt"),
    ):
        state, out, events = broker.step(responders.State(), malformed)
        assert state.closed and not out and not events
    rng = random.Random(19)
    for _ in range(1500):
        state, out, events = broker.step(responders.State(), rng.randbytes(rng.randrange(9000)))
        assert len(state.pending) <= 11 and len(out) <= 5 and len(events) <= 1
    # Long payloads are counted and discarded. Only the header survives.
    big = b"\x10\x8c\x01" + CONNECT4[2:-2] + b"\x00\x80" + b"x" * 128
    state, out, events = broker.step(responders.State(), big[:-1])
    assert not out and b"x" not in state.pending
    assert broker.step(state, b"x")[1] == b"\x20\x02\x00\x05"


async def test_mqtt_gate_and_single_trip():
    config = {"port": 1883, "mqtt": True}
    assert (await check(config, {}, None, "fixture")).depth == 3
    assert (await check({"port": 1883}, {}, None, "fixture")).depth == 1
    events = []
    endpoint = make_endpoint(events)
    endpoint.mqtt = True
    await endpoint.start()
    try:
        assert await _round_trip(endpoint.bind_port, CONNECT4) == b"\x20\x02\x00\x05"
        assert not await _round_trip(endpoint.bind_port, b"GET / HTTP/1.1\r\n\r\n")
        assert len(events) == 2 and all(e.credential_used is None for e in events)
        assert [e.interaction_type for e in events] == ["mqtt.connect", None]
    finally:
        await endpoint.stop()


async def test_ftp_continuation_must_be_complete():
    raw = b"220-first\r\n" + (b"  detail\r\n" * 64) + b"220 Ready\r\n"
    reader = asyncio.StreamReader()
    for i in range(0, len(raw), 5):
        reader.feed_data(raw[i : i + 5])
    reader.feed_eof()
    assert await responders.greeting(reader, ftp=True) == raw
    assert compare(GREETING, raw, raw) == []
    assert compare(GREETING, raw[:-2], raw[:-2]) is None
    config = {"port": 21, "requires_continuation": True}
    assert (await check(config, {}, None, "fixture")).depth == 0
    assert (await check(config, {GREETING: Resource(raw, ())}, None, "fixture")).depth == 2


@pytest.mark.parametrize("encoding,bits", [("gzip", 31), ("deflate", 15)])
async def test_encoded_entities(encoding, bits):
    def encode(text):
        encoder = zlib.compressobj(wbits=bits)
        return encoder.compress(text) + encoder.flush()

    def sample(body):
        return http_sample(
            httpx.Response(
                200,
                headers={
                    "Content-Type": "text/plain",
                    "Content-Encoding": encoding,
                    "Content-Length": str(len(body)),
                },
            ),
            body,
        )

    raw = encode(b"fixture.local")
    for bad in (raw[:-1], raw + raw, encode(b"x" * (MAX_RESOURCE_BYTES + 1))):
        assert sample(bad) is None
    saved = sample(raw)
    resource = Resource.restore(ROOT, saved, "[]")
    assert resource
    assert resource.http_reply(head=False, rewrite=lambda b: b, matches=lambda _: False) == saved
    result = resource.http_reply(
        head=False, rewrite=lambda _: b"alias.local", matches=lambda _: False
    )
    headers, _, body = result.partition(b"\r\n\r\n")
    assert zlib.decompress(body, bits) == b"alias.local"
    assert b"Content-Length: " + str(len(body)).encode() in headers
    config = {"port": 80, "routes": [{"path": "/", "_source_hostname": "fixture.local"}]}
    assert (await check(config, {ROOT: resource}, None, "alias.local")).depth == 2


async def test_page_requires_matched_local_dependencies():
    def saved(mime, body):
        data = (
            b"HTTP/1.1 200 OK\r\nContent-Type: "
            + mime
            + b"\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        return Resource(data, ())

    cfg = {"port": 8080, "routes": [{"path": "/", "method": "GET", "status": 200}]}
    table = {
        ROOT: saved(
            b"text/html",
            b'<link rel="stylesheet" href="http://192.0.2.50:8080/css/a.css"><a href="/unrelated.js">Link</a><img src="https://example.invalid/icon.png">',
        )
    }

    async def verdict():
        return await check(cfg, table, None, "local", source_ip="192.0.2.50")

    assert (await verdict()).depth == 0
    table["http:GET /css/a.css"] = saved(b"text/css", b'body{background:url("../images/a.png")}')
    assert (await verdict()).depth == 0
    table["http:GET /images/a.png"] = saved(b"image/png", b"fixture")
    assert (await verdict()).depth == 2


async def test_one_tls_connection_even_when_server_closes():
    from squirrelops_home_sensor.decoys.tls_identity import (
        generate_host_tls_identity,
        server_ssl_context,
    )
    from squirrelops_home_sensor.scouts.engine import ScoutEngine

    cert, key = generate_host_tls_identity("fixture", "127.0.0.1")
    connections = []

    async def respond(reader, writer):
        connections.append(True)
        try:
            if await reader.read(4096):
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(respond, "127.0.0.1", 0, ssl=server_ssl_context(cert, key))
    async with server:
        port = server.sockets[0].getsockname()[1]
        engine = ScoutEngine(None, deployment_secret=b"e" * 32)
        for capture in (True, False):
            connections.clear()
            result = await engine._scout_port(
                1, "127.0.0.1", port, capture=capture, observed_http=True, observed_tls=True
            )
            assert result.http_status == 200 and result.tls_not_after
            assert len(connections) == 1
            if capture:
                assert result._samples[ROOT].endswith(b"\r\n\r\nok")


async def test_client_labels_are_fixed_claims_and_do_not_echo_input():
    from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
    from squirrelops_home_sensor.decoys.session import Session, TripPayload

    events = []
    endpoint = make_endpoint(events)
    endpoint.routes = {"/": {"status": 200, "body": "test"}}
    await endpoint.start()
    try:
        for value, expected in [
            (b"Mozilla/5.0 (compatible; Nmap Scripting Engine)", "Nmap"),
            (b"Mozilla/5.0 private", "Browser-like"),
            (b"unrecognized private", None),
            (b"curl/8.0\r\nUser-Agent: Nmap", None),
        ]:
            await _round_trip(
                endpoint.bind_port,
                b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: " + value + b"\r\n\r\n",
            )
            session = events[-1].session
            evidence = DecoyAlertHandler._connection_evidence(
                TripPayload({}, session), observed_at="now"
            )
            assert evidence.get("reported_client") == expected
            assert "private" not in repr(session) and "private" not in repr(evidence)
    finally:
        await endpoint.stop()
    assert "reported_client" not in DecoyAlertHandler._connection_evidence(
        {"reported_client": "invalid"}, observed_at="now"
    )
    session = Session()
    session.identification(b"SSH-2.0-OpenSSH_9.8 private")
    assert not session.reported_client
    session.identification(b"SSH-2.0-OpenSSH_9.8 private\r\n")
    assert session.reported_client == "OpenSSH" and session.operation == "ssh.identification"
    assert "private" not in repr(session)
