"""Round trips with generated local fixtures, without a network source."""

import asyncio
import random

from squirrelops_home_sensor.decoys.markers import MarkerIndex
from squirrelops_home_sensor.decoys.types.mimic import _MimicEndpoint
from squirrelops_home_sensor.scouts import responders as r
from squirrelops_home_sensor.scouts.identity import HostIdentity
from squirrelops_home_sensor.scouts.replay import Resource

FTP = {
    r.GREETING: b"220-one\r\n220 two\r\n",
    r.FTP_FEAT: b"211-list\r\n A\r\n211 end\r\n",
    r.FTP_SYST: b"215 type\r\n",
    r.FTP_QUIT: b"221 end\r\n",
}
RTSP = {
    r.OPTIONS: b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n",
    r.DESCRIBE: b'RTSP/1.0 401 Unauthorized\r\nCSeq: 2\r\nWWW-Authenticate: Basic realm="test"\r\n\r\n',
}


def test_exchange_gate_and_bounds():
    rng = random.Random(29)
    for data in (FTP, RTSP):
        for key in data:
            assert not r.select({**data, key: data[key][:-1]})
            assert not r.select({k: v for k, v in data.items() if k != key})
        responder = r.select(data)
        assert responder
        for _ in range(256):
            payload = rng.randbytes(rng.randrange(r.MAX_INPUT + 1))
            state, reply, events = responder.step(r.State(), payload)
            assert (state, reply, events) == responder.step(r.State(), payload)
            assert state.consumed <= r.MAX_INPUT and len(reply) <= r.MAX_REPLY * r.MAX_STEPS
            assert responder.step(state, b"x" * (r.MAX_INPUT + 1))[0].closed
    assert not r.select({**RTSP, r.DESCRIBE: RTSP[r.DESCRIBE].replace(b"Basic", b"Digest")})
    state, out, events = r.select(FTP).step(r.State(), b"FEAT\r\n" * 100)
    assert state.closed and out == FTP[r.FTP_FEAT] * r.MAX_STEPS and len(events) == r.MAX_STEPS


def make_endpoint(events):
    return _MimicEndpoint(
        bind_ip="127.0.0.1",
        port=0,
        routes=[],
        server_header=None,
        protocol_banner=None,
        connection_callback=events.append,
        credential_values=set(),
    )


async def test_round_trips():
    for samples, request, expected in [
        (FTP, b"feat\r\nSYST\r\nQUIT\r\n", FTP[r.FTP_FEAT] + FTP[r.FTP_SYST] + FTP[r.FTP_QUIT]),
        (
            RTSP,
            b"OPTIONS * RTSP/1.0\r\nCSeq: 55\r\n\r\nDESCRIBE * RTSP/1.0\r\nCSeq: 56\r\n\r\n",
            RTSP[r.OPTIONS].replace(b"CSeq: 1", b"CSeq: 55")
            + RTSP[r.DESCRIBE].replace(b"CSeq: 2", b"CSeq: 56"),
        ),
        (FTP, b"GET / HTTP/1.1\r\n\r\n", b""),
        (RTSP, b"GET / HTTP/1.1\r\n\r\n", b""),
    ]:
        events = []
        endpoint = make_endpoint(events)
        endpoint.resources = {
            key: Resource.restore(key, value, "[]") for key, value in samples.items()
        }
        assert all(endpoint.resources.values())
        await endpoint.start()
        try:
            async with asyncio.timeout(3):
                reader, writer = await asyncio.open_connection("127.0.0.1", endpoint.bind_port)
                if samples is FTP:
                    assert await reader.readexactly(len(FTP[r.GREETING])) == FTP[r.GREETING]
                writer.write(request[:3])
                await writer.drain()
                await asyncio.sleep(0.01)
                writer.write(request[3:])
                await writer.drain()
                writer.write_eof()
                assert await reader.read() == expected
                writer.close()
                await writer.wait_closed()
                assert len(events) == 1 and events[0].credential_used is None
        finally:
            await endpoint.stop()


def test_local_ids():
    src = "00:00:5e:00:53:01"
    text = src + " 00005e005301 uuid:12345678-1234-4234-8234-123456789abc serial=Ab123456"
    local = HostIdentity(b"x" * 32, src)
    other = HostIdentity(b"y" * 32, src)
    result = local.rewrite(text)
    assert result == local.rewrite(text) and other.rewrite(text) != result
    assert result.split()[0].replace(":", "") == result.split()[1]
    assert not set(result.split()).intersection(text.split())
    assert local.rewrite("00:00:5e:00:53:02") == "00:00:5e:00:53:02"
    endpoint = make_endpoint([])
    assert (
        endpoint._rewrite_source_identity("192.0.2.19", {"_source_ip": "192.0.2.1"}) == "192.0.2.19"
    )


async def test_known_markers():
    class Store:
        async def execute_fetchall(self, sql):
            return [("synthetic:test",)]

    endpoint = make_endpoint([])
    markers = MarkerIndex(b"x" * 32)
    endpoint.marker_index = markers
    await markers.refresh(Store())
    assert (
        endpoint._check_credentials({"Authorization": "Bearer synthetic:test"}, "")
        == "synthetic:test"
    )
    assert (
        endpoint._check_credentials(
            {"Content-Type": "application/json"}, '{"username":"synthetic","password":"test"}'
        )
        == "synthetic:test"
    )
    assert not endpoint._check_credentials({"Authorization": "Bearer unknown"}, "")
    assert not endpoint.credential_values


def test_paired_head():
    headers = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\n"
    head = Resource.restore("http:HEAD /", headers, "[]")
    get = Resource.restore("http:GET /", headers + b"abc", "[]")
    assert head.http_reply(
        head=True, representation=get, rewrite=lambda x: x + x, matches=lambda _: False
    ) == headers.replace(b": 3", b": 6")


async def test_local_gate():
    from squirrelops_home_sensor.scouts.fidelity import check

    for samples, depth in [(FTP, 2), (RTSP, 3)]:
        table = {k: Resource.restore(k, v, "[]") for k, v in samples.items()}
        result = await check({"port": 1234}, table, None, "test")
        assert result.depth == depth and result.tier == "client"
    config = {"port": 8080, "routes": [{"path": "/", "_source_ip": "192.0.2.1"}]}
    response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\n192.0.2.1"
    table = {"http:GET /": Resource.restore("http:GET /", response, "[]")}
    assert (await check(config, table, None, "test")).depth == 2
    table["http:GET /\n"] = table["http:GET /"]
    assert (await check(config, table, None, "test")).depth == 1


def test_observed_records():
    from squirrelops_home_sensor.scanner.bonjour import ServiceRecord

    record = ServiceRecord.parse(
        "_http._tcp.local.",
        8080,
        {
            b"path": b"/ui",
            b"deviceid": b"00:00:5e:00:53:08",
            b"version": b"17",
            b"account": b"excluded",
            b"arbitrary": b"excluded",
            b"rp": b"/?param=excluded",
        },
    )
    assert record.kind == "_http._tcp"
    assert ServiceRecord.unpack([record.as_dict()]) == (record,)
    local = HostIdentity(b"x" * 32, "00:00:5e:00:53:08")
    props = record.publish(local)
    assert props == {"path": "/ui", "version": "17", "deviceid": local.rewrite(local.source_mac)}
    assert not ServiceRecord.parse("_other._udp.local.", 1234, {})
    assert not ServiceRecord.parse("_http._tcp.local.", 65536, {})


async def test_measurements():
    import json

    from squirrelops_home_sensor.decoys.session import TripPayload

    events = []
    endpoint = make_endpoint(events)
    endpoint.routes = {"/": {"status": 200, "body": "test"}}
    await endpoint.start()
    try:
        async with asyncio.timeout(3):
            reader, writer = await asyncio.open_connection("127.0.0.1", endpoint.bind_port)
            message = b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: curl/8.0 private\r\n\r\n"
            writer.write(message)
            await writer.drain()
            response = await reader.read()
            writer.close()
            await writer.wait_closed()
            session = events[0].session
            assert session.bytes_in == len(message) and session.bytes_out == len(response) > 0
            assert (session.method, session.host, session.agent) == ("GET", "127.0.0.1", "curl/8.0")
            assert json.dumps(TripPayload({}, session)) == "{}"
    finally:
        await endpoint.stop()


async def test_gate_rejects_a_renderer_that_changes_headers(monkeypatch):
    from squirrelops_home_sensor.scouts.fidelity import check

    sample = b"HTTP/1.1 200 OK\r\nX-Test: A\r\nX-Test: B\r\n\r\nbody"
    config = {"port": 8080, "routes": [{"path": "/"}]}
    table = {"http:GET /": Resource.restore("http:GET /", sample, "[]")}
    monkeypatch.setattr(
        Resource, "http_reply", lambda *args, **kwargs: sample.replace(b"X-Test: A\r\n", b"")
    )
    assert (await check(config, table, None, "test")).depth == 1


async def test_challenge_stays_protected():
    from squirrelops_home_sensor.scouts.captures import ROOT
    from squirrelops_home_sensor.scouts.fidelity import check
    from squirrelops_home_sensor.scouts.replay import Resource

    raw = (
        b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm="fixture"\r\n'
        b"Content-Length: 0\r\n\r\n"
    )
    sample = Resource(raw, ())
    assert sample.basic_challenge
    assert not Resource(raw.replace(b"401", b"200"), ()).basic_challenge
    assert not Resource(raw.replace(b"Basic", b"Digest"), ()).basic_challenge
    assert not Resource(
        raw.replace(b"Content-Length", b"WWW-Authenticate: Basic\r\nContent-Length"), ()
    ).basic_challenge
    routes = [{"path": "/", "status": 200, "body": "fallback"}]
    verdict = await check({"port": 8080, "routes": routes}, {ROOT: sample}, None, "fixture")
    assert (verdict.depth, verdict.tier) == (3, "client")
    events = []
    endpoint = make_endpoint(events)
    endpoint.routes = {"/": routes[0]}
    endpoint.resources = {ROOT: sample}
    await endpoint.start()
    try:
        async with asyncio.timeout(4):
            for method, field in [
                (b"GET", b""),
                (b"GET", b"Authorization: invalid\r\n"),
                (b"POST", b"Authorization: invalid\r\n"),
                (b"HEAD", b""),
            ]:
                reader, writer = await asyncio.open_connection("127.0.0.1", endpoint.bind_port)
                writer.write(method + b" / HTTP/1.1\r\nHost: localhost\r\n" + field + b"\r\n")
                await writer.drain()
                result = await reader.read()
                writer.close()
                await writer.wait_closed()
                assert result == raw
                assert events[-1].session.auth_present == bool(field)
                assert "invalid" not in repr(events[-1])
            assert len(events) == 4
    finally:
        await endpoint.stop()
