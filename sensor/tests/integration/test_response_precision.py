"""Synthetic replay tests with loopback listeners and no external connections."""

import json
import re
import zlib

import pytest

from squirrelops_home_sensor.scouts.captures import ROOT
from squirrelops_home_sensor.scouts.fidelity import _round_trip, check
from squirrelops_home_sensor.scouts.replay import Resource, compare
from tests.integration.test_response_exchange import make_endpoint

CONFIG = {"port": 8080, "routes": [{"path": "/", "status": 200}]}


def _text(body, bits=0):
    headers = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
    if bits:
        compressor = zlib.compressobj(wbits=bits)
        body = compressor.compress(body) + compressor.flush()
        headers += b"Content-Encoding: " + (b"gzip" if bits == 31 else b"deflate") + b"\r\n"
    return headers + b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body


def _pair(first, second):
    spans = compare(ROOT, first, second)
    assert spans is not None
    resource = Resource.restore(ROOT, first, json.dumps(spans))
    assert resource
    return resource


@pytest.mark.parametrize("bits", [0, 15, 31])
async def test_volatile_body_in_complete_entity(bits):
    def make(token):
        return _text(b"constant=" + b"f" * 64 + b";nonce=" + token + b";again=" + token, bits)

    a, b = make(b"a" * 32), make(b"acef9784" * 4)
    r = _pair(a, b)
    assert len(r.spans) == 2
    seen = set()
    for _ in range(4):
        headers, _, body = r.http_reply(
            head=False, rewrite=lambda x: x, matches=lambda _: False
        ).partition(b"\r\n\r\n")
        assert b"Content-Length: " + str(len(body)).encode() in headers
        clear = zlib.decompress(body, bits) if bits else body
        assert clear.startswith(b"constant=" + b"f" * 64)
        one, two = re.findall(b"=([a-f0-9]{32})(?:;|$)", clear)
        assert one == two
        seen.add(one)
    assert len(seen) == 4
    assert compare(ROOT, a, _text(b"unsupported change", bits)) is None
    assert (await check(CONFIG, {ROOT: r}, None, "fixture")).depth == 2


async def test_static_hex_corruption_never_learns_new_mask(monkeypatch):
    a = _text(b"fixed=aaaaaaaaaaaaaaaa;nonce=aaaaaaaaffffffff")
    b = a.replace(b"aaaaaaaaffffffff", b"bbbbbbbbffffffff")
    r = _pair(a, b)
    original = Resource.http_reply

    def changed(resource, **options):
        return original(resource, **options).replace(
            b"fixed=aaaaaaaaaaaaaaaa", b"fixed=bbbbbbbbbbbbbbbb"
        )

    monkeypatch.setattr(Resource, "http_reply", changed)
    assert (await check(CONFIG, {ROOT: r}, None, "fixture")).depth < 2


async def test_saved_denial_replays_challenge_with_fresh_nonce():
    first = (
        b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm="fixture", '
        b'qop="auth,auth-int", nonce="aaaaaaaaaaaaaaaa", algorithm=SHA-256\r\n'
        b"Content-Length: 0\r\n\r\n"
    )
    other = first.replace(b"aaaaaaaaaaaaaaaa", b"bbbbbbbbbbbbbbbb")
    resource = _pair(first, other)
    assert resource.supported_challenge and not resource.basic_challenge
    assert compare(ROOT, first, other.replace(b"fixture", b"changed")) is None
    assert compare(ROOT, first, other.replace(b"nonce=", b'nonce="duplicated",nonce=')) is None
    assert (await check(CONFIG, {ROOT: resource}, None, "fixture")).depth == 3
    events = []
    endpoint = make_endpoint(events)
    endpoint.routes = {"/": {"status": 200, "body": "fallback"}}
    endpoint.resources = {ROOT: resource}
    await endpoint.start()
    try:
        seen = set()
        for method in (b"GET", b"HEAD", b"POST"):
            reply = await _round_trip(
                endpoint.bind_port, method + b" / HTTP/1.1\r\nHost: localhost\r\n\r\n"
            )
            nonce = re.search(rb'nonce="([a-f0-9]{16})"', reply)[1]
            assert reply.replace(nonce, b"aaaaaaaaaaaaaaaa") == first
            seen.add(nonce)
        assert len(seen) == len(events) == 3
    finally:
        await endpoint.stop()


def test_identifier_forms_are_consistent_across_surfaces():
    from squirrelops_home_sensor.scanner.bonjour import ServiceRecord
    from squirrelops_home_sensor.scouts.identity import HostIdentity

    mac = "00:00:5e:00:53:0a"
    source = "296367dd-f7c0-413b-855c-773b67f0bdd1"
    outputs = set()
    for index in range(16):
        identity = HostIdentity(bytes([index]) * 32, mac)
        normalized = identity.rewrite(mac).replace(":", "")
        for variant in ["0:0:5e:0:53:a", "00-00-5E-00-53-0A", "0000.5e00.530a", "00005e00530a"]:
            result = identity.rewrite(variant)
            flattened = "".join(v.zfill(2) for v in re.split("[:-]", result.replace(".", "")))
            assert flattened.lower() == normalized
        assert identity.rewrite("0000.5e00.530b") == "0000.5e00.530b"
        record = ServiceRecord.parse(
            "_http._tcp", 8080, {"deviceid": "0000.5e00.530a", "uuid": source}
        )
        fields = record.publish(identity)
        assert fields["deviceid"].replace(".", "") == normalized
        compact = source.replace("-", "")
        assert (
            identity.rewrite(f'device_id="{compact}"')
            == f'device_id="{fields["uuid"].replace("-", "")}"'
        )
        assert (
            identity.rewrite("serial-number=Abc1234").split("=")[1]
            == identity.rewrite("serial=Abc1234").split("=")[1]
        )
        outputs.add((normalized, fields["uuid"]))
    assert len(outputs) == 16


async def test_distinct_service_types_can_share_a_listener():
    from unittest.mock import AsyncMock

    from squirrelops_home_sensor.scouts.mdns import MimicMDNSAdvertiser

    publisher = MimicMDNSAdvertiser()
    publisher._helper = AsyncMock()
    for kind in ("_http._tcp", "_hap._tcp"):
        await publisher.register(7, "192.0.2.48", 8080, kind, "fixture")
    keys = {
        call.kwargs["registration_id"] for call in publisher._helper.register_mdns.await_args_list
    }
    assert len(keys) == 2 and all(key.startswith("mimic:7:8080:") for key in keys)
    await publisher.unregister(7)
    publisher._helper.unregister_mdns.assert_awaited_once_with("mimic:7")


async def test_tls_names_scoped_to_advertised_host_and_safe_headers():
    import asyncio
    import ssl

    from squirrelops_home_sensor.decoys.tls_identity import generate_host_tls_identity
    from squirrelops_home_sensor.decoys.types.mimic import MimicDecoy

    leaf, key = generate_host_tls_identity("fixture", "127.0.0.1")
    mimic = MimicDecoy(
        decoy_id=1,
        name="fixture",
        bind_address="127.0.0.1",
        port_configs=[
            {"port": 8443, "tls": True, "routes": [{"path": "/", "status": 200, "body": "ok"}]}
        ],
        port_remaps={8443: 0},
        tls_cert_pem=leaf,
        tls_key_pem=key,
    )
    events = []
    mimic.on_connection = events.append
    await mimic.start()
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        async def visit(name, path):
            async with asyncio.timeout(5):
                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", mimic.port_remaps[8443], ssl=ctx, server_hostname=name
                )
                writer.write(
                    b"GET "
                    + path
                    + b" HTTP/1.1\r\nHost: fixture\r\nAccept-Encoding: gzip, deflate\r\n"
                    b"Accept: */*\r\nContent-Type: private\r\nX-Secret: private\r\nCookie: private\r\n\r\n"
                )
                await writer.drain()
                assert (await reader.read()).endswith(b"ok")
                writer.close()
                await writer.wait_closed()

        await asyncio.gather(
            visit("fixture.local", b"/one"),
            visit("unrelated.invalid", b"/two"),
            visit("", b"/three"),
        )
        assert len(events) == 3
        assert {e.request_path: e.session.tls_sni for e in events} == {
            "/one": "fixture.local",
            "/two": None,
            "/three": None,
        }
        for e in events:
            assert e.session.request_headers == {
                "accept-encoding": "gzip, deflate",
                "accept": "*/*",
            }
            assert "private" not in repr(e.session) and "unrelated" not in repr(e.session)
    finally:
        await mimic.stop()


def test_challenge_parser_rejects_truncation_duplicates_and_unknown_variation():
    import random

    prefix = b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm="fixture", '
    nonce = b'nonce="abcdefab12345678"'
    end = b"\r\nContent-Length: 0\r\n\r\n"
    raw = prefix + nonce + end
    reference = Resource(raw, ())
    assert reference.supported_challenge
    for n in range(len(nonce)):
        assert not Resource(prefix + nonce[:n] + end, ()).supported_challenge
    for field in (nonce, b'REALM="other"', b'x="unterminated', b" " * 2049):
        assert not Resource(prefix + nonce + b", " + field + end, ()).supported_challenge
    rng = random.Random(23)
    for _ in range(500):
        other = prefix + rng.randbytes(rng.randrange(512)) + end
        assert compare(ROOT, raw, other) is None


def test_non_public_headers_never_become_session_metadata():
    from squirrelops_home_sensor.decoys.session import Session

    session = Session()
    session.http(
        "GET",
        {
            "host": "unrelated.invalid",
            "accept": "text/html, private",
            "authorization": "private",
            "cookie": "private",
            "content-type": "application/json; private",
            "accept-encoding": "gzip\nprivate",
            "connection": "upgrade",
            "upgrade": "websocket",
        },
        "127.0.0.1",
        "fixture",
    )
    assert session.auth_present
    assert session.request_headers == {"connection": "upgrade", "upgrade": "websocket"}
    assert session.host is None
    assert "private" not in repr(session)
    assert "unrelated" not in repr(session)
