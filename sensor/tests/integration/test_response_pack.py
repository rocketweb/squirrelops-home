"""Synthetic HTTP profile tests. No server fingerprints or external requests."""

import hashlib
import json
import os
from unittest.mock import AsyncMock

import pytest

from squirrelops_home_sensor.scouts import captures as cap
from squirrelops_home_sensor.scouts import packs as p
from squirrelops_home_sensor.scouts.fidelity import Assessment, _round_trip, check
from squirrelops_home_sensor.scouts.replay import Resource, compare
from tests.integration.test_mimic_orchestrator import mimic_setup as mimic_setup
from tests.integration.test_response_exchange import make_endpoint


def reply(status):
    body = status + b"\r\n"
    return (
        b"HTTP/1.1 "
        + status
        + b"\r\nServer: fixture\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + body
    )


ROOT = reply(b"200 OK")
MISSING = reply(b"404 Missing")
OPTIONS = reply(b"405 Unsupported")
CONFIG = {"port": 8080, "routes": [{"path": "/", "status": 200}]}


def table():
    return {cap.ROOT: Resource(ROOT, ()), cap.NOT_FOUND: Resource(MISSING, ())}


def write_pack(directory, **changes):
    path = directory / "example"
    path.mkdir(exist_ok=True)
    data = {
        "server": "fixture",
        "options_status": "405 Unsupported",
        "missing_sha256": p.signature(MISSING),
        "options_sha256": p.signature(OPTIONS),
    }
    data.update(changes)
    raw = json.dumps(data).encode()
    (path / "http.json").write_bytes(raw)
    (path / "pack.json").write_text(
        json.dumps(
            {
                "name": "example",
                "schema": 1,
                "version": 1,
                "description": "example",
                "sha256": {"http.json": hashlib.sha256(raw).hexdigest()},
            }
        )
    )
    return path


def load(directory):
    return p.load_packs(directory, owner=os.getuid())


async def test_matching_profile_applies_to_one_method_only(tmp_path):
    write_pack(tmp_path)
    profiles = load(tmp_path)
    before = table()
    after = p.supplement(before, profiles)
    assert p.OPTIONS not in before and after[p.OPTIONS].data == OPTIONS
    assert (await check(CONFIG, after, None, "fixture")).depth == 2
    events = []
    endpoint = make_endpoint(events)
    endpoint.routes = {"/": CONFIG["routes"][0]}
    endpoint.resources = after
    await endpoint.start()
    try:
        for request, expected in [
            (b"OPTIONS /", OPTIONS),
            (b"GET /", ROOT),
            (b"GET /unknown", MISSING),
        ]:
            actual = await _round_trip(
                endpoint.bind_port, request + b" HTTP/1.1\r\nHost: localhost\r\n\r\n"
            )
            assert actual == expected
        assert len(events) == 3
        assert endpoint._resource_for("OPTIONS", "/other", None) is None
        assert endpoint._resource_for("OPTIONS", "/?next=1", None) is None
    finally:
        await endpoint.stop()


def test_never_override_or_guess(tmp_path):
    write_pack(tmp_path)
    packs = load(tmp_path)
    for original in [
        {},
        {cap.ROOT: Resource(ROOT, ())},
        {**table(), cap.NOT_FOUND: Resource(MISSING.replace(b"Missing", b"Private"), ())},
        {**table(), cap.ROOT: Resource(ROOT.replace(b"fixture", b"another"), ())},
        {**table(), p.OPTIONS: Resource(MISSING, ())},
    ]:
        assert p.supplement(original, packs) is original
    original = table()
    assert p.supplement(original, packs + packs) is original
    write_pack(tmp_path, options_sha256="0" * 64)
    assert p.supplement(original, load(tmp_path)) is original


@pytest.mark.parametrize(
    "change",
    [
        "extra",
        "status",
        "owner",
        "file",
        "folder",
        "tamper",
        "unknown",
        "symlink",
        "oversize",
        "duplicate",
    ],
)
def test_untrusted_data_does_not_disable_ordinary_service(tmp_path, change):
    path = write_pack(tmp_path)
    data = path / "http.json"
    manifest = path / "pack.json"
    if change == "extra":
        write_pack(tmp_path, script="unrecognized")
    elif change == "status":
        write_pack(tmp_path, options_status="405 Test\r\nExtra: injected")
    elif change == "owner":
        assert not p.load_packs(tmp_path, owner=os.getuid() + 1)
        return
    elif change == "file":
        data.chmod(0o666)
    elif change == "folder":
        path.chmod(0o777)
    elif change == "tamper":
        data.write_bytes(data.read_bytes() + b" ")
    elif change == "unknown":
        manifest.write_text(manifest.read_text().replace('"schema": 1', '"schema": 2'))
    elif change == "symlink":
        peer = path / "copy"
        data.rename(peer)
        data.symlink_to(peer)
    elif change == "oversize":
        manifest.write_bytes(manifest.read_bytes() + b" " * 4096)
    else:
        manifest.write_text('{"schema": 1,' + manifest.read_text()[1:])
    assert not load(tmp_path)


async def test_optional_response_never_qualifies_or_disables_host(
    mimic_setup, db, tmp_path, monkeypatch
):
    import squirrelops_home_sensor.scouts.orchestrator as module
    from tests.integration.test_response_admission import enable

    write_pack(tmp_path)
    lab = mimic_setup
    orch = enable(lab)
    orch._http_packs = load(tmp_path)
    assert await orch.evaluate_and_deploy() == 0
    (target,) = lab.engine.pending_targets
    for item, raw in [(cap.ROOT, ROOT), (cap.NOT_FOUND, MISSING)]:
        for _ in range(2):
            await cap.observe(db, target, item, raw)
    assert await orch.evaluate_and_deploy() == 1
    (owner,) = orch._active_mimics
    resources = orch._active_mimics[owner].resources[8080]
    assert resources[p.OPTIONS].data == OPTIONS
    assert p.OPTIONS not in (await cap.approved(db, 1, target.ip))[8080]
    verify = AsyncMock(
        side_effect=[Assessment(0, None, "mismatch"), Assessment(2, "scanner", None)]
    )
    monkeypatch.setattr(module, "check", verify)
    configs = [CONFIG.copy()]
    fallback = await orch._verified_resources(owner, "fixture", configs, 1, target.ip)
    assert configs and fallback[8080][cap.ROOT].data == ROOT and p.OPTIONS not in fallback[8080]
    assert verify.await_count == 2


def test_etag_variation_requires_matching_quotes_strength_and_shape():
    first = b'HTTP/1.1 200 OK\r\nETag: W/"01234567abcdefab"\r\n\r\nfixture'
    second = first.replace(b"01234567abcdefab", b"abcdefab01234567")
    spans = compare(cap.ROOT, first, second)
    assert spans and len(spans) == 1
    item = Resource.restore(cap.ROOT, first, json.dumps(spans))
    assert item.render() != item.render()
    assert compare(cap.ROOT, first, second.replace(b"W/", b"")) is None
    assert compare(cap.ROOT, first, second.replace(b'"', b"'")) is None
    assert compare(cap.ROOT, first, second.replace(b"fixture", b"changed")) is None


async def test_cached_header_and_empty_method_listing(tmp_path):
    missing = MISSING.replace(b"Content-Length:", b"Content-Type: text/plain\r\nContent-Length:")
    root = ROOT.replace(b"Content-Length:", b"Content-Type: text/plain\r\nContent-Length:")
    expected = b"HTTP/1.1 200 OK\r\nServer: fixture\r\nAllow: OPTIONS, GET, HEAD\r\nContent-Length: 0\r\n\r\n"
    write_pack(
        tmp_path,
        options_status="200 OK",
        allow="OPTIONS, GET, HEAD",
        cache_content_type=True,
        missing_sha256=p.signature(missing),
        options_sha256=p.signature(expected),
    )
    before = {cap.ROOT: Resource(root, ()), cap.NOT_FOUND: Resource(missing, ())}
    after = p.supplement(before, load(tmp_path))
    assert after[p.OPTIONS].data == expected
    assert after[cap.ROOT].cache_content_type and not before[cap.ROOT].cache_content_type
    assert (await check(CONFIG, after, None, "fixture")).depth == 2
    write_pack(tmp_path, options_status="200 OK", allow="GET\r\nAdded: data")
    assert not load(tmp_path)


@pytest.mark.parametrize("mode", ["explicit", "implicit"])
async def test_pack_persistence_is_checked_on_one_socket(tmp_path, mode):
    write_pack(tmp_path, persistence=mode)
    current = table()
    date = b"Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n"
    field = b"Connection: keep-alive\r\n" if mode == "explicit" else b""
    current[cap.ROOT] = Resource(ROOT.replace(b"Server:", field + date + b"Server:"), ())
    resources = p.supplement(current, load(tmp_path))
    assert (await check(CONFIG, resources, None, "fixture")).depth == 2
    assert resources[cap.ROOT].reusable() and not current[cap.ROOT].reusable()
    events = []
    endpoint = make_endpoint(events)
    endpoint.routes = {"/": CONFIG["routes"][0]}
    endpoint.resources = resources
    await endpoint.start()
    try:
        request = b"GET / HTTP/1.1\r\nHost: fixture\r\n\r\n"
        expected = current[cap.ROOT].data
        closed = expected.replace(field + date, b"Connection: close\r\n" + date)
        assert await _round_trip(endpoint.bind_port, request * 17) == expected * 15 + closed
        assert len(events) == 1
        for header in (
            b"Connection: close",
            b"Connection: keep-alive\r\nConnection: keep-alive",
            b"Content-Length: 1",
            b"Upgrade: fixture",
            b"Host: duplicate",
            b"Malformed",
        ):
            packet = request[:-2] + header + b"\r\n\r\n" + request
            assert await _round_trip(endpoint.bind_port, packet) == closed
    finally:
        await endpoint.stop()


async def test_persistence_refuses_ambiguous_or_unframed_responses(tmp_path):
    write_pack(tmp_path, persistence="other")
    assert not load(tmp_path)
    for data in (
        ROOT,
        ROOT.replace(b"Server:", b"Connection: close\r\nServer:"),
        ROOT.replace(b"Content-Length:", b"Connection: keep-alive\r\nX-Length:"),
        ROOT.replace(b"Server:", b"Connection: keep-alive\r\nConnection: close\r\nServer:"),
    ):
        assert not Resource(data, (), persistence="explicit").reusable()
    write_pack(tmp_path, persistence="explicit")
    assert (await check(CONFIG, p.supplement(table(), load(tmp_path)), None, "fixture")).depth < 2


async def test_followup_marker_upgrades_one_trip_without_recording_url_values(mimic_setup):
    orch = mimic_setup.orchestrator
    assert await orch.evaluate_and_deploy() == 1
    primary = next(iter(orch._active_mimics))
    events = []
    endpoint = make_endpoint(events)
    endpoint.routes = {"/": CONFIG["routes"][0]}
    endpoint.resources = {cap.ROOT: Resource(ROOT, (), persistence="implicit")}
    endpoint.credential_values = {"fixture-marker"}
    endpoint.port = 8080
    endpoint.bind_port = 0
    await endpoint.start()
    try:
        packet = (
            b"GET /?note=private HTTP/1.1\r\nHost: fixture\r\n\r\n"
            b"GET /?code=private HTTP/1.1\r\nHost: fixture\r\n"
            b"Authorization: Bearer fixture-marker\r\n\r\n"
        )
        assert await _round_trip(endpoint.bind_port, packet) == ROOT * 2
        assert [e.continuation for e in events] == [False, True]
        assert events[1].credential_used == "fixture-marker"
        assert events[0].session.auth_present and events[0].session.bytes_in == len(packet)
        orch._event_bus.publish.reset_mock()
        for event in events:
            assert event.request_path == "/"
            await orch._async_handle_connection(event, decoy_id=primary)
        calls = orch._event_bus.publish.await_args_list
        assert [c.args[0] for c in calls] == ["decoy.trip", "decoy.credential_trip"]
        assert "private" not in repr(calls)
    finally:
        await endpoint.stop()
