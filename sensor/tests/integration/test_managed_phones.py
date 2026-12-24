"""Real API, committed pairing state and durable phone registry with a fake provider."""

import asyncio
import hashlib
import json
import os
import time
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import x25519
from fastapi import HTTPException

from squirrelops_home_sensor.api.deps import verify_client_cert
from squirrelops_home_sensor.api.routes_pairing import (
    _init_pairing_state,
    _revision,
    revoke_manager,
)
from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.phone.console import dispatch
from squirrelops_home_sensor.phone.management import ManagedPhones


def fp(cert):
    return "sha256:" + hashlib.sha256(cert).hexdigest()


async def manager(db, cert):
    async with transaction(db):
        cursor = await db.execute(
            "INSERT INTO pairing(client_name,client_cert_fingerprint,paired_at) VALUES(?,?,?)",
            ("Phone", fp(cert), "2026-01-01T00:00:00Z"),
        )
    return cursor.lastrowid


@pytest.fixture
async def phones(app, db, secret_store, monkeypatch):
    await manager(db, b"first")
    await manager(db, b"second")
    service = ManagedPhones(secret_store, db)
    await service.provision()
    app.state.phones = service
    _init_pairing_state(app.state, app.state.config)["phones"] = service
    del app.dependency_overrides[verify_client_cert]
    monkeypatch.setattr(service, "start", lambda: None)
    monkeypatch.setattr(service.beat, "submit", AsyncMock())
    monkeypatch.setattr(service, "_call", AsyncMock())

    async def relay(inv, op, *args):
        if op == "open":
            inv.expiry = int(time.time()) + 600
            return "private-invitation"
        if op == "pending":
            if inv.blob is None:
                inv.route = os.urandom(16)
                inv.blob = os.urandom(64)
                inv.device = x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()
            return "123456"
        assert op in ("finish", "cancel")

    monkeypatch.setattr(service, "relay", relay)
    yield service
    await service.stop()


async def send(app, method, path="", body=None, *, cert=b"first", key=None):
    async def test_scope(scope, receive, send):
        if cert:
            scope["extensions"] = {"tls": {"client_cert_der": cert}}
        await app(scope, receive, send)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_scope), base_url="https://sensor.invalid"
    ) as client:
        return await client.request(
            method,
            "/phones" + path,
            json=body,
            headers={"Idempotency-Key": key or os.urandom(16).hex()},
        )


async def start(app, **kwargs):
    response = await send(
        app, "POST", "/enrollments", dict(mode="self", name="Office phone") | kwargs
    )
    assert response.status_code == 201, response.text
    assert response.headers["cache-control"] == "no-store"
    return response.json()["id"]


async def accept(phones, key):
    info = await dispatch(phones, {"op": "inspect", "id": key})
    assert info["comparison"] == "123456"
    result = await dispatch(phones, {"op": "approve", "id": key, "claim": info["claim"]})
    assert result["state"] == "active"
    await asyncio.gather(*list(phones.tasks))
    identifier = result["id"]
    assert isinstance(identifier, str)
    return identifier


async def test_response_boundaries(phones, app, monkeypatch):
    key = await start(app)
    phone = await accept(phones, key)
    inventory = phones.inventory

    async def expanded(actor):
        records = await inventory(actor)
        records[0].update(route="private", token="private", owner="private", invitation="private")
        return records

    monkeypatch.setattr(phones, "inventory", expanded)
    response = await send(app, "GET")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    (record,) = response.json()
    assert record["id"] == phone
    assert not {"route", "token", "owner", "invitation"} & record.keys()
    assert "failure" in record and record["failure"] is None


async def test_self_approval_hidden_and_single_use(phones, app):
    assert (await send(app, "GET", cert=None)).status_code == 403
    key = await start(app)
    path = "/enrollments/" + key
    state = await send(app, "GET", path)
    assert not {"claim", "comparison", "invitation"} & state.json().keys()
    assert (await send(app, "GET", path, cert=b"second")).status_code == 404
    assert (await send(app, "POST", path + "/confirm", {"claim": "a" * 64})).status_code == 404
    phone = await accept(phones, key)
    assert (await send(app, "GET", path)).status_code == 404
    (record,) = (await send(app, "GET")).json()
    assert record["id"] == phone and record["is_current"] and record["test_state"] == "accepted"
    assert not {"device", "route", "owner", "message_key", "token"} & record.keys()
    phones.beat.submit.assert_awaited_once()
    assert (
        await send(app, "PATCH", "/" + phone, dict(revision=1, minimum="critical", silence=0))
    ).status_code == 200
    assert (
        await send(app, "PATCH", "/" + phone, dict(revision=1, minimum="low"))
    ).status_code == 412
    assert phones.phones[phone].minimum == "critical"
    assert (await send(app, "POST", "/" + phone + "/test", key="f" * 32)).status_code == 202
    assert (await send(app, "POST", "/" + phone + "/test", key="f" * 32)).status_code == 409
    assert (await send(app, "DELETE", "/" + phone)).status_code == 204
    assert (await send(app, "DELETE", "/" + phone)).status_code == 204
    assert not phones.phones


async def test_designated_approver_and_changed_claim(phones, app):
    for revision in (None, _revision(fp(b"prior"))):
        body = dict(mode="self", name="Phone", approver_id=2, approver_revision=revision)
        assert (await send(app, "POST", "/enrollments", body)).status_code == 409
    key = await start(app, approver_id=2, approver_revision=_revision(fp(b"second")))
    path = "/enrollments/" + key
    assert not phones.pending_list(None)
    assert (await send(app, "GET", path)).json().get("comparison") is None
    info = (await send(app, "GET", path, cert=b"second")).json()
    assert info["comparison"] == "123456"
    phones.requests[key].invitation.blob = os.urandom(64)
    data = {"claim": info["claim"]}
    assert (await send(app, "POST", path + "/confirm", data, cert=b"second")).status_code == 409
    assert not phones.phones
    assert (await send(app, "DELETE", path)).status_code == 204


async def invite_recipient(app):
    other = await start(app, mode="invite")
    info = (await send(app, "GET", "/enrollments/" + other)).json()
    response = await send(
        app, "POST", "/enrollments/" + other + "/confirm", {"claim": info["claim"]}
    )
    assert response.status_code == 200
    return response.json()["id"]


async def test_revocation_cancels_link_independent_of_pairing_row_reuse(phones, app, db):
    key = await start(app)
    phone = await accept(phones, key)
    independent = await invite_recipient(app)
    await revoke_manager(db, app.state.pairing_state, 1, _revision(fp(b"first")))
    assert set(phones.phones) == {independent}
    assert phone not in phones.phones
    assert (await send(app, "GET")).status_code == 403
    async with transaction(db):
        await db.execute(
            "INSERT INTO pairing(id,client_name,client_cert_fingerprint,paired_at) VALUES(1,'New',?,'2026-01-01')",
            (fp(b"new"),),
        )
    visible = (await send(app, "GET", cert=b"new")).json()
    assert all(not p["is_current"] for p in visible)
    assert (await phones.row(independent))["owner_id"] is None


async def test_lost_manager_cancels_only_its_work_before_relay_cleanup(
    phones, app, db, secret_store, monkeypatch
):
    from squirrelops_home_sensor.alerts.dispatcher import AlertDispatcher
    from squirrelops_home_sensor.events.bus import EventBus
    from squirrelops_home_sensor.events.log import EventLog
    from squirrelops_home_sensor.recovery import RecoveryServer
    from tests.integration.outbox_harness import deliveries, raise_alert

    # The lost phone is the only manager. An invited recipient has no management access.
    await revoke_manager(db, app.state.pairing_state, 2, _revision(fp(b"second")))
    owner = await accept(phones, await start(app))
    guest = await invite_recipient(app)
    await asyncio.gather(*list(phones.tasks))
    bus = EventBus(EventLog(db))
    dispatcher = AlertDispatcher(db=db, methods_provider=phones.methods)
    dispatcher.subscribe_to(bus)
    alert = await raise_alert(db, bus)
    await dispatcher._consume(retry_held=True)

    async def queued():
        return {
            row["method"]: (row["state"], row["attempts"])
            for row in await deliveries(db)
            if row["alert_id"] == alert
        }

    owner_method, guest_method = "phone:" + owner, "phone:" + guest
    assert await queued() == {owner_method: ("pending", 0), guest_method: ("pending", 0)}
    server = RecoveryServer(db, app.state.pairing_state)
    (client,) = (await server.dispatch({"action": "list"}))["clients"]
    route = phones.phones[owner].route.hex()
    phones._call.side_effect = OSError("relay offline")
    assert await server.dispatch(
        {"action": "revoke", "id": client["id"], "revision": client["revision"]}
    ) == {"revoked": client["id"]}
    results = await asyncio.gather(*list(phones.tasks), return_exceptions=True)
    assert all(result is None or isinstance(result, OSError) for result in results)
    phones._call.assert_any_await("request", "DELETE", "/v1/sender/routes/" + route)
    assert phones.cleanup == {route}
    assert (await send(app, "GET")).status_code == 403
    assert await queued() == {owner_method: ("cancelled", 0), guest_method: ("pending", 0)}

    # The relay is still down when the sensor restarts. Recover only the independent route.
    await phones.stop()
    restored = ManagedPhones(secret_store, db)
    monkeypatch.setattr(restored, "start", lambda: None)
    monkeypatch.setattr(restored, "_call", AsyncMock())
    await restored.restore()
    assert restored.cleanup == {route} and set(restored.phones) == {guest}
    assert await queued() == {owner_method: ("cancelled", 0), guest_method: ("pending", 0)}
    app.state.phones = app.state.pairing_state["phones"] = restored

    # A replacement manager cannot inherit the old delivery or the invited phone.
    await manager(db, b"replacement")
    visible = (await send(app, "GET", cert=b"replacement")).json()
    assert any(row["id"] == guest for row in visible)
    assert all(not row["is_current"] for row in visible)
    await restored.retry_cleanup()
    restored._call.assert_awaited_once_with("request", "DELETE", "/v1/sender/routes/" + route)
    assert not restored.cleanup and set(restored.phones) == {guest}
    assert (await send(app, "DELETE", "/" + guest, cert=b"replacement")).status_code == 204
    await asyncio.gather(*list(restored.tasks))
    assert not restored.phones and not restored.cleanup
    await restored.stop()
    assert await queued() == {owner_method: ("cancelled", 0), guest_method: ("cancelled", 0)}


async def test_actor_revoked_while_finishing_never_activates(phones, db, app):
    key = await start(app)
    info = await phones.inspect(key, None)
    delegate = phones.relay

    async def race(inv, op, *args):
        if op == "finish":
            await revoke_manager(db, app.state.pairing_state, 1, _revision(fp(b"first")))
        return await delegate(inv, op, *args)

    phones.relay = race
    with pytest.raises(HTTPException) as exc:
        await phones.approve(key, None, info["claim"])
    assert exc.value.status_code == 403 and not phones.phones
    await asyncio.gather(*list(phones.tasks))
    assert not await phones.inventory(None)


async def test_invitation_not_reissued_on_replay_or_expiry(phones, app):
    data = dict(mode="self", name="Test")
    for expected in (201, 409):
        response = await send(app, "POST", "/enrollments", data, key="c" * 32)
        assert response.status_code == expected
        assert ("private-invitation" in response.text) == (expected == 201)
    key = next(iter(phones.requests))
    phones.requests[key].invitation.expiry = 0
    assert (await send(app, "GET", "/enrollments/" + key)).status_code == 404
    assert not phones.pending_list(None)


async def test_registry_restart_cleanup_and_queue(phones, app, db, secret_store, monkeypatch):
    from squirrelops_home_sensor.alerts.dispatcher import AlertDispatcher
    from squirrelops_home_sensor.events.bus import EventBus
    from squirrelops_home_sensor.events.log import EventLog
    from squirrelops_home_sensor.recovery import RecoveryServer
    from tests.integration.outbox_harness import deliveries, raise_alert

    bus = EventBus(EventLog(db))
    phones.bus = bus
    await raise_alert(db, bus)
    pending = await start(app)
    identifier = await accept(phones, pending)
    server = RecoveryServer(db, app.state.pairing_state)
    clients = (await server.dispatch({"action": "list"}))["clients"]
    assert [c["linked_alerts"] for c in clients] == [True, False]
    dispatcher = AlertDispatcher(db=db, methods_provider=phones.methods)
    dispatcher.subscribe_to(bus)
    new = await raise_alert(db, bus)
    await dispatcher._consume(retry_held=True)
    assert [r["alert_id"] for r in await deliveries(db)] == [new]
    old = phones.phones[identifier]
    await phones.stop()
    restored = ManagedPhones(secret_store, db)
    monkeypatch.setattr(restored, "start", lambda: None)
    await restored.restore()
    assert restored.phones[identifier] == old
    await restored.stop()

    # Simulate a crash before activation completed, with work still in the queue.
    async with transaction(db):
        await db.execute("UPDATE phone_recipients SET state='activating',test_state='pending'")
    recovered = ManagedPhones(secret_store, db)
    monkeypatch.setattr(recovered, "_call", AsyncMock(side_effect=OSError()))
    await recovered.restore()
    assert not recovered.methods() and recovered.beat.worker is None
    assert (await deliveries(db))[0]["state"] == "cancelled"
    row, = await recovered.inventory(None)
    assert row["state"] == "cleanup" and row["test_state"] == "unknown"
    with pytest.raises(OSError):
        await recovered.retry_cleanup()
    assert recovered.cleanup == {old.route.hex()}
    recovered._call.side_effect = None
    await recovered.retry_cleanup()
    assert not await recovered.inventory(None)
    await recovered.stop()


async def test_revoke_approver_closes_pending_invitation(phones, app, db):
    key = await start(app, approver_id=2, approver_revision=_revision(fp(b"second")))
    owner, = (await send(app, "GET", "/enrollments")).json()
    approver, = (await send(app, "GET", "/enrollments", cert=b"second")).json()
    assert not owner["can_approve"] and not owner["console"]
    assert approver["can_approve"] and not approver["console"]
    calls = AsyncMock(wraps=phones.relay)
    phones.relay = calls
    await revoke_manager(db, app.state.pairing_state, 2, _revision(fp(b"second")))
    assert key not in phones.requests
    await asyncio.gather(*list(phones.tasks))
    assert calls.await_args.args[1:] == ("cancel",)
    assert not phones.phones


@pytest.mark.parametrize("environment", ["sandbox", "production"])
async def test_environment_binds_identity_and_transport(environment, app, db, tmp_path, monkeypatch):
    from types import SimpleNamespace

    from squirrelops_home_sensor.api.routes_system import capabilities
    from squirrelops_home_sensor.phone.transport import beat_url
    from squirrelops_home_sensor.secrets.encrypted_file import EncryptedFileStore

    path = tmp_path / "phone.enc"
    password = os.urandom(32).hex()
    service = ManagedPhones(EncryptedFileStore(path, password), db)
    assert not service.ready
    await service.restore()
    app.state.phones = service
    with monkeypatch.context() as helper:
        helper.setattr("sys.platform", "linux")
        status = await capabilities(SimpleNamespace(app=app), {"_bridge": False}, {})
        assert status.features.get("phone_host_setup") == 1
        assert "phone_alerts" not in status.features
        assert not service.beat
        other = await capabilities(SimpleNamespace(app=app), {"_bridge": True}, {})
        assert "phone_host_setup" not in other.features
    assert await dispatch(service, dict(action="phones", op="identity")) == {"error": True}
    assert service.beat is None and service.can_provision
    assert not path.exists()
    identity = await dispatch(service, dict(action="phones", op="provision", environment=environment))
    assert len(identity["public"]) == 66
    assert not service.can_provision
    assert service.ready and not service.phones and not service.beat.worker
    assert service.environment == service.beat.environment == environment
    assert beat_url(service.beat.environment) == "wss://" + service.host + "/v1/beat"
    expected = "push.squirrelops.io" if environment == "production" else "push-sandbox.squirrelops.io"
    assert service.host == expected
    await service.stop()

    assert path.stat().st_mode & 0o077 == 0
    restored = ManagedPhones(EncryptedFileStore(path, password), db)
    await restored.restore()
    app.state.phones = restored
    caps = await capabilities(SimpleNamespace(app=app), {}, {})
    other = "production" if environment == "sandbox" else "sandbox"
    assert caps.features[environment + "_push"] == 1
    assert other + "_push" not in caps.features
    assert restored.environment == restored.beat.environment == environment
    assert restored.seed == service.seed and len(restored.seed) == 32
    assert not restored.beat.worker
    assert await dispatch(restored, dict(action="phones", op="identity")) == identity
    assert await dispatch(restored, dict(action="phones", op="provision", environment=other)) == {"error": True}
    assert restored.host == expected

    calls = []
    def reply(request):
        calls.append(request.url.host)
        return httpx.Response(204)

    client_class = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda **kw: client_class(transport=httpx.MockTransport(reply), **kw))
    await restored._call("request", "DELETE", "/v1/sender/routes/" + "01" * 16)
    assert calls == [expected]
    await restored.stop()


async def test_reject_mixed_environments_and_unknown_hosts(secret_store, db):
    from squirrelops_home_sensor.phone.management import SIGNERS
    from squirrelops_home_sensor.phone.transport import beat_url

    service = ManagedPhones(secret_store, db)
    assert await dispatch(service, {"op": "provision", "environment": "other"}) == {"error": True}
    assert not service.ready
    with pytest.raises(KeyError):
        beat_url("other")
    await service.provision()
    await secret_store.set(SIGNERS["production"], "conflict")
    restored = ManagedPhones(secret_store, db)
    await restored.restore()
    assert not restored.ready and not restored.beat
    with pytest.raises(ValueError):
        await restored.provision(environment="production")
    await service.stop()


@pytest.mark.parametrize("status, expected", [(429, 429), (503, 503), (401, 503)])
async def test_public_enrollment_refusal_does_not_expose_relay_body(app, phones, monkeypatch, status, expected):
    monkeypatch.delattr(phones, "relay")

    def refuse(self, method, path, **kwargs):
        assert method == "POST" and path == "/v1/enrollments"
        return httpx.Response(status, content=b"private-provider-detail")

    monkeypatch.setattr(httpx.Client, "request", refuse)
    response = await send(app, "POST", "/enrollments", {"mode": "self", "name": "iPhone"})
    assert response.status_code == expected
    assert "private-provider-detail" not in response.text
    assert (await send(app, "GET", "/enrollments")).json() == []


async def test_interrupted_delete_replays_to_completion(phones, app, monkeypatch):
    identifier = await accept(phones, await start(app))
    path = "/" + identifier
    key = os.urandom(16).hex()
    with monkeypatch.context() as failure:
        failure.setattr(phones, "remove", AsyncMock(side_effect=HTTPException(503)))
        assert (await send(app, "DELETE", path, key=key)).status_code == 503
    assert identifier in phones.phones
    assert (await send(app, "DELETE", path, key=key)).status_code == 204
    assert identifier not in phones.phones
    assert (await send(app, "DELETE", path, key=key)).status_code == 204
    assert (await send(app, "DELETE", "/" + "0" * 32, key=key)).status_code == 409


@pytest.mark.parametrize("restart", [False, True])
async def test_only_phone_cleanup_retries_without_a_beat(phones, app, db, secret_store, monkeypatch, restart):
    identifier = await accept(phones, await start(app))
    route = phones.phones[identifier].route.hex()
    retry = asyncio.Event()
    attempted = asyncio.Event()

    async def remove_route(*args):
        if not attempted.is_set():
            attempted.set()
            raise OSError("offline")
        await retry.wait()

    phones._call.side_effect = remove_route
    if not restart:
        monkeypatch.setattr(phones, "start", ManagedPhones.start.__get__(phones))
    await phones.remove(identifier)
    await asyncio.gather(*list(phones.tasks), return_exceptions=True)
    assert attempted.is_set() and phones.cleanup == {route}
    if restart:
        await phones.stop()
        service = ManagedPhones(secret_store, db)
        monkeypatch.setattr(service, "_call", AsyncMock())
        await service.restore()
    else:
        service = phones
        retry.set()
    try:
        assert service.maintenance is not None
        assert service.beat.worker is None
        await asyncio.wait_for(service.maintenance, timeout=3)
        service._call.assert_awaited_with("request", "DELETE", "/v1/sender/routes/" + route)
        assert not service.cleanup and not await service.inventory(None)
    finally:
        await service.stop()


@pytest.mark.parametrize("point", ["reserved", "pending", "finish", "lost_reply"])
async def test_cancel_replay_completes_relay_work(phones, app, monkeypatch, point):
    identifier = await start(app)
    claim = (await phones.inspect(identifier, None))["claim"]
    path = "/enrollments/" + identifier
    key = os.urandom(16).hex()
    invitation = phones.requests[identifier].invitation
    committed = False
    interrupted = False
    # A corrupted encrypted claim must remain rejectable, never approvable.
    blob = os.urandom(64)
    finishes = []

    def request(client, method, url, *, content, headers):
        nonlocal committed, interrupted
        assert headers["X-SO-Signature"]
        if committed:
            return httpx.Response(404)
        if method == "GET":
            assert url == invitation.path
            if point == "pending" and not interrupted:
                interrupted = True
                return httpx.Response(503)
            return httpx.Response(200, json={"route_id": invitation.route.hex(), "blob": blob.hex()})
        assert method == "POST" and url == invitation.path + "/finish"
        assert json.loads(content) == {
            "approved": False, "route_id": invitation.route.hex(),
            "blob_sha256": hashlib.sha256(blob).hexdigest(),
        }
        if point == "finish" and not interrupted:
            interrupted = True
            return httpx.Response(503)
        committed = True
        finishes.append(True)
        if point == "lost_reply":
            raise httpx.ReadTimeout("lost response")
        return httpx.Response(204)

    monkeypatch.setattr(httpx.Client, "request", request)
    monkeypatch.setattr(phones, "relay", ManagedPhones.relay.__get__(phones))
    with monkeypatch.context() as failure:
        if point == "reserved":
            failure.setattr(phones, "cancel_request", AsyncMock(side_effect=HTTPException(503)))
        assert (await send(app, "DELETE", path, key=key)).status_code == 503
    if point != "reserved":
        with pytest.raises(HTTPException):
            await phones.approve(identifier, None, claim)
        with pytest.raises(HTTPException):
            await phones.inspect(identifier, None)
    assert (await send(app, "DELETE", path, cert=b"second")).status_code == 404
    assert identifier in phones.requests
    phones.relay = AsyncMock(wraps=phones.relay)
    assert (await send(app, "DELETE", path, key=key)).status_code == 204
    assert identifier not in phones.requests
    assert (await send(app, "DELETE", path, key=key)).status_code == 204
    phones.relay.assert_awaited_once_with(invitation, "cancel")
    assert finishes == [True]


async def test_failed_abandon_write_reconciles_without_restart(phones, app, db, monkeypatch):
    identifier = await start(app)
    claim = (await phones.inspect(identifier, None))["claim"]
    route = phones.requests[identifier].invitation.route.hex()
    relay, execute = phones.relay, db.execute
    failures = []

    async def refuse(inv, op, *args):
        if op == "finish":
            raise HTTPException(503)
        return await relay(inv, op, *args)

    def interrupted(sql, *args, **kwargs):
        if "UPDATE phone_recipients SET state='cleanup'" in sql and not failures:
            failures.append(True)
            raise OSError("write interrupted")
        return execute(sql, *args, **kwargs)

    monkeypatch.setattr(phones, "relay", refuse)
    monkeypatch.setattr(db, "execute", interrupted)
    monkeypatch.setattr(phones, "start", ManagedPhones.start.__get__(phones))
    with pytest.raises(HTTPException):
        await phones.approve(identifier, None, claim)
    await asyncio.gather(*list(phones.tasks), return_exceptions=True)
    assert failures and phones.maintenance
    await asyncio.wait_for(phones.maintenance, timeout=3)
    phones._call.assert_awaited_once_with("request", "DELETE", "/v1/sender/routes/" + route)
    assert not phones.cleanup and not phones.abandoning
    assert not await db.execute_fetchall("SELECT id FROM phone_recipients")


async def test_late_abandon_preserves_committed_route(phones, app):
    identifier = await accept(phones, await start(app))
    await phones.abandon(identifier, phones.phones[identifier].route)
    assert await phones.row(identifier)
    assert not phones.cleanup and not phones.abandoning
    phones._call.assert_not_awaited()


async def test_first_phone_starts_when_cancelled_during_commit(phones, app, db, monkeypatch):
    from squirrelops_home_sensor.db import coordinator

    key = await start(app)
    claim = (await phones.inspect(key, None))["claim"]
    complete = db.coordinator._complete
    commits = 0

    async def cancel_on_activation(fn):
        nonlocal commits
        result, cancelled = await complete(fn)
        if fn is coordinator._commit:
            commits += 1
            if commits == 2:
                return result, True
        return result, cancelled

    monkeypatch.setattr(db.coordinator, "_complete", cancel_on_activation)
    monkeypatch.setattr(phones, "start", ManagedPhones.start.__get__(phones))
    monkeypatch.setattr(phones.beat, "start", Mock())
    monkeypatch.setattr(phones, "_membership", AsyncMock())
    with pytest.raises(asyncio.CancelledError):
        await phones.approve(key, None, claim)
    await asyncio.gather(*list(phones.tasks))
    phone, = phones.phones.values()
    phones.beat.start.assert_called_once_with()
    phones._membership.assert_awaited_once_with(phone, added=True)
    assert await phones.row(phone.identifier)
    assert not phones.abandoning and not phones.cleanup
