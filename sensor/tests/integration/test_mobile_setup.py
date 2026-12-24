"""Mac-free enrollment, host recovery and revocation races."""
import asyncio
import base64
import json
import os
import sys
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from fastapi import HTTPException

from squirrelops_home_sensor import recovery, setup_qr
from squirrelops_home_sensor.api import routes_pairing as pairing
from squirrelops_home_sensor.api import ws
from squirrelops_home_sensor.cli import setup_key
from tests.integration.conftest import seed_pairing


@pytest.fixture
def setup(tmp_path, monkeypatch):
    key = "ABCD-EFGH-JKMN-PQRS-TVWX"
    key_file = tmp_path / "pairing-key"
    key_file.write_text(key)
    key_file.chmod(0o600)
    (tmp_path / "sensor-id").write_text("fixture")
    _, ca = pairing._generate_ca("fixture")
    (tmp_path / "ca.crt").write_bytes(ca.public_bytes(Encoding.PEM))
    status = tmp_path / "status.json"
    status.write_text(json.dumps({
        "lan": {"sensor_ip": "10.23.42.5"}, "port": 8443, "firewall_ok": True
    }))

    class Local:
        def __init__(self, verify, timeout, trust_env):
            assert not trust_env and timeout == 3
            assert verify.get_ca_certs(binary_form=True) == [ca.public_bytes(Encoding.DER)]

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def get(self, url):
            assert url == "https://127.0.0.1:8443/system/health"
            return SimpleNamespace(raise_for_status=lambda: None, json=lambda: {"status": "ok"})

    monkeypatch.setattr(setup_qr.httpx, "Client", Local)
    return status, tmp_path, key, key_file.stat().st_mtime + 600


def test_qr_contract(setup):
    text = setup_qr.payload(*setup)
    prefix = "squirrelops-pair:1:"
    assert text.startswith(prefix) and "=" not in text
    fields = json.loads(base64.urlsafe_b64decode(text[len(prefix):] + "==="))
    assert set(fields) == {"host", "port", "sensor_id", "setup_key", "ca_sha256", "expires_at"}
    assert fields["setup_key"] == setup[2]
    assert fields["expires_at"] == int(setup[3])
    assert len(fields["ca_sha256"]) == 64


def test_no_export_or_unsafe_key(setup, capsys, monkeypatch):
    key = setup[1] / "pairing-key"
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False)
    with pytest.raises(ValueError, match="interactive"):
        setup_key(key, qr=True)
    key.chmod(0o640)
    with pytest.raises(ValueError, match="Unsafe"):
        setup_key(key)
    assert not capsys.readouterr().out


@pytest.mark.parametrize("bad", [
    {"lan": {"sensor_ip": "192.0.2.1"}}, {"port": True}, {"firewall_ok": False},
    {"firewall_ok": "false"}, {"port": 65536},
])
def test_invalid_status(setup, bad):
    status = setup[0]
    status.write_text(json.dumps(json.loads(status.read_bytes()) | bad))
    with pytest.raises(ValueError):
        setup_qr.payload(*setup)


def test_stale_or_changed(setup):
    status, directory, _, _ = setup
    old = time.time() - 700
    os.utime(directory / "pairing-key", (old, old))
    with pytest.raises(ValueError, match="expired"):
        setup_qr.payload(*setup)
    os.utime(status, (old, old))
    with pytest.raises(ValueError, match="status"):
        setup_qr.payload(*setup)


def test_mobile_fixture(client, db, repo_root, monkeypatch, sensor_config):
    from squirrelops_home_sensor.api import routes_system

    monkeypatch.setattr(routes_system, "sys", SimpleNamespace(platform="linux"))
    sensor_config["_bridge"] = False
    asyncio.get_event_loop().run_until_complete(seed_pairing(db))
    example = json.loads((repo_root / "wire/vectors/management.json").read_bytes())
    assert client.get("/pairing").json() == example["managers"]
    assert client.get("/system/capabilities").json() == example["capabilities"]


def test_mac_settings_chain_and_phone_conflict(client, sensor_config):
    # All Mac edits share one revision, including alert method field patches.
    path = "/config"
    initial = client.get(path).headers["etag"]
    threshold = client.put(path, headers={"If-Match": initial},
                           json={"fingerprint": {"auto_approve_threshold": 0.8}})
    assert threshold.status_code == 200
    current = threshold.headers["etag"]
    assert current != initial
    edit = {"alert_methods": {"slack": {"min_severity": "high"}}}
    first = client.put(path, headers={"If-Match": current}, json=edit)
    assert first.status_code == 200
    assert first.json()["alert_methods"]["slack"]["min_severity"] == "high"
    tag = first.headers["etag"]
    assert client.put("/config/alert-methods", json={"slack": {"enabled": False}}).status_code == 200
    assert client.put(path, headers={"If-Match": tag}, json=edit).status_code == 412
    assert sensor_config["alert_methods"]["slack"]["enabled"] is False
    refreshed = client.get(path).headers["etag"]
    assert client.put(path, headers={"If-Match": refreshed}, json=edit).status_code == 200
    assert sensor_config["alert_methods"]["slack"]["enabled"] is False


def test_conditional_settings(client, sensor_config):
    path = "/config/alert-methods"
    original = client.get(path).headers["etag"]
    profile = client.get("/system/profile").headers["etag"]
    full = client.get("/config").headers["etag"]
    assert len({original, profile, full}) == 3
    edit = {"slack": {"enabled": False, "min_severity": "high"}}
    updated = client.put(path, headers={"If-Match": original}, json=edit)
    assert updated.status_code == 200
    current = updated.headers["etag"]
    assert current != original
    check = client.post("/system/self-test", headers={"If-Match": original},
                        json={"delivery_methods": ["slack"]})
    assert check.status_code == 412
    assert client.get(path).headers["etag"] == current
    outdated = {"slack": {"enabled": True}}
    for stale in (original, full, "*"):
        assert client.put(path, headers={"If-Match": stale}, json=outdated).status_code == 412
    assert not sensor_config["alert_methods"]["slack"]["enabled"]
    assert client.get("/system/profile").headers["etag"] != profile
    assert client.get("/config").headers["etag"] != full
    # Older Mac releases can still edit, but must invalidate open iPhone forms.
    assert client.put(path, json=outdated).status_code == 200
    assert client.put(path, headers={"If-Match": current}, json=edit).status_code == 412
    assert sensor_config["alert_methods"]["slack"]["enabled"]


def test_reviewed_scout_changes_survive_concurrent_legacy_edit(client, sensor_config):
    from pathlib import Path

    import yaml

    from squirrelops_home_sensor.config import ScoutsConfig

    sensor_config["scouts"] = ScoutsConfig(enabled=False).model_dump()
    original = client.get("/config")
    draft = {"scouts": {"max_concurrent_probes": 19}}
    # A manager without If-Match changes both the proposed value and
    # settings that the phone does not own while the form is open.
    other = {"max_concurrent_probes": 18, "interval_minutes": 45, "virtual_ip_range_end": 245}
    assert client.put("/config", json={"scouts": other}).status_code == 200
    path = Path(sensor_config["sensor"]["data_dir"]) / "config.yaml"
    previous = path.read_bytes()
    rejected = client.put("/config", headers={"If-Match": original.headers["etag"]}, json=draft)
    assert rejected.status_code == 412
    assert path.read_bytes() == previous
    latest = client.get("/config")
    assert latest.json()["scouts"]["max_concurrent_probes"] == 18
    assert latest.headers["etag"] != original.headers["etag"]
    reviewed = client.put("/config", headers={"If-Match": latest.headers["etag"]}, json=draft)
    assert reviewed.status_code == 200
    expected = ScoutsConfig.model_validate(yaml.safe_load(path.read_bytes())["scouts"])
    assert expected.max_concurrent_probes == 19
    assert expected.interval_minutes == 45
    assert expected.virtual_ip_range_end == 245
    assert not expected.enabled
    assert expected == ScoutsConfig.model_validate(client.get("/config").json()["scouts"])


def test_capabilities(client):
    response = client.get("/system/capabilities")
    assert response.status_code == 200
    caps = response.json()
    assert caps["api_protocol_version"] == caps["pairing_protocol_version"] == 2
    assert caps["features"]["managers"] == 1
    assert "push" not in caps["features"]
    assert "tailscale" not in caps["features"]


def test_authenticated_list_and_revision(client, db, event_bus):
    item_id = asyncio.get_event_loop().run_until_complete(seed_pairing(db))
    response = client.get("/pairing")
    assert response.status_code == 200
    item, = response.json()
    assert set(item) == {"id", "client_name", "paired_at", "fingerprint", "revision", "is_current"}
    assert item["is_current"] and item["id"] == item_id
    path = f"/pairing/{item_id}"
    assert client.delete(path, headers={"If-Match": "*"}).status_code == 400
    stale = '"' + "0" * 64 + '"'
    assert client.delete(path, headers={"If-Match": stale}).status_code == 412
    assert client.get("/pairing").json() == [item]
    tag = '"' + item["revision"] + '"'
    assert client.delete(path, headers={"If-Match": tag}).status_code == 200
    assert client.get("/pairing").json() == []
    event, = asyncio.get_event_loop().run_until_complete(event_bus.replay(0))
    assert event["event_type"] == "pairing.revoked"
    assert event["payload"] == {"id": item_id, "state": "revoked", "revision": item["revision"]}
    assert event["source_id"] is None


async def test_unattended_mac_key_refresh(monkeypatch, tmp_path):
    from squirrelops_home_sensor import __main__ as entry

    state = pairing._init_pairing_state(SimpleNamespace(), {"sensor": {"data_dir": tmp_path}})
    original = state["code"]
    state["code_created_at"] -= pairing.CODE_EXPIRY_SECONDS + 1

    async def tick(_):
        if state["code"] != original:
            raise asyncio.CancelledError

    monkeypatch.setattr(entry.asyncio, "sleep", tick)
    with pytest.raises(asyncio.CancelledError):
        await entry._maintain_setup_key(state)
    assert state["code"] != original
    assert (tmp_path / "pairing-key").read_text().strip() == state["code"]


async def test_lost_manager(db, event_bus):
    item_id = await seed_pairing(db)
    state = pairing._init_pairing_state(SimpleNamespace(), {})
    code = state["code"]
    server = recovery.RecoveryServer(db, state, event_bus=event_bus)
    item, = (await server.dispatch({"action": "list"}))["clients"]
    request = {"action": "revoke", "id": item_id, "revision": item["revision"]}
    for invalid in (None, {"action": "delete"}, request | {"id": True}, request | {"other": 1}):
        with pytest.raises(ValueError):
            await server.dispatch(invalid)
    stream = ws.WebSocketClient(AsyncMock(), "fixture", "sha256:testfp")
    ws._connected_clients.add(stream)
    try:
        assert await server.dispatch(request) == {"revoked": item_id}
        stream.ws.close.assert_awaited_once_with(code=1008)
        assert not await stream.deliver(1, "alert", {})
        assert stream not in ws._connected_clients
    finally:
        ws._connected_clients.discard(stream)
    assert state["code"] != code
    assert await seed_pairing(db) == item_id
    await db.execute("UPDATE pairing SET client_cert_fingerprint='sha256:another'")
    await db.commit()
    with pytest.raises(HTTPException) as error:
        await server.dispatch(request)
    assert error.value.status_code == 412
    assert len(await pairing.managers(db)) == 1
    event, = await event_bus.replay(0)
    assert event["event_type"] == "pairing.revoked"
    assert event["payload"] == {"id": item_id, "state": "revoked", "revision": item["revision"]}


async def test_revocation_is_live_only_for_remaining_clients(db, event_bus):
    target = await seed_pairing(db)
    state = pairing._init_pairing_state(SimpleNamespace(), {})
    removed = ws.WebSocketClient(AsyncMock(), "removed", "sha256:testfp")
    observer = ws.WebSocketClient(AsyncMock(), "remaining", "sha256:other")
    await removed.release(0)
    await observer.release(0)
    sent = asyncio.Event()

    async def broadcast(event):
        await ws.broadcast_event(event["seq"], event["event_type"], event["payload"])
        sent.set()

    event_bus.subscribe(["*"], broadcast)
    ws._connected_clients.update({removed, observer})
    try:
        await pairing.revoke_manager(db, state, target, None, event_bus=event_bus)
        await asyncio.wait_for(sent.wait(), 2)
        removed.ws.close.assert_awaited_once_with(code=1008)
        removed.ws.send_json.assert_not_called()
        observer.ws.close.assert_not_called()
        event, = await event_bus.replay(0)
        observer.ws.send_json.assert_awaited_once_with({
            "type": "event", "seq": event["seq"], "event_type": "pairing.revoked",
            "payload": {"id": target, "state": "revoked", "revision": pairing._revision("sha256:testfp")},
        })
    finally:
        ws._connected_clients.difference_update({removed, observer})


async def test_revocation_event_rolls_back_with_removal(db, event_bus, monkeypatch):
    target = await seed_pairing(db)
    state = pairing._init_pairing_state(SimpleNamespace(), {})
    before = await pairing.managers(db)
    code = state["code"]
    announce = AsyncMock()
    event_bus.subscribe(["pairing.revoked"], announce)
    insert = event_bus._log.insert

    async def abort(*args, **kwargs):
        await insert(*args, **kwargs)
        raise RuntimeError("aborted write")

    monkeypatch.setattr(event_bus._log, "insert", abort)
    with pytest.raises(RuntimeError, match="aborted write"):
        await pairing.revoke_manager(db, state, target, None, event_bus=event_bus)
    assert await pairing.managers(db) == before
    assert state["code"] == code
    assert await event_bus.replay(0) == []
    announce.assert_not_called()


async def test_control_socket(db, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = type(tmp_path)("clients.sock")
    server = recovery.RecoveryServer(db, {}, path)
    await server.start()
    try:
        assert path.stat().st_mode & 0o777 == 0o600
        for uid in (0, 1000):
            monkeypatch.setattr(recovery, "_uid", lambda _, value=uid: value)
            reader, writer = await asyncio.open_unix_connection(str(path))
            try:
                if uid == 0:
                    writer.write(b'{"action":"list"}\n')
                    assert json.loads(await reader.readline()) == {"clients": []}
                else:
                    assert await reader.read() == b""
            finally:
                writer.close()
                await writer.wait_closed()
    finally:
        await server.stop()
    assert not path.exists()


async def test_commit_cancellation_still_revokes(db, monkeypatch, event_bus):
    target = await seed_pairing(db)
    state = pairing._init_pairing_state(SimpleNamespace(), {})
    code = state["code"]
    original = db._submit
    gate = asyncio.Event()

    def observe(mode, fn, args, kwargs, *, raw=False):
        result = original(mode, fn, args, kwargs, raw=raw)
        if getattr(fn, "__name__", "") == "_commit":
            gate.set()
        return result

    monkeypatch.setattr(db, "_submit", observe)
    stream = ws.WebSocketClient(AsyncMock(), "fixture", "sha256:testfp")
    ws._connected_clients.add(stream)
    epoch = ws._revocation_epoch
    try:
        task = asyncio.create_task(pairing.revoke_manager(db, state, target, None, event_bus=event_bus))
        await asyncio.wait_for(gate.wait(), 2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert stream.revoked and stream not in ws._connected_clients
        assert ws._revocation_epoch > epoch
        assert code != state["code"]
        assert not await pairing.managers(db)
        event, = await event_bus.replay(0)
        assert event["event_type"] == "pairing.revoked"
        assert event["payload"]["id"] == target
        await asyncio.gather(*ws._closing_sessions)
    finally:
        ws._connected_clients.discard(stream)


async def test_revoked_caller_cannot_remove_manager(db):
    target = await seed_pairing(db)
    state = pairing._init_pairing_state(SimpleNamespace(), {})
    item, = await pairing.managers(db)
    async with state["lifecycle_lock"]:
        pending = asyncio.create_task(
            pairing.revoke_manager(db, state, target, item.revision, actor="sha256:testfp")
        )
        await asyncio.sleep(0)
        await db.execute("UPDATE pairing SET client_cert_fingerprint='sha256:changed'")
        await db.commit()
    with pytest.raises(HTTPException) as error:
        await pending
    assert error.value.status_code == 403
    assert len(await pairing.managers(db)) == 1


async def test_invitation_only_for_local_root(db, monkeypatch):
    from unittest.mock import Mock

    from squirrelops_home_sensor.api import local_enrollment as local

    state = pairing._init_pairing_state(SimpleNamespace(), {})
    invitation = AsyncMock(return_value=await pairing.local_device_invitation(
        state, {"sensor": {"id": "fixture"}}, "10.23.42.5", 8443
    ))
    server = local.LocalEnrollmentServer("unused", Mock(), invitation=invitation)
    for uid, body, allowed in (
        (1000, {"action": "pair_device"}, False),
        (0, {"action": "pair_device", "host": "invalid"}, False),
        (0, {"action": "pair_device"}, True),
    ):
        monkeypatch.setattr(local, "get_peer_uid", lambda _, value=uid: value)
        reader, writer = AsyncMock(), Mock()
        reader.readline.return_value = json.dumps(body).encode() + b"\n"
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        await server._handle(reader, writer)
        result = json.loads(writer.write.call_args.args[0])
        if allowed:
            assert result["setup_key"] == state["code"] and len(result["ca_sha256"]) == 64
        else:
            assert "error" in result and "setup_key" not in result
    invitation.assert_awaited_once()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux SO_PEERCRED")
def test_recovery_kernel_peer():
    import socket

    left, right = socket.socketpair()
    with left, right:
        assert recovery._uid(left) == os.geteuid()


async def test_unsafe_recovery_directory(db, tmp_path):
    unsafe = tmp_path / "runtime"
    unsafe.mkdir()
    unsafe.chmod(0o777)
    with pytest.raises(PermissionError):
        await recovery.RecoveryServer(db, {}, unsafe / "clients.sock").start()


def test_recovery_prompt_cancellation(monkeypatch, capsys):
    from unittest.mock import Mock

    request = Mock(return_value={"clients": [
        {"id": 1, "client_name": "fixture\x1b[2J", "fingerprint": "fixture",
         "paired_at": None, "last_connected_at": None}
    ]})
    monkeypatch.setattr(recovery, "_request", request)
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "argv", ["clients", "revoke", "1"])
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr("builtins.input", lambda _: "CANCEL")
    assert recovery.main() == 1
    assert "\x1b" not in capsys.readouterr().out
    request.assert_called_once_with({"action": "list"})


def test_terminal_restore(setup, monkeypatch, capsys):
    import select

    import segno  # noqa: F401  # import before simulating the Linux terminal

    # Pytest also calls os.get_terminal_size(fd) when reporting verbose results.
    screen = os.terminal_size((80, 20))
    monkeypatch.setattr(setup_qr, "os", SimpleNamespace(get_terminal_size=lambda: screen))
    tty = SimpleNamespace(isatty=lambda: True)
    monkeypatch.setattr(setup_qr, "sys", SimpleNamespace(platform="linux", stdin=tty, stdout=tty))
    with pytest.raises(ValueError, match="Enlarge"):
        setup_qr.display(*setup)

    screen = os.terminal_size((160, 100))
    with monkeypatch.context() as terminal:
        terminal.setattr(select, "select", lambda *_: ([], [], []))
        setup_qr.display(*setup)
    output = capsys.readouterr().out
    assert output.endswith("\033[?1049l") and setup[2] not in output
