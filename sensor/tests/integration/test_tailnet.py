"""Tailnet access belongs to an active mTLS pairing, never to an address."""

import hashlib
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock

import httpx
import pytest

from squirrelops_home_sensor.api import tailnet
from squirrelops_home_sensor.api.deps import verify_client_cert
from squirrelops_home_sensor.db.coordinator import transaction


def fingerprint(cert):
    return "sha256:" + hashlib.sha256(cert).hexdigest()


@pytest.fixture
async def service(app, db, monkeypatch):
    del app.dependency_overrides[verify_client_cert]
    async with transaction(db):
        for cert in (b"first", b"second"):
            await db.execute(
                "INSERT INTO pairing(client_name,client_cert_fingerprint,paired_at) VALUES(?,?,?)",
                ("Manager", fingerprint(cert), "2026-01-01T00:00:00Z"),
            )
    service = tailnet.Tailnet(app, db, 8443, {})
    app.state.tailnet = service
    monkeypatch.setattr(tailnet, "address", lambda: "100.99.11.4")

    async def bind(host):
        service.bound = host

    monkeypatch.setattr(service, "_listen", bind)
    return service


async def call(service, cert=b"first", change=None, remote=False, path="/system/tailscale"):
    async def test_scope(scope, receive, send):
        if cert:
            scope["extensions"] = {"tls": {"client_cert_der": cert}}
        target = service.guarded if remote else service.app
        await target(scope, receive, send)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=test_scope, client=("100.86.10.43", 49000)),
        base_url="https://sensor.invalid",
    ) as client:
        if change is None:
            return await client.get(path)
        return await client.put(path, json={"enabled": change})


async def test_consent_is_per_pairing_and_revocation_closes_events(service, db):
    assert (await call(service, cert=None)).status_code == 403
    assert (await call(service, cert=b"unknown")).status_code == 403
    caps = await call(service, path="/system/capabilities")
    assert caps.json()["features"]["tailscale"] == 1
    assert not (await call(service)).json()["enabled"]
    assert service.bound is None
    assert (await call(service, change="yes")).status_code == 422
    assert (await call(service, change=True)).json()["enabled"]
    assert (await call(service, remote=True)).json()["remote"]
    assert (await call(service, remote=True, path="/pairing/code/challenge")).status_code == 403
    assert (await call(service, remote=True, change=True)).status_code == 403
    assert not (await call(service, b"second")).json()["enabled"]
    assert (await call(service, b"second", remote=True, path="/system/health")).status_code == 403
    assert (await call(service, cert=None, remote=True)).status_code == 403
    connection = MagicMock()
    service.state.connections.add(connection)
    async with transaction(db):
        await db.execute(
            "UPDATE pairing SET status='revoked' WHERE client_cert_fingerprint=?",
            (fingerprint(b"first"),),
        )
    assert (await call(service, remote=True)).status_code == 403
    await service.reconcile()
    assert service.bound is None
    connection.shutdown.assert_called_once()


async def test_vpn_loss_preserves_lan_control_and_only_restores_existing_grants(service, monkeypatch):
    assert (await call(service, change=True)).status_code == 200
    connection = MagicMock()
    service.state.connections.add(connection)
    monkeypatch.setattr(tailnet, "address", lambda: None)
    await service.reconcile()
    connection.shutdown.assert_called_once()
    assert service.bound is None
    assert (await call(service, remote=True)).status_code == 403

    # A missing interface must not erase the pairing or prevent local management.
    local = await call(service)
    assert local.status_code == 200
    assert local.json()["enabled"] and not local.json()["remote"]
    assert local.json()["address"] is None
    assert (await call(service, path="/system/status")).status_code == 200
    assert (await call(service, b"second", path="/system/status")).status_code == 200
    monkeypatch.setattr(tailnet, "address", lambda: "100.96.18.55")
    await service.reconcile()
    assert (await call(service, remote=True)).json()["enabled"]
    assert (await call(service, b"second", remote=True)).status_code == 403

    # A local opt-out during a later outage must survive the interface's return.
    monkeypatch.setattr(tailnet, "address", lambda: None)
    await service.reconcile()
    assert not (await call(service, change=False)).json()["enabled"]
    monkeypatch.setattr(tailnet, "address", lambda: "100.96.18.55")
    await service.reconcile()
    assert service.bound is None
    assert (await call(service, remote=True)).status_code == 403


async def test_roaming_and_disable(service, monkeypatch):
    assert (await call(service, change=True)).status_code == 200
    assert service.bound == "100.99.11.4"
    monkeypatch.setattr(tailnet, "address", lambda: None)
    await service.reconcile()
    assert service.bound is None
    assert (await call(service, b"second", change=True)).status_code == 409
    monkeypatch.setattr(tailnet, "address", lambda: "100.96.18.55")
    await service.reconcile()
    assert service.bound == "100.96.18.55"
    assert not (await call(service, change=False, remote=True)).json()["enabled"]
    assert (await call(service, remote=True)).status_code == 403
    await service.reconcile()
    assert service.bound is None


def test_only_active_tailscale_interface_is_a_candidate(monkeypatch):
    up = SimpleNamespace(isup=True)
    ips = [SimpleNamespace(family=socket.AF_INET, address="100.70.55.12")]
    monkeypatch.setattr(tailnet.psutil, "net_if_stats", lambda: {"tailscale0": up})
    monkeypatch.setattr(tailnet.psutil, "net_if_addrs", lambda: {"eth0": ips})
    assert tailnet.address() is None
    monkeypatch.setattr(tailnet.psutil, "net_if_addrs", lambda: {"tailscale0": ips})
    assert tailnet.address() == "100.70.55.12"
    up.isup = False
    assert tailnet.address() is None
    up.isup = True
    ips[0].address = "192.0.2.11"
    assert tailnet.address() is None


async def test_bind_failure_does_not_leave_new_consent(service, monkeypatch):
    async def unavailable(host):
        raise OSError("port busy")

    monkeypatch.setattr(service, "_listen", unavailable)
    assert (await call(service, change=True)).status_code == 503
    assert not (await call(service)).json()["enabled"]
    assert service.bound is None


async def test_restart_reloads_only_remaining_grants(service, db, monkeypatch):
    assert (await call(service, change=True)).status_code == 200
    assert (await call(service, b"second", change=True)).status_code == 200
    await service.stop()

    restarted = tailnet.Tailnet(service.app, db, service.port, {})
    restarted.app.state.tailnet = restarted

    async def bind(host):
        restarted.bound = host

    monkeypatch.setattr(restarted, "_listen", bind)
    await restarted.reconcile()
    assert (await call(restarted, remote=True)).status_code == 200
    assert (await call(restarted, b"second", remote=True)).status_code == 200

    connection = MagicMock()
    restarted.state.connections.add(connection)
    assert (await call(restarted, remote=True, change=False)).status_code == 200
    await restarted.reconcile()
    connection.shutdown.assert_called_once()
    assert (await call(restarted, remote=True)).status_code == 403
    assert (await call(restarted, b"second", remote=True)).status_code == 200
    assert (await call(restarted, b"second", change=False)).status_code == 200
    await restarted.reconcile()
    assert restarted.bound is None
    assert not restarted.peers
