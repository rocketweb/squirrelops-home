"""Router Guard API: GET /network/pins and POST /network/pins/accept."""

from __future__ import annotations

import asyncio

import pytest

from squirrelops_home_sensor.api.routes_network import get_network_identity_monitor
from squirrelops_home_sensor.security.network_identity import (
    DNS_RESOLVER,
    GATEWAY,
    Claimant,
    NetworkIdentityMonitor,
    Observation,
    dns_value,
    gateway_value,
)


def _run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


@pytest.fixture
def monitor(app, db, event_bus) -> NetworkIdentityMonitor:
    live = NetworkIdentityMonitor(db, event_bus)

    async def override():
        return live

    app.dependency_overrides[get_network_identity_monitor] = override
    return live


def _dns(*resolvers: str) -> Observation:
    return Observation(
        kind=DNS_RESOLVER,
        value=dns_value(resolvers),
        claimants=tuple(Claimant(ip=r, mac=None) for r in resolvers),
    )


def test_pins_unavailable_without_a_monitor(client) -> None:
    assert client.get("/network/pins").status_code == 503


def test_list_pins_names_the_router(client, db, monitor) -> None:
    async def seed():
        await db.execute(
            """INSERT INTO devices (ip_address, mac_address, vendor, hostname,
                                    first_seen, last_seen)
               VALUES ('192.0.2.1', '00:00:5E:00:53:01', 'Example Networks',
                       'router', 'now', 'now')"""
        )
        await db.commit()
        await monitor.evaluate(
            Observation(
                kind=GATEWAY,
                value=gateway_value("192.0.2.1", "00:00:5e:00:53:01"),
                claimants=(Claimant(ip="192.0.2.1", mac="00:00:5E:00:53:01"),),
            )
        )

    _run(seed())

    response = client.get("/network/pins")

    assert response.status_code == 200
    [pin] = response.json()["pins"]
    assert pin["kind"] == "gateway"
    assert pin["value"] == {"ip": "192.0.2.1", "mac": "00:00:5E:00:53:01"}
    assert pin["confirmed"] is False
    assert pin["device"]["vendor"] == "Example Networks"


def test_accept_repins_records_fingerprint_and_resolves(client, db, monitor) -> None:
    _run(monitor.evaluate(_dns("192.0.2.1")))
    _run(monitor.evaluate(_dns("198.51.100.53")))

    response = client.post(
        "/network/pins/accept",
        json={"kind": "dns_resolver", "value": {"resolvers": ["198.51.100.53"]}},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["pin"]["confirmed"] is True
    assert body["pin"]["value"] == {"resolvers": ["198.51.100.53"]}
    assert body["resolved_alert_id"] is not None

    async def check():
        row = await (
            await db.execute(
                "SELECT accepted_by FROM network_identity_pins "
                "WHERE kind = 'dns_resolver' AND superseded_at IS NULL"
            )
        ).fetchone()
        alert = await (
            await db.execute(
                "SELECT device_count, actioned_at FROM home_alerts WHERE id = ?",
                (body["resolved_alert_id"],),
            )
        ).fetchone()
        return row, alert

    row, alert = _run(check())
    assert row["accepted_by"] == "sha256:testfp"
    assert alert["device_count"] == 0
    assert alert["actioned_at"] is not None


def test_accept_of_a_value_not_observed_is_a_conflict(client, monitor) -> None:
    _run(monitor.evaluate(_dns("192.0.2.1")))
    _run(monitor.evaluate(_dns("198.51.100.53")))

    response = client.post(
        "/network/pins/accept",
        json={"kind": "dns_resolver", "value": {"resolvers": ["203.0.113.53"]}},
    )

    assert response.status_code == 409


def test_accept_of_a_change_no_longer_seen_says_why(client, db, monitor) -> None:
    _run(monitor.evaluate(_dns("192.0.2.1")))
    _run(monitor.evaluate(_dns("198.51.100.53")))
    _run(monitor.evaluate(Observation.unknown(DNS_RESOLVER, "resolver list unreadable")))

    response = client.post(
        "/network/pins/accept",
        json={"kind": "dns_resolver", "value": {"resolvers": ["198.51.100.53"]}},
    )

    assert response.status_code == 409
    assert response.json()["detail"].startswith("The sensor cannot see the DNS resolvers right now")

    async def check():
        pin = await (
            await db.execute(
                "SELECT value FROM network_identity_pins "
                "WHERE kind = 'dns_resolver' AND superseded_at IS NULL"
            )
        ).fetchone()
        alert = await (
            await db.execute("SELECT device_count FROM home_alerts WHERE issue_key = 'netid:dns'")
        ).fetchone()
        return pin, alert

    pin, alert = _run(check())
    assert pin["value"] == '{"resolvers":["192.0.2.1"]}'
    assert alert["device_count"] == 1


@pytest.mark.parametrize(
    "body",
    [
        {"kind": "printer", "value": {}},
        {"kind": "gateway", "value": {"ip": "192.0.2.1", "macs": ["00:00:5e:00:53:01"]}},
        {"kind": "dns_resolver", "value": {"resolvers": ["bogus"]}},
        {"kind": "dns_resolver", "value": {"resolvers": []}, "extra": 1},
    ],
)
def test_accept_rejects_malformed_requests(client, monitor, body) -> None:
    assert client.post("/network/pins/accept", json=body).status_code == 422


def test_routes_require_a_client_certificate(app, monitor) -> None:
    from fastapi.testclient import TestClient

    from squirrelops_home_sensor.api.deps import verify_client_cert

    del app.dependency_overrides[verify_client_cert]
    client = TestClient(app, client=("127.0.0.1", 50000))
    assert client.get("/network/pins").status_code == 403
    assert (
        client.post(
            "/network/pins/accept",
            json={"kind": "dns_resolver", "value": {"resolvers": ["192.0.2.1"]}},
        ).status_code
        == 403
    )
