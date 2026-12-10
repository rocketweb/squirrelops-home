"""Routes for the tripwire self-test: on-demand runs, status, and app tickets."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from squirrelops_home_sensor.api.routes_self_test import get_self_test_service
from squirrelops_home_sensor.selftest.registry import TicketError
from squirrelops_home_sensor.selftest.service import SelfTestBusyError

RESULT = {
    "run_id": 7,
    "mode": "on_demand",
    "result": "passed",
    "started_at": "2026-12-02T04:12:00+00:00",
    "finished_at": "2026-12-02T04:12:01+00:00",
    "decoys": [],
    "delivery": [],
}

TRIPWIRE = {
    "last_passed_at": "2026-12-02T04:12:01+00:00",
    "last_run_at": "2026-12-02T04:12:00+00:00",
    "result": "passed",
    "failing": [],
}


class FakeService:
    def __init__(self) -> None:
        self.calls: list[tuple] = []
        self.ticket_error: TicketError | None = None
        self.busy = False

    async def run(self, *, mode, delivery_methods=None):
        self.calls.append(("run", mode, delivery_methods))
        if self.busy:
            raise SelfTestBusyError("A self-test is already running")
        return SimpleNamespace(to_dict=lambda: RESULT)

    async def tripwire_status(self):
        return TRIPWIRE

    async def detailed_status(self):
        return {**TRIPWIRE, "decoys": [], "delivery": [], "last_run": None}

    async def issue_ticket(self, *, client_host, fingerprint, source_port):
        self.calls.append(("ticket", client_host, fingerprint, source_port))
        if self.ticket_error is not None:
            raise self.ticket_error
        return SimpleNamespace(
            to_dict=lambda: {
                "nonce": "n" * 43,
                "decoy_id": 5,
                "address": "192.0.2.200",
                "port": 8080,
                "expires_at": "2026-12-02T04:12:10+00:00",
            }
        )

    async def complete_ticket(self, nonce, *, fingerprint, wait_seconds=None):
        self.calls.append(("complete", nonce, fingerprint))
        if self.ticket_error is not None:
            raise self.ticket_error
        return SimpleNamespace(to_dict=lambda: {**RESULT, "mode": "from_app"})


@pytest.fixture
def fake_service(app):
    service = FakeService()

    async def dependency():
        return service

    app.dependency_overrides[get_self_test_service] = dependency
    yield service
    app.dependency_overrides.pop(get_self_test_service, None)


@pytest.fixture
def lan_client(app):
    return TestClient(app, client=("192.0.2.10", 50000))


def test_on_demand_run_returns_the_result(client, fake_service):
    response = client.post("/system/self-test", json={"delivery_methods": ["slack"]})
    assert response.status_code == 200
    assert response.json()["result"] == "passed"
    assert fake_service.calls == [("run", "on_demand", ["slack"])]


def test_on_demand_run_without_body_tests_every_method(client, fake_service):
    response = client.post("/system/self-test")
    assert response.status_code == 200
    assert fake_service.calls == [("run", "on_demand", None)]


def test_concurrent_run_is_refused(client, fake_service):
    fake_service.busy = True
    response = client.post("/system/self-test")
    assert response.status_code == 409


def test_unavailable_service_is_503(client):
    assert client.post("/system/self-test").status_code == 503
    assert client.get("/system/self-test").status_code == 503


def test_status_carries_the_tripwire_summary(client, fake_service):
    data = client.get("/system/status").json()
    assert data["tripwire"] == {**TRIPWIRE, "stale": False}


def test_status_without_a_self_test_service_has_no_tripwire(client):
    data = client.get("/system/status").json()
    assert data.get("tripwire") is None


def test_detailed_status(client, fake_service):
    response = client.get("/system/self-test")
    assert response.status_code == 200
    assert response.json()["decoys"] == []


def test_lan_test_is_offered_only_to_another_machine(client, lan_client, fake_service):
    assert client.get("/system/self-test").json()["lan_test_available"] is False
    assert lan_client.get("/system/self-test").json()["lan_test_available"] is True


def test_same_host_on_its_lan_address_is_the_sensor_host():
    from squirrelops_home_sensor.selftest.service import is_same_host

    assert is_same_host("192.0.2.5", "192.0.2.5") is True
    assert is_same_host("::ffff:192.0.2.5", "192.0.2.5") is True
    assert is_same_host("192.0.2.10", "192.0.2.5") is False
    assert is_same_host("127.0.0.1", None) is True
    assert is_same_host(None, None) is True


def test_ticket_is_bound_to_the_caller_address_and_certificate(lan_client, fake_service):
    response = lan_client.post("/system/self-test/ticket", json={"source_port": 50123})
    assert response.status_code == 200
    assert response.json()["address"] == "192.0.2.200"
    assert fake_service.calls == [("ticket", "192.0.2.10", "sha256:testfp", 50123)]


def test_ticket_cannot_name_the_decoy_it_probes(lan_client, fake_service):
    """The sensor draws the fake host; a client cannot pick or sweep them."""
    response = lan_client.post(
        "/system/self-test/ticket", json={"source_port": 50123, "decoy_id": 5}
    )
    assert response.status_code == 422
    assert fake_service.calls == []


def test_ticket_refused_for_a_client_on_the_sensor_host(client, fake_service):
    response = client.post("/system/self-test/ticket", json={"source_port": 50123})
    assert response.status_code == 409
    assert fake_service.calls == []


@pytest.mark.parametrize("source_port", [0, 80, 1023, 65536, "x"])
def test_ticket_rejects_privileged_or_invalid_source_ports(
    lan_client, fake_service, source_port,
):
    response = lan_client.post(
        "/system/self-test/ticket", json={"source_port": source_port}
    )
    assert response.status_code == 422
    assert fake_service.calls == []


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("unknown_decoy", 404),
        ("too_many", 429),
        ("in_use", 409),
        ("in_progress", 409),
    ],
)
def test_ticket_errors_map_to_http(lan_client, fake_service, code, status):
    fake_service.ticket_error = TicketError(code, "refused")
    response = lan_client.post("/system/self-test/ticket", json={"source_port": 50123})
    assert response.status_code == status


@pytest.mark.parametrize(
    ("code", "status"),
    [
        ("unknown", 404),
        ("expired", 410),
        ("reused", 409),
        ("wrong_client", 403),
    ],
)
def test_ticket_result_errors_map_to_http(lan_client, fake_service, code, status):
    fake_service.ticket_error = TicketError(code, "refused")
    response = lan_client.post(f"/system/self-test/ticket/{'n' * 43}/result")
    assert response.status_code == status


def test_ticket_result_is_redeemed_with_the_caller_certificate(lan_client, fake_service):
    response = lan_client.post(f"/system/self-test/ticket/{'n' * 43}/result")
    assert response.status_code == 200
    assert response.json()["mode"] == "from_app"
    assert fake_service.calls == [("complete", "n" * 43, "sha256:testfp")]


def test_malformed_nonce_is_rejected_before_lookup(lan_client, fake_service):
    response = lan_client.post("/system/self-test/ticket/not-a-nonce!/result")
    assert response.status_code in (404, 422)
    assert fake_service.calls == []


def test_self_test_routes_require_a_client_certificate(app):
    from squirrelops_home_sensor.api.deps import verify_client_cert

    app.dependency_overrides.pop(verify_client_cert)
    client = TestClient(app, client=("192.0.2.10", 50000))
    for method, path in (
        ("post", "/system/self-test"),
        ("get", "/system/self-test"),
        ("post", "/system/self-test/ticket"),
        ("post", f"/system/self-test/ticket/{'n' * 43}/result"),
    ):
        if method == "post":
            response = client.post(path, json={"source_port": 50123})
        else:
            response = client.get(path)
        assert response.status_code in (401, 403), (method, path)
