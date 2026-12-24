"""Tripwire self-test: prove that a decoy connection still becomes an alert.

These tests drive real listeners over real sockets, through the real event
bus and event log, into the real decoy alert handler. The cases follow the
spec's test list (squirrelops/docs/home-specs/2026-12-02-tripwire-self-test.md).
"""

from __future__ import annotations

import ast
import asyncio
import json
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
from squirrelops_home_sensor.alerts.dispatcher import AlertDispatcher
from squirrelops_home_sensor.decoys.orchestrator import DecoyHealth, DecoyOrchestrator
from squirrelops_home_sensor.decoys.profile import compile_profile
from squirrelops_home_sensor.decoys.types.dev_server import DevServerDecoy
from squirrelops_home_sensor.selftest.registry import ProbeRegistry, TicketError
from squirrelops_home_sensor.selftest.service import SelfTestService
from squirrelops_home_sensor.selftest.targets import (
    OrchestratorTargetSource,
    ProbeTarget,
    StaticTargetSource,
)
from tests.integration.outbox_harness import raise_alert

SEED = b"tripwire-self-test-seed-000000000000000"
DECOY_ID = 71
NOW = datetime(2026, 12, 2, 4, 12, tzinfo=UTC)


class Clock:
    def __init__(self, start: datetime = NOW) -> None:
        self.value = start

    def __call__(self) -> datetime:
        return self.value


async def _insert_decoy_row(db, decoy_id: int = DECOY_ID, port: int = 0) -> None:
    now = datetime.now(UTC).isoformat()
    await db.execute(
        """INSERT INTO decoys
           (id, name, decoy_type, bind_address, port, status, created_at, updated_at)
           VALUES (?, 'Dev Server', 'dev_server', '127.0.0.1', ?, 'active', ?, ?)""",
        (decoy_id, port, now, now),
    )
    await db.commit()


@pytest.fixture
async def classic(db, event_bus):
    """A real dev-server decoy on loopback, deployed through the orchestrator."""
    await _insert_decoy_row(db)
    orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db, max_decoys=8)
    decoy = DevServerDecoy(
        decoy_id=DECOY_ID,
        name="Dev Server",
        port=0,
        bind_address="127.0.0.1",
        planted_credentials=[],
        profile=compile_profile(SEED, decoy_type="dev_server", decoy_id=DECOY_ID),
    )
    await orchestrator.deploy_decoy(decoy)
    yield orchestrator, decoy
    await orchestrator.stop_all()


class RecordingMethod:
    def __init__(self, *, fail: bool = False) -> None:
        self.received: list[dict[str, Any]] = []
        self.fail = fail

    async def __call__(self, payload: dict[str, Any]) -> None:
        self.received.append(payload)
        if self.fail:
            raise RuntimeError("delivery refused")


@pytest.fixture
def registry():
    return ProbeRegistry()


@pytest.fixture
def grouper():
    return AsyncMock()


@pytest.fixture
def handler(db, event_bus, grouper, registry):
    return DecoyAlertHandler(
        db=db,
        event_bus=event_bus,
        incident_grouper=grouper,
        probe_registry=registry,
    )


@pytest.fixture
def slack():
    return RecordingMethod()


@pytest.fixture
def dispatcher(db, event_bus, slack):
    instance = AlertDispatcher(
        methods=[{"name": "slack", "handler": slack, "min_severity": "low"}],
        db=db,
    )
    instance.subscribe_to(event_bus)
    return instance


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def service(db, event_bus, registry, classic, dispatcher, clock):
    orchestrator, _decoy = classic
    return SelfTestService(
        db=db,
        event_bus=event_bus,
        registry=registry,
        targets=OrchestratorTargetSource(classic=orchestrator),
        dispatcher=dispatcher,
        sensor_id="test-sensor-001",
        now=clock,
        settle_timeout=1.0,
    )


async def _settle() -> None:
    for _ in range(20):
        await asyncio.sleep(0.01)


async def _rows(db, sql: str, params: tuple = ()) -> list[Any]:
    cursor = await db.execute(sql, params)
    return list(await cursor.fetchall())


def _event_types(rows) -> list[str]:
    return [row["event_type"] for row in rows]


# -- The case the feature exists for ----------------------------------------


async def test_disconnected_handler_fails_at_stage_three_and_raises_alert(
    db, handler, service,
):
    """The listener answers and the event is logged, but nothing turns it into an alert."""
    # The handler exists but was never subscribed to the bus.
    result = await service.run(mode="scheduled")

    assert result.result == "failed"
    [decoy] = result.decoys
    assert decoy.decoy_id == DECOY_ID
    assert decoy.status == "failed"
    assert decoy.last_stage_passed == 2
    assert decoy.failed_stage == 3

    alerts = await _rows(
        db, "SELECT * FROM home_alerts WHERE alert_type = 'system.tripwire_failed'"
    )
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["severity"] == "high"
    assert alert["issue_key"] == "tripwire:self-test"
    assert alert["read_at"] is None
    detail = json.loads(alert["detail"])
    assert detail["failing"][0]["decoy_id"] == DECOY_ID
    assert detail["failing"][0]["stage"] == 3
    assert detail["failing"][0]["port"] == decoy.port
    assert alert["title"] == f"Detection self-test failed: Dev Server port {decoy.port} (alert path)"
    assert detail["explanation"].startswith(f"Dev Server port {decoy.port} failed at alert path: ")


async def test_next_passing_run_resolves_the_one_open_alert(
    db, handler, event_bus, service,
):
    await service.run(mode="scheduled")
    await service.run(mode="scheduled")
    open_alerts = await _rows(
        db,
        "SELECT * FROM home_alerts WHERE issue_key = 'tripwire:self-test' "
        "AND device_count > 0",
    )
    assert len(open_alerts) == 1, "repeat failures update one alert, not a new one"

    handler.subscribe_to(event_bus)
    result = await service.run(mode="scheduled")

    assert result.result == "passed"
    rows = await _rows(
        db, "SELECT * FROM home_alerts WHERE issue_key = 'tripwire:self-test'"
    )
    assert len(rows) == 1
    assert rows[0]["device_count"] == 0
    assert rows[0]["actioned_at"] is not None
    assert json.loads(rows[0]["detail"])["resolved_at"]


# -- A probe proves the path without becoming an alert ------------------------


async def test_probe_passes_all_stages_with_no_alert_and_no_delivery(
    db, handler, event_bus, service, grouper, slack,
):
    handler.subscribe_to(event_bus)

    result = await service.run(mode="scheduled")
    await _settle()

    assert result.result == "passed"
    [decoy] = result.decoys
    assert decoy.status == "passed"
    assert decoy.last_stage_passed == 3
    assert decoy.failed_stage is None

    assert await _rows(db, "SELECT * FROM home_alerts") == []
    events = await _rows(db, "SELECT event_type FROM events")
    assert "decoy.trip" in _event_types(events)
    assert "alert.new" not in _event_types(events)
    assert "decoy.connection_count_changed" not in _event_types(events)
    assert slack.received == [], "the schedule never sends a test message"
    grouper.process_alert.assert_not_called()

    [evidence] = await _rows(db, "SELECT * FROM decoy_connections")
    assert evidence["self_test"] == 1
    assert evidence["decoy_id"] == DECOY_ID
    [decoy_row] = await _rows(
        db, "SELECT connection_count FROM decoys WHERE id = ?", (DECOY_ID,)
    )
    assert decoy_row["connection_count"] == 0


async def test_unregistered_connection_from_sensor_address_still_alerts(
    db, handler, event_bus, service, classic,
):
    handler.subscribe_to(event_bus)
    _orchestrator, decoy = classic
    await service.run(mode="scheduled")

    await asyncio.to_thread(_raw_request, decoy.bind_address, decoy.port, None)
    await _wait_for(db, "SELECT 1 FROM home_alerts WHERE alert_type = 'decoy.trip'")
    # The connection row and its count commit in their own transaction.
    await _wait_for(db, "SELECT 1 FROM decoy_connections WHERE self_test = 0")

    [alert] = await _rows(db, "SELECT * FROM home_alerts WHERE alert_type = 'decoy.trip'")
    assert alert["source_ip"] == "127.0.0.1"
    real = await _rows(db, "SELECT * FROM decoy_connections WHERE self_test = 0")
    assert len(real) == 1
    [decoy_row] = await _rows(
        db, "SELECT connection_count FROM decoys WHERE id = ?", (DECOY_ID,)
    )
    assert decoy_row["connection_count"] == 1, "only the real connection counts"


async def test_real_trip_reaches_phone_without_reading_sensor_alert(
    db, handler, event_bus, classic,
):
    """Drive a real HTTP trip through the durable outbox with a simulated phone."""
    import os
    import struct
    from collections import deque

    from cryptography.hazmat.primitives.asymmetric import ec, x25519

    from squirrelops_home_sensor.phone import wire
    from squirrelops_home_sensor.phone.delivery import Beat, Recipient

    phone = x25519.X25519PrivateKey.generate()
    recipient = Recipient(os.urandom(16).hex(), os.urandom(16), phone.public_key().public_bytes_raw(), 0)
    beat = Beat(ec.generate_private_key(ec.SECP256R1()), {recipient.identifier: recipient}, AsyncMock())
    queued = asyncio.Event()

    class ObservedQueue(deque):
        def append(self, work):
            super().append(work)
            queued.set()

    beat.waiting = ObservedQueue()
    dispatcher = AlertDispatcher(db=db, methods_provider=beat.methods)
    dispatcher.subscribe_to(event_bus)
    handler.subscribe_to(event_bus)
    _, decoy = classic
    await dispatcher.start()
    try:
        await asyncio.to_thread(_raw_request, decoy.bind_address, decoy.port, None)
        await asyncio.wait_for(queued.wait(), timeout=8)
        frame = beat.frame(2)
        kind, seq, body = wire.decode(frame)
        assert (kind, seq, body[:17]) == (1, 2, recipient.route + b"\x01")
        assert b"127.0.0.1" not in frame and b"decoy.trip" not in frame
        summary = wire.unseal(phone, beat.public, recipient.route, body[37:1109], body[1109:1173])
        assert (summary["kind"], summary["severity"], summary["alert_type"]) == (
            "alert", "high", "decoy.trip",
        )
        await beat.receive(3, struct.pack(">BQQBII", 0, 3, 2, 1, 0, 0).ljust(64, b"\0"))
        await _wait_for(db, "SELECT 1 FROM alert_deliveries WHERE state='delivered'")
        await _wait_for(db, "SELECT 1 FROM decoy_connections WHERE self_test=0")
        [alert] = await _rows(db, "SELECT * FROM home_alerts WHERE alert_type='decoy.trip'")
        assert alert["id"] == summary["alert_id"] and alert["title"] == summary["title"]
        assert alert["read_at"] is None
        [delivery] = await _rows(db, "SELECT * FROM alert_deliveries")
        assert delivery["alert_id"] == alert["id"]
        assert delivery["method"] == "phone:" + recipient.identifier
    finally:
        await dispatcher.stop()
        await handler.stop()


async def test_self_test_rows_are_hidden_from_recent_connections(
    app, client, db, handler, event_bus, service,
):
    handler.subscribe_to(event_bus)
    await service.run(mode="scheduled")
    response = client.get(f"/decoys/{DECOY_ID}/connections")
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 0
    assert body["items"] == []


# -- Deception integrity ------------------------------------------------------


def _raw_request(host: str, port: int, bind_port: int | None) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(3)
        if bind_port is not None:
            sock.bind((host, bind_port))
        sock.connect((host, port))
        sock.sendall(
            f"GET / HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode()
        )
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


def _free_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


# The snapshot that a probe gets the same bytes as any client, for every
# decoy type, is in test_tripwire_snapshot.py.


def test_no_attacker_facing_module_can_reach_the_probe_registry():
    """No decoy listener, emulator, or guest may branch on the registry."""
    root = Path(__file__).resolve().parents[2] / "src" / "squirrelops_home_sensor"
    offenders = []
    for package in ("decoys", "scouts"):
        for path in (root / package).rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names: list[str] = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                if any("selftest" in name for name in names):
                    offenders.append(str(path.relative_to(root)))
    assert offenders == []


# -- Tickets, nonces, and spoofing --------------------------------------------


async def test_expired_ticket_is_not_honoured(clock):
    monotonic = [100.0]
    registry = ProbeRegistry(ttl_seconds=10.0, monotonic=lambda: monotonic[0])
    ticket = registry.register(
        source_ip="192.0.2.10", source_port=50123, decoy_id=5, issued_to="sha256:a"
    )
    monotonic[0] += 10.5
    assert registry.claim(source_ip="192.0.2.10", source_port=50123, decoy_id=5) is None
    with pytest.raises(TicketError) as excinfo:
        registry.consume(ticket.nonce, issued_to="sha256:a")
    assert excinfo.value.code == "expired"


async def test_reused_nonce_is_rejected():
    registry = ProbeRegistry()
    ticket = registry.register(
        source_ip="192.0.2.10", source_port=50124, decoy_id=5, issued_to="sha256:a"
    )
    registry.consume(ticket.nonce, issued_to="sha256:a")
    with pytest.raises(TicketError) as excinfo:
        registry.consume(ticket.nonce, issued_to="sha256:a")
    assert excinfo.value.code == "reused"


async def test_ticket_cannot_be_redeemed_by_another_client_certificate():
    registry = ProbeRegistry()
    ticket = registry.register(
        source_ip="192.0.2.10", source_port=50125, decoy_id=5, issued_to="sha256:a"
    )
    with pytest.raises(TicketError) as excinfo:
        registry.consume(ticket.nonce, issued_to="sha256:b")
    assert excinfo.value.code == "wrong_client"


async def test_ticket_matches_only_its_own_source_address_port_and_decoy():
    registry = ProbeRegistry()
    registry.register(
        source_ip="192.0.2.10", source_port=50126, decoy_id=5, issued_to="sha256:a"
    )
    assert registry.claim(source_ip="192.0.2.11", source_port=50126, decoy_id=5) is None
    assert registry.claim(source_ip="192.0.2.10", source_port=50127, decoy_id=5) is None
    assert registry.claim(source_ip="192.0.2.10", source_port=50126, decoy_id=6) is None
    assert registry.claim(
        source_ip="::ffff:192.0.2.10", source_port=50126, decoy_id=5
    ) is not None
    assert registry.claim(
        source_ip="192.0.2.10", source_port=50126, decoy_id=5
    ) is None, "a ticket matches one connection only"


async def test_ticketed_source_cannot_hide_a_credential_trip(
    db, handler, event_bus, registry,
):
    """A ticket marks a plain connection as a test. Credential use always alerts."""
    handler.subscribe_to(event_bus)
    await _insert_decoy_row(db)
    registry.register(
        source_ip="192.0.2.10", source_port=50128, decoy_id=DECOY_ID, issued_to="sha256:a"
    )
    trip = {
        "source_ip": "192.0.2.10",
        "source_port": 50128,
        "dest_port": 8080,
        "protocol": "tcp",
        "credential_used": "AKIAEXAMPLEPLANTED",
        "timestamp": "2026-12-02T04:12:00+00:00",
        "decoy_id": DECOY_ID,
        "decoy_name": "Dev Server",
    }
    await event_bus.publish("decoy.trip", trip)
    await event_bus.publish("decoy.credential_trip", trip)
    await _settle()

    alerts = await _rows(db, "SELECT alert_type FROM home_alerts")
    assert [row["alert_type"] for row in alerts] == ["decoy.credential_trip"]


async def test_service_refuses_a_ticket_when_no_decoy_is_ready(service, classic):
    orchestrator, _decoy = classic
    orchestrator.get_decoy(DECOY_ID).health = DecoyHealth.RESTARTING
    with pytest.raises(TicketError) as excinfo:
        await service.issue_ticket(
            client_host="192.0.2.10",
            fingerprint="sha256:a",
            source_port=50129,
        )
    assert excinfo.value.code == "unknown_decoy"


def _fake_host_targets() -> list[ProbeTarget]:
    def target(decoy_id, decoy_type, host, port, state="ready"):
        return ProbeTarget(
            decoy_id=decoy_id,
            name=f"host {host}",
            decoy_type=decoy_type,
            connect_host="127.0.0.1",
            connect_port=40000 + decoy_id,
            advertised_host=host,
            advertised_port=port,
            state=state,
        )

    return [
        target(1, "dev_server", "192.0.2.5", 3000),
        # Fake host A has three services, B one: hosts are drawn evenly, not
        # services, so A is not three times as likely.
        target(11, "mimic", "192.0.2.200", 80),
        target(12, "mimic", "192.0.2.200", 443),
        target(13, "mimic", "192.0.2.200", 554),
        target(21, "mimic", "192.0.2.201", 22),
        target(31, "deep", "192.0.2.202", 11434),
        target(41, "mimic", "192.0.2.203", 80, state="restarting"),
    ]


class RecordingRandom:
    """Stands in for the CSPRNG and records what it was asked to choose from."""

    def __init__(self, picks: list[int]) -> None:
        self.picks = list(picks)
        self.asked: list[list[Any]] = []

    def choice(self, seq):
        self.asked.append(list(seq))
        return seq[self.picks.pop(0)]


def _ticket_service(db, event_bus, targets, rng=None) -> SelfTestService:
    kwargs = {} if rng is None else {"rng": rng}
    return SelfTestService(
        db=db,
        event_bus=event_bus,
        registry=ProbeRegistry(),
        targets=StaticTargetSource(targets),
        dispatcher=None,
        sensor_id="test-sensor-001",
        **kwargs,
    )


def test_ticket_choice_defaults_to_the_system_csprng(db, event_bus):
    import random
    import secrets

    service = _ticket_service(db, event_bus, [])
    assert isinstance(service._rng, random.SystemRandom)
    assert isinstance(service._rng, secrets.SystemRandom)


async def test_ticket_probes_one_ready_fake_host_chosen_at_random(db, event_bus):
    """One fake host per run: a host first, then one of its services."""
    rng = RecordingRandom([1, 0])
    service = _ticket_service(db, event_bus, _fake_host_targets(), rng)

    grant = await service.issue_ticket(
        client_host="192.0.2.10", fingerprint="sha256:a", source_port=50140
    )

    hosts, services = rng.asked
    # Only ready fake hosts (mimic or Studio), each host once; never the
    # classic listener on the sensor's own address or a restarting host.
    assert hosts == ["192.0.2.200", "192.0.2.201", "192.0.2.202"]
    assert [target.decoy_id for target in services] == [21]
    assert (grant.decoy_id, grant.address, grant.port) == (21, "192.0.2.201", 22)


async def test_ticket_choice_covers_every_fake_host_over_many_runs(db, event_bus):
    service = _ticket_service(db, event_bus, _fake_host_targets())
    chosen = set()
    for port in range(50200, 50260):
        grant = await service.issue_ticket(
            client_host="192.0.2.10", fingerprint="sha256:a", source_port=port
        )
        chosen.add(grant.address)
        # Spend the ticket so the next run may start.
        await service.complete_ticket(grant.nonce, fingerprint="sha256:a", wait_seconds=0)
    assert chosen == {"192.0.2.200", "192.0.2.201", "192.0.2.202"}


async def test_ticket_without_fake_hosts_probes_one_classic_decoy(db, event_bus):
    rng = RecordingRandom([0, 0])
    targets = [t for t in _fake_host_targets() if t.decoy_type == "dev_server"]
    service = _ticket_service(db, event_bus, targets, rng)

    grant = await service.issue_ticket(
        client_host="192.0.2.10", fingerprint="sha256:a", source_port=50141
    )

    assert grant.decoy_id == 1
    assert rng.asked == [["192.0.2.5"], targets]


async def test_one_test_from_this_mac_run_at_a_time_per_client(db, event_bus):
    """A second ticket before the first is redeemed would be a sweep."""
    service = _ticket_service(db, event_bus, _fake_host_targets())
    first = await service.issue_ticket(
        client_host="192.0.2.10", fingerprint="sha256:a", source_port=50150
    )
    with pytest.raises(TicketError) as excinfo:
        await service.issue_ticket(
            client_host="192.0.2.10", fingerprint="sha256:a", source_port=50151
        )
    assert excinfo.value.code == "in_progress"

    # Another paired Mac has its own run.
    await service.issue_ticket(
        client_host="192.0.2.11", fingerprint="sha256:b", source_port=50152
    )

    await service.complete_ticket(first.nonce, fingerprint="sha256:a", wait_seconds=0)
    await service.issue_ticket(
        client_host="192.0.2.10", fingerprint="sha256:a", source_port=50153
    )


async def test_from_app_ticket_runs_the_same_four_stages(
    db, handler, event_bus, service, classic,
):
    """The app path: ticket first, then a connection from the ticketed port."""
    handler.subscribe_to(event_bus)
    _orchestrator, decoy = classic
    source_port = _free_port(decoy.bind_address)
    grant = await service.issue_ticket(
        client_host=decoy.bind_address,
        fingerprint="sha256:a",
        source_port=source_port,
    )
    assert (grant.address, grant.port) == (decoy.bind_address, decoy.port)

    await asyncio.to_thread(_raw_request, grant.address, grant.port, source_port)
    result = await service.complete_ticket(grant.nonce, fingerprint="sha256:a")

    assert result.mode == "from_app"
    assert result.result == "passed"
    assert result.decoys[0].last_stage_passed == 3
    assert await _rows(db, "SELECT * FROM home_alerts") == []
    [run] = await _rows(db, "SELECT mode, result FROM self_test_runs")
    assert (run["mode"], run["result"]) == ("from_app", "passed")


async def test_from_app_ticket_that_never_connects_fails_at_stage_one(
    service, classic,
):
    _orchestrator, decoy = classic
    grant = await service.issue_ticket(
        client_host=decoy.bind_address,
        fingerprint="sha256:a",
        source_port=_free_port(decoy.bind_address),
    )
    result = await service.complete_ticket(
        grant.nonce, fingerprint="sha256:a", wait_seconds=0.2
    )
    assert result.result == "failed"
    assert result.decoys[0].failed_stage == 1


async def test_expired_app_ticket_still_reports_its_stages_once(
    db, event_bus, classic, handler, dispatcher, clock,
):
    monotonic = [1000.0]
    registry = ProbeRegistry(monotonic=lambda: monotonic[0])
    orchestrator, decoy = classic
    service = SelfTestService(
        db=db,
        event_bus=event_bus,
        registry=registry,
        targets=OrchestratorTargetSource(classic=orchestrator),
        dispatcher=dispatcher,
        sensor_id="test-sensor-001",
        now=clock,
        settle_timeout=0.2,
    )
    grant = await service.issue_ticket(
        client_host="192.0.2.10",
        fingerprint="sha256:a",
        source_port=50130,
    )
    monotonic[0] += 11

    with pytest.raises(TicketError) as excinfo:
        await service.complete_ticket(grant.nonce, fingerprint="sha256:b")
    assert excinfo.value.code == "expired"

    result = await service.complete_ticket(grant.nonce, fingerprint="sha256:a")
    assert result.result == "failed"
    assert result.decoys[0].failed_stage == 1
    reason = result.decoys[0].reason
    assert reason is not None and "expired" in reason

    with pytest.raises(TicketError):
        await service.complete_ticket(grant.nonce, fingerprint="sha256:a")


# -- Lifecycle serialization --------------------------------------------------


async def test_restarting_decoy_is_skipped_not_failed(handler, event_bus, service, classic):
    handler.subscribe_to(event_bus)
    orchestrator, _decoy = classic
    orchestrator.get_decoy(DECOY_ID).health = DecoyHealth.RESTARTING

    result = await service.run(mode="scheduled")

    assert result.result == "skipped"
    assert result.decoys[0].status == "skipped"
    assert result.decoys[0].reason == "decoy restarting"


async def test_decoy_skipped_in_two_consecutive_runs_fails_the_second(
    db, handler, event_bus, service, classic,
):
    """A decoy that is always restarting must not pass forever by being skipped."""
    handler.subscribe_to(event_bus)
    orchestrator, _decoy = classic
    orchestrator.get_decoy(DECOY_ID).health = DecoyHealth.RESTARTING

    first = await service.run(mode="scheduled")
    assert first.result == "skipped"
    assert await _rows(db, "SELECT * FROM home_alerts") == []

    second = await service.run(mode="on_demand", delivery_methods=[])
    assert second.result == "failed"
    [decoy] = second.decoys
    assert decoy.status == "failed"
    assert decoy.failed_stage == 1
    assert decoy.last_stage_passed == 0
    assert decoy.reason == "skipped twice: decoy restarting"
    [alert] = await _rows(
        db, "SELECT * FROM home_alerts WHERE alert_type = 'system.tripwire_failed'"
    )
    detail = json.loads(alert["detail"])
    assert detail["failing"][0]["decoy_id"] == DECOY_ID
    assert detail["failing"][0]["stage"] == 1
    assert detail["failing"][0]["reason"] == "skipped twice: decoy restarting"

    # Still restarting on the third run: still failed, the same one alert.
    third = await service.run(mode="scheduled")
    assert third.result == "failed"
    assert third.decoys[0].reason == "skipped twice: decoy restarting"
    alerts = await _rows(
        db, "SELECT * FROM home_alerts WHERE alert_type = 'system.tripwire_failed'"
    )
    assert len(alerts) == 1

    orchestrator.get_decoy(DECOY_ID).health = DecoyHealth.ACTIVE
    recovered = await service.run(mode="scheduled")
    assert recovered.result == "passed"
    [alert] = await _rows(
        db, "SELECT * FROM home_alerts WHERE alert_type = 'system.tripwire_failed'"
    )
    assert alert["device_count"] == 0


async def test_skips_separated_by_a_pass_or_an_app_probe_are_not_consecutive(
    db, handler, event_bus, service, classic,
):
    handler.subscribe_to(event_bus)
    orchestrator, decoy = classic
    record = orchestrator.get_decoy(DECOY_ID)

    record.health = DecoyHealth.RESTARTING
    assert (await service.run(mode="scheduled")).result == "skipped"
    record.health = DecoyHealth.ACTIVE
    assert (await service.run(mode="scheduled")).result == "passed"
    record.health = DecoyHealth.RESTARTING
    assert (await service.run(mode="scheduled")).result == "skipped"

    # An app probe covers one decoy over the LAN; it is not a local run and
    # does not break or extend a run of skips.
    record.health = DecoyHealth.ACTIVE
    source_port = _free_port(decoy.bind_address)
    grant = await service.issue_ticket(
        client_host=decoy.bind_address, fingerprint="sha256:a", source_port=source_port,
    )
    await asyncio.to_thread(_raw_request, grant.address, grant.port, source_port)
    assert (await service.complete_ticket(grant.nonce, fingerprint="sha256:a")).result == "passed"

    record.health = DecoyHealth.RESTARTING
    result = await service.run(mode="scheduled")
    assert result.result == "failed"
    assert result.decoys[0].reason == "skipped twice: decoy restarting"


async def test_stopped_listener_fails_at_stage_one(db, handler, event_bus, service, classic):
    handler.subscribe_to(event_bus)
    _orchestrator, decoy = classic
    await decoy.stop()

    result = await service.run(mode="scheduled")

    assert result.result == "failed"
    assert result.decoys[0].failed_stage == 1
    assert result.decoys[0].last_stage_passed == 0


# -- Staleness ----------------------------------------------------------------


async def test_no_passing_run_for_48_hours_raises_not_verified_then_resolves(
    db, handler, event_bus, service, clock,
):
    clock.value = NOW + timedelta(hours=47)
    await service.check_staleness()
    assert await _rows(db, "SELECT * FROM home_alerts") == []

    clock.value = NOW + timedelta(hours=49)
    await service.check_staleness()
    [alert] = await _rows(db, "SELECT * FROM home_alerts")
    assert alert["alert_type"] == "system.tripwire_failed"
    assert alert["issue_key"] == "tripwire:self-test"
    assert json.loads(alert["detail"])["reason"] == "not verified"

    handler.subscribe_to(event_bus)
    result = await service.run(mode="scheduled")
    assert result.result == "passed"
    [alert] = await _rows(db, "SELECT * FROM home_alerts")
    assert alert["device_count"] == 0


async def test_a_pass_recorded_during_the_staleness_check_is_not_overridden(
    db, service, clock,
):
    """Fourth review audit, self-test. ``check_staleness`` read the last
    pass, then opened the alert's transaction; a passing run recorded in
    between still left "not verified" raised after it. At d759416 the
    alert ends open; now the read and the raise are one transaction under
    the lock that records runs, so the pass comes after and resolves it."""
    from squirrelops_home_sensor.db.coordinator import TransactionObserver, coordinator_for
    from squirrelops_home_sensor.selftest.model import RunResult

    clock.value = NOW + timedelta(hours=49)
    stamp = clock.value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    recording: list[asyncio.Task[None]] = []

    class PassOnFirstWait(TransactionObserver):
        async def waiting(self, label: str) -> None:
            if recording:
                return
            passed = RunResult(
                mode="scheduled", result="passed", started_at=stamp, finished_at=stamp
            )
            recording.append(asyncio.create_task(service._record(passed)))
            for _ in range(50):
                await asyncio.sleep(0)

    coordinator_for(db).observers.append(PassOnFirstWait())
    await service.check_staleness()
    await recording[0]

    alerts = await _rows(db, "SELECT * FROM home_alerts")
    assert [alert["device_count"] for alert in alerts] in ([], [0])


# -- Delivery (stage 4) -------------------------------------------------------


async def test_on_demand_run_sends_one_labelled_test_event_per_method(
    handler, event_bus, service, slack,
):
    handler.subscribe_to(event_bus)
    result = await service.run(mode="on_demand", delivery_methods=None)

    assert result.result == "passed"
    assert [check.method for check in result.delivery] == ["slack"]
    assert all(check.ok for check in result.delivery)
    [payload] = slack.received
    assert payload["alert_type"] == "system.tripwire_test"
    assert "test" in payload["title"].lower()
    # Its own envelope event, so an automation keyed on alert.new never acts.
    assert payload["event_type"] == "alert.test"


async def test_on_demand_delivery_failure_fails_the_run(
    db, event_bus, registry, classic, handler, clock,
):
    handler.subscribe_to(event_bus)
    orchestrator, _decoy = classic
    broken = RecordingMethod(fail=True)
    dispatcher = AlertDispatcher(
        methods=[{"name": "webhook", "handler": broken, "min_severity": "low"}],
        db=db,
    )
    service = SelfTestService(
        db=db,
        event_bus=event_bus,
        registry=registry,
        targets=OrchestratorTargetSource(classic=orchestrator),
        dispatcher=dispatcher,
        sensor_id="test-sensor-001",
        now=clock,
        settle_timeout=1.0,
    )
    result = await service.run(mode="on_demand", delivery_methods=["webhook"])

    assert result.result == "failed"
    assert result.delivery[0].method == "webhook"
    assert result.delivery[0].ok is False
    assert len(broken.received) == 1


async def test_scheduled_run_reports_delivery_health_without_sending(
    db, event_bus, registry, classic, handler, clock,
):
    handler.subscribe_to(event_bus)
    orchestrator, _decoy = classic
    broken = RecordingMethod(fail=True)
    dispatcher = AlertDispatcher(
        methods=[{"name": "webhook", "handler": broken, "min_severity": "low"}],
        db=db,
    )
    dispatcher.subscribe_to(event_bus)
    await raise_alert(db, event_bus)
    await dispatcher.drain_once()
    assert len(broken.received) == 1, "the real alert was attempted and refused"

    # A sensor restart: a new dispatcher on the same database. The method's
    # failure is stored, so the self-test still reports it.
    restarted = AlertDispatcher(
        methods=[{"name": "webhook", "handler": broken, "min_severity": "low"}],
        db=db,
    )
    service = SelfTestService(
        db=db,
        event_bus=event_bus,
        registry=registry,
        targets=OrchestratorTargetSource(classic=orchestrator),
        dispatcher=restarted,
        sensor_id="test-sensor-001",
        now=clock,
        settle_timeout=1.0,
    )
    result = await service.run(mode="scheduled")

    assert len(broken.received) == 1, "a scheduled run sends nothing"
    assert result.result == "partial"
    assert result.delivery[0].method == "webhook"
    assert result.delivery[0].ok is False
    assert result.delivery[0].source == "health"
    assert result.delivery[0].error == "RuntimeError"


# -- Status -------------------------------------------------------------------


async def test_status_reports_last_pass_and_failures(
    db, handler, event_bus, service, clock,
):
    await service.run(mode="scheduled")
    status = await service.tripwire_status()
    assert status["result"] == "failed"
    assert status["last_passed_at"] is None
    assert status["last_run_at"] == NOW.isoformat()
    assert status["failing"][0]["decoy_id"] == DECOY_ID

    handler.subscribe_to(event_bus)
    clock.value = NOW + timedelta(hours=1)
    await service.run(mode="scheduled")
    status = await service.tripwire_status()
    assert status["result"] == "passed"
    assert status["last_passed_at"] == (NOW + timedelta(hours=1)).isoformat()
    assert status["failing"] == []

    detail = await service.detailed_status()
    [row] = detail["decoys"]
    assert row["decoy_id"] == DECOY_ID
    assert row["last_verified_at"] == (NOW + timedelta(hours=1)).isoformat()


async def _wait_for(db, sql: str, timeout: float = 3.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if await _rows(db, sql):
            return
        await asyncio.sleep(0.02)
    raise AssertionError(f"timed out waiting for: {sql}")


def test_daily_minute_comes_from_the_install_secret_not_the_sensor_id():
    """The sensor id is not secret and may be missing; the schedule key is.

    Two installs with the same (or a missing, defaulted) sensor id must not
    share the daily run minute when their deployment secrets differ.
    """
    from squirrelops_home_sensor.selftest.service import daily_minute_for

    minutes = {daily_minute_for("squirrelops", key=bytes([n]) * 32) for n in range(16)}
    assert len(minutes) > 1
    assert daily_minute_for("a", key=b"k" * 32) == daily_minute_for("b", key=b"k" * 32)
