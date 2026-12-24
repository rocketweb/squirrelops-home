"""Scheduled health checks for classic decoys.

``check_health`` existed but nothing called it in production, so a classic
decoy whose listener died stayed dead until the sensor restarted. These
tests cover the schedule and the restart path it now drives.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

from squirrelops_home_sensor.decoys.orchestrator import (
    DecoyHealth,
    DecoyHealthMonitor,
    DecoyOrchestrator,
)
from squirrelops_home_sensor.decoys.types.base import BaseDecoy


class LoggedDecoy(BaseDecoy):
    def __init__(self, decoy_id: int, log: list[str]) -> None:
        super().__init__(
            decoy_id=decoy_id, name="Dev Server", port=8080,
            bind_address="192.0.2.5", decoy_type="dev_server",
        )
        self.log = log
        self.running = False
        self.fail_on_start = False
        self.stop_gate: asyncio.Event | None = None
        self.start_count = 0

    async def start(self) -> None:
        self.start_count += 1
        self.log.append("start")
        if self.fail_on_start:
            raise RuntimeError("bind failed")
        self.running = True

    async def stop(self) -> None:
        self.log.append("stop")
        self.running = False
        if self.stop_gate is not None:
            await self.stop_gate.wait()

    async def health_check(self) -> bool:
        return self.running

    @property
    def is_running(self) -> bool:
        return self.running


class Publisher:
    def __init__(self, log: list[str]) -> None:
        self.log = log

    async def publish_listener(self, decoy_id: int, port: int) -> bool:
        self.log.append("publish")
        return True

    async def unpublish_listener(self, decoy_id: int) -> bool:
        self.log.append("unpublish")
        return True


async def _insert_row(db, decoy_id: int = 1) -> None:
    await db.execute(
        """INSERT INTO decoys
           (id, name, decoy_type, bind_address, port, status, config, created_at, updated_at)
           VALUES (?, 'Dev Server', 'dev_server', '192.0.2.5', 8080, 'active', '{}',
                   '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')""",
        (decoy_id,),
    )
    await db.commit()


async def _status_events(db) -> list[dict]:
    cursor = await db.execute(
        "SELECT payload FROM events WHERE event_type = 'decoy.status_changed' ORDER BY seq"
    )
    return [json.loads(row["payload"]) for row in await cursor.fetchall()]


async def test_monitor_restarts_a_dead_listener_on_schedule(db, event_bus):
    log: list[str] = []
    orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db)
    decoy = LoggedDecoy(1, log)
    await orchestrator.deploy_decoy(decoy)
    monitor = DecoyHealthMonitor(orchestrator, interval=0.05, degraded_interval=0.05)

    await monitor.start()
    try:
        decoy.running = False  # the listener died
        for _ in range(100):
            if decoy.start_count >= 2:
                break
            await asyncio.sleep(0.01)
    finally:
        await monitor.stop()

    assert decoy.start_count >= 2
    assert decoy.running
    assert orchestrator.get_decoy(1).health == DecoyHealth.ACTIVE
    assert not monitor.running


async def test_monitor_survives_a_failing_check(db, event_bus, monkeypatch):
    orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db)
    calls = 0

    async def flaky() -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("transient")

    monkeypatch.setattr(orchestrator, "check_health", flaky)
    monitor = DecoyHealthMonitor(orchestrator, interval=0.02, degraded_interval=10)
    await monitor.start()
    try:
        for _ in range(100):
            if calls >= 3:
                break
            await asyncio.sleep(0.01)
    finally:
        await monitor.stop()
    assert calls >= 3


async def test_restart_withdraws_and_stops_the_dead_listener_before_starting(db, event_bus):
    log: list[str] = []
    orchestrator = DecoyOrchestrator(
        event_bus=event_bus, db=db, network_publisher=Publisher(log)
    )
    decoy = LoggedDecoy(1, log)
    await orchestrator.deploy_decoy(decoy)
    log.clear()

    decoy.running = False
    await orchestrator.check_health()

    assert log == ["unpublish", "stop", "start", "publish"]


def _make_retry_due(orchestrator: DecoyOrchestrator, decoy_id: int = 1) -> None:
    orchestrator.get_decoy(decoy_id).next_retry_at = datetime(2020, 1, 1, tzinfo=UTC)


async def test_degrade_and_recovery_are_persisted_and_pushed_to_the_app(db, event_bus):
    await _insert_row(db)
    orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db)
    decoy = LoggedDecoy(1, [])
    await orchestrator.deploy_decoy(decoy)

    decoy.running = False
    decoy.fail_on_start = True
    await orchestrator.check_health()
    for _ in range(2):
        _make_retry_due(orchestrator)
        await orchestrator.check_degraded()

    row = await (await db.execute("SELECT * FROM decoys WHERE id = 1")).fetchone()
    assert row["status"] == "degraded"
    assert row["failure_count"] == 3
    assert row["last_failure_at"] is not None
    events = await _status_events(db)
    assert [event["status"] for event in events] == ["degraded"] * 3
    degraded = events[0]
    assert degraded["id"] == 1
    for key in ("name", "decoy_type", "bind_address", "port", "connection_count",
                "credential_trip_count", "created_at", "updated_at"):
        assert key in degraded, key

    decoy.fail_on_start = False
    _make_retry_due(orchestrator)
    await orchestrator.check_degraded()

    row = await (await db.execute("SELECT * FROM decoys WHERE id = 1")).fetchone()
    assert row["status"] == "active"
    assert row["failure_count"] == 0
    assert row["last_failure_at"] is None
    assert [event["status"] for event in await _status_events(db)] == (
        ["degraded"] * 3 + ["active"]
    )


async def test_configured_attempts_decide_when_quick_retries_end(db, event_bus):
    orchestrator = DecoyOrchestrator(
        event_bus=event_bus, db=db, restart_max_attempts=2, restart_window_seconds=60
    )
    decoy = LoggedDecoy(1, [])
    await orchestrator.deploy_decoy(decoy)
    decoy.running = False
    decoy.fail_on_start = True

    await orchestrator.check_health()
    record = orchestrator.get_decoy(1)
    assert record.health == DecoyHealth.DEGRADED
    assert record.next_retry_at is not None and record.last_failure_at is not None
    first_wait = record.next_retry_at - record.last_failure_at
    assert first_wait == timedelta(seconds=30)

    _make_retry_due(orchestrator)
    await orchestrator.check_degraded()
    assert record.failure_count == 2
    assert record.next_retry_at is not None and record.last_failure_at is not None
    assert record.next_retry_at - record.last_failure_at == timedelta(minutes=30)


async def test_zero_attempts_marks_a_dead_listener_degraded_without_restarting(db, event_bus):
    """``restart_max_attempts: 0`` means the operator wants no automatic restarts.

    2.2.1 accepted 0 but never scheduled the health check, so an install may
    carry it. It is honoured, not rejected (which would stop the sensor from
    starting after an upgrade) and not silently raised to 1.
    """
    await _insert_row(db)
    orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db, restart_max_attempts=0)
    decoy = LoggedDecoy(1, [])
    await orchestrator.deploy_decoy(decoy)
    starts_after_deploy = decoy.start_count
    decoy.running = False

    await orchestrator.check_health()

    assert orchestrator.get_decoy(1).health == DecoyHealth.DEGRADED
    assert decoy.start_count == starts_after_deploy
    row = await (await db.execute("SELECT * FROM decoys WHERE id = 1")).fetchone()
    assert row["status"] == "degraded"
    assert [event["status"] for event in await _status_events(db)] == ["degraded"]

    orchestrator.get_decoy(1).last_failure_at = datetime(2020, 1, 1, tzinfo=UTC)
    assert orchestrator.next_retry_at() is None
    await orchestrator.check_degraded()

    assert orchestrator.get_decoy(1).health == DecoyHealth.DEGRADED
    assert decoy.start_count == starts_after_deploy
    row = await (await db.execute("SELECT * FROM decoys WHERE id = 1")).fetchone()
    assert row["held_for_operator"] == 1

    # The after-scan pass brings back listeners that could not bind while the
    # network was down; it must not restart one the operator chose to leave
    # down after a crash.
    enabled: list[int] = []

    async def spy_enable(decoy_id: int, **_: object) -> bool:
        enabled.append(decoy_id)
        return False

    orchestrator._enable_decoy = spy_enable  # type: ignore[method-assign]
    await orchestrator.auto_deploy([])
    assert enabled == []


async def test_after_scan_recovery_still_runs_for_other_degraded_listeners(db, event_bus):
    """With automatic restarts off, a listener degraded for another reason
    (it could not bind while networking was down) is still brought back."""
    await _insert_row(db)
    await db.execute("UPDATE decoys SET status = 'degraded' WHERE id = 1")
    await db.commit()
    orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db, restart_max_attempts=0)
    enabled: list[int] = []

    async def spy_enable(decoy_id: int, **_: object) -> bool:
        enabled.append(decoy_id)
        return False

    orchestrator._enable_decoy = spy_enable  # type: ignore[method-assign]
    await orchestrator.auto_deploy([])
    assert enabled == [1]


async def test_a_decoy_being_disabled_is_not_brought_back(db, event_bus):
    """The health check must not 'heal' a listener the operator is stopping."""
    await _insert_row(db)
    orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db)
    decoy = LoggedDecoy(1, [])
    await orchestrator.deploy_decoy(decoy)
    decoy.stop_gate = asyncio.Event()

    disabling = asyncio.create_task(orchestrator.disable_decoy(1))
    for _ in range(50):
        if not decoy.running:
            break
        await asyncio.sleep(0.01)
    assert not decoy.running  # mid-stop: dead, but on purpose

    await orchestrator.check_health()
    assert decoy.start_count == 1

    decoy.stop_gate.set()
    assert await disabling is True
    await orchestrator.check_health()
    assert decoy.start_count == 1
    assert orchestrator.get_decoy(1).health == DecoyHealth.STOPPED
    row = await (await db.execute("SELECT status FROM decoys WHERE id = 1")).fetchone()
    assert row["status"] == "stopped"


async def test_entry_point_wrapper_runs_the_monitor_and_stops_it_first(db, event_bus):
    from squirrelops_home_sensor.__main__ import _OrchestratorWrapper

    order: list[str] = []
    orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db)
    original_stop_all = orchestrator.stop_all

    async def stop_all() -> None:
        order.append(f"stop_all monitor_running={wrapper.health_monitor.running}")
        await original_stop_all()

    orchestrator.stop_all = stop_all
    wrapper = _OrchestratorWrapper(orchestrator, health_check_interval=1800)

    await wrapper.start()
    assert wrapper.health_monitor.running
    assert wrapper.health_monitor.interval == 1800
    await wrapper.stop()

    assert order == ["stop_all monitor_running=False"]
