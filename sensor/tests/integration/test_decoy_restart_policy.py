"""The restart policy and the status a classic listener shows must agree.

Two ways they used to disagree:

- With ``restart_max_attempts: 0`` the hold that keeps a crashed listener
  down for the operator lived only in memory, and startup resumes degraded
  rows, so a sensor restart brought the listener back on its own.
- With the defaults (checks 30 minutes apart, a 5-minute window, three
  attempts) each failed restart below the threshold put the listener back to
  active and the window had always lapsed by the next check, so a listener
  that never came back could show active forever.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest

from squirrelops_home_sensor.db.coordinator import connect_database, transaction
from squirrelops_home_sensor.decoys import orchestrator as orchestrator_module
from squirrelops_home_sensor.decoys.orchestrator import (
    DecoyHealth,
    DecoyHealthMonitor,
    DecoyOrchestrator,
)
from squirrelops_home_sensor.decoys.types.base import BaseDecoy

LAN_ADDRESS = "192.0.2.5"


class Listener(BaseDecoy):
    """A classic listener whose start can be made to fail."""

    def __init__(self, decoy_id: int, port: int, bind_address: str) -> None:
        super().__init__(
            decoy_id=decoy_id, name="Dev Server", port=port,
            bind_address=bind_address, decoy_type="dev_server",
        )
        self.running = False
        self.fail_on_start = False
        self.start_count = 0

    async def start(self) -> None:
        self.start_count += 1
        if self.fail_on_start:
            raise RuntimeError("bind failed")
        self.running = True

    async def stop(self) -> None:
        self.running = False

    async def health_check(self) -> bool:
        return self.running

    @property
    def is_running(self) -> bool:
        return self.running


class Host:
    """Stands in for the machine: its network and the listeners built on it."""

    def __init__(self) -> None:
        self.network_up = True
        self.fail_new_listeners = False
        self.built: list[Listener] = []

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(orchestrator_module, "_route_selected_ip", self._route)
        monkeypatch.setattr(
            orchestrator_module, "_interface_ipv4_addresses", lambda _: self._addresses()
        )
        monkeypatch.setattr(orchestrator_module, "_create_decoy_instance", self._build)

    def _route(self) -> str | None:
        return LAN_ADDRESS if self.network_up else None

    def _addresses(self) -> list[str]:
        return [LAN_ADDRESS] if self.network_up else []

    def _build(self, **kwargs) -> Listener:
        listener = Listener(kwargs["decoy_id"], kwargs["port"], kwargs["bind_address"])
        listener.fail_on_start = self.fail_new_listeners
        self.built.append(listener)
        return listener

    def built_for(self, decoy_id: int) -> list[Listener]:
        return [listener for listener in self.built if listener.decoy_id == decoy_id]

    @property
    def listener(self) -> Listener:
        """The latest listener built for the decoy under test (id 1)."""
        return self.built_for(1)[-1]


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)

    def install(self, monkeypatch: pytest.MonkeyPatch) -> None:
        clock = self

        class _ClockDateTime(datetime):
            @classmethod
            def now(cls, tz=None):  # type: ignore[override]
                return clock.now if tz is None else clock.now.astimezone(tz)

        monkeypatch.setattr(orchestrator_module, "datetime", _ClockDateTime)

    def advance(self, **delta: float) -> None:
        self.now += timedelta(**delta)


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> Host:
    host = Host()
    host.install(monkeypatch)
    return host


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    clock = Clock()
    clock.install(monkeypatch)
    return clock


async def _insert_row(db, decoy_id: int = 1, status: str = "active") -> None:
    await db.execute(
        """INSERT INTO decoys
           (id, name, decoy_type, bind_address, port, status, config, created_at, updated_at)
           VALUES (?, 'Dev Server', 'dev_server', ?, 8080, ?, '{}',
                   '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')""",
        (decoy_id, LAN_ADDRESS, status),
    )
    await db.commit()


async def _row(db, decoy_id: int = 1):
    return await (await db.execute("SELECT * FROM decoys WHERE id = ?", (decoy_id,))).fetchone()


async def _pushed_statuses(db) -> list[str]:
    cursor = await db.execute(
        "SELECT payload FROM events WHERE event_type = 'decoy.status_changed' ORDER BY seq"
    )
    return [json.loads(row["payload"])["status"] for row in await cursor.fetchall()]


def _sensor(db, event_bus, **policy) -> DecoyOrchestrator:
    """One sensor process. A second call on the same database is a restart."""
    return DecoyOrchestrator(event_bus=event_bus, db=db, interface="test0", **policy)


# ---------------------------------------------------------------------------
# restart_max_attempts: 0 keeps a crashed listener down across sensor restarts
# ---------------------------------------------------------------------------


async def test_zero_attempts_hold_survives_a_sensor_restart(db, event_bus, host):
    await _insert_row(db)
    first = _sensor(db, event_bus, restart_max_attempts=0)
    assert await first.resume_active() == 1
    host.listener.running = False  # the listener crashed

    await first.check_health()
    assert (await _row(db))["status"] == "degraded"
    await first.stop_all()

    second = _sensor(db, event_bus, restart_max_attempts=0)
    built_before = len(host.built_for(1))
    assert await second.resume_active() == 0
    await second.auto_deploy([])

    assert len(host.built_for(1)) == built_before, "the held listener was started again"
    assert second.get_decoy(1) is None
    assert (await _row(db))["status"] == "degraded"


async def test_operator_restart_clears_the_persisted_hold(db, event_bus, host):
    await _insert_row(db)
    first = _sensor(db, event_bus, restart_max_attempts=0)
    await first.resume_active()
    host.listener.running = False
    await first.check_health()
    await first.stop_all()

    second = _sensor(db, event_bus, restart_max_attempts=0)
    await second.resume_active()
    assert await second.restart_decoy(1) is True
    assert host.listener.running
    assert (await _row(db))["status"] == "active"
    await second.stop_all()

    third = _sensor(db, event_bus, restart_max_attempts=0)
    assert await third.resume_active() == 1
    assert host.listener.running


async def test_operator_enable_while_offline_clears_the_hold_and_networking_brings_it_back(
    db, event_bus, host,
):
    """Enable is the operator's decision even when it cannot bind yet: the
    listener is then deferred like any other, and started once networking
    returns."""
    await _insert_row(db)
    first = _sensor(db, event_bus, restart_max_attempts=0)
    await first.resume_active()
    host.listener.running = False
    await first.check_health()
    await first.stop_all()

    second = _sensor(db, event_bus, restart_max_attempts=0)
    await second.resume_active()
    host.network_up = False
    assert await second.enable_decoy(1) is False
    assert (await _row(db))["status"] == "degraded"

    host.network_up = True
    await second.auto_deploy([])
    assert host.listener.running
    assert (await _row(db))["status"] == "active"


async def test_zero_attempts_still_starts_a_listener_deferred_for_networking(
    db, event_bus, host,
):
    await _insert_row(db)
    host.network_up = False
    sensor = _sensor(db, event_bus, restart_max_attempts=0)
    assert await sensor.resume_active() == 0
    assert (await _row(db))["status"] == "degraded"

    await sensor.stop_all()
    restarted = _sensor(db, event_bus, restart_max_attempts=0)
    assert await restarted.resume_active() == 0
    host.network_up = True
    await restarted.auto_deploy([])
    assert host.listener.running
    assert (await _row(db))["status"] == "active"


# ---------------------------------------------------------------------------
# Defaults: a listener whose last restart failed never shows active
# ---------------------------------------------------------------------------


async def test_a_failed_restart_is_shown_degraded_not_active(db, event_bus, host, clock):
    await _insert_row(db)
    sensor = _sensor(db, event_bus)
    await sensor.resume_active()
    host.listener.running = False
    host.listener.fail_on_start = True

    await sensor.check_health()

    assert sensor.get_decoy(1).health == DecoyHealth.DEGRADED
    row = await _row(db)
    assert row["status"] == "degraded"
    assert row["failure_count"] == 1
    assert row["last_failure_at"] is not None
    assert await _pushed_statuses(db) == ["degraded"]


async def test_consecutive_failed_restarts_reach_the_threshold_with_checks_30_minutes_apart(
    db, event_bus, host, clock,
):
    """Drive the default schedule: a check every 30 minutes and the degraded
    pass with it. A listener that never comes back must count every failed
    restart, not just the ones inside a 5-minute window."""
    await _insert_row(db)
    sensor = _sensor(db, event_bus)
    await sensor.resume_active()
    listener = host.listener
    listener.running = False
    listener.fail_on_start = True

    for _ in range(3):
        await sensor.check_health()
        await sensor.check_degraded()
        clock.advance(minutes=30)

    row = await _row(db)
    assert row["status"] == "degraded"
    assert row["failure_count"] >= 3
    assert sensor.get_decoy(1).health == DecoyHealth.DEGRADED
    assert "active" not in await _pushed_statuses(db)


async def test_restarts_are_spread_over_the_window_then_fall_back_to_the_slow_retry(
    db, event_bus, host, clock,
):
    """Three attempts within the 5-minute window: the first at the failed
    check, the others 100 seconds apart. Then one every 30 minutes."""
    await _insert_row(db)
    sensor = _sensor(db, event_bus)
    await sensor.resume_active()
    listener = host.listener
    listener.running = False
    listener.fail_on_start = True
    started = clock.now

    await sensor.check_health()
    assert listener.start_count == 2  # deploy, then the first restart
    assert sensor.next_retry_at() == started + timedelta(seconds=100)

    clock.advance(seconds=99)
    await sensor.check_degraded()
    assert listener.start_count == 2  # not due yet

    clock.advance(seconds=1)
    await sensor.check_degraded()
    assert listener.start_count == 3
    assert (await _row(db))["failure_count"] == 2

    clock.advance(seconds=100)
    await sensor.check_degraded()
    assert listener.start_count == 4
    assert (await _row(db))["failure_count"] == 3
    assert clock.now - started < timedelta(minutes=5)
    assert sensor.next_retry_at() == clock.now + timedelta(minutes=30)

    clock.advance(minutes=29)
    await sensor.check_degraded()
    assert listener.start_count == 4

    clock.advance(minutes=1)
    await sensor.check_degraded()
    assert listener.start_count == 5
    assert (await _row(db))["failure_count"] == 4
    assert (await _row(db))["status"] == "degraded"


async def test_a_retry_that_succeeds_is_shown_active_again(db, event_bus, host, clock):
    await _insert_row(db)
    sensor = _sensor(db, event_bus)
    await sensor.resume_active()
    listener = host.listener
    listener.running = False
    listener.fail_on_start = True
    await sensor.check_health()

    listener.fail_on_start = False
    clock.advance(seconds=100)
    await sensor.check_degraded()

    assert listener.running
    assert sensor.get_decoy(1).health == DecoyHealth.ACTIVE
    assert sensor.next_retry_at() is None
    row = await _row(db)
    assert (row["status"], row["failure_count"], row["last_failure_at"]) == (
        "active", 0, None,
    )
    assert await _pushed_statuses(db) == ["degraded", "active"]


async def test_a_failed_after_scan_retry_keeps_a_degraded_listener_degraded(
    db, event_bus, host, clock,
):
    """The after-scan pass also retries a degraded listener. When that retry
    fails the listener is still retried on its schedule, so it must not be
    shown as stopped; and when a later retry succeeds it must show active."""
    await _insert_row(db)
    sensor = _sensor(db, event_bus)
    await sensor.resume_active()
    listener = host.listener
    listener.running = False
    listener.fail_on_start = True
    for _ in range(3):
        await sensor.check_health()
        await sensor.check_degraded()
        clock.advance(minutes=30)
    assert (await _row(db))["status"] == "degraded"

    host.fail_new_listeners = True
    await sensor.auto_deploy([])
    assert (await _row(db))["status"] == "degraded"
    assert sensor.get_decoy(1).health == DecoyHealth.DEGRADED

    listener.fail_on_start = False
    clock.advance(minutes=30)
    await sensor.check_degraded()
    assert listener.running
    assert (await _row(db))["status"] == "active"


async def test_the_monitor_wakes_for_a_due_retry(db, event_bus, host):
    """A quick retry must not wait for the next 30-minute check."""
    await _insert_row(db)
    sensor = _sensor(db, event_bus, restart_max_attempts=2, restart_window_seconds=1)
    await sensor.resume_active()
    listener = host.listener
    listener.running = False
    listener.fail_on_start = True
    await sensor.check_health()
    assert (await _row(db))["status"] == "degraded"

    listener.fail_on_start = False
    monitor = DecoyHealthMonitor(sensor, interval=1800, degraded_interval=1800)
    await monitor.start()
    try:
        # The retry is due 0.5 seconds after the failed check; the budget is
        # generous only so a loaded machine does not flake. Wait for the saved
        # recovery too, inside a write transaction: the save is one
        # transaction on this connection, so a read in the middle of it sees
        # the uncommitted row, and stopping the monitor then rolls it back.
        for _ in range(1000):
            if listener.running:
                async with transaction(db):
                    if (await _row(db))["status"] == "active":
                        break
            await asyncio.sleep(0.01)
    finally:
        await monitor.stop()

    assert listener.running
    assert (await _row(db))["status"] == "active"


# ---------------------------------------------------------------------------
# The hold is saved before the degrade is announced
# ---------------------------------------------------------------------------


class _SensorDied(BaseException):
    """The process stops here; nothing after it runs and nothing is committed."""


async def _file_database(path):
    import aiosqlite

    from squirrelops_home_sensor.db.schema import create_all_tables

    conn = await connect_database(str(path))
    conn.row_factory = aiosqlite.Row
    await conn.execute("PRAGMA foreign_keys = ON")
    await create_all_tables(conn)
    return conn


async def test_a_crash_as_the_degrade_is_announced_keeps_the_operator_hold(
    tmp_path, host, monkeypatch,
):
    """The sensor dies the moment it announces the degraded listener.

    Whatever clients and the event log have heard by then, the row the next
    start reads must already carry the degrade and the operator hold, or the
    restart resumes a listener the operator was told is down.
    """
    import aiosqlite

    from squirrelops_home_sensor.events.bus import EventBus
    from squirrelops_home_sensor.events.log import EventLog

    path = tmp_path / "sensor.db"
    conn = await _file_database(path)
    await _insert_row(conn)
    bus = EventBus(EventLog(conn))
    first = _sensor(conn, bus, restart_max_attempts=0)
    assert await first.resume_active() == 1
    host.listener.running = False

    broadcast = bus._broadcast

    def die_on_degrade(seq, event_type, payload, source_id):
        if event_type == "decoy.health_changed" and payload.get("health") == "degraded":
            raise _SensorDied
        broadcast(seq, event_type, payload, source_id)

    monkeypatch.setattr(bus, "_broadcast", die_on_degrade)
    with pytest.raises(_SensorDied):
        await first.check_health()
    await conn.close()  # anything not committed is lost with the process

    reopened = await connect_database(str(path))
    reopened.row_factory = aiosqlite.Row
    try:
        row = await _row(reopened)
        assert row["status"] == "degraded"
        assert row["held_for_operator"] == 1
        built_before = len(host.built_for(1))
        second = _sensor(reopened, EventBus(EventLog(reopened)), restart_max_attempts=0)
        assert await second.resume_active() == 0
        assert len(host.built_for(1)) == built_before, "the held listener was started again"
    finally:
        await reopened.close()
