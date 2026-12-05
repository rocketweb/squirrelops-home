"""Work that runs on the Squirrel Scouts interval after each automatic cycle.

The internet exposure audit rides on this hook: it runs once per scheduled
scout cycle, a failure in it never stops scouting, and a manual "scout now"
does not wait on it.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest

from squirrelops_home_sensor.scouts.engine import ScoutEngine
from squirrelops_home_sensor.scouts.scheduler import ScoutScheduler


def _scheduler() -> ScoutScheduler:
    engine = MagicMock(spec=ScoutEngine)
    engine.scout_all = AsyncMock(return_value=0)
    bus = MagicMock()
    bus.subscribe = MagicMock(return_value="subscription")
    scheduler = ScoutScheduler(
        engine=engine,
        db=MagicMock(),
        event_bus=bus,
        interval_minutes=60,
        initial_delay_seconds=0,
    )
    scheduler._get_device_ports = AsyncMock(return_value={})
    return scheduler


async def _wait_for(condition, timeout: float = 2.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not condition():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not met")
        await asyncio.sleep(0.01)


@pytest.mark.asyncio
async def test_hooks_run_after_each_scheduled_cycle_and_failures_are_contained() -> None:
    scheduler = _scheduler()
    calls: list[str] = []

    async def failing() -> None:
        calls.append("failing")
        raise RuntimeError("router unreachable")

    async def audit() -> None:
        calls.append("audit")

    scheduler.add_cycle_hook("failing", failing)
    scheduler.add_cycle_hook("exposure", audit)
    await scheduler.start()
    try:
        await scheduler._on_scan_complete({})
        await _wait_for(lambda: "audit" in calls)
    finally:
        await scheduler.stop()

    assert calls == ["failing", "audit"]
    assert scheduler._engine.scout_all.await_count == 1


@pytest.mark.asyncio
async def test_a_manual_scout_does_not_run_the_hooks() -> None:
    scheduler = _scheduler()
    hook = AsyncMock()
    scheduler.add_cycle_hook("exposure", hook)

    await scheduler.run_now()

    hook.assert_not_awaited()
