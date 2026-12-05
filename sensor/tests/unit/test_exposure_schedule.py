"""The internet exposure audit runs on its own schedule, not on Squirrel Scouts.

It used to run as a Scouts cycle hook, so turning Scouts off (the Lite
profile, or ``scouts.enabled: false``) silently stopped it. Its own
scheduler waits for the first scan, so Router Guard has seen the gateway
before the audit asks whether the gateway pin is intact, then runs on its
interval until the sensor stops.
"""

from __future__ import annotations

import asyncio

import pytest

from squirrelops_home_sensor.events.types import EventType
from squirrelops_home_sensor.security.exposure import (
    DEFAULT_AUDIT_INTERVAL_MINUTES,
    ExposureAuditScheduler,
)


class FakeBus:
    def __init__(self) -> None:
        self.subscriptions: dict[object, tuple[list[str], object]] = {}

    def subscribe(self, event_types, callback):
        token = object()
        self.subscriptions[token] = (list(event_types), callback)
        return token

    def unsubscribe(self, token) -> None:
        self.subscriptions.pop(token, None)

    async def scan_complete(self) -> None:
        for event_types, callback in list(self.subscriptions.values()):
            if EventType.SYSTEM_SCAN_COMPLETE in event_types:
                await callback({"event_type": EventType.SYSTEM_SCAN_COMPLETE})


async def _wait_for(condition, timeout: float = 2.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not condition():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not met")
        await asyncio.sleep(0.005)


def _scheduler(run, bus: FakeBus, *, interval: float = 0.02) -> ExposureAuditScheduler:
    return ExposureAuditScheduler(
        run, bus, interval_seconds=interval, initial_delay_seconds=0
    )


def test_the_default_interval_is_the_old_scouts_default() -> None:
    assert DEFAULT_AUDIT_INTERVAL_MINUTES == 30


@pytest.mark.asyncio
async def test_waits_for_the_first_scan_then_repeats_on_its_interval() -> None:
    bus = FakeBus()
    runs: list[int] = []

    async def run() -> None:
        runs.append(1)

    scheduler = _scheduler(run, bus)
    await scheduler.start()
    try:
        await asyncio.sleep(0.08)
        assert runs == [], "ran before Router Guard saw a scan"
        await bus.scan_complete()
        await _wait_for(lambda: len(runs) >= 3)
    finally:
        await scheduler.stop()


@pytest.mark.asyncio
async def test_a_failing_audit_does_not_stop_the_schedule() -> None:
    bus = FakeBus()
    calls: list[int] = []

    async def run() -> None:
        calls.append(1)
        raise RuntimeError("router unreachable")

    scheduler = _scheduler(run, bus)
    await scheduler.start()
    try:
        await bus.scan_complete()
        await _wait_for(lambda: len(calls) >= 2)
        assert scheduler.running
    finally:
        await scheduler.stop()


@pytest.mark.asyncio
async def test_stop_ends_the_schedule_and_unsubscribes() -> None:
    bus = FakeBus()
    runs: list[int] = []

    async def run() -> None:
        runs.append(1)

    scheduler = _scheduler(run, bus, interval=3600)
    await scheduler.start()
    await bus.scan_complete()
    await _wait_for(lambda: runs == [1])
    await scheduler.stop()

    assert not scheduler.running
    assert bus.subscriptions == {}


@pytest.mark.asyncio
async def test_stop_cancels_an_audit_that_outlives_the_grace_period() -> None:
    bus = FakeBus()
    started = asyncio.Event()

    async def run() -> None:
        started.set()
        await asyncio.sleep(3600)

    scheduler = ExposureAuditScheduler(
        run, bus, interval_seconds=3600, initial_delay_seconds=0, stop_timeout_seconds=0.05
    )
    await scheduler.start()
    await bus.scan_complete()
    await asyncio.wait_for(started.wait(), 2)
    await asyncio.wait_for(scheduler.stop(), 2)
    assert not scheduler.running


def test_a_non_positive_interval_is_refused() -> None:
    async def run() -> None:
        return None

    with pytest.raises(ValueError):
        ExposureAuditScheduler(run, FakeBus(), interval_seconds=0)
