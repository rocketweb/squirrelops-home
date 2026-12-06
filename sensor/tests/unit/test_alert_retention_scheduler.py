"""Lifecycle tests for the daily alert-retention scheduler."""

from __future__ import annotations

import asyncio

import pytest

from squirrelops_home_sensor.alerts.retention import (
    AlertRetentionScheduler,
    AlertRetentionService,
)


@pytest.mark.parametrize("retention_days", [0, -1, 3651])
def test_retention_service_rejects_destructive_day_bounds(
    retention_days: int,
    tmp_path,
) -> None:
    with pytest.raises(ValueError, match="between 1 and 3650"):
        AlertRetentionService(
            db=object(),  # type: ignore[arg-type]
            retention_days=retention_days,
        )
    with pytest.raises(ValueError, match="between 1 and 3650"):
        AlertRetentionScheduler(
            db=object(),  # type: ignore[arg-type]
            retention_days=retention_days,
        )


@pytest.mark.asyncio
async def test_scheduler_runs_immediately_and_retries_after_a_failure(
    tmp_path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scheduler = AlertRetentionScheduler(
        db=object(),  # type: ignore[arg-type]
        retention_days=90,
        interval_seconds=0.01,
    )
    calls = 0
    retried = asyncio.Event()

    async def fail_once_then_succeed() -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("temporary database contention")
        retried.set()

    monkeypatch.setattr(scheduler, "_purge_once", fail_once_then_succeed)

    await scheduler.start()
    await asyncio.wait_for(retried.wait(), timeout=1)
    await scheduler.stop()

    assert calls >= 2
    assert scheduler.is_running is False


@pytest.mark.asyncio
async def test_scheduler_stop_is_idempotent_before_start(tmp_path) -> None:
    scheduler = AlertRetentionScheduler(
        db=object(),  # type: ignore[arg-type]
        retention_days=90,
    )

    await scheduler.stop()
    await scheduler.stop()

    assert scheduler.is_running is False


@pytest.mark.asyncio
async def test_a_missing_table_is_logged_and_does_not_stop_the_scheduler(
    tmp_path, caplog
) -> None:
    # The database a skipped migration left. Startup now refuses such a
    # schema (the runner probes every named migration), but a table removed
    # while the sensor runs must still not take it down.
    from squirrelops_home_sensor.db.coordinator import connect_database
    from squirrelops_home_sensor.db.migrations import apply_migrations

    async with connect_database(tmp_path / "sensor.db") as db:
        await apply_migrations(db)
        await db.execute("DROP TABLE name_probe_observations")
        await db.commit()
        scheduler = AlertRetentionScheduler(db=db, retention_days=90, interval_seconds=0.01)

        await scheduler.start()
        for _ in range(100):
            if sum("Alert retention purge failed" in r.getMessage() for r in caplog.records) >= 2:
                break
            await asyncio.sleep(0.01)
        running = scheduler.is_running
        await scheduler.stop()

    failures = [r for r in caplog.records if "Alert retention purge failed" in r.getMessage()]
    assert len(failures) >= 2
    assert "no such table: name_probe_observations" in (failures[0].exc_text or "")
    assert running
