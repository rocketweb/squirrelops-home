"""Shared harness for durable alert delivery tests.

A fake clock, recording endpoints, and helpers that raise and update alerts
through the real event bus, as the producers do.
"""

from __future__ import annotations

import asyncio
from collections.abc import Set
from datetime import UTC, datetime, timedelta
from typing import Any

from squirrelops_home_sensor.alerts.dispatcher import AlertDispatcher

SECRET_URL = "https://hooks.example.invalid/services/T000/SECRET-TOKEN"


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 2, 10, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


class Endpoint:
    """A delivery handler that records sends and fails on demand."""

    def __init__(self, *, failing: bool = False) -> None:
        self.failing = failing
        self.fail_times = 0
        self.sent: list[dict[str, Any]] = []
        self.attempts = 0

    async def __call__(self, payload: dict[str, Any]) -> None:
        self.attempts += 1
        if self.failing or self.fail_times > 0:
            self.fail_times = max(0, self.fail_times - 1)
            raise RuntimeError(f"connection refused for {SECRET_URL}")
        self.sent.append(payload)


class Digest:
    def __init__(self) -> None:
        self.batches: list[list[dict[str, Any]]] = []

    async def __call__(self, payloads: list[dict[str, Any]]) -> None:
        self.batches.append(payloads)


async def settle() -> None:
    """Wait for every event bus callback (and any they schedule) to finish."""
    await settle_since(frozenset())


async def settle_since(before: Set[asyncio.Task[Any]]) -> None:
    """Wait for the tasks started since ``before`` (and any they start) to finish.

    Event bus callbacks reach the database through its thread, so a fixed
    number of event loop turns is not enough on a slow machine. Pass the
    tasks running before an action to wait inside a handler: the task
    running the handler, and the drain waiting on it, are left alone.
    """
    for _ in range(20):
        pending = [
            task for task in asyncio.all_tasks()
            if task is not asyncio.current_task() and task not in before and not task.done()
        ]
        if not pending:
            return
        await asyncio.gather(*pending, return_exceptions=True)


def make_dispatcher(db, event_bus, clock, methods, **kwargs) -> AlertDispatcher:
    configs = []
    for name, handler, *rest in methods:
        config = {"name": name, "handler": handler, "min_severity": "low"}
        if rest:
            config.update(rest[0])
        configs.append(config)
    dispatcher = AlertDispatcher(configs, db=db, clock=clock, **kwargs)
    dispatcher.subscribe_to(event_bus)
    return dispatcher


async def raise_alert(
    db,
    event_bus,
    *,
    severity: str = "high",
    title: str = "Decoy tripped",
    alert_type: str = "decoy.trip",
) -> int:
    # As a recorder does: the row and its event in one write transaction.
    async with event_bus.transaction(db) as events:
        cursor = await db.execute(
            """INSERT INTO home_alerts (alert_type, severity, title, detail, source_ip,
                   created_at)
               VALUES (?, ?, ?, '{}', '192.0.2.50', '2026-12-02T10:00:00Z')""",
            (alert_type, severity, title),
        )
        alert_id = cursor.lastrowid
        await events.publish("alert.new", _payload(alert_id, severity, title, alert_type))
    await settle()
    return alert_id


async def update_alert(
    db, event_bus, alert_id: int, *, severity: str = "high", title: str, **extra: Any
) -> None:
    async with event_bus.transaction(db) as events:
        await db.execute(
            "UPDATE home_alerts SET severity = ?, title = ? WHERE id = ?",
            (severity, title, alert_id),
        )
        await events.publish(
            "alert.updated", {**_payload(alert_id, severity, title, "decoy.trip"), **extra}
        )
    await settle()


def _payload(alert_id: int, severity: str, title: str, alert_type: str) -> dict[str, Any]:
    return {
        "id": alert_id,
        "alert_type": alert_type,
        "severity": severity,
        "title": title,
        "source_ip": "192.0.2.50",
        "created_at": "2026-12-02T10:00:00Z",
        "read_at": None,
        "actioned_at": None,
        "summary": "Connection to a decoy",
    }


async def rows(db, sql: str, *args: Any) -> list[dict[str, Any]]:
    cursor = await db.execute(sql, args)
    return [dict(row) for row in await cursor.fetchall()]


async def deliveries(db) -> list[dict[str, Any]]:
    return await rows(db, "SELECT * FROM alert_deliveries ORDER BY id")


async def delivery_alerts(db) -> list[dict[str, Any]]:
    return await rows(
        db, "SELECT * FROM home_alerts WHERE alert_type = 'system.delivery_failed' ORDER BY id"
    )


async def recover(dispatcher: AlertDispatcher, clock: Clock, seconds: float = 901) -> None:
    clock.advance(seconds)
    await dispatcher.drain_once()
    await settle()




async def delivered_after_restart(db) -> list[dict[str, Any]]:
    """Start a fresh dispatcher on ``db``, as the sensor does after a crash.

    Returns what one webhook method receives from the startup replay.
    """
    from squirrelops_home_sensor.events.bus import EventBus
    from squirrelops_home_sensor.events.log import EventLog

    endpoint = Endpoint()
    dispatcher = make_dispatcher(db, EventBus(EventLog(db)), Clock(), [("webhook", endpoint)])
    await dispatcher.start()
    try:
        await asyncio.sleep(0)
        await dispatcher.drain_once()
    finally:
        await dispatcher.stop()
    return endpoint.sent
