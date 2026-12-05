"""Tripwire self-test against a Studio Build Mac synthetic API listener.

The AI workbench grades every request into a per-source campaign before the
alert handler ever sees the event, and the decoy must not branch on the probe
registry. The self-test therefore restores the probe source's campaign from
the control surface once the probe is over, so a self-test leaves no
narrative behind.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest

from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
from squirrelops_home_sensor.decoys.deep.ai_workbench import AIWorkbenchDecoy
from squirrelops_home_sensor.selftest.registry import ProbeRegistry
from squirrelops_home_sensor.selftest.service import SelfTestService
from squirrelops_home_sensor.selftest.targets import ProbeTarget, StaticTargetSource

PRIMARY_ID = 41
SERVICE_ID = 42


@pytest.fixture
async def workbench(db, event_bus):
    now = "2026-12-01T00:00:00Z"
    for decoy_id, port in ((PRIMARY_ID, 22), (SERVICE_ID, 11434)):
        await db.execute(
            """INSERT INTO decoys
               (id, name, decoy_type, bind_address, port, status, created_at, updated_at)
               VALUES (?, 'studio-mini.local', 'deep', '127.0.0.1', ?, 'active', ?, ?)""",
            (decoy_id, port, now, now),
        )
    await db.commit()
    decoy = AIWorkbenchDecoy(
        decoy_id=PRIMARY_ID,
        name="studio-mini.local",
        port=0,
        advertised_port=11434,
        surface="ollama",
        bind_address="127.0.0.1",
        db=db,
        deployment_secret=b"unit-test-deployment-secret-with-32-bytes",
        persona_created_at=datetime(2026, 8, 31, 14, 0, tzinfo=UTC),
    )
    loop = asyncio.get_running_loop()

    def publish(event) -> None:
        # Mirrors DeepDecoyOrchestrator._ai_connection_callback/_publish_trip.
        loop.create_task(
            event_bus.publish(
                "decoy.trip",
                {
                    "source_ip": event.source_ip,
                    "source_port": event.source_port,
                    "dest_port": event.dest_port,
                    "protocol": event.protocol,
                    "request_path": event.request_path,
                    "credential_used": event.credential_used,
                    "intruder_intent": event.intruder_intent,
                    "narrative_stage": event.narrative_stage,
                    "interaction_type": event.interaction_type,
                    "timestamp": event.timestamp.isoformat(),
                    "decoy_id": SERVICE_ID,
                    "decoy_name": "Studio Build Mac",
                },
            )
        )

    decoy.on_connection = publish
    await decoy.start()
    yield decoy
    await decoy.stop()


async def _campaign(db, source_ip: str):
    cursor = await db.execute(
        """SELECT intent, stage, scores_json, observation_count, last_seen_at
           FROM deception_campaigns WHERE decoy_id = ? AND source_ip = ?""",
        (PRIMARY_ID, source_ip),
    )
    row = await cursor.fetchone()
    return None if row is None else tuple(row)


async def test_probe_leaves_no_campaign_for_a_new_source(db, event_bus, workbench):
    registry = ProbeRegistry()
    handler = DecoyAlertHandler(
        db=db, event_bus=event_bus, incident_grouper=AsyncMock(), probe_registry=registry
    )
    handler.subscribe_to(event_bus)
    target = ProbeTarget(
        decoy_id=SERVICE_ID,
        name="Studio Build Mac",
        decoy_type="deep",
        connect_host="127.0.0.1",
        connect_port=workbench.port,
        advertised_host="127.0.0.1",
        advertised_port=11434,
        campaign_decoy_id=PRIMARY_ID,
    )
    service = SelfTestService(
        db=db,
        event_bus=event_bus,
        registry=registry,
        targets=StaticTargetSource([target]),
        dispatcher=None,
        sensor_id="test-sensor-001",
    )

    result = await service.run(mode="scheduled")

    assert result.result == "passed", result.decoys
    assert await _campaign(db, "127.0.0.1") is None
    rows = await (await db.execute("SELECT * FROM home_alerts")).fetchall()
    assert list(rows) == []


async def test_probe_restores_an_existing_campaign_exactly(db, event_bus, workbench):
    """A source that already has a narrative keeps it unchanged."""
    import httpx

    async with httpx.AsyncClient() as client:
        await client.get(f"http://127.0.0.1:{workbench.port}/api/tags")
    for _ in range(50):
        if await _campaign(db, "127.0.0.1") is not None:
            break
        await asyncio.sleep(0.02)
    before = await _campaign(db, "127.0.0.1")
    assert before is not None

    registry = ProbeRegistry()
    handler = DecoyAlertHandler(
        db=db, event_bus=event_bus, incident_grouper=AsyncMock(), probe_registry=registry
    )
    handler.subscribe_to(event_bus)
    service = SelfTestService(
        db=db,
        event_bus=event_bus,
        registry=registry,
        targets=StaticTargetSource(
            [
                ProbeTarget(
                    decoy_id=SERVICE_ID,
                    name="Studio Build Mac",
                    decoy_type="deep",
                    connect_host="127.0.0.1",
                    connect_port=workbench.port,
                    advertised_host="127.0.0.1",
                    advertised_port=11434,
                    campaign_decoy_id=PRIMARY_ID,
                )
            ]
        ),
        dispatcher=None,
        sensor_id="test-sensor-001",
    )

    result = await service.run(mode="scheduled")

    assert result.result == "passed", result.decoys
    assert await _campaign(db, "127.0.0.1") == before
