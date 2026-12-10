"""Many writers on the shared connection at once, cancelled at random.

The real recorders (decoy trips, credential trips, device events, incident
grouping), the operator's API writes, Clear History, and the alert outbox all
run concurrently against one file database, and a random share of them is
cancelled at a random moment, mid-transaction included. Afterwards the
database must be whole: SQLite's own integrity and foreign key checks pass,
no transaction is left open, every stored alert has the ``alert.new`` that
announced it and every ``alert.new`` names a stored alert, every incident has
its ``incident.new``, and no writer failed for any reason but its own
cancellation or the alert it acted on being gone.

``STRESS_SEEDS=<n>`` runs that many fresh seeds; ``STRESS_SEED=<n>`` replays
one; ``STRESS_OPS`` sets the writers per seed (default 240).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import random
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException

from squirrelops_home_sensor.__main__ import open_db, run_migrations
from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
from squirrelops_home_sensor.alerts.device_handler import DeviceAlertHandler
from squirrelops_home_sensor.alerts.incidents import IncidentGrouper
from squirrelops_home_sensor.api.routes_alerts import (
    ActionRequest,
    ClearAlertHistoryRequest,
    delete_alert_history,
    mark_alert_actioned,
    mark_alert_read,
    mark_incident_read,
)
from squirrelops_home_sensor.api.routes_devices import (
    DeviceUpdateRequest,
    update_device,
    verify_device,
)
from squirrelops_home_sensor.db.coordinator import Transaction, TransactionObserver
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from tests.integration.outbox_harness import Clock, Endpoint, make_dispatcher

_FIXED_SEEDS = [1, 2, 3, 4, 5, 6, 7, 8]
_DEVICES = 6
# Failures a writer may meet that are not the coordinator's: the operator
# acted on an alert that was cleared meanwhile.
_EXPECTED = (asyncio.CancelledError, HTTPException)


class _Outcomes(TransactionObserver):
    def __init__(self) -> None:
        self.committed = 0
        self.rolled_back = 0

    def exited(self, transaction: Transaction, committed: bool) -> None:
        if committed:
            self.committed += 1
        else:
            self.rolled_back += 1

    def __repr__(self) -> str:
        return f"{self.committed} committed, {self.rolled_back} rolled back"


def _seeds() -> list[int]:
    if os.environ.get("STRESS_SEED"):
        return [int(os.environ["STRESS_SEED"])]
    extra = int(os.environ.get("STRESS_SEEDS", "0"))
    fresh = random.SystemRandom()
    if extra:
        return [fresh.randrange(1, 2**31) for _ in range(extra)]
    return _FIXED_SEEDS + [fresh.randrange(1, 2**31) for _ in range(2)]


class _Recorders:
    def __init__(self, db: Any, bus: EventBus) -> None:
        self.db = db
        self.bus = bus
        grouper = IncidentGrouper(db=db, event_bus=bus)
        self.decoys = DecoyAlertHandler(db=db, event_bus=bus, incident_grouper=grouper)
        self.devices = DeviceAlertHandler(db=db, event_bus=bus)

    async def trip(self, rng: random.Random, credential: bool) -> None:
        payload: dict[str, Any] = {
            "source_ip": f"192.0.2.{rng.randint(60, 63)}",
            "source_port": rng.randint(30000, 60000),
            "dest_port": rng.choice([22, 445, 8080, 8443]),
            "protocol": "tcp",
            "timestamp": "2026-12-05T10:00:00Z",
        }
        event_type = "decoy.trip"
        if credential:
            payload["credential_used"] = "admin:hunter2"
            event_type = "decoy.credential_trip"
        seq = await self.bus.publish(event_type, payload)
        await self.decoys._on_decoy_event({"seq": seq, "event_type": event_type, "payload": payload})

    async def device(self, rng: random.Random) -> None:
        device_id = rng.randint(1, _DEVICES)
        event_type = rng.choice(
            ["device.new", "device.verification_needed", "device.mac_changed"]
        )
        payload: dict[str, Any] = {
            "id": device_id, "ip_address": f"192.0.2.{10 + device_id}",
            "mac_address": f"00:00:5e:00:53:{10 + device_id:02x}",
            "hostname": f"test-host-{device_id}", "trust_status": "unknown",
        }
        if event_type == "device.mac_changed":
            payload = {
                "device_id": device_id, "old_mac": payload["mac_address"],
                "new_mac": f"00:00:5e:00:53:{rng.randint(0x80, 0xff):02x}", "confidence": 0.9,
            }
        seq = await self.bus.publish(event_type, payload)
        await self.devices._on_device_event(
            {"seq": seq, "event_type": event_type, "payload": payload}
        )


async def _alert_ids(db: Any) -> list[int]:
    cursor = await db.execute("SELECT id FROM home_alerts")
    return [int(row[0]) for row in await cursor.fetchall()]


async def _incident_ids(db: Any) -> list[int]:
    cursor = await db.execute("SELECT id FROM incidents")
    return [int(row[0]) for row in await cursor.fetchall()]


async def _operator(db: Any, bus: EventBus, rng: random.Random) -> None:
    kind = rng.choice(["read", "read", "action", "incident", "device", "verify"])
    if kind in ("read", "action"):
        ids = await _alert_ids(db)
        if not ids:
            return
        alert_id = rng.choice(ids)
        if kind == "read":
            await mark_alert_read(alert_id, db=db, event_bus=bus, _auth={})
        else:
            await mark_alert_actioned(
                alert_id, ActionRequest(note="handled"), db=db, event_bus=bus, _auth={}
            )
    elif kind == "incident":
        ids = await _incident_ids(db)
        if ids:
            await mark_incident_read(rng.choice(ids), db=db, event_bus=bus, _auth={})
    elif kind == "device":
        await update_device(
            rng.randint(1, _DEVICES), DeviceUpdateRequest(notes=f"n{rng.random()}"),
            db=db, _auth={},
        )
    else:
        await verify_device(rng.randint(1, _DEVICES), db=db, _auth={})


async def _seed_devices(db: Any) -> None:
    for device_id in range(1, _DEVICES + 1):
        await db.execute(
            "INSERT INTO devices (id, ip_address, mac_address, hostname, device_type, "
            "first_seen, last_seen) VALUES (?, ?, ?, ?, 'unknown', ?, ?)",
            (
                device_id, f"192.0.2.{10 + device_id}", f"00:00:5e:00:53:{10 + device_id:02x}",
                f"test-host-{device_id}", "2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z",
            ),
        )
        await db.execute(
            "INSERT INTO device_trust (device_id, status, updated_at) "
            "VALUES (?, 'unknown', '2026-12-01T00:00:00Z')",
            (device_id,),
        )
    await db.commit()


async def _ids_in_events(db: Any, event_type: str, key: str) -> set[int]:
    cursor = await db.execute(
        "SELECT payload FROM events WHERE event_type = ?", (event_type,)
    )
    ids: set[int] = set()
    for (payload,) in await cursor.fetchall():
        value = json.loads(payload).get(key)
        if isinstance(value, int):
            ids.add(value)
    return ids


@pytest.mark.parametrize("seed", _seeds())
async def test_concurrent_writers_with_random_cancellation_keep_the_database_whole(
    tmp_path: Path, seed: int, caplog
) -> None:
    rng = random.Random(seed)
    ops = int(os.environ.get("STRESS_OPS", "240"))
    db = await open_db(tmp_path / "squirrelops.db")
    try:
        await run_migrations(db)
        await _seed_devices(db)
        bus = EventBus(EventLog(db))
        recorders = _Recorders(db, bus)
        endpoint = Endpoint()
        dispatcher = make_dispatcher(db, bus, Clock(), [("webhook", endpoint)])
        outcomes = _Outcomes()
        db.coordinator.observers.append(outcomes)

        async def one(index: int) -> None:
            await asyncio.sleep(rng.random() * 0.05)
            pick = rng.random()
            if pick < 0.30:
                await recorders.trip(rng, credential=rng.random() < 0.3)
            elif pick < 0.50:
                await recorders.device(rng)
            elif pick < 0.75:
                await _operator(db, bus, rng)
            elif pick < 0.97:
                endpoint.failing = rng.random() < 0.2
                await dispatcher.drain_once()
            else:
                await delete_alert_history(
                    ClearAlertHistoryRequest(confirmation="DELETE ALL ALERTS"),
                    db=db, config={"sensor": {"data_dir": str(tmp_path)}},
                    event_bus=bus, _auth={},
                )

        existing = asyncio.all_tasks()
        with caplog.at_level(logging.ERROR):
            tasks = [asyncio.create_task(one(index)) for index in range(ops)]
            ours = set(tasks)
            # Some writers are cancelled wherever they are...
            for task in rng.sample(tasks, k=ops // 8):
                asyncio.get_running_loop().call_later(rng.random() * 0.08, task.cancel)
            # ...and some while they hold the write transaction, between two
            # of its statements.
            interrupted: set[asyncio.Task[Any]] = set()
            deadline = asyncio.get_running_loop().time() + 120
            while not all(task.done() for task in tasks):
                if asyncio.get_running_loop().time() > deadline:
                    stuck = [t for t in tasks if not t.done()]
                    pytest.fail(
                        f"STRESS_SEED={seed}: {len(stuck)} writer(s) never finished; "
                        f"coordinator held by {db.coordinator.active and db.coordinator.active.label}: "
                        + "; ".join(repr(t.get_stack(limit=4)) for t in stuck[:3])
                    )
                active = db.coordinator.active
                holder = active._task if active is not None else None
                if (
                    holder in ours and holder not in interrupted
                    and not holder.done() and rng.random() < 0.15
                ):
                    interrupted.add(holder)
                    holder.cancel()
                await asyncio.sleep(0.0003)
            results = await asyncio.gather(*tasks, return_exceptions=True)
            # Let every bus callback finish, then deliver what is owed. A
            # callback still waiting after a minute is a deadlock.
            for _ in range(20):
                pending = {t for t in asyncio.all_tasks() - existing if not t.done()}
                if not pending:
                    break
                _, stuck = await asyncio.wait(pending, timeout=60)
                assert not stuck, f"STRESS_SEED={seed}: {len(stuck)} task(s) never finished: " + (
                    "; ".join(repr(t.get_stack(limit=3)) for t in list(stuck)[:3])
                )
            endpoint.failing = False
            await dispatcher.drain_once()

        unexpected = [r for r in results if isinstance(r, BaseException)
                      and not isinstance(r, _EXPECTED)]
        assert unexpected == [], f"STRESS_SEED={seed}: {unexpected[:3]!r}"
        coordinator_errors = [
            record.getMessage() for record in caplog.records
            if record.exc_info is not None
            and type(record.exc_info[1]).__name__ in (
                "WriteOutsideTransactionError", "TransactionControlError",
                "IntegrityError", "OperationalError",
            )
        ]
        assert coordinator_errors == [], f"STRESS_SEED={seed}: {coordinator_errors[:3]}"
        # The schedule did what it is for: writers committed, and some were
        # cancelled inside their transaction and rolled back.
        assert outcomes.committed > ops // 4, f"STRESS_SEED={seed}: {outcomes}"
        assert outcomes.rolled_back > 0, f"STRESS_SEED={seed}: {outcomes}"

        assert not db.in_transaction and not db.coordinator.locked()
        print(
            f"STRESS_SEED={seed}: {outcomes}, "
            f"{sum(isinstance(r, asyncio.CancelledError) for r in results)} writers cancelled, "
            f"{len(interrupted)} of them inside their transaction"
        )
        cursor = await db.execute("PRAGMA integrity_check")
        assert (await cursor.fetchone())[0] == "ok"
        cursor = await db.execute("PRAGMA foreign_key_check")
        assert await cursor.fetchall() == []

        alerts = set(await _alert_ids(db))
        announced = await _ids_in_events(db, "alert.new", "id")
        assert alerts == announced, (
            f"STRESS_SEED={seed}: alerts without alert.new {sorted(alerts - announced)}, "
            f"alert.new without an alert {sorted(announced - alerts)}"
        )
        incidents = set(await _incident_ids(db))
        assert incidents == await _ids_in_events(db, "incident.new", "incident_id"), (
            f"STRESS_SEED={seed}: incidents and incident.new disagree"
        )
        cursor = await db.execute(
            "SELECT COUNT(*) FROM alert_deliveries WHERE state = 'sending'"
        )
        assert (await cursor.fetchone())[0] == 0
    finally:
        await db.close()
