"""The third release review's shared-connection failures, reproduced.

The sensor shares one SQLite connection between every writer. Before the
write coordinator, SQLite's transaction belonged to that connection, not to
the coroutine that began it: any coroutine's commit committed everyone's
pending writes, any rollback discarded them, and a cancellation between two
statements left half a write for the next committer. Each test here pauses
a real production writer between two of its statements (through a hook on
the connection that blocks right after one SQL statement runs) and lets
another real writer run, as the review did.

Each test failed on 353934b for the reason in its docstring. They use only
production entry points that exist both there and now (``open_db`` and
``run_migrations`` on a file database, the recorders, the routes, the
dispatcher, Clear History), so they run unchanged against either.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from squirrelops_home_sensor.__main__ import open_db, run_migrations
from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
from squirrelops_home_sensor.alerts.device_handler import DeviceAlertHandler
from squirrelops_home_sensor.alerts.name_poisoning import NamePoisoningAlertRecorder
from squirrelops_home_sensor.api.routes_alerts import (
    ClearAlertHistoryRequest,
    delete_alert_history,
)
from squirrelops_home_sensor.api.routes_devices import (
    DeviceUpdateRequest,
    update_device,
    verify_device,
)
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from squirrelops_home_sensor.security.name_probe import PoisoningFinding
from tests.integration.outbox_harness import Clock, Endpoint, make_dispatcher, raise_alert


class Pause:
    """Block the next statement matching ``match`` right after it runs."""

    def __init__(self, db: Any, match: Callable[[str], bool]) -> None:
        self.reached = asyncio.Event()
        self.release = asyncio.Event()
        self._match = match
        self._armed = True
        original = db._execute

        async def hooked(fn: Any, *args: Any, **kwargs: Any) -> Any:
            result = await original(fn, *args, **kwargs)
            sql = args[0] if args and isinstance(args[0], str) else ""
            if self._armed and self._match(" ".join(sql.split())):
                self._armed = False
                self.reached.set()
                await self.release.wait()
            return result

        db._execute = hooked


async def _open(tmp_path: Path) -> tuple[Any, EventBus, Path]:
    path = tmp_path / "squirrelops.db"
    db = await open_db(path)
    await run_migrations(db)
    return db, EventBus(EventLog(db)), path


def _committed(path: Path, sql: str, *args: Any) -> list[tuple[Any, ...]]:
    """What another connection sees: only committed state."""
    reader = sqlite3.connect(str(path), timeout=10)
    try:
        return [tuple(row) for row in reader.execute(sql, args).fetchall()]
    finally:
        reader.close()


async def _seed_device(db: Any, ip: str = "192.0.2.10", mac: str = "00:00:5e:00:53:10") -> int:
    cursor = await db.execute(
        """INSERT INTO devices (ip_address, mac_address, hostname, device_type,
               first_seen, last_seen)
           VALUES (?, ?, 'test-host-a', 'unknown', '2026-12-01T00:00:00Z',
                   '2026-12-01T00:00:00Z')""",
        (ip, mac),
    )
    device_id = int(cursor.lastrowid or 0)
    await db.execute(
        "INSERT INTO device_trust (device_id, status, updated_at) "
        "VALUES (?, 'unknown', '2026-12-01T00:00:00Z')",
        (device_id,),
    )
    await db.commit()
    return device_id


async def _settle() -> None:
    for _ in range(50):
        await asyncio.sleep(0)


# ---------------------------------------------------------------------------
# Finding 2: an unrelated commit splits a recorder's write
# ---------------------------------------------------------------------------


async def test_an_unrelated_api_write_cannot_commit_half_a_credential_trip(tmp_path) -> None:
    """On 353934b the credential-trip recorder inserted its Critical row,
    then, before it wrote the ``alert.new`` event, an unrelated API write
    (``PUT /devices/{id}``) committed the shared connection, row included.
    Cancelling the recorder then rolled back nothing: the Critical row
    survived with no event, so outbound delivery, which reads the event log,
    never heard of it. (At 353934b ``PUT /alerts/{id}/read`` itself waits for
    the bus lock, so the review's ``mark_alert_read`` no longer reaches this;
    any API write outside the lock did.) Fails there with one alert and no
    event; now the API write waits for the recorder's transaction, and the
    cancellation removes the row."""
    db, bus, path = await _open(tmp_path)
    try:
        device_id = await _seed_device(db)
        handler = DecoyAlertHandler(db=db, event_bus=bus)
        payload = {
            "source_ip": "192.0.2.66", "source_port": 40000, "dest_port": 445,
            "credential_used": "admin:hunter2", "request_path": "/passwords.txt",
            "timestamp": "2026-12-05T10:00:00Z", "detection_method": "decoy_http",
        }
        seq = await bus.publish("decoy.credential_trip", payload)
        pause = Pause(db, lambda sql: sql.startswith("INSERT INTO home_alerts"))
        recorder = asyncio.create_task(
            handler._on_decoy_event(
                {"seq": seq, "event_type": "decoy.credential_trip", "payload": payload}
            )
        )
        await asyncio.wait_for(pause.reached.wait(), 5)

        api = asyncio.create_task(
            update_device(
                device_id, DeviceUpdateRequest(custom_name="Office printer"), db=db, _auth={}
            )
        )
        await _settle()
        await asyncio.sleep(0.05)
        recorder.cancel()
        pause.release.set()
        await asyncio.gather(recorder, return_exceptions=True)
        await asyncio.wait_for(api, 5)

        alerts = _committed(path, "SELECT id FROM home_alerts WHERE severity = 'critical'")
        events = _committed(path, "SELECT seq FROM events WHERE event_type = 'alert.new'")
        assert len(alerts) == len(events), (
            f"{len(alerts)} Critical alert row(s) committed with {len(events)} alert.new event(s)"
        )
        assert _committed(path, "SELECT custom_name FROM devices WHERE id = ?", device_id) == [
            ("Office printer",)
        ]
    finally:
        await db.close()


async def test_an_empty_event_transaction_does_not_commit_another_writers_update(
    tmp_path,
) -> None:
    """On 353934b ``EventBus.transaction`` committed the shared connection on
    exit, so an empty one committed the update ``POST /devices/{id}/verify``
    had made and not yet committed itself. Fails there with the update
    visible to another connection while its writer is still paused; now the
    empty transaction waits for the writer's own commit."""
    db, bus, path = await _open(tmp_path)
    try:
        device_id = await _seed_device(db)
        pause = Pause(db, lambda sql: sql.startswith("UPDATE device_trust SET updated_at"))
        writer = asyncio.create_task(verify_device(device_id, db=db, _auth={}))
        await asyncio.wait_for(pause.reached.wait(), 5)

        async def empty() -> None:
            async with bus.transaction(db):
                pass

        other = asyncio.create_task(empty())
        await _settle()
        await asyncio.sleep(0.05)
        seen = _committed(path, "SELECT updated_at FROM device_trust WHERE device_id = ?", device_id)
        pause.release.set()
        await asyncio.wait_for(asyncio.gather(writer, other), 5)
        assert seen == [("2026-12-01T00:00:00Z",)], (
            "another writer's uncommitted update was committed by an empty transaction"
        )
    finally:
        await db.close()


async def test_a_failing_event_transaction_does_not_roll_back_another_writers_update(
    tmp_path,
) -> None:
    """On 353934b a failing ``EventBus.transaction`` rolled back the shared
    connection, discarding the update ``POST /devices/{id}/verify`` had made;
    the route's own commit then committed nothing and it still reported
    success. Fails there with the stored ``updated_at`` unchanged; now the
    failing transaction rolls back only itself."""
    db, bus, path = await _open(tmp_path)
    try:
        device_id = await _seed_device(db)
        pause = Pause(db, lambda sql: sql.startswith("UPDATE device_trust SET updated_at"))
        writer = asyncio.create_task(verify_device(device_id, db=db, _auth={}))
        await asyncio.wait_for(pause.reached.wait(), 5)

        async def failing() -> None:
            async with bus.transaction(db):
                raise RuntimeError("a producer's own failure")

        other = asyncio.create_task(failing())
        await _settle()
        await asyncio.sleep(0.05)
        pause.release.set()
        response = await asyncio.wait_for(writer, 5)
        with pytest.raises(RuntimeError):
            await asyncio.wait_for(other, 5)
        assert _committed(
            path, "SELECT updated_at FROM device_trust WHERE device_id = ?", device_id
        ) == [(response.trust_updated_at,)]
    finally:
        await db.close()


async def test_an_api_write_cannot_commit_an_acknowledgment_without_its_summary(
    tmp_path,
) -> None:
    """On 353934b the dispatcher acknowledged a delivery, then, before it
    recorded what the receiver now holds (``alert_delivery_notified``), an
    API write committed the shared connection. Interrupted there, the row was
    stored as delivered with no receiver summary, and the outbox later judged
    the receiver's state from the previous summary. Fails there with a
    delivered row and no summary; now the acknowledgment and the summary
    commit together or not at all."""
    db, bus, path = await _open(tmp_path)
    try:
        device_id = await _seed_device(db)
        endpoint = Endpoint()
        dispatcher = make_dispatcher(db, bus, Clock(), [("webhook", endpoint)])
        await raise_alert(db, bus, severity="high", title="Decoy tripped")
        pause = Pause(
            db,
            lambda sql: sql.startswith("UPDATE alert_deliveries SET state = 'delivered'"),
        )
        drain = asyncio.create_task(dispatcher.drain_once())
        await asyncio.wait_for(pause.reached.wait(), 5)
        assert len(endpoint.sent) == 1

        api = asyncio.create_task(
            update_device(device_id, DeviceUpdateRequest(notes="rack 2"), db=db, _auth={})
        )
        await _settle()
        await asyncio.sleep(0.05)
        drain.cancel()  # The process stops here.
        pause.release.set()
        await asyncio.gather(drain, return_exceptions=True)
        await asyncio.wait_for(api, 5)

        delivered = _committed(
            path, "SELECT alert_id, method FROM alert_deliveries WHERE state = 'delivered'"
        )
        notified = _committed(path, "SELECT alert_id, method FROM alert_delivery_notified")
        assert delivered == notified, (
            f"delivered rows {delivered} committed with receiver summaries {notified}"
        )
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# Finding 3: a recorder that read an alert before Clear History
# ---------------------------------------------------------------------------


async def test_a_device_recorder_paused_across_clear_history_does_not_touch_a_new_alert(
    tmp_path,
) -> None:
    """On 353934b the device recorder read the dismissed verification alert,
    then paused. Clear History deleted it, a new Critical alert took its id,
    and the recorder resumed and updated that new row by id, announcing it
    as a Medium ``device.verification_needed``. Fails there with the Critical
    alert carrying device-verification detail and an ``alert.updated`` for
    its id; now the recorder's read and write are one transaction (Clear
    History waits for it) and ids are never reused."""
    db, bus, path = await _open(tmp_path)
    try:
        device_id = await _seed_device(db)
        handler = DeviceAlertHandler(db=db, event_bus=bus)
        payload = {
            "id": device_id, "ip_address": "192.0.2.10", "mac_address": "00:00:5e:00:53:10",
            "hostname": "test-host-a", "trust_status": "unknown",
        }
        seq = await bus.publish("device.verification_needed", payload)
        await handler._on_device_event(
            {"seq": seq, "event_type": "device.verification_needed", "payload": payload}
        )
        old = _committed(path, "SELECT id FROM home_alerts")
        assert len(old) == 1
        old_id = old[0][0]
        await db.execute("UPDATE home_alerts SET read_at = '2026-12-05T09:00:00Z'")
        await db.commit()

        seq = await bus.publish("device.verification_needed", payload)
        pause = Pause(db, lambda sql: sql.startswith("SELECT * FROM home_alerts WHERE issue_key"))
        recorder = asyncio.create_task(
            handler._on_device_event(
                {"seq": seq, "event_type": "device.verification_needed", "payload": payload}
            )
        )
        await asyncio.wait_for(pause.reached.wait(), 5)

        # Clear History as the app asks for it: ``DELETE /alerts``.
        clear = asyncio.create_task(
            delete_alert_history(
                ClearAlertHistoryRequest(confirmation="DELETE ALL ALERTS"),
                db=db,
                config={"sensor": {"data_dir": str(tmp_path)}},
                event_bus=bus,
                _auth={},
            )
        )
        await _settle()
        await asyncio.sleep(0.05)

        async def credential_trip() -> int:
            async with bus.transaction(db) as events:
                cursor = await events.db.execute(
                    """INSERT INTO home_alerts (alert_type, severity, title, detail,
                           source_ip, created_at)
                       VALUES ('decoy.credential_trip', 'critical', 'Credential stolen',
                               '{"credential_used": "admin:hunter2"}', '192.0.2.66',
                               '2026-12-05T10:00:00Z')"""
                )
                alert_id = int(cursor.lastrowid or 0)
                await events.publish(
                    "alert.new",
                    {"id": alert_id, "alert_type": "decoy.credential_trip",
                     "severity": "critical", "title": "Credential stolen",
                     "source_ip": "192.0.2.66"},
                )
                return alert_id

        trip = asyncio.create_task(credential_trip())
        await _settle()
        await asyncio.sleep(0.05)
        pause.release.set()
        await asyncio.wait_for(asyncio.gather(recorder, clear), 10)
        new_id = await asyncio.wait_for(trip, 10)

        row = _committed(path, "SELECT severity, detail FROM home_alerts WHERE id = ?", new_id)
        updates = _committed(
            path,
            "SELECT seq FROM events WHERE event_type = 'alert.updated' "
            "AND json_extract(payload, '$.id') = ? AND seq > ?",
            new_id, seq,
        )
        assert row and row[0][0] == "critical"
        assert "trust_status" not in json.loads(row[0][1]), (
            "the Critical alert took the device recorder's verification detail"
        )
        assert updates == [], "the new alert was announced as a device verification"
        assert new_id != old_id, "the cleared alert's id was given to a new alert"
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# Finding 9: the isolated writer and a shared-connection writer
# ---------------------------------------------------------------------------


async def test_the_name_poisoning_recorder_is_not_stalled_by_a_shared_connection_write(
    tmp_path,
) -> None:
    """On 353934b the name-poisoning recorder took the bus's ordering lock,
    then waited on its own connection for SQLite's write lock. A request
    cancelled mid-write (``POST /devices/{id}/verify``, cancelled after its
    UPDATE) left that write pending on the shared connection, and the next
    shared-connection writer, a recorder in ``EventBus.transaction``, needed
    the ordering lock to commit it: each waited for the other until SQLite's
    busy timeout, and the round failed with ``database is locked`` after about
    five seconds, its evidence unconsumed. Fails there with that error; now
    the cancelled write is rolled back, every writer takes the coordinator
    first, and the recorder finishes at once."""
    db, bus, path = await _open(tmp_path)
    try:
        device_id = await _seed_device(db)
        pause = Pause(db, lambda sql: sql.startswith("UPDATE device_trust SET updated_at"))
        cancelled = asyncio.create_task(verify_device(device_id, db=db, _auth={}))
        await asyncio.wait_for(pause.reached.wait(), 5)
        cancelled.cancel()
        pause.release.set()
        await asyncio.gather(cancelled, return_exceptions=True)

        consumed: list[bool] = []

        async def consume(connection: Any) -> None:
            await connection.execute(
                "UPDATE devices SET notes = 'evidence consumed' WHERE id = ?", (device_id,)
            )
            consumed.append(True)

        recorder = NamePoisoningAlertRecorder(db=db, event_bus=bus)
        finding = PoisoningFinding(
            source_ip="192.0.2.77", source_mac="00:00:5e:00:53:77",
            protocols={"llmnr"}, addresses={"192.0.2.77"},
            first_answered_at="2026-12-05T10:00:00Z", confirmed_at="2026-12-05T10:00:01Z",
            round_id="round-1",
        )
        started = time.monotonic()
        poisoning = asyncio.create_task(recorder.record(finding, consume=consume))
        # Let the recorder reach its write before the next producer starts.
        await asyncio.sleep(0.2)

        async def producer() -> None:
            async with bus.transaction(db) as events:
                await events.publish("device.updated", {"id": device_id})

        other = asyncio.create_task(producer())
        results = await asyncio.wait_for(
            asyncio.gather(poisoning, other, return_exceptions=True), 15
        )
        elapsed = time.monotonic() - started
        assert [r for r in results if isinstance(r, BaseException)] == []
        assert consumed == [True]
        assert elapsed < 2.0, f"the recorder waited {elapsed:.1f}s for a lock"
        assert len(_committed(path, "SELECT id FROM home_alerts")) == 1
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# Stale writers: work that read an alert before Clear History
# ---------------------------------------------------------------------------
#
# Ids are never reused (migration V26), so an update by id from before a
# clear matches no row. Each writer treats that as "gone": it changes
# nothing, announces nothing, and raises nothing.


async def _clear(db: Any, bus: EventBus, tmp_path: Path) -> None:
    await delete_alert_history(
        ClearAlertHistoryRequest(confirmation="DELETE ALL ALERTS"),
        db=db,
        config={"sensor": {"data_dir": str(tmp_path)}},
        event_bus=bus,
        _auth={},
    )


async def test_a_device_reactivation_read_before_clear_history_finds_its_alert_gone(
    tmp_path,
) -> None:
    db, bus, path = await _open(tmp_path)
    try:
        device_id = await _seed_device(db)
        handler = DeviceAlertHandler(db=db, event_bus=bus)
        payload = {
            "id": device_id, "ip_address": "192.0.2.10", "mac_address": "00:00:5e:00:53:10",
            "hostname": "test-host-a", "trust_status": "unknown",
        }
        seq = await bus.publish("device.verification_needed", payload)
        await handler._on_device_event(
            {"seq": seq, "event_type": "device.verification_needed", "payload": payload}
        )
        cursor = await db.execute("SELECT * FROM home_alerts")
        stale = await cursor.fetchone()
        assert stale is not None

        await _clear(db, bus, tmp_path)
        events_before = _committed(path, "SELECT COUNT(*) FROM events")

        # The row it read is gone; the update finds nothing.
        await handler._reactivate(stale, detail={"trust_status": "unknown"})

        assert _committed(path, "SELECT COUNT(*) FROM home_alerts") == [(0,)]
        assert _committed(path, "SELECT COUNT(*) FROM events") == events_before
    finally:
        await db.close()


async def test_a_decoy_trip_from_before_clear_history_neither_folds_nor_raises(
    tmp_path,
) -> None:
    db, bus, path = await _open(tmp_path)
    try:
        handler = DecoyAlertHandler(db=db, event_bus=bus)
        payload = {
            "source_ip": "192.0.2.66", "dest_port": 8080, "protocol": "tcp",
            "timestamp": "2026-12-05T10:00:00Z",
        }

        async def trip(seq: int) -> None:
            await handler._on_decoy_event(
                {"seq": seq, "event_type": "decoy.trip", "payload": payload}
            )

        await trip(await bus.publish("decoy.trip", payload))
        (old_id,) = _committed(path, "SELECT id FROM home_alerts")[0]
        # A second trip from the same source, raised before the clear and
        # handled after it: the open alert it would fold into is gone.
        late = await bus.publish("decoy.trip", payload)
        await _clear(db, bus, tmp_path)
        events_before = _committed(path, "SELECT COUNT(*) FROM events")
        await trip(late)
        assert _committed(path, "SELECT COUNT(*) FROM home_alerts") == [(0,)]
        assert _committed(path, "SELECT COUNT(*) FROM events") == events_before

        # A trip after the clear starts a new alert, with a new id.
        await trip(await bus.publish("decoy.trip", payload))
        rows = _committed(path, "SELECT id FROM home_alerts")
        assert len(rows) == 1 and rows[0][0] != old_id
    finally:
        await db.close()


async def test_a_claim_from_before_clear_history_releases_nothing(tmp_path) -> None:
    from squirrelops_home_sensor.alerts.outbox import DeliveryOutbox
    from squirrelops_home_sensor.db.coordinator import transaction

    db, bus, path = await _open(tmp_path)
    try:
        # Subscribed, it queues each alert for the webhook.
        make_dispatcher(db, bus, Clock(), [("webhook", Endpoint())])
        await raise_alert(db, bus, severity="critical", title="Write activity")
        outbox = DeliveryOutbox(db)
        async with transaction(db):
            row = await outbox.get(1)
            assert row is not None
            assert await outbox.claim(row, event_type="alert.new", now="2026-12-05T10:00:00Z")
            claimed = await outbox.get(row.id)
        assert claimed is not None and claimed.state == "sending"

        await _clear(db, bus, tmp_path)
        new_id = await raise_alert(db, bus, severity="critical", title="Credential used")
        assert new_id != claimed.alert_id
        pending = _committed(path, "SELECT * FROM alert_deliveries")
        assert len(pending) == 1

        async with transaction(db):
            assert not await outbox.release(
                claimed, now="2026-12-05T10:01:00Z", error="TimeoutError", attempted=True
            )
            assert not await outbox.acknowledge(claimed, now="2026-12-05T10:01:00Z")
        assert _committed(path, "SELECT * FROM alert_deliveries") == pending
    finally:
        await db.close()
