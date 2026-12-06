"""Readers outside a write transaction see only committed data.

The fourth release review's first two High findings, reproduced. The sensor
shares one SQLite connection between its writers and, before 2.3.0, its
readers. A reader that ran while another coroutine's write transaction was
open read that transaction's uncommitted rows:

- The alert list, ``/system/status``'s replay cursor, and WebSocket replay
  returned an alert id and an event sequence that then rolled back. SQLite
  reuses a rolled-back allocation (AUTOINCREMENT only prevents reuse of a
  committed one), so the next committed Critical alert got the same id and
  sequence: the app's replay from the cursor skipped it, and Dismiss on the
  id from the list marked it read.
- The decoy trip handler and the honey-name recorder decided the
  trusted-scanner exemption from a device row read before their write
  transaction, so a device update that later rolled back suppressed a real
  trip.

Each fail-first test names the reason it failed at d759416. They use a file
database opened as production opens it (``open_db``) and pause a real
writer between two of its statements, as the review did.
"""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from squirrelops_home_sensor.__main__ import open_db, run_migrations
from squirrelops_home_sensor.alerts.bait_followed import BaitFollowedRecorder
from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
from squirrelops_home_sensor.api.routes_alerts import list_alerts, mark_alert_read
from squirrelops_home_sensor.api.routes_devices import DeviceUpdateRequest, update_device
from squirrelops_home_sensor.api.routes_system import status
from squirrelops_home_sensor.api.ws import _replay_events
from squirrelops_home_sensor.db.coordinator import TransactionObserver, coordinator_for
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from tests.integration.test_shared_connection_writes import Pause, _seed_device, _settle

pytestmark = pytest.mark.asyncio

NOW = "2026-12-05T10:00:00.000000Z"
TRIP_IP = "192.0.2.10"


async def _open(tmp_path: Path) -> tuple[Any, EventBus, Path]:
    path = tmp_path / "squirrelops.db"
    db = await open_db(path)
    await run_migrations(db)
    return db, EventBus(EventLog(db)), path


class RecordingSocket:
    """Stands in for the app's WebSocket: keeps every frame sent."""

    def __init__(self) -> None:
        self.frames: list[dict[str, Any]] = []

    async def send_json(self, frame: dict[str, Any]) -> None:
        self.frames.append(frame)


async def _alert_list(db: Any) -> list[int]:
    page = await list_alerts(
        limit=50, offset=0, severity=None, alert_type=None, unread=None,
        date_from=None, date_to=None, db=db, _auth={},
    )
    return [item.id for item in page.items]


async def _status_cursor(db: Any) -> int:
    response = await status(
        db=db, config={"alert_methods": {}}, mimic_orchestrator=None,
        deep_orchestrator=None, self_test=None, _auth={},
    )
    return response.event_seq


async def _replayed(db: Any, since_seq: int) -> list[dict[str, Any]]:
    socket = RecordingSocket()
    await _replay_events(socket, db, since_seq)  # type: ignore[arg-type]
    return socket.frames


def _trip(handler: DecoyAlertHandler, seq: int, payload: dict[str, Any]) -> Any:
    return handler._on_decoy_event({"seq": seq, "event_type": "decoy.trip", "payload": payload})


# ---------------------------------------------------------------------------
# High 1: uncommitted alert ids and replay cursors
# ---------------------------------------------------------------------------


async def test_the_app_never_reads_an_alert_or_cursor_that_rolls_back(tmp_path) -> None:
    """At d759416 the alert list returned alert 1, ``/system/status``
    returned replay cursor 1 and WebSocket replay sent sequence 1 while the
    recorder that staged them was paused inside its write transaction. The
    recorder was then cancelled and rolled back; SQLite gave the next
    committed Critical alert id 1 and sequence 1 again. Replay from the
    cursor then skipped the Critical alert, and Dismiss on the listed id
    marked it read. Fails there on the first assertion (``[1] == []``)."""
    db, bus, _ = await _open(tmp_path)
    try:
        handler = DecoyAlertHandler(db=db, event_bus=bus)
        payload = {
            "source_ip": "192.0.2.66", "source_port": 40000, "dest_port": 445,
            "credential_used": "admin:hunter2", "timestamp": NOW,
        }
        # The trip's own event is committed first; then the recorder stages
        # the alert row and its ``alert.new`` and pauses inside.
        trip_seq = await bus.publish("decoy.credential_trip", payload)
        pause = Pause(db, lambda sql: sql.startswith("INSERT INTO events"))
        recorder = asyncio.create_task(
            handler._on_decoy_event(
                {"seq": trip_seq, "event_type": "decoy.credential_trip", "payload": payload}
            )
        )
        await asyncio.wait_for(pause.reached.wait(), 5)

        listed = await _alert_list(db)
        cursor = await _status_cursor(db)
        replayed = await _replayed(db, trip_seq)

        recorder.cancel()
        pause.release.set()
        with pytest.raises(asyncio.CancelledError):
            await recorder

        # What the app would have done with what it read.
        from tests.integration.outbox_harness import raise_alert

        critical = await raise_alert(db, bus, severity="critical", title="Credential stolen")
        assert listed == []
        assert cursor == trip_seq
        assert [frame["type"] for frame in replayed] == ["replay_complete"]
        assert replayed[-1]["last_seq"] == trip_seq

        # Replay from the committed cursor now delivers the Critical alert,
        # and an id the app listed earlier can never name it.
        after = await _replayed(db, cursor)
        assert [
            (frame["event_type"], frame["payload"]["id"])
            for frame in after if frame["type"] == "event"
        ] == [("alert.new", critical)]
        assert critical not in listed
    finally:
        await db.close()


async def test_a_dismiss_by_listed_id_never_marks_a_later_critical_read(tmp_path) -> None:
    """The review's end-to-end consequence of the same read. At d759416 the
    list taken while the writer was paused named alert 1, which rolled back;
    Dismiss on 1 then marked the new Critical alert read. Fails there at the
    first assertion (the list is ``[1]``)."""
    db, bus, _ = await _open(tmp_path)
    try:
        from tests.integration.outbox_harness import raise_alert

        pause = Pause(db, lambda sql: sql.startswith("INSERT INTO events"))
        rollback = asyncio.Event()

        async def staged_then_rolled_back() -> None:
            async with bus.transaction(db) as events:
                cursor = await db.execute(
                    """INSERT INTO home_alerts (alert_type, severity, title, detail,
                           source_ip, created_at)
                       VALUES ('decoy.trip', 'medium', 'Staged', '{}', '192.0.2.50', ?)""",
                    (NOW,),
                )
                await events.publish("alert.new", {"id": cursor.lastrowid})
                await rollback.wait()
                raise RuntimeError("writer failed")

        writer = asyncio.create_task(staged_then_rolled_back())
        await asyncio.wait_for(pause.reached.wait(), 5)
        listed = await _alert_list(db)
        pause.release.set()
        rollback.set()
        with pytest.raises(RuntimeError):
            await writer

        critical = await raise_alert(db, bus, severity="critical", title="Credential stolen")
        assert listed == []
        for alert_id in listed:
            await mark_alert_read(alert_id, db=db, event_bus=bus, _auth={})
        cursor = await db.execute("SELECT read_at FROM home_alerts WHERE id = ?", (critical,))
        assert (await cursor.fetchone())[0] is None
    finally:
        await db.close()


async def test_subscribers_hear_an_event_only_after_its_transaction_commits(
    tmp_path,
) -> None:
    """Live fan-out: an event staged in a transaction that rolls back is never
    announced, and one that commits is announced only after the commit."""
    db, bus, path = await _open(tmp_path)
    try:
        heard: list[tuple[int, bool]] = []

        async def subscriber(event: dict[str, Any]) -> None:
            reader = sqlite3.connect(str(path))
            try:
                row = reader.execute(
                    "SELECT 1 FROM events WHERE seq = ?", (event["seq"],)
                ).fetchone()
            finally:
                reader.close()
            heard.append((event["seq"], row is not None))

        bus.subscribe(["*"], subscriber)
        release = asyncio.Event()

        async def writer(fail: bool) -> None:
            async with bus.transaction(db) as events:
                await events.publish("system.test", {"fail": fail})
                await release.wait()
                if fail:
                    raise RuntimeError("rolled back")

        failing = asyncio.create_task(writer(True))
        await _settle()
        assert heard == []
        release.set()
        with pytest.raises(RuntimeError):
            await failing
        await _settle()
        assert heard == []

        await writer(False)
        await _settle()
        assert heard == [(1, True)]
    finally:
        await db.close()


async def test_sqlite_reuses_a_rolled_back_autoincrement_allocation(tmp_path) -> None:
    """Why the app must never see an uncommitted id: AUTOINCREMENT keeps the
    high-water mark in ``sqlite_sequence``, and that update belongs to the
    transaction that allocated the id, so a rollback returns the id to the
    pool. V26 protects ids that were ever committed; nothing protects one
    that was not."""
    db, bus, _ = await _open(tmp_path)
    try:
        allocated: list[int] = []

        class DiscardError(Exception):
            pass

        with pytest.raises(DiscardError):
            async with bus.transaction(db):
                cursor = await db.execute(
                    """INSERT INTO home_alerts (alert_type, severity, title, detail,
                           source_ip, created_at)
                       VALUES ('decoy.trip', 'medium', 'Staged', '{}', '192.0.2.50', ?)""",
                    (NOW,),
                )
                allocated.append(int(cursor.lastrowid or 0))
                raise DiscardError

        from tests.integration.outbox_harness import raise_alert

        assert await raise_alert(db, bus, severity="critical") == allocated[0]
    finally:
        await db.close()


async def test_the_database_runs_in_wal_mode_with_a_separate_reader(tmp_path) -> None:
    db, _, path = await _open(tmp_path)
    try:
        reader = sqlite3.connect(str(path))
        try:
            assert reader.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        finally:
            reader.close()
        assert db.committed_reads == "reader pool"
    finally:
        await db.close()
    # The last connection to close checkpoints and removes the sidecars.
    assert not Path(f"{path}-wal").exists()


# ---------------------------------------------------------------------------
# High 2: an exemption that never commits suppresses a real trip
# ---------------------------------------------------------------------------


async def test_an_uncommitted_scanner_exemption_cannot_suppress_a_trip(tmp_path) -> None:
    """At d759416 the trip handler read ``trusted_scanner`` before it took
    the coordinator, so it saw the device update's uncommitted flag and
    suppressed the alert; the update then rolled back. The database ended
    with an untrusted device, one connection record, and zero alerts. Fails
    there with ``0 == 1``."""
    db, bus, _ = await _open(tmp_path)
    try:
        device_id = await _seed_device(db, ip=TRIP_IP)
        handler = DecoyAlertHandler(db=db, event_bus=bus)
        decoy_id = await _seed_decoy(db)
        payload = {
            "source_ip": TRIP_IP, "source_port": 40001, "dest_port": 22,
            "decoy_id": decoy_id, "timestamp": NOW,
        }
        seq = await bus.publish("decoy.trip", payload)

        pause = Pause(db, lambda sql: sql.startswith("UPDATE devices SET trusted_scanner"))
        update = asyncio.create_task(
            update_device(
                device_id, DeviceUpdateRequest(trusted_scanner=True), db=db, _auth={}
            )
        )
        await asyncio.wait_for(pause.reached.wait(), 5)
        trip = asyncio.create_task(_trip(handler, seq, payload))
        await _settle()
        update.cancel()
        pause.release.set()
        with pytest.raises(asyncio.CancelledError):
            await update
        await asyncio.wait_for(trip, 5)

        assert await _scalar(db, "SELECT trusted_scanner FROM devices WHERE id = ?", device_id) == 0
        assert await _scalar(db, "SELECT COUNT(*) FROM decoy_connections") == 1
        assert await _scalar(db, "SELECT COUNT(*) FROM home_alerts") == 1
    finally:
        await db.close()


async def test_a_revoked_exemption_committed_before_the_alert_write_is_honoured(
    tmp_path,
) -> None:
    """The decision belongs in the transaction that writes the alert. At
    d759416 the handler read the device (trusted), then waited for the
    coordinator; the operator's revocation committed meanwhile, and the
    handler still suppressed the alert from its earlier read. Fails there
    with ``0 == 1``."""
    db, bus, _ = await _open(tmp_path)
    try:
        device_id = await _seed_device(db, ip=TRIP_IP)
        await db.execute("UPDATE devices SET trusted_scanner = 1 WHERE id = ?", (device_id,))
        await db.commit()
        handler = DecoyAlertHandler(db=db, event_bus=bus)
        decoy_id = await _seed_decoy(db)
        payload = {
            "source_ip": TRIP_IP, "source_port": 40002, "dest_port": 22,
            "decoy_id": decoy_id, "timestamp": NOW,
        }
        seq = await bus.publish("decoy.trip", payload)

        class RevokeOnFirstWait(TransactionObserver):
            done = False

            async def waiting(self, label: str) -> None:
                if not self.done:
                    self.done = True
                    await update_device(
                        device_id, DeviceUpdateRequest(trusted_scanner=False),
                        db=db, _auth={},
                    )

        coordinator_for(db).observers.append(RevokeOnFirstWait())
        await _trip(handler, seq, payload)
        assert await _scalar(db, "SELECT COUNT(*) FROM home_alerts") == 1
    finally:
        await db.close()


async def test_an_uncommitted_exemption_cannot_suppress_a_honey_name_alert(
    tmp_path,
) -> None:
    """The honey-name recorder read the device before its transaction and
    used the saved flag inside it. At d759416 a lookup recorded while the
    device update was paused raised no alert although the exemption rolled
    back. Fails there with ``0 == 1``."""
    db, bus, _ = await _open(tmp_path)
    try:
        device_id = await _seed_device(db, ip=TRIP_IP)
        decoy_id = await _seed_decoy(db)
        cursor = await db.execute(
            """INSERT INTO planted_credentials (credential_type, credential_value,
               planted_location, decoy_id, created_at)
               VALUES ('env_file', 'example-only', '.env', ?, ?)""",
            (decoy_id, NOW),
        )
        credential_id = int(cursor.lastrowid or 0)
        await db.commit()
        lookup = {
            "source_ip": TRIP_IP, "honey_name": "db-example-01",
            "credential_id": credential_id, "timestamp": NOW,
        }
        seq = await bus.publish("decoy.bait_followed", lookup)
        recorder = BaitFollowedRecorder(db=db, event_bus=bus)

        pause = Pause(db, lambda sql: sql.startswith("UPDATE devices SET trusted_scanner"))
        update = asyncio.create_task(
            update_device(
                device_id, DeviceUpdateRequest(trusted_scanner=True), db=db, _auth={}
            )
        )
        await asyncio.wait_for(pause.reached.wait(), 5)
        record = asyncio.create_task(recorder.record(lookup, source_event_seq=seq))
        await _settle()
        update.cancel()
        pause.release.set()
        with pytest.raises(asyncio.CancelledError):
            await update
        await asyncio.wait_for(record, 5)

        assert await _scalar(db, "SELECT COUNT(*) FROM canary_observations") == 1
        assert await _scalar(db, "SELECT COUNT(*) FROM home_alerts") == 1
    finally:
        await db.close()


async def _seed_decoy(db: Any) -> int:
    cursor = await db.execute(
        """INSERT INTO decoys (name, decoy_type, bind_address, port, status, config,
           created_at, updated_at)
           VALUES ('Dev Server', 'dev_server', '192.0.2.200', 3000, 'active', '{}', ?, ?)""",
        (NOW, NOW),
    )
    await db.commit()
    return int(cursor.lastrowid or 0)


async def _scalar(db: Any, sql: str, *args: Any) -> Any:
    cursor = await db.execute(sql, args)
    row = await cursor.fetchone()
    return row[0]


# ---------------------------------------------------------------------------
# WAL files: backups and replay
# ---------------------------------------------------------------------------


async def test_a_clear_history_backup_is_one_standalone_file(tmp_path) -> None:
    """A backup of a WAL database keeps WAL mode. The recovery copy is
    switched to rollback journal mode, so restoring it never needs a
    ``-wal`` file beside it."""
    from squirrelops_home_sensor.alerts.history import clear_alert_history
    from tests.integration.outbox_harness import raise_alert

    db, bus, _ = await _open(tmp_path)
    try:
        await raise_alert(db, bus, severity="critical")
        result = await clear_alert_history(db, backup_dir=tmp_path / "backups", event_bus=bus)
    finally:
        await db.close()
    backup = tmp_path / "backups" / result.backup_file
    assert sorted(path.name for path in backup.parent.iterdir()) == [backup.name]
    copy = sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)
    try:
        assert copy.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        assert copy.execute("SELECT COUNT(*) FROM home_alerts").fetchone()[0] == 1
    finally:
        copy.close()


async def test_replay_pages_through_committed_events_up_to_where_it_began(
    tmp_path, monkeypatch
) -> None:
    """Replay reads the log in pages, each a committed read, and stops at the
    highest sequence committed when it began: a later event reaches the
    client live, not twice."""
    from squirrelops_home_sensor.api import ws as ws_module

    monkeypatch.setattr(ws_module, "_REPLAY_BATCH_SIZE", 2)
    db, bus, _ = await _open(tmp_path)
    try:
        for index in range(5):
            await bus.publish("system.test", {"index": index})

        class LateWriterSocket(RecordingSocket):
            async def send_json(self, frame: dict[str, Any]) -> None:
                await super().send_json(frame)
                if frame.get("seq") == 1:
                    await bus.publish("system.test", {"index": "late"})

        socket = LateWriterSocket()
        await _replay_events(socket, db, 0)  # type: ignore[arg-type]
        assert [frame.get("seq") for frame in socket.frames] == [1, 2, 3, 4, 5, None]
        assert socket.frames[-1] == {"type": "replay_complete", "last_seq": 5}
        assert [frame["type"] for frame in await _replayed(db, 5)] == ["event", "replay_complete"]
    finally:
        await db.close()


async def test_a_cancelled_clear_history_never_closes_the_backup_under_the_copy(
    tmp_path, monkeypatch
) -> None:
    """Found by the write stress test with fresh seeds (a segfault in
    ``sqlite3_backup_step`` and ``sqlite3_backup_finish``, also seen before
    WAL). Clear History copies the database on the shared connection's
    thread. A cancellation of the clear arrived on the event loop while the
    copy ran, and the loop closed the backup's target connection under it.
    Fails at the parent commit: the target is closed while the copy is still
    running."""
    import threading
    import time

    from squirrelops_home_sensor.alerts import history

    db, bus, _ = await _open(tmp_path)
    started = threading.Event()
    finished = threading.Event()
    closed_during_copy: list[bool] = []
    real_connect = sqlite3.connect

    class Target(sqlite3.Connection):
        def close(self) -> None:
            closed_during_copy.append(started.is_set() and not finished.is_set())
            super().close()

    def connect(*args: Any, **kwargs: Any) -> sqlite3.Connection:
        return real_connect(*args, factory=Target, **kwargs)

    def slow_copy(target: sqlite3.Connection) -> None:
        started.set()
        try:
            time.sleep(0.3)
            db._conn.backup(target)
        finally:
            finished.set()

    async def backup(target: sqlite3.Connection, **_: Any) -> None:
        await db._execute(slow_copy, target)

    monkeypatch.setattr(history.sqlite3, "connect", connect)
    monkeypatch.setattr(db, "backup", backup)
    try:
        clear = asyncio.create_task(
            history.clear_alert_history(db, backup_dir=tmp_path / "backups", event_bus=bus)
        )
        assert await asyncio.to_thread(started.wait, 5)
        clear.cancel()
        with pytest.raises(asyncio.CancelledError):
            await clear
        assert closed_during_copy and not any(closed_during_copy)
        assert not list((tmp_path / "backups").iterdir())
    finally:
        monkeypatch.undo()
        await db.close()
