"""Lifecycle acceptance for the 2.1 Studio Mini deep decoy."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock

import aiosqlite
import pytest

from squirrelops_home_sensor.db.coordinator import connect_database
from squirrelops_home_sensor.db.migrations import apply_migrations
from squirrelops_home_sensor.decoys.deep.orchestrator import (
    DEEP_SECRET_KEY,
    DeepDecoyOrchestrator,
    load_or_create_deployment_secret,
)
from squirrelops_home_sensor.decoys.orchestrator import DBProtocol, DecoyOrchestrator


class _SecretStore:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    async def get(self, key: str) -> str | None:
        return self.values.get(key)

    async def set(self, key: str, value: str) -> None:
        self.values[key] = value


class _IPManager:
    subnet = "192.0.2.0/24"

    def __init__(self, calls: list[str]) -> None:
        self.calls = calls
        self.free = True

    async def allocate_verified(self, count: int) -> list[str]:
        assert count == 1
        self.calls.append("allocate")
        return ["192.0.2.240"]

    async def add_alias(self, address: str) -> bool:
        self.calls.append(f"alias:add:{address}")
        return True

    async def remove_alias(self, address: str) -> bool:
        self.calls.append(f"alias:remove:{address}")
        return True

    async def is_verified_free(self, address: str) -> bool:
        self.calls.append(f"verify:{address}")
        return self.free

    def release_reservation(self, address: str) -> None:
        self.calls.append(f"release:{address}")


class _PortForward:
    def __init__(self, calls: list[str]) -> None:
        self.calls = calls

    async def quarantine_endpoints(self, endpoints: dict[int, str]) -> bool:
        self.calls.append(f"quarantine:{','.join(endpoints.values())}")
        return True

    async def add_forwards(
        self,
        decoy_id: int,
        address: str,
        remaps: dict[int, int],
        *,
        exposed_ports: set[int],
    ) -> bool:
        assert set(remaps) == exposed_ports == {22, 445, 1234, 8765, 11434}
        assert len(set(remaps.values())) == 5
        self.calls.append(f"forwards:add:{address}")
        return True

    async def remove_forwards(self, decoy_id: int) -> bool:
        self.calls.append(f"forwards:remove:{decoy_id}")
        return True


class _MDNS:
    def __init__(self, calls: list[str]) -> None:
        self.calls = calls

    async def register(self, *_args: Any, **_kwargs: Any) -> bool:
        self.calls.append("mdns:register")
        return True

    async def unregister(self, decoy_id: int) -> None:
        self.calls.append(f"mdns:unregister:{decoy_id}")


class _Guest:
    def __init__(self, calls: list[str], **kwargs: Any) -> None:
        self.calls = calls
        self.kwargs = kwargs
        self.is_running = False

    async def start(self) -> dict[int, int]:
        self.calls.append("guest:start")
        self.is_running = True
        return {22: 49022, 445: 49445}

    async def stop(self) -> None:
        self.calls.append("guest:stop")
        self.is_running = False

    def crash(self, returncode: int) -> None:
        self.is_running = False
        self.kwargs["on_exit"](returncode)


class _AI:
    next_port = 51000

    def __init__(self, calls: list[str], **kwargs: Any) -> None:
        self.calls = calls
        self.kwargs = kwargs
        self.surface = kwargs["surface"]
        self.port = 0
        self.on_connection = None
        self.is_running = False

    async def start(self) -> None:
        type(self).next_port += 1
        self.port = type(self).next_port
        self.is_running = True
        self.calls.append(f"ai:start:{self.surface}")

    async def stop(self) -> None:
        self.is_running = False
        self.calls.append(f"ai:stop:{self.surface}")


class _Events:
    def __init__(self) -> None:
        self.items: list[tuple[str, dict[str, Any]]] = []

    async def publish(self, event_type: str, payload: dict[str, Any]) -> None:
        self.items.append((event_type, payload))


async def _orchestrator(
    db: aiosqlite.Connection,
    calls: list[str],
    *,
    guest_factory: Any | None = None,
    ai_factory: Any | None = None,
    grading_exclusion: Any | None = None,
    hardware_sighting: Any | None = None,
) -> tuple[DeepDecoyOrchestrator, _Events]:
    events = _Events()
    ip_manager = _IPManager(calls)
    return (
        DeepDecoyOrchestrator(
            db=db,
            event_bus=events,
            ip_manager=ip_manager,
            port_forward_manager=_PortForward(calls),
            mdns_advertiser=_MDNS(calls),
            backend_bind_address_for=lambda address: address,
            deployment_secret=b"s" * 32,
            runtime_path=Path("/trusted/runtime"),
            guest_bundle=Path("/trusted/bundle"),
            guest_factory=guest_factory or (lambda **kwargs: _Guest(calls, **kwargs)),
            ai_factory=ai_factory or (lambda **kwargs: _AI(calls, **kwargs)),
            grading_exclusion=grading_exclusion,
            hardware_sighting=hardware_sighting,
        ),
        events,
    )


@pytest.mark.asyncio
async def test_deployment_secret_is_stable_and_stored_opaque() -> None:
    store = _SecretStore()

    first = await load_or_create_deployment_secret(store)
    second = await load_or_create_deployment_secret(store)

    assert first == second
    assert len(first) == 32
    assert store.values[DEEP_SECRET_KEY] != first.hex()


@pytest.mark.asyncio
async def test_provision_publishes_one_grouped_host_fail_closed(tmp_path) -> None:
    calls: list[str] = []
    async with connect_database(tmp_path / "deep.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, events = await _orchestrator(db, calls)

        assert await orchestrator.start() is True

        cursor = await db.execute(
            "SELECT port, status, is_primary FROM decoys WHERE decoy_type = 'deep'"
        )
        rows = list(await cursor.fetchall())
        assert {(row["port"], row["status"]) for row in rows} == {
            (22, "active"),
            (445, "active"),
            (1234, "active"),
            (8765, "active"),
            (11434, "active"),
        }
        assert [row["port"] for row in rows if row["is_primary"]] == [445]
        cursor = await db.execute("SELECT COUNT(*) FROM planted_credentials")
        assert (await cursor.fetchone())[0] == 4

        assert calls[:2] == ["allocate", "quarantine:192.0.2.240"]
        assert calls.index("alias:add:192.0.2.240") < calls.index("guest:start")
        assert calls.index("guest:start") < calls.index("forwards:add:192.0.2.240")
        assert calls.index("forwards:add:192.0.2.240") < calls.index("mdns:register")
        assert len([call for call in calls if call == "mdns:register"]) == 5
        status_events = [item for item in events.items if item[0] == "decoy.status_changed"]
        assert len(status_events) == 5


@pytest.mark.asyncio
async def test_repeated_start_does_not_leak_a_second_guest(tmp_path):
    calls = []
    async with connect_database(tmp_path / "idempotent.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _ = await _orchestrator(db, calls)
        assert await orchestrator.start()
        assert await orchestrator.start()
        assert calls.count("guest:start") == 1
        await orchestrator.stop_all()


@pytest.mark.asyncio
@pytest.mark.parametrize("upgrade", [False, True], ids=["restart", "upgrade-migrations"])
@pytest.mark.parametrize("intentionally_stopped", [False, True], ids=["active", "user-stopped"])
async def test_classic_startup_preserves_persisted_deep_host(
    tmp_path, upgrade, intentionally_stopped,
):
    """Exercise daemon startup order against a reopened, fully migrated DB.

    Guest/network boundaries are fakes; both lifecycle managers, credential
    persistence and migrations are real. Never bind native SSH/SMB ports.
    """
    database = tmp_path / "persisted-deep.db"
    calls = []
    async with connect_database(database) as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        first, _ = await _orchestrator(db, calls)
        assert await first.start()
        if intentionally_stopped:
            assert first._active is not None
            assert await first.disable(first._active.primary_id)
        await first.stop_all()
        before = [tuple(row) for row in await (await db.execute("SELECT * FROM decoys ORDER BY id")).fetchall()]
        credentials = [tuple(row) for row in await (await db.execute("SELECT * FROM planted_credentials ORDER BY id")).fetchall()]

    async with connect_database(database) as db:
        db.row_factory = aiosqlite.Row
        if upgrade:
            await apply_migrations(db)
        classic_manager = DecoyOrchestrator(
            # aiosqlite returns awaitable context managers, not native coroutines.
            db=cast(DBProtocol, db), event_bus=AsyncMock(), max_decoys=3,
            bind_address="192.0.2.115",
        )
        # Simulate native port conflicts if the old bug tries to adopt a guest
        # service. No listener is opened, even on the failing version.
        classic_manager.deploy_decoy = AsyncMock(side_effect=OSError("native port occupied"))
        assert await classic_manager.resume_active() == 0
        rows = [tuple(row) for row in await (await db.execute("SELECT * FROM decoys ORDER BY id")).fetchall()]
        assert rows == before
        classic_manager.deploy_decoy.assert_not_awaited()
        second, _ = await _orchestrator(db, calls)
        try:
            assert await second.start() is not intentionally_stopped
            assert calls.count("guest:start") == (1 if intentionally_stopped else 2)
            after_credentials = [tuple(row) for row in await (await db.execute("SELECT * FROM planted_credentials ORDER BY id")).fetchall()]
            assert after_credentials == credentials
        finally:
            await second.stop_all()


@pytest.mark.asyncio
async def test_unallocated_studio_is_explained_and_retried_after_cooldown(tmp_path):
    from unittest.mock import AsyncMock
    calls = []
    async with connect_database(tmp_path / "retry.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _ = await _orchestrator(db, calls)
        allocate = AsyncMock(side_effect=[[], ["192.0.2.240"]])
        orchestrator._ip_manager.allocate_verified = allocate
        assert await orchestrator.start() is False
        assert orchestrator.diagnostics["status"] == "degraded"
        reason = orchestrator.diagnostics["reason"]
        assert isinstance(reason, str)
        assert "verified virtual IP" in reason
        assert await orchestrator.reconcile() is False
        assert allocate.await_count == 1
        orchestrator._next_retry_at = 0
        assert await orchestrator.reconcile() is True
        assert orchestrator.diagnostics["status"] == "active"
        assert orchestrator.diagnostics["reason"] is None
        service_id = (await (await db.execute("SELECT id FROM decoys WHERE port=22")).fetchone())[0]
        assert await orchestrator.disable(service_id)
        orchestrator._next_retry_at = 0
        assert await orchestrator.reconcile() is False
        assert calls.count("guest:start") == 1
        assert orchestrator.diagnostics["status"] == "stopped"


@pytest.mark.asyncio
async def test_degraded_host_can_be_stopped_without_retry_resurrecting_it(tmp_path):
    calls = []
    class RejectedGuest(_Guest):
        async def start(self):
            raise RuntimeError("invalid artifact")
    async with connect_database(tmp_path / "stop-degraded.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _ = await _orchestrator(db, calls, guest_factory=lambda **kw: RejectedGuest(calls, **kw))
        assert await orchestrator.start() is False
        service_id = (await (await db.execute("SELECT id FROM decoys WHERE port=22")).fetchone())[0]
        assert await orchestrator.disable(service_id) is True
        orchestrator._next_retry_at = 0
        assert await orchestrator.reconcile() is False
        assert orchestrator.diagnostics["status"] == "stopped"


@pytest.mark.asyncio
async def test_persisted_degraded_host_is_retried_at_startup(tmp_path) -> None:
    """Only ``stopped`` is operator intent; a saved ``degraded`` host should run."""
    calls: list[str] = []
    async with connect_database(tmp_path / "degraded.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        first, _ = await _orchestrator(db, calls)
        assert await first.start() is True
        await first.stop_all()
        await db.execute("UPDATE decoys SET status = 'degraded' WHERE decoy_type = 'deep'")
        await db.commit()

        second, _ = await _orchestrator(db, calls)
        try:
            assert await second.start() is True
            assert calls.count("guest:start") == 2
            statuses = await (
                await db.execute("SELECT DISTINCT status FROM decoys WHERE decoy_type = 'deep'")
            ).fetchall()
            assert [row[0] for row in statuses] == ["active"]
        finally:
            await second.stop_all()


class _GuestThatFailsOnce(_Guest):
    """First boot works, the second raises, later boots work again."""

    boots = 0

    async def start(self) -> dict[int, int]:
        type(self).boots += 1
        if type(self).boots == 2:
            raise RuntimeError("runtime rejected on restart")
        return await super().start()


@pytest.mark.asyncio
async def test_failed_restart_is_saved_as_degraded_not_as_an_operator_stop(tmp_path) -> None:
    calls: list[str] = []
    _GuestThatFailsOnce.boots = 0
    async with connect_database(tmp_path / "restart-fail.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _ = await _orchestrator(
            db, calls, guest_factory=lambda **kw: _GuestThatFailsOnce(calls, **kw),
        )
        assert await orchestrator.start() is True
        service_id = int((await (
            await db.execute("SELECT id FROM decoys WHERE decoy_type = 'deep' AND port = 22")
        ).fetchone())["id"])

        assert await orchestrator.restart(service_id) is False

        rows = await (await db.execute(
            "SELECT status, failure_count, last_failure_at FROM decoys WHERE decoy_type = 'deep'"
        )).fetchall()
        assert len(rows) == 5
        assert {row["status"] for row in rows} == {"degraded"}
        assert {row["failure_count"] for row in rows} == {1}
        assert all(row["last_failure_at"] for row in rows)
        assert orchestrator.diagnostics["status"] == "degraded"
        reason = orchestrator.diagnostics["reason"]
        assert isinstance(reason, str) and "startup failed" in reason

        # The interrupted restart is retried like any other startup failure.
        orchestrator._next_retry_at = 0
        assert await orchestrator.reconcile() is True
        assert orchestrator.diagnostics["status"] == "active"
        statuses = await (
            await db.execute("SELECT DISTINCT status FROM decoys WHERE decoy_type = 'deep'")
        ).fetchall()
        assert [row[0] for row in statuses] == ["active"]
        await orchestrator.stop_all()


@pytest.mark.asyncio
async def test_ip_conflict_evacuation_is_saved_as_degraded_not_as_an_operator_stop(
    tmp_path,
) -> None:
    calls: list[str] = []
    async with connect_database(tmp_path / "evacuate.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, events = await _orchestrator(db, calls)
        assert await orchestrator.start() is True
        primary_id = int((await (
            await db.execute("SELECT id FROM decoys WHERE decoy_type = 'deep' AND port = 445")
        ).fetchone())["id"])
        calls.clear()
        events.items.clear()

        assert await orchestrator.handle_ip_conflict("192.0.2.240", "aa:bb:cc:dd:ee:ff") is True

        assert orchestrator.is_active is False
        assert calls.index("quarantine:192.0.2.240") < calls.index("alias:remove:192.0.2.240")
        assert f"forwards:remove:{primary_id}" in calls
        rows = await (await db.execute(
            "SELECT status, failure_count, last_failure_at FROM decoys WHERE decoy_type = 'deep'"
        )).fetchall()
        assert len(rows) == 5
        assert {row["status"] for row in rows} == {"degraded"}
        assert {row["failure_count"] for row in rows} == {1}
        assert all(row["last_failure_at"] for row in rows)
        statuses = [payload["status"] for kind, payload in events.items if kind == "decoy.status_changed"]
        assert statuses == ["degraded"] * 5
        assert orchestrator.diagnostics["status"] == "degraded"
        reason = orchestrator.diagnostics["reason"]
        assert isinstance(reason, str)
        assert "192.0.2.240" in reason and "aa:bb:cc:dd:ee:ff" in reason

        # The scan that found the claimant does not republish in the same breath.
        assert await orchestrator.reconcile() is False
        assert "verify:192.0.2.240" not in calls

        # While the claimant holds the address the retry fails closed and stays degraded.
        orchestrator._next_retry_at = 0
        cast(Any, orchestrator._ip_manager).free = False
        assert await orchestrator.reconcile() is False
        assert orchestrator.diagnostics["status"] == "degraded"
        assert "forwards:add:192.0.2.240" not in calls

        # Once the address is verified free again the host comes back on its own.
        orchestrator._next_retry_at = 0
        cast(Any, orchestrator._ip_manager).free = True
        assert await orchestrator.reconcile() is True
        assert orchestrator.diagnostics["status"] == "active"
        statuses = await (
            await db.execute("SELECT DISTINCT status FROM decoys WHERE decoy_type = 'deep'")
        ).fetchall()
        assert [row[0] for row in statuses] == ["active"]
        await orchestrator.stop_all()


@pytest.mark.asyncio
async def test_ip_conflict_on_another_address_leaves_the_host_running(tmp_path) -> None:
    calls: list[str] = []
    async with connect_database(tmp_path / "other-ip.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _ = await _orchestrator(db, calls)
        assert await orchestrator.start() is True
        calls.clear()

        assert await orchestrator.handle_ip_conflict("192.0.2.241", "aa:bb:cc:dd:ee:ff") is False

        assert orchestrator.is_active is True
        assert calls == []
        statuses = await (
            await db.execute("SELECT DISTINCT status FROM decoys WHERE decoy_type = 'deep'")
        ).fetchall()
        assert [row[0] for row in statuses] == ["active"]
        await orchestrator.stop_all()


@pytest.mark.asyncio
async def test_failed_enable_of_a_stopped_host_keeps_it_stopped(tmp_path) -> None:
    """Enable has no prior running intent to restore, so its contract is unchanged."""
    calls: list[str] = []
    _GuestThatFailsOnce.boots = 0
    async with connect_database(tmp_path / "enable-fail.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _ = await _orchestrator(
            db, calls, guest_factory=lambda **kw: _GuestThatFailsOnce(calls, **kw),
        )
        assert await orchestrator.start() is True
        service_id = int((await (
            await db.execute("SELECT id FROM decoys WHERE decoy_type = 'deep' AND port = 22")
        ).fetchone())["id"])
        assert await orchestrator.disable(service_id) is True

        assert await orchestrator.enable(service_id) is False

        statuses = await (
            await db.execute("SELECT DISTINCT status FROM decoys WHERE decoy_type = 'deep'")
        ).fetchall()
        assert [row[0] for row in statuses] == ["stopped"]
        orchestrator._next_retry_at = 0
        assert await orchestrator.reconcile() is False
        assert orchestrator.diagnostics["status"] == "stopped"


@pytest.mark.asyncio
async def test_restart_withdraws_and_reverifies_address_before_republish(tmp_path) -> None:
    calls: list[str] = []
    async with connect_database(tmp_path / "deep.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _events = await _orchestrator(db, calls)
        assert await orchestrator.start() is True
        cursor = await db.execute(
            "SELECT id FROM decoys WHERE decoy_type = 'deep' AND port = 22"
        )
        service_id = int((await cursor.fetchone())["id"])

        calls.clear()
        assert await orchestrator.restart(service_id) is True

        assert calls.index("quarantine:192.0.2.240") < calls.index(
            "alias:remove:192.0.2.240"
        )
        assert calls.index("alias:remove:192.0.2.240") < calls.index(
            "verify:192.0.2.240"
        )
        assert calls.index("verify:192.0.2.240") < calls.index(
            "alias:add:192.0.2.240"
        )
        assert calls.index("alias:add:192.0.2.240") < calls.index("guest:start")


@pytest.mark.asyncio
async def test_callback_from_worker_thread_uses_lifecycle_loop(tmp_path) -> None:
    calls: list[str] = []
    async with connect_database(tmp_path / "deep.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _events = await _orchestrator(db, calls)
        assert await orchestrator.start() is True

        completed = SimpleNamespace(value=False)

        async def mark_completed() -> None:
            completed.value = True

        await asyncio.to_thread(orchestrator._schedule, mark_completed())
        for _ in range(20):
            if completed.value:
                break
            await asyncio.sleep(0.01)

        assert completed.value is True


@pytest.mark.asyncio
async def test_invalid_guest_stays_degraded_and_never_publishes_ports(tmp_path) -> None:
    calls: list[str] = []

    class _RejectedGuest(_Guest):
        async def start(self) -> dict[int, int]:
            self.calls.append("guest:reject")
            raise RuntimeError("guest digest rejected")

    async with connect_database(tmp_path / "deep.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _events = await _orchestrator(
            db,
            calls,
            guest_factory=lambda **kwargs: _RejectedGuest(calls, **kwargs),
        )

        assert await orchestrator.start() is False

        cursor = await db.execute(
            "SELECT id, status FROM decoys WHERE decoy_type = 'deep' ORDER BY id"
        )
        rows = list(await cursor.fetchall())
        assert len(rows) == 5
        assert {row["status"] for row in rows} == {"active"}
        assert all(
            orchestrator.effective_status(row["id"], row["status"]) == "degraded"
            for row in rows
        )
        assert "forwards:add:192.0.2.240" not in calls
        assert "mdns:register" not in calls
        assert "alias:remove:192.0.2.240" in calls
        assert any(call.startswith("forwards:remove:") for call in calls)


@pytest.mark.asyncio
async def test_runtime_crash_quarantines_and_withdraws_the_complete_host(tmp_path) -> None:
    calls: list[str] = []
    guests: list[_Guest] = []

    def guest_factory(**kwargs: Any) -> _Guest:
        guest = _Guest(calls, **kwargs)
        guests.append(guest)
        return guest

    async with connect_database(tmp_path / "deep.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, events = await _orchestrator(
            db,
            calls,
            guest_factory=guest_factory,
        )
        assert await orchestrator.start() is True
        cursor = await db.execute(
            "SELECT id, port, status FROM decoys WHERE decoy_type = 'deep' ORDER BY id"
        )
        rows = list(await cursor.fetchall())
        primary_id = next(row["id"] for row in rows if row["port"] == 445)

        calls.clear()
        guests[0].crash(23)
        for _ in range(50):
            if not orchestrator.is_active:
                break
            await asyncio.sleep(0.01)

        assert orchestrator.is_active is False
        assert calls.index("quarantine:192.0.2.240") < calls.index(
            "alias:remove:192.0.2.240"
        )
        assert "guest:stop" in calls
        assert f"mdns:unregister:{primary_id}" in calls
        assert f"forwards:remove:{primary_id}" in calls
        assert {row["status"] for row in rows} == {"active"}
        assert all(
            orchestrator.effective_status(row["id"], row["status"]) == "degraded"
            for row in rows
        )
        degraded = [
            payload
            for event_type, payload in events.items
            if event_type == "decoy.status_changed" and payload["status"] == "degraded"
        ]
        assert len(degraded) == 5


# ---------------------------------------------------------------------------
# Guest authentication events
# ---------------------------------------------------------------------------


def _auth(**changes):
    from squirrelops_home_sensor.decoys.deep.guest_runtime import GuestAuthenticationTelemetry

    fields = {
        "service": "ssh", "accepted": True, "username": "buildbot", "method": "password",
        "source_ip": "192.0.2.44", "source_port": 51000, "dest_port": 22,
        "attribution": "exact", "timestamp": datetime(2026, 10, 17, 16, 12, 21, tzinfo=UTC),
    }
    fields.update(changes)
    return GuestAuthenticationTelemetry(**fields)


async def _started_with_guest(db, calls):
    guests: list[_Guest] = []

    def factory(**kwargs):
        guest = _Guest(calls, **kwargs)
        guests.append(guest)
        return guest

    orchestrator, events = await _orchestrator(db, calls, guest_factory=factory)
    assert await orchestrator.start()
    return orchestrator, events, guests[0]


async def _settle():
    for _ in range(20):
        await asyncio.sleep(0.01)


async def _planted_password(db) -> str:
    cursor = await db.execute(
        "SELECT credential_value FROM planted_credentials WHERE credential_type = 'password'"
    )
    return (await cursor.fetchone())[0]


@pytest.mark.asyncio
async def test_guest_login_with_the_planted_password_is_a_credential_trip(tmp_path) -> None:
    calls: list[str] = []
    async with connect_database(tmp_path / "auth.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, events, guest = await _started_with_guest(db, calls)
        password = await _planted_password(db)

        guest.kwargs["on_authentication"](_auth())
        await _settle()

        trips = [p for kind, p in events.items if kind == "decoy.trip"]
        creds = [p for kind, p in events.items if kind == "decoy.credential_trip"]
        assert len(trips) == 1 and len(creds) == 1
        assert trips[0]["interaction_type"] == "ssh.auth_accepted"
        assert trips[0]["source_ip"] == "192.0.2.44"
        assert creds[0]["credential_used"] == password
        assert creds[0]["dest_port"] == 22
        assert creds[0]["detection_method"] == "deep_decoy"
        assert creds[0]["attribution"] == "exact"
        # A successful login is credential access, whatever came before it.
        cursor = await db.execute(
            "SELECT stage FROM deception_campaigns WHERE source_ip = '192.0.2.44'"
        )
        assert (await cursor.fetchone())["stage"] >= 2
        await orchestrator.stop_all()


@pytest.mark.asyncio
async def test_failed_guest_login_is_evidence_not_a_credential_trip(tmp_path) -> None:
    calls: list[str] = []
    async with connect_database(tmp_path / "auth.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, events, guest = await _started_with_guest(db, calls)

        guest.kwargs["on_authentication"](_auth(accepted=False, service="smb", dest_port=445, method="NTLMv2"))
        await _settle()

        trips = [p for kind, p in events.items if kind == "decoy.trip"]
        assert [p["interaction_type"] for p in trips] == ["smb.auth_failed"]
        assert trips[0]["credential_used"] is None
        assert not [kind for kind, _ in events.items if kind == "decoy.credential_trip"]
        await orchestrator.stop_all()


@pytest.mark.asyncio
async def test_unresolved_login_still_raises_without_inventing_a_peer(tmp_path) -> None:
    calls: list[str] = []
    async with connect_database(tmp_path / "auth.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, events, guest = await _started_with_guest(db, calls)

        guest.kwargs["on_authentication"](_auth(source_ip=None, source_port=None, attribution="unresolved"))
        await _settle()

        creds = [p for kind, p in events.items if kind == "decoy.credential_trip"]
        assert len(creds) == 1
        assert creds[0]["source_ip"] == "unknown"
        assert creds[0]["attribution"] == "unresolved"
        await orchestrator.stop_all()


@pytest.mark.asyncio
async def test_login_as_an_unplanted_account_is_not_a_credential_trip(tmp_path) -> None:
    calls: list[str] = []
    async with connect_database(tmp_path / "auth.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, events, guest = await _started_with_guest(db, calls)

        guest.kwargs["on_authentication"](_auth(username="root"))
        await _settle()

        assert [p["interaction_type"] for kind, p in events.items if kind == "decoy.trip"] == ["ssh.auth_accepted"]
        assert not [kind for kind, _ in events.items if kind == "decoy.credential_trip"]
        await orchestrator.stop_all()


@pytest.mark.asyncio
async def test_self_test_targets_cover_only_the_synthetic_api_listeners(tmp_path) -> None:
    calls: list[str] = []
    async with connect_database(tmp_path / "targets.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _ = await _orchestrator(db, calls)
        assert await orchestrator.start() is True

        targets = await orchestrator.self_test_targets()

        rows = {
            row["port"]: row
            for row in await (
                await db.execute("SELECT id, port, is_primary FROM decoys WHERE decoy_type = 'deep'")
            ).fetchall()
        }
        primary_id = next(row["id"] for row in rows.values() if row["is_primary"])
        # SSH and SMB logins are phase 2 and need their own deception review.
        assert sorted(t["advertised_port"] for t in targets) == [1234, 8765, 11434]
        for target in targets:
            assert target["decoy_id"] == rows[target["advertised_port"]]["id"]
            assert target["advertised_host"] == "192.0.2.240"
            assert target["connect_host"] == "192.0.2.240"
            assert target["connect_port"] > 0
            assert target["state"] == "ready"
            # Grading leaves probes out; there is no campaign to put back.
            assert "campaign_decoy_id" not in target
        assert primary_id not in {target["decoy_id"] for target in targets}

        async with orchestrator._lifecycle_lock:
            busy = await orchestrator.self_test_targets()
        assert {t["state"] for t in busy} == {"restarting"}
        await orchestrator.stop_all()
        assert await orchestrator.self_test_targets() == []


@pytest.mark.asyncio
async def test_grading_exclusion_reaches_the_shared_campaign_store(tmp_path) -> None:
    """The exclusion __main__ wires in keeps a probe out of the campaign."""
    from squirrelops_home_sensor.decoys.deep.narrative import InteractionEvidence

    calls: list[str] = []
    services: list[_AI] = []
    asked: list[tuple[str, int]] = []

    def ai_factory(**kwargs: Any) -> _AI:
        service = _AI(calls, **kwargs)
        services.append(service)
        return service

    def exclusion(source_ip: str, source_port: int) -> bool:
        asked.append((source_ip, source_port))
        return source_port == 50001

    async with connect_database(tmp_path / "grading.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, _ = await _orchestrator(
            db, calls, ai_factory=ai_factory, grading_exclusion=exclusion
        )
        assert await orchestrator.start() is True
        stores = {id(service.kwargs["campaign_store"]) for service in services}
        assert len(services) == 3 and len(stores) == 1
        store = services[0].kwargs["campaign_store"]
        primary_id = services[0].kwargs["decoy_id"]

        probe = await store.observe(
            decoy_id=primary_id,
            source_ip="192.0.2.10",
            source_port=50001,
            persona_id="studio-mini-v1",
            evidence=InteractionEvidence(method="GET", path="/"),
        )
        assert probe.observation_count == 1, "advanced like any client"
        assert await store.get(primary_id, "192.0.2.10") is None, "but not saved"

        real = await store.observe(
            decoy_id=primary_id,
            source_ip="192.0.2.10",
            source_port=50002,
            persona_id="studio-mini-v1",
            evidence=InteractionEvidence(method="GET", path="/"),
        )
        assert real.observation_count == 1
        saved = await store.get(primary_id, "192.0.2.10")
        assert saved is not None and saved.observation_count == 1
        assert asked == [("192.0.2.10", 50001), ("192.0.2.10", 50002)]
        await orchestrator.stop_all()


# ---------------------------------------------------------------------------
# Attribution
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_deep_trips_keep_the_hardware_seen_when_their_telemetry_arrived(tmp_path) -> None:
    """The address passes to a trusted scanner while a trip waits for the loop.

    Every deep-decoy trip is handled later than its telemetry arrives, and
    a guest's waits on campaign grading first. Each must name the hardware
    a sweep had seen at the address when its telemetry arrived.
    """
    from squirrelops_home_sensor.decoys.deep.guest_runtime import GuestConnectionTelemetry
    from squirrelops_home_sensor.decoys.types.base import DecoyConnectionEvent
    from squirrelops_home_sensor.events.attribution import HardwareSighting

    peer, peer_mac, scanner_mac = "192.0.2.44", "00:00:5e:00:53:44", "00:00:5e:00:53:41"
    arp = {peer: peer_mac}

    def sighting(ip: str, *_at: Any) -> HardwareSighting | None:
        return HardwareSighting(arp[ip], "2026-12-05T12:00:00.000000Z") if ip in arp else None

    calls: list[str] = []
    guests: list[_Guest] = []
    ais: list[_AI] = []

    def guest_factory(**kwargs):
        guest = _Guest(calls, **kwargs)
        guests.append(guest)
        return guest

    def ai_factory(**kwargs):
        ai = _AI(calls, **kwargs)
        ais.append(ai)
        return ai

    async with connect_database(tmp_path / "attribution.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        orchestrator, events = await _orchestrator(
            db, calls, guest_factory=guest_factory, ai_factory=ai_factory,
            hardware_sighting=sighting,
        )
        assert await orchestrator.start()
        [guest] = guests
        ai_port = next(
            port for port in orchestrator._active.service_ids if port not in (22, 445)
        )
        arrived = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)

        guest.kwargs["on_connection"](
            GuestConnectionTelemetry(peer, 51001, 22, "tcp", "ssh.connect", arrived)
        )
        guest.kwargs["on_authentication"](_auth(source_ip=peer, timestamp=arrived))
        assert ais[0].on_connection is not None
        ais[0].on_connection(
            DecoyConnectionEvent(
                source_ip=peer, source_port=51002, dest_port=ai_port, protocol="tcp",
                timestamp=arrived,
            )
        )
        # The next sweep, before any of them is handled, finds the scanner there.
        arp[peer] = scanner_mac
        await _settle()

        trips = [
            payload for kind, payload in events.items
            if kind in ("decoy.trip", "decoy.credential_trip")
        ]
        assert len(trips) == 4
        assert {trip["source_hardware"]["mac"] for trip in trips} == {peer_mac}
        await orchestrator.stop_all()


@pytest.mark.asyncio
@pytest.mark.parametrize("intentionally_stopped", [False, True], ids=["active", "user-stopped"])
async def test_a_studio_saved_on_another_network_is_retired_and_set_up_anew(
    tmp_path, caplog, intentionally_stopped,
) -> None:
    """Fifth release review, High 4, for the Studio Build Mac. Its saved
    address from the previous network can never be quarantined or published
    again (the helper refuses an unowned address outside the current
    subnet), so the host stayed degraded on every launch. It is now retired,
    records kept, and a new one is set up on this network when the host is
    meant to run; an operator stop is kept until the operator enables it."""
    import logging

    calls: list[str] = []
    async with connect_database(tmp_path / "moved.db") as db:
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        first, _ = await _orchestrator(db, calls)
        assert await first.start()
        old_host = first._active
        assert old_host is not None
        if intentionally_stopped:
            assert await first.disable(old_host.primary_id)
        await first.stop_all()

        second, events = await _orchestrator(db, calls)
        moved = cast(_IPManager, second._ip_manager)
        moved.subnet = "198.51.100.0/24"

        async def allocate_on_new_network(count: int) -> list[str]:
            calls.append("allocate")
            return ["198.51.100.240"]

        moved.allocate_verified = allocate_on_new_network  # type: ignore[method-assign]
        calls.clear()
        with caplog.at_level(logging.WARNING):
            if intentionally_stopped:
                assert await second.start() is False
                assert calls == []
                assert await second.enable(old_host.primary_id)
            else:
                assert await second.start()
        try:
            assert second._active is not None
            assert second._active.virtual_ip == "198.51.100.240"
            assert not any("quarantine:192.0.2.240" in call for call in calls)
            assert calls[0] == "alias:remove:192.0.2.240"
            retired = await (
                await db.execute(
                    """SELECT COUNT(*) AS n FROM decoys
                       WHERE host_id = ? AND retirement_reason = 'network_changed'
                         AND retired_at IS NOT NULL""",
                    (old_host.host_id,),
                )
            ).fetchone()
            assert retired["n"] == 5
            host = await (
                await db.execute(
                    "SELECT retirement_reason FROM decoy_hosts WHERE id = ?",
                    (old_host.host_id,),
                )
            ).fetchone()
            assert host["retirement_reason"] == "network_changed"
            assert sorted(
                payload["id"] for kind, payload in events.items
                if kind == "decoy.status_changed" and payload["status"] == "removed"
            ) == sorted(old_host.service_ids.values())
            warnings = [
                r.getMessage() for r in caplog.records
                if r.levelno == logging.WARNING and "192.0.2.240" in r.getMessage()
            ]
            assert len(warnings) == 1 and "outside the current network" in warnings[0]
        finally:
            await second.stop_all()
