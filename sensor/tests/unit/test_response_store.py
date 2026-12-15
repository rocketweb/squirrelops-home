"""Sensor-private response storage on a migrated, coordinated database."""

import pytest_asyncio

from squirrelops_home_sensor.db.coordinator import connect_database, transaction
from squirrelops_home_sensor.db.migrations import apply_migrations
from squirrelops_home_sensor.scouts import captures as cap

HOST = cap.Target(1, "192.0.2.1", 80)
OTHER = cap.Target(2, "192.0.2.2", 80)


@pytest_asyncio.fixture
async def storage(tmp_path):
    async with connect_database(tmp_path / "capture.db") as db:
        await apply_migrations(db)
        async with transaction(db):
            for target in [HOST, OTHER]:
                await db.execute(
                    "INSERT INTO devices(id,ip_address,first_seen,last_seen) VALUES (?,?,'t','t')",
                    (target.device_id, target.ip),
                )
        yield db


async def test_failed_refresh_retains_bytes_and_marks_failure(storage):
    old = b"\x00\xffunchanged\n"
    assert await cap.record_sample(storage, HOST, cap.ROOT, old)
    assert await cap.record_sample(storage, HOST, cap.ROOT, b"next", sample=2)
    assert not await cap.record_sample(storage, HOST, cap.ROOT, None)
    assert not await cap.record_sample(storage, HOST, cap.ROOT, b"x" * (cap.MAX_RESOURCE_BYTES + 1))
    assert await cap.samples_for(storage, HOST) == {cap.ROOT: {1: old, 2: b"next"}}
    row = (
        await storage.execute_fetchall(
            "SELECT ok,attempted_at,captured_at FROM service_captures WHERE sample=1"
        )
    )[0]
    assert not row[0] and row[1] >= row[2]
    async with transaction(storage):
        await storage.execute("UPDATE service_captures SET response_bytes=x'00' WHERE sample=2")
    assert await cap.samples_for(storage, HOST) == {cap.ROOT: {1: old}}


async def test_capacity_checks_charge_replacements_and_sample_pairs(storage, monkeypatch):
    monkeypatch.setattr(cap, "MAX_RESOURCE_BYTES", 8)
    monkeypatch.setattr(cap, "MAX_HOST_BYTES", 10)
    monkeypatch.setattr(cap, "MAX_INSTALL_BYTES", 12)
    monkeypatch.setattr(cap, "MAX_HOST_RESOURCES", 2)
    assert await cap.record_sample(storage, HOST, cap.ROOT, b"abcdefgh")
    assert await cap.record_sample(storage, HOST, cap.ROOT, b"ab", sample=2)
    assert not await cap.record_sample(storage, HOST, cap.ICON, b"X")
    assert await cap.record_sample(storage, HOST, cap.ROOT, b"abc")
    assert await cap.record_sample(storage, HOST, cap.ICON, b"x")
    assert not await cap.record_sample(storage, HOST, cap.NOT_FOUND, b"x")
    assert not await cap.record_sample(storage, OTHER, cap.ROOT, b"1234567")
    assert await cap.record_sample(storage, OTHER, cap.ROOT, b"123456")


async def test_changed_source_and_deletion_invalidate_bytes(storage):
    assert await cap.record_sample(storage, HOST, cap.ROOT, b"old")
    async with transaction(storage):
        await storage.execute("UPDATE devices SET ip_address='192.0.2.9' WHERE id=1")
    assert not await cap.samples_for(storage, HOST)
    assert not await cap.record_sample(storage, HOST, cap.ROOT, b"late")
    new = cap.Target(1, "192.0.2.9", 80)
    assert await cap.record_sample(storage, new, cap.ICON, b"icon")
    assert await cap.samples_for(storage, new) == {cap.ICON: {1: b"icon"}}
    async with transaction(storage):
        await storage.execute("INSERT INTO host_observations(device_id,observed_at) VALUES(1,'t')")
        await storage.execute("DELETE FROM devices WHERE id=1")
    for table in ("host_observations", "service_captures"):
        assert not await storage.execute_fetchall(f"SELECT 1 FROM {table}")


async def test_two_samples_recover_after_churn_and_failure(storage):
    first = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\none"
    second = first.replace(b"one", b"two")
    for raw, expected in (
        (first, None),
        (first, first),
        (second, first),
        (None, first),
        (second, second),
    ):
        await cap.observe(storage, HOST, cap.ROOT, raw)
        table = await cap.approved(storage, HOST.device_id, HOST.ip)
        if expected is None:
            assert not table
        else:
            assert table[80][cap.ROOT].data == expected


async def test_active_only_and_daily_budget(storage, monkeypatch):
    async with transaction(storage):
        await storage.execute(
            """INSERT INTO decoy_hosts
               (id, hostname, bind_address, source_device_id, created_at, updated_at)
               VALUES(1,'office.local','192.0.2.50',1,'t','t')"""
        )
        await storage.execute(
            """INSERT INTO decoys
               (name,decoy_type,bind_address,port,status,host_id,created_at,updated_at)
               VALUES ('office.local','mimic','192.0.2.50',80,'active',1,'t','t')"""
        )
    from datetime import UTC, datetime

    seed = b"z" * 32
    monkeypatch.setattr(cap, "derive_key", lambda *args, **kwargs: (720).to_bytes(4, "big"))
    assert await cap.due_targets(storage, seed=seed) == {HOST}
    await cap.observe(storage, HOST, cap.ROOT, None)
    assert not await cap.due_targets(storage)
    async with transaction(storage):
        await storage.execute("UPDATE service_captures SET attempted_at='2026-01-01T00:00:00+00:00'")
    assert not await cap.due_targets(storage, seed=seed, now=datetime(2026, 1, 1, 23, 59, tzinfo=UTC))
    assert not await cap.due_targets(storage, seed=seed, now=datetime(2026, 1, 2, 11, 59, tzinfo=UTC))
    assert await cap.due_targets(storage, seed=seed, now=datetime(2026, 1, 2, 12, 0, tzinfo=UTC)) == {HOST}
    async with transaction(storage):
        await storage.execute("UPDATE service_captures SET attempted_at='2001-01-01'")
    assert await cap.due_targets(storage) == {HOST}
    async with transaction(storage):
        await storage.execute("UPDATE decoys SET status='stopped'")
    assert not await cap.due_targets(storage)


async def test_retention_uses_last_success_not_last_attempt(storage):
    from squirrelops_home_sensor.alerts.retention import AlertRetentionService

    await cap.record_sample(storage, HOST, cap.ROOT, b"old")
    await cap.record_sample(storage, HOST, cap.ICON, b"recent")
    async with transaction(storage):
        await storage.execute(
            "UPDATE service_captures SET captured_at='2001-01-01' WHERE probe=?", (cap.ROOT,)
        )
        await storage.execute(
            "INSERT INTO host_observations(device_id,observed_at) VALUES (1,'2001-01-01')"
        )
    await cap.record_sample(storage, HOST, cap.ROOT, None)
    result = await AlertRetentionService(db=storage).purge()
    assert result.source_samples_purged == 2
    assert await cap.samples_for(storage, HOST) == {cap.ICON: {1: b"recent"}}


async def test_dynamic_samples_are_distinct_and_rehydrate(storage):
    base = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nnonce="
    samples = [base + b"a" * 32, base + b"b" * 32]
    for raw in samples:
        await cap.observe(storage, HOST, cap.ROOT, raw)
    assert (await cap.samples_for(storage, HOST))[cap.ROOT] == dict(enumerate(samples, 1))
    table = await cap.approved(storage, HOST.device_id, HOST.ip)
    assert table[80][cap.ROOT].render() not in samples
    assert (
        await storage.execute_fetchall("SELECT request_bytes FROM service_captures WHERE sample=1")
    )[0][0] == b"GET /"


async def test_promotion_retains_actual_observation_times(storage):
    response=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    stamp="2026-01-01T12:00:00+00:00"
    await cap.record_sample(storage,HOST,cap.ROOT,response,sample=2,captured_at=stamp)
    await cap.observe(storage,HOST,cap.ROOT,response)
    first,second=await storage.execute_fetchall("SELECT captured_at FROM service_captures ORDER BY sample")
    assert first[0]==stamp and second[0]!=stamp
    sibling=cap.Target(HOST.device_id,HOST.ip,8080)
    assert not await cap.due_targets(storage,pending=frozenset({HOST,sibling}))
