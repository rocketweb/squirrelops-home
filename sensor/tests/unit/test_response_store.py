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


async def test_reservation_survives_missing_results_and_follows_device(storage):
    import asyncio
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    second = cap.Target(1, HOST.ip, 443)
    pending = frozenset({HOST, second, OTHER})
    inventory = {(1, HOST.ip): [80, 443, 80]}
    calls = [cap.reserve_pass(storage, inventory, seed=None, pending=pending, now=now) for _ in range(2)]
    first, second_pass = await asyncio.gather(*calls)
    assert sorted(map(len, (first, second_pass))) == [0, 2]
    assert first | second_pass == {HOST, second}
    assert not await cap.samples_for(storage, HOST)
    assert await cap.due_targets(storage, pending=pending, now=now) == {OTHER}
    moved = cap.Target(1, "192.0.2.50", 80)
    async with transaction(storage):
        await storage.execute("UPDATE devices SET ip_address=? WHERE id=1", (moved.ip,))
    later = frozenset({moved})
    assert not await cap.due_targets(storage, pending=later, now=now + timedelta(hours=23))
    assert await cap.due_targets(storage, pending=later, now=now + timedelta(days=1)) == later
    async with transaction(storage):
        await storage.execute("DELETE FROM devices WHERE id=1")
    assert not await storage.execute_fetchall("SELECT 1 FROM capture_schedule")


def page_reply(body, mime="text/html"):
    return (
        f"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {len(body)}\r\n\r\n".encode()
        + body
    )


async def test_confirmed_page_reclaims_asset_pairs_at_capacity(storage, monkeypatch):
    from squirrelops_home_sensor.scouts.assets import observe_bundle

    monkeypatch.setattr(cap, "MAX_HOST_RESOURCES", 3)
    origin = "http://192.0.2.1:80"

    async def visit(name):
        raw = page_reply(name.encode(), "image/png")
        await observe_bundle(storage, HOST, {
            cap.ROOT: page_reply(f'<img src="/{name}.png">'.encode()),
            f"http:GET /{name}.png": raw,
            f"http:HEAD /{name}.png": raw[: -len(name)],
        }, origin)

    await visit("old")
    await visit("old")
    original = await cap.approved(storage, 1, HOST.ip)
    assert len(original[80]) == 3
    await visit("replacement")
    await observe_bundle(storage, HOST, {cap.ROOT: None}, origin)
    assert await cap.approved(storage, 1, HOST.ip) == original
    await visit("replacement")
    current = await cap.samples_for(storage, HOST)
    assert set(current) == {cap.ROOT, "http:GET /replacement.png", "http:HEAD /replacement.png"}
    assert set(current["http:GET /replacement.png"]) == {2}
    await visit("replacement")
    assert set((await cap.approved(storage, 1, HOST.ip))[80]) == set(current)


async def test_confirmed_stylesheet_retires_only_its_old_children(storage):
    from squirrelops_home_sensor.scouts.assets import observe_bundle

    async def visit(name):
        await observe_bundle(storage, HOST, {
            cap.ROOT: page_reply(b'<link rel="stylesheet" href="/main.css">'),
            "http:GET /main.css": page_reply(f"body{{background:url({name}.png)}}".encode(), "text/css"),
            f"http:GET /{name}.png": page_reply(name.encode(), "image/png"),
        }, "http://192.0.2.1:80")

    await visit("old")
    await visit("old")
    await visit("current")
    assert "http:GET /old.png" in (await cap.approved(storage, 1, HOST.ip))[80]
    await visit("current")
    assert set((await cap.approved(storage, 1, HOST.ip))[80]) == {
        cap.ROOT, "http:GET /main.css", "http:GET /current.png"
    }


async def test_pending_reasons_do_not_count_a_failed_refresh_as_a_match(storage):
    async def status(raw):
        await cap.observe(storage, HOST, cap.ROOT, raw)
        return (await cap.waiting_reasons(storage, 1, HOST.ip))[80, cap.ROOT]

    assert await status(None) == "No complete reply yet"
    assert await status(page_reply(b"first")) == "One reply saved. Waiting for a second"
    assert await status(None) == "Last check failed. Earlier reply retained"
    assert await status(page_reply(b"second")) == "Replies differed. Waiting for a match"
    assert not await cap.approved(storage, 1, HOST.ip)
    assert not await cap.waiting_reasons(storage, 1, OTHER.ip)
    await status(page_reply(b"second"))
    assert (await cap.approved(storage, 1, HOST.ip))[80][cap.ROOT].data == page_reply(b"second")


async def test_ssh_frame_ignores_following_packet_and_never_saves_partial_identification(storage):
    import asyncio

    from squirrelops_home_sensor.scouts import responders
    from squirrelops_home_sensor.scouts.fidelity import check

    line = b"SSH-2.0-fixture_1.0\r\n"
    target = cap.Target(1, HOST.ip, 22)
    for split in range(1, len(line) + 1):
        reader = asyncio.StreamReader()
        reader.feed_data(line[:split])
        task = asyncio.create_task(responders.greeting(reader, ftp=False))
        await asyncio.sleep(0)
        reader.feed_data(line[split:] + b"\x00\x19\xff")
        reader.feed_eof()
        assert await task == line
    for data in (
        b"S",
        b"SSH-",
        line[:-1],
        line + b"\0",
        b"SSH-2.0-\x00\n",
        b"SSH-2.0-" + b"x" * 247 + b"\n",
    ):
        assert not responders.complete_greeting(data)
    # The candidate stored by an older release can contain part of the next packet.
    first = "2026-01-15T00:00:00+00:00"
    await cap.record_sample(
        storage, target, cap.GREETING, line + b"\0first", sample=2, captured_at=first
    )
    assert not await cap.observe(storage, target, cap.GREETING, line[:-2])
    assert await cap.observe(storage, target, cap.GREETING, line + b"\0second")
    assert await cap.samples_for(storage, target) == {cap.GREETING: {1: line, 2: line}}
    rows = await storage.execute_fetchall("SELECT captured_at FROM service_captures WHERE sample=1")
    assert rows[0][0] == first
    approved = (await cap.approved(storage, 1, target.ip))[22]
    assert (await check({"port": 22}, approved, None, "fixture")).depth == 2


async def test_observation_clock_requires_matching_elapsed_time_and_exact_field(
    storage, monkeypatch
):
    import json
    from datetime import UTC, datetime, timedelta

    from squirrelops_home_sensor.scouts import replay
    from squirrelops_home_sensor.scouts.fidelity import check

    now = datetime.now(UTC)
    prior = now - timedelta(days=1)
    source = b"HTTP/1.1 200 OK\r\nX-Fixture-Timestamp: 9900000000\r\nContent-Length: 5\r\n\r\nhello"
    recent = source.replace(b"9900000000", b"9986400000")
    times = (prior.isoformat(), now.isoformat())
    assert replay.compare(cap.ROOT, source, recent) is None
    for bad in ((times[1], times[0]), (times[0], times[0]), ("bad", times[1])):
        assert replay.compare(cap.ROOT, source, recent, times=bad) is None
    assert replay.compare(cap.ROOT, source, recent.replace(b"9986", b"9998"), times=times) is None
    assert replay.compare(cap.ROOT, source, recent.replace(b"hello", b"other"), times=times) is None
    wrong = [v.replace(b"Timestamp", b"OpaqueKey") for v in (source, recent)]
    assert replay.compare(cap.ROOT, *wrong, times=times) is None
    spans = replay.compare(cap.ROOT, source, recent, times=times)
    assert spans and len(spans) == 1 and spans[0][2] == "clock-ms"
    assert not replay.Resource.restore(cap.ROOT, source, json.dumps(spans))
    assert not replay.Resource.restore(cap.ROOT, wrong[0], json.dumps(spans), captured_at=times[0])
    await cap.record_sample(storage, HOST, cap.ROOT, source, sample=2, captured_at=times[0])
    assert await cap.observe(storage, HOST, cap.ROOT, recent)
    approved = (await cap.approved(storage, 1, HOST.ip))[80]
    resource = approved[cap.ROOT]
    origin = resource.clock_origin_ms
    assert origin is not None and origin == int(prior.timestamp() * 1000)
    monkeypatch.setattr(
        replay.time, "time_ns", lambda: (origin + 100_000_001) * 1_000_000
    )
    assert resource.render() == source.replace(b"9900000000", b"10000000001")
    assert (
        await check({"port": 80, "routes": [{"path": "/"}]}, approved, None, "fixture")
    ).depth == 2
