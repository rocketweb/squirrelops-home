"""Migration identity: names, probes, and idempotence of every named migration.

From V14 on, a migration counts as applied only when its own name is
recorded at its version and its probe finds its schema. These tests pin the
rules in ``apply_migrations`` and show, for each named migration, that
running it again, or on a database where it already applied, changes
nothing.
"""

from __future__ import annotations

import aiosqlite
import pytest

from squirrelops_home_sensor.db import migrations
from squirrelops_home_sensor.db.coordinator import connect_database
from squirrelops_home_sensor.db.migrations import (
    LOCAL_BUILD_VERSIONS_FROM,
    MigrationError,
    RegisteredMigration,
    apply_migrations,
)

NAMED = [version for version, _ in migrations._MIGRATIONS if version >= 14]
# The real registry, before any test replaces it.
REAL = dict(migrations._MIGRATIONS)
SEEN = "2026-11-01T08:00:00.000000Z"


def _registered(version: int) -> RegisteredMigration:
    migrate = REAL[version]
    assert isinstance(migrate, RegisteredMigration)
    return migrate


async def _populate(db: aiosqlite.Connection) -> None:
    """Rows in the tables the named migrations create or rebuild."""
    await db.executemany(
        "INSERT INTO devices (id, ip_address, mac_address, hostname, first_seen, last_seen) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        [
            (1, "192.0.2.20", "00:00:5e:00:53:20", "nas", SEEN, SEEN),
            (2, "192.0.2.30", "00:00:5e:00:53:30", None, SEEN, SEEN),
        ],
    )
    await db.executemany(
        "INSERT INTO events (event_type, payload, source_id, created_at) VALUES (?, ?, ?, ?)",
        [
            ("alert.new", '{"id": 1, "severity": "high"}', "decoy:1", SEEN),
            ("alert.updated", '{"id": 1, "severity": "critical"}', "decoy:1", SEEN),
            ("alert.new", '{"id": 2, "severity": "medium"}', "device:2", SEEN),
        ],
    )
    await db.execute(
        "INSERT INTO incidents (id, source_ip, status, severity, alert_count, first_alert_at, "
        "last_alert_at) VALUES (1, '192.0.2.30', 'active', 'high', 1, ?, ?)",
        (SEEN, SEEN),
    )
    await db.executemany(
        "INSERT INTO home_alerts (id, incident_id, alert_type, severity, title, detail, "
        "device_id, event_seq, created_at) VALUES (?, ?, ?, ?, ?, '{}', ?, ?, ?)",
        [
            (1, 1, "decoy.trip", "critical", "Decoy tripped", 2, 2, SEEN),
            (2, None, "device.new", "medium", "New device", 2, 3, SEEN),
        ],
    )
    await db.execute(
        """INSERT INTO alert_deliveries
               (id, alert_id, method, event_type, event_seq, episode, state, attempts,
                next_attempt_at, raised_at, enqueued_at)
           VALUES (1, 1, 'webhook', 'alert.updated', 2, 1, 'pending', 0, ?, ?, ?)""",
        (SEEN, SEEN, SEEN),
    )
    await db.executemany(
        "INSERT INTO alert_delivery_levels (delivery_id, severity, event_seq, episode) "
        "VALUES (1, ?, ?, 1)",
        [("high", 1), ("critical", 2)],
    )
    await db.execute(
        "INSERT INTO alert_delivery_episodes (alert_id, episode, open) VALUES (1, 1, 1)"
    )
    await db.execute(
        "INSERT INTO decoys (id, name, decoy_type, bind_address, port, status, created_at, "
        "updated_at, held_for_operator) "
        "VALUES (1, 'files', 'file_share', '192.0.2.10', 8445, 'degraded', ?, ?, 1)",
        (SEEN, SEEN),
    )
    await db.execute(
        "INSERT INTO decoy_connections (decoy_id, source_ip, port, timestamp, self_test) "
        "VALUES (1, '192.0.2.30', 8445, ?, 1)",
        (SEEN,),
    )
    await db.execute(
        "INSERT INTO planted_credentials (credential_type, credential_value, planted_location, "
        "created_at, file_modified_at) VALUES ('env_file', 'API_KEY=example-only', '.env', ?, ?)",
        (SEEN, SEEN),
    )
    await db.execute(
        "INSERT INTO port_mappings (protocol, external_port, internal_ip, internal_port, "
        "device_id, first_seen, last_seen, wan_service) "
        "VALUES ('tcp', 8080, '192.0.2.20', 80, 1, ?, ?, 'wan-a')",
        (SEEN, SEEN),
    )
    await db.execute(
        "INSERT INTO network_identity_pins (kind, value, accepted_at) "
        "VALUES ('gateway', '{}', ?)",
        (SEEN,),
    )
    await db.execute(
        "INSERT INTO name_probe_history (digest, probed_at) VALUES ('digest-a', ?)", (SEEN,)
    )
    await db.execute(
        "INSERT INTO self_test_runs (started_at, mode, result, detail) "
        "VALUES (?, 'scheduled', 'passed', '{}')",
        (SEEN,),
    )
    await db.commit()


async def _tables(db: aiosqlite.Connection) -> list[str]:
    cursor = await db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    return sorted(row[0] for row in await cursor.fetchall())


async def _snapshot(db: aiosqlite.Connection) -> dict[str, object]:
    """Every schema object and every row, except when versions were applied."""
    cursor = await db.execute("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")
    snapshot: dict[str, object] = {"schema": [tuple(row) for row in await cursor.fetchall()]}
    for table in await _tables(db):
        if table == "schema_version":
            cursor = await db.execute("SELECT version, name FROM schema_version ORDER BY version")
        else:
            cursor = await db.execute(f"SELECT * FROM {table}")  # noqa: S608
        snapshot[table] = sorted((tuple(row) for row in await cursor.fetchall()), key=repr)
    return snapshot


async def _current(tmp_path, name: str = "sensor.db") -> aiosqlite.Connection:
    db = await connect_database(tmp_path / name)
    await apply_migrations(db)
    await _populate(db)
    return db


async def _recorded_name(db: aiosqlite.Connection, version: int) -> str | None:
    cursor = await db.execute("SELECT name FROM schema_version WHERE version = ?", (version,))
    row = await cursor.fetchone()
    assert row is not None
    return row[0]


def _counting(version: int, calls: list[int], monkeypatch) -> None:
    """Replace migration ``version`` with one that counts its runs and runs
    the real body, under the real identity."""
    real = _registered(version)
    identity = real.identity
    assert identity is not None

    async def body(db: aiosqlite.Connection) -> None:
        calls.append(version)
        await real.body(db)

    spied = migrations._migration(
        foreign_keys=real.foreign_keys,
        version=version,
        name=identity.name,
        probe=identity.probe,
    )(body)
    monkeypatch.setattr(
        migrations,
        "_MIGRATIONS",
        [(v, spied if v == version else m) for v, m in migrations._MIGRATIONS],
    )


class TestRegistry:
    def test_named_migrations_have_unique_names_and_their_listed_versions(self) -> None:
        names = []
        for version, migrate in migrations._MIGRATIONS:
            identity = getattr(migrate, "identity", None)
            if version < 14:
                assert identity is None, version
                continue
            assert identity is not None, version
            assert identity.version == version
            names.append(identity.name)
        assert len(names) == len(set(names))

    def test_no_release_migration_takes_a_local_build_version(self) -> None:
        assert max(version for version, _ in migrations._MIGRATIONS) < LOCAL_BUILD_VERSIONS_FROM

    def test_a_partly_named_migration_is_refused(self) -> None:
        with pytest.raises(ValueError):
            migrations._migration(version=27, name="half")


class TestProbes:
    @pytest.mark.asyncio
    async def test_every_probe_passes_on_a_new_database(self, tmp_path) -> None:
        async with connect_database(tmp_path / "new.db") as db:
            await apply_migrations(db)
            for version in NAMED:
                identity = _registered(version).identity
                assert identity is not None
                assert await identity.probe(db) == [], version
                assert await _recorded_name(db, version) == identity.name

    @pytest.mark.asyncio
    @pytest.mark.parametrize("version", NAMED)
    async def test_each_probe_fails_before_its_migration_runs(
        self, tmp_path, monkeypatch, version
    ) -> None:
        real = list(migrations._MIGRATIONS)
        monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] < version])
        async with connect_database(tmp_path / "earlier.db") as db:
            await apply_migrations(db)
            identity = _registered(version).identity
            assert identity is not None
            assert await identity.probe(db) != []


class TestIdempotence:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("version", NAMED)
    async def test_running_it_twice_changes_nothing(self, tmp_path, version) -> None:
        db = await _current(tmp_path)
        try:
            settled = await _snapshot(db)
            migrate = _registered(version)
            await migrate(db)
            await migrate(db)
            assert await _snapshot(db) == settled
            cursor = await db.execute("PRAGMA foreign_key_check")
            assert await cursor.fetchall() == []
        finally:
            await db.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("version", NAMED)
    async def test_its_row_missing_reruns_it_harmlessly(
        self, tmp_path, monkeypatch, version
    ) -> None:
        db = await _current(tmp_path)
        try:
            settled = await _snapshot(db)
            await db.execute("DELETE FROM schema_version WHERE version = ?", (version,))
            await db.commit()
            calls: list[int] = []
            _counting(version, calls, monkeypatch)

            await apply_migrations(db)

            assert calls == [version]
            assert await _snapshot(db) == settled
        finally:
            await db.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("version", NAMED)
    async def test_an_unnamed_row_with_its_schema_is_named_without_running(
        self, tmp_path, monkeypatch, version
    ) -> None:
        # What every earlier 2.3.0 build left: the version, no name.
        db = await _current(tmp_path)
        try:
            settled = await _snapshot(db)
            await db.execute("UPDATE schema_version SET name = NULL WHERE version = ?", (version,))
            await db.commit()
            calls: list[int] = []
            _counting(version, calls, monkeypatch)

            await apply_migrations(db)

            assert calls == []
            assert await _snapshot(db) == settled
        finally:
            await db.close()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("version", NAMED)
    async def test_another_migrations_name_never_blocks_this_one(
        self, tmp_path, monkeypatch, version
    ) -> None:
        db = await _current(tmp_path)
        try:
            settled = await _snapshot(db)
            await db.execute(
                "UPDATE schema_version SET name = 'some_local_build_feature' WHERE version = ?",
                (version,),
            )
            await db.commit()
            calls: list[int] = []
            _counting(version, calls, monkeypatch)

            await apply_migrations(db)

            assert calls == [version]
            assert await _snapshot(db) == settled
        finally:
            await db.close()


class TestRunner:
    @pytest.mark.asyncio
    async def test_an_unnamed_row_without_its_schema_runs_the_migration(self, tmp_path) -> None:
        # The owner's database in small: V14 taken by another build's
        # migration, recorded without a name, and V14's tables absent.
        db = await connect_database(tmp_path / "sensor.db")
        try:
            await apply_migrations(db)
            await db.execute("DROP TABLE name_probe_observations")
            await db.execute("DROP TABLE name_probe_history")
            await db.execute("UPDATE schema_version SET name = NULL WHERE version = 14")
            await db.execute("CREATE TABLE alert_ignore_rules (id INTEGER PRIMARY KEY)")
            await db.execute("INSERT INTO alert_ignore_rules (id) VALUES (7)")
            await db.commit()

            await apply_migrations(db)

            identity = _registered(14).identity
            assert identity is not None
            assert await identity.probe(db) == []
            assert await _recorded_name(db, 14) == identity.name
            cursor = await db.execute("SELECT id FROM alert_ignore_rules")
            assert [row[0] for row in await cursor.fetchall()] == [7]
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_a_named_row_whose_schema_is_gone_runs_again(self, tmp_path) -> None:
        db = await connect_database(tmp_path / "sensor.db")
        try:
            await apply_migrations(db)
            await db.execute("DROP TABLE name_probe_recurring")
            await db.commit()

            await apply_migrations(db)

            assert "name_probe_recurring" in await _tables(db)
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_versions_this_release_does_not_know_are_left_alone(self, tmp_path) -> None:
        db = await connect_database(tmp_path / "sensor.db")
        try:
            await apply_migrations(db)
            await db.execute(
                "INSERT INTO schema_version (version, applied_at, name) "
                "VALUES (9001, ?, 'local_build_feature')",
                (SEEN,),
            )
            await db.commit()
            settled = await _snapshot(db)

            await apply_migrations(db)

            assert await _snapshot(db) == settled
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_the_name_column_is_added_and_older_builds_can_still_record(
        self, tmp_path, monkeypatch
    ) -> None:
        real = list(migrations._MIGRATIONS)
        db = await connect_database(tmp_path / "sensor.db")
        try:
            monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] <= 13])
            await apply_migrations(db)
            cursor = await db.execute("PRAGMA table_info(schema_version)")
            assert "name" not in {row[1] for row in await cursor.fetchall()}

            monkeypatch.setattr(migrations, "_MIGRATIONS", real)
            await apply_migrations(db)

            # An older build's own insert still works on the new table.
            await db.execute(
                "INSERT INTO schema_version (version, applied_at) VALUES (8000, ?)", (SEEN,)
            )
            await db.commit()
            assert await _recorded_name(db, 8000) is None
            assert await _recorded_name(db, 13) is None
            assert await _recorded_name(db, 14) == "name_probe_observations"
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_a_failing_migration_is_named_and_rolled_back(
        self, tmp_path, monkeypatch
    ) -> None:
        real = list(migrations._MIGRATIONS)
        db = await connect_database(tmp_path / "sensor.db")
        try:
            monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] < 15])
            await apply_migrations(db)

            async def broken(db: aiosqlite.Connection) -> None:
                await db.execute("CREATE TABLE half_done (id INTEGER PRIMARY KEY)")
                await db.execute("SELECT * FROM no_such_table")

            async def present(db: aiosqlite.Connection) -> list[str]:
                return []

            failing = migrations._migration(version=15, name="broken_feature", probe=present)(
                broken
            )
            monkeypatch.setattr(
                migrations, "_MIGRATIONS", [*[m for m in real if m[0] < 15], (15, failing)]
            )
            with pytest.raises(MigrationError) as raised:
                await apply_migrations(db)

            assert raised.value.version == 15
            assert raised.value.migration == "broken_feature"
            assert "no such table: no_such_table" in str(raised.value)
            assert "half_done" not in await _tables(db)
            cursor = await db.execute("SELECT 1 FROM schema_version WHERE version = 15")
            assert await cursor.fetchone() is None
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_a_migration_that_leaves_its_schema_incomplete_is_rolled_back(
        self, tmp_path, monkeypatch
    ) -> None:
        real = list(migrations._MIGRATIONS)
        db = await connect_database(tmp_path / "sensor.db")
        try:
            monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] < 14])
            await apply_migrations(db)

            async def nothing(db: aiosqlite.Connection) -> None:
                await db.execute("CREATE TABLE name_probe_history (digest TEXT PRIMARY KEY)")

            identity = _registered(14).identity
            assert identity is not None
            incomplete = migrations._migration(
                version=14, name=identity.name, probe=identity.probe
            )(nothing)
            monkeypatch.setattr(
                migrations, "_MIGRATIONS", [*[m for m in real if m[0] < 14], (14, incomplete)]
            )
            with pytest.raises(MigrationError, match="table name_probe_observations"):
                await apply_migrations(db)
            assert "name_probe_history" not in await _tables(db)
        finally:
            await db.close()
