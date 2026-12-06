"""Upgrading a 2.2.1 database (schema 13) to the current schema.

Two starting points:

- A clean 2.2.1 database, upgraded straight to the current release.
- The database that crash-looped a sensor during 2.3.0 testing. An
  unreleased local test build ("ignore alerts") registered its own migration
  as version 14 on a 2.2.1 database. Release-candidate builds of 2.3.0 then
  applied 15 to 22 and later 23 to 26, but skipped their own 14 (the
  name-probe tables) because the runner recorded only version numbers, and
  14 was taken. The current runner must create the missing tables, record
  its own migration over the foreign row, and leave the foreign tables alone.

The 2.2.1 schema comes from ``tests/fixtures/sensor-v2.2.1-schema.sql``,
created by the ``sensor-v2.2.1`` tag's own migration runner. Regenerate it
with ``uv run python tests/integration/test_upgrade_from_v2_2_1.py`` from
``sensor/`` (the tag must be fetched).
"""

from __future__ import annotations

import asyncio
import importlib
import sqlite3
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

import aiosqlite
import pytest

from squirrelops_home_sensor.db import migrations
from squirrelops_home_sensor.db.coordinator import connect_database, transaction
from squirrelops_home_sensor.db.migrations import apply_migrations
from squirrelops_home_sensor.db.schema import get_all_table_names

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "sensor-v2.2.1-schema.sql"
V2_2_1_TAG = "sensor-v2.2.1"
FIXED_APPLIED_AT = "2026-10-01T00:00:00+00:00"
SEEN = "2026-11-01T08:00:00.000000Z"

# The local test build's migration 14, statement for statement as its
# ``_apply_v14`` ran them (inside one savepoint, then committed).
FOREIGN_V14 = (
    """CREATE TABLE IF NOT EXISTS alert_ignore_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
            issue_key TEXT NOT NULL,
            port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
            protocol TEXT NOT NULL DEFAULT 'tcp' CHECK(protocol = 'tcp'),
            created_at TEXT NOT NULL,
            UNIQUE(device_id, issue_key, port, protocol)
        )""",
    """CREATE TABLE IF NOT EXISTS port_risk_findings (
            device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
            issue_key TEXT NOT NULL,
            port INTEGER NOT NULL,
            payload TEXT NOT NULL,
            PRIMARY KEY(device_id, issue_key, port)
        )""",
    "ALTER TABLE home_alerts ADD COLUMN suppressed_at TEXT",
)
FOREIGN_TABLES = ("alert_ignore_rules", "port_risk_findings")

# Rows a 2.2.1 database carries, in the 2.2.1 schema.
CARRIED_TABLES = (
    "devices",
    "device_trust",
    "device_open_ports",
    "decoys",
    "decoy_connections",
    "incidents",
    "home_alerts",
    "events",
)


def _load_v2_2_1(path: Path) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.executescript(FIXTURE.read_text(encoding="utf-8"))
        version = conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
        assert version == 13, "the fixture is not a 2.2.1 database"
    finally:
        conn.close()


def _populate_v2_2_1(path: Path) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executemany(
            "INSERT INTO devices (id, ip_address, mac_address, hostname, vendor, device_type, "
            "first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (1, "192.0.2.20", "00:00:5e:00:53:20", "nas", "ExampleVendor", "nas", SEEN, SEEN),
                (2, "192.0.2.30", "00:00:5e:00:53:30", None, "ExampleCam", "camera", SEEN, SEEN),
            ],
        )
        conn.executemany(
            "INSERT INTO device_trust (device_id, status, approved_by, updated_at) "
            "VALUES (?, ?, 'user', ?)",
            [(1, "approved", SEEN), (2, "unknown", SEEN)],
        )
        conn.executemany(
            "INSERT INTO device_open_ports (device_id, port, protocol, first_seen, last_seen) "
            "VALUES (?, ?, 'tcp', ?, ?)",
            [(1, 22, SEEN, SEEN), (1, 3306, SEEN, SEEN), (2, 554, SEEN, SEEN)],
        )
        conn.executemany(
            "INSERT INTO events (event_type, payload, source_id, created_at) VALUES (?, ?, ?, ?)",
            [
                ("device.new", '{"id": 2}', "device:2", SEEN),
                ("decoy.trip", '{"decoy_id": 1}', "decoy:1", SEEN),
                ("alert.new", '{"id": 1, "severity": "high"}', "decoy:1", SEEN),
                ("alert.new", '{"id": 2, "severity": "medium"}', "device:2", SEEN),
            ],
        )
        conn.execute(
            "INSERT INTO decoys (id, name, decoy_type, bind_address, port, status, "
            "connection_count, created_at, updated_at) "
            "VALUES (1, 'files', 'file_share', '192.0.2.10', 8445, 'active', 2, ?, ?)",
            (SEEN, SEEN),
        )
        conn.executemany(
            "INSERT INTO decoy_connections (decoy_id, source_ip, source_mac, port, protocol, "
            "event_seq, timestamp) VALUES (1, '192.0.2.30', '00:00:5e:00:53:30', 8445, 'tcp', ?, ?)",
            [(2, SEEN), (2, "2026-11-01T08:00:05.000000Z")],
        )
        conn.execute(
            "INSERT INTO incidents (id, source_ip, source_mac, status, severity, alert_count, "
            "first_alert_at, last_alert_at, summary) "
            "VALUES (1, '192.0.2.30', '00:00:5e:00:53:30', 'active', 'high', 1, ?, ?, 'one trip')",
            (SEEN, SEEN),
        )
        conn.executemany(
            "INSERT INTO home_alerts (id, incident_id, alert_type, severity, title, detail, "
            "source_ip, source_mac, device_id, decoy_id, event_seq, issue_key, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (1, 1, "decoy.trip", "high", "Decoy tripped", "{}", "192.0.2.30",
                 "00:00:5e:00:53:30", 2, 1, 3, None, SEEN),
                (2, None, "device.new", "medium", "New device", "{}", "192.0.2.30",
                 "00:00:5e:00:53:30", 2, None, 4, "device:new:2", SEEN),
            ],
        )
        conn.commit()
    finally:
        conn.close()


def _apply_foreign_v14(path: Path) -> None:
    """Run the local test build's migration 14 the way that build did."""
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        conn.execute("SAVEPOINT squirrelops_v14")
        for statement in FOREIGN_V14:
            conn.execute(statement)
        conn.execute(
            "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (14, ?)",
            (FIXED_APPLIED_AT,),
        )
        conn.execute("RELEASE SAVEPOINT squirrelops_v14")
        # What the operator did with that build: one ignore rule, its finding,
        # and a suppressed alert.
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute(
            "INSERT INTO alert_ignore_rules (device_id, issue_key, port, protocol, created_at) "
            "VALUES (1, 'port_risk:ssh:22', 22, 'tcp', ?)",
            (SEEN,),
        )
        conn.execute(
            "INSERT INTO port_risk_findings (device_id, issue_key, port, payload) "
            "VALUES (1, 'port_risk:ssh:22', 22, '{\"risk\": \"ssh\"}')"
        )
        conn.execute("UPDATE home_alerts SET suppressed_at = ? WHERE id = 2", (SEEN,))
    finally:
        conn.close()


async def _apply_as_release_candidates(
    db: aiosqlite.Connection, versions: Iterable[int]
) -> None:
    """Apply migrations the way the earlier 2.3.0 builds did.

    Those builds ran the same migration bodies, each in its own write
    transaction, and recorded only the version number.
    """
    wanted = set(versions)
    for version, migrate in migrations._MIGRATIONS:
        if version not in wanted:
            continue
        body = migrate.__wrapped__  # type: ignore[attr-defined]
        async with transaction(db, foreign_keys=version != 26):
            await body(db)


async def _queue_v20_deliveries(db: aiosqlite.Connection) -> None:
    """Outbox rows a 2.3.0 build at V22 wrote, in the V20 shape."""
    await db.executemany(
        """INSERT INTO alert_deliveries
               (alert_id, method, event_type, event_seq, state, attempts, next_attempt_at,
                enqueued_at, delivered_at, notified_severity, notified_title)
           VALUES (?, 'webhook', 'alert.new', ?, ?, ?, ?, ?, ?, ?, ?)""",
        [
            (1, 3, "delivered", 1, SEEN, SEEN, SEEN, "high", "Decoy tripped"),
            (2, 4, "pending", 0, SEEN, SEEN, None, None, None),
        ],
    )
    await db.commit()


async def _tables(db: aiosqlite.Connection) -> set[str]:
    cursor = await db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    return {row[0] for row in await cursor.fetchall()}


async def _columns(db: aiosqlite.Connection, table: str) -> list[str]:
    cursor = await db.execute(f"PRAGMA table_info({table})")
    return [row[1] for row in await cursor.fetchall()]


async def _shape(db: aiosqlite.Connection) -> dict[str, set[str]]:
    """Every table with its columns, and every named index."""
    cursor = await db.execute(
        "SELECT type, name FROM sqlite_master "
        "WHERE type IN ('table', 'index') AND name NOT LIKE 'sqlite_%'"
    )
    shape: dict[str, set[str]] = {}
    for kind, name in await cursor.fetchall():
        shape[f"{kind}:{name}"] = set(await _columns(db, name)) if kind == "table" else set()
    return shape


async def _rows(db: aiosqlite.Connection, table: str, columns: list[str]) -> list[tuple]:
    cursor = await db.execute(
        f"SELECT {', '.join(columns)} FROM {table} ORDER BY rowid"  # noqa: S608
    )
    return [tuple(row) for row in await cursor.fetchall()]


async def _snapshot(db: aiosqlite.Connection) -> dict[str, object]:
    """The whole database: every schema object and every row."""
    cursor = await db.execute(
        "SELECT type, name, sql FROM sqlite_master ORDER BY type, name"
    )
    snapshot: dict[str, object] = {"schema": [tuple(row) for row in await cursor.fetchall()]}
    for table in sorted(await _tables(db)):
        snapshot[table] = sorted(
            await _rows(db, table, await _columns(db, table)), key=repr
        )
    return snapshot


async def _fresh_shape(tmp_path: Path) -> dict[str, set[str]]:
    async with connect_database(tmp_path / "fresh.db") as fresh:
        await apply_migrations(fresh)
        return await _shape(fresh)


async def _assert_sound(db: aiosqlite.Connection) -> None:
    cursor = await db.execute("PRAGMA integrity_check")
    assert [row[0] for row in await cursor.fetchall()] == ["ok"]
    cursor = await db.execute("PRAGMA foreign_key_check")
    assert await cursor.fetchall() == []


async def _assert_identities_recorded(db: aiosqlite.Connection) -> None:
    """Every listed migration is recorded, and from 14 on under its own name."""
    expected = {
        version: getattr(migrate, "identity", None)
        for version, migrate in migrations._MIGRATIONS
    }
    cursor = await db.execute("SELECT version, name FROM schema_version")
    recorded = {row[0]: row[1] for row in await cursor.fetchall()}
    assert set(expected) <= set(recorded)
    for version, identity in expected.items():
        if version >= 14:
            assert identity is not None, version
            assert recorded[version] == identity.name, version


class TestUpgradeFromV221:
    @pytest.mark.asyncio
    async def test_a_clean_v2_2_1_database_upgrades_straight_to_the_current_schema(
        self, tmp_path
    ) -> None:
        path = tmp_path / "v2.2.1.db"
        _load_v2_2_1(path)
        _populate_v2_2_1(path)

        async with connect_database(path) as db:
            old_columns = {table: await _columns(db, table) for table in CARRIED_TABLES}
            before = {
                table: await _rows(db, table, old_columns[table]) for table in CARRIED_TABLES
            }

            await apply_migrations(db)

            assert set(get_all_table_names()) <= await _tables(db)
            assert await _shape(db) == await _fresh_shape(tmp_path)
            for table in CARRIED_TABLES:
                assert await _rows(db, table, old_columns[table]) == before[table], table
            await _assert_sound(db)
            await _assert_identities_recorded(db)

            settled = await _snapshot(db)
            await apply_migrations(db)
            assert await _snapshot(db) == settled

    @pytest.mark.asyncio
    async def test_the_database_a_foreign_v14_left_gets_every_table(self, tmp_path) -> None:
        path = tmp_path / "owner.db"
        _load_v2_2_1(path)
        _populate_v2_2_1(path)
        _apply_foreign_v14(path)

        async with connect_database(path) as db:
            await _apply_as_release_candidates(db, range(15, 23))
            await _queue_v20_deliveries(db)
            await _apply_as_release_candidates(db, range(23, 27))

            # The state the sensor crash-looped on: every version recorded,
            # and the name-probe tables missing.
            cursor = await db.execute("SELECT version FROM schema_version")
            assert {row[0] for row in await cursor.fetchall()} >= set(range(1, 27))
            assert "name_probe_observations" not in await _tables(db)

            old_columns = {table: await _columns(db, table) for table in CARRIED_TABLES}
            before = {
                table: await _rows(db, table, old_columns[table]) for table in CARRIED_TABLES
            }
            foreign_schema = await (
                await db.execute(
                    "SELECT type, name, sql FROM sqlite_master WHERE tbl_name IN (?, ?) "
                    "ORDER BY type, name",
                    FOREIGN_TABLES,
                )
            ).fetchall()
            foreign_rows = {
                table: await _rows(db, table, await _columns(db, table))
                for table in FOREIGN_TABLES
            }
            suppressed = await _rows(db, "home_alerts", ["id", "suppressed_at"])

            await apply_migrations(db)

            missing = set(get_all_table_names()) - await _tables(db)
            assert missing == set(), f"tables still missing after the upgrade: {sorted(missing)}"

            # The current schema, plus what the foreign build added.
            shape = await _shape(db)
            for table in FOREIGN_TABLES:
                del shape[f"table:{table}"]
            shape["table:home_alerts"].discard("suppressed_at")
            assert shape == await _fresh_shape(tmp_path)

            for table in CARRIED_TABLES:
                assert await _rows(db, table, old_columns[table]) == before[table], table
            await _assert_sound(db)

            # The foreign tables, rows, and column are untouched.
            after_schema = await (
                await db.execute(
                    "SELECT type, name, sql FROM sqlite_master WHERE tbl_name IN (?, ?) "
                    "ORDER BY type, name",
                    FOREIGN_TABLES,
                )
            ).fetchall()
            assert [tuple(r) for r in after_schema] == [tuple(r) for r in foreign_schema]
            for table in FOREIGN_TABLES:
                rows = await _rows(db, table, await _columns(db, table))
                assert rows == foreign_rows[table], table
            assert await _rows(db, "home_alerts", ["id", "suppressed_at"]) == suppressed

            # Version 14 is now recorded as this release's migration.
            await _assert_identities_recorded(db)

            settled = await _snapshot(db)
            await apply_migrations(db)
            assert await _snapshot(db) == settled


def _v2_2_1_dump_from_tag(work: Path) -> str | None:
    """The fixture, rebuilt by the 2.2.1 tag's own migration code, or None
    when the tag is not available here."""
    files = {
        "schema.py": "sensor/src/squirrelops_home_sensor/db/schema.py",
        "migrations.py": "sensor/src/squirrelops_home_sensor/db/migrations.py",
    }
    package = work / "sensor_v2_2_1_db"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    for name, source in files.items():
        try:
            text = subprocess.run(
                ["git", "-C", str(REPO_ROOT), "show", f"{V2_2_1_TAG}:{source}"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
        except (OSError, subprocess.CalledProcessError):
            return None
        text = text.replace(
            "from squirrelops_home_sensor.db.schema import",
            "from sensor_v2_2_1_db.schema import",
        )
        (package / name).write_text(text, encoding="utf-8")

    sys.path.insert(0, str(work))
    try:
        legacy = importlib.import_module("sensor_v2_2_1_db.migrations")
        path = work / "v2.2.1.db"

        async def build() -> None:
            async with aiosqlite.connect(path) as db:
                await legacy.apply_migrations(db)

        asyncio.run(build())
    finally:
        sys.path.remove(str(work))
        for module in [m for m in sys.modules if m.startswith("sensor_v2_2_1_db")]:
            del sys.modules[module]

    conn = sqlite3.connect(path)
    try:
        conn.execute("UPDATE schema_version SET applied_at = ?", (FIXED_APPLIED_AT,))
        conn.commit()
        return "\n".join(conn.iterdump())
    finally:
        conn.close()


def _fixture_body() -> str:
    lines = FIXTURE.read_text(encoding="utf-8").splitlines()
    return "\n".join(line for line in lines if not line.startswith("-- "))


def test_the_fixture_is_what_the_v2_2_1_runner_creates(tmp_path) -> None:
    dump = _v2_2_1_dump_from_tag(tmp_path)
    if dump is None:
        pytest.skip(f"the {V2_2_1_TAG} tag is not available in this checkout")
    assert dump == _fixture_body()


if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as scratch:
        built = _v2_2_1_dump_from_tag(Path(scratch))
    if built is None:
        raise SystemExit(f"{V2_2_1_TAG} is not available; fetch the tags first")
    header = FIXTURE.read_text(encoding="utf-8").splitlines()
    comments = [line for line in header if line.startswith("-- ")]
    FIXTURE.write_text("\n".join([*comments, built]) + "\n", encoding="utf-8")
    print(f"wrote {FIXTURE}")
