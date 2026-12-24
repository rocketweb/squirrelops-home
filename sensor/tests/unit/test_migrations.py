"""Tests for schema migrations."""
from __future__ import annotations

import json

import aiosqlite
import pytest

from squirrelops_home_sensor.db.coordinator import connect_database, transaction
from squirrelops_home_sensor.db.migrations import (
    _apply_v3,
    _apply_v7,
    _apply_v8,
    _apply_v10,
    apply_migrations,
)
from squirrelops_home_sensor.db.schema import SCHEMA_VERSION


class TestMigrationV2:
    """Test migration from V1 to V2: add model_name column."""

    @pytest.mark.asyncio
    async def test_v2_adds_model_name_column(self, tmp_path) -> None:
        """Applying migrations adds model_name column to devices table."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        # Verify column exists by inserting a device with model_name
        await db.execute(
            "INSERT INTO devices (ip_address, model_name, first_seen, last_seen) "
            "VALUES ('192.168.1.1', 'Sonos One', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        cursor = await db.execute("SELECT model_name FROM devices WHERE ip_address = '192.168.1.1'")
        row = await cursor.fetchone()
        assert row["model_name"] == "Sonos One"

        await db.close()

    @pytest.mark.asyncio
    async def test_v2_migration_is_idempotent(self, tmp_path) -> None:
        """Applying migrations twice doesn't fail."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        await apply_migrations(db)  # Should be a no-op

        cursor = await db.execute("SELECT MAX(version) FROM schema_version")
        row = await cursor.fetchone()
        assert row[0] == SCHEMA_VERSION

        await db.close()

    @pytest.mark.asyncio
    async def test_model_name_defaults_to_null(self, tmp_path) -> None:
        """Existing devices get NULL model_name after migration."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        await db.execute(
            "INSERT INTO devices (ip_address, first_seen, last_seen) "
            "VALUES ('192.168.1.1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        cursor = await db.execute("SELECT model_name FROM devices WHERE ip_address = '192.168.1.1'")
        row = await cursor.fetchone()
        assert row["model_name"] is None

        await db.close()


class TestMigrationV3:
    """Test migration from V2 to V3: add area column to devices."""

    @pytest.mark.asyncio
    async def test_v3_adds_area_column(self, tmp_path) -> None:
        """Applying migrations adds area column to devices table."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        # Verify column exists by inserting a device with area
        await db.execute(
            "INSERT INTO devices (ip_address, area, first_seen, last_seen) "
            "VALUES ('192.168.1.1', 'Living Room', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        cursor = await db.execute("SELECT area FROM devices WHERE ip_address = '192.168.1.1'")
        row = await cursor.fetchone()
        assert row["area"] == "Living Room"

        await db.close()

    @pytest.mark.asyncio
    async def test_v3_area_defaults_to_null(self, tmp_path) -> None:
        """Existing devices get NULL area after migration."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        await db.execute(
            "INSERT INTO devices (ip_address, first_seen, last_seen) "
            "VALUES ('192.168.1.1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        cursor = await db.execute("SELECT area FROM devices WHERE ip_address = '192.168.1.1'")
        row = await cursor.fetchone()
        assert row["area"] is None

        await db.close()

    @pytest.mark.asyncio
    async def test_v3_idempotent(self, tmp_path) -> None:
        """Running _apply_v3 twice does not raise an error."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        # Run the V3 migration function again directly -- should be a no-op
        await _apply_v3(db)

        # Verify area column still works
        await db.execute(
            "INSERT INTO devices (ip_address, area, first_seen, last_seen) "
            "VALUES ('192.168.1.1', 'Office', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        cursor = await db.execute("SELECT area FROM devices WHERE ip_address = '192.168.1.1'")
        row = await cursor.fetchone()
        assert row["area"] == "Office"

        await db.close()


class TestMigrationV7:
    """Test V7 migration: deduplicate historical security alerts."""

    async def _setup_db_with_duplicates(self, tmp_path):
        """Create a DB at V6 and seed it with duplicate alerts."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        # Apply all migrations up to V6
        await apply_migrations(db)

        # The schema is now at V7 because SCHEMA_VERSION = 7; roll back to V6
        # by deleting the V7 record so we can test V7 migration explicitly
        await db.execute("DELETE FROM schema_version WHERE version = 7")
        await db.commit()

        # Insert a device
        await db.execute(
            "INSERT INTO devices (id, ip_address, first_seen, last_seen) "
            "VALUES (1, '192.168.1.10', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )

        # Insert duplicate alerts for the same condition (SSH on device 1)
        for i in range(5):
            detail = json.dumps({"device_id": 1, "port": 22, "service_name": "SSH"})
            await db.execute(
                "INSERT INTO home_alerts "
                "(alert_type, severity, title, detail, source_ip, device_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    "security.port_risk",
                    "medium",
                    "SSH open on 192.168.1.10",
                    detail,
                    "192.168.1.10",
                    1,
                    f"2026-01-0{i + 1}T00:00:00Z",
                ),
            )

        # Insert a unique alert (different condition, should be kept)
        detail = json.dumps({"device_id": 1, "port": 80, "service_name": "HTTP"})
        await db.execute(
            "INSERT INTO home_alerts "
            "(alert_type, severity, title, detail, source_ip, device_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "security.port_risk",
                "low",
                "HTTP open on 192.168.1.10",
                detail,
                "192.168.1.10",
                1,
                "2026-01-06T00:00:00Z",
            ),
        )

        # Add insight_state referencing the latest SSH alert (id=5)
        await db.execute(
            "INSERT INTO security_insight_state "
            "(device_id, insight_key, alert_id, created_at) "
            "VALUES (?, ?, ?, ?)",
            (1, "risky_port:22", 5, "2026-01-05T00:00:00Z"),
        )

        await db.commit()
        return db

    @pytest.mark.asyncio
    async def test_v7_removes_duplicate_alerts(self, tmp_path) -> None:
        """V7 migration deletes duplicate alerts, keeping only the latest."""
        db = await self._setup_db_with_duplicates(tmp_path)

        # Verify we start with 6 alerts (5 SSH dupes + 1 HTTP)
        cursor = await db.execute("SELECT COUNT(*) FROM home_alerts")
        assert (await cursor.fetchone())[0] == 6

        await _apply_v7(db)

        # Should now have 2 alerts: latest SSH + HTTP
        cursor = await db.execute("SELECT COUNT(*) FROM home_alerts")
        assert (await cursor.fetchone())[0] == 2

        # The remaining SSH alert should be the one with the highest id
        cursor = await db.execute(
            "SELECT id FROM home_alerts WHERE title = 'SSH open on 192.168.1.10'"
        )
        row = await cursor.fetchone()
        assert row["id"] == 5  # MAX(id) from the 5 SSH alerts

        # The HTTP alert should also remain
        cursor = await db.execute(
            "SELECT id FROM home_alerts WHERE title = 'HTTP open on 192.168.1.10'"
        )
        row = await cursor.fetchone()
        assert row is not None

        await db.close()

    @pytest.mark.asyncio
    async def test_v7_preserves_insight_state_references(self, tmp_path) -> None:
        """V7 migration keeps insight_state entries that reference surviving alerts."""
        db = await self._setup_db_with_duplicates(tmp_path)

        await _apply_v7(db)

        # Insight state should still reference alert 5 (the kept alert)
        cursor = await db.execute(
            "SELECT alert_id FROM security_insight_state WHERE insight_key = 'risky_port:22'"
        )
        row = await cursor.fetchone()
        assert row is not None
        assert row["alert_id"] == 5

        await db.close()

    @pytest.mark.asyncio
    async def test_v7_repoints_duplicate_insight_before_fk_delete(self, tmp_path) -> None:
        """V7 repoints insight state before deleting an alert it references."""
        db = await self._setup_db_with_duplicates(tmp_path)
        await db.execute(
            "UPDATE security_insight_state SET alert_id = 1 "
            "WHERE insight_key = 'risky_port:22'"
        )
        await db.commit()
        await db.execute("PRAGMA foreign_keys = ON")
        assert (await (await db.execute("PRAGMA foreign_keys")).fetchone())[0] == 1

        await _apply_v7(db)

        row = await (
            await db.execute(
                "SELECT alert_id FROM security_insight_state "
                "WHERE insight_key = 'risky_port:22'"
            )
        ).fetchone()
        assert row["alert_id"] == 5
        assert list(await (await db.execute("PRAGMA foreign_key_check")).fetchall()) == []

        await db.close()

    @pytest.mark.asyncio
    async def test_v7_rolls_back_all_changes_when_version_write_fails(
        self, tmp_path
    ) -> None:
        """V7 restores all rows when a late migration statement fails."""
        db = await self._setup_db_with_duplicates(tmp_path)
        await db.execute("""
            CREATE TRIGGER fail_v7_version
            BEFORE INSERT ON schema_version
            WHEN NEW.version = 7
            BEGIN
                SELECT RAISE(ABORT, 'forced V7 version failure');
            END
        """)
        await db.commit()
        await db.execute("PRAGMA foreign_keys = ON")

        with pytest.raises(
            aiosqlite.IntegrityError, match="forced V7 version failure"
        ):
            await _apply_v7(db)

        alert_ids = [
            row["id"]
            for row in await (
                await db.execute("SELECT id FROM home_alerts ORDER BY id")
            ).fetchall()
        ]
        assert alert_ids == [1, 2, 3, 4, 5, 6]
        assert (
            await (
                await db.execute(
                    "SELECT COUNT(*) FROM schema_version WHERE version = 7"
                )
            ).fetchone()
        )[0] == 0

        await db.execute("DROP TRIGGER fail_v7_version")
        await _apply_v7(db)
        alert_ids = [
            row["id"]
            for row in await (
                await db.execute("SELECT id FROM home_alerts ORDER BY id")
            ).fetchall()
        ]
        assert alert_ids == [5, 6]

        await db.close()

    @pytest.mark.asyncio
    async def test_v7_idempotent(self, tmp_path) -> None:
        """Running V7 migration twice doesn't fail or delete more data."""
        db = await self._setup_db_with_duplicates(tmp_path)

        await _apply_v7(db)
        count_after_first = (
            await (await db.execute("SELECT COUNT(*) FROM home_alerts")).fetchone()
        )[0]

        # Run again -- should be a no-op
        await _apply_v7(db)
        count_after_second = (
            await (await db.execute("SELECT COUNT(*) FROM home_alerts")).fetchone()
        )[0]

        assert count_after_first == count_after_second == 2

        await db.close()

    @pytest.mark.asyncio
    async def test_v7_no_duplicates_is_noop(self, tmp_path) -> None:
        """V7 migration is a no-op when there are no duplicates."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        # Fresh DB with no alerts -- V7 should have no effect
        cursor = await db.execute("SELECT COUNT(*) FROM home_alerts")
        assert (await cursor.fetchone())[0] == 0

        await db.close()

    @pytest.mark.asyncio
    async def test_v7_preserves_incident_alerts(self, tmp_path) -> None:
        """V7 migration doesn't touch alerts that belong to incidents."""
        db = await self._setup_db_with_duplicates(tmp_path)

        # Create an incident and assign some duplicate SSH alerts to it
        await db.execute(
            "INSERT INTO incidents "
            "(source_ip, status, severity, alert_count, first_alert_at, last_alert_at) "
            "VALUES ('192.168.1.10', 'active', 'medium', 2, '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z')"
        )
        # Assign first two SSH alerts to the incident
        await db.execute("UPDATE home_alerts SET incident_id = 1 WHERE id IN (1, 2)")
        await db.commit()

        await _apply_v7(db)

        # Incident alerts should still exist (2 incident + 1 standalone SSH + 1 HTTP = 4)
        cursor = await db.execute("SELECT COUNT(*) FROM home_alerts")
        total = (await cursor.fetchone())[0]
        assert total == 4

        # The 2 incident alerts should be preserved
        cursor = await db.execute(
            "SELECT COUNT(*) FROM home_alerts WHERE incident_id IS NOT NULL"
        )
        assert (await cursor.fetchone())[0] == 2

        await db.close()


class TestMigrationV8:
    """Test V8 migration: consolidate per-device alerts into grouped alerts."""

    async def _setup_db_with_per_device_alerts(self, tmp_path):
        """Create a DB at V7 and seed it with per-device security alerts."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        # Roll back to V7 so we can test V8 migration explicitly
        await db.execute("DELETE FROM schema_version WHERE version = 8")
        # Remove V8 columns (we need to re-create without them for a true test)
        # Since SQLite doesn't support DROP COLUMN, we'll just set them to NULL
        # and clear the issue_key so the migration thinks they're unmigrated
        await db.commit()

        # Insert devices
        for i in range(1, 4):
            await db.execute(
                "INSERT INTO devices (id, ip_address, mac_address, first_seen, last_seen) "
                "VALUES (?, ?, ?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
                (i, f"192.168.1.{10 + i}", f"AA:BB:CC:DD:EE:{i:02X}"),
            )

        # Insert 3 per-device SSH alerts (should be consolidated into 1 grouped alert)
        for i in range(1, 4):
            detail = json.dumps({
                "device_id": i,
                "port": 22,
                "service_name": "SSH",
                "risk_description": "SSH on IoT devices uses default credentials.",
                "remediation_steps": "Disable SSH or change password.",
            })
            await db.execute(
                "INSERT INTO home_alerts "
                "(alert_type, severity, title, detail, source_ip, source_mac, "
                " device_id, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "security.port_risk",
                    "medium",
                    f"SSH open on 192.168.1.{10 + i}",
                    detail,
                    f"192.168.1.{10 + i}",
                    f"AA:BB:CC:DD:EE:{i:02X}",
                    i,
                    f"2026-01-0{i}T00:00:00Z",
                ),
            )

        # Insert 1 FTP alert (different issue, should be its own group)
        ftp_detail = json.dumps({
            "device_id": 1,
            "port": 21,
            "service_name": "FTP",
            "risk_description": "FTP transmits in plaintext.",
            "remediation_steps": "Disable FTP.",
        })
        await db.execute(
            "INSERT INTO home_alerts "
            "(alert_type, severity, title, detail, source_ip, device_id, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                "security.port_risk",
                "medium",
                "FTP open on 192.168.1.11",
                ftp_detail,
                "192.168.1.11",
                1,
                "2026-01-04T00:00:00Z",
            ),
        )

        # Insert a non-port-risk alert (should be untouched)
        await db.execute(
            "INSERT INTO home_alerts "
            "(alert_type, severity, title, detail, source_ip, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                "device.new",
                "medium",
                "New device detected",
                json.dumps({"info": "new device"}),
                "192.168.1.50",
                "2026-01-05T00:00:00Z",
            ),
        )

        # Add insight_state entries
        await db.execute(
            "INSERT INTO security_insight_state "
            "(device_id, insight_key, alert_id, created_at) "
            "VALUES (?, ?, ?, ?)",
            (1, "risky_port:22", 1, "2026-01-01T00:00:00Z"),
        )
        await db.execute(
            "INSERT INTO security_insight_state "
            "(device_id, insight_key, alert_id, created_at) "
            "VALUES (?, ?, ?, ?)",
            (2, "risky_port:22", 2, "2026-01-02T00:00:00Z"),
        )

        await db.commit()
        return db

    @pytest.mark.asyncio
    async def test_v8_adds_grouped_alert_columns(self, tmp_path) -> None:
        """V8 migration adds issue_key, affected_devices, device_count,
        risk_description, remediation columns."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        # Verify columns exist by inserting an alert with grouped fields
        await db.execute(
            "INSERT INTO home_alerts (alert_type, severity, title, detail, "
            "issue_key, affected_devices, device_count, risk_description, remediation, "
            "created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "security.port_risk", "medium", "SSH open on 2 devices",
                json.dumps({"port": 22}), "port_risk:ssh:22",
                json.dumps([{"device_id": 1, "ip_address": "192.168.1.10"}]),
                2, "SSH is risky", "Disable SSH",
                "2026-01-01T00:00:00Z",
            ),
        )
        cursor = await db.execute(
            "SELECT issue_key, device_count, risk_description, remediation "
            "FROM home_alerts WHERE issue_key = 'port_risk:ssh:22'"
        )
        row = await cursor.fetchone()
        assert row["issue_key"] == "port_risk:ssh:22"
        assert row["device_count"] == 2
        assert row["risk_description"] == "SSH is risky"
        assert row["remediation"] == "Disable SSH"

        await db.close()


    @pytest.mark.asyncio
    async def test_v8_consolidates_per_device_alerts(self, tmp_path) -> None:
        """V8 migration consolidates 3 SSH per-device alerts into 1 grouped alert."""
        db = await self._setup_db_with_per_device_alerts(tmp_path)

        # Before: 3 SSH + 1 FTP + 1 device.new = 5 alerts
        cursor = await db.execute("SELECT COUNT(*) FROM home_alerts")
        assert (await cursor.fetchone())[0] == 5

        await _apply_v8(db)

        # After: 1 grouped SSH + 1 grouped FTP + 1 device.new = 3 alerts
        cursor = await db.execute("SELECT COUNT(*) FROM home_alerts")
        assert (await cursor.fetchone())[0] == 3

        # The SSH grouped alert should have issue_key and device_count=3
        cursor = await db.execute(
            "SELECT * FROM home_alerts WHERE issue_key = 'port_risk:ssh:22'"
        )
        row = await cursor.fetchone()
        assert row is not None
        assert row["device_count"] == 3
        assert "3 devices" in row["title"]
        assert row["source_ip"] is None  # nulled for grouped alerts
        assert row["device_id"] is None  # nulled for grouped alerts

        # Verify affected_devices JSON
        affected = json.loads(row["affected_devices"])
        assert len(affected) == 3
        device_ids = {d["device_id"] for d in affected}
        assert device_ids == {1, 2, 3}

        # The FTP grouped alert should exist too
        cursor = await db.execute(
            "SELECT * FROM home_alerts WHERE issue_key = 'port_risk:ftp:21'"
        )
        row = await cursor.fetchone()
        assert row is not None
        assert row["device_count"] == 1

        # The device.new alert should be untouched
        cursor = await db.execute(
            "SELECT * FROM home_alerts WHERE alert_type = 'device.new'"
        )
        row = await cursor.fetchone()
        assert row is not None
        assert row["issue_key"] is None

        await db.close()

    @pytest.mark.asyncio
    async def test_v8_updates_insight_state_references(self, tmp_path) -> None:
        """V8 migration updates insight_state to point to the surviving grouped alert."""
        db = await self._setup_db_with_per_device_alerts(tmp_path)

        await _apply_v8(db)

        # Find the surviving SSH grouped alert
        cursor = await db.execute(
            "SELECT id FROM home_alerts WHERE issue_key = 'port_risk:ssh:22'"
        )
        winner = await cursor.fetchone()
        winner_id = winner["id"]

        # Both insight_state entries should now reference the winner
        cursor = await db.execute(
            "SELECT alert_id FROM security_insight_state WHERE insight_key = 'risky_port:22'"
        )
        rows = await cursor.fetchall()
        for row in rows:
            assert row["alert_id"] == winner_id

        await db.close()

    @pytest.mark.asyncio
    async def test_v8_repoints_insights_before_fk_delete(self, tmp_path) -> None:
        """V8 repoints insight state before deleting grouped-alert losers."""
        db = await self._setup_db_with_per_device_alerts(tmp_path)
        await db.execute("PRAGMA foreign_keys = ON")
        assert (await (await db.execute("PRAGMA foreign_keys")).fetchone())[0] == 1

        await _apply_v8(db)

        rows = list(
            await (
                await db.execute(
                    "SELECT alert_id FROM security_insight_state "
                    "WHERE insight_key = 'risky_port:22' ORDER BY device_id"
                )
            ).fetchall()
        )
        assert [row["alert_id"] for row in rows] == [3, 3]
        assert list(await (await db.execute("PRAGMA foreign_key_check")).fetchall()) == []

        await db.close()

    @pytest.mark.asyncio
    async def test_v8_rolls_back_all_changes_when_version_write_fails(
        self, tmp_path
    ) -> None:
        """V8 restores all rows when a late migration statement fails."""
        db = await self._setup_db_with_per_device_alerts(tmp_path)
        await db.execute(
            "UPDATE security_insight_state SET alert_id = 3 "
            "WHERE insight_key = 'risky_port:22'"
        )
        await db.execute("""
            CREATE TRIGGER fail_v8_version
            BEFORE INSERT ON schema_version
            WHEN NEW.version = 8
            BEGIN
                SELECT RAISE(ABORT, 'forced V8 version failure');
            END
        """)
        await db.commit()
        await db.execute("PRAGMA foreign_keys = ON")

        with pytest.raises(
            aiosqlite.IntegrityError, match="forced V8 version failure"
        ):
            await _apply_v8(db)

        rows = list(
            await (
                await db.execute(
                    "SELECT id, issue_key FROM home_alerts ORDER BY id"
                )
            ).fetchall()
        )
        assert [(row["id"], row["issue_key"]) for row in rows] == [
            (1, None),
            (2, None),
            (3, None),
            (4, None),
            (5, None),
        ]
        assert (
            await (
                await db.execute(
                    "SELECT COUNT(*) FROM schema_version WHERE version = 8"
                )
            ).fetchone()
        )[0] == 0

        await db.execute("DROP TRIGGER fail_v8_version")
        await _apply_v8(db)
        assert (
            await (await db.execute("SELECT COUNT(*) FROM home_alerts")).fetchone()
        )[0] == 3

        await db.close()

    @pytest.mark.asyncio
    async def test_v8_idempotent(self, tmp_path) -> None:
        """Running V8 migration twice doesn't fail or corrupt data."""
        db = await self._setup_db_with_per_device_alerts(tmp_path)

        await _apply_v8(db)
        count_after_first = (
            await (await db.execute("SELECT COUNT(*) FROM home_alerts")).fetchone()
        )[0]

        # Run again — should be a no-op (all alerts already have issue_key)
        await _apply_v8(db)
        count_after_second = (
            await (await db.execute("SELECT COUNT(*) FROM home_alerts")).fetchone()
        )[0]

        assert count_after_first == count_after_second == 3

        await db.close()

    @pytest.mark.asyncio
    async def test_v8_creates_issue_key_index(self, tmp_path) -> None:
        """V8 migration creates the idx_alerts_issue_key index."""
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        cursor = await db.execute(
            "SELECT name FROM sqlite_master WHERE type='index' "
            "AND name='idx_alerts_issue_key'"
        )
        row = await cursor.fetchone()
        assert row is not None

        await db.close()


class TestMigrationV10:
    """Test V10 normalized mDNS-label uniqueness and V9 reconciliation."""

    @staticmethod
    async def _setup_v9_collision(tmp_path):
        db = await connect_database(str(tmp_path / "v9-collision.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        await db.execute(
            "DROP INDEX idx_decoy_hosts_active_mdns_label_nocase"
        )
        await db.execute("DELETE FROM schema_version WHERE version = 10")

        now = "2026-01-01T00:00:00Z"
        await db.executemany(
            """INSERT INTO decoy_hosts
               (id, hostname, bind_address, tls_cert_pem, tls_key_pem,
                created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            [
                (
                    10,
                    "server.local",
                    "192.168.1.200",
                    None,
                    None,
                    now,
                    now,
                ),
                (
                    20,
                    "server.localdomain",
                    "192.168.1.201",
                    "legacy-cert",
                    "legacy-key",
                    now,
                    now,
                ),
            ],
        )
        await db.executemany(
            """INSERT INTO decoys
               (id, name, decoy_type, bind_address, port, status, config,
                created_at, updated_at, host_id, protocol, service_name,
                is_primary)
               VALUES (?, ?, 'mimic', ?, 443, 'active', ?, ?, ?, ?,
                       'tcp', 'https', 1)""",
            [
                (
                    100,
                    "server.local",
                    "192.168.1.200",
                    json.dumps({"mdns_hostname": "server"}),
                    now,
                    now,
                    10,
                ),
                (
                    200,
                    "server.localdomain",
                    "192.168.1.201",
                    json.dumps({"mdns_hostname": "server"}),
                    now,
                    now,
                    20,
                ),
            ],
        )
        await db.commit()
        return db

    @pytest.mark.asyncio
    async def test_v10_reconciles_v9_suffix_collision_deterministically(
        self,
        tmp_path,
    ) -> None:
        db = await self._setup_v9_collision(tmp_path)

        await _apply_v10(db)

        hosts = list(
            await (
                await db.execute(
                    """SELECT id, hostname, tls_cert_pem, tls_key_pem
                       FROM decoy_hosts
                       ORDER BY id"""
                )
            ).fetchall()
        )
        assert [(row["id"], row["hostname"]) for row in hosts] == [
            (10, "server.local"),
            (20, "server-20.localdomain"),
        ]
        assert hosts[1]["tls_cert_pem"] != "legacy-cert"
        assert hosts[1]["tls_key_pem"] != "legacy-key"

        service = await (
            await db.execute(
                "SELECT name, config FROM decoys WHERE id = 200"
            )
        ).fetchone()
        assert service["name"] == "server-20.localdomain"
        assert json.loads(service["config"])["mdns_hostname"] == "server-20"
        assert (
            await (
                await db.execute(
                    "SELECT COUNT(*) FROM schema_version WHERE version = 10"
                )
            ).fetchone()
        )[0] == 1

        await _apply_v10(db)
        assert (
            await (
                await db.execute(
                    "SELECT hostname FROM decoy_hosts WHERE id = 20"
                )
            ).fetchone()
        )["hostname"] == "server-20.localdomain"
        await db.close()

    @pytest.mark.asyncio
    async def test_v10_reserves_later_legacy_labels_when_renaming(
        self,
        tmp_path,
    ) -> None:
        db = await self._setup_v9_collision(tmp_path)
        now = "2026-01-01T00:00:00Z"
        await db.execute(
            """INSERT INTO decoy_hosts
               (id, hostname, bind_address, created_at, updated_at)
               VALUES (30, 'server-20.local', '192.168.1.202', ?, ?)""",
            (now, now),
        )
        await db.commit()

        await _apply_v10(db)

        hosts = list(
            await (
                await db.execute(
                    "SELECT id, hostname FROM decoy_hosts ORDER BY id"
                )
            ).fetchall()
        )
        assert [(row["id"], row["hostname"]) for row in hosts] == [
            (10, "server.local"),
            (20, "server-20-2.localdomain"),
            (30, "server-20.local"),
        ]
        await db.close()

    @pytest.mark.asyncio
    async def test_v10_two_phase_rename_handles_occupied_final_name(
        self,
        tmp_path,
    ) -> None:
        db = await self._setup_v9_collision(tmp_path)
        now = "2026-01-01T00:00:00Z"
        await db.execute(
            """INSERT INTO decoy_hosts
               (id, hostname, bind_address, created_at, updated_at)
               VALUES (5, 'server.local.', '192.168.1.202', ?, ?)""",
            (now, now),
        )
        await db.commit()

        await _apply_v10(db)

        hosts = list(
            await (
                await db.execute(
                    "SELECT id, hostname FROM decoy_hosts ORDER BY id"
                )
            ).fetchall()
        )
        assert [(row["id"], row["hostname"]) for row in hosts] == [
            (5, "server.local"),
            (10, "server-10.local"),
            (20, "server-20.localdomain"),
        ]
        await db.close()

    @pytest.mark.asyncio
    async def test_v10_index_enforces_normalized_active_label(
        self,
        tmp_path,
    ) -> None:
        db = await self._setup_v9_collision(tmp_path)
        await _apply_v10(db)
        now = "2026-01-01T00:00:00Z"

        with pytest.raises(aiosqlite.IntegrityError):
            await db.execute(
                """INSERT INTO decoy_hosts
                   (hostname, bind_address, created_at, updated_at)
                   VALUES ('SERVER.', '192.168.1.202', ?, ?)""",
                (now, now),
            )

        await db.execute(
            """INSERT INTO decoy_hosts
               (hostname, bind_address, retired_at, created_at, updated_at)
               VALUES ('SERVER.localdomain.', '192.168.1.203', ?, ?, ?)""",
            (now, now, now),
        )
        await db.rollback()
        await db.close()


class TestMigrationV13:
    """V13: devices.trusted_scanner, the operator's own-scanner flag."""

    @pytest.mark.asyncio
    async def test_v13_adds_trusted_scanner_defaulting_to_false(self, tmp_path) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        await db.execute(
            "INSERT INTO devices (ip_address, first_seen, last_seen) "
            "VALUES ('192.168.1.1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        cursor = await db.execute("SELECT trusted_scanner FROM devices WHERE ip_address = '192.168.1.1'")
        assert (await cursor.fetchone())["trusted_scanner"] == 0
        await db.close()

    @pytest.mark.asyncio
    async def test_v13_applies_to_a_v12_database_and_is_idempotent(self, tmp_path) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        # Roll back the version records and the later schema to simulate a
        # 2.1.x database.
        await db.execute("DELETE FROM schema_version WHERE version >= 13")
        await db.execute("ALTER TABLE devices DROP COLUMN trusted_scanner")
        await db.execute("DROP TABLE network_identity_pins")
        await db.execute("DROP TABLE name_probe_observations")
        await db.execute("DROP TABLE name_probe_history")
        await db.commit()

        await apply_migrations(db)
        await apply_migrations(db)

        cursor = await db.execute("PRAGMA table_info(devices)")
        columns = {row["name"] for row in await cursor.fetchall()}
        assert "trusted_scanner" in columns
        cursor = await db.execute("SELECT MAX(version) FROM schema_version")
        assert (await cursor.fetchone())[0] == SCHEMA_VERSION
        await db.close()


class TestMigrationV20:
    """V20: durable alert delivery."""

    @pytest.mark.asyncio
    async def test_v20_creates_the_delivery_tables(self, tmp_path) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        await apply_migrations(db)
        for table in ("alert_deliveries", "alert_delivery_methods", "alert_delivery_watermark"):
            cursor = await db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
            )
            assert await cursor.fetchone() is not None, table
        await db.close()

    @pytest.mark.asyncio
    async def test_v20_starts_the_watermark_at_existing_events(self, tmp_path) -> None:
        """Upgrading must not resend every historical alert."""
        db = await connect_database(str(tmp_path / "test.db"))
        await apply_migrations(db)
        for _ in range(3):
            await db.execute(
                "INSERT INTO events (event_type, payload) VALUES ('alert.new', '{}')"
            )
        await db.execute("DELETE FROM schema_version WHERE version >= 20")
        # Every table V20 and later made, children first.
        for table in (
            "alert_delivery_levels", "alert_delivery_notified", "alert_delivery_episodes",
            "alert_delivery_held", "alert_deliveries", "alert_delivery_methods",
            "alert_delivery_watermark",
        ):
            await db.execute(f"DROP TABLE {table}")
        await db.commit()

        await apply_migrations(db)
        await apply_migrations(db)

        cursor = await db.execute("SELECT last_seq FROM alert_delivery_watermark")
        assert (await cursor.fetchone())[0] == 3
        cursor = await db.execute("SELECT MAX(version) FROM schema_version")
        assert (await cursor.fetchone())[0] == SCHEMA_VERSION
        await db.close()

    @pytest.mark.asyncio
    async def test_v20_allows_one_pending_row_per_alert_and_method(self, tmp_path) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        await apply_migrations(db)
        await db.execute(
            "INSERT INTO home_alerts (id, alert_type, severity, title, detail) "
            "VALUES (1, 'decoy.trip', 'high', 't', '{}')"
        )
        insert = (
            "INSERT INTO alert_deliveries (alert_id, method, event_type, event_seq, state, "
            "next_attempt_at, raised_at, enqueued_at) "
            "VALUES (1, 'slack', 'alert.new', 1, ?, 'x', 'x', 'x')"
        )
        await db.execute(insert, ("pending",))
        await db.execute(insert, ("delivered",))
        with pytest.raises(aiosqlite.IntegrityError):
            await db.execute(insert, ("pending",))
        await db.close()


class TestMigrationV23:
    """V23: the delivery state machine for the durable alert outbox."""

    @staticmethod
    async def _v22_database(path, monkeypatch) -> aiosqlite.Connection:
        from squirrelops_home_sensor.db import migrations

        real = list(migrations._MIGRATIONS)
        monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] <= 22])
        db = await connect_database(str(path))
        db.row_factory = aiosqlite.Row
        await db.execute("PRAGMA foreign_keys = ON")
        await apply_migrations(db)
        monkeypatch.setattr(migrations, "_MIGRATIONS", real)
        return db

    @pytest.mark.asyncio
    async def test_v23_creates_the_state_machine_tables(self, tmp_path) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        for table in (
            "alert_delivery_notified", "alert_delivery_episodes",
            "alert_delivery_held", "alert_delivery_levels",
        ):
            cursor = await db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
            )
            assert await cursor.fetchone() is not None, table
        cursor = await db.execute("PRAGMA table_info(alert_deliveries)")
        columns = {row["name"] for row in await cursor.fetchall()}
        assert {"episode", "raised_at"} <= columns
        assert not {"notified_severity", "notified_title"} & columns
        cursor = await db.execute("PRAGMA table_info(alert_delivery_methods)")
        columns = {row["name"] for row in await cursor.fetchall()}
        assert {"last_problem_at", "delivered_since_problem", "report_due"} <= columns
        cursor = await db.execute("SELECT MAX(version) FROM schema_version")
        assert (await cursor.fetchone())[0] == SCHEMA_VERSION
        cursor = await db.execute("SELECT 1 FROM schema_version WHERE version = 23")
        assert await cursor.fetchone() is not None
        await db.close()

    @pytest.mark.asyncio
    async def test_v23_allows_one_pending_and_one_sending_row_per_alert_and_method(
        self, tmp_path
    ) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        await apply_migrations(db)
        await db.execute(
            "INSERT INTO home_alerts (id, alert_type, severity, title, detail) "
            "VALUES (1, 'decoy.trip', 'high', 't', '{}')"
        )
        insert = (
            "INSERT INTO alert_deliveries (alert_id, method, event_type, event_seq, state, "
            "next_attempt_at, raised_at, enqueued_at) "
            "VALUES (1, 'slack', 'alert.new', 1, ?, 'x', 'x', 'x')"
        )
        await db.execute(insert, ("pending",))
        await db.execute(insert, ("sending",))
        with pytest.raises(aiosqlite.IntegrityError):
            await db.execute(insert, ("sending",))
        with pytest.raises(aiosqlite.IntegrityError):
            await db.execute(insert, ("pending",))
        await db.close()

    @pytest.mark.asyncio
    async def test_v23_carries_v22_delivery_state_over(self, tmp_path, monkeypatch) -> None:
        """Rows keep their ids and states; what each method was told, the
        alert's episode, the open rows' severities, and each method's last
        problem move to where retention cannot erase them."""
        db = await self._v22_database(tmp_path / "v22.db", monkeypatch)
        try:
            cursor = await db.execute("SELECT MAX(version) FROM schema_version")
            assert (await cursor.fetchone())[0] == 22
            await db.executescript(
                """
                INSERT INTO home_alerts (id, alert_type, severity, title, detail, read_at)
                VALUES (1, 'decoy.trip', 'high', 'open', '{}', NULL),
                       (2, 'decoy.trip', 'low', 'dismissed', '{}', '2026-12-04T09:00:00Z');
                INSERT INTO events (seq, event_type, payload) VALUES
                    (1, 'alert.new', '{"id": 1, "severity": "high", "title": "open"}'),
                    (2, 'alert.updated', '{"id": 1, "severity": "critical", "title": "open"}'),
                    (3, 'alert.new', '{"id": 2, "severity": "low", "title": "dismissed"}');
                INSERT INTO alert_deliveries
                    (id, alert_id, method, event_type, event_seq, state, attempts,
                     next_attempt_at, enqueued_at, delivered_at, finished_at,
                     notified_severity, notified_title)
                VALUES
                    (1, 1, 'webhook', 'alert.new', 1, 'delivered', 1, 'x',
                     '2026-12-04T08:00:00.000000Z', '2026-12-04T08:00:01.000000Z',
                     '2026-12-04T08:00:01.000000Z', 'high', 'open'),
                    (2, 1, 'webhook', 'alert.updated', 2, 'pending', 2, 'x',
                     '2026-12-04T08:10:00.000000Z', NULL, NULL, NULL, NULL),
                    (3, 2, 'webhook', 'alert.new', 3, 'expired', 0, 'x',
                     '2026-12-03T08:00:00.000000Z', NULL, '2026-12-04T08:20:00.000000Z',
                     NULL, NULL);
                INSERT INTO alert_delivery_methods
                    (method, consecutive_failures, last_delivered_at)
                VALUES ('webhook', 0, '2026-12-04T08:00:01.000000Z');
                """
            )
            await db.commit()

            await apply_migrations(db)
            await apply_migrations(db)

            cursor = await db.execute(
                "SELECT id, state, episode, raised_at, attempts FROM alert_deliveries ORDER BY id"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [
                (1, "delivered", 1, "2026-12-04T08:00:00.000000Z", 1),
                (2, "pending", 1, "2026-12-04T08:10:00.000000Z", 2),
                (3, "expired", 1, "2026-12-03T08:00:00.000000Z", 0),
            ]
            cursor = await db.execute(
                "SELECT alert_id, method, episode, event_seq, severity, title, certain "
                "FROM alert_delivery_notified"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [
                (1, "webhook", 1, 1, "high", "open", 1)
            ]
            cursor = await db.execute(
                "SELECT alert_id, episode, open FROM alert_delivery_episodes ORDER BY alert_id"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [(1, 1, 1), (2, 1, 0)]
            cursor = await db.execute(
                "SELECT delivery_id, severity, event_seq FROM alert_delivery_levels"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [(2, "critical", 2)]
            # The expiry has no success after it and no alert reporting it:
            # the first pass reports it.
            cursor = await db.execute(
                "SELECT last_problem_at, delivered_since_problem, report_due "
                "FROM alert_delivery_methods WHERE method = 'webhook'"
            )
            assert tuple(await cursor.fetchone()) == ("2026-12-04T08:20:00.000000Z", 0, 1)
            cursor = await db.execute("PRAGMA foreign_key_check")
            assert await cursor.fetchall() == []
            cursor = await db.execute("PRAGMA integrity_check")
            assert (await cursor.fetchone())[0] == "ok"
        finally:
            await db.close()


class TestMigrationV23Carryover:
    """V22 data that V23 must carry over without losing an owed notice or a
    reported loss (third release review of 2.3.0, at 93de279)."""

    NOW = "2026-12-04T10:00:00.000000Z"

    @staticmethod
    def _clock():
        from datetime import UTC, datetime

        return datetime(2026, 12, 4, 10, 0, tzinfo=UTC)

    @staticmethod
    def _dispatcher(db, received, *, min_severity="low"):
        from squirrelops_home_sensor.alerts.dispatcher import AlertDispatcher

        async def webhook(payload):
            received.append(payload)

        return AlertDispatcher(
            [{"name": "webhook", "handler": webhook, "min_severity": min_severity}],
            db=db, clock=TestMigrationV23Carryover._clock,
        )

    @pytest.mark.asyncio
    async def test_v23_starts_with_plain_text_alert_detail(self, tmp_path, monkeypatch) -> None:
        """Finding 5. ``home_alerts.detail`` is free text in V22, and an unread
        alert with plain-text detail and delivery history made V23's
        ``json_extract`` raise ``malformed JSON``: the migration stopped at
        V22 and the sensor could not start."""
        db = await TestMigrationV23._v22_database(tmp_path / "v22.db", monkeypatch)
        try:
            await db.executescript(
                """
                INSERT INTO home_alerts (id, alert_type, severity, title, detail, read_at)
                VALUES (1, 'device.new', 'medium', 'New device', 'Seen on the network', NULL),
                       (2, 'device.new', 'medium', 'Old device', 'not json {', '2026-12-04T09:00:00Z');
                INSERT INTO events (seq, event_type, payload) VALUES
                    (1, 'alert.new', '{"id": 1, "severity": "medium", "title": "New device"}'),
                    (2, 'alert.new', '{"id": 2, "severity": "medium", "title": "Old device"}');
                INSERT INTO alert_deliveries
                    (id, alert_id, method, event_type, event_seq, state, attempts,
                     next_attempt_at, enqueued_at)
                VALUES (1, 1, 'webhook', 'alert.new', 1, 'pending', 0, 'x',
                        '2026-12-04T09:59:00.000000Z'),
                       (2, 2, 'webhook', 'alert.new', 2, 'pending', 0, 'x',
                        '2026-12-04T09:59:00.000000Z');
                """
            )
            await db.commit()

            await apply_migrations(db)

            cursor = await db.execute("SELECT MAX(version) FROM schema_version")
            assert (await cursor.fetchone())[0] == SCHEMA_VERSION
            cursor = await db.execute(
                "SELECT alert_id, episode, open FROM alert_delivery_episodes ORDER BY alert_id"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [(1, 1, 1), (2, 1, 0)]
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v23_keeps_a_critical_a_v22_row_folded_before_a_low_update(
        self, tmp_path, monkeypatch
    ) -> None:
        """Finding 6. A V22 pending row folded a Critical event and then a Low
        update, both still in the log. V23 recorded the row's severity from
        its latest event alone, so with the webhook minimum at High the
        dispatcher found no earlier event it takes and cancelled the row as
        ``BelowMinimum``: the Critical alert was never sent or reported."""
        db = await TestMigrationV23._v22_database(tmp_path / "v22.db", monkeypatch)
        try:
            await db.executescript(
                """
                INSERT INTO home_alerts (id, alert_type, severity, title, detail)
                VALUES (1, 'decoy.trip', 'low', 'Write activity', '{}'),
                       (2, 'decoy.trip', 'critical', 'Other alert', '{}');
                INSERT INTO events (seq, event_type, payload, created_at) VALUES
                    (1, 'alert.new', '{"id": 2, "severity": "critical", "title": "Other alert"}',
                     '2026-12-04T09:40:00.000Z'),
                    (2, 'alert.new', '{"id": 1, "severity": "critical", "title": "Write activity"}',
                     '2026-12-04T09:50:00.000Z'),
                    (3, 'alert.updated', '{"id": 1, "severity": "low", "title": "Write activity"}',
                     '2026-12-04T09:55:00.000Z');
                INSERT INTO alert_deliveries
                    (id, alert_id, method, event_type, event_seq, state, attempts,
                     next_attempt_at, enqueued_at)
                VALUES (1, 1, 'webhook', 'alert.new', 3, 'pending', 1,
                        '2026-12-04T09:51:00.000000Z', '2026-12-04T09:50:00.100000Z');
                UPDATE alert_delivery_watermark SET last_seq = 3;
                """
            )
            await db.commit()

            await apply_migrations(db)

            cursor = await db.execute(
                "SELECT severity, event_seq FROM alert_delivery_levels "
                "WHERE delivery_id = 1 ORDER BY event_seq"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [
                ("critical", 2), ("low", 3)
            ]
            received: list[dict] = []
            await self._dispatcher(db, received, min_severity="high").drain_once()
            cursor = await db.execute("SELECT state, last_error FROM alert_deliveries WHERE id = 1")
            assert tuple(await cursor.fetchone()) == ("delivered", None)
            assert [(p["id"], p["severity"], p["event_type"]) for p in received] == [
                (1, "critical", "alert.new")
            ]
        finally:
            await db.close()

    @staticmethod
    async def _v22_replay(
        path, events: list[tuple[str, dict, str]], at: str, *, min_severity: str = "low"
    ) -> None:
        """Run the released V22 dispatcher's restart replay over ``events``.

        Each event is ``(event_type, payload, created_at)``. The V22 sensor
        restarts at ``at`` with the webhook's minimum severity at
        ``min_severity``, replays every alert event above its watermark into
        its outbox, and stops before any send completes, leaving the
        delivery rows exactly as V22 wrote them.
        """
        import asyncio
        from datetime import datetime

        from tests.legacy.v22_delivery.dispatcher import AlertDispatcher as V22Dispatcher

        db = await aiosqlite.connect(str(path))
        db.row_factory = aiosqlite.Row
        try:
            await db.execute("PRAGMA foreign_keys = ON")
            for event_type, payload, created_at in events:
                await db.execute(
                    "INSERT INTO events (event_type, payload, created_at) VALUES (?, ?, ?)",
                    (event_type, json.dumps(payload), created_at),
                )
            await db.commit()

            sending = asyncio.Event()

            async def webhook(payload):
                sending.set()
                await asyncio.Event().wait()

            restart = datetime.fromisoformat(at)
            dispatcher = V22Dispatcher(
                [{"name": "webhook", "handler": webhook, "min_severity": min_severity}],
                db=db, clock=lambda: restart,
            )
            await dispatcher.start()
            await asyncio.wait_for(sending.wait(), 5)
            await dispatcher.stop()
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v23_keeps_a_critical_the_v22_replay_folded_before_enqueue(
        self, tmp_path, monkeypatch
    ) -> None:
        """Fourth review, High 3. A V22 sensor down from 09:45 to 09:59 missed
        a Critical ``alert.new`` (09:50) and a Low update (09:55) of one alert.
        Its restart replay queued one webhook row for the Critical event and
        folded the Low update into it: one pending row, pointing at the Low
        event, queued at 09:59. V23 took the row's first event to be the last
        one raised before it was queued, the Low update, and dropped the
        Critical level; with the webhook minimum at High the dispatcher
        cancelled the row as ``BelowMinimum`` and the receiver heard nothing.
        Fails at d759416 with ``[('low', 2)] == [('critical', 1), ('low', 2)]``."""
        path = tmp_path / "v22.db"
        db = await TestMigrationV23._v22_database(path, monkeypatch)
        await db.execute(
            """INSERT INTO home_alerts (id, alert_type, severity, title, detail, created_at)
               VALUES (1, 'decoy.trip', 'low', 'Write activity', '{}',
                       '2026-12-04T09:50:00.000Z')"""
        )
        await db.commit()
        await db.close()
        await self._v22_replay(
            path,
            [
                ("alert.new", {"id": 1, "severity": "critical", "title": "Write activity"},
                 "2026-12-04T09:50:00.000Z"),
                ("alert.updated", {"id": 1, "severity": "low", "title": "Write activity"},
                 "2026-12-04T09:55:00.000Z"),
            ],
            at="2026-12-04T09:59:00+00:00",
        )

        db = await connect_database(str(path))
        try:
            cursor = await db.execute(
                "SELECT state, event_type, event_seq, enqueued_at FROM alert_deliveries"
            )
            # What V22 left: one pending row at the Low event, queued at 09:59.
            [(state, event_type, event_seq, enqueued_at)] = [
                tuple(row) for row in await cursor.fetchall()
            ]
            assert (state, event_type, event_seq) == ("pending", "alert.new", 2)
            assert enqueued_at.startswith("2026-12-04T09:59")

            await apply_migrations(db)

            cursor = await db.execute(
                "SELECT severity, event_seq FROM alert_delivery_levels ORDER BY event_seq"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [
                ("critical", 1), ("low", 2)
            ]
            cursor = await db.execute("SELECT raised_at FROM alert_deliveries")
            assert (await cursor.fetchone())[0].startswith("2026-12-04T09:50")
            received: list[dict] = []
            await self._dispatcher(db, received, min_severity="high").drain_once()
            cursor = await db.execute("SELECT state, last_error FROM alert_deliveries")
            assert tuple(await cursor.fetchone()) == ("delivered", None)
            assert [(p["id"], p["severity"], p["event_type"]) for p in received] == [
                (1, "critical", "alert.new")
            ]
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v23_ages_a_v22_replay_row_from_its_oldest_event(
        self, tmp_path, monkeypatch
    ) -> None:
        """Fourth review, Medium 7 (partial). The V22 replay folded an event
        raised 25 hours before the restart and a recent Low update into one
        row; V23 kept only the update's time, so the expired alert was sent
        as fresh. Fails at d759416: ``raised_at`` is the update's 09:55, and
        the row would be delivered."""
        path = tmp_path / "v22.db"
        db = await TestMigrationV23._v22_database(path, monkeypatch)
        await db.execute(
            """INSERT INTO home_alerts (id, alert_type, severity, title, detail, created_at)
               VALUES (1, 'decoy.trip', 'high', 'Decoy tripped', '{}',
                       '2026-12-03T08:58:00.000Z')"""
        )
        await db.commit()
        await db.close()
        await self._v22_replay(
            path,
            [
                ("alert.new", {"id": 1, "severity": "high", "title": "Decoy tripped"},
                 "2026-12-03T08:58:00.000Z"),
                ("alert.updated", {"id": 1, "severity": "high", "title": "Port scan"},
                 "2026-12-04T09:55:00.000Z"),
            ],
            at="2026-12-04T09:59:00+00:00",
        )

        db = await connect_database(str(path))
        try:
            await apply_migrations(db)
            cursor = await db.execute("SELECT raised_at FROM alert_deliveries")
            assert (await cursor.fetchone())[0].startswith("2026-12-03T08:58")
            received: list[dict] = []
            await self._dispatcher(db, received, min_severity="high").drain_once()
            cursor = await db.execute("SELECT state FROM alert_deliveries")
            assert (await cursor.fetchone())[0] == "expired"
            assert received == []
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v23_does_not_fold_an_event_v22_rejected_below_the_minimum(
        self, tmp_path, monkeypatch
    ) -> None:
        """Fifth review, High 1. The webhook minimum was High throughout. An
        alert was raised Low 25 hours before a V22 restart, which V22 did not
        queue, and updated to Critical five minutes before it, which V22
        queued: one pending row at the Critical update. V23 folded every
        event of the alert into the row, so ``raised_at`` moved back to the
        rejected Low and the first delivery pass expired the row: the
        Critical update was never sent. Only events V22 would have queued
        for the method (at or above its minimum at upgrade time) or the
        row's own event belong to the row."""
        path = tmp_path / "v22.db"
        db = await TestMigrationV23._v22_database(path, monkeypatch)
        await db.execute(
            """INSERT INTO home_alerts (id, alert_type, severity, title, detail, created_at)
               VALUES (1, 'decoy.trip', 'critical', 'Decoy tripped', '{}',
                       '2026-12-03T08:59:00.000Z')"""
        )
        await db.commit()
        await db.close()
        await self._v22_replay(
            path,
            [
                ("alert.new", {"id": 1, "severity": "low", "title": "Decoy tripped"},
                 "2026-12-03T08:59:00.000Z"),
                ("alert.updated", {"id": 1, "severity": "critical", "title": "Write activity"},
                 "2026-12-04T09:54:00.000Z"),
            ],
            at="2026-12-04T09:59:00+00:00",
            min_severity="high",
        )

        db = await connect_database(str(path))
        try:
            cursor = await db.execute(
                "SELECT state, event_type, event_seq FROM alert_deliveries"
            )
            # What V22 left: one pending row at the Critical update, nothing
            # for the Low event it rejected.
            assert [tuple(row) for row in await cursor.fetchall()] == [
                ("pending", "alert.updated", 2)
            ]

            await apply_migrations(db, delivery_min_severity={"webhook": "high"})

            cursor = await db.execute(
                "SELECT severity, event_seq FROM alert_delivery_levels ORDER BY event_seq"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [("critical", 2)]
            cursor = await db.execute("SELECT raised_at FROM alert_deliveries")
            assert (await cursor.fetchone())[0].startswith("2026-12-04T09:54")
            received: list[dict] = []
            await self._dispatcher(db, received, min_severity="high").drain_once()
            cursor = await db.execute("SELECT state, last_error FROM alert_deliveries")
            assert tuple(await cursor.fetchone()) == ("delivered", None)
            # The receiver was never told of this alert, so it is told afresh.
            assert [(p["id"], p["severity"], p["event_type"]) for p in received] == [
                (1, "critical", "alert.new")
            ]
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v23_folds_events_v22_queued_at_the_minimum_with_a_low_current_event(
        self, tmp_path, monkeypatch
    ) -> None:
        """V22 queued a Medium alert and folded a Critical and a Low update
        into one row while the webhook minimum was Low; the minimum is High
        at upgrade. The Critical meets it and the Low is the row's own event,
        so both stay with the row; the Medium does not, and the row is aged
        from the Critical, the earliest event the method still takes."""
        db = await TestMigrationV23._v22_database(tmp_path / "v22.db", monkeypatch)
        try:
            await db.executescript(
                """
                INSERT INTO home_alerts (id, alert_type, severity, title, detail)
                VALUES (1, 'decoy.trip', 'low', 'Write activity', '{}');
                INSERT INTO events (seq, event_type, payload, created_at) VALUES
                    (1, 'alert.new', '{"id": 1, "severity": "medium", "title": "Write activity"}',
                     '2026-12-04T09:40:00.000Z'),
                    (2, 'alert.updated', '{"id": 1, "severity": "critical", "title": "Write activity"}',
                     '2026-12-04T09:50:00.000Z'),
                    (3, 'alert.updated', '{"id": 1, "severity": "low", "title": "Write activity"}',
                     '2026-12-04T09:55:00.000Z');
                INSERT INTO alert_deliveries
                    (id, alert_id, method, event_type, event_seq, state, attempts,
                     next_attempt_at, enqueued_at)
                VALUES (1, 1, 'webhook', 'alert.updated', 3, 'pending', 1,
                        '2026-12-04T09:51:00.000000Z', '2026-12-04T09:50:00.100000Z');
                UPDATE alert_delivery_watermark SET last_seq = 3;
                """
            )
            await db.commit()

            await apply_migrations(db, delivery_min_severity={"webhook": "high"})

            cursor = await db.execute(
                "SELECT severity, event_seq FROM alert_delivery_levels "
                "WHERE delivery_id = 1 ORDER BY event_seq"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [
                ("critical", 2), ("low", 3)
            ]
            cursor = await db.execute("SELECT raised_at FROM alert_deliveries WHERE id = 1")
            assert (await cursor.fetchone())[0] == "2026-12-04T09:50:00.000000Z"
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_startup_migrations_take_the_minimums_from_the_config(
        self, tmp_path, monkeypatch
    ) -> None:
        """The sensor's startup migration reads each method's minimum from
        the config it starts with, set or not, push under either key; an
        invalid setting counts as V22's default, Low."""
        from squirrelops_home_sensor.__main__ import run_migrations
        from squirrelops_home_sensor.alerts.dispatcher import configured_min_severities

        config = {
            "alert_methods": {
                "webhook": {"enabled": True, "webhook_url": "", "min_severity": "high"},
                "apns": {"enabled": False, "min_severity": "medium"},
                "slack": {"enabled": False},
                "home_assistant": {"min_severity": "urgent"},
            }
        }
        assert configured_min_severities(config) == {
            "log": "low", "webhook": "high", "apns": "medium", "slack": "low",
            "home_assistant": "urgent",
        }
        assert configured_min_severities({"alert_methods": None}) == {"log": "low"}

        db = await TestMigrationV23._v22_database(tmp_path / "v22.db", monkeypatch)
        try:
            await db.executescript(
                """
                INSERT INTO home_alerts (id, alert_type, severity, title, detail)
                VALUES (1, 'decoy.trip', 'critical', 'Decoy tripped', '{}');
                INSERT INTO events (seq, event_type, payload, created_at) VALUES
                    (1, 'alert.new', '{"id": 1, "severity": "low", "title": "Decoy tripped"}',
                     '2026-12-03T08:59:00.000Z'),
                    (2, 'alert.updated', '{"id": 1, "severity": "critical", "title": "Write"}',
                     '2026-12-04T09:54:00.000Z');
                INSERT INTO alert_deliveries
                    (id, alert_id, method, event_type, event_seq, state, attempts,
                     next_attempt_at, enqueued_at)
                VALUES (1, 1, 'webhook', 'alert.updated', 2, 'pending', 0,
                        '2026-12-04T09:59:00.000000Z', '2026-12-04T09:59:00.000000Z'),
                       (2, 1, 'home_assistant', 'alert.updated', 2, 'pending', 0,
                        '2026-12-04T09:59:00.000000Z', '2026-12-04T09:59:00.000000Z');
                UPDATE alert_delivery_watermark SET last_seq = 2;
                """
            )
            await db.commit()

            await run_migrations(db, config)

            cursor = await db.execute(
                "SELECT id, raised_at FROM alert_deliveries ORDER BY id"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [
                (1, "2026-12-04T09:54:00.000000Z"),
                (2, "2026-12-03T08:59:00.000000Z"),
            ]
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v23_takes_a_rows_age_from_its_event(self, tmp_path, monkeypatch) -> None:
        """Finding 7. A V22 row queued a minute before the upgrade for an
        event raised 25 hours earlier. V23 copied ``enqueued_at`` into
        ``raised_at``, so the event was sent as fresh, with no late marker,
        after the 24-hour limit."""
        db = await TestMigrationV23._v22_database(tmp_path / "v22.db", monkeypatch)
        try:
            await db.executescript(
                """
                INSERT INTO home_alerts (id, alert_type, severity, title, detail)
                VALUES (1, 'decoy.trip', 'high', 'Decoy tripped', '{}');
                INSERT INTO events (seq, event_type, payload, created_at) VALUES
                    (1, 'alert.new', '{"id": 1, "severity": "high", "title": "Decoy tripped"}',
                     '2026-12-03T08:59:00.000Z');
                INSERT INTO alert_deliveries
                    (id, alert_id, method, event_type, event_seq, state, attempts,
                     next_attempt_at, enqueued_at)
                VALUES (1, 1, 'webhook', 'alert.new', 1, 'pending', 0,
                        '2026-12-04T09:59:00.000000Z', '2026-12-04T09:59:00.000000Z');
                UPDATE alert_delivery_watermark SET last_seq = 1;
                """
            )
            await db.commit()

            await apply_migrations(db)

            cursor = await db.execute("SELECT raised_at FROM alert_deliveries WHERE id = 1")
            assert (await cursor.fetchone())[0] == "2026-12-03T08:59:00.000000Z"
            received: list[dict] = []
            await self._dispatcher(db, received).drain_once()
            assert received == []
            cursor = await db.execute("SELECT state FROM alert_deliveries WHERE id = 1")
            assert (await cursor.fetchone())[0] == "expired"
            cursor = await db.execute(
                "SELECT COUNT(*) FROM home_alerts WHERE alert_type = 'system.delivery_failed'"
            )
            assert (await cursor.fetchone())[0] == 1
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v23_does_not_fold_an_event_an_earlier_pruned_row_carried(
        self, tmp_path, monkeypatch
    ) -> None:
        """The row before this one was delivered and pruned, so nothing
        bounds the folded events from below. V22 pruned a finished row seven
        days after it finished and expired a pending row a day after it was
        queued, so an event raised more than six days before this update row
        was queued belonged to the pruned row: the Critical event ten days
        before it must neither age this row nor be owed by it again."""
        db = await TestMigrationV23._v22_database(tmp_path / "v22.db", monkeypatch)
        try:
            await db.executescript(
                """
                INSERT INTO home_alerts (id, alert_type, severity, title, detail)
                VALUES (1, 'decoy.trip', 'low', 'Decoy tripped', '{}');
                INSERT INTO events (seq, event_type, payload, created_at) VALUES
                    (1, 'alert.new', '{"id": 1, "severity": "critical", "title": "Decoy tripped"}',
                     '2026-11-24T09:00:00.000Z'),
                    (2, 'alert.updated', '{"id": 1, "severity": "low", "title": "Decoy tripped"}',
                     '2026-12-04T09:50:00.000Z');
                INSERT INTO alert_deliveries
                    (id, alert_id, method, event_type, event_seq, state, attempts,
                     next_attempt_at, enqueued_at)
                VALUES (2, 1, 'webhook', 'alert.updated', 2, 'pending', 0,
                        '2026-12-04T09:50:00.200000Z', '2026-12-04T09:50:00.200000Z');
                """
            )
            await db.commit()

            await apply_migrations(db)

            cursor = await db.execute("SELECT raised_at FROM alert_deliveries WHERE id = 2")
            assert (await cursor.fetchone())[0] == "2026-12-04T09:50:00.000000Z"
            cursor = await db.execute(
                "SELECT severity, event_seq FROM alert_delivery_levels WHERE delivery_id = 2"
            )
            assert [tuple(row) for row in await cursor.fetchall()] == [("low", 2)]
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v23_reports_a_v22_loss_from_before_any_method_state(
        self, tmp_path, monkeypatch
    ) -> None:
        """Finding 8, first case. V22 dropped a row before the method had a
        row in ``alert_delivery_methods``; V23 only updated existing method
        rows, so the loss produced no report after the upgrade."""
        db = await TestMigrationV23._v22_database(tmp_path / "v22.db", monkeypatch)
        try:
            await db.executescript(
                """
                INSERT INTO home_alerts (id, alert_type, severity, title, detail)
                VALUES (1, 'decoy.trip', 'high', 'Decoy tripped', '{}');
                INSERT INTO alert_deliveries
                    (id, alert_id, method, event_type, event_seq, state, attempts,
                     next_attempt_at, enqueued_at, finished_at, last_error)
                VALUES (1, 1, 'webhook', 'alert.new', 9, 'dropped', 0, 'x',
                        '2026-12-04T09:00:00.000000Z', '2026-12-04T09:30:00.000000Z',
                        'QueueFull');
                """
            )
            await db.commit()

            await apply_migrations(db)

            cursor = await db.execute(
                "SELECT last_problem_at, delivered_since_problem, report_due "
                "FROM alert_delivery_methods WHERE method = 'webhook'"
            )
            assert tuple(await cursor.fetchone()) == ("2026-12-04T09:30:00.000000Z", 0, 1)
            received: list[dict] = []
            dispatcher = self._dispatcher(db, received)
            await dispatcher.drain_once()
            await dispatcher.drain_once()
            cursor = await db.execute(
                "SELECT title FROM home_alerts WHERE alert_type = 'system.delivery_failed'"
            )
            assert [row[0] for row in await cursor.fetchall()] == [
                "Automation Webhook alert delivery failed"
            ]
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v23_keeps_an_open_delivery_problem_open_until_a_new_success(
        self, tmp_path, monkeypatch
    ) -> None:
        """Finding 8, second case. V22 had pruned the dropped row, its open
        ``system.delivery_failed`` alert remained, and the method's only
        success was older than the loss. V23 inferred the problem state from
        rows alone, found none, and the first pass resolved the alert as
        "Delivery recovered" with no send since."""
        db = await TestMigrationV23._v22_database(tmp_path / "v22.db", monkeypatch)
        try:
            await db.executescript(
                """
                INSERT INTO home_alerts
                    (id, alert_type, severity, title, detail, issue_key, created_at)
                VALUES (1, 'system.delivery_failed', 'medium',
                        'Automation Webhook alert delivery failed',
                        '{"method": "webhook", "dropped_24h": 1}', 'delivery:webhook',
                        '2026-12-04T07:00:00.000000Z');
                INSERT INTO alert_delivery_methods
                    (method, consecutive_failures, last_delivered_at)
                VALUES ('webhook', 0, '2026-12-04T06:00:00.000000Z');
                """
            )
            await db.commit()

            await apply_migrations(db)

            cursor = await db.execute(
                "SELECT last_problem_at, delivered_since_problem "
                "FROM alert_delivery_methods WHERE method = 'webhook'"
            )
            assert tuple(await cursor.fetchone()) == ("2026-12-04T07:00:00.000000Z", 0)
            received: list[dict] = []
            await self._dispatcher(db, received).drain_once()
            cursor = await db.execute(
                "SELECT actioned_at, action_note FROM home_alerts WHERE id = 1"
            )
            assert tuple(await cursor.fetchone()) == (None, None)
        finally:
            await db.close()


class TestMigrationV18:
    """V18: drift tables and device_open_ports.banner_identity for known-device drift."""

    @pytest.mark.asyncio
    async def test_v18_creates_drift_tables(self, tmp_path) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        for table in ("device_port_events", "device_port_baselines"):
            cursor = await db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
            )
            assert await cursor.fetchone() is not None, table
        cursor = await db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_port_events_device'"
        )
        assert await cursor.fetchone() is not None
        cursor = await db.execute("PRAGMA table_info(device_open_ports)")
        assert "banner_identity" in {row[1] for row in await cursor.fetchall()}
        await db.close()

    @pytest.mark.asyncio
    async def test_v18_applies_to_a_populated_earlier_database_and_is_idempotent(
        self, tmp_path
    ) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        await db.execute(
            "INSERT INTO devices (id, ip_address, first_seen, last_seen) "
            "VALUES (1, '192.0.2.1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        await db.execute(
            "INSERT INTO device_open_ports (device_id, port, protocol, first_seen, last_seen) "
            "VALUES (1, 22, 'tcp', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        # Roll back to the schema before V18.
        await db.execute("DELETE FROM schema_version WHERE version >= 18")
        await db.execute("DROP TABLE device_port_events")
        await db.execute("DROP TABLE device_port_baselines")
        await db.execute("ALTER TABLE device_open_ports DROP COLUMN banner_identity")
        await db.commit()

        await apply_migrations(db)
        await apply_migrations(db)

        cursor = await db.execute("SELECT banner_identity FROM device_open_ports")
        assert (await cursor.fetchone())[0] is None

        cursor = await db.execute("SELECT COUNT(*) FROM device_open_ports")
        assert (await cursor.fetchone())[0] == 1
        cursor = await db.execute("SELECT COUNT(*) FROM device_port_baselines")
        assert (await cursor.fetchone())[0] == 0
        cursor = await db.execute("SELECT MAX(version) FROM schema_version")
        assert (await cursor.fetchone())[0] == SCHEMA_VERSION
        await db.close()

    @pytest.mark.asyncio
    async def test_v18_rejects_an_unknown_change_kind(self, tmp_path) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        await apply_migrations(db)
        await db.execute(
            "INSERT INTO devices (id, ip_address, first_seen, last_seen) "
            "VALUES (1, '192.0.2.1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
        )
        with pytest.raises(aiosqlite.IntegrityError):
            await db.execute(
                "INSERT INTO device_port_events (device_id, port, change, observed_at) "
                "VALUES (1, 22, 'flapped', '2026-01-01T00:00:00Z')"
            )
        await db.close()


class TestMigrationV19:
    """V19: port_mappings and exposure_audit_state for the internet exposure audit."""

    @pytest.mark.asyncio
    async def test_v19_creates_the_exposure_tables(self, tmp_path) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)

        cursor = await db.execute("PRAGMA table_info(port_mappings)")
        columns = {row["name"] for row in await cursor.fetchall()}
        assert {
            "id", "protocol", "external_port", "internal_ip", "internal_port",
            "device_id", "description", "accepted_at", "accepted_by",
            "first_seen", "last_seen", "removed_at", "alert_id", "missed_reads",
        } <= columns
        cursor = await db.execute("PRAGMA table_info(exposure_audit_state)")
        assert "established_at" in {row["name"] for row in await cursor.fetchall()}
        cursor = await db.execute("SELECT MAX(version) FROM schema_version")
        assert (await cursor.fetchone())[0] == SCHEMA_VERSION
        await db.close()

    @pytest.mark.asyncio
    async def test_v19_applies_to_an_earlier_database_and_is_idempotent(self, tmp_path) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        await apply_migrations(db)
        await db.execute("DELETE FROM schema_version WHERE version >= 19")
        await db.execute("DROP TABLE port_mappings")
        await db.execute("DROP TABLE exposure_audit_state")
        await db.commit()

        await apply_migrations(db)
        await apply_migrations(db)

        cursor = await db.execute("SELECT COUNT(*) FROM port_mappings")
        assert (await cursor.fetchone())[0] == 0
        cursor = await db.execute("SELECT MAX(version) FROM schema_version")
        assert (await cursor.fetchone())[0] == SCHEMA_VERSION
        await db.close()

    @pytest.mark.asyncio
    async def test_v19_rejects_an_unknown_protocol_and_unlinks_deleted_rows(
        self, tmp_path
    ) -> None:
        db = await connect_database(str(tmp_path / "test.db"))
        await db.execute("PRAGMA foreign_keys = ON")
        await apply_migrations(db)
        with pytest.raises(aiosqlite.IntegrityError):
            await db.execute(
                """INSERT INTO port_mappings
                   (protocol, external_port, internal_ip, internal_port, first_seen, last_seen)
                   VALUES ('sctp', 1, '192.0.2.20', 1, 'x', 'x')"""
            )
        await db.execute(
            "INSERT INTO devices (id, ip_address, first_seen, last_seen) "
            "VALUES (1, '192.0.2.20', 'x', 'x')"
        )
        await db.execute(
            "INSERT INTO home_alerts (id, alert_type, severity, title, detail, created_at) "
            "VALUES (7, 'security.internet_exposure', 'high', 't', '{}', 'x')"
        )
        await db.execute(
            """INSERT INTO port_mappings
               (protocol, external_port, internal_ip, internal_port, device_id, alert_id,
                first_seen, last_seen)
               VALUES ('tcp', 2222, '192.0.2.20', 22, 1, 7, 'x', 'x')"""
        )
        await db.execute("DELETE FROM home_alerts")
        await db.execute("DELETE FROM devices")
        cursor = await db.execute("SELECT device_id, alert_id FROM port_mappings")
        assert tuple(await cursor.fetchone()) == (None, None)
        await db.close()


class TestMigrationV24:
    """V24: each port mapping names the WAN connection service it came from."""

    @staticmethod
    async def _at_v22_with_rows(tmp_path) -> aiosqlite.Connection:
        from squirrelops_home_sensor.db import migrations

        db = await connect_database(str(tmp_path / "test.db"))
        db.row_factory = aiosqlite.Row
        real = list(migrations._MIGRATIONS)
        migrations._MIGRATIONS[:] = [m for m in real if m[0] <= 22]
        try:
            await apply_migrations(db)
        finally:
            migrations._MIGRATIONS[:] = real
        await db.execute(
            """INSERT INTO port_mappings
               (protocol, external_port, internal_ip, internal_port, accepted_at,
                first_seen, last_seen)
               VALUES ('tcp', 8443, '192.0.2.20', 443, 'x', 'x', 'x')"""
        )
        await db.commit()
        return db

    @pytest.mark.asyncio
    async def test_v24_adds_the_column_and_keeps_existing_rows_unassigned(
        self, tmp_path
    ) -> None:
        db = await self._at_v22_with_rows(tmp_path)
        assert "wan_service" not in {
            row["name"] for row in await (await db.execute("PRAGMA table_info(port_mappings)")).fetchall()
        }

        await apply_migrations(db)

        cursor = await db.execute(
            "SELECT wan_service, accepted_at, internal_port FROM port_mappings"
        )
        assert [tuple(row) for row in await cursor.fetchall()] == [(None, "x", 443)]
        cursor = await db.execute("SELECT version FROM schema_version WHERE version >= 22")
        applied = [row[0] for row in await cursor.fetchall()]
        assert applied[0] == 22 and 24 in applied
        await db.close()

    @pytest.mark.asyncio
    async def test_v24_lets_two_wan_services_hold_the_same_forward(self, tmp_path) -> None:
        db = await self._at_v22_with_rows(tmp_path)
        try:
            # Before V24 the active key had no room for a second connection.
            with pytest.raises(aiosqlite.IntegrityError):
                await db.execute(
                    """INSERT INTO port_mappings
                       (protocol, external_port, internal_ip, internal_port,
                        first_seen, last_seen)
                       VALUES ('tcp', 8443, '192.0.2.20', 443, 'x', 'x')"""
                )
            await db.rollback()

            await apply_migrations(db)
            insert = """INSERT INTO port_mappings
                        (wan_service, protocol, external_port, internal_ip, internal_port,
                         first_seen, last_seen)
                        VALUES (?, 'tcp', 8443, '192.0.2.20', 443, 'x', 'x')"""
            await db.execute(insert, ("wan-a",))
            await db.execute(insert, ("wan-b",))
            with pytest.raises(aiosqlite.IntegrityError):
                await db.execute(insert, ("wan-a",))
            # A removed row frees its key, as before.
            await db.execute(
                "UPDATE port_mappings SET removed_at = 'y' WHERE wan_service = 'wan-a'"
            )
            await db.execute(insert, ("wan-a",))
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v24_is_idempotent_and_survives_v19_running_again(self, tmp_path) -> None:
        db = await self._at_v22_with_rows(tmp_path)
        await apply_migrations(db)
        await db.execute("DELETE FROM schema_version WHERE version = 24")
        await db.commit()
        await apply_migrations(db)
        await apply_migrations(db)

        cursor = await db.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'idx_port_mappings_active'"
        )
        assert "wan_service" in (await cursor.fetchone())["sql"]
        cursor = await db.execute("SELECT COUNT(*) FROM port_mappings")
        assert (await cursor.fetchone())[0] == 1
        cursor = await db.execute("SELECT MAX(version) FROM schema_version")
        assert (await cursor.fetchone())[0] == SCHEMA_VERSION
        await db.close()

    @pytest.mark.asyncio
    async def test_v24_rolls_back_whole_when_the_version_write_fails(self, tmp_path) -> None:
        from squirrelops_home_sensor.db.migrations import _apply_v24

        db = await self._at_v22_with_rows(tmp_path)
        await db.execute(
            """CREATE TRIGGER refuse_v24 BEFORE INSERT ON schema_version
               WHEN NEW.version = 24 BEGIN SELECT RAISE(ABORT, 'refused'); END"""
        )
        await db.commit()
        with pytest.raises(aiosqlite.IntegrityError):
            await _apply_v24(db)

        cursor = await db.execute("PRAGMA table_info(port_mappings)")
        assert "wan_service" not in {row["name"] for row in await cursor.fetchall()}
        cursor = await db.execute(
            "SELECT sql FROM sqlite_master WHERE name = 'idx_port_mappings_active'"
        )
        assert "wan_service" not in (await cursor.fetchone())["sql"]
        await db.close()


class TestMigrationRunnerGaps:
    """A migration merged after a higher-numbered one still runs.

    Two branches can claim adjacent schema versions and merge in either
    order. If 15 ships first, a database already at 15 must still apply 14
    when it arrives, instead of skipping it because 15 is the highest
    recorded version.
    """

    @staticmethod
    def _recording(version: int, calls: list[int]):
        """A stand-in for migration ``version`` that records its call.

        From V14 on it carries the real migration's name (or a test name, for
        a version no real migration has) and a probe that always passes, as
        the runner requires a name and probe there.
        """
        from squirrelops_home_sensor.db import migrations

        async def migrate(db: aiosqlite.Connection) -> None:
            calls.append(version)
            await db.execute(
                "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
                (version, "2026-12-03T00:00:00Z"),
            )

        async def present(db: aiosqlite.Connection) -> list[str]:
            return []

        if version < 14:
            return migrations._migration()(migrate)
        identity = getattr(dict(migrations._MIGRATIONS).get(version), "identity", None)
        name = identity.name if identity is not None else f"test_migration_{version}"
        return migrations._migration(version=version, name=name, probe=present)(migrate)

    @staticmethod
    async def _versions(db: aiosqlite.Connection) -> list[int]:
        cursor = await db.execute("SELECT version FROM schema_version ORDER BY version")
        return [row[0] for row in await cursor.fetchall()]

    @staticmethod
    async def _tables(db: aiosqlite.Connection) -> set[str]:
        cursor = await db.execute("SELECT name FROM sqlite_master WHERE type='table'")
        return {row[0] for row in await cursor.fetchall()}

    @pytest.mark.asyncio
    async def test_v17_runs_on_a_database_already_at_the_latest_version(
        self, tmp_path, monkeypatch
    ) -> None:
        # Router Guard (17) merged after V18 to V21 were numbered.
        from squirrelops_home_sensor.db import migrations

        real = list(migrations._MIGRATIONS)
        db = await connect_database(str(tmp_path / "test.db"))
        monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] != 17])
        await apply_migrations(db)
        assert 17 not in await self._versions(db)
        assert max(await self._versions(db)) == SCHEMA_VERSION
        assert "network_identity_pins" not in await self._tables(db)

        monkeypatch.setattr(migrations, "_MIGRATIONS", real)
        await apply_migrations(db)
        await apply_migrations(db)

        assert 17 in await self._versions(db)
        assert "network_identity_pins" in await self._tables(db)
        await db.close()

    @pytest.mark.asyncio
    async def test_v25_adds_the_decoy_hold_without_holding_existing_rows(
        self, tmp_path, monkeypatch
    ) -> None:
        # Numbered 25 so 23 and 24 stay free for other branches.
        from squirrelops_home_sensor.db import migrations

        real = list(migrations._MIGRATIONS)
        db = await connect_database(str(tmp_path / "test.db"))
        monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] != 25])
        await apply_migrations(db)
        await db.execute(
            """INSERT INTO decoys
               (id, name, decoy_type, bind_address, port, status, created_at, updated_at)
               VALUES (1, 'Dev Server', 'dev_server', '192.0.2.5', 8080, 'degraded',
                       '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')"""
        )
        await db.commit()

        monkeypatch.setattr(migrations, "_MIGRATIONS", real)
        await apply_migrations(db)
        await apply_migrations(db)

        assert 25 in await self._versions(db)
        cursor = await db.execute("SELECT held_for_operator FROM decoys WHERE id = 1")
        assert (await cursor.fetchone())[0] == 0
        await db.close()

    @pytest.mark.asyncio
    async def test_v14_runs_on_a_database_already_at_v17(self, tmp_path, monkeypatch) -> None:
        # Router Guard (17) shipping before the name-probe tables (14).
        from squirrelops_home_sensor.db import migrations

        real = list(migrations._MIGRATIONS)
        db = await connect_database(str(tmp_path / "test.db"))
        monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] != 14])
        await apply_migrations(db)
        assert 14 not in await self._versions(db)
        assert "name_probe_observations" not in await self._tables(db)
        assert "network_identity_pins" in await self._tables(db)

        monkeypatch.setattr(migrations, "_MIGRATIONS", real)
        await apply_migrations(db)
        await apply_migrations(db)

        assert {14, 17} <= set(await self._versions(db))
        assert {"name_probe_observations", "name_probe_history"} <= await self._tables(db)
        await db.close()

    @pytest.mark.asyncio
    async def test_missing_versions_apply_in_ascending_order(
        self, tmp_path, monkeypatch
    ) -> None:
        from squirrelops_home_sensor.db import migrations

        real = list(migrations._MIGRATIONS)
        db = await connect_database(str(tmp_path / "test.db"))
        monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] != 14])
        await apply_migrations(db)

        calls: list[int] = []
        spied = [
            (version, self._recording(version, calls) if version == 14 else migrate)
            for version, migrate in real
        ]
        # A migration newer than every real one, merged together with 14.
        newer = max(version for version, _ in real) + 1
        monkeypatch.setattr(
            migrations, "_MIGRATIONS", [*spied, (newer, self._recording(newer, calls))]
        )
        await apply_migrations(db)

        assert calls == [14, newer]
        await db.close()

    @pytest.mark.asyncio
    async def test_a_legacy_version_missing_its_row_is_not_rerun(
        self, tmp_path, monkeypatch
    ) -> None:
        # Versions up to 13 were applied by a runner that tracked only the
        # highest version, so a missing row below it does not mean the
        # migration never ran. Re-running an old data migration could damage
        # the database.
        from squirrelops_home_sensor.db import migrations

        db = await connect_database(str(tmp_path / "test.db"))
        await apply_migrations(db)
        await db.execute("DELETE FROM schema_version WHERE version = 7")
        await db.commit()

        calls: list[int] = []
        spied = [
            (version, self._recording(version, calls) if version == 7 else migrate)
            for version, migrate in migrations._MIGRATIONS
        ]
        monkeypatch.setattr(migrations, "_MIGRATIONS", spied)

        await apply_migrations(db)

        assert calls == []
        await db.close()

    @pytest.mark.asyncio
    async def test_a_current_database_runs_nothing(self, tmp_path, monkeypatch) -> None:
        from squirrelops_home_sensor.db import migrations

        db = await connect_database(str(tmp_path / "test.db"))
        await apply_migrations(db)

        calls: list[int] = []
        spied = [
            (version, self._recording(version, calls))
            for version, _ in migrations._MIGRATIONS
        ]
        monkeypatch.setattr(migrations, "_MIGRATIONS", spied)

        await apply_migrations(db)

        assert calls == []
        await db.close()

    def test_migration_list_is_strictly_ascending_and_ends_at_schema_version(self) -> None:
        # Two branches that both register the same version would merge
        # without a conflict marker. This catches that, and a forgotten
        # SCHEMA_VERSION bump.
        from squirrelops_home_sensor.db import migrations

        versions = [version for version, _ in migrations._MIGRATIONS]
        assert versions == sorted(set(versions))
        assert versions[-1] == SCHEMA_VERSION


class TestUpgradeFromV13:
    """A populated 2.2.x database (schema V13) upgrades to the current schema in one pass.

    The per-version tests each roll one migration back on an otherwise current
    database. This one starts from a real V13 schema, built by running only
    migrations 1 to 13, with rows in every table an upgrade must carry, and
    runs the startup migration call once.
    """

    _CARRIED_TABLES = (
        "devices",
        "device_trust",
        "device_open_ports",
        "decoys",
        "decoy_connections",
        "incidents",
        "home_alerts",
        "events",
    )

    @staticmethod
    async def _populate_v13(db: aiosqlite.Connection) -> None:
        seen = "2026-11-01T08:00:00.000000Z"
        await db.executemany(
            "INSERT INTO devices (id, ip_address, mac_address, hostname, vendor, device_type, "
            "first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (1, "192.0.2.20", "00:00:5e:00:53:20", "nas", "ExampleVendor", "nas", seen, seen),
                (2, "192.0.2.30", "00:00:5e:00:53:30", None, "ExampleCam", "camera", seen, seen),
            ],
        )
        await db.executemany(
            "INSERT INTO device_trust (device_id, status, approved_by, updated_at) "
            "VALUES (?, ?, 'user', ?)",
            [(1, "approved", seen), (2, "unknown", seen)],
        )
        await db.executemany(
            "INSERT INTO device_open_ports (device_id, port, protocol, first_seen, last_seen) "
            "VALUES (?, ?, 'tcp', ?, ?)",
            [(1, 22, seen, seen), (1, 3306, seen, seen), (2, 554, seen, seen)],
        )
        await db.executemany(
            "INSERT INTO events (event_type, payload, source_id) VALUES (?, ?, ?)",
            [
                ("device.new", json.dumps({"id": 2}), "device:2"),
                ("decoy.trip", json.dumps({"decoy_id": 1}), "decoy:1"),
                ("alert.new", json.dumps({"id": 1}), "decoy:1"),
                ("alert.new", json.dumps({"id": 2}), "device:2"),
            ],
        )
        await db.execute(
            "INSERT INTO decoys (id, name, decoy_type, bind_address, port, status, "
            "connection_count, created_at, updated_at) "
            "VALUES (1, 'files', 'file_share', '192.0.2.10', 8445, 'active', 2, ?, ?)",
            (seen, seen),
        )
        await db.executemany(
            "INSERT INTO decoy_connections (decoy_id, source_ip, source_mac, port, protocol, "
            "event_seq, timestamp) VALUES (1, '192.0.2.30', '00:00:5e:00:53:30', 8445, 'tcp', ?, ?)",
            [(2, seen), (2, "2026-11-01T08:00:05.000000Z")],
        )
        await db.execute(
            "INSERT INTO incidents (id, source_ip, source_mac, status, severity, alert_count, "
            "first_alert_at, last_alert_at, summary) "
            "VALUES (1, '192.0.2.30', '00:00:5e:00:53:30', 'active', 'high', 1, ?, ?, 'one trip')",
            (seen, seen),
        )
        await db.executemany(
            "INSERT INTO home_alerts (id, incident_id, alert_type, severity, title, detail, "
            "source_ip, source_mac, device_id, decoy_id, event_seq, issue_key, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                (1, 1, "decoy.trip", "high", "Decoy tripped", "{}", "192.0.2.30",
                 "00:00:5e:00:53:30", 2, 1, 3, None, seen),
                (2, None, "device.new", "medium", "New device", "{}", "192.0.2.30",
                 "00:00:5e:00:53:30", 2, None, 4, "device:new:2", seen),
            ],
        )
        await db.commit()

    @staticmethod
    async def _rows(db: aiosqlite.Connection, table: str, columns: list[str]) -> list[tuple]:
        cursor = await db.execute(
            f"SELECT {', '.join(columns)} FROM {table} ORDER BY rowid"  # noqa: S608
        )
        return [tuple(row) for row in await cursor.fetchall()]

    @staticmethod
    async def _columns(db: aiosqlite.Connection, table: str) -> list[str]:
        cursor = await db.execute(f"PRAGMA table_info({table})")
        return [row[1] for row in await cursor.fetchall()]

    @classmethod
    async def _shape(cls, db: aiosqlite.Connection) -> dict[str, set[str]]:
        """Every table with its columns, plus every named index, keyed by name."""
        cursor = await db.execute(
            "SELECT type, name FROM sqlite_master "
            "WHERE type IN ('table', 'index') AND name NOT LIKE 'sqlite_%'"
        )
        shape: dict[str, set[str]] = {}
        for kind, name in await cursor.fetchall():
            if kind == "table":
                shape[f"table:{name}"] = set(await cls._columns(db, name))
            else:
                shape[f"index:{name}"] = set()
        return shape

    @pytest.mark.asyncio
    async def test_a_populated_v13_database_upgrades_in_one_pass(
        self, tmp_path, monkeypatch
    ) -> None:
        from squirrelops_home_sensor.db import migrations

        real = list(migrations._MIGRATIONS)
        db = await connect_database(str(tmp_path / "v13.db"))
        try:
            monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] <= 13])
            await apply_migrations(db)
            cursor = await db.execute("SELECT MAX(version) FROM schema_version")
            assert (await cursor.fetchone())[0] == 13
            v13_shape = await self._shape(db)
            assert "table:network_identity_pins" not in v13_shape, "not a V13 database"
            assert "self_test" not in v13_shape["table:decoy_connections"]

            await self._populate_v13(db)
            before = {
                table: await self._rows(db, table, await self._columns(db, table))
                for table in self._CARRIED_TABLES
            }
            old_columns = {table: await self._columns(db, table) for table in self._CARRIED_TABLES}

            monkeypatch.setattr(migrations, "_MIGRATIONS", real)
            await apply_migrations(db)

            cursor = await db.execute("SELECT version FROM schema_version ORDER BY version")
            # Every listed migration, gaps included (other branches may claim
            # the versions between).
            assert [row[0] for row in await cursor.fetchall()] == [
                version for version, _ in real
            ]

            # Every row survives with its original values.
            for table in self._CARRIED_TABLES:
                assert await self._rows(db, table, old_columns[table]) == before[table], table

            # The upgraded schema is the one a new install gets: every table,
            # column, and index that V14 to the current version add is present.
            fresh = await connect_database(str(tmp_path / "fresh.db"))
            try:
                await apply_migrations(fresh)
                assert await self._shape(db) == await self._shape(fresh)
            finally:
                await fresh.close()

            upgraded = await self._shape(db)
            for table in (
                "name_probe_observations",  # V14
                "name_probe_history",  # V14
                "name_probe_recurring",  # V15
                "name_probe_activity",  # V16
                "network_identity_pins",  # V17
                "device_port_events",  # V18
                "device_port_baselines",  # V18
                "port_mappings",  # V19
                "exposure_audit_state",  # V19
                "alert_deliveries",  # V20
                "alert_delivery_methods",  # V20
                "alert_delivery_watermark",  # V20
                "self_test_runs",  # V21
            ):
                assert f"table:{table}" in upgraded, table
            assert "banner_identity" in upgraded["table:device_open_ports"]  # V18
            assert "self_test" in upgraded["table:decoy_connections"]  # V21

            # New columns start empty or at their safe default on carried rows.
            cursor = await db.execute("SELECT banner_identity FROM device_open_ports")
            assert {row[0] for row in await cursor.fetchall()} == {None}
            cursor = await db.execute("SELECT self_test FROM decoy_connections")
            assert {row[0] for row in await cursor.fetchall()} == {0}
            # The delivery outbox starts after the existing events, so the
            # upgrade does not resend history.
            cursor = await db.execute("SELECT last_seq FROM alert_delivery_watermark")
            assert (await cursor.fetchone())[0] == 4
            cursor = await db.execute("SELECT COUNT(*) FROM alert_deliveries")
            assert (await cursor.fetchone())[0] == 0

            cursor = await db.execute("PRAGMA foreign_key_check")
            assert await cursor.fetchall() == []
            cursor = await db.execute("PRAGMA integrity_check")
            assert (await cursor.fetchone())[0] == "ok"
        finally:
            await db.close()


class TestMigrationV26:
    """V26: alert, incident, and delivery ids are never reused.

    Built on a populated V25 database: every table that references an alert,
    an incident, or a delivery row has a row, and event payloads name ids
    whose rows retention already removed.
    """

    _REBUILT = ("incidents", "home_alerts", "alert_deliveries")
    _CHILDREN = (
        "security_insight_state", "device_port_baselines", "port_mappings",
        "exposure_audit_state", "alert_delivery_notified", "alert_delivery_episodes",
        "alert_delivery_held", "alert_delivery_levels",
    )
    _AT = "2026-12-01T08:00:00.000000Z"

    @classmethod
    async def _v25(cls, tmp_path, monkeypatch) -> aiosqlite.Connection:
        from squirrelops_home_sensor.db import migrations

        real = list(migrations._MIGRATIONS)
        db = await connect_database(str(tmp_path / "v25.db"))
        monkeypatch.setattr(migrations, "_MIGRATIONS", [m for m in real if m[0] <= 25])
        await apply_migrations(db)
        monkeypatch.setattr(migrations, "_MIGRATIONS", real)
        cursor = await db.execute(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'home_alerts'"
        )
        assert "AUTOINCREMENT" not in (await cursor.fetchone())[0], "not a V25 database"
        await cls._populate(db)
        return db

    @classmethod
    async def _populate(cls, db: aiosqlite.Connection) -> None:
        at = cls._AT
        await db.execute(
            "INSERT INTO devices (id, ip_address, mac_address, device_type, first_seen, "
            "last_seen) VALUES (1, '192.0.2.20', '00:00:5e:00:53:20', 'nas', ?, ?)",
            (at, at),
        )
        await db.executemany(
            "INSERT INTO incidents (id, source_ip, status, severity, alert_count, "
            "first_alert_at, last_alert_at, summary) VALUES (?, '192.0.2.66', ?, 'high', 1, ?, ?, 's')",
            [(1, "active", at, at), (2, "closed", at, at)],
        )
        await db.executemany(
            "INSERT INTO home_alerts (id, incident_id, alert_type, severity, title, detail, "
            "source_ip, device_id, issue_key, created_at) "
            "VALUES (?, ?, 'decoy.trip', ?, ?, ?, '192.0.2.66', 1, ?, ?)",
            [
                (1, 1, "critical", "Credential used", '{"a": 1}', None, at),
                (2, None, "high", "Port scan", "plain text detail", "port_risk:ssh:22", at),
                (3, 2, "medium", "Decoy tripped", "{}", None, at),
            ],
        )
        await db.executemany(
            "INSERT INTO events (seq, event_type, payload) VALUES (?, ?, ?)",
            [
                (40, "alert.new", json.dumps({"id": 1, "incident_id": 1})),
                # Alerts 7 and 9 were purged; their events outlived them.
                (41, "alert.updated", json.dumps({"id": 7})),
                (42, "alert.new", json.dumps({"id": 9, "incident_id": 4})),
                (43, "incident.new", json.dumps({"incident_id": 5})),
                (44, "device.updated", "not json"),
            ],
        )
        await db.executemany(
            "INSERT INTO alert_deliveries (id, alert_id, method, event_type, event_seq, episode, "
            "state, attempts, next_attempt_at, raised_at, enqueued_at) "
            "VALUES (?, ?, 'webhook', 'alert.new', 40, 1, ?, 0, ?, ?, ?)",
            [(1, 1, "delivered", at, at, at), (6, 1, "pending", at, at, at)],
        )
        await db.execute(
            "INSERT INTO alert_delivery_levels (delivery_id, severity, event_seq, episode) "
            "VALUES (6, 'critical', 40, 1)"
        )
        await db.execute(
            "INSERT INTO alert_delivery_notified (alert_id, method, episode, event_seq, severity, "
            "title, notified_at) VALUES (1, 'webhook', 1, 40, 'critical', 'Credential used', ?)",
            (at,),
        )
        await db.execute(
            "INSERT INTO alert_delivery_episodes (alert_id, episode, open) VALUES (1, 1, 1)"
        )
        await db.execute(
            "INSERT INTO alert_delivery_held (seq, alert_id, severity, raised_at, held_since, "
            "next_retry_at) VALUES (40, 1, 'critical', ?, ?, ?)",
            (at, at, at),
        )
        await db.execute(
            "INSERT INTO security_insight_state (device_id, insight_key, alert_id, created_at) "
            "VALUES (1, 'risky_port:22', 2, ?)",
            (at,),
        )
        await db.execute(
            "INSERT INTO device_port_baselines (device_id, learning_started_at, alert_id, "
            "updated_at) VALUES (1, ?, 3, ?)",
            (at, at),
        )
        await db.execute(
            "INSERT INTO port_mappings (protocol, external_port, internal_ip, internal_port, "
            "first_seen, last_seen, alert_id) VALUES ('tcp', 8443, '192.0.2.20', 443, ?, ?, 2)",
            (at, at),
        )
        await db.execute(
            "INSERT INTO exposure_audit_state (id, upnp_alert_id, natpmp_alert_id, updated_at) "
            "VALUES (1, 2, 3, ?)",
            (at,),
        )

    @staticmethod
    async def _snapshot(db: aiosqlite.Connection, tables) -> dict[str, object]:
        snapshot: dict[str, object] = {}
        for table in tables:
            cursor = await db.execute(f"PRAGMA table_info({table})")
            columns = [tuple(row) for row in await cursor.fetchall()]
            cursor = await db.execute(f"SELECT * FROM {table} ORDER BY rowid")  # noqa: S608
            snapshot[f"{table}:columns"] = columns
            snapshot[f"{table}:rows"] = [tuple(row) for row in await cursor.fetchall()]
            cursor = await db.execute(f"PRAGMA foreign_key_list({table})")
            snapshot[f"{table}:keys"] = sorted(tuple(row) for row in await cursor.fetchall())
            cursor = await db.execute(
                "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = ? "
                "ORDER BY name",
                (table,),
            )
            snapshot[f"{table}:indexes"] = [tuple(row) for row in await cursor.fetchall()]
        return snapshot

    @staticmethod
    async def _sequence(db: aiosqlite.Connection, table: str) -> int:
        cursor = await db.execute("SELECT seq FROM sqlite_sequence WHERE name = ?", (table,))
        return int((await cursor.fetchone())[0])

    @pytest.mark.asyncio
    async def test_a_populated_v25_database_keeps_every_row_key_and_index(
        self, tmp_path, monkeypatch
    ) -> None:
        db = await self._v25(tmp_path, monkeypatch)
        try:
            tables = (*self._REBUILT, *self._CHILDREN, "events", "devices")
            before = await self._snapshot(db, tables)

            await apply_migrations(db)

            assert await self._snapshot(db, tables) == before
            for table in self._REBUILT:
                cursor = await db.execute(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
                )
                assert "AUTOINCREMENT" in (await cursor.fetchone())[0], table
            cursor = await db.execute("PRAGMA integrity_check")
            assert (await cursor.fetchone())[0] == "ok"
            cursor = await db.execute("PRAGMA foreign_key_check")
            assert await cursor.fetchall() == []
            cursor = await db.execute("PRAGMA foreign_keys")
            assert (await cursor.fetchone())[0] == 1
            cursor = await db.execute("SELECT MAX(version) FROM schema_version")
            assert (await cursor.fetchone())[0] == SCHEMA_VERSION == 36
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_the_next_ids_are_above_every_id_still_referenced(
        self, tmp_path, monkeypatch
    ) -> None:
        db = await self._v25(tmp_path, monkeypatch)
        try:
            await apply_migrations(db)
            # Alert 9 and incident 5 are named only by surviving events.
            assert await self._sequence(db, "home_alerts") == 9
            assert await self._sequence(db, "incidents") == 5
            assert await self._sequence(db, "alert_deliveries") == 6
            async with transaction(db):
                cursor = await db.execute(
                    "INSERT INTO home_alerts (alert_type, severity, title, detail, created_at) "
                    "VALUES ('decoy.trip', 'high', 'new', '{}', ?)",
                    (self._AT,),
                )
                assert cursor.lastrowid == 10
                cursor = await db.execute(
                    "INSERT INTO incidents (source_ip, severity, first_alert_at, last_alert_at) "
                    "VALUES ('192.0.2.66', 'high', ?, ?)",
                    (self._AT, self._AT),
                )
                assert cursor.lastrowid == 6
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_foreign_keys_still_hold_against_the_rebuilt_tables(
        self, tmp_path, monkeypatch
    ) -> None:
        db = await self._v25(tmp_path, monkeypatch)
        try:
            await apply_migrations(db)
            async with transaction(db):
                await db.execute("DELETE FROM home_alerts WHERE id = 1")
            for table, column in (
                ("alert_deliveries", "alert_id"), ("alert_delivery_notified", "alert_id"),
                ("alert_delivery_episodes", "alert_id"), ("alert_delivery_held", "alert_id"),
            ):
                cursor = await db.execute(f"SELECT COUNT(*) FROM {table} WHERE {column} = 1")
                assert (await cursor.fetchone())[0] == 0, f"{table} did not cascade"
            cursor = await db.execute("SELECT COUNT(*) FROM alert_delivery_levels")
            assert (await cursor.fetchone())[0] == 0, "levels did not cascade from deliveries"
            # A plain reference still blocks the delete, as retention expects.
            with pytest.raises(Exception, match="FOREIGN KEY"):
                async with transaction(db):
                    await db.execute("DELETE FROM home_alerts WHERE id = 2")
            async with transaction(db):
                await db.execute("UPDATE security_insight_state SET alert_id = NULL")
                await db.execute("DELETE FROM home_alerts WHERE id = 2")
            cursor = await db.execute("SELECT alert_id FROM port_mappings")
            assert (await cursor.fetchone())[0] is None, "ON DELETE SET NULL lost"
            with pytest.raises(Exception, match="FOREIGN KEY"):
                async with transaction(db):
                    await db.execute(
                        "INSERT INTO alert_delivery_episodes (alert_id, episode, open) "
                        "VALUES (424242, 1, 1)"
                    )
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_v26_is_idempotent(self, tmp_path, monkeypatch) -> None:
        from squirrelops_home_sensor.db.migrations import _apply_v26

        db = await self._v25(tmp_path, monkeypatch)
        try:
            await apply_migrations(db)
            tables = (*self._REBUILT, *self._CHILDREN)
            before = await self._snapshot(db, tables)
            sequences = [await self._sequence(db, table) for table in self._REBUILT]
            await _apply_v26(db)
            assert await self._snapshot(db, tables) == before
            assert [await self._sequence(db, table) for table in self._REBUILT] == sequences
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_an_interrupted_v26_leaves_v25_intact(self, tmp_path, monkeypatch) -> None:
        from squirrelops_home_sensor.db import migrations

        db = await self._v25(tmp_path, monkeypatch)
        try:
            before = await self._snapshot(db, (*self._REBUILT, *self._CHILDREN))
            original = migrations._v26_seed_sequence

            async def fail(db, table):
                raise RuntimeError("power cut")

            monkeypatch.setattr(migrations, "_v26_seed_sequence", fail)
            with pytest.raises(RuntimeError):
                await apply_migrations(db)
            assert await self._snapshot(db, (*self._REBUILT, *self._CHILDREN)) == before
            cursor = await db.execute("SELECT MAX(version) FROM schema_version")
            assert (await cursor.fetchone())[0] == 25
            cursor = await db.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE name LIKE '%_v26'"
            )
            assert (await cursor.fetchone())[0] == 0
            monkeypatch.setattr(migrations, "_v26_seed_sequence", original)
            await apply_migrations(db)
            cursor = await db.execute("SELECT MAX(version) FROM schema_version")
            assert (await cursor.fetchone())[0] == SCHEMA_VERSION
        finally:
            await db.close()

    @pytest.mark.asyncio
    async def test_clear_history_then_a_new_alert_does_not_reuse_an_id(self, tmp_path) -> None:
        from squirrelops_home_sensor.alerts.history import clear_alert_history

        db = await connect_database(str(tmp_path / "sensor.db"))
        try:
            await apply_migrations(db)

            async def alert() -> tuple[int, int, int]:
                async with transaction(db):
                    cursor = await db.execute(
                        "INSERT INTO home_alerts (alert_type, severity, title, detail, "
                        "source_ip, created_at) VALUES ('decoy.trip', 'high', 't', '{}', "
                        "'192.0.2.66', ?)",
                        (self._AT,),
                    )
                    alert_id = int(cursor.lastrowid)
                    cursor = await db.execute(
                        "INSERT INTO incidents (source_ip, severity, first_alert_at, "
                        "last_alert_at) VALUES ('192.0.2.66', 'high', ?, ?)",
                        (self._AT, self._AT),
                    )
                    incident_id = int(cursor.lastrowid)
                    cursor = await db.execute(
                        "INSERT INTO alert_deliveries (alert_id, method, event_type, "
                        "event_seq, state, next_attempt_at, raised_at, enqueued_at) "
                        "VALUES (?, 'webhook', 'alert.new', 1, 'pending', ?, ?, ?)",
                        (alert_id, self._AT, self._AT, self._AT),
                    )
                    return alert_id, incident_id, int(cursor.lastrowid)

            first = [await alert() for _ in range(3)]
            await clear_alert_history(db, backup_dir=tmp_path / "backups")
            cursor = await db.execute("SELECT COUNT(*) FROM home_alerts")
            assert (await cursor.fetchone())[0] == 0
            after = await alert()
            for index, name in enumerate(("alert", "incident", "delivery")):
                used = {ids[index] for ids in first}
                assert after[index] not in used, f"a cleared {name} id was reused"
                assert after[index] > max(used)
        finally:
            await db.close()
