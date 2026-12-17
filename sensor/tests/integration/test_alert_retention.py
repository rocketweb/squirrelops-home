"""Integration tests for the alert retention service.

The retention service runs daily and purges:
- home_alerts older than 90 days (unless linked to an active incident)
- events older than 90 days
- decoy_connections older than 90 days
- canary_observations older than 90 days
- closed incidents older than 90 days

Sequence numbers are never reused (AUTOINCREMENT).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import aiosqlite
import pytest
import pytest_asyncio

from squirrelops_home_sensor.db.coordinator import connect_database

# -- Schema ----------------------------------------------------------

SCHEMA_SQL = """
-- The alert outbox tables retention consults: it keeps an alert, and its
-- events, while a delivery notice for it is still owed.
CREATE TABLE alert_deliveries (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL,
    method TEXT NOT NULL,
    event_seq INTEGER NOT NULL,
    state TEXT NOT NULL
);

CREATE TABLE alert_delivery_held (
    seq INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL
);

CREATE TABLE alert_delivery_watermark (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    last_seq INTEGER NOT NULL
);

CREATE TABLE incidents (
    id INTEGER PRIMARY KEY,
    source_ip TEXT NOT NULL,
    source_mac TEXT,
    status TEXT NOT NULL CHECK(status IN ('active', 'closed')) DEFAULT 'active',
    severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low')),
    alert_count INTEGER NOT NULL DEFAULT 1,
    first_alert_at TEXT NOT NULL,
    last_alert_at TEXT NOT NULL,
    closed_at TEXT,
    summary TEXT
);

CREATE TABLE home_alerts (
    id INTEGER PRIMARY KEY,
    incident_id INTEGER REFERENCES incidents(id),
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low')),
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    source_ip TEXT,
    source_mac TEXT,
    device_id INTEGER,
    decoy_id INTEGER,
    read_at TEXT,
    actioned_at TEXT,
    event_seq INTEGER REFERENCES events(seq),
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE security_insight_state (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER REFERENCES home_alerts(id)
);

CREATE TABLE events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    source_id TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE decoys (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    decoy_type TEXT NOT NULL,
    bind_address TEXT NOT NULL,
    port INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    config TEXT,
    connection_count INTEGER NOT NULL DEFAULT 0,
    credential_trip_count INTEGER NOT NULL DEFAULT 0,
    failure_count INTEGER NOT NULL DEFAULT 0,
    last_failure_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE decoy_connections (
    id INTEGER PRIMARY KEY,
    decoy_id INTEGER NOT NULL REFERENCES decoys(id),
    source_ip TEXT NOT NULL,
    source_mac TEXT,
    port INTEGER NOT NULL,
    protocol TEXT,
    request_path TEXT,
    credential_used TEXT,
    credential_id INTEGER,
    event_seq INTEGER REFERENCES events(seq),
    timestamp TEXT NOT NULL,
    self_test INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE self_test_runs (
    id INTEGER PRIMARY KEY,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    mode TEXT NOT NULL,
    result TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE TABLE planted_credentials (
    id INTEGER PRIMARY KEY,
    credential_type TEXT NOT NULL,
    credential_value TEXT NOT NULL,
    canary_hostname TEXT,
    planted_location TEXT NOT NULL,
    decoy_id INTEGER,
    tripped INTEGER NOT NULL DEFAULT 0,
    first_tripped_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE canary_observations (
    id INTEGER PRIMARY KEY,
    credential_id INTEGER NOT NULL REFERENCES planted_credentials(id),
    canary_hostname TEXT NOT NULL,
    queried_by_ip TEXT NOT NULL,
    queried_by_mac TEXT,
    event_seq INTEGER REFERENCES events(seq),
    observed_at TEXT NOT NULL
);

CREATE TABLE service_captures (captured_at TEXT, attempted_at TEXT);
CREATE TABLE host_observations (observed_at TEXT);
CREATE TABLE name_probe_observations (
    id INTEGER PRIMARY KEY,
    probed_at TEXT NOT NULL,
    protocol TEXT NOT NULL,
    answered_by_ip TEXT,
    answered_by_mac TEXT,
    answer TEXT,
    confirmed INTEGER NOT NULL DEFAULT 0,
    probe_round TEXT NOT NULL,
    stage TEXT NOT NULL,
    probed_name TEXT
);

CREATE TABLE devices (
    id INTEGER PRIMARY KEY,
    ip_address TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE device_port_events (
    id INTEGER PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    change TEXT NOT NULL,
    service_name TEXT,
    banner TEXT,
    observed_at TEXT NOT NULL
);
"""


def _iso_at(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@pytest_asyncio.fixture
async def db():
    """In-memory SQLite database with full schema."""
    async with connect_database(":memory:") as conn:
        conn.row_factory = aiosqlite.Row
        await conn.execute("PRAGMA foreign_keys = ON")
        await conn.executescript(SCHEMA_SQL)
        await conn.commit()
        yield conn


NOW = datetime.now(UTC)
OLD = NOW - timedelta(days=100)  # 100 days ago -- beyond 90-day retention
RECENT = NOW - timedelta(days=30)  # 30 days ago -- within retention


# -- Helpers ---------------------------------------------------------

async def _insert_alert(
    db: aiosqlite.Connection,
    *,
    incident_id: int | None = None,
    alert_type: str = "decoy.trip",
    severity: str = "high",
    created_at: datetime = RECENT,
    event_seq: int | None = None,
) -> int:
    cursor = await db.execute(
        """INSERT INTO home_alerts
           (incident_id, alert_type, severity, title, detail, event_seq, created_at)
           VALUES (?, ?, ?, 'Test', 'Detail', ?, ?)""",
        (
            incident_id,
            alert_type,
            severity,
            event_seq,
            _iso_at(created_at),
        ),
    )
    await db.commit()
    return cursor.lastrowid


async def _insert_event(
    db: aiosqlite.Connection,
    *,
    event_type: str = "decoy.trip",
    created_at: datetime = RECENT,
) -> int:
    cursor = await db.execute(
        """INSERT INTO events (event_type, payload, created_at)
           VALUES (?, '{}', ?)""",
        (event_type, _iso_at(created_at)),
    )
    await db.commit()
    return cursor.lastrowid


async def _insert_decoy(db: aiosqlite.Connection) -> int:
    cursor = await db.execute(
        """INSERT INTO decoys
           (name, decoy_type, bind_address, port, status, connection_count,
            credential_trip_count, failure_count, created_at, updated_at)
           VALUES ('fake-nas', 'file_share', '0.0.0.0', 8445, 'active',
                   0, 0, 0, ?, ?)""",
        (_iso_at(NOW), _iso_at(NOW)),
    )
    await db.commit()
    return cursor.lastrowid


async def _insert_decoy_connection(
    db: aiosqlite.Connection,
    *,
    decoy_id: int,
    timestamp: datetime = RECENT,
    event_seq: int | None = None,
) -> int:
    cursor = await db.execute(
        """INSERT INTO decoy_connections
           (decoy_id, source_ip, port, event_seq, timestamp)
           VALUES (?, '192.168.1.99', 8445, ?, ?)""",
        (decoy_id, event_seq, _iso_at(timestamp)),
    )
    await db.commit()
    return cursor.lastrowid


async def _insert_credential(db: aiosqlite.Connection) -> int:
    cursor = await db.execute(
        """INSERT INTO planted_credentials
           (credential_type, credential_value, planted_location, created_at)
           VALUES ('aws_key', 'AKIAIOSFODNN7EXAMPLE', 'passwords.txt', ?)""",
        (_iso_at(NOW),),
    )
    await db.commit()
    return cursor.lastrowid


async def _insert_canary_observation(
    db: aiosqlite.Connection,
    *,
    credential_id: int,
    observed_at: datetime = RECENT,
    event_seq: int | None = None,
) -> int:
    cursor = await db.execute(
        """INSERT INTO canary_observations
           (credential_id, canary_hostname, queried_by_ip, event_seq, observed_at)
           VALUES (?, 'abc123.canary.squirrelops.io', '192.168.1.99', ?, ?)""",
        (credential_id, event_seq, _iso_at(observed_at)),
    )
    await db.commit()
    return cursor.lastrowid


async def _insert_incident(
    db: aiosqlite.Connection,
    *,
    status: str = "active",
    first_alert_at: datetime = RECENT,
    last_alert_at: datetime = RECENT,
    closed_at: datetime | None = None,
) -> int:
    cursor = await db.execute(
        """INSERT INTO incidents
           (source_ip, status, severity, alert_count,
            first_alert_at, last_alert_at, closed_at, summary)
           VALUES ('192.168.1.99', ?, 'high', 1, ?, ?, ?, 'Test incident')""",
        (
            status,
            _iso_at(first_alert_at),
            _iso_at(last_alert_at),
            _iso_at(closed_at) if closed_at else None,
        ),
    )
    await db.commit()
    return cursor.lastrowid


async def _count(db: aiosqlite.Connection, table: str) -> int:
    async with db.execute(f"SELECT COUNT(*) as cnt FROM {table}") as cur:
        row = await cur.fetchone()
    return row["cnt"]


# -- Tests -----------------------------------------------------------


class TestAlertPurge:
    """Alerts older than 90 days are purged."""

    @pytest.mark.asyncio
    async def test_purges_old_standalone_alerts(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        await _insert_alert(db, created_at=OLD)  # 100 days old -- purge
        await _insert_alert(db, created_at=RECENT)  # 30 days old -- keep

        result = await service.purge()

        assert result.alerts_purged == 1
        assert await _count(db, "home_alerts") == 1

    @pytest.mark.asyncio
    async def test_preserves_alerts_linked_to_active_incidents(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        # Create an active incident
        incident_id = await _insert_incident(
            db,
            status="active",
            first_alert_at=OLD,
            last_alert_at=OLD,
        )

        # Old alert linked to active incident -- should be preserved
        await _insert_alert(db, incident_id=incident_id, created_at=OLD)
        # Old standalone alert -- should be purged
        await _insert_alert(db, created_at=OLD)

        result = await service.purge()

        assert result.alerts_purged == 1
        assert await _count(db, "home_alerts") == 1

        # The remaining alert should be the one linked to the active incident
        async with db.execute("SELECT incident_id FROM home_alerts") as cur:
            row = await cur.fetchone()
        assert row["incident_id"] == incident_id

    @pytest.mark.asyncio
    async def test_purges_alerts_linked_to_closed_incidents(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        # Create a closed incident
        incident_id = await _insert_incident(
            db,
            status="closed",
            first_alert_at=OLD,
            last_alert_at=OLD,
            closed_at=OLD,
        )

        # Old alert linked to closed incident -- should be purged
        await _insert_alert(db, incident_id=incident_id, created_at=OLD)

        result = await service.purge()

        assert result.alerts_purged == 1
        assert await _count(db, "home_alerts") == 0

    @pytest.mark.asyncio
    async def test_clears_security_insight_reference_before_purge(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        alert_id = await _insert_alert(db, created_at=OLD)
        await db.execute(
            "INSERT INTO security_insight_state (alert_id) VALUES (?)",
            (alert_id,),
        )
        await db.commit()

        service = AlertRetentionService(db=db, retention_days=90)
        result = await service.purge()

        assert result.alerts_purged == 1
        row = await (
            await db.execute(
                "SELECT alert_id FROM security_insight_state"
            )
        ).fetchone()
        assert row["alert_id"] is None


class TestEventPurge:
    """Events older than 90 days are purged."""

    @pytest.mark.asyncio
    async def test_purges_old_events(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        await _insert_event(db, created_at=OLD)
        await _insert_event(db, created_at=RECENT)

        result = await service.purge()

        assert result.events_purged == 1
        assert await _count(db, "events") == 1

    @pytest.mark.asyncio
    async def test_sequence_numbers_not_reused(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        # Insert and record the first seq
        seq1 = await _insert_event(db, created_at=OLD)

        await service.purge()

        # Insert a new event -- its seq must be higher than the purged one
        seq2 = await _insert_event(db, created_at=RECENT)
        assert seq2 > seq1

    @pytest.mark.asyncio
    async def test_purges_old_event_after_referenced_children(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        event_seq = await _insert_event(db, created_at=OLD)
        decoy_id = await _insert_decoy(db)
        await _insert_decoy_connection(
            db,
            decoy_id=decoy_id,
            timestamp=OLD,
            event_seq=event_seq,
        )
        credential_id = await _insert_credential(db)
        await _insert_canary_observation(
            db,
            credential_id=credential_id,
            observed_at=OLD,
            event_seq=event_seq,
        )

        result = await AlertRetentionService(db=db).purge()

        assert result.events_purged == 1
        assert result.decoy_connections_purged == 1
        assert result.canary_observations_purged == 1

    @pytest.mark.asyncio
    async def test_detaches_surviving_records_from_purged_event(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        event_seq = await _insert_event(db, created_at=OLD)
        await _insert_alert(db, created_at=RECENT, event_seq=event_seq)
        decoy_id = await _insert_decoy(db)
        await _insert_decoy_connection(
            db,
            decoy_id=decoy_id,
            timestamp=RECENT,
            event_seq=event_seq,
        )
        credential_id = await _insert_credential(db)
        await _insert_canary_observation(
            db,
            credential_id=credential_id,
            observed_at=RECENT,
            event_seq=event_seq,
        )

        result = await AlertRetentionService(db=db).purge()

        assert result.events_purged == 1
        for table in (
            "home_alerts",
            "decoy_connections",
            "canary_observations",
        ):
            row = await (
                await db.execute(f"SELECT event_seq FROM {table}")
            ).fetchone()
            assert row["event_seq"] is None


class TestDecoyConnectionPurge:
    """Decoy connections older than 90 days are purged."""

    @pytest.mark.asyncio
    async def test_purges_old_decoy_connections(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        decoy_id = await _insert_decoy(db)
        await _insert_decoy_connection(db, decoy_id=decoy_id, timestamp=OLD)
        await _insert_decoy_connection(db, decoy_id=decoy_id, timestamp=RECENT)

        result = await service.purge()

        assert result.decoy_connections_purged == 1
        assert await _count(db, "decoy_connections") == 1


class TestSelfTestPurge:
    """Tripwire self-test evidence is kept for seven days, not ninety."""

    @pytest.mark.asyncio
    async def test_purges_self_test_rows_after_seven_days_only(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)
        decoy_id = await _insert_decoy(db)
        eight_days = NOW - timedelta(days=8)
        six_days = NOW - timedelta(days=6)
        for timestamp, self_test in (
            (eight_days, 1),
            (six_days, 1),
            (eight_days, 0),
        ):
            await db.execute(
                """INSERT INTO decoy_connections
                   (decoy_id, source_ip, port, timestamp, self_test)
                   VALUES (?, '192.0.2.10', 8080, ?, ?)""",
                (decoy_id, _iso_at(timestamp), self_test),
            )
        await db.commit()

        result = await service.purge()

        assert result.self_test_connections_purged == 1
        rows = await (
            await db.execute(
                "SELECT self_test, timestamp FROM decoy_connections ORDER BY id"
            )
        ).fetchall()
        assert [(row["self_test"], row["timestamp"]) for row in rows] == [
            (1, _iso_at(six_days)),
            (0, _iso_at(eight_days)),
        ]

    @pytest.mark.asyncio
    async def test_purges_self_test_runs_beyond_retention(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)
        for started in (OLD, RECENT):
            await db.execute(
                """INSERT INTO self_test_runs (started_at, mode, result, detail)
                   VALUES (?, 'scheduled', 'passed', '{}')""",
                (_iso_at(started),),
            )
        await db.commit()

        result = await service.purge()

        assert result.self_test_runs_purged == 1
        assert await _count(db, "self_test_runs") == 1


class TestCanaryObservationPurge:
    """Canary observations older than 90 days are purged."""

    @pytest.mark.asyncio
    async def test_purges_old_canary_observations(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        cred_id = await _insert_credential(db)
        await _insert_canary_observation(db, credential_id=cred_id, observed_at=OLD)
        await _insert_canary_observation(db, credential_id=cred_id, observed_at=RECENT)

        result = await service.purge()

        assert result.canary_observations_purged == 1
        assert await _count(db, "canary_observations") == 1


class TestNameProbeObservationPurge:
    """Name-probe observations, and any probed names they hold, follow alert retention."""

    @pytest.mark.asyncio
    async def test_purges_old_name_probe_observations(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        for when, name in ((OLD, "answered-old"), (RECENT, None)):
            await db.execute(
                """INSERT INTO name_probe_observations
                   (probed_at, protocol, answered_by_ip, answer, probe_round, stage, probed_name)
                   VALUES (?, 'mdns', ?, ?, 'r1', 'probe', ?)""",
                (_iso_at(when), "192.0.2.66" if name else None, "192.0.2.66" if name else None, name),
            )
        await db.commit()

        result = await AlertRetentionService(db=db, retention_days=90).purge()

        assert result.name_probe_observations_purged == 1
        assert result.canary_observations_purged == 0
        cursor = await db.execute("SELECT probed_name FROM name_probe_observations")
        assert [row[0] for row in await cursor.fetchall()] == [None]


class TestClosedIncidentPurge:
    """Closed incidents older than 90 days are purged (with their child alerts)."""

    @pytest.mark.asyncio
    async def test_purges_old_closed_incidents(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        # Old closed incident
        old_incident_id = await _insert_incident(
            db,
            status="closed",
            first_alert_at=OLD,
            last_alert_at=OLD,
            closed_at=OLD,
        )
        await _insert_alert(db, incident_id=old_incident_id, created_at=OLD)

        # Recent closed incident -- keep
        recent_incident_id = await _insert_incident(
            db,
            status="closed",
            first_alert_at=RECENT,
            last_alert_at=RECENT,
            closed_at=RECENT,
        )
        await _insert_alert(db, incident_id=recent_incident_id, created_at=RECENT)

        result = await service.purge()

        assert result.incidents_purged == 1
        assert await _count(db, "incidents") == 1

        # The remaining incident should be the recent one
        async with db.execute("SELECT id FROM incidents") as cur:
            row = await cur.fetchone()
        assert row["id"] == recent_incident_id

    @pytest.mark.asyncio
    async def test_preserves_active_incidents_even_if_old(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        # Active incident that is old -- preserve
        await _insert_incident(
            db,
            status="active",
            first_alert_at=OLD,
            last_alert_at=OLD,
        )

        result = await service.purge()

        assert result.incidents_purged == 0
        assert await _count(db, "incidents") == 1


class TestPurgeResult:
    """The purge result reports counts for all categories."""

    @pytest.mark.asyncio
    async def test_purge_result_aggregates_all_counts(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        # Set up one old item in each category
        await _insert_alert(db, created_at=OLD)
        await _insert_event(db, created_at=OLD)
        decoy_id = await _insert_decoy(db)
        await _insert_decoy_connection(db, decoy_id=decoy_id, timestamp=OLD)
        cred_id = await _insert_credential(db)
        await _insert_canary_observation(db, credential_id=cred_id, observed_at=OLD)

        result = await service.purge()

        assert result.alerts_purged == 1
        assert result.events_purged == 1
        assert result.decoy_connections_purged == 1
        assert result.canary_observations_purged == 1
        assert result.total_purged >= 4

    @pytest.mark.asyncio
    async def test_purge_on_empty_database(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        service = AlertRetentionService(db=db, retention_days=90)

        result = await service.purge()

        assert result.alerts_purged == 0
        assert result.events_purged == 0
        assert result.decoy_connections_purged == 0
        assert result.canary_observations_purged == 0
        assert result.incidents_purged == 0
        assert result.total_purged == 0


class TestRetentionFailureSafety:
    """A failed daily purge cannot leave only part of the history removed."""

    @pytest.mark.asyncio
    async def test_late_failure_rolls_back_every_retention_delete(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        await _insert_alert(db, created_at=OLD)
        await _insert_event(db, created_at=OLD)
        await db.execute(
            """CREATE TRIGGER fail_event_retention
               BEFORE DELETE ON events
               BEGIN
                   SELECT RAISE(ABORT, 'forced late retention failure');
               END"""
        )
        await db.commit()

        service = AlertRetentionService(db=db, retention_days=90)
        with pytest.raises(
            aiosqlite.IntegrityError,
            match="forced late retention failure",
        ):
            await service.purge()

        assert await _count(db, "home_alerts") == 1
        assert await _count(db, "events") == 1

    @pytest.mark.asyncio
    async def test_successful_purge_is_committed_before_connection_close(
        self,
        tmp_path,
    ):
        """The scheduler's dedicated connection must persist its purge."""
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        db_path = tmp_path / "retention.db"
        old_event_seq: int
        async with connect_database(db_path) as conn:
            conn.row_factory = aiosqlite.Row
            await conn.execute("PRAGMA foreign_keys = ON")
            await conn.executescript(SCHEMA_SQL)
            old_event_seq = await _insert_event(conn, created_at=OLD)
            await AlertRetentionService(db=conn, retention_days=90).purge()

        async with connect_database(db_path) as reopened:
            row = await (
                await reopened.execute(
                    "SELECT COUNT(*) FROM events WHERE seq = ?",
                    (old_event_seq,),
                )
            ).fetchone()
            assert row[0] == 0


class TestDevicePortEventPurge:
    """Port-change history follows the same retention as alerts."""

    @pytest.mark.asyncio
    async def test_purges_old_port_events(self, db):
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        await db.execute(
            "INSERT INTO devices (id, ip_address, first_seen, last_seen) "
            "VALUES (1, '192.0.2.40', ?, ?)",
            (_iso_at(OLD), _iso_at(RECENT)),
        )
        for observed_at in (OLD, RECENT):
            await db.execute(
                "INSERT INTO device_port_events (device_id, port, change, observed_at) "
                "VALUES (1, 22, 'opened', ?)",
                (_iso_at(observed_at),),
            )
        await db.commit()

        result = await AlertRetentionService(db=db, retention_days=90).purge()

        assert result.device_port_events_purged == 1
        assert await _count(db, "device_port_events") == 1
        assert result.total_purged >= 1
