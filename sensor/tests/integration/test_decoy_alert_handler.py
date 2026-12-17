"""Integration tests for DecoyAlertHandler.

Verifies that decoy.trip and decoy.credential_trip events produce
home_alerts rows, publish alert.new events, and invoke incident grouping.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import AsyncMock

import aiosqlite
import pytest
import pytest_asyncio

from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
from squirrelops_home_sensor.alerts.types import AlertType, Severity
from squirrelops_home_sensor.db.coordinator import connect_database
from tests.fake_event_transactions import TransactionalFake

# -- Helpers ---------------------------------------------------------------

class FakeEventBus(TransactionalFake):
    """Minimal event bus that records publications and delivers to subscribers."""

    def __init__(self) -> None:
        self.published: list[tuple[str, dict[str, Any]]] = []
        self._subscribers: dict[str, list[Any]] = {}
        self._next_seq = 1

    async def publish(
        self, event_type: str, payload: dict[str, Any], source_id: str | None = None,
    ) -> int:
        seq = self._next_seq
        self._next_seq += 1
        self.published.append((event_type, payload))
        return seq

    def subscribe(self, event_types: list[str], callback: Any) -> None:
        for et in event_types:
            self._subscribers.setdefault(et, []).append(callback)

    async def deliver(self, event_type: str, payload: dict[str, Any]) -> None:
        """Simulate event delivery to subscribers."""
        event = {"seq": self._next_seq, "event_type": event_type, "payload": payload}
        for cb in self._subscribers.get(event_type, []):
            await cb(event)

    def events_of_type(self, event_type: str) -> list[dict[str, Any]]:
        return [p for t, p in self.published if t == event_type]


# -- Fixtures --------------------------------------------------------------

@pytest_asyncio.fixture
async def db():
    conn = await connect_database(":memory:")
    conn.row_factory = aiosqlite.Row
    await conn.execute("PRAGMA foreign_keys = ON")
    from squirrelops_home_sensor.db.schema import create_all_tables
    await create_all_tables(conn)
    yield conn
    await conn.close()


@pytest.fixture
def bus():
    return FakeEventBus()


@pytest.fixture
def incident_grouper():
    return AsyncMock()


@pytest.fixture
def handler(db, bus, incident_grouper):
    h = DecoyAlertHandler(db=db, event_bus=bus, incident_grouper=incident_grouper)
    h.subscribe_to(bus)
    return h


# -- Tests -----------------------------------------------------------------

class TestDecoyTrip:
    """A decoy.trip event should create a HIGH severity alert."""

    @pytest.mark.asyncio
    async def test_rejected_and_relayed_attempts_keep_distinct_operator_evidence(self, handler, bus, db):
        outcomes = ["capacity_rejected", "guest_connect_failed", "guest_connect_timeout", "guest_connected"]
        for index, outcome in enumerate(outcomes):
            await bus.deliver("decoy.trip", {
                "source_ip": "192.0.2.44", "source_port": 53012 + index,
                "dest_port": 22, "protocol": "tcp", "interaction_type": f"ssh.{outcome}",
                "timestamp": f"2026-09-26T12:00:0{index}Z",
            })
        rows = await (await db.execute("SELECT detail FROM home_alerts")).fetchall()
        assert len(rows) == 1
        detail = json.loads(rows[0]["detail"])
        assert detail["connection_count"] == 4
        assert [e["interaction_type"] for e in detail["recent_connections"]] == [
            f"ssh.{outcome}" for outcome in outcomes
        ]
        assert len(bus.events_of_type("alert.new")) == 1
        assert len(bus.events_of_type("alert.updated")) == 3

    @pytest.mark.asyncio
    async def test_creates_alert_row(self, handler, bus, db):
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.5",
            "source_port": 54321,
            "dest_port": 8080,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:00:00Z",
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 1
        row = rows[0]
        assert row["alert_type"] == AlertType.DECOY_TRIP.value
        assert row["severity"] == Severity.HIGH.value
        assert row["source_ip"] == "10.0.0.5"
        assert "port 8080" in row["title"]

    @pytest.mark.asyncio
    async def test_publishes_alert_new(self, handler, bus, db):
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.5",
            "source_port": 54321,
            "dest_port": 8080,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:00:00Z",
        })

        alert_new_events = bus.events_of_type("alert.new")
        assert len(alert_new_events) == 1
        assert alert_new_events[0]["alert_type"] == AlertType.DECOY_TRIP.value
        assert alert_new_events[0]["severity"] == Severity.HIGH.value
        assert alert_new_events[0]["connection_count"] == 1
        assert alert_new_events[0]["ports"] == [8080]
        assert alert_new_events[0]["service_counts"] == {"8080": 1}

    @pytest.mark.asyncio
    async def test_calls_incident_grouper(self, handler, bus, db, incident_grouper):
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.5",
            "source_port": 54321,
            "dest_port": 8080,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:00:00Z",
        })

        incident_grouper.process_alert.assert_awaited_once()
        alert_id = incident_grouper.process_alert.call_args[0][0]
        assert isinstance(alert_id, int)


class TestCredentialTrip:
    """A decoy.credential_trip event should create a CRITICAL severity alert."""

    @pytest.mark.asyncio
    async def test_creates_critical_alert(self, handler, bus, db):
        await bus.deliver("decoy.credential_trip", {
            "source_ip": "10.0.0.99",
            "source_port": 12345,
            "dest_port": 445,
            "credential_used": "admin:P@ssw0rd",
            "request_path": "/passwords.txt",
            "timestamp": "2026-03-02T12:05:00Z",
            "detection_method": "decoy_http",
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 1
        row = rows[0]
        assert row["alert_type"] == AlertType.DECOY_CREDENTIAL_TRIP.value
        assert row["severity"] == Severity.CRITICAL.value
        assert row["source_ip"] == "10.0.0.99"
        assert "Credential stolen" in row["title"]

        detail = json.loads(row["detail"])
        assert detail["credential_used"] == "admin:P@ssw0rd"
        assert detail["request_path"] == "/passwords.txt"

    @pytest.mark.asyncio
    async def test_guest_login_detail_names_the_account_and_attribution(self, handler, bus, db):
        """A Studio login arrives with who logged in and how it was attributed.

        Those three fields are what make the alert actionable: the operator
        sees "buildbot via password, exact" rather than a bare port number.
        They are attacker-influenced, so they are bounded on the way in.
        """
        await bus.deliver("decoy.credential_trip", {
            "source_ip": "10.0.0.99",
            "source_port": 51000,
            "dest_port": 22,
            "credential_used": "Secret1234abcd",
            "request_path": None,
            "interaction_type": "ssh.auth_accepted",
            "timestamp": "2026-10-17T16:12:21Z",
            "detection_method": "deep_decoy",
            "decoy_name": "Studio Build Mac",
            "username": "buildbot" + "x" * 100,
            "auth_method": "password",
            "attribution": "exact",
        })

        async with db.execute("SELECT detail FROM home_alerts") as cur:
            detail = json.loads((await cur.fetchone())["detail"])

        assert detail["username"] == ("buildbot" + "x" * 100)[:64]
        assert detail["auth_method"] == "password"
        assert detail["attribution"] == "exact"
        assert detail["interaction_type"] == "ssh.auth_accepted"

    @pytest.mark.asyncio
    async def test_publishes_alert_new_critical(self, handler, bus, db):
        await bus.deliver("decoy.credential_trip", {
            "source_ip": "10.0.0.99",
            "source_port": 12345,
            "dest_port": 445,
            "credential_used": "admin:P@ssw0rd",
            "timestamp": "2026-03-02T12:05:00Z",
            "detection_method": "decoy_http",
        })

        alert_new_events = bus.events_of_type("alert.new")
        assert len(alert_new_events) == 1
        assert alert_new_events[0]["severity"] == Severity.CRITICAL.value


class TestScanConnection:
    """A minimal decoy.trip (e.g. from an nmap scan) with no request path."""

    @pytest.mark.asyncio
    async def test_minimal_payload(self, handler, bus, db):
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.7",
            "source_port": 60000,
            "dest_port": 3000,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:10:00Z",
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 1
        detail = json.loads(rows[0]["detail"])
        assert detail["dest_port"] == 3000
        assert "request_path" not in detail

    @pytest.mark.asyncio
    async def test_scan_burst_updates_one_unread_alert(
        self, handler, bus, db, incident_grouper,
    ):
        from squirrelops_home_sensor.db import queries as q

        first_decoy = await q.insert_decoy(
            db,
            name="Web",
            decoy_type="mimic",
            bind_address="192.168.1.240",
            port=80,
            created_at="2026-03-02T00:00:00Z",
            updated_at="2026-03-02T00:00:00Z",
        )
        second_decoy = await q.insert_decoy(
            db,
            name="TLS",
            decoy_type="mimic",
            bind_address="192.168.1.241",
            port=443,
            created_at="2026-03-02T00:00:00Z",
            updated_at="2026-03-02T00:00:00Z",
        )

        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.7",
            "source_port": 60000,
            "dest_port": 80,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:10:00Z",
            "decoy_id": first_decoy,
        })
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.7",
            "source_port": 60001,
            "dest_port": 443,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:10:01Z",
            "decoy_id": second_decoy,
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()
        connections = await q.list_decoy_connections(
            db,
            source_ip="10.0.0.7",
        )

        assert len(rows) == 1
        assert rows[0]["title"] == "Port scan detected from 10.0.0.7"
        detail = json.loads(rows[0]["detail"])
        assert detail["connection_count"] == 2
        assert detail["ports"] == [80, 443]
        assert detail["service_counts"] == {"80": 1, "443": 1}
        assert detail["decoy_ids"] == [first_decoy, second_decoy]
        assert len(detail["endpoints"]) == 2
        assert detail["detection_method"] == "decoy_port_scan"
        assert [item["dest_port"] for item in detail["recent_connections"]] == [
            80,
            443,
        ]
        assert len(connections) == 2
        assert len(bus.events_of_type("alert.new")) == 1
        assert len(bus.events_of_type("alert.updated")) == 1
        update = bus.events_of_type("alert.updated")[0]
        assert update["connection_count"] == 2
        assert update["ports"] == [80, 443]
        assert update["service_counts"] == {"80": 1, "443": 1}
        incident_grouper.process_alert.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_concurrent_scan_callbacks_cannot_create_duplicate_alerts(
        self, handler, bus, db,
    ):
        await asyncio.gather(*[
            handler._on_decoy_event({
                "seq": index,
                "event_type": "decoy.trip",
                "payload": {
                    "source_ip": "10.0.0.7",
                    "source_port": 60000 + index,
                    "dest_port": port,
                    "protocol": "tcp",
                    "timestamp": f"2026-03-02T12:10:{index:02d}Z",
                },
            })
            for index, port in enumerate(
                [22, 80, 443, 445, 631, 8080],
                start=1,
            )
        ])

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 1
        assert len(bus.events_of_type("alert.new")) == 1
        assert len(bus.events_of_type("alert.updated")) == 5

    @pytest.mark.asyncio
    async def test_repeated_same_endpoint_stays_one_connection_alert(
        self, handler, bus, db,
    ):
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.7",
            "dest_port": 80,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:10:00Z",
        })
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.7",
            "dest_port": 80,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:10:01Z",
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 1
        assert rows[0]["title"] == "Decoy connection from 10.0.0.7 on port 80"
        detail = json.loads(rows[0]["detail"])
        assert detail["connection_count"] == 2
        assert detail["service_counts"] == {"80": 2}
        assert len(detail["recent_connections"]) == 2
        assert len(detail["endpoints"]) == 1

    @pytest.mark.asyncio
    async def test_read_scan_alert_allows_a_new_alert(self, handler, bus, db):
        payload = {
            "source_ip": "10.0.0.7",
            "dest_port": 80,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:10:00Z",
        }
        await bus.deliver("decoy.trip", payload)
        await db.execute(
            "UPDATE home_alerts SET read_at = '2026-03-02T12:11:00Z'"
        )
        await db.commit()
        await bus.deliver("decoy.trip", {
            **payload,
            "timestamp": "2026-03-02T12:12:00Z",
        })

        async with db.execute("SELECT * FROM home_alerts ORDER BY id") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 2
        assert rows[0]["read_at"] is not None
        assert rows[1]["read_at"] is None

    @pytest.mark.asyncio
    async def test_local_measurements_and_marker_origin(self, handler, bus, db):
        from squirrelops_home_sensor.db import queries as q
        from squirrelops_home_sensor.decoys.session import Session, TripPayload

        now = "2026-03-02T00:00:00Z"
        first, second = [
            await q.insert_decoy(
                db, name="Test", decoy_type="mimic", bind_address=f"192.0.2.{i}",
                port=8080, created_at=now, updated_at=now,
            ) for i in (1, 2)
        ]
        await q.insert_planted_credential(
            db, credential_type="password", credential_value="synthetic:test",
            planted_location="/test", created_at=now, decoy_id=first,
        )
        session = Session(bytes_in=12, bytes_out=34)
        session.http("GET", {"host": "192.0.2.2", "user-agent": "curl/8.0 extra"},
                     "192.0.2.2", None)
        session.finish()
        payload = TripPayload({
            "source_ip": "192.0.2.3", "source_port": 1234, "dest_port": 8080,
            "protocol": "tcp", "timestamp": now, "decoy_id": second,
            "credential_used": "synthetic:test",
        }, session)
        await bus.deliver("decoy.trip", payload)
        await bus.deliver("decoy.credential_trip", dict(payload))
        rows = await db.execute_fetchall(
            "SELECT http_method,user_agent,bytes_in,bytes_out FROM decoy_connections WHERE self_test=0"
        )
        assert tuple(rows[0]) == ("GET", "curl/8.0", 12, 34)
        alerts = await db.execute_fetchall("SELECT title FROM home_alerts")
        assert alerts[0][0] == f"Credential from decoy {first} used on decoy {second}"
        assert "curl" not in json.dumps(bus.published)

    @pytest.mark.asyncio
    async def test_credential_connection_creates_only_critical_alert(
        self, handler, bus, db,
    ):
        from squirrelops_home_sensor.db import queries as q

        decoy_id = await q.insert_decoy(
            db,
            name="Login",
            decoy_type="mimic",
            bind_address="192.168.1.240",
            port=443,
            created_at="2026-03-02T00:00:00Z",
            updated_at="2026-03-02T00:00:00Z",
        )
        credential_id = await q.insert_planted_credential(
            db,
            credential_type="password",
            credential_value="admin:secret",
            planted_location="/login",
            created_at="2026-03-02T00:00:00Z",
            decoy_id=decoy_id,
        )
        payload = {
            "source_ip": "10.0.0.9",
            "source_port": 60003,
            "dest_port": 443,
            "protocol": "tcp",
            "request_path": "/login",
            "credential_used": "admin:secret",
            "timestamp": "2026-03-02T12:11:00Z",
            "decoy_id": decoy_id,
        }

        await bus.deliver("decoy.trip", payload)
        await bus.deliver("decoy.credential_trip", payload)

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()
        connections = await q.list_decoy_connections(db, decoy_id=decoy_id)
        credential = await q.get_planted_credential(db, credential_id)

        assert len(rows) == 1
        assert rows[0]["severity"] == Severity.CRITICAL.value
        assert rows[0]["alert_type"] == AlertType.DECOY_CREDENTIAL_TRIP.value
        assert len(connections) == 1
        assert credential["tripped"] == 1

    @pytest.mark.asyncio
    async def test_connect_only_ipp_scan_still_alerts(self, handler, bus, db):
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.7",
            "source_port": 60000,
            "dest_port": 631,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:10:00Z",
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 1
        assert rows[0]["severity"] == Severity.HIGH.value

    @pytest.mark.asyncio
    async def test_automatic_ipp_discovery_is_forensic_only(
        self, handler, bus, db,
    ):
        from squirrelops_home_sensor.db import queries as q

        decoy_id = await q.insert_decoy(
            db,
            name="Printer",
            decoy_type="mimic",
            bind_address="192.168.1.240",
            port=631,
            created_at="2026-03-02T00:00:00Z",
            updated_at="2026-03-02T00:00:00Z",
        )

        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.8",
            "source_port": 60001,
            "dest_port": 631,
            "protocol": "tcp",
            "request_path": "/ipp/print",
            "timestamp": "2026-03-02T12:10:01Z",
            "decoy_id": decoy_id,
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()
        connections = await q.list_decoy_connections(db, decoy_id=decoy_id)
        decoy = await q.get_decoy(db, decoy_id)

        assert rows == []
        assert len(connections) == 1
        assert connections[0]["request_path"] == "/ipp/print"
        assert decoy["connection_count"] == 1
        assert bus.events_of_type("alert.new") == []

    @pytest.mark.asyncio
    async def test_nonstandard_ipp_request_still_alerts(
        self, handler, bus, db,
    ):
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.9",
            "source_port": 60002,
            "dest_port": 631,
            "protocol": "tcp",
            "request_path": "/admin",
            "timestamp": "2026-03-02T12:10:02Z",
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 1


class TestDeviceEnrichment:
    """When a known device trips a decoy, alert is enriched with MAC/hostname/vendor."""

    @pytest.mark.asyncio
    async def test_enriches_with_device_info(self, handler, bus, db):
        # Seed a device record for the source IP
        await db.execute(
            """INSERT INTO devices (ip_address, mac_address, hostname, vendor, device_type,
               first_seen, last_seen, is_online)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            ("10.0.0.5", "AA:BB:CC:DD:EE:FF", "intruder-laptop", "EvilCorp",
             "unknown", "2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z", 1),
        )
        await db.execute(
            "INSERT INTO device_trust (device_id, status, updated_at) VALUES (last_insert_rowid(), 'unknown', ?)",
            ("2026-03-02T00:00:00Z",),
        )
        await db.commit()

        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.5",
            "source_port": 54321,
            "dest_port": 8080,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:00:00Z",
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 1
        row = rows[0]
        assert row["source_mac"] == "AA:BB:CC:DD:EE:FF"
        assert row["device_id"] is not None

        detail = json.loads(row["detail"])
        assert detail["hostname"] == "intruder-laptop"
        assert detail["vendor"] == "EvilCorp"

    @pytest.mark.asyncio
    async def test_unknown_device_has_no_mac(self, handler, bus, db):
        """Source IP not in devices table: source_mac and device_id should be NULL."""
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.99",
            "source_port": 54321,
            "dest_port": 8080,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:00:00Z",
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 1
        row = rows[0]
        assert row["source_mac"] is None
        assert row["device_id"] is None


class TestDecoyIdPropagation:
    """decoy_id from the event payload should be stored in the alert."""

    @pytest.mark.asyncio
    async def test_stores_decoy_id(self, handler, bus, db):
        # Seed a decoy record
        await db.execute(
            """INSERT INTO decoys (name, decoy_type, bind_address, port, status, config,
               connection_count, credential_trip_count, failure_count, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            ("test-decoy", "file_share", "192.168.1.200", 445, "active", "{}",
             0, 0, 0, "2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z"),
        )
        await db.commit()

        # Get the decoy ID
        async with db.execute("SELECT id FROM decoys WHERE name = 'test-decoy'") as cur:
            decoy_row = await cur.fetchone()
        decoy_id = decoy_row["id"]

        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.5",
            "source_port": 54321,
            "dest_port": 445,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:00:00Z",
            "decoy_id": decoy_id,
            "decoy_name": "test-decoy",
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()

        assert len(rows) == 1
        row = rows[0]
        assert row["decoy_id"] == decoy_id

        detail = json.loads(row["detail"])
        assert detail["decoy_name"] == "test-decoy"

    @pytest.mark.asyncio
    async def test_alert_new_includes_source_mac(self, handler, bus, db):
        """The alert.new event should include source_mac when device is known."""
        await db.execute(
            """INSERT INTO devices (ip_address, mac_address, hostname, vendor, device_type,
               first_seen, last_seen, is_online)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            ("10.0.0.5", "11:22:33:44:55:66", "scanner", "ScanCo",
             "unknown", "2026-03-01T00:00:00Z", "2026-03-02T00:00:00Z", 1),
        )
        await db.execute(
            "INSERT INTO device_trust (device_id, status, updated_at) VALUES (last_insert_rowid(), 'unknown', ?)",
            ("2026-03-02T00:00:00Z",),
        )
        await db.commit()

        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.5",
            "source_port": 54321,
            "dest_port": 8080,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:00:00Z",
        })

        alert_new_events = bus.events_of_type("alert.new")
        assert len(alert_new_events) == 1
        assert alert_new_events[0]["source_mac"] == "11:22:33:44:55:66"


class TestDecoyPersistence:
    """Decoy events should persist forensic records and increment counters."""

    @pytest.mark.asyncio
    async def test_trip_records_connection_and_increments_count(self, handler, bus, db):
        from squirrelops_home_sensor.db import queries as q

        decoy_id = await q.insert_decoy(
            db, name="Share", decoy_type="file_share", bind_address="0.0.0.0",
            port=445, created_at="2026-03-02T00:00:00Z", updated_at="2026-03-02T00:00:00Z",
        )

        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.5",
            "source_port": 54321,
            "dest_port": 445,
            "protocol": "tcp",
            "request_path": "/passwords.txt",
            "timestamp": "2026-03-02T12:00:00Z",
            "decoy_id": decoy_id,
        })

        conns = await q.list_decoy_connections(db, decoy_id=decoy_id)
        assert len(conns) == 1
        assert conns[0]["source_ip"] == "10.0.0.5"
        assert conns[0]["port"] == 445

        decoy = await q.get_decoy(db, decoy_id)
        assert decoy["connection_count"] == 1

    @pytest.mark.asyncio
    async def test_credential_trip_increments_count_and_marks_credential(self, handler, bus, db):
        from squirrelops_home_sensor.db import queries as q

        decoy_id = await q.insert_decoy(
            db, name="Share", decoy_type="file_share", bind_address="0.0.0.0",
            port=445, created_at="2026-03-02T00:00:00Z", updated_at="2026-03-02T00:00:00Z",
        )
        cred_id = await q.insert_planted_credential(
            db, credential_type="password", credential_value="admin:P@ssw0rd",
            planted_location="/passwords.txt", created_at="2026-03-02T00:00:00Z",
            decoy_id=decoy_id,
        )

        await bus.deliver("decoy.credential_trip", {
            "source_ip": "10.0.0.99",
            "source_port": 12345,
            "dest_port": 445,
            "credential_used": "admin:P@ssw0rd",
            "request_path": "/passwords.txt",
            "timestamp": "2026-03-02T12:05:00Z",
            "detection_method": "decoy_http",
            "decoy_id": decoy_id,
        })

        decoy = await q.get_decoy(db, decoy_id)
        assert decoy["credential_trip_count"] == 1

        cred = await q.get_planted_credential(db, cred_id)
        assert cred["tripped"] == 1
        assert cred["first_tripped_at"] is not None


class TestNoIncidentGrouper:
    """Handler works without an incident grouper."""

    @pytest.mark.asyncio
    async def test_no_grouper(self, db, bus):
        handler = DecoyAlertHandler(db=db, event_bus=bus, incident_grouper=None)
        handler.subscribe_to(bus)

        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.1",
            "source_port": 55555,
            "dest_port": 8123,
            "protocol": "tcp",
            "timestamp": "2026-03-02T12:15:00Z",
        })

        async with db.execute("SELECT COUNT(*) as cnt FROM home_alerts") as cur:
            row = await cur.fetchone()

        assert row["cnt"] == 1


# ---------------------------------------------------------------------------
# Intent-driven severity and titles (#62)
# ---------------------------------------------------------------------------


def _studio_trip(**changes):
    payload = {
        "source_ip": "10.0.0.9", "source_port": 51000, "dest_port": 445, "protocol": "tcp",
        "timestamp": "2026-10-18T03:00:00Z", "decoy_name": "Studio Build Mac",
        "intruder_intent": "scanner", "narrative_stage": 0, "interaction_type": "smb.guest_connected",
    }
    payload.update(changes)
    return payload


class TestIntentDrivenTrips:
    """The campaign's intent and stage already ride on the event; the alert must show them."""

    @pytest.mark.asyncio
    async def test_write_activity_is_critical_and_says_so(self, handler, bus, db):
        await bus.deliver("decoy.trip", _studio_trip(intruder_intent="ransomware", narrative_stage=4))

        async with db.execute("SELECT * FROM home_alerts") as cur:
            row = (await cur.fetchall())[0]
        assert row["severity"] == "critical"
        assert row["title"] == "Write activity on Studio Build Mac from 10.0.0.9"
        detail = json.loads(row["detail"])
        assert detail["intruder_intent"] == "ransomware"
        assert detail["narrative_stage"] == 4
        assert detail["max_narrative_stage"] == 4
        announced = bus.events_of_type("alert.new")[0]
        assert announced["severity"] == "critical"
        assert announced["intruder_intent"] == "ransomware"
        assert announced["narrative_stage"] == 4
        assert "ransomware" in announced["summary"] and "write activity" in announced["summary"]

    @pytest.mark.asyncio
    async def test_agent_and_credential_hunting_get_their_own_titles(self, handler, bus, db):
        await bus.deliver("decoy.trip", _studio_trip(
            source_ip="10.0.0.10", dest_port=8765, intruder_intent="developer_agent", narrative_stage=3,
        ))
        await bus.deliver("decoy.trip", _studio_trip(
            source_ip="10.0.0.11", intruder_intent="credential_hunter", narrative_stage=2,
        ))

        async with db.execute("SELECT severity, title FROM home_alerts ORDER BY id") as cur:
            rows = [(r["severity"], r["title"]) for r in await cur.fetchall()]
        assert rows == [
            ("high", "AI agent probing Studio Build Mac from 10.0.0.10"),
            ("high", "Credential hunting on Studio Build Mac from 10.0.0.11"),
        ]

    @pytest.mark.asyncio
    async def test_plain_scanner_trip_keeps_the_existing_title(self, handler, bus, db):
        await bus.deliver("decoy.trip", _studio_trip())

        async with db.execute("SELECT severity, title FROM home_alerts") as cur:
            row = (await cur.fetchone())
        assert (row["severity"], row["title"]) == ("high", "Decoy connection from 10.0.0.9 on port 445")

    @pytest.mark.asyncio
    async def test_a_folded_alert_escalates_when_the_campaign_turns_destructive(self, handler, bus, db):
        await bus.deliver("decoy.trip", _studio_trip())
        await bus.deliver("decoy.trip", _studio_trip(
            source_port=51001, intruder_intent="ransomware", narrative_stage=4,
            interaction_type="smb.guest_connected",
        ))

        async with db.execute("SELECT * FROM home_alerts") as cur:
            rows = await cur.fetchall()
        assert len(rows) == 1
        assert rows[0]["severity"] == "critical"
        assert rows[0]["title"] == "Write activity on Studio Build Mac from 10.0.0.9"
        updated = bus.events_of_type("alert.updated")
        assert len(updated) == 1
        # Severity and title both changed, which is exactly what the dispatcher
        # re-notifies on, so the Slack message says Critical, not High.
        assert updated[0]["severity"] == "critical"
        assert updated[0]["title"].startswith("Write activity")
        assert updated[0]["intruder_intent"] == "ransomware"

    @pytest.mark.asyncio
    async def test_severity_and_stage_never_downgrade(self, handler, bus, db):
        await bus.deliver("decoy.trip", _studio_trip(intruder_intent="ransomware", narrative_stage=4))
        await bus.deliver("decoy.trip", _studio_trip(source_port=51002, intruder_intent="scanner", narrative_stage=0))

        async with db.execute("SELECT * FROM home_alerts") as cur:
            row = (await cur.fetchall())[0]
        assert row["severity"] == "critical"
        assert row["title"] == "Write activity on Studio Build Mac from 10.0.0.9"
        detail = json.loads(row["detail"])
        assert detail["max_narrative_stage"] == 4
        assert detail["intruder_intent"] == "scanner", "latest observation is still recorded"

    @pytest.mark.asyncio
    async def test_intent_outranks_the_port_scan_label(self, handler, bus, db):
        await bus.deliver("decoy.trip", _studio_trip(
            dest_port=11434, decoy_id=None, intruder_intent="developer_agent", narrative_stage=3,
        ))
        await bus.deliver("decoy.trip", _studio_trip(
            source_port=51003, dest_port=8765, intruder_intent="developer_agent", narrative_stage=3,
        ))

        async with db.execute("SELECT * FROM home_alerts") as cur:
            row = (await cur.fetchall())[0]
        # An agent enumerating the MCP and model endpoints always touches
        # several ports. "Port scan" would be true and useless.
        assert row["title"] == "AI agent probing Studio Build Mac from 10.0.0.9"
        detail = json.loads(row["detail"])
        assert detail["detection_method"] == "decoy_port_scan"
        assert len(detail["endpoints"]) == 2


# ---------------------------------------------------------------------------
# Trusted scanners (#64)
# ---------------------------------------------------------------------------


async def _seed_device(db, ip: str, *, trusted_scanner: bool) -> int:
    cursor = await db.execute(
        """INSERT INTO devices (ip_address, mac_address, hostname, vendor, device_type,
           first_seen, last_seen, is_online, trusted_scanner)
           VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?)""",
        (ip, "AA:BB:CC:DD:EE:10", "plex-server", "Intel", "media",
         "2026-10-01T00:00:00Z", "2026-10-18T00:00:00Z", int(trusted_scanner)),
    )
    await db.commit()
    return int(cursor.lastrowid)


class TestTrustedScanner:
    @pytest.mark.asyncio
    async def test_trip_from_a_trusted_scanner_is_evidence_without_an_alert(self, handler, bus, db):
        from squirrelops_home_sensor.db import queries as q

        await _seed_device(db, "10.0.0.20", trusted_scanner=True)
        decoy_id = await q.insert_decoy(
            db, name="Web", decoy_type="mimic", bind_address="192.168.1.240", port=80,
            created_at="2026-10-18T00:00:00Z", updated_at="2026-10-18T00:00:00Z",
        )

        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.20", "source_port": 40000, "dest_port": 80,
            "protocol": "tcp", "timestamp": "2026-10-18T12:00:00Z", "decoy_id": decoy_id,
        })

        async with db.execute("SELECT * FROM home_alerts") as cur:
            assert await cur.fetchall() == []
        assert bus.events_of_type("alert.new") == []
        # The forensic record and the decoy's counters are untouched by the flag.
        assert len(await q.list_decoy_connections(db, source_ip="10.0.0.20")) == 1
        async with db.execute("SELECT connection_count FROM decoys WHERE id = ?", (decoy_id,)) as cur:
            assert (await cur.fetchone())[0] == 1

    @pytest.mark.asyncio
    async def test_credential_use_by_a_trusted_scanner_is_still_critical(self, handler, bus, db):
        await _seed_device(db, "10.0.0.20", trusted_scanner=True)

        await bus.deliver("decoy.credential_trip", {
            "source_ip": "10.0.0.20", "source_port": 40001, "dest_port": 445,
            "credential_used": "admin:P@ssw0rd", "timestamp": "2026-10-18T12:00:00Z",
            "detection_method": "decoy_http",
        })

        async with db.execute("SELECT severity FROM home_alerts") as cur:
            rows = await cur.fetchall()
        assert [r["severity"] for r in rows] == ["critical"]

    @pytest.mark.asyncio
    async def test_marking_a_source_trusted_stops_feeding_its_open_alert(self, handler, bus, db):
        device_id = await _seed_device(db, "10.0.0.20", trusted_scanner=False)
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.20", "source_port": 40000, "dest_port": 80,
            "protocol": "tcp", "timestamp": "2026-10-18T12:00:00Z",
        })
        await db.execute("UPDATE devices SET trusted_scanner = 1 WHERE id = ?", (device_id,))
        await db.commit()

        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.20", "source_port": 40002, "dest_port": 443,
            "protocol": "tcp", "timestamp": "2026-10-18T12:00:05Z",
        })

        async with db.execute("SELECT detail FROM home_alerts") as cur:
            rows = await cur.fetchall()
        assert len(rows) == 1
        assert json.loads(rows[0]["detail"])["connection_count"] == 1
        assert bus.events_of_type("alert.updated") == []

    @pytest.mark.asyncio
    async def test_untrusted_device_still_alerts(self, handler, bus, db):
        await _seed_device(db, "10.0.0.21", trusted_scanner=False)

        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.21", "source_port": 40000, "dest_port": 80,
            "protocol": "tcp", "timestamp": "2026-10-18T12:00:00Z",
        })

        async with db.execute("SELECT COUNT(*) FROM home_alerts") as cur:
            assert (await cur.fetchone())[0] == 1


class TestTrustedScannerIdentity:
    """Trust, and the device an alert names, follow the hardware address.

    The hardware address a recent ARP sweep saw at the source address when
    the connection arrived, recorded in the trip, names the device. A device
    the inventory does not know never inherits the trust or the identity of
    the device last seen at that address. When no recent sweep had seen the
    address, no device is named; only a trip from a producer with no sweep to
    consult falls back to the address.
    """

    SCANNER_MAC = "00:00:5E:00:53:10"
    NEWCOMER_MAC = "00:00:5E:00:53:20"
    SEEN_AT = "2026-10-18T11:58:00.000000Z"

    def _handler(self, db, bus, arp: dict[str, str] | None) -> DecoyAlertHandler:
        """``arp`` is what the producer's sweep shows; None for no sweep at all."""
        self._arp = arp
        h = DecoyAlertHandler(db=db, event_bus=bus, incident_grouper=AsyncMock())
        h.subscribe_to(bus)
        return h

    def _hardware(self, ip: str) -> dict[str, Any]:
        arp = getattr(self, "_arp", None)
        if arp is None:
            return {}
        mac = arp.get(ip)
        return {"source_hardware": {"mac": mac, "seen_at": self.SEEN_AT if mac else None}}

    async def _seed_scanner(self, db, ip: str) -> int:
        cursor = await db.execute(
            """INSERT INTO devices (ip_address, mac_address, hostname, vendor, device_type,
               first_seen, last_seen, is_online, trusted_scanner)
               VALUES (?, ?, 'scanner-box', 'Intel', 'computer', ?, ?, 1, 1)""",
            (ip, self.SCANNER_MAC, "2026-10-01T00:00:00Z", "2026-10-18T00:00:00Z"),
        )
        await db.commit()
        return int(cursor.lastrowid)

    async def _trip(self, bus, ip: str, **extra: Any) -> None:
        """A trip as its producer publishes it, with the sweep's sighting then."""
        await bus.deliver("decoy.trip", {
            "source_ip": ip, "source_port": 40000, "dest_port": 80, "protocol": "tcp",
            "timestamp": "2026-10-18T12:00:00Z", **self._hardware(ip), **extra,
        })

    @pytest.mark.asyncio
    async def test_a_new_device_on_a_trusted_scanners_old_address_raises_an_alert(
        self, db, bus
    ):
        from squirrelops_home_sensor.db import queries as q

        await self._seed_scanner(db, "192.0.2.20")
        decoy_id = await q.insert_decoy(
            db, name="Web", decoy_type="mimic", bind_address="192.0.2.240", port=80,
            created_at="2026-10-18T00:00:00Z", updated_at="2026-10-18T00:00:00Z",
        )
        self._handler(db, bus, {"192.0.2.20": self.NEWCOMER_MAC})

        await self._trip(bus, "192.0.2.20", decoy_id=decoy_id)

        async with db.execute("SELECT source_mac, device_id, detail FROM home_alerts") as cur:
            rows = await cur.fetchall()
        assert len(rows) == 1
        # The alert names the device that connected, not the scanner.
        assert rows[0]["source_mac"] == self.NEWCOMER_MAC
        assert rows[0]["device_id"] is None
        assert "hostname" not in json.loads(rows[0]["detail"])
        assert len(bus.events_of_type("alert.new")) == 1
        connections = await q.list_decoy_connections(db, source_ip="192.0.2.20")
        assert [c["source_mac"] for c in connections] == [self.NEWCOMER_MAC]

    @pytest.mark.asyncio
    async def test_a_different_device_at_the_same_address_gets_its_own_trip_alert(
        self, db, bus
    ):
        """An open trip alert folds repeat hits from one device, not one address.

        When the address passes to another device, its trips must not fold
        into the earlier device's unread alert, which names that device.
        """
        arp = {"192.0.2.30": "00:00:5e:00:53:31"}
        self._handler(db, bus, arp)
        await self._trip(bus, "192.0.2.30")
        arp["192.0.2.30"] = "00:00:5e:00:53:32"
        await self._trip(bus, "192.0.2.30")
        await self._trip(bus, "192.0.2.30")

        async with db.execute(
            "SELECT source_mac FROM home_alerts ORDER BY id"
        ) as cur:
            macs = [row["source_mac"] for row in await cur.fetchall()]
        assert [m.lower() for m in macs] == ["00:00:5e:00:53:31", "00:00:5e:00:53:32"]

    @pytest.mark.asyncio
    async def test_a_trip_keeps_the_device_seen_when_it_connected(self, db, bus):
        """The address passes to a trusted scanner while the trip waits its turn.

        The trip carries the hardware address the ARP sweep had seen when the
        connection was made. A later sweep that gives the address to the
        operator's scanner must not lend the earlier connection its exemption.
        """
        await self._seed_scanner(db, "192.0.2.21")
        arp = {"192.0.2.21": self.NEWCOMER_MAC}
        self._handler(db, bus, arp)
        payload = self._trip_payload("192.0.2.21")
        # The trip was recorded; a sweep now finds the scanner at the address
        # before the handler gets to it.
        arp["192.0.2.21"] = self.SCANNER_MAC
        await bus.deliver("decoy.trip", payload)

        async with db.execute("SELECT source_mac, device_id FROM home_alerts") as cur:
            rows = await cur.fetchall()
        assert [(r["source_mac"], r["device_id"]) for r in rows] == [(self.NEWCOMER_MAC, None)]
        assert len(bus.events_of_type("alert.new")) == 1

    def _trip_payload(self, ip: str) -> dict[str, Any]:
        return {
            "source_ip": ip, "source_port": 40000, "dest_port": 80, "protocol": "tcp",
            "timestamp": "2026-10-18T12:00:00Z", **self._hardware(ip),
        }

    @pytest.mark.asyncio
    async def test_a_folded_update_carries_the_hardware_address_it_recorded(self, db, bus):
        """The first trip came before the device was known; the second names it."""
        self._handler(db, bus, None)
        await self._trip(bus, "192.0.2.22")
        await db.execute(
            """INSERT INTO devices (ip_address, mac_address, hostname, first_seen, last_seen)
               VALUES ('192.0.2.22', ?, 'test-host-c', '2026-10-18T00:00:00Z',
                       '2026-10-18T12:00:00Z')""",
            (self.NEWCOMER_MAC,),
        )
        await db.commit()

        await self._trip(bus, "192.0.2.22")

        async with db.execute("SELECT source_mac FROM home_alerts") as cur:
            assert [r["source_mac"] for r in await cur.fetchall()] == [self.NEWCOMER_MAC]
        [first] = bus.events_of_type("alert.new")
        [update] = bus.events_of_type("alert.updated")
        assert first["source_mac"] is None
        assert update["id"] == first["id"]
        assert update["source_mac"] == self.NEWCOMER_MAC
        assert update["device_id"] is not None

    @pytest.mark.asyncio
    async def test_the_scanner_at_its_own_address_is_still_exempt(self, db, bus):
        await self._seed_scanner(db, "192.0.2.20")
        self._handler(db, bus, {"192.0.2.20": self.SCANNER_MAC.lower()})

        await self._trip(bus, "192.0.2.20")

        async with db.execute("SELECT COUNT(*) FROM home_alerts") as cur:
            assert (await cur.fetchone())[0] == 0

    @pytest.mark.asyncio
    async def test_the_exemption_follows_the_scanner_to_a_new_address(self, db, bus):
        from squirrelops_home_sensor.db import queries as q

        await self._seed_scanner(db, "192.0.2.20")
        self._handler(db, bus, {"192.0.2.31": self.SCANNER_MAC})

        await self._trip(bus, "192.0.2.31")

        async with db.execute("SELECT COUNT(*) FROM home_alerts") as cur:
            assert (await cur.fetchone())[0] == 0
        connections = await q.list_decoy_connections(db, source_ip="192.0.2.31")
        assert connections == []  # no decoy_id in the payload, so no connection row

    @pytest.mark.asyncio
    async def test_without_a_sweep_to_consult_the_ip_still_decides(self, db, bus):
        await self._seed_scanner(db, "192.0.2.20")
        self._handler(db, bus, None)

        await self._trip(bus, "192.0.2.20")

        async with db.execute("SELECT COUNT(*) FROM home_alerts") as cur:
            assert (await cur.fetchone())[0] == 0

    @pytest.mark.asyncio
    async def test_an_address_no_recent_sweep_saw_names_no_device(self, db, bus):
        """The inventory's address for the scanner is as stale as the sweep.

        No recent sweep saw who was at the address, so the scanner that was
        last recorded there neither excuses the trip nor names its source.
        """
        await self._seed_scanner(db, "192.0.2.20")
        self._handler(db, bus, {})

        await self._trip(bus, "192.0.2.20")

        async with db.execute("SELECT source_mac, device_id FROM home_alerts") as cur:
            rows = await cur.fetchall()
        assert [(r["source_mac"], r["device_id"]) for r in rows] == [(None, None)]

    @pytest.mark.asyncio
    @pytest.mark.parametrize("observed", [SCANNER_MAC, NEWCOMER_MAC])
    async def test_credential_use_is_critical_whoever_holds_the_address(
        self, db, bus, observed
    ):
        await self._seed_scanner(db, "192.0.2.20")
        self._handler(db, bus, {"192.0.2.20": observed})

        await bus.deliver("decoy.credential_trip", {
            "source_ip": "192.0.2.20", "source_port": 40001, "dest_port": 445,
            "credential_used": "admin:example-only", "timestamp": "2026-10-18T12:00:00Z",
            "detection_method": "decoy_http", **self._hardware("192.0.2.20"),
        })

        async with db.execute("SELECT severity, source_mac FROM home_alerts") as cur:
            rows = await cur.fetchall()
        assert [(r["severity"], r["source_mac"]) for r in rows] == [("critical", observed)]


# ---------------------------------------------------------------------------
# Response contract identifiers
# ---------------------------------------------------------------------------


class TestOutboundIdentifiers:
    """alert.new and alert.updated name the device and the decoy at top level.

    The response contract (webhook, Home Assistant) is built from the event
    alone, so what a controller needs to block (MAC, device) and what the
    operator needs to read (decoy, port) must not be buried in ``detail``.
    """

    @pytest.mark.asyncio
    async def test_new_alert_carries_device_and_decoy(self, handler, bus, db):
        from squirrelops_home_sensor.db import queries as q

        device_id = await _seed_device(db, "10.0.0.30", trusted_scanner=False)
        decoy_id = await q.insert_decoy(
            db, name="Studio Build Mac", decoy_type="deep", bind_address="192.168.1.241", port=445,
            created_at="2026-10-19T00:00:00Z", updated_at="2026-10-19T00:00:00Z",
        )
        await bus.deliver("decoy.trip", {
            "source_ip": "10.0.0.30", "source_port": 40000, "dest_port": 445, "protocol": "tcp",
            "timestamp": "2026-10-19T12:00:00Z", "decoy_id": decoy_id, "decoy_name": "Studio Build Mac",
        })

        event = bus.events_of_type("alert.new")[0]
        assert event["device_id"] == device_id
        assert event["source_mac"] == "AA:BB:CC:DD:EE:10"
        assert event["decoy_id"] == decoy_id
        assert event["decoy_name"] == "Studio Build Mac"
        assert event["dest_port"] == 445
        assert event["protocol"] == "tcp"

    @pytest.mark.asyncio
    async def test_updated_alert_carries_them_too(self, handler, bus, db):
        from squirrelops_home_sensor.db import queries as q

        device_id = await _seed_device(db, "10.0.0.30", trusted_scanner=False)
        decoy_id = await q.insert_decoy(
            db, name="Studio Build Mac", decoy_type="deep", bind_address="192.168.1.241", port=445,
            created_at="2026-10-19T00:00:00Z", updated_at="2026-10-19T00:00:00Z",
        )
        for port, source_port in ((445, 40000), (22, 40001)):
            await bus.deliver("decoy.trip", {
                "source_ip": "10.0.0.30", "source_port": source_port, "dest_port": port, "protocol": "tcp",
                "timestamp": "2026-10-19T12:00:00Z", "decoy_id": decoy_id, "decoy_name": "Studio Build Mac",
            })

        updated = bus.events_of_type("alert.updated")[-1]
        assert updated["device_id"] == device_id
        assert updated["decoy_id"] == decoy_id
        assert updated["decoy_name"] == "Studio Build Mac"
        assert updated["dest_port"] == 22
        assert updated["protocol"] == "tcp"
