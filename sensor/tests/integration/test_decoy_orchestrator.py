"""Integration tests for the Decoy Orchestrator.

Verifies decoy selection logic, deployment lifecycle, health state machine,
restart behavior, degradation handling, connection event processing,
and resource profile limit enforcement.
"""

import asyncio
from datetime import UTC, datetime
from unittest.mock import AsyncMock

import pytest

from squirrelops_home_sensor.decoys.orchestrator import (
    DecoyHealth,
    DecoyOrchestrator,
    _resolve_bind_address,
)
from squirrelops_home_sensor.decoys.types.base import BaseDecoy, DecoyConnectionEvent

# ---------------------------------------------------------------------------
# Helpers: fake decoy for testing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_legacy_invalid_ssh_bait_is_replaced_once_without_losing_history(db):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    now = datetime.now(UTC).isoformat()
    await db.execute("INSERT INTO decoys (id,name,decoy_type,bind_address,port,status,created_at,updated_at) VALUES (991,'QA','file_share','127.0.0.1',0,'active',?,?)", (now, now))
    legacy = "-----BEGIN RSA PRIVATE KEY-----\nYWJj\n-----END RSA PRIVATE KEY-----"
    await db.execute("INSERT INTO planted_credentials (credential_type,credential_value,planted_location,decoy_id,tripped,first_tripped_at,created_at) VALUES ('ssh_key',?,'id_rsa',991,1,?,?)", (legacy, now, now))
    await db.commit()
    instance = DecoyOrchestrator(event_bus=AsyncMock(), db=db, max_decoys=8)
    first = await instance._load_credentials(991)
    assert len(first) == 1
    load_pem_private_key(first[0].credential_value.encode(), password=None)
    second = await instance._load_credentials(991)
    assert first == second
    rows = await (await db.execute("SELECT * FROM planted_credentials WHERE decoy_id=991 ORDER BY id")).fetchall()
    assert len(rows) == 2
    assert rows[0]["credential_value"] == legacy
    assert rows[0]["tripped"] == 1
    assert rows[0]["first_tripped_at"] == now
    assert rows[1]["credential_value"] == first[0].credential_value

class FakeDecoy(BaseDecoy):
    """Controllable fake decoy for orchestrator tests."""

    def __init__(self, decoy_id: int, name: str, port: int, decoy_type: str = "file_share",
                 bind_address: str = "127.0.0.1"):
        super().__init__(decoy_id=decoy_id, name=name, port=port,
                         bind_address=bind_address, decoy_type=decoy_type)
        self._running = False
        self.start_count = 0
        self.stop_count = 0
        self.fail_on_start = False
        self.fail_on_health = False

    async def start(self) -> None:
        self.start_count += 1
        if self.fail_on_start:
            raise RuntimeError("Simulated start failure")
        self._running = True

    async def stop(self) -> None:
        self.stop_count += 1
        self._running = False

    async def health_check(self) -> bool:
        if self.fail_on_health:
            return False
        return self._running

    @property
    def is_running(self) -> bool:
        return self._running


# ---------------------------------------------------------------------------
# Decoy selection
# ---------------------------------------------------------------------------

class TestDecoySelection:
    """Orchestrator should select decoys based on discovered services."""

    @pytest.fixture
    def orchestrator(self):
        event_bus = AsyncMock()
        event_bus.publish = AsyncMock(return_value=1)
        db = AsyncMock()
        return DecoyOrchestrator(event_bus=event_bus, db=db, max_decoys=8)

    def test_dev_server_selected_for_dev_ports(self, orchestrator):
        """Ports 3000, 3001, 5173, 8000, 8080 should trigger dev server decoy."""
        services = [
            {"ip": "192.168.1.10", "port": 3000, "protocol": "tcp"},
        ]
        candidates = orchestrator.select_decoys(
            discovered_services=services,
            mdns_services=set(),
        )
        types = [c["decoy_type"] for c in candidates]
        assert "dev_server" in types

    def test_home_assistant_selected_for_mdns(self, orchestrator):
        """_home-assistant._tcp mDNS should trigger HA decoy."""
        services = []
        mdns = {"_home-assistant._tcp"}
        candidates = orchestrator.select_decoys(
            discovered_services=services,
            mdns_services=mdns,
        )
        types = [c["decoy_type"] for c in candidates]
        assert "home_assistant" in types

    def test_home_assistant_selected_for_port_8123(self, orchestrator):
        """Port 8123 should trigger HA decoy."""
        services = [
            {"ip": "192.168.1.20", "port": 8123, "protocol": "tcp"},
        ]
        candidates = orchestrator.select_decoys(
            discovered_services=services,
            mdns_services=set(),
        )
        types = [c["decoy_type"] for c in candidates]
        assert "home_assistant" in types

    def test_file_share_selected_for_smb_port(self, orchestrator):
        """Port 445 (SMB) should trigger file share decoy."""
        services = [
            {"ip": "192.168.1.30", "port": 445, "protocol": "tcp"},
        ]
        candidates = orchestrator.select_decoys(
            discovered_services=services,
            mdns_services=set(),
        )
        types = [c["decoy_type"] for c in candidates]
        assert "file_share" in types

    def test_file_share_selected_for_afp_port(self, orchestrator):
        """Port 548 (AFP) should trigger file share decoy."""
        services = [
            {"ip": "192.168.1.30", "port": 548, "protocol": "tcp"},
        ]
        candidates = orchestrator.select_decoys(
            discovered_services=services,
            mdns_services=set(),
        )
        types = [c["decoy_type"] for c in candidates]
        assert "file_share" in types

    def test_fallback_file_share_when_nothing_detected(self, orchestrator):
        """With no detected services, a file share decoy should still be selected."""
        candidates = orchestrator.select_decoys(
            discovered_services=[],
            mdns_services=set(),
        )
        assert len(candidates) >= 1
        types = [c["decoy_type"] for c in candidates]
        assert "file_share" in types

    def test_multiple_types_selected(self, orchestrator):
        """Multiple service types should produce multiple decoy candidates."""
        services = [
            {"ip": "192.168.1.10", "port": 3000, "protocol": "tcp"},
            {"ip": "192.168.1.30", "port": 445, "protocol": "tcp"},
        ]
        mdns = {"_home-assistant._tcp"}
        candidates = orchestrator.select_decoys(
            discovered_services=services,
            mdns_services=mdns,
        )
        types = {c["decoy_type"] for c in candidates}
        assert "dev_server" in types
        assert "home_assistant" in types
        assert "file_share" in types


# ---------------------------------------------------------------------------
# Profile limit enforcement
# ---------------------------------------------------------------------------

class TestProfileLimits:
    """Orchestrator must enforce max_decoys from resource profile."""

    def test_respects_max_decoys_limit(self):
        """Should not select more candidates than max_decoys."""
        event_bus = AsyncMock()
        event_bus.publish = AsyncMock(return_value=1)
        db = AsyncMock()
        orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db, max_decoys=1)

        services = [
            {"ip": "192.168.1.10", "port": 3000, "protocol": "tcp"},
            {"ip": "192.168.1.20", "port": 8123, "protocol": "tcp"},
            {"ip": "192.168.1.30", "port": 445, "protocol": "tcp"},
        ]
        candidates = orchestrator.select_decoys(
            discovered_services=services,
            mdns_services=set(),
        )
        assert len(candidates) <= 1

    def test_zero_max_decoys(self):
        """max_decoys=0 should produce no candidates."""
        event_bus = AsyncMock()
        event_bus.publish = AsyncMock(return_value=1)
        db = AsyncMock()
        orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db, max_decoys=0)

        candidates = orchestrator.select_decoys(
            discovered_services=[],
            mdns_services=set(),
        )
        assert len(candidates) == 0


class TestAutoDeployment:
    """Auto-deployment should scale and bind only to the real LAN address."""

    def test_bind_resolution_defers_when_no_lan_address_exists(self, monkeypatch):
        """Offline startup must not turn loopback into a persisted host listener."""
        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.orchestrator._route_selected_ip",
            lambda: None,
        )
        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.orchestrator._interface_ipv4_addresses",
            lambda _: ["127.0.0.1", "169.254.12.34"],
        )

        assert _resolve_bind_address(
            interface="en0",
            excluded_ips=set(),
            virtual_ip_range_start=200,
            virtual_ip_range_end=250,
        ) is None

    def test_bind_resolution_never_selects_virtual_alias(self, monkeypatch):
        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.orchestrator._route_selected_ip",
            lambda: "192.168.1.200",
        )
        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.orchestrator._interface_ipv4_addresses",
            lambda _: ["192.168.1.200", "192.168.1.79"],
        )

        assert _resolve_bind_address(
            interface="en0",
            excluded_ips={"192.168.1.200"},
            virtual_ip_range_start=200,
            virtual_ip_range_end=250,
        ) == "192.168.1.79"

    @pytest.mark.asyncio
    async def test_later_scans_add_newly_discovered_decoy_types(
        self, db, event_bus, monkeypatch,
    ):
        orchestrator = DecoyOrchestrator(
            event_bus=event_bus,
            db=db,
            max_decoys=8,
            bind_address="192.168.1.79",
        )

        def fake_factory(**kwargs):
            return FakeDecoy(
                decoy_id=kwargs["decoy_id"],
                name=kwargs["name"],
                port=kwargs["port"],
                decoy_type=kwargs["decoy_type"],
                bind_address=kwargs["bind_address"],
            )

        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.orchestrator._create_decoy_instance",
            fake_factory,
        )

        first = await orchestrator.auto_deploy([
            {"ip": "192.168.1.10", "port": 445, "protocol": "tcp"},
        ])
        second = await orchestrator.auto_deploy([
            {"ip": "192.168.1.10", "port": 445, "protocol": "tcp"},
            {"ip": "192.168.1.11", "port": 3000, "protocol": "tcp"},
        ])

        assert first == 1
        assert second == 1
        cursor = await db.execute(
            "SELECT decoy_type, bind_address FROM decoys ORDER BY id"
        )
        rows = await cursor.fetchall()
        assert [row["decoy_type"] for row in rows] == ["file_share", "dev_server"]
        assert {row["bind_address"] for row in rows} == {"192.168.1.79"}

    @pytest.mark.asyncio
    async def test_resume_migrates_legacy_wildcard_bind(
        self, db, event_bus, monkeypatch,
    ):
        await db.execute(
            """INSERT INTO decoys
               (name, decoy_type, bind_address, port, status, config,
                created_at, updated_at)
               VALUES ('Legacy', 'file_share', '0.0.0.0', 9900, 'active', '{}',
                       '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"""
        )
        await db.commit()
        orchestrator = DecoyOrchestrator(
            event_bus=event_bus,
            db=db,
            bind_address="192.168.1.79",
        )

        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.orchestrator._create_decoy_instance",
            lambda **kwargs: FakeDecoy(
                decoy_id=kwargs["decoy_id"],
                name=kwargs["name"],
                port=kwargs["port"],
                decoy_type=kwargs["decoy_type"],
                bind_address=kwargs["bind_address"],
            ),
        )

        assert await orchestrator.resume_active() == 1
        row = await (
            await db.execute("SELECT bind_address FROM decoys WHERE name = 'Legacy'")
        ).fetchone()
        assert row["bind_address"] == "192.168.1.79"
        record = orchestrator.get_decoy(1)
        assert record is not None
        assert record.decoy.bind_address == "192.168.1.79"

    @pytest.mark.asyncio
    async def test_deferred_resume_retries_after_network_returns(
        self, db, event_bus, monkeypatch,
    ):
        """An offline startup stays degraded and a later scan restores the listener."""
        await db.execute(
            """INSERT INTO decoys
               (name, decoy_type, bind_address, port, status, config,
                created_at, updated_at)
               VALUES ('Legacy', 'file_share', '127.0.0.1', 9900, 'active', '{}',
                       '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"""
        )
        await db.commit()

        route_address: dict[str, str | None] = {"value": None}
        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.orchestrator._route_selected_ip",
            lambda: route_address["value"],
        )
        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.orchestrator._interface_ipv4_addresses",
            lambda _: [route_address["value"]] if route_address["value"] else [],
        )
        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.orchestrator._create_decoy_instance",
            lambda **kwargs: FakeDecoy(
                decoy_id=kwargs["decoy_id"],
                name=kwargs["name"],
                port=kwargs["port"],
                decoy_type=kwargs["decoy_type"],
                bind_address=kwargs["bind_address"],
            ),
        )
        orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db)

        assert await orchestrator.resume_active() == 0
        row = await (
            await db.execute(
                "SELECT status, bind_address FROM decoys WHERE name = 'Legacy'"
            )
        ).fetchone()
        assert (row["status"], row["bind_address"]) == ("degraded", "0.0.0.0")
        assert orchestrator.get_decoy(1) is None

        route_address["value"] = "192.168.1.79"
        assert await orchestrator.auto_deploy([]) == 1
        row = await (
            await db.execute(
                "SELECT status, bind_address FROM decoys WHERE name = 'Legacy'"
            )
        ).fetchone()
        assert (row["status"], row["bind_address"]) == ("active", "192.168.1.79")
        record = orchestrator.get_decoy(1)
        assert record is not None
        assert record.decoy.bind_address == "192.168.1.79"


# ---------------------------------------------------------------------------
# Deployment lifecycle
# ---------------------------------------------------------------------------

class TestDeployment:
    """deploy_decoy() should start a decoy and track it."""

    @pytest.fixture
    def orchestrator(self):
        event_bus = AsyncMock()
        event_bus.publish = AsyncMock(return_value=1)
        db = AsyncMock()
        return DecoyOrchestrator(event_bus=event_bus, db=db, max_decoys=8)

    @pytest.mark.asyncio
    async def test_deploy_starts_decoy(self, orchestrator):
        """deploy_decoy should call start() on the decoy."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)
        assert decoy.start_count == 1
        assert decoy.is_running

    @pytest.mark.asyncio
    async def test_deploy_tracks_decoy(self, orchestrator):
        """Deployed decoy should appear in orchestrator's active list."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)
        assert orchestrator.get_decoy(1) is not None

    @pytest.mark.asyncio
    async def test_deploy_publishes_event(self, orchestrator):
        """Deploying a decoy should publish a decoy.health_changed event."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)
        orchestrator._event_bus.publish.assert_called()

    @pytest.mark.asyncio
    async def test_deploy_sets_connection_callback(self, orchestrator):
        """Deployed decoy should have its connection callback set."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)
        assert decoy.on_connection is not None

    @pytest.mark.asyncio
    async def test_stop_all(self, orchestrator):
        """stop_all() should stop all deployed decoys."""
        d1 = FakeDecoy(decoy_id=1, name="d1", port=9001)
        d2 = FakeDecoy(decoy_id=2, name="d2", port=9002)
        await orchestrator.deploy_decoy(d1)
        await orchestrator.deploy_decoy(d2)
        await orchestrator.stop_all()
        assert not d1.is_running
        assert not d2.is_running


# ---------------------------------------------------------------------------
# Health state machine
# ---------------------------------------------------------------------------

class TestHealthStateMachine:
    """Health state machine: ACTIVE -> RESTARTING -> DEGRADED cycle."""

    @pytest.fixture
    def orchestrator(self, db, event_bus):
        return DecoyOrchestrator(event_bus=event_bus, db=db, max_decoys=8)

    @pytest.mark.asyncio
    async def test_initial_state_is_active(self, orchestrator):
        """After deployment, health state should be ACTIVE."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)
        record = orchestrator.get_decoy(1)
        assert record.health == DecoyHealth.ACTIVE

    @pytest.mark.asyncio
    async def test_crash_triggers_restart(self, orchestrator):
        """A failed health check should trigger restart attempt."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        # Simulate crash
        decoy._running = False
        decoy.fail_on_health = True

        await orchestrator.check_health()

        # Should have attempted restart
        assert decoy.start_count >= 2  # initial start + restart

    @pytest.mark.asyncio
    async def test_successful_restart_returns_to_active(self, orchestrator):
        """After a successful restart, state should return to ACTIVE."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        # Simulate crash then recovery
        decoy._running = False
        decoy.fail_on_health = True
        # The restart will call start() which succeeds (fail_on_start is False)
        decoy.fail_on_health = False

        await orchestrator.check_health()

        record = orchestrator.get_decoy(1)
        assert record.health == DecoyHealth.ACTIVE

    @pytest.mark.asyncio
    async def test_a_failed_restart_degrades(self, orchestrator):
        """A listener whose restart failed is DEGRADED, not ACTIVE."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        decoy._running = False
        decoy.fail_on_start = True

        await orchestrator.check_health()

        record = orchestrator.get_decoy(1)
        assert record.health == DecoyHealth.DEGRADED
        assert record.failure_count == 1
        assert record.next_retry_at is not None

    @pytest.mark.asyncio
    async def test_manual_restart_resets_failure_count(
        self, orchestrator, db, monkeypatch,
    ):
        """Manual restart should reset failure count and return to ACTIVE."""
        monkeypatch.setattr(orchestrator, "_get_bind_address", AsyncMock(return_value="127.0.0.1"))
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await db.execute(
            """INSERT INTO decoys
               (id, name, decoy_type, bind_address, port, status, config,
                created_at, updated_at)
               VALUES (1, 'test', 'file_share', '127.0.0.1', 9999, 'active',
                       '{}', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"""
        )
        await db.commit()
        await orchestrator.deploy_decoy(decoy)

        # Accumulate failures
        decoy._running = False
        decoy.fail_on_start = True
        for _ in range(2):
            await orchestrator.check_health()

        # Manual restart with working decoy
        decoy.fail_on_start = False
        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.orchestrator._create_decoy_instance",
            lambda **_: decoy,
        )
        assert await orchestrator.restart_decoy(1) is True

        record = orchestrator.get_decoy(1)
        assert record.health == DecoyHealth.ACTIVE
        assert record.failure_count == 0


# ---------------------------------------------------------------------------
# Connection handler
# ---------------------------------------------------------------------------

class TestConnectionHandler:
    """Orchestrator should process connection events from decoys."""

    @pytest.fixture
    def orchestrator(self):
        event_bus = AsyncMock()
        event_bus.publish = AsyncMock(return_value=1)
        db = AsyncMock()
        return DecoyOrchestrator(event_bus=event_bus, db=db, max_decoys=8)

    @pytest.mark.asyncio
    async def test_connection_publishes_trip_event(self, orchestrator):
        """A decoy connection should publish a decoy.trip event."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        # Simulate a connection by invoking the callback
        event = DecoyConnectionEvent(
            source_ip="192.168.1.99",
            source_port=54321,
            dest_port=9999,
            protocol="tcp",
            timestamp=datetime.now(UTC),
            request_path="/api/health",
        )
        decoy._notify_connection(event)

        # Allow async processing
        await asyncio.sleep(0.1)

        # Should have published decoy.trip
        calls = orchestrator._event_bus.publish.call_args_list
        trip_calls = [c for c in calls if c[0][0] == "decoy.trip"]
        assert len(trip_calls) >= 1

    @pytest.mark.asyncio
    async def test_trips_record_the_hardware_seen_when_the_connection_arrived(self):
        """The sighting is taken as the connection arrives, not when it is published.

        A sweep that gives the address to another device before the trip is
        handled must not change who the trip says connected.
        """
        from squirrelops_home_sensor.events.attribution import HardwareSighting

        event_bus = AsyncMock()
        event_bus.publish = AsyncMock(return_value=1)
        arp = {"192.0.2.99": HardwareSighting("00:00:5E:00:53:99", "2026-12-05T09:58:00.000000Z")}
        orchestrator = DecoyOrchestrator(
            event_bus=event_bus, db=AsyncMock(), max_decoys=8, hardware_sighting=arp.get
        )
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        decoy._notify_connection(
            DecoyConnectionEvent(
                source_ip="192.0.2.99",
                source_port=54321,
                dest_port=9999,
                protocol="tcp",
                timestamp=datetime.now(UTC),
                credential_used="admin:example-only",
            )
        )
        arp["192.0.2.99"] = HardwareSighting("00:00:5E:00:53:10", "2026-12-05T10:00:00.000000Z")
        await asyncio.sleep(0.1)

        published = {c[0][0]: c[0][1] for c in event_bus.publish.call_args_list}
        expected = {"mac": "00:00:5E:00:53:99", "seen_at": "2026-12-05T09:58:00.000000Z"}
        assert published["decoy.trip"]["source_hardware"] == expected
        assert published["decoy.credential_trip"]["source_hardware"] == expected

    @pytest.mark.asyncio
    async def test_a_trip_says_when_no_recent_sweep_saw_the_address(self):
        event_bus = AsyncMock()
        event_bus.publish = AsyncMock(return_value=1)
        orchestrator = DecoyOrchestrator(
            event_bus=event_bus, db=AsyncMock(), max_decoys=8, hardware_sighting=lambda ip: None
        )
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)
        decoy._notify_connection(
            DecoyConnectionEvent(
                source_ip="192.0.2.98", source_port=54321, dest_port=9999,
                protocol="tcp", timestamp=datetime.now(UTC),
            )
        )
        await asyncio.sleep(0.1)
        [trip] = [c[0][1] for c in event_bus.publish.call_args_list if c[0][0] == "decoy.trip"]
        assert trip["source_hardware"] == {"mac": None, "seen_at": None}

    @pytest.mark.asyncio
    async def test_connection_from_worker_thread_publishes_trip_event(self, orchestrator):
        """A connection raised on a non-event-loop thread (as the HTTP-emulator
        decoys do via ThreadingHTTPServer) must still publish decoy.trip.

        Regression test: the orchestrator previously scheduled the async handler
        with asyncio.get_event_loop().create_task(), which raises RuntimeError on
        a thread with no running loop. The emulator swallows callback exceptions,
        so the trip was silently dropped and no alert ever fired.
        """
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        event = DecoyConnectionEvent(
            source_ip="192.168.1.99",
            source_port=54321,
            dest_port=9999,
            protocol="tcp",
            timestamp=datetime.now(UTC),
            request_path="/api/health",
        )

        def _worker():
            # Mirror clownpeanuts emulator: callback runs on a worker thread and
            # any exception it raises is caught and swallowed.
            try:
                decoy._notify_connection(event)
            except Exception:
                pass

        await asyncio.to_thread(_worker)
        await asyncio.sleep(0.1)

        calls = orchestrator._event_bus.publish.call_args_list
        trip_calls = [c for c in calls if c[0][0] == "decoy.trip"]
        assert len(trip_calls) >= 1

    @pytest.mark.asyncio
    async def test_credential_trip_publishes_credential_event(self, orchestrator):
        """A connection with credential_used should publish decoy.credential_trip."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        event = DecoyConnectionEvent(
            source_ip="192.168.1.99",
            source_port=54321,
            dest_port=9999,
            protocol="tcp",
            timestamp=datetime.now(UTC),
            request_path="/.env",
            credential_used="AKIA1234567890ABCDEF",
        )
        decoy._notify_connection(event)

        await asyncio.sleep(0.1)

        calls = orchestrator._event_bus.publish.call_args_list
        cred_calls = [c for c in calls if c[0][0] == "decoy.credential_trip"]
        assert len(cred_calls) >= 1
        payload = cred_calls[0][0][1]
        assert payload["credential_used"] == "AKIA1234567890ABCDEF"

    @pytest.mark.asyncio
    async def test_connection_without_credential_no_credential_event(self, orchestrator):
        """A connection without credential_used should NOT publish decoy.credential_trip."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        event = DecoyConnectionEvent(
            source_ip="192.168.1.50",
            source_port=12345,
            dest_port=9999,
            protocol="tcp",
            timestamp=datetime.now(UTC),
            request_path="/",
        )
        decoy._notify_connection(event)

        await asyncio.sleep(0.1)

        calls = orchestrator._event_bus.publish.call_args_list
        cred_calls = [c for c in calls if c[0][0] == "decoy.credential_trip"]
        assert len(cred_calls) == 0


# ---------------------------------------------------------------------------
# Degradation and recovery
# ---------------------------------------------------------------------------

class TestDegradationRecovery:
    """DEGRADED decoys are retried when their scheduled retry is due."""

    @pytest.fixture
    def orchestrator(self, db, event_bus):
        # A real bus and database: a health change is saved and announced in
        # one event transaction.
        return DecoyOrchestrator(event_bus=event_bus, db=db, max_decoys=8)

    @pytest.mark.asyncio
    async def test_degraded_decoy_tracked(self, orchestrator):
        """Degraded decoys should remain in the orchestrator's records."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        decoy._running = False
        decoy.fail_on_start = True
        for _ in range(3):
            await orchestrator.check_health()

        record = orchestrator.get_decoy(1)
        assert record is not None
        assert record.health == DecoyHealth.DEGRADED

    @pytest.mark.asyncio
    async def test_degraded_recovery_attempt(self, orchestrator):
        """check_degraded() restarts a degraded decoy whose retry is due."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        decoy._running = False
        decoy.fail_on_start = True
        for _ in range(3):
            await orchestrator.check_health()

        record = orchestrator.get_decoy(1)
        assert record.health == DecoyHealth.DEGRADED

        # Fix the decoy and make its scheduled retry due
        decoy.fail_on_start = False
        record.next_retry_at = datetime(2020, 1, 1, tzinfo=UTC)

        await orchestrator.check_degraded()

        record = orchestrator.get_decoy(1)
        assert record.health == DecoyHealth.ACTIVE

    @pytest.mark.asyncio
    async def test_degraded_stays_degraded_on_failure(self, orchestrator):
        """If recovery attempt fails, decoy should remain DEGRADED."""
        decoy = FakeDecoy(decoy_id=1, name="test", port=9999)
        await orchestrator.deploy_decoy(decoy)

        decoy._running = False
        decoy.fail_on_start = True
        for _ in range(3):
            await orchestrator.check_health()

        record = orchestrator.get_decoy(1)
        record.next_retry_at = datetime(2020, 1, 1, tzinfo=UTC)
        starts = decoy.start_count

        await orchestrator.check_degraded()

        record = orchestrator.get_decoy(1)
        assert decoy.start_count == starts + 1
        assert record.health == DecoyHealth.DEGRADED
