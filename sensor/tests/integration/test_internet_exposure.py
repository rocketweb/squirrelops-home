"""Internet exposure audit: what the router says it forwards from the internet.

Each rule from squirrelops/docs/home-specs/2026-12-02-internet-exposure-audit.md has a test
here: the first read is one review alert, later mappings alert individually,
"Expected" is keyed on device, protocol and internal port, a mapping to the
sensor or a decoy is its own High issue, and nothing identifying or written by
the device reaches an outbound summary. Fixtures use documentation addresses.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from squirrelops_home_sensor.alerts.dispatcher import (
    format_response_event,
    format_slack_payload,
)
from squirrelops_home_sensor.alerts.types import AlertType, Severity
from squirrelops_home_sensor.network.upnp_igd import (
    GatewayDiscovery,
    PortMappingEntry,
    PortMappingTable,
    WanConnectionService,
)
from squirrelops_home_sensor.scanner.ssdp_scanner import MAX_XML_BYTES, SSDPScanner
from squirrelops_home_sensor.security.exposure import (
    LOW_FINDING_MISSES,
    REMOVAL_CONFIRM_READS,
    ExposureLedger,
    GatewayContext,
    InternetExposureAudit,
    MappingNotFoundError,
    RouterGuardGatewayCheck,
    RouterReport,
    SensorMappingNotAcceptableError,
)
from squirrelops_home_sensor.security.network_identity import (
    GATEWAY as GATEWAY_KIND,
)
from squirrelops_home_sensor.security.network_identity import (
    NetworkIdentityMonitor,
    Observation,
    gateway_value,
)
from tests.http_streams import StreamingMockTransport

GATEWAY = "192.0.2.1"
SENSOR = "192.0.2.10"
NAS = "192.0.2.20"
CONSOLE = "192.0.2.30"
CAMERA = "192.0.2.40"
STRANGER = "192.0.2.99"
DECOY = "192.0.2.200"
NAS_MAC = "00:00:5E:00:53:20"
ROUTER_MAC = "00:00:5e:00:53:01"
IMPOSTOR_MAC = "00:00:5e:00:53:66"
EXPOSURE = AlertType.SECURITY_INTERNET_EXPOSURE.value
WAN_SERVICE = "urn:schemas-upnp-org:service:WANIPConnection /ctl/IPConn"


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, minutes: float = 30) -> None:
        self.now += timedelta(minutes=minutes)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def published(event_bus):
    events: list[dict] = []

    async def record(event: dict) -> None:
        events.append(event)

    event_bus.subscribe(["alert.new", "alert.updated"], record)
    return events


@pytest.fixture
def ledger(db, event_bus, clock) -> ExposureLedger:
    return ExposureLedger(db=db, event_bus=event_bus, clock=clock, sensor_ip=SENSOR)


async def _seed(db) -> None:
    now = "2026-12-01T08:00:00.000000Z"
    devices = [
        (1, NAS, NAS_MAC, "nas-hostname", "ExampleVendor", "nas", "Family NAS", "approved"),
        (2, CONSOLE, "00:00:5E:00:53:30", None, "ExampleGames", "game_console", None, "approved"),
        (3, CAMERA, "00:00:5E:00:53:40", "cam-1", "ExampleCam", "camera", None, "unknown"),
    ]
    for device_id, ip, mac, hostname, vendor, dtype, name, trust in devices:
        await db.execute(
            """INSERT INTO devices
               (id, ip_address, mac_address, hostname, vendor, device_type,
                custom_name, first_seen, last_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (device_id, ip, mac, hostname, vendor, dtype, name, now, now),
        )
        await db.execute(
            "INSERT INTO device_trust (device_id, status, approved_by, updated_at) "
            "VALUES (?, ?, 'user', ?)",
            (device_id, trust, now),
        )
    await db.execute(
        "INSERT INTO virtual_ips (ip_address, interface, created_at) VALUES (?, 'en0', ?)",
        (DECOY, now),
    )
    await db.commit()


@pytest.fixture
async def seeded(db):
    await _seed(db)
    return db


def _m(
    external_port: int,
    internal_port: int,
    client: str = NAS,
    protocol: str = "tcp",
    description: str | None = "device-chosen text",
    enabled: bool = True,
    wan_service: str = WAN_SERVICE,
) -> PortMappingEntry:
    """One entry as the audit hands it to the ledger: tagged with its WAN service."""
    return PortMappingEntry(
        protocol=protocol,
        external_port=external_port,
        internal_client=client,
        internal_port=internal_port,
        description=description,
        enabled=enabled,
        lease_duration=0,
        wan_service=wan_service,
    )


def _report(
    *entries: PortMappingEntry,
    complete: bool = True,
    natpmp: bool | None = False,
    wan_services: tuple[str, ...] | None = None,
):
    return RouterReport(
        igd_found=True,
        table=PortMappingTable(
            entries=tuple(entries), complete=complete, answered=True, wan_services=wan_services
        ),
        natpmp=natpmp,
    )


async def _settle() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


async def _read(ledger, clock, *entries, **kwargs) -> int:
    clock.advance()
    result = await ledger.record(_report(*entries, **kwargs))
    await _settle()
    return result.new_alerts


async def _alerts(db, *, include_low: bool = False) -> list[dict]:
    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE alert_type = ? ORDER BY id", (EXPOSURE,)
    )
    rows = [dict(row) for row in await cursor.fetchall()]
    if include_low:
        return rows
    return [
        row for row in rows
        if row["issue_key"] not in ("exposure:upnp-enabled", "exposure:natpmp-enabled")
    ]


async def _mappings(db) -> list[dict]:
    cursor = await db.execute("SELECT * FROM port_mappings ORDER BY id")
    return [dict(row) for row in await cursor.fetchall()]


def _entries(alert: dict) -> list[dict]:
    return json.loads(alert["detail"])["mappings"]


# -- First run and later mappings ----------------------------------------------


class TestFirstRunIsAReview:
    @pytest.mark.asyncio
    async def test_three_existing_mappings_make_one_grouped_alert(
        self, seeded, ledger, clock, published
    ) -> None:
        created = await _read(
            ledger, clock,
            _m(2222, 22), _m(3074, 3074, CONSOLE, "udp"), _m(8443, 443),
        )

        alerts = await _alerts(seeded)
        assert len(alerts) == 1
        review = alerts[0]
        assert review["issue_key"] == "exposure:review"
        assert review["title"] == "3 ports are open to the internet"
        assert review["severity"] == Severity.HIGH.value
        assert review["device_count"] == 2
        assert review["source_ip"] is None and review["source_mac"] is None
        entries = _entries(review)
        assert {(e["protocol"], e["internal_port"]) for e in entries} == {
            ("tcp", 22), ("udp", 3074), ("tcp", 443),
        }
        assert {e["device_name"] for e in entries} == {"Family NAS", "ExampleGames game_console"}
        # The review plus the Low "router accepts UPnP mappings" finding.
        assert created == 2
        assert [e["payload"]["issue_key"] for e in published if e["event_type"] == "alert.new"] == [
            "exposure:review", "exposure:upnp-enabled",
        ]

    @pytest.mark.asyncio
    async def test_a_fourth_mapping_later_raises_one_new_alert(
        self, seeded, ledger, clock, published
    ) -> None:
        await _read(ledger, clock, _m(2222, 22), _m(3074, 3074, CONSOLE, "udp"), _m(8443, 443))
        published.clear()

        created = await _read(
            ledger, clock,
            _m(2222, 22), _m(3074, 3074, CONSOLE, "udp"), _m(8443, 443), _m(8080, 8080, CONSOLE),
        )

        assert created == 1
        alerts = await _alerts(seeded)
        assert [a["issue_key"] for a in alerts] == ["exposure:review", "exposure:tcp:8080"]
        new = alerts[1]
        assert new["severity"] == Severity.MEDIUM.value
        assert new["title"] == "HTTP (alternate) open to the internet on 1 device"
        assert [e["event_type"] for e in published] == ["alert.new"]

    @pytest.mark.asyncio
    async def test_an_empty_table_on_first_run_raises_no_review(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        assert await _alerts(seeded) == []
        # Established on the empty read, so the first mapping is news.
        assert await _read(ledger, clock, _m(2222, 22)) == 1
        assert [a["issue_key"] for a in await _alerts(seeded)] == ["exposure:tcp:22"]

    @pytest.mark.asyncio
    async def test_incomplete_reads_before_the_first_complete_one_stay_quiet(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock, _m(2222, 22), complete=False)
        await _read(ledger, clock, _m(2222, 22), _m(8443, 443), complete=False)
        assert await _alerts(seeded) == []

        await _read(ledger, clock, _m(2222, 22), _m(8443, 443))
        alerts = await _alerts(seeded)
        assert [a["issue_key"] for a in alerts] == ["exposure:review"]
        assert alerts[0]["title"] == "2 ports are open to the internet"

    @pytest.mark.asyncio
    async def test_a_new_mapping_joins_an_open_alert_for_the_same_service(
        self, seeded, ledger, clock, published
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))
        alert = (await _alerts(seeded))[0]
        await seeded.execute("UPDATE home_alerts SET read_at = '2026-12-01T09:00:00Z' WHERE id = ?", (alert["id"],))
        await seeded.commit()
        published.clear()

        assert await _read(ledger, clock, _m(2222, 22), _m(2223, 22, CONSOLE)) == 0

        alerts = await _alerts(seeded)
        assert len(alerts) == 1
        assert alerts[0]["title"] == "SSH open to the internet on 2 devices"
        assert alerts[0]["read_at"] is None
        assert alerts[0]["device_count"] == 2
        assert [e["event_type"] for e in published] == ["alert.updated"]


# -- Severity ------------------------------------------------------------------


class TestSeverity:
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("internal_port", "expected"),
        [(22, "high"), (3389, "high"), (445, "high"), (3306, "high"), (554, "high"), (8123, "medium"), (49999, "medium")],
    )
    async def test_risky_service_classes_are_high(
        self, seeded, ledger, clock, internal_port, expected
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(40000, internal_port))
        assert (await _alerts(seeded))[0]["severity"] == expected

    @pytest.mark.asyncio
    async def test_an_unknown_device_is_high_and_flagged(self, seeded, ledger, clock) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(8080, 8080, STRANGER))
        alert = (await _alerts(seeded))[0]
        assert alert["issue_key"] == "exposure:tcp:8080"
        assert alert["severity"] == "high"
        (entry,) = _entries(alert)
        assert entry["device_id"] is None
        assert "unknown_device" in entry["flags"]

    @pytest.mark.asyncio
    async def test_an_unapproved_device_is_high_and_flagged(self, seeded, ledger, clock) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(8080, 8080, CAMERA))
        alert = (await _alerts(seeded))[0]
        assert alert["severity"] == "high"
        (entry,) = _entries(alert)
        assert entry["device_id"] == 3
        assert "unapproved_device" in entry["flags"]


# -- The sensor and its decoys -------------------------------------------------


class TestSensorExposure:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("client", [DECOY, SENSOR])
    async def test_a_mapping_to_the_sensor_or_a_decoy_is_its_own_issue(
        self, seeded, ledger, clock, client
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(8080, 8080, client))
        (alert,) = await _alerts(seeded)
        assert alert["issue_key"] == "exposure:sensor"
        assert alert["severity"] == "high"
        assert "sensor_or_decoy" in _entries(alert)[0]["flags"]

    @pytest.mark.asyncio
    async def test_a_mapping_to_an_active_mimic_decoy_is_its_own_issue(
        self, seeded, ledger, clock
    ) -> None:
        await seeded.execute(
            """INSERT INTO decoys (name, decoy_type, bind_address, port, status, created_at, updated_at)
               VALUES ('mimic', 'mimic', '192.0.2.201', 80, 'active', '2026-12-01', '2026-12-01')"""
        )
        await seeded.commit()
        await _read(ledger, clock)
        await _read(ledger, clock, _m(80, 80, "192.0.2.201"))
        assert [a["issue_key"] for a in await _alerts(seeded)] == ["exposure:sensor"]

    @pytest.mark.asyncio
    async def test_expected_is_refused_for_the_sensor_or_a_decoy(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(8080, 8080, DECOY))
        (mapping,) = await _mappings(seeded)
        with pytest.raises(SensorMappingNotAcceptableError):
            await ledger.accept(mapping["id"], accepted_by="fp")
        (mapping,) = await _mappings(seeded)
        assert mapping["accepted_at"] is None


# -- Expected ------------------------------------------------------------------


class TestExpected:
    @pytest.mark.asyncio
    async def test_expected_resolves_the_alert_and_records_who(
        self, seeded, ledger, clock, published
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))
        (mapping,) = await _mappings(seeded)
        published.clear()

        result = await ledger.accept(mapping["id"], accepted_by="client-fp")
        await _settle()

        (alert,) = await _alerts(seeded)
        assert result.resolved_alert_ids == [alert["id"]]
        assert alert["device_count"] == 0
        assert alert["actioned_at"] is not None
        assert json.loads(alert["detail"])["resolved_at"]
        assert _entries(alert)[0]["state"] == "accepted"
        (mapping,) = await _mappings(seeded)
        assert mapping["accepted_by"] == "client-fp"
        assert [e["event_type"] for e in published] == ["alert.updated"]

    @pytest.mark.asyncio
    async def test_a_changed_external_port_or_renewed_lease_raises_nothing(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))
        (mapping,) = await _mappings(seeded)
        await ledger.accept(mapping["id"], accepted_by="fp")

        for _ in range(REMOVAL_CONFIRM_READS):
            assert await _read(ledger, clock, _m(2299, 22)) == 0
        assert await _read(ledger, clock, _m(2222, 22)) == 0
        assert len(await _alerts(seeded)) == 1

    @pytest.mark.asyncio
    async def test_a_changed_internal_port_raises_an_alert(self, seeded, ledger, clock) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))
        (mapping,) = await _mappings(seeded)
        await ledger.accept(mapping["id"], accepted_by="fp")

        assert await _read(ledger, clock, _m(2222, 2200)) == 1
        assert [a["issue_key"] for a in await _alerts(seeded)] == [
            "exposure:tcp:22", "exposure:tcp:2200",
        ]

    @pytest.mark.asyncio
    async def test_the_same_port_on_another_device_still_alerts(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))
        (mapping,) = await _mappings(seeded)
        await ledger.accept(mapping["id"], accepted_by="fp")

        assert await _read(ledger, clock, _m(2222, 22), _m(2223, 22, CONSOLE)) == 1

    @pytest.mark.asyncio
    async def test_expected_on_one_review_entry_keeps_the_review_open(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock, _m(2222, 22), _m(8443, 443))
        first = (await _mappings(seeded))[0]
        result = await ledger.accept(first["id"], accepted_by="fp")

        (review,) = await _alerts(seeded)
        assert result.resolved_alert_ids == []
        assert review["device_count"] == 1
        assert review["title"] == "1 port is open to the internet"
        states = {e["internal_port"]: e["state"] for e in _entries(review)}
        assert states == {22: "accepted", 443: "active"}

    @pytest.mark.asyncio
    async def test_an_unknown_mapping_is_not_found(self, seeded, ledger) -> None:
        with pytest.raises(MappingNotFoundError):
            await ledger.accept(999, accepted_by="fp")


# -- A different device behind the same forward --------------------------------

REPLACEMENT = 4
NAS_NEW_ADDRESS = "192.0.2.21"


async def _move_device(db, device_id: int, ip: str, minutes: int) -> None:
    """The scanner saw ``device_id`` at ``ip`` (a DHCP lease moved)."""
    seen = f"2026-12-01T{8 + minutes // 60:02d}:{minutes % 60:02d}:00.000000Z"
    await db.execute(
        "UPDATE devices SET ip_address = ?, last_seen = ? WHERE id = ?", (ip, seen, device_id)
    )
    await db.commit()


async def _add_device(db, device_id: int, ip: str, trust: str = "approved") -> None:
    seen = "2026-12-01T10:00:00.000000Z"
    await db.execute(
        """INSERT INTO devices
           (id, ip_address, mac_address, hostname, vendor, device_type, first_seen, last_seen)
           VALUES (?, ?, '00:00:5E:00:53:44', NULL, 'ExampleVendor', 'laptop', ?, ?)""",
        (device_id, ip, seen, seen),
    )
    await db.execute(
        "INSERT INTO device_trust (device_id, status, approved_by, updated_at) "
        "VALUES (?, ?, 'user', ?)",
        (device_id, trust, seen),
    )
    await db.commit()


class TestADifferentDeviceBehindTheForward:
    """Expected is keyed on the device, so it never passes to another one.

    The router keys a forward on the internal address. When DHCP gives that
    address to another machine, the router keeps forwarding to whoever holds
    it. The operator approved the old device, not the new one.
    """

    @pytest.mark.asyncio
    async def test_expected_does_not_transfer_when_dhcp_moves_the_address(
        self, seeded, ledger, clock, published
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))
        (original,) = await _mappings(seeded)
        await ledger.accept(original["id"], accepted_by="fp")

        # The NAS takes a new lease; another machine gets its old address.
        await _move_device(seeded, 1, NAS_NEW_ADDRESS, minutes=90)
        await _add_device(seeded, REPLACEMENT, NAS)
        published.clear()

        assert await _read(ledger, clock, _m(2222, 22)) == 1

        old, new = await _mappings(seeded)
        assert old["id"] == original["id"]
        assert (old["device_id"], old["accepted_at"] is not None) == (1, True)
        assert old["removed_at"] is not None
        assert new["device_id"] == REPLACEMENT
        assert new["accepted_at"] is None
        assert new["removed_at"] is None
        alerts = await _alerts(seeded)
        assert [a["issue_key"] for a in alerts] == ["exposure:tcp:22", "exposure:tcp:22"]
        assert alerts[-1]["device_count"] == 1
        assert _entries(alerts[-1])[0]["device_id"] == REPLACEMENT
        assert _entries(alerts[-1])[0]["state"] == "active"
        assert [e["event_type"] for e in published] == ["alert.new"]

    @pytest.mark.asyncio
    async def test_an_address_with_no_device_yet_does_not_inherit_either(
        self, seeded, ledger, clock
    ) -> None:
        """The usual order: the old device moves before the scan sees the new one."""
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))
        (original,) = await _mappings(seeded)
        await ledger.accept(original["id"], accepted_by="fp")

        await _move_device(seeded, 1, NAS_NEW_ADDRESS, minutes=90)
        assert await _read(ledger, clock, _m(2222, 22)) == 1
        alert = (await _alerts(seeded))[-1]
        assert alert["severity"] == "high"
        assert "unknown_device" in _entries(alert)[0]["flags"]

        # The scan then names the machine. It is still not the approved NAS.
        await _add_device(seeded, REPLACEMENT, NAS)
        await _read(ledger, clock, _m(2222, 22))
        active = [m for m in await _mappings(seeded) if m["removed_at"] is None]
        assert [(m["device_id"], m["accepted_at"]) for m in active] == [(REPLACEMENT, None)]
        open_alerts = [a for a in await _alerts(seeded) if a["actioned_at"] is None]
        assert [_entries(a)[-1]["device_id"] for a in open_alerts] == [REPLACEMENT]

    @pytest.mark.asyncio
    async def test_expected_for_an_unknown_device_stays_with_the_address_while_unknown(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(8080, 8080, STRANGER))
        (mapping,) = await _mappings(seeded)
        await ledger.accept(mapping["id"], accepted_by="fp")

        # Still nobody in the inventory at that address: nothing new.
        assert await _read(ledger, clock, _m(8080, 8080, STRANGER)) == 0
        assert await _read(ledger, clock, _m(8081, 8080, STRANGER)) == 0

        # A device the inventory knows now holds the address. The operator
        # approved "whatever was there", not this device.
        await _add_device(seeded, REPLACEMENT, STRANGER)
        assert await _read(
            ledger, clock, _m(8080, 8080, STRANGER), _m(8081, 8080, STRANGER)
        ) == 1
        active = [m for m in await _mappings(seeded) if m["removed_at"] is None]
        assert [(m["device_id"], m["accepted_at"]) for m in active] == [(REPLACEMENT, None)] * 2

    @pytest.mark.asyncio
    async def test_an_accepted_forward_that_now_reaches_a_decoy_alerts(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(8080, 8080, CONSOLE))
        (mapping,) = await _mappings(seeded)
        await ledger.accept(mapping["id"], accepted_by="fp")

        # The console leaves and the sensor puts a decoy on its old address.
        await _move_device(seeded, 2, "192.0.2.31", minutes=90)
        await seeded.execute(
            "INSERT INTO virtual_ips (ip_address, interface, created_at) VALUES (?, 'en0', ?)",
            (CONSOLE, "2026-12-01T09:30:00.000000Z"),
        )
        await seeded.commit()

        assert await _read(ledger, clock, _m(8080, 8080, CONSOLE)) == 1
        sensor_alert = (await _alerts(seeded))[-1]
        assert sensor_alert["issue_key"] == "exposure:sensor"
        assert sensor_alert["severity"] == "high"
        (entry,) = _entries(sensor_alert)
        assert entry["state"] == "active"
        assert entry["can_mark_expected"] is False
        with pytest.raises(SensorMappingNotAcceptableError):
            await ledger.accept(entry["mapping_id"], accepted_by="fp")

    @pytest.mark.asyncio
    async def test_the_old_alert_says_the_forward_moved_rather_than_closed(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock, _m(2222, 22))
        await _move_device(seeded, 1, NAS_NEW_ADDRESS, minutes=90)
        await _add_device(seeded, REPLACEMENT, NAS)

        assert await _read(ledger, clock, _m(2222, 22)) == 1
        review, new = await _alerts(seeded)
        assert review["issue_key"] == "exposure:review"
        assert review["actioned_at"] is not None
        assert review["title"] == "Resolved: no port from the review reaches the same device"
        assert "different device" in review["action_note"]
        assert new["issue_key"] == "exposure:tcp:22"
        assert new["device_count"] == 1

    @pytest.mark.asyncio
    async def test_the_same_device_keeps_its_acceptance_across_reads(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))
        (mapping,) = await _mappings(seeded)
        await ledger.accept(mapping["id"], accepted_by="fp")
        for _ in range(3):
            assert await _read(ledger, clock, _m(2222, 22, description="renewed")) == 0
        (mapping,) = await _mappings(seeded)
        assert mapping["removed_at"] is None
        assert mapping["accepted_at"] is not None


# -- Mappings that go away -----------------------------------------------------


class TestRemoval:
    @pytest.mark.asyncio
    async def test_a_mapping_must_be_missing_from_consecutive_complete_reads(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))

        for _ in range(REMOVAL_CONFIRM_READS - 1):
            await _read(ledger, clock)
            (mapping,) = await _mappings(seeded)
            assert mapping["removed_at"] is None
        # Present again: the miss count starts over.
        await _read(ledger, clock, _m(2222, 22))
        for _ in range(REMOVAL_CONFIRM_READS - 1):
            await _read(ledger, clock)
        (mapping,) = await _mappings(seeded)
        assert mapping["removed_at"] is None

        await _read(ledger, clock)
        (mapping,) = await _mappings(seeded)
        assert mapping["removed_at"] is not None

    @pytest.mark.asyncio
    async def test_an_incomplete_read_never_removes_anything(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))
        for _ in range(REMOVAL_CONFIRM_READS + 2):
            await _read(ledger, clock, complete=False)
        (mapping,) = await _mappings(seeded)
        assert mapping["removed_at"] is None
        assert mapping["missed_reads"] == 0

    @pytest.mark.asyncio
    async def test_the_alert_closes_when_its_last_entry_is_gone(
        self, seeded, ledger, clock, published
    ) -> None:
        await _read(ledger, clock, _m(2222, 22), _m(8443, 443))
        for _ in range(REMOVAL_CONFIRM_READS):
            await _read(ledger, clock, _m(8443, 443))
        (review,) = await _alerts(seeded)
        assert review["device_count"] == 1
        assert review["actioned_at"] is None
        assert {e["internal_port"]: e["state"] for e in _entries(review)} == {
            22: "removed", 443: "active",
        }

        published.clear()
        for _ in range(REMOVAL_CONFIRM_READS):
            await _read(ledger, clock)
        (review,) = await _alerts(seeded)
        assert review["device_count"] == 0
        assert review["actioned_at"] is not None
        assert review["title"] == "Resolved: no ports from the review are open to the internet"
        assert json.loads(review["detail"])["resolved_at"]
        assert published[-1]["payload"]["actioned_at"] is not None

    @pytest.mark.asyncio
    async def test_a_disabled_entry_counts_as_absent(self, seeded, ledger, clock) -> None:
        await _read(ledger, clock)
        assert await _read(ledger, clock, _m(2222, 22, enabled=False)) == 0
        assert await _mappings(seeded) == []

    @pytest.mark.asyncio
    async def test_a_mapping_that_returns_after_removal_is_news_again(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22))
        for _ in range(REMOVAL_CONFIRM_READS):
            await _read(ledger, clock)
        assert await _read(ledger, clock, _m(2222, 22)) == 1
        alerts = await _alerts(seeded)
        assert len(alerts) == 2
        assert alerts[0]["device_count"] == 0
        assert alerts[1]["device_count"] == 1


# -- Clear History -------------------------------------------------------------


class TestClearedHistory:
    @pytest.mark.asyncio
    async def test_a_cleared_alert_does_not_come_back_for_the_same_mappings(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock, _m(2222, 22), natpmp=True)
        await seeded.execute("DELETE FROM home_alerts")
        await seeded.commit()

        assert await _read(ledger, clock, _m(2222, 22), natpmp=True) == 0
        assert await _alerts(seeded, include_low=True) == []
        (mapping,) = await _mappings(seeded)
        assert mapping["alert_id"] is None

        assert await _read(ledger, clock, _m(2222, 22), _m(8443, 443), natpmp=True) == 1
        assert [a["issue_key"] for a in await _alerts(seeded)] == ["exposure:tcp:443"]

    @pytest.mark.asyncio
    async def test_a_cleared_mapping_that_goes_away_is_still_recorded_removed(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock, _m(2222, 22))
        await seeded.execute("DELETE FROM home_alerts")
        await seeded.commit()
        for _ in range(REMOVAL_CONFIRM_READS):
            await _read(ledger, clock)
        (mapping,) = await _mappings(seeded)
        assert mapping["removed_at"] is not None


# -- Router-wide Low findings --------------------------------------------------


class TestLowFindings:
    @pytest.mark.asyncio
    async def test_upnp_enabled_is_raised_once_and_resolves_after_repeated_misses(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock)
        low = [a for a in await _alerts(seeded, include_low=True) if a["issue_key"] == "exposure:upnp-enabled"]
        assert len(low) == 1
        assert low[0]["severity"] == "low"

        for _ in range(LOW_FINDING_MISSES - 1):
            await ledger.record(RouterReport(igd_found=False, table=None, natpmp=None))
        low = [a for a in await _alerts(seeded, include_low=True) if a["issue_key"] == "exposure:upnp-enabled"]
        assert low[0]["actioned_at"] is None

        await ledger.record(RouterReport(igd_found=False, table=None, natpmp=None))
        low = [a for a in await _alerts(seeded, include_low=True) if a["issue_key"] == "exposure:upnp-enabled"]
        assert low[0]["actioned_at"] is not None
        assert low[0]["title"].startswith("Resolved:")

    @pytest.mark.asyncio
    async def test_nat_pmp_is_reported_with_the_spec_wording(self, seeded, ledger, clock) -> None:
        await ledger.record(RouterReport(igd_found=False, table=None, natpmp=True))
        await ledger.record(RouterReport(igd_found=False, table=None, natpmp=True))
        (alert,) = [
            a for a in await _alerts(seeded, include_low=True)
            if a["issue_key"] == "exposure:natpmp-enabled"
        ]
        assert alert["severity"] == "low"
        assert alert["risk_description"].startswith(
            "Your router lets devices open ports without asking, and it does not report which ones."
        )

    @pytest.mark.asyncio
    async def test_unknown_results_change_nothing(self, seeded, ledger, clock) -> None:
        await ledger.record(RouterReport(igd_found=None, table=None, natpmp=None))
        assert await _alerts(seeded, include_low=True) == []
        status = await ledger.status()
        assert status["upnp_enabled"] is None
        assert status["natpmp_enabled"] is None


# -- Outbound privacy ----------------------------------------------------------


class TestOutboundPrivacy:
    @pytest.mark.asyncio
    async def test_summary_and_payloads_carry_no_description_or_identifiers(
        self, seeded, ledger, clock, published
    ) -> None:
        secret = "Bedroom cam of Alex"
        await _read(ledger, clock)
        published.clear()
        await _read(
            ledger, clock,
            _m(8554, 554, NAS, description=secret),
            _m(2222, 22, STRANGER, description=secret),
        )
        payloads = [e["payload"] for e in published]
        assert payloads
        for payload in payloads:
            assert payload["summary"]
            assert payload["source_ip"] is None
            assert payload.get("source_mac") is None
            assert payload.get("device_id") is None
            outbound = [
                json.dumps(format_slack_payload(payload, include_device_info=False)),
                json.dumps(format_response_event(payload, include_device_info=False)),
            ]
            for text in [payload["title"], payload["summary"], *outbound]:
                for forbidden in (secret, NAS, STRANGER, NAS_MAC, "Family NAS", "nas-hostname"):
                    assert forbidden not in text, (forbidden, text)
        rtsp = next(p for p in payloads if p["issue_key"] == "exposure:tcp:554")
        assert rtsp["summary"] == "RTSP video streaming (554/tcp) is forwarded from the internet to 1 device."

    @pytest.mark.asyncio
    async def test_the_description_is_kept_locally_for_the_app(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock)
        await _read(ledger, clock, _m(2222, 22, description="nas ssh"))
        (alert,) = await _alerts(seeded)
        assert _entries(alert)[0]["description"] == "nas ssh"


# -- Status --------------------------------------------------------------------


class TestStatus:
    @pytest.mark.asyncio
    async def test_status_lists_every_active_mapping_with_its_device(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock, _m(2222, 22), _m(3074, 3074, CONSOLE, "udp"), natpmp=True)
        status = await ledger.status()
        assert status["upnp_enabled"] is True
        assert status["natpmp_enabled"] is True
        assert status["established_at"] is not None
        assert status["last_read_complete"] is True
        assert [(m["protocol"], m["internal_port"], m["device_name"]) for m in status["mappings"]] == [
            ("tcp", 22, "Family NAS"),
            ("udp", 3074, "ExampleGames game_console"),
        ]


# -- The audit around the ledger -----------------------------------------------


class FakeClient:
    def __init__(self, table: PortMappingTable) -> None:
        self.table = table
        self.read: list[WanConnectionService] = []

    async def read_port_mappings(self, service: WanConnectionService) -> PortMappingTable:
        self.read.append(service)
        return self.table


class TestAudit:
    @pytest.mark.asyncio
    async def test_without_a_verified_gateway_nothing_is_sent(self, seeded, ledger) -> None:
        calls: list[str] = []

        async def discover(gateway_ip: str):
            calls.append("discover")
            return GatewayDiscovery((), responders=0, gateway_answered=False)

        async def probe(gateway_ip: str, sensor_ip: str) -> bool:
            calls.append("probe")
            return True

        audit = InternetExposureAudit(
            ledger=ledger,
            gateway=lambda: None,
            discover=discover,
            client_factory=lambda gateway_ip: FakeClient(PortMappingTable((), True, True)),
            nat_pmp_probe=probe,
        )
        outcome = await audit.run()
        assert outcome.status == "no_gateway"
        assert calls == []
        assert (await ledger.status())["last_status"] == "no_gateway"

    @pytest.mark.asyncio
    async def test_an_unverified_gateway_pin_stops_the_audit(self, seeded, ledger) -> None:
        calls: list[str] = []

        async def discover(gateway_ip: str):
            calls.append("discover")
            return GatewayDiscovery((), responders=0, gateway_answered=False)

        async def pin_ok(gateway_ip: str) -> bool:
            assert gateway_ip == GATEWAY
            return False

        audit = InternetExposureAudit(
            ledger=ledger,
            gateway=lambda: GatewayContext(gateway_ip=GATEWAY, sensor_ip=SENSOR),
            discover=discover,
            client_factory=lambda gateway_ip: FakeClient(PortMappingTable((), True, True)),
            nat_pmp_probe=None,
            gateway_pin_intact=pin_ok,
        )
        outcome = await audit.run()
        assert outcome.status == "gateway_unverified"
        assert calls == []

    @pytest.mark.asyncio
    async def test_a_gateway_change_found_during_the_read_discards_it(
        self, seeded, ledger
    ) -> None:
        """Fourth review audit, Router Guard. The pin was checked before the
        audit talked to the router and never again: Router Guard finding the
        gateway changed while the audit was reading it did not stop the
        audit applying what that gateway said. At d759416 the read is
        applied and the outcome is ``ok``. Now the check is asked again in
        the transaction that would apply the read."""
        verdicts = iter([True, False])

        async def pin_ok(gateway_ip: str) -> bool:
            return next(verdicts)

        async def discover(gateway_ip: str):
            return GatewayDiscovery(
                (WanConnectionService(
                    "urn:schemas-upnp-org:service:WANIPConnection:1", f"http://{GATEWAY}/ip"
                ),),
                responders=5,
                gateway_answered=True,
            )

        audit = InternetExposureAudit(
            ledger=ledger,
            gateway=lambda: GatewayContext(gateway_ip=GATEWAY, sensor_ip=SENSOR),
            discover=discover,
            client_factory=lambda gateway_ip: FakeClient(
                PortMappingTable((_m(2222, 22),), True, True)
            ),
            nat_pmp_probe=None,
            gateway_pin_intact=pin_ok,
        )
        outcome = await audit.run()
        assert outcome.status == "gateway_unverified"
        assert await _mappings(seeded) == []
        assert (await ledger.status())["last_status"] == "gateway_unverified"

    @pytest.mark.asyncio
    async def test_reads_every_wan_service_on_the_gateway(self, seeded, ledger) -> None:
        services = [
            WanConnectionService("urn:schemas-upnp-org:service:WANIPConnection:1", f"http://{GATEWAY}/ip"),
            WanConnectionService("urn:schemas-upnp-org:service:WANPPPConnection:1", f"http://{GATEWAY}/ppp"),
        ]
        tables = {
            services[0].control_url: PortMappingTable((_m(2222, 22),), True, True),
            services[1].control_url: PortMappingTable((_m(8443, 443),), True, True),
        }

        class Client(FakeClient):
            async def read_port_mappings(self, service):
                self.read.append(service)
                return tables[service.control_url]

        client = Client(PortMappingTable((), True, True))

        async def discover(gateway_ip: str):
            assert gateway_ip == GATEWAY
            return GatewayDiscovery(tuple(services), responders=5, gateway_answered=True)

        async def probe(gateway_ip: str, sensor_ip: str) -> bool:
            assert (gateway_ip, sensor_ip) == (GATEWAY, SENSOR)
            return False

        audit = InternetExposureAudit(
            ledger=ledger,
            gateway=lambda: GatewayContext(gateway_ip=GATEWAY, sensor_ip=SENSOR),
            discover=discover,
            client_factory=lambda gateway_ip: client,
            nat_pmp_probe=probe,
        )
        outcome = await audit.run()
        assert outcome.status == "ok"
        assert client.read == services
        assert [(m["internal_port"], m["wan_service"]) for m in await _mappings(seeded)] == [
            (22, "urn:schemas-upnp-org:service:WANIPConnection /ip"),
            (443, "urn:schemas-upnp-org:service:WANPPPConnection /ppp"),
        ]

    @pytest.mark.asyncio
    async def test_no_igd_on_the_gateway_reports_upnp_off(self, seeded, ledger) -> None:
        async def discover(gateway_ip: str):
            # Other devices answered; the gateway did not.
            return GatewayDiscovery((), responders=12, gateway_answered=False)

        audit = InternetExposureAudit(
            ledger=ledger,
            gateway=lambda: GatewayContext(gateway_ip=GATEWAY, sensor_ip=SENSOR),
            discover=discover,
            client_factory=lambda gateway_ip: FakeClient(PortMappingTable((), True, True)),
            nat_pmp_probe=None,
        )
        outcome = await audit.run()
        assert outcome.status == "no_upnp"
        status = await ledger.status()
        assert status["upnp_enabled"] is False
        assert status["natpmp_enabled"] is None


WANIP = "urn:schemas-upnp-org:service:WANIPConnection:1"
WAN1 = WanConnectionService(WANIP, f"http://{GATEWAY}:5000/ctl/IPConn")
WAN2 = WanConnectionService(WANIP, f"http://{GATEWAY}:5000/ctl/IPConn2")


class TablesByService:
    """A gateway with one port mapping table per WAN connection service."""

    def __init__(self) -> None:
        self.tables: dict[str, tuple[PortMappingEntry, ...]] = {}

    def set(self, service: WanConnectionService, *entries: PortMappingEntry) -> None:
        self.tables[service.control_url] = entries

    async def read_port_mappings(self, service: WanConnectionService) -> PortMappingTable:
        return PortMappingTable(self.tables.get(service.control_url, ()), True, True)


class TestSeveralWanServices:
    """A gateway with two internet connections lists a table for each.

    Each WAN connection service is its own table: two of them can use the
    same external port for different internal destinations, and the same
    forward on a second connection is a second way in from the internet.
    Every forward on every service is recorded, alerted, and accepted on its
    own.
    """

    def _audit(self, ledger, gateway: TablesByService) -> InternetExposureAudit:
        async def discover(gateway_ip: str):
            return GatewayDiscovery((WAN1, WAN2), responders=5, gateway_answered=True)

        return InternetExposureAudit(
            ledger=ledger,
            gateway=lambda: GatewayContext(gateway_ip=GATEWAY, sensor_ip=SENSOR),
            discover=discover,
            client_factory=lambda gateway_ip: gateway,
            nat_pmp_probe=None,
        )

    async def _run(self, audit, clock) -> None:
        clock.advance()
        assert (await audit.run()).status == "ok"
        await _settle()

    async def _accepted_nas_forward(self, seeded, ledger, clock) -> tuple[InternetExposureAudit, TablesByService]:
        gateway = TablesByService()
        gateway.set(WAN1, _m(8443, 443))
        audit = self._audit(ledger, gateway)
        await self._run(audit, clock)
        (mapping,) = await _mappings(seeded)
        await ledger.accept(mapping["id"], accepted_by="fp")
        return audit, gateway

    @pytest.mark.asyncio
    async def test_a_forward_to_the_sensor_on_a_second_wan_is_not_hidden(
        self, seeded, ledger, clock
    ) -> None:
        """The second WAN forwards the same external port to the sensor."""
        audit, gateway = await self._accepted_nas_forward(seeded, ledger, clock)

        gateway.set(WAN2, _m(8443, 443, SENSOR))
        await self._run(audit, clock)

        sensor = [a for a in await _alerts(seeded) if a["issue_key"] == "exposure:sensor"]
        assert len(sensor) == 1
        assert sensor[0]["severity"] == Severity.HIGH.value
        status = await ledger.status()
        assert {(m["internal_ip"], m["state"]) for m in status["mappings"]} == {
            (NAS, "accepted"), (SENSOR, "active"),
        }

    @pytest.mark.asyncio
    async def test_a_legacy_approval_does_not_move_to_the_other_wan_at_the_first_audit(
        self, seeded, ledger, clock
    ) -> None:
        """Upgrading to V24: an approved forward left WAN 1, and the same
        tuple is on WAN 2 when the first audit runs."""
        audit, gateway = await self._accepted_nas_forward(seeded, ledger, clock)
        await seeded.execute("UPDATE port_mappings SET wan_service = NULL")
        await seeded.commit()

        gateway.set(WAN1)
        gateway.set(WAN2, _m(8443, 443))
        await self._run(audit, clock)

        (row,) = await _mappings(seeded)
        assert (row["wan_service"], row["accepted_at"]) == (WAN2.identity, None)
        assert [a["issue_key"] for a in await _alerts(seeded)] == [
            "exposure:review", "exposure:tcp:443",
        ]

    @pytest.mark.asyncio
    async def test_the_same_forward_on_a_second_wan_is_a_new_exposure(
        self, seeded, ledger, clock
    ) -> None:
        audit, gateway = await self._accepted_nas_forward(seeded, ledger, clock)

        gateway.set(WAN2, _m(8443, 443))
        await self._run(audit, clock)

        alerts = await _alerts(seeded)
        assert [a["issue_key"] for a in alerts] == ["exposure:review", "exposure:tcp:443"]
        assert alerts[1]["device_count"] == 1
        states = sorted(m["state"] for m in (await ledger.status())["mappings"])
        assert states == ["accepted", "active"]

    @pytest.mark.asyncio
    async def test_expected_on_one_wan_does_not_cover_another_external_port_on_the_second(
        self, seeded, ledger, clock
    ) -> None:
        """Expected follows device, protocol and internal port on one WAN
        service; a changed external port there stays quiet, but the second
        connection is a different way in."""
        audit, gateway = await self._accepted_nas_forward(seeded, ledger, clock)

        gateway.set(WAN1, _m(9443, 443))
        gateway.set(WAN2, _m(10443, 443))
        await self._run(audit, clock)

        alerts = await _alerts(seeded)
        assert [a["issue_key"] for a in alerts] == ["exposure:review", "exposure:tcp:443"]
        active = [m for m in (await ledger.status())["mappings"] if m["state"] == "active"]
        assert [m["external_port"] for m in active] == [10443]

    @pytest.mark.asyncio
    async def test_expected_on_one_wan_leaves_the_same_forward_on_the_other_open(
        self, seeded, ledger, clock
    ) -> None:
        gateway = TablesByService()
        audit = self._audit(ledger, gateway)
        await self._run(audit, clock)
        gateway.set(WAN1, _m(8443, 443))
        gateway.set(WAN2, _m(8443, 443))
        await self._run(audit, clock)
        first, second = await _mappings(seeded)

        result = await ledger.accept(first["id"], accepted_by="fp")

        (alert,) = await _alerts(seeded)
        assert result.resolved_alert_ids == []
        assert alert["device_count"] == 1
        assert {e["mapping_id"]: e["state"] for e in _entries(alert)} == {
            first["id"]: "accepted", second["id"]: "active",
        }

    @pytest.mark.asyncio
    async def test_a_forward_gone_from_one_wan_is_removed_there_only(
        self, seeded, ledger, clock
    ) -> None:
        gateway = TablesByService()
        gateway.set(WAN1, _m(8443, 443))
        gateway.set(WAN2, _m(8443, 443))
        audit = self._audit(ledger, gateway)
        await self._run(audit, clock)
        assert len(await _mappings(seeded)) == 2

        gateway.set(WAN2)
        for _ in range(REMOVAL_CONFIRM_READS):
            await self._run(audit, clock)

        first, second = await _mappings(seeded)
        assert first["removed_at"] is None
        assert second["removed_at"] is not None
        (review,) = await _alerts(seeded)
        assert review["device_count"] == 1
        assert sorted(e["state"] for e in _entries(review)) == ["active", "removed"]


    @pytest.mark.asyncio
    async def test_a_new_upnp_port_after_a_router_restart_is_the_same_service(
        self, seeded, ledger, clock
    ) -> None:
        """Many routers' UPnP servers pick a new port when they start. The
        forwards are the same ones, so nothing alerts again."""
        audit, gateway = await self._accepted_nas_forward(seeded, ledger, clock)
        restarted = WanConnectionService(WANIP, f"http://{GATEWAY}:41952/ctl/IPConn")

        async def discover(gateway_ip: str):
            return GatewayDiscovery((restarted,), responders=5, gateway_answered=True)

        gateway.tables[restarted.control_url] = gateway.tables[WAN1.control_url]
        audit._discover = discover
        for _ in range(REMOVAL_CONFIRM_READS + 1):
            await self._run(audit, clock)

        (mapping,) = await _mappings(seeded)
        assert mapping["removed_at"] is None
        assert mapping["accepted_at"] is not None
        assert [a["issue_key"] for a in await _alerts(seeded)] == ["exposure:review"]

    @pytest.mark.asyncio
    async def test_two_upnp_servers_on_one_path_are_kept_apart(
        self, seeded, ledger, clock
    ) -> None:
        first = WanConnectionService(WANIP, f"http://{GATEWAY}:5000/ctl/IPConn")
        second = WanConnectionService(WANIP, f"http://{GATEWAY}:5001/ctl/IPConn")
        gateway = TablesByService()
        gateway.set(first, _m(8443, 443))
        gateway.set(second, _m(8443, 443, SENSOR))

        async def discover(gateway_ip: str):
            return GatewayDiscovery((first, second), responders=5, gateway_answered=True)

        audit = self._audit(ledger, gateway)
        audit._discover = discover
        await _read(ledger, clock)  # the review is established and empty
        await self._run(audit, clock)

        rows = await _mappings(seeded)
        assert {(r["internal_ip"], r["wan_service"]) for r in rows} == {
            (NAS, f"{WANIP.rsplit(':', 1)[0]} {first.control_url}"),
            (SENSOR, f"{WANIP.rsplit(':', 1)[0]} {second.control_url}"),
        }
        assert "exposure:sensor" in {a["issue_key"] for a in await _alerts(seeded)}

    @pytest.mark.asyncio
    async def test_status_names_the_wan_service_of_each_forward(
        self, seeded, ledger, clock
    ) -> None:
        gateway = TablesByService()
        gateway.set(WAN1, _m(8443, 443))
        gateway.set(WAN2, _m(8443, 443))
        await self._run(self._audit(ledger, gateway), clock)

        status = await ledger.status()
        assert sorted(m["wan_service"] for m in status["mappings"]) == [
            WAN1.identity, WAN2.identity,
        ]

    @pytest.mark.asyncio
    async def test_an_entry_without_a_wan_service_is_refused_before_any_write(
        self, seeded, ledger, clock
    ) -> None:
        with pytest.raises(ValueError):
            await _read(ledger, clock, _m(8443, 443, wan_service=""))
        assert await _mappings(seeded) == []
        assert (await ledger.status())["last_run_at"] is None


OTHER_WAN_SERVICE = "urn:schemas-upnp-org:service:WANIPConnection /ctl/IPConn2"


class TestMappingsFromBeforeV24:
    """Rows written before the ledger kept WAN services apart have none.

    The next read adopts each one into the service that lists it. On a
    gateway with one WAN service, known to be its only one, the row keeps its
    Expected decision and the upgrade raises nothing. Otherwise the sensor
    cannot tell which connection the operator approved, so the adopted row
    is reported again for the operator to confirm once.
    """

    async def _legacy(self, db, ledger, clock, *entries: PortMappingEntry) -> None:
        await _read(ledger, clock, *entries)
        await db.execute("UPDATE port_mappings SET wan_service = NULL")
        await db.commit()

    async def _accepted_legacy(self, db, ledger, clock, published) -> dict:
        await self._legacy(db, ledger, clock, _m(8443, 443))
        (mapping,) = await _mappings(db)
        await ledger.accept(mapping["id"], accepted_by="fp")
        await _settle()
        published.clear()
        return mapping

    @pytest.mark.asyncio
    async def test_an_accepted_legacy_row_is_adopted_and_stays_accepted(
        self, seeded, ledger, clock, published
    ) -> None:
        mapping = await self._accepted_legacy(seeded, ledger, clock, published)

        assert await _read(ledger, clock, _m(8443, 443), wan_services=(WAN_SERVICE,)) == 0

        (row,) = await _mappings(seeded)
        assert row["id"] == mapping["id"]
        assert row["wan_service"] == WAN_SERVICE
        assert row["accepted_at"] is not None
        assert published == []

    @pytest.mark.asyncio
    async def test_a_second_wan_listing_the_same_forward_takes_no_approval_across(
        self, seeded, ledger, clock, published
    ) -> None:
        """Either connection may be the one the operator approved, so neither
        is; both are reported, in one alert, to be confirmed."""
        mapping = await self._accepted_legacy(seeded, ledger, clock, published)

        assert await _read(
            ledger, clock,
            _m(8443, 443), _m(8443, 443, wan_service=OTHER_WAN_SERVICE),
            wan_services=(WAN_SERVICE, OTHER_WAN_SERVICE),
        ) == 1

        first, second = await _mappings(seeded)
        assert first["id"] == mapping["id"]
        assert (first["wan_service"], first["accepted_at"]) == (WAN_SERVICE, None)
        assert (second["wan_service"], second["accepted_at"]) == (OTHER_WAN_SERVICE, None)
        [news] = [a for a in await _alerts(seeded) if a["issue_key"] == "exposure:tcp:443"]
        assert news["device_count"] == 1
        assert {first["alert_id"], second["alert_id"]} == {news["id"]}

    @pytest.mark.asyncio
    async def test_a_forward_left_on_another_wan_takes_no_approval_across(
        self, seeded, ledger, clock, published
    ) -> None:
        """The approved forward is gone from one connection and the same tuple
        is on the other: only one service lists it, but it is not the
        gateway's only service."""
        mapping = await self._accepted_legacy(seeded, ledger, clock, published)

        assert await _read(
            ledger, clock,
            _m(8443, 443, wan_service=OTHER_WAN_SERVICE),
            wan_services=(WAN_SERVICE, OTHER_WAN_SERVICE),
        ) == 1

        (row,) = await _mappings(seeded)
        assert row["id"] == mapping["id"]
        assert (row["wan_service"], row["accepted_at"]) == (OTHER_WAN_SERVICE, None)
        status = await ledger.status()
        assert [m["state"] for m in status["mappings"]] == ["active"]

    @pytest.mark.asyncio
    async def test_a_gateway_whose_services_were_not_all_read_takes_no_approval_across(
        self, seeded, ledger, clock, published
    ) -> None:
        """A description the sensor could not read may hold another service."""
        await self._accepted_legacy(seeded, ledger, clock, published)

        assert await _read(ledger, clock, _m(8443, 443), wan_services=None) == 1

        (row,) = await _mappings(seeded)
        assert (row["wan_service"], row["accepted_at"]) == (WAN_SERVICE, None)

    @pytest.mark.asyncio
    async def test_reconfirming_an_adopted_row_holds_on_later_reads(
        self, seeded, ledger, clock, published
    ) -> None:
        await self._accepted_legacy(seeded, ledger, clock, published)
        both = (WAN_SERVICE, OTHER_WAN_SERVICE)
        await _read(ledger, clock, _m(8443, 443, wan_service=OTHER_WAN_SERVICE), wan_services=both)
        (row,) = await _mappings(seeded)
        await ledger.accept(row["id"], accepted_by="fp")
        await _settle()

        assert await _read(
            ledger, clock, _m(8443, 443, wan_service=OTHER_WAN_SERVICE), wan_services=both
        ) == 0
        (row,) = await _mappings(seeded)
        assert row["accepted_at"] is not None

    @pytest.mark.asyncio
    async def test_a_legacy_row_no_service_lists_is_removed_as_usual(
        self, seeded, ledger, clock
    ) -> None:
        await self._legacy(seeded, ledger, clock, _m(8443, 443))
        for _ in range(REMOVAL_CONFIRM_READS):
            await _read(ledger, clock)
        (row,) = await _mappings(seeded)
        assert row["removed_at"] is not None
        assert row["wan_service"] is None


class TestDiscoverySilence:
    """No device on the LAN answered SSDP: the sensor could not look.

    That is not "the router has no UPnP". A VPN that captures multicast, a
    host privacy setting, or a filtering switch all produce it. The audit
    records that it could not check and changes nothing else.
    """

    def _audit(self, ledger, *, natpmp: bool) -> InternetExposureAudit:
        async def discover(gateway_ip: str):
            return GatewayDiscovery((), responders=0, gateway_answered=False)

        async def probe(gateway_ip: str, sensor_ip: str) -> bool:
            return natpmp

        return InternetExposureAudit(
            ledger=ledger,
            gateway=lambda: GatewayContext(gateway_ip=GATEWAY, sensor_ip=SENSOR),
            discover=discover,
            client_factory=lambda gateway_ip: FakeClient(PortMappingTable((), True, True)),
            nat_pmp_probe=probe,
        )

    @pytest.mark.asyncio
    async def test_silence_is_not_reported_as_upnp_off(self, seeded, ledger) -> None:
        outcome = await self._audit(ledger, natpmp=False).run()

        assert outcome.status == "discovery_silent"
        status = await ledger.status()
        assert status["last_status"] == "discovery_silent"
        assert status["upnp_enabled"] is None
        # A silent NAT-PMP probe on a network the sensor cannot hear proves nothing.
        assert status["natpmp_enabled"] is None

    @pytest.mark.asyncio
    async def test_silence_never_closes_an_open_upnp_finding(self, seeded, ledger, clock) -> None:
        await _read(ledger, clock, _m(2222, 22), natpmp=True)
        audit = self._audit(ledger, natpmp=False)
        for _ in range(LOW_FINDING_MISSES + 2):
            assert (await audit.run()).status == "discovery_silent"

        low = [a for a in await _alerts(seeded, include_low=True) if a["severity"] == "low"]
        assert {a["issue_key"] for a in low} == {"exposure:upnp-enabled", "exposure:natpmp-enabled"}
        assert all(a["actioned_at"] is None for a in low)
        status = await ledger.status()
        assert status["upnp_enabled"] is True
        assert status["natpmp_enabled"] is True
        (mapping,) = status["mappings"]
        assert mapping["internal_port"] == 22

    @pytest.mark.asyncio
    async def test_a_nat_pmp_answer_still_counts_when_ssdp_is_silent(self, seeded, ledger) -> None:
        await self._audit(ledger, natpmp=True).run()
        assert (await ledger.status())["natpmp_enabled"] is True


_IGD_DESCRIPTION = f"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <serviceList><service>
      <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
      <controlURL>http://{GATEWAY}:5000/ctl/IPConn</controlURL>
    </service></serviceList>
  </device>
</root>"""


_MAINTENANCE_PAGE = """<?xml version="1.0" encoding="utf-8"?>
<html xmlns="http://www.w3.org/1999/xhtml">
  <head><title>Router maintenance</title></head>
  <body><p>The router is updating its firmware. Try again later.</p></body>
</html>"""


def _ssdp_answer(location: str) -> str:
    return (
        "HTTP/1.1 200 OK\r\n"
        f"LOCATION: {location}\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    )


def _describe_gateway(failure: str):
    """An SSDP answer from the gateway and a description server that fails.

    Returns (the gateway's SSDP LOCATION, an httpx handler).
    """
    location = f"http://{GATEWAY}:5000/rootDesc.xml"
    if failure == "location_elsewhere":
        location = "http://198.51.100.7/rootDesc.xml"

    def handler(request: httpx.Request) -> httpx.Response:
        if failure == "server_error":
            return httpx.Response(500)
        if failure == "connection_error":
            raise httpx.ConnectError("refused", request=request)
        if failure == "malformed_xml":
            return httpx.Response(200, text="<root><device><deviceType>")
        if failure == "oversized":
            return httpx.Response(200, content=b"<" * (MAX_XML_BYTES + 1))
        if failure == "maintenance_page":
            return httpx.Response(200, text=_MAINTENANCE_PAGE)
        if failure == "wan_service_outside_a_gateway_device":
            return httpx.Response(200, text=_IGD_DESCRIPTION.replace(
                "InternetGatewayDevice:1", "MediaServer:1"
            ))
        if failure == "missing_control_url":
            return httpx.Response(200, text=_IGD_DESCRIPTION.replace(
                f"<controlURL>http://{GATEWAY}:5000/ctl/IPConn</controlURL>", ""
            ))
        service_types = {
            "missing_service_type": "",
            "empty_service_type": "<serviceType> </serviceType>",
            "unversioned_service_type": (
                "<serviceType>urn:schemas-upnp-org:service:WANIPConnection</serviceType>"
            ),
            "bare_service_type": "<serviceType>WANIPConnection:1</serviceType>",
        }
        if failure in service_types:
            return httpx.Response(200, text=_IGD_DESCRIPTION.replace(
                "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>",
                service_types[failure],
            ))
        raise AssertionError(f"unexpected request to {request.url}")

    return location, handler


class TestUnreadableGatewayDescription:
    """The gateway answered SSDP but its description could not be read.

    That is "could not look", not "UPnP is off": the router may still be
    forwarding ports. The audit records it and changes nothing it knows.
    """

    def _audit(self, ledger, scanner, table: PortMappingTable | None = None):
        return InternetExposureAudit(
            ledger=ledger,
            gateway=lambda: GatewayContext(gateway_ip=GATEWAY, sensor_ip=SENSOR),
            discover=scanner.gateway_services,
            client_factory=lambda gateway_ip: FakeClient(
                table or PortMappingTable((), True, True)
            ),
            nat_pmp_probe=None,
        )

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "failure",
        [
            "server_error", "connection_error", "malformed_xml", "oversized",
            "location_elsewhere", "maintenance_page", "missing_control_url",
            "wan_service_outside_a_gateway_device", "missing_service_type",
            "empty_service_type", "unversioned_service_type", "bare_service_type",
        ],
    )
    async def test_an_unreadable_description_never_clears_the_upnp_finding(
        self, seeded, ledger, clock, monkeypatch, failure
    ) -> None:
        await _read(ledger, clock, _m(2222, 22))
        location, handler = _describe_gateway(failure)
        scanner = SSDPScanner(http_transport=StreamingMockTransport(handler))

        async def msearch():
            return [
                (_ssdp_answer(location), GATEWAY),
                (_ssdp_answer(f"http://{NAS}/desc.xml"), NAS),
            ]

        monkeypatch.setattr(scanner, "_send_msearch", msearch)
        audit = self._audit(ledger, scanner)
        for _ in range(LOW_FINDING_MISSES + 1):
            clock.advance()
            assert (await audit.run()).status == "description_unreadable"

        upnp = [
            a for a in await _alerts(seeded, include_low=True)
            if a["issue_key"] == "exposure:upnp-enabled"
        ]
        assert [a["actioned_at"] for a in upnp] == [None]
        status = await ledger.status()
        assert status["last_status"] == "description_unreadable"
        assert status["upnp_enabled"] is True
        assert status["last_read_complete"] is True
        (mapping,) = status["mappings"]
        assert mapping["internal_port"] == 22

    @pytest.mark.asyncio
    async def test_one_unreadable_description_makes_the_read_incomplete(
        self, seeded, ledger, clock, monkeypatch
    ) -> None:
        """A WAN service may live in the description that failed, so the
        table the audit did read cannot prove a mapping went away."""
        await _read(ledger, clock, _m(2222, 22))

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/rootDesc.xml":
                return httpx.Response(200, text=_IGD_DESCRIPTION)
            return httpx.Response(503)

        scanner = SSDPScanner(http_transport=StreamingMockTransport(handler))

        async def msearch():
            return [
                (_ssdp_answer(f"http://{GATEWAY}:5000/rootDesc.xml"), GATEWAY),
                (_ssdp_answer(f"http://{GATEWAY}:5000/wanDesc.xml"), GATEWAY),
            ]

        monkeypatch.setattr(scanner, "_send_msearch", msearch)
        audit = self._audit(ledger, scanner, PortMappingTable((), True, True))
        for _ in range(REMOVAL_CONFIRM_READS + 1):
            clock.advance()
            assert (await audit.run()).status == "ok"

        status = await ledger.status()
        assert status["last_read_complete"] is False
        (mapping,) = status["mappings"]
        assert mapping["internal_port"] == 22
        assert (await _mappings(seeded))[0]["removed_at"] is None

    @pytest.mark.asyncio
    async def test_a_readable_description_without_a_wan_service_is_upnp_off(
        self, seeded, ledger, clock, monkeypatch
    ) -> None:
        """Reading the gateway's description and finding no WAN service is
        a real answer, unlike failing to read it."""
        media_server = _IGD_DESCRIPTION.replace(
            "InternetGatewayDevice:1", "MediaServer:1"
        ).replace("WANIPConnection:1", "ContentDirectory:1")
        scanner = SSDPScanner(
            http_transport=StreamingMockTransport(lambda r: httpx.Response(200, text=media_server))
        )

        async def msearch():
            return [(_ssdp_answer(f"http://{GATEWAY}:5000/rootDesc.xml"), GATEWAY)]

        monkeypatch.setattr(scanner, "_send_msearch", msearch)
        assert (await self._audit(ledger, scanner).run()).status == "no_upnp"


class TestAuditFailure:
    @pytest.mark.asyncio
    async def test_a_discovery_error_is_recorded_and_changes_nothing(
        self, seeded, ledger, clock
    ) -> None:
        await _read(ledger, clock, _m(2222, 22))

        async def discover(gateway_ip: str):
            raise OSError("network unreachable")

        audit = InternetExposureAudit(
            ledger=ledger,
            gateway=lambda: GatewayContext(gateway_ip=GATEWAY, sensor_ip=SENSOR),
            discover=discover,
            client_factory=lambda gateway_ip: FakeClient(PortMappingTable((), True, True)),
            nat_pmp_probe=None,
        )
        outcome = await audit.run()
        assert outcome.status == "error"
        status = await ledger.status()
        assert status["last_status"] == "error"
        assert status["upnp_enabled"] is True
        assert len(status["mappings"]) == 1


class TestStartupWiring:
    @pytest.mark.asyncio
    async def test_without_a_verified_lan_the_audit_sends_nothing(self, db, event_bus) -> None:
        from squirrelops_home_sensor.__main__ import create_exposure_audit

        monitor = NetworkIdentityMonitor(db, event_bus)
        audit = create_exposure_audit({"network": {"subnet": "auto"}}, db, event_bus, monitor)
        outcome = await audit.run()
        assert outcome.status == "no_gateway"

    @pytest.mark.asyncio
    async def test_router_guard_gates_the_audit(self, db, event_bus) -> None:
        from squirrelops_home_sensor.__main__ import create_exposure_audit

        config = {"_lan_context": {"sensor_ip": SENSOR, "gateway_ip": GATEWAY}}
        monitor = NetworkIdentityMonitor(db, event_bus)
        await monitor.evaluate(_contested())
        audit = create_exposure_audit(config, db, event_bus, monitor)

        async def discover(gateway_ip: str):
            raise AssertionError("the audit asked a contested gateway")

        audit._discover = discover
        outcome = await audit.run()
        assert outcome.status == "gateway_unverified"

    @pytest.mark.asyncio
    async def test_the_helper_verified_lan_supplies_gateway_and_sensor(self, db, event_bus) -> None:
        from squirrelops_home_sensor.__main__ import create_exposure_audit

        config = {
            "_lan_context": {
                "interface": "en0",
                "sensor_ip": SENSOR,
                "gateway_ip": GATEWAY,
                "subnet": "192.0.2.0/24",
            }
        }
        audit = create_exposure_audit(config, db, event_bus, NetworkIdentityMonitor(db, event_bus))
        assert audit._gateway() == GatewayContext(gateway_ip=GATEWAY, sensor_ip=SENSOR)
        assert audit._ledger._sensor_ip == SENSOR
        # The search leaves from the LAN address, not the (possibly VPN) route.
        assert audit._discover.__self__._multicast_interface_ip == SENSOR


class TestScanLoopSsdpInterface:
    @pytest.mark.asyncio
    async def test_the_scan_loop_sends_ssdp_from_the_verified_lan_address(
        self, db, event_bus, tmp_path
    ) -> None:
        from squirrelops_home_sensor.__main__ import create_scan_loop

        config = {
            "sensor": {"data_dir": str(tmp_path)},
            "network": {"subnet": "192.0.2.0/24"},
            "_lan_context": {
                "interface": "en0",
                "sensor_ip": SENSOR,
                "gateway_ip": GATEWAY,
                "subnet": "192.0.2.0/24",
            },
        }
        wrapper = create_scan_loop(config, db, event_bus)
        assert wrapper._loop._ssdp_scanner._multicast_interface_ip == SENSOR

        del config["_lan_context"]
        wrapper = create_scan_loop(config, db, event_bus)
        assert wrapper._loop._ssdp_scanner._multicast_interface_ip is None


def _gateway_seen(mac: str = ROUTER_MAC, ip: str = GATEWAY) -> Observation:
    return Observation(kind=GATEWAY_KIND, value=gateway_value(ip, mac))


def _contested() -> Observation:
    return Observation(
        kind=GATEWAY_KIND, value={"ip": GATEWAY, "macs": [ROUTER_MAC, IMPOSTOR_MAC]}
    )


class TestGatewayPin:
    """The audit asks the router only while Router Guard vouches for it.

    The gateway pin is intact when Router Guard has pinned this gateway
    address, holds no open gateway alert, and the latest gateway observation
    it has (if any) matches the pin. A first-use pin the operator has not
    confirmed counts. An unknown observation changes nothing: Router Guard
    neither raises nor clears on one, so the last conclusion stands, and an
    open gateway alert keeps the audit stopped across a restart.
    """

    @pytest.fixture
    def monitor(self, db, event_bus) -> NetworkIdentityMonitor:
        return NetworkIdentityMonitor(db, event_bus)

    @pytest.mark.asyncio
    async def test_an_unconfirmed_first_use_pin_is_intact(self, db, monitor) -> None:
        await monitor.evaluate(_gateway_seen())
        pin = await monitor.store.active(GATEWAY_KIND)
        assert pin is not None and not pin.confirmed
        assert await RouterGuardGatewayCheck(monitor, db)(GATEWAY) is True

    @pytest.mark.asyncio
    async def test_a_confirmed_pin_is_intact(self, db, monitor) -> None:
        await monitor.evaluate(_gateway_seen())
        await monitor.accept(
            GATEWAY_KIND, gateway_value(GATEWAY, ROUTER_MAC), accepted_by="client-a"
        )
        assert await RouterGuardGatewayCheck(monitor, db)(GATEWAY) is True

    @pytest.mark.asyncio
    async def test_no_pin_yet_is_not_intact(self, db, monitor) -> None:
        assert await RouterGuardGatewayCheck(monitor, db)(GATEWAY) is False

    @pytest.mark.asyncio
    async def test_a_changed_gateway_is_not_intact(self, db, monitor) -> None:
        await monitor.evaluate(_gateway_seen())
        await monitor.evaluate(_gateway_seen(IMPOSTOR_MAC))
        assert await RouterGuardGatewayCheck(monitor, db)(GATEWAY) is False

    @pytest.mark.asyncio
    async def test_a_contested_gateway_is_not_intact(self, db, monitor) -> None:
        await monitor.evaluate(_gateway_seen())
        await monitor.evaluate(_contested())
        assert await RouterGuardGatewayCheck(monitor, db)(GATEWAY) is False

    @pytest.mark.asyncio
    async def test_a_gateway_contested_before_any_pin_is_not_intact(self, db, monitor) -> None:
        await monitor.evaluate(_contested())
        assert await monitor.store.active(GATEWAY_KIND) is None
        assert await RouterGuardGatewayCheck(monitor, db)(GATEWAY) is False

    @pytest.mark.asyncio
    async def test_a_change_stays_unverified_after_a_restart_with_no_observation(
        self, db, event_bus, monitor
    ) -> None:
        await monitor.evaluate(_gateway_seen())
        await monitor.evaluate(_gateway_seen(IMPOSTOR_MAC))
        restarted = NetworkIdentityMonitor(db, event_bus)
        await restarted.evaluate(Observation.unknown(GATEWAY_KIND, "ARP degraded"))
        assert restarted.latest_observation(GATEWAY_KIND) is None
        assert await RouterGuardGatewayCheck(restarted, db)(GATEWAY) is False

    @pytest.mark.asyncio
    async def test_an_unknown_observation_keeps_an_intact_pin_intact(
        self, db, monitor
    ) -> None:
        await monitor.evaluate(_gateway_seen())
        await monitor.evaluate(Observation.unknown(GATEWAY_KIND, "the gateway did not answer"))
        assert await RouterGuardGatewayCheck(monitor, db)(GATEWAY) is True

    @pytest.mark.asyncio
    async def test_the_gateway_returning_to_its_pin_is_intact_again(self, db, monitor) -> None:
        await monitor.evaluate(_gateway_seen())
        await monitor.evaluate(_gateway_seen(IMPOSTOR_MAC))
        await monitor.evaluate(_gateway_seen())
        assert await RouterGuardGatewayCheck(monitor, db)(GATEWAY) is True

    @pytest.mark.asyncio
    async def test_a_change_with_its_alert_cleared_from_history_is_not_intact(
        self, db, monitor
    ) -> None:
        await monitor.evaluate(_gateway_seen())
        await monitor.evaluate(_gateway_seen(IMPOSTOR_MAC))
        await db.execute("DELETE FROM home_alerts")
        await db.commit()
        assert await RouterGuardGatewayCheck(monitor, db)(GATEWAY) is False

    @pytest.mark.asyncio
    async def test_a_pin_for_another_gateway_address_does_not_cover_this_one(
        self, db, monitor
    ) -> None:
        await monitor.evaluate(_gateway_seen(ip="192.0.2.254"))
        assert await RouterGuardGatewayCheck(monitor, db)(GATEWAY) is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("observations", "expected"),
        [
            ([_gateway_seen()], "ok"),
            ([_gateway_seen(), _gateway_seen(IMPOSTOR_MAC)], "gateway_unverified"),
            ([_gateway_seen(), _contested()], "gateway_unverified"),
        ],
        ids=["intact", "changed", "contested"],
    )
    async def test_the_audit_reads_the_router_only_with_an_intact_pin(
        self, seeded, ledger, monitor, observations, expected
    ) -> None:
        for observation in observations:
            await monitor.evaluate(observation)
        asked: list[str] = []

        async def discover(gateway_ip: str):
            asked.append(gateway_ip)
            service = WanConnectionService(
                "urn:schemas-upnp-org:service:WANIPConnection:1", f"http://{GATEWAY}/ip"
            )
            return GatewayDiscovery((service,), responders=3, gateway_answered=True)

        audit = InternetExposureAudit(
            ledger=ledger,
            gateway=lambda: GatewayContext(gateway_ip=GATEWAY, sensor_ip=SENSOR),
            discover=discover,
            client_factory=lambda gateway_ip: FakeClient(PortMappingTable((_m(2222, 22),), True, True)),
            nat_pmp_probe=None,
            gateway_pin_intact=RouterGuardGatewayCheck(monitor, seeded),
        )
        outcome = await audit.run()
        assert outcome.status == expected
        assert asked == ([GATEWAY] if expected == "ok" else [])
        assert (await ledger.status())["last_status"] == expected
