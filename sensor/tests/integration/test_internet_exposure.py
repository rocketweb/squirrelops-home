"""Internet exposure audit: what the router says it forwards from the internet.

Each rule from docs/specs/2026-12-02-internet-exposure-audit.md has a test
here: the first read is one review alert, later mappings alert individually,
"Expected" is keyed on device, protocol and internal port, a mapping to the
sensor or a decoy is its own High issue, and nothing identifying or written by
the device reaches an outbound summary. Fixtures use documentation addresses.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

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
) -> PortMappingEntry:
    return PortMappingEntry(
        protocol=protocol,
        external_port=external_port,
        internal_client=client,
        internal_port=internal_port,
        description=description,
        enabled=enabled,
        lease_duration=0,
    )


def _report(*entries: PortMappingEntry, complete: bool = True, natpmp: bool | None = False):
    return RouterReport(
        igd_found=True,
        table=PortMappingTable(entries=tuple(entries), complete=complete, answered=True),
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
    async def test_reads_every_wan_service_on_the_gateway(self, seeded, ledger) -> None:
        services = [
            WanConnectionService("urn:schemas-upnp-org:service:WANIPConnection:1", f"http://{GATEWAY}/ip"),
            WanConnectionService("urn:schemas-upnp-org:service:WANPPPConnection:1", f"http://{GATEWAY}/ppp"),
        ]
        client = FakeClient(PortMappingTable((_m(2222, 22),), True, True))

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
        (mapping,) = await _mappings(seeded)
        assert mapping["internal_port"] == 22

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
