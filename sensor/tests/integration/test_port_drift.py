"""Known-device drift: an approved device starts offering a new service.

Each rule from squirrelops/docs/home-specs/2026-12-02-known-device-drift.md has a test here:
trust gate, decoy exclusion, a 3-scan/24-hour baseline, a two-scan debounce
that inconclusive probes neither reset nor satisfy, one open alert per device,
and the operator's "Expected" action. Fixtures use documentation addresses.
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
from squirrelops_home_sensor.alerts.types import AlertType
from squirrelops_home_sensor.events.log import EventLog
from squirrelops_home_sensor.security.drift import DevicePortObservation, PortDriftMonitor

SCANNED = frozenset({21, 22, 23, 80, 443, 3306, 8080, 49152})
DEVICE_IP = "192.0.2.20"
DEVICE_MAC = "00:00:5E:00:53:20"


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 1, 8, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, hours: float) -> None:
        self.now += timedelta(hours=hours)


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
def monitor(db, event_bus, clock) -> PortDriftMonitor:
    return PortDriftMonitor(db=db, event_bus=event_bus, clock=clock)


async def _seed_device(
    db,
    *,
    device_id: int = 1,
    trust: str = "approved",
    ip: str = DEVICE_IP,
    mac: str = DEVICE_MAC,
    custom_name: str | None = "Living Room Camera",
    ports: tuple[int, ...] = (),
) -> int:
    now = "2026-12-01T08:00:00.000000Z"
    await db.execute(
        """INSERT INTO devices
           (id, ip_address, mac_address, hostname, vendor, device_type,
            custom_name, first_seen, last_seen)
           VALUES (?, ?, ?, 'cam-hostname', 'ExampleVendor', 'camera', ?, ?, ?)""",
        (device_id, ip, mac, custom_name, now, now),
    )
    await db.execute(
        "INSERT INTO device_trust (device_id, status, approved_by, updated_at) "
        "VALUES (?, ?, 'user', ?)",
        (device_id, trust, now),
    )
    for port in ports:
        await db.execute(
            "INSERT INTO device_open_ports (device_id, port, protocol, first_seen, last_seen) "
            "VALUES (?, ?, 'tcp', ?, ?)",
            (device_id, port, now, now),
        )
    await db.commit()
    return device_id


def _obs(
    open_ports: set[int],
    *,
    device_id: int = 1,
    inconclusive: set[int] | None = None,
    scanned: frozenset[int] = SCANNED,
) -> DevicePortObservation:
    return DevicePortObservation(
        device_id=device_id,
        open_ports=frozenset(open_ports),
        inconclusive_ports=frozenset(inconclusive or set()),
        scanned_ports=scanned,
    )


async def _settle() -> None:
    """Let the event bus deliver what it scheduled (it uses ensure_future)."""
    for _ in range(5):
        await asyncio.sleep(0)


async def _scan(monitor, clock, open_ports, *, hours: float = 6.0, **kwargs) -> int:
    clock.advance(hours)
    created = await monitor.observe([_obs(set(open_ports), **kwargs)])
    await _settle()
    return created


async def _establish(monitor, clock, open_ports=(80,), **kwargs) -> None:
    """Three conclusive scans spread over more than 24 hours."""
    for hours in (0, 13, 13):
        assert await _scan(monitor, clock, open_ports, hours=hours, **kwargs) == 0


async def _alerts(db) -> list[dict]:
    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE alert_type = ? ORDER BY id",
        (AlertType.DEVICE_SERVICE_OPENED.value,),
    )
    return [dict(row) for row in await cursor.fetchall()]


async def _baseline(db, device_id: int = 1) -> dict | None:
    cursor = await db.execute(
        "SELECT * FROM device_port_baselines WHERE device_id = ?", (device_id,)
    )
    row = await cursor.fetchone()
    return dict(row) if row else None


class TestDebounce:
    async def test_new_remote_shell_port_confirmed_twice_raises_one_high_alert(
        self, db, monitor, clock, published
    ) -> None:
        await _seed_device(db)
        await _establish(monitor, clock)

        assert await _scan(monitor, clock, {80, 22}) == 0
        assert await _alerts(db) == []
        assert await _scan(monitor, clock, {80, 22}) == 1

        alerts = await _alerts(db)
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert["severity"] == "high"
        assert alert["issue_key"] == "drift:1"
        assert alert["device_id"] == 1
        assert alert["title"] == "Living Room Camera started offering SSH"
        assert [e["event_type"] for e in published] == ["alert.new"]
        assert published[0]["payload"]["alert_type"] == "device.service_opened"

    async def test_port_open_in_one_scan_only_does_not_alert(
        self, db, monitor, clock
    ) -> None:
        await _seed_device(db)
        await _establish(monitor, clock)

        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80})
        await _scan(monitor, clock, {80, 22})

        assert await _alerts(db) == []

    async def test_inconclusive_probe_neither_resets_nor_satisfies(
        self, db, monitor, clock
    ) -> None:
        await _seed_device(db)
        await _establish(monitor, clock)

        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80}, inconclusive={22})
        assert await _alerts(db) == [], "an inconclusive probe must not confirm"

        await _scan(monitor, clock, {80, 22})
        assert len(await _alerts(db)) == 1, "an inconclusive probe must not reset"

    async def test_port_still_open_after_alert_adds_nothing(
        self, db, monitor, clock, published
    ) -> None:
        await _seed_device(db)
        await _establish(monitor, clock)
        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})
        published.clear()

        for _ in range(3):
            assert await _scan(monitor, clock, {80, 22}) == 0

        assert published == []
        assert len(await _alerts(db)) == 1


class TestGate:
    @pytest.mark.parametrize("trust", ["unknown", "rejected"])
    async def test_unapproved_device_never_alerts(
        self, db, monitor, clock, trust
    ) -> None:
        await _seed_device(db, trust=trust)
        await _establish(monitor, clock)
        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})

        assert await _alerts(db) == []
        assert await _baseline(db) is None

    async def test_device_approved_an_hour_ago_does_not_alert(
        self, db, monitor, clock
    ) -> None:
        await _seed_device(db)
        for open_ports in ({80}, {80}, {80}, {80, 22}, {80, 22}):
            await _scan(monitor, clock, open_ports, hours=0.25)

        assert await _alerts(db) == []
        assert (await _baseline(db))["established_at"] is None

    async def test_three_scans_alone_do_not_establish_a_baseline(
        self, db, monitor, clock
    ) -> None:
        await _seed_device(db)
        for _ in range(6):
            await _scan(monitor, clock, {80}, hours=1)
        assert (await _baseline(db))["established_at"] is None

        await _scan(monitor, clock, {80}, hours=20)
        assert (await _baseline(db))["established_at"] is not None

    async def test_scan_with_no_conclusive_port_is_not_counted(
        self, db, monitor, clock
    ) -> None:
        await _seed_device(db)
        await _scan(monitor, clock, set(), inconclusive=set(SCANNED), hours=0)
        assert (await _baseline(db) or {}).get("conclusive_scans", 0) == 0

    async def test_mimic_decoy_address_never_alerts(self, db, monitor, clock) -> None:
        await _seed_device(db)
        await db.execute(
            "INSERT INTO virtual_ips (ip_address, interface, created_at) "
            "VALUES (?, 'en0', '2026-12-01T08:00:00Z')",
            (DEVICE_IP,),
        )
        await db.commit()

        await _establish(monitor, clock)
        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})

        assert await _alerts(db) == []
        assert await _baseline(db) is None

    async def test_leaving_approved_trust_restarts_learning(
        self, db, monitor, clock
    ) -> None:
        await _seed_device(db)
        await _establish(monitor, clock)
        await db.execute("UPDATE device_trust SET status = 'unknown' WHERE device_id = 1")
        await db.commit()
        await _scan(monitor, clock, {80})
        assert await _baseline(db) is None

        await db.execute("UPDATE device_trust SET status = 'approved' WHERE device_id = 1")
        await db.commit()
        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})
        assert await _alerts(db) == []
        assert (await _baseline(db))["established_at"] is None


class TestBaseline:
    async def test_port_seen_while_learning_is_part_of_the_baseline(
        self, db, monitor, clock
    ) -> None:
        await _seed_device(db)
        await _scan(monitor, clock, {80}, hours=0)
        await _scan(monitor, clock, {80, 22}, hours=13)
        await _scan(monitor, clock, {80}, hours=13)

        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})

        assert await _alerts(db) == []

    async def test_port_the_baseline_never_probed_is_learned_quietly(
        self, db, monitor, clock
    ) -> None:
        """A later release that scans more ports must not page on every device."""
        await _seed_device(db)
        older_scan = frozenset({22, 80, 443})
        await _establish(monitor, clock, scanned=older_scan)

        await _scan(monitor, clock, {80, 23})
        await _scan(monitor, clock, {80, 23})

        assert await _alerts(db) == []
        assert 23 in json.loads((await _baseline(db))["baseline_ports"])


class TestAlertLifecycle:
    async def test_second_new_port_updates_the_open_alert(
        self, db, monitor, clock, published
    ) -> None:
        await _seed_device(db)
        await _establish(monitor, clock)
        await _scan(monitor, clock, {80, 8080})
        await _scan(monitor, clock, {80, 8080})
        alerts = await _alerts(db)
        assert alerts[0]["severity"] == "medium"
        published.clear()

        await _scan(monitor, clock, {80, 8080, 22})
        assert await _scan(monitor, clock, {80, 8080, 22}) == 0

        alerts = await _alerts(db)
        assert len(alerts) == 1
        assert alerts[0]["severity"] == "high"
        assert alerts[0]["title"] == "Living Room Camera started offering SSH and HTTP (alternate)"
        assert [e["event_type"] for e in published] == ["alert.updated"]
        services = json.loads(alerts[0]["detail"])["services"]
        assert {s["port"] for s in services} == {22, 8080}

    async def test_new_port_reactivates_a_dismissed_alert(
        self, db, monitor, clock
    ) -> None:
        await _seed_device(db)
        await _establish(monitor, clock)
        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})
        await db.execute("UPDATE home_alerts SET read_at = '2026-12-02T00:00:00Z'")
        await db.commit()

        await _scan(monitor, clock, {80, 22, 23})
        await _scan(monitor, clock, {80, 22, 23})

        alerts = await _alerts(db)
        assert len(alerts) == 1
        assert alerts[0]["read_at"] is None

    async def test_cleared_history_keeps_reported_ports_quiet(
        self, db, monitor, clock
    ) -> None:
        await _seed_device(db)
        await _establish(monitor, clock)
        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})
        await db.execute("DELETE FROM home_alerts")
        await db.commit()
        assert (await _baseline(db))["alert_id"] is None

        await _scan(monitor, clock, {80, 22})
        assert await _alerts(db) == []

        await _scan(monitor, clock, {80, 22, 23})
        await _scan(monitor, clock, {80, 22, 23})
        alerts = await _alerts(db)
        assert len(alerts) == 1
        assert "Telnet" in alerts[0]["title"]


class TestExpected:
    async def test_expected_resolves_and_rebaselines(
        self, db, monitor, clock, published
    ) -> None:
        await _seed_device(db, ports=(80, 22))
        await _establish(monitor, clock)
        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})
        published.clear()

        result = await monitor.accept_current_ports(1, accepted_by="sha256:client-a")
        await _settle()

        assert result is not None
        assert result.baseline_ports == [22, 80]
        alert = (await _alerts(db))[0]
        assert result.resolved_alert_id == alert["id"]
        assert alert["actioned_at"] is not None
        assert alert["read_at"] is not None
        assert json.loads(alert["detail"])["resolution"] == "expected"
        baseline = await _baseline(db)
        assert baseline["accepted_by"] == "sha256:client-a"
        assert baseline["alert_id"] is None
        assert [e["event_type"] for e in published] == ["alert.updated"]
        assert published[0]["payload"]["actioned_at"] is not None

        for _ in range(3):
            await _scan(monitor, clock, {80, 22})
        assert len(await _alerts(db)) == 1

    async def test_a_later_new_port_opens_a_fresh_alert(
        self, db, monitor, clock
    ) -> None:
        await _seed_device(db, ports=(80, 22))
        await _establish(monitor, clock)
        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})
        await monitor.accept_current_ports(1, accepted_by="sha256:client-a")

        await _scan(monitor, clock, {80, 22, 23})
        await _scan(monitor, clock, {80, 22, 23})

        alerts = await _alerts(db)
        assert len(alerts) == 2
        assert alerts[1]["title"] == "Living Room Camera started offering Telnet"
        assert alerts[1]["actioned_at"] is None

    async def test_unknown_device_returns_none(self, db, monitor) -> None:
        assert await monitor.accept_current_ports(99, accepted_by="sha256:x") is None


class TestPrivacy:
    async def test_outbound_text_omits_mac_and_ip(self, db, monitor, clock, published) -> None:
        await _seed_device(db, custom_name=None)
        await db.execute("UPDATE devices SET hostname = NULL WHERE id = 1")
        await db.commit()
        await _establish(monitor, clock)
        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})

        payload = published[0]["payload"]
        assert payload["title"] == "ExampleVendor camera started offering SSH"
        assert payload["source_mac"] == DEVICE_MAC

        event = format_response_event(
            {**payload, "event_type": "alert.new"},
            include_device_info=False,
            sensor_id="test-sensor",
            sensor_version="0.0.0",
        )
        text = json.dumps({"title": event["alert"]["title"], "summary": event["alert"]["summary"]})
        slack = json.dumps(format_slack_payload(payload, include_device_info=False))
        for rendered in (text, slack):
            assert DEVICE_MAC.lower() not in rendered.lower()
            assert "00:00:5e" not in rendered.lower()
        assert DEVICE_IP not in payload["summary"]
        assert DEVICE_IP not in payload["title"]
        assert "mac" not in event["source"]


class TestOrphanedEvents:
    async def test_pruning_removes_replay_for_a_deleted_drift_alert(
        self, db, event_bus, monitor, clock
    ) -> None:
        await _seed_device(db)
        await _establish(monitor, clock)
        await _scan(monitor, clock, {80, 22})
        await _scan(monitor, clock, {80, 22})
        await db.execute("DELETE FROM home_alerts WHERE device_id = 1")
        await db.execute("DELETE FROM device_trust WHERE device_id = 1")
        await db.execute("DELETE FROM devices WHERE id = 1")
        await db.commit()

        log = EventLog(db)
        await log.prune_orphaned_events()

        replay = await log.replay(0)
        assert not [
            e for e in replay
            if e["event_type"] in ("alert.new", "alert.updated")
            and e["payload"].get("alert_type") == "device.service_opened"
        ]
        assert await _baseline(db) is None
