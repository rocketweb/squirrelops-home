"""Tests for SecurityInsightAnalyzer -- grouped alert generation from port scan data.

The analyzer produces ONE alert per issue type (e.g., "SSH open") listing all
affected devices, rather than one alert per device+port.
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from unittest.mock import AsyncMock

import aiosqlite
import pytest

from squirrelops_home_sensor.alerts.types import AlertType, Severity
from squirrelops_home_sensor.db.coordinator import connect_database
from squirrelops_home_sensor.db.migrations import apply_migrations
from squirrelops_home_sensor.security.analyzer import SecurityInsightAnalyzer
from tests.fake_event_transactions import add_transactions


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


async def _insert_test_device(
    db: aiosqlite.Connection,
    device_id: int = 1,
    ip_address: str = "192.168.1.100",
    mac_address: str = "AA:BB:CC:DD:EE:FF",
    device_type: str = "smart_speaker",
    hostname: str = "test-device",
) -> int:
    """Insert a test device into the devices and device_trust tables."""
    now = _now_iso()
    await db.execute(
        """INSERT INTO devices
           (id, ip_address, mac_address, hostname, device_type, first_seen, last_seen)
           VALUES (?, ?, ?, ?, ?, ?, ?)""",
        (device_id, ip_address, mac_address, hostname, device_type, now, now),
    )
    await db.execute(
        """INSERT INTO device_trust (device_id, status, updated_at)
           VALUES (?, 'unknown', ?)""",
        (device_id, now),
    )
    await db.commit()
    return device_id


def _make_device_dict(
    device_id: int,
    ip_address: str,
    mac_address: str,
    device_type: str,
    open_ports: frozenset[int],
    display_name: str,
) -> dict:
    """Build a device dict in the format expected by analyze_all_devices."""
    return {
        "device_id": device_id,
        "ip_address": ip_address,
        "mac_address": mac_address,
        "device_type": device_type,
        "open_ports": open_ports,
        "display_name": display_name,
    }


@pytest.fixture
async def db():
    """In-memory SQLite DB with full schema (all migrations applied)."""
    async with connect_database(":memory:") as conn:
        conn.row_factory = aiosqlite.Row
        await apply_migrations(conn)
        yield conn


@pytest.fixture
def mock_event_bus() -> AsyncMock:
    """AsyncMock event bus with a publish method that returns a sequence number."""
    bus = AsyncMock()
    bus.publish = AsyncMock(return_value=1)

    @asynccontextmanager
    async def serialized():
        yield

    bus.serialized = serialized
    return add_transactions(bus)


# ---------------------------------------------------------------------------
# Test 1: Grouping -- multiple devices with same port → 1 grouped alert
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_grouping_multiple_devices_same_port(db, mock_event_bus):
    """4 devices with SSH open should produce 1 grouped alert with device_count=4."""
    for i in range(1, 5):
        await _insert_test_device(
            db,
            device_id=i,
            ip_address=f"192.168.1.{100 + i}",
            mac_address=f"AA:BB:CC:DD:EE:{i:02X}",
            device_type="smart_speaker",
            hostname=f"speaker-{i}",
        )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)
    devices = [
        _make_device_dict(i, f"192.168.1.{100 + i}", f"AA:BB:CC:DD:EE:{i:02X}",
                          "smart_speaker", frozenset({22}), f"Speaker {i}")
        for i in range(1, 5)
    ]

    new_count = await analyzer.analyze_all_devices(devices)

    # Should create exactly 1 grouped alert
    assert new_count == 1

    # Verify the alert row
    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE issue_key IS NOT NULL"
    )
    rows = await cursor.fetchall()
    assert len(rows) == 1

    row = rows[0]
    assert row["issue_key"] == "port_risk:ssh:22"
    assert row["device_count"] == 4
    assert row["alert_type"] == AlertType.SECURITY_PORT_RISK.value
    assert row["severity"] == Severity.MEDIUM.value
    assert "SSH" in row["title"]
    assert "4 devices" in row["title"]
    assert row["risk_description"] is not None
    assert row["remediation"] is not None

    # Verify affected_devices JSON
    affected = json.loads(row["affected_devices"])
    assert len(affected) == 4
    device_ids = {d["device_id"] for d in affected}
    assert device_ids == {1, 2, 3, 4}
    detail = json.loads(row["detail"])
    assert detail["affected_summary"] == "\n".join(
        f"- Speaker {i} (192.168.1.{100 + i})" for i in range(1, 5)
    )


# ---------------------------------------------------------------------------
# Test 2: New device updates existing group (alert.updated event)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_new_device_updates_existing_group(db, mock_event_bus):
    """Adding a new device with the same issue should update the existing grouped alert."""
    for i in range(1, 4):
        await _insert_test_device(
            db, device_id=i,
            ip_address=f"192.168.1.{100 + i}",
            mac_address=f"AA:BB:CC:DD:EE:{i:02X}",
            device_type="smart_speaker",
        )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    # Scan 1: 2 devices with Telnet
    devices_scan1 = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
        _make_device_dict(2, "192.168.1.102", "AA:BB:CC:DD:EE:02",
                          "smart_speaker", frozenset({23}), "Speaker 2"),
    ]
    count1 = await analyzer.analyze_all_devices(devices_scan1)
    assert count1 == 1

    mock_event_bus.publish.reset_mock()

    # Scan 2: 3 devices with Telnet (device 3 added)
    devices_scan2 = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
        _make_device_dict(2, "192.168.1.102", "AA:BB:CC:DD:EE:02",
                          "smart_speaker", frozenset({23}), "Speaker 2"),
        _make_device_dict(3, "192.168.1.103", "AA:BB:CC:DD:EE:03",
                          "smart_speaker", frozenset({23}), "Speaker 3"),
    ]
    count2 = await analyzer.analyze_all_devices(devices_scan2)
    # No NEW alerts — existing one was updated
    assert count2 == 0

    # Verify alert was updated in DB
    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE issue_key = 'port_risk:telnet:23'"
    )
    row = await cursor.fetchone()
    assert row["device_count"] == 3
    assert "3 devices" in row["title"]

    affected = json.loads(row["affected_devices"])
    assert len(affected) == 3

    # Verify alert.updated event was published
    mock_event_bus.publish.assert_called_once()
    event_type = mock_event_bus.publish.call_args[0][0]
    assert event_type == "alert.updated"
    payload = mock_event_bus.publish.call_args[0][1]
    assert payload["device_count"] == 3


@pytest.mark.asyncio
async def test_added_device_update_uses_current_ip_snapshot(
    db,
    mock_event_bus,
):
    """A simultaneous addition and DHCP change publish the committed snapshot."""
    for i in range(1, 3):
        await _insert_test_device(
            db,
            device_id=i,
            ip_address=f"192.168.1.{100 + i}",
            mac_address=f"AA:BB:CC:DD:EE:{i:02X}",
            device_type="smart_speaker",
        )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)
    await analyzer.analyze_all_devices([
        _make_device_dict(
            1,
            "192.168.1.101",
            "AA:BB:CC:DD:EE:01",
            "smart_speaker",
            frozenset({23}),
            "Speaker 1",
        )
    ])
    mock_event_bus.publish.reset_mock()

    current_devices = [
        _make_device_dict(
            1,
            "192.168.1.150",
            "AA:BB:CC:DD:EE:01",
            "smart_speaker",
            frozenset({23}),
            "Speaker 1",
        ),
        _make_device_dict(
            2,
            "192.168.1.102",
            "AA:BB:CC:DD:EE:02",
            "smart_speaker",
            frozenset({23}),
            "Speaker 2",
        ),
    ]
    await analyzer.analyze_all_devices(current_devices)

    cursor = await db.execute(
        """SELECT affected_devices
           FROM home_alerts
           WHERE issue_key = 'port_risk:telnet:23'"""
    )
    persisted = json.loads((await cursor.fetchone())["affected_devices"])
    assert {
        item["device_id"]: item["ip_address"] for item in persisted
    } == {
        1: "192.168.1.150",
        2: "192.168.1.102",
    }
    payload = mock_event_bus.publish.call_args[0][1]
    assert {
        item["device_id"]: item["ip_address"]
        for item in payload["affected_devices"]
    } == {
        1: "192.168.1.150",
        2: "192.168.1.102",
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("corrupted_column", ["affected_devices", "detail"])
async def test_legacy_pathological_group_json_does_not_abort_analysis(
    db,
    mock_event_bus,
    corrupted_column,
):
    """Oversized legacy JSON is repaired instead of aborting the scan."""
    await _insert_test_device(
        db,
        device_id=1,
        ip_address="192.168.1.101",
        mac_address="AA:BB:CC:DD:EE:01",
        device_type="smart_speaker",
    )
    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)
    active_device = _make_device_dict(
        1,
        "192.168.1.101",
        "AA:BB:CC:DD:EE:01",
        "smart_speaker",
        frozenset({23}),
        "Speaker 1",
    )
    await analyzer.analyze_all_devices([active_device])
    oversized_json_integer = "9" * 5000
    await db.execute(
        f"UPDATE home_alerts SET {corrupted_column} = ? "
        "WHERE issue_key = 'port_risk:telnet:23'",
        (oversized_json_integer,),
    )
    await db.commit()

    next_devices = (
        [active_device]
        if corrupted_column == "affected_devices"
        else [{**active_device, "open_ports": frozenset()}]
    )
    await analyzer.analyze_all_devices(next_devices)

    cursor = await db.execute(
        """SELECT detail, affected_devices, device_count
           FROM home_alerts
           WHERE issue_key = 'port_risk:telnet:23'"""
    )
    alert = await cursor.fetchone()
    assert isinstance(json.loads(alert["detail"]), dict)
    assert isinstance(json.loads(alert["affected_devices"]), list)
    expected_count = (
        1 if corrupted_column == "affected_devices" else 0
    )
    assert alert["device_count"] == expected_count


@pytest.mark.asyncio
async def test_existing_group_update_rolls_back_if_state_binding_fails(
    db,
    mock_event_bus,
):
    """The grouped alert cannot commit without every new device state row."""
    for i in range(1, 4):
        await _insert_test_device(
            db,
            device_id=i,
            ip_address=f"192.168.1.{100 + i}",
            mac_address=f"AA:BB:CC:DD:EE:{i:02X}",
            device_type="smart_speaker",
        )

    initial_devices = [
        _make_device_dict(
            1,
            "192.168.1.101",
            "AA:BB:CC:DD:EE:01",
            "smart_speaker",
            frozenset({23}),
            "Speaker 1",
        )
    ]
    await SecurityInsightAnalyzer(
        db=db,
        event_bus=mock_event_bus,
    ).analyze_all_devices(initial_devices)
    mock_event_bus.publish.reset_mock()

    class FailingStateAnalyzer(SecurityInsightAnalyzer):
        async def _upsert_insight_state(
            self,
            device_id,
            insight_key,
            alert_id,
            **kwargs,
        ):
            if device_id == 3:
                raise RuntimeError("state binding failed")
            return await super()._upsert_insight_state(
                device_id,
                insight_key,
                alert_id,
                **kwargs,
            )

    next_devices = [
        _make_device_dict(
            i,
            f"192.168.1.{100 + i}",
            f"AA:BB:CC:DD:EE:{i:02X}",
            "smart_speaker",
            frozenset({23}),
            f"Speaker {i}",
        )
        for i in range(1, 4)
    ]

    with pytest.raises(RuntimeError, match="state binding failed"):
        await FailingStateAnalyzer(
            db=db,
            event_bus=mock_event_bus,
        ).analyze_all_devices(next_devices)

    cursor = await db.execute(
        """SELECT device_count, affected_devices
           FROM home_alerts
           WHERE issue_key = 'port_risk:telnet:23'"""
    )
    alert = await cursor.fetchone()
    assert alert["device_count"] == 1
    assert [
        item["device_id"] for item in json.loads(alert["affected_devices"])
    ] == [1]
    cursor = await db.execute(
        """SELECT device_id
           FROM security_insight_state
           WHERE insight_key = 'risky_port:23'
           ORDER BY device_id"""
    )
    assert [row[0] for row in await cursor.fetchall()] == [1]
    mock_event_bus.publish.assert_not_called()


# ---------------------------------------------------------------------------
# Test 3: Device removed from group when port closes
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_device_removed_from_group(db, mock_event_bus):
    """When a device's risky port closes, it should be removed from the grouped alert."""
    for i in range(1, 4):
        await _insert_test_device(
            db, device_id=i,
            ip_address=f"192.168.1.{100 + i}",
            mac_address=f"AA:BB:CC:DD:EE:{i:02X}",
            device_type="smart_speaker",
        )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    # Scan 1: 3 devices with FTP
    devices_scan1 = [
        _make_device_dict(i, f"192.168.1.{100 + i}", f"AA:BB:CC:DD:EE:{i:02X}",
                          "smart_speaker", frozenset({21}), f"Speaker {i}")
        for i in range(1, 4)
    ]
    await analyzer.analyze_all_devices(devices_scan1)

    # Scan 2: device 3 no longer has FTP open
    devices_scan2 = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({21}), "Speaker 1"),
        _make_device_dict(2, "192.168.1.102", "AA:BB:CC:DD:EE:02",
                          "smart_speaker", frozenset({21}), "Speaker 2"),
        _make_device_dict(3, "192.168.1.103", "AA:BB:CC:DD:EE:03",
                          "smart_speaker", frozenset(), "Speaker 3"),
    ]
    await analyzer.analyze_all_devices(devices_scan2)

    # Verify device 3 was pruned from affected_devices
    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE issue_key = 'port_risk:ftp:21'"
    )
    row = await cursor.fetchone()
    assert row["device_count"] == 2

    affected = json.loads(row["affected_devices"])
    device_ids = {d["device_id"] for d in affected}
    assert device_ids == {1, 2}

    # Verify insight_state for device 3 is resolved
    cursor = await db.execute(
        "SELECT resolved_at FROM security_insight_state "
        "WHERE device_id = 3 AND insight_key = 'risky_port:21'"
    )
    row = await cursor.fetchone()
    assert row is not None
    assert row["resolved_at"] is not None


@pytest.mark.asyncio
async def test_prune_rolls_back_if_state_resolution_fails(
    db,
    mock_event_bus,
):
    """The alert prune and stale-state resolution form one transaction."""
    for i in range(1, 3):
        await _insert_test_device(
            db,
            device_id=i,
            ip_address=f"192.168.1.{100 + i}",
            mac_address=f"AA:BB:CC:DD:EE:{i:02X}",
            device_type="smart_speaker",
        )

    active_devices = [
        _make_device_dict(
            i,
            f"192.168.1.{100 + i}",
            f"AA:BB:CC:DD:EE:{i:02X}",
            "smart_speaker",
            frozenset({21}),
            f"Speaker {i}",
        )
        for i in range(1, 3)
    ]
    await SecurityInsightAnalyzer(
        db=db,
        event_bus=mock_event_bus,
    ).analyze_all_devices(active_devices)
    mock_event_bus.publish.reset_mock()

    class FailingResolutionAnalyzer(SecurityInsightAnalyzer):
        async def _resolve_stale_insights_batch(self, active_per_device):
            await super()._resolve_stale_insights_batch(active_per_device)
            raise RuntimeError("state resolution failed")

    next_devices = [
        active_devices[0],
        {**active_devices[1], "open_ports": frozenset()},
    ]
    with pytest.raises(RuntimeError, match="state resolution failed"):
        await FailingResolutionAnalyzer(
            db=db,
            event_bus=mock_event_bus,
        ).analyze_all_devices(next_devices)

    cursor = await db.execute(
        """SELECT device_count, affected_devices
           FROM home_alerts
           WHERE issue_key = 'port_risk:ftp:21'"""
    )
    alert = await cursor.fetchone()
    assert alert["device_count"] == 2
    assert {
        item["device_id"] for item in json.loads(alert["affected_devices"])
    } == {1, 2}
    cursor = await db.execute(
        """SELECT device_id, resolved_at
           FROM security_insight_state
           WHERE insight_key = 'risky_port:21'
           ORDER BY device_id"""
    )
    assert [tuple(row) for row in await cursor.fetchall()] == [
        (1, None),
        (2, None),
    ]
    mock_event_bus.publish.assert_not_called()


# ---------------------------------------------------------------------------
# Test 4: Acknowledged alert not re-alerted (same devices)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_acknowledged_alert_not_re_alerted(db, mock_event_bus):
    """Acknowledging a grouped alert should NOT cause re-notification on next scan
    if the same devices still have the same ports open."""
    await _insert_test_device(
        db, device_id=1, ip_address="192.168.1.101",
        mac_address="AA:BB:CC:DD:EE:01", device_type="smart_speaker",
    )
    await _insert_test_device(
        db, device_id=2, ip_address="192.168.1.102",
        mac_address="AA:BB:CC:DD:EE:02", device_type="smart_speaker",
    )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)
    devices = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
        _make_device_dict(2, "192.168.1.102", "AA:BB:CC:DD:EE:02",
                          "smart_speaker", frozenset({23}), "Speaker 2"),
    ]

    # Scan 1: create alert
    await analyzer.analyze_all_devices(devices)

    # Acknowledge the alert
    cursor = await db.execute(
        "SELECT id FROM home_alerts WHERE issue_key = 'port_risk:telnet:23'"
    )
    alert_row = await cursor.fetchone()
    await db.execute(
        "UPDATE home_alerts SET read_at = ? WHERE id = ?",
        (_now_iso(), alert_row["id"]),
    )
    await db.commit()

    mock_event_bus.publish.reset_mock()

    # Scan 2: same devices, same ports — should NOT publish any event
    await analyzer.analyze_all_devices(devices)

    mock_event_bus.publish.assert_not_called()

    # read_at should still be set
    cursor = await db.execute(
        "SELECT read_at FROM home_alerts WHERE id = ?", (alert_row["id"],)
    )
    row = await cursor.fetchone()
    assert row["read_at"] is not None


# ---------------------------------------------------------------------------
# Test 5: Acknowledged alert un-acks when new device appears
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_acknowledged_alert_stays_acknowledged_on_new_device(db, mock_event_bus):
    """Dismissed grouped alerts stay dismissed even when more devices match."""
    for i in range(1, 4):
        await _insert_test_device(
            db, device_id=i,
            ip_address=f"192.168.1.{100 + i}",
            mac_address=f"AA:BB:CC:DD:EE:{i:02X}",
            device_type="smart_speaker",
        )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    # Scan 1: 2 devices with Telnet
    devices_scan1 = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
        _make_device_dict(2, "192.168.1.102", "AA:BB:CC:DD:EE:02",
                          "smart_speaker", frozenset({23}), "Speaker 2"),
    ]
    await analyzer.analyze_all_devices(devices_scan1)

    # Acknowledge the alert
    cursor = await db.execute(
        "SELECT id FROM home_alerts WHERE issue_key = 'port_risk:telnet:23'"
    )
    alert_row = await cursor.fetchone()
    alert_id = alert_row["id"]
    await db.execute(
        "UPDATE home_alerts SET read_at = ? WHERE id = ?",
        (_now_iso(), alert_id),
    )
    await db.commit()

    mock_event_bus.publish.reset_mock()

    # Scan 2: 3 devices — device 3 is new
    devices_scan2 = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
        _make_device_dict(2, "192.168.1.102", "AA:BB:CC:DD:EE:02",
                          "smart_speaker", frozenset({23}), "Speaker 2"),
        _make_device_dict(3, "192.168.1.103", "AA:BB:CC:DD:EE:03",
                          "smart_speaker", frozenset({23}), "Speaker 3"),
    ]
    await analyzer.analyze_all_devices(devices_scan2)

    # read_at should remain set
    cursor = await db.execute(
        "SELECT read_at FROM home_alerts WHERE id = ?", (alert_id,)
    )
    row = await cursor.fetchone()
    assert row["read_at"] is not None

    # alert.updated event should have been published with refreshed details,
    # but it must not make the alert active again.
    mock_event_bus.publish.assert_called_once()
    event_type = mock_event_bus.publish.call_args[0][0]
    assert event_type == "alert.updated"
    payload = mock_event_bus.publish.call_args[0][1]
    assert payload["read_at"] is not None
    assert payload["device_count"] == 3
    assert "Speaker 3 (192.168.1.103)" in payload["detail"]


# ---------------------------------------------------------------------------
# Test 6: Different issues produce separate alerts
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_different_issues_produce_separate_alerts(db, mock_event_bus):
    """SSH and Telnet should produce 2 separate grouped alerts."""
    await _insert_test_device(
        db, device_id=1, ip_address="192.168.1.101",
        mac_address="AA:BB:CC:DD:EE:01", device_type="smart_speaker",
    )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    devices = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({22, 23}), "Speaker 1"),
    ]

    new_count = await analyzer.analyze_all_devices(devices)
    assert new_count == 2

    # Verify two distinct grouped alerts
    cursor = await db.execute(
        "SELECT issue_key FROM home_alerts WHERE issue_key IS NOT NULL "
        "ORDER BY issue_key"
    )
    rows = await cursor.fetchall()
    issue_keys = {row["issue_key"] for row in rows}
    assert "port_risk:ssh:22" in issue_keys
    assert "port_risk:telnet:23" in issue_keys


# ---------------------------------------------------------------------------
# Test 7: Unencrypted admin ports are grouped into one alert
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_unencrypted_admin_ports_grouped(db, mock_event_bus):
    """Port 80 and 8080 on IoT devices should both be grouped under
    port_risk:unencrypted_admin as a single alert."""
    await _insert_test_device(
        db, device_id=1, ip_address="192.168.1.101",
        mac_address="AA:BB:CC:DD:EE:01", device_type="smart_speaker",
    )
    await _insert_test_device(
        db, device_id=2, ip_address="192.168.1.102",
        mac_address="AA:BB:CC:DD:EE:02", device_type="camera",
    )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    devices = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({80}), "Speaker 1"),
        _make_device_dict(2, "192.168.1.102", "AA:BB:CC:DD:EE:02",
                          "camera", frozenset({8080}), "Front Camera"),
    ]

    new_count = await analyzer.analyze_all_devices(devices)

    # Should create 1 grouped alert (unencrypted admin) — not 2 separate ones
    assert new_count == 1

    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE issue_key = 'port_risk:unencrypted_admin'"
    )
    row = await cursor.fetchone()
    assert row is not None
    assert row["device_count"] == 2
    assert "2 devices" in row["title"]


# ---------------------------------------------------------------------------
# Test 8: Event bus publishes alert.new on grouped alert creation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_event_bus_publishes_alert_new_on_creation(db, mock_event_bus):
    """Creating a grouped alert should publish an 'alert.new' event."""
    await _insert_test_device(
        db, device_id=1, ip_address="192.168.1.101",
        mac_address="AA:BB:CC:DD:EE:01", device_type="smart_speaker",
    )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    devices = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
    ]

    await analyzer.analyze_all_devices(devices)

    # Verify publish was called with alert.new
    mock_event_bus.publish.assert_called_once()
    call_args = mock_event_bus.publish.call_args

    assert call_args[0][0] == "alert.new"

    payload = call_args[0][1]
    assert payload["alert_type"] == AlertType.SECURITY_PORT_RISK.value
    assert payload["severity"] == Severity.HIGH.value
    assert "Telnet" in payload["title"]
    assert payload["id"] is not None
    assert payload["incident_id"] is None
    assert payload["read_at"] is None
    assert payload["actioned_at"] is None
    assert payload["device_count"] == 1
    assert payload["issue_key"] == "port_risk:telnet:23"
    assert payload["source_ip"] is None  # grouped alerts have no single source_ip

    # source_id should be the issue key
    assert call_args[1]["source_id"] == "issue:port_risk:telnet:23"


# ---------------------------------------------------------------------------
# Test 9: Event bus publishes alert.updated when group changes
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_event_bus_publishes_alert_updated(db, mock_event_bus):
    """When a grouped alert's device list changes, alert.updated should be published."""
    for i in range(1, 3):
        await _insert_test_device(
            db, device_id=i,
            ip_address=f"192.168.1.{100 + i}",
            mac_address=f"AA:BB:CC:DD:EE:{i:02X}",
            device_type="smart_speaker",
        )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    # Scan 1: 1 device
    devices_scan1 = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
    ]
    await analyzer.analyze_all_devices(devices_scan1)
    mock_event_bus.publish.reset_mock()

    # Scan 2: 2 devices
    devices_scan2 = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
        _make_device_dict(2, "192.168.1.102", "AA:BB:CC:DD:EE:02",
                          "smart_speaker", frozenset({23}), "Speaker 2"),
    ]
    await analyzer.analyze_all_devices(devices_scan2)

    # Should publish alert.updated (not alert.new)
    mock_event_bus.publish.assert_called_once()
    call_args = mock_event_bus.publish.call_args
    assert call_args[0][0] == "alert.updated"

    payload = call_args[0][1]
    assert payload["device_count"] == 2
    assert "2 devices" in payload["title"]


# ---------------------------------------------------------------------------
# Test 10: Insight state resolved when port closes
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_insight_state_resolved_when_port_closes(db, mock_event_bus):
    """When a device's risky port closes, its insight_state resolved_at should be set."""
    await _insert_test_device(
        db, device_id=1, ip_address="192.168.1.101",
        mac_address="AA:BB:CC:DD:EE:01", device_type="smart_speaker",
    )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    # Scan 1: port 23 open
    devices_scan1 = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
    ]
    await analyzer.analyze_all_devices(devices_scan1)

    # Verify insight_state exists and is active
    cursor = await db.execute(
        "SELECT resolved_at FROM security_insight_state "
        "WHERE device_id = 1 AND insight_key = 'risky_port:23'"
    )
    row = await cursor.fetchone()
    assert row is not None
    assert row["resolved_at"] is None

    # Scan 2: port closed
    devices_scan2 = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset(), "Speaker 1"),
    ]
    await analyzer.analyze_all_devices(devices_scan2)

    # Verify resolved_at is now set
    cursor = await db.execute(
        "SELECT resolved_at FROM security_insight_state "
        "WHERE device_id = 1 AND insight_key = 'risky_port:23'"
    )
    row = await cursor.fetchone()
    assert row["resolved_at"] is not None


# ---------------------------------------------------------------------------
# Test 11: DHCP reassignment (IP change) updates silently
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cleared_active_insight_stays_cleared_until_condition_reoccurs(
    db,
    mock_event_bus,
):
    await _insert_test_device(
        db,
        device_id=1,
        ip_address="192.168.1.101",
        mac_address="AA:BB:CC:DD:EE:01",
        device_type="smart_speaker",
    )
    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)
    risky_device = _make_device_dict(
        1,
        "192.168.1.101",
        "AA:BB:CC:DD:EE:01",
        "smart_speaker",
        frozenset({22}),
        "Speaker 1",
    )

    assert await analyzer.analyze_all_devices([risky_device]) == 1
    await db.execute("UPDATE security_insight_state SET alert_id = NULL")
    await db.execute("DELETE FROM home_alerts")
    await db.commit()
    mock_event_bus.publish.reset_mock()

    assert await analyzer.analyze_all_devices([risky_device]) == 0
    assert (await (await db.execute(
        "SELECT COUNT(*) FROM home_alerts"
    )).fetchone())[0] == 0
    mock_event_bus.publish.assert_not_called()

    await analyzer.analyze_all_devices([])
    mock_event_bus.publish.reset_mock()
    assert await analyzer.analyze_all_devices([risky_device]) == 1
    mock_event_bus.publish.assert_awaited_once()


@pytest.mark.asyncio
async def test_ip_change_updates_silently(db, mock_event_bus):
    """When a device's IP changes (DHCP reassignment) but the same port is open,
    the grouped alert should update affected_devices but NOT publish an event."""
    await _insert_test_device(
        db, device_id=1, ip_address="192.168.1.101",
        mac_address="AA:BB:CC:DD:EE:01", device_type="smart_speaker",
    )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    # Scan 1: device at .101
    devices_scan1 = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
    ]
    await analyzer.analyze_all_devices(devices_scan1)
    mock_event_bus.publish.reset_mock()

    # Scan 2: same device at .150 (DHCP changed)
    devices_scan2 = [
        _make_device_dict(1, "192.168.1.150", "AA:BB:CC:DD:EE:01",
                          "smart_speaker", frozenset({23}), "Speaker 1"),
    ]
    await analyzer.analyze_all_devices(devices_scan2)

    # Should NOT publish any event (silent IP update)
    mock_event_bus.publish.assert_not_called()

    # But the IP should be updated in affected_devices
    cursor = await db.execute(
        "SELECT affected_devices FROM home_alerts WHERE issue_key = 'port_risk:telnet:23'"
    )
    row = await cursor.fetchone()
    affected = json.loads(row["affected_devices"])
    assert affected[0]["ip_address"] == "192.168.1.150"


# ---------------------------------------------------------------------------
# Test 12: No alerts for expected device types
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_no_alert_for_expected_device_type(db, mock_event_bus):
    """SSH on a computer should not produce an alert (it's expected)."""
    await _insert_test_device(
        db, device_id=1, ip_address="192.168.1.101",
        mac_address="AA:BB:CC:DD:EE:01", device_type="computer",
    )

    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    devices = [
        _make_device_dict(1, "192.168.1.101", "AA:BB:CC:DD:EE:01",
                          "computer", frozenset({22}), "My PC"),
    ]

    new_count = await analyzer.analyze_all_devices(devices)
    assert new_count == 0

    cursor = await db.execute("SELECT COUNT(*) as cnt FROM home_alerts")
    row = await cursor.fetchone()
    assert row["cnt"] == 0


@pytest.mark.asyncio
async def test_zero_device_group_is_resolved_and_recurrence_is_new(
    db,
    mock_event_bus,
):
    """A closed risky port cannot leave an unread zero-device stale alert."""
    await _insert_test_device(db)
    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)
    risky = _make_device_dict(
        1,
        "192.168.1.100",
        "AA:BB:CC:DD:EE:FF",
        "smart_speaker",
        frozenset({23}),
        "test-device",
    )

    assert await analyzer.analyze_all_devices([risky]) == 1
    await analyzer.analyze_all_devices([])

    resolved = await (await db.execute(
        "SELECT * FROM home_alerts ORDER BY id"
    )).fetchone()
    assert resolved["device_count"] == 0
    assert resolved["title"].startswith("Resolved:")
    assert resolved["read_at"] is not None
    assert resolved["actioned_at"] is not None

    assert await analyzer.analyze_all_devices([risky]) == 1
    rows = await (await db.execute(
        "SELECT device_count, read_at FROM home_alerts ORDER BY id"
    )).fetchall()
    assert [(row["device_count"], row["read_at"]) for row in rows] == [
        (0, resolved["read_at"]),
        (1, None),
    ]


@pytest.mark.asyncio
async def test_arp_conflict_alert_is_deduplicated_and_auto_resolved(
    db,
    mock_event_bus,
):
    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)
    conflicts = [{
        "kind": "mac_observed_at_multiple_ips",
        "ip_addresses": ["192.168.1.3", "192.168.1.50"],
        "mac_addresses": ["AA:BB:CC:00:00:50"],
    }]

    await analyzer.record_arp_conflicts(conflicts)
    await analyzer.record_arp_conflicts(conflicts)

    rows = await (await db.execute(
        "SELECT * FROM home_alerts "
        "WHERE alert_type = 'security.arp_conflict'"
    )).fetchall()
    assert len(rows) == 1
    assert rows[0]["severity"] == "high"
    assert rows[0]["device_count"] == 1
    assert rows[0]["read_at"] is None
    assert mock_event_bus.publish.await_count == 1

    await analyzer.record_arp_conflicts([])

    resolved = await (await db.execute(
        "SELECT * FROM home_alerts "
        "WHERE alert_type = 'security.arp_conflict'"
    )).fetchone()
    assert resolved["device_count"] == 0
    assert resolved["title"].startswith("Resolved:")
    assert resolved["read_at"] is not None
    assert resolved["actioned_at"] is not None
    assert mock_event_bus.publish.await_count == 2


async def _arp_alert_detail(db: aiosqlite.Connection) -> dict:
    row = await (await db.execute(
        "SELECT detail FROM home_alerts "
        "WHERE alert_type = 'security.arp_conflict'"
    )).fetchone()
    return json.loads(row["detail"])


@pytest.mark.asyncio
async def test_arp_conflict_names_the_known_devices_behind_each_address(
    db,
    mock_event_bus,
):
    """Each conflict says which inventory devices own its MACs and IPs."""
    await _insert_test_device(
        db, device_id=7, ip_address="192.0.2.10",
        mac_address="02:00:00:00:00:0A", hostname="office-printer",
    )
    await db.execute(
        "UPDATE devices SET vendor = 'Example Vendor', custom_name = 'Printer' "
        "WHERE id = 7"
    )
    await _insert_test_device(
        db, device_id=8, ip_address="192.0.2.44",
        mac_address="02:00:00:00:00:0B", hostname="tablet",
    )
    await _insert_test_device(
        db, device_id=9, ip_address="192.0.2.99",
        mac_address="02:00:00:00:00:99", hostname="unrelated",
    )
    await db.commit()
    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    await analyzer.record_arp_conflicts([{
        "kind": "ip_claimed_by_multiple_macs",
        "ip_addresses": ["192.0.2.10"],
        "mac_addresses": ["02:00:00:00:00:0A", "02:00:00:00:00:0B"],
    }])

    detail = await _arp_alert_detail(db)
    assert detail["conflicts"] == [{
        "kind": "ip_claimed_by_multiple_macs",
        "ip_addresses": ["192.0.2.10"],
        "mac_addresses": ["02:00:00:00:00:0A", "02:00:00:00:00:0B"],
        "known_devices": [
            {
                "device_id": 7,
                "display_name": "Printer",
                "vendor": "Example Vendor",
                "ip_address": "192.0.2.10",
                "mac_address": "02:00:00:00:00:0A",
                "matched_on": ["ip", "mac"],
            },
            {
                "device_id": 8,
                "display_name": "tablet",
                "vendor": None,
                "ip_address": "192.0.2.44",
                "mac_address": "02:00:00:00:00:0B",
                "matched_on": ["mac"],
            },
        ],
    }]
    event_type, payload = mock_event_bus.publish.await_args.args[:2]
    assert event_type == "alert.new"
    assert payload["detail"] == detail
    # Outbound channels render ``summary``; it carries no device identity.
    assert payload["summary"] == "192.0.2.10 answered from 2 MAC addresses"


@pytest.mark.asyncio
async def test_arp_conflict_summary_describes_a_mac_at_several_ips(
    db,
    mock_event_bus,
):
    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    await analyzer.record_arp_conflicts([
        {
            "kind": "mac_observed_at_multiple_ips",
            "ip_addresses": ["192.0.2.3", "192.0.2.50", "192.0.2.51"],
            "mac_addresses": ["02:00:00:00:00:50"],
        },
        {
            "kind": "ip_claimed_by_multiple_macs",
            "ip_addresses": ["192.0.2.7"],
            "mac_addresses": ["02:00:00:00:00:01", "02:00:00:00:00:02"],
        },
    ])

    payload = mock_event_bus.publish.await_args.args[1]
    assert payload["summary"] == (
        "192.0.2.7 answered from 2 MAC addresses; "
        "one MAC answered at 192.0.2.3, 192.0.2.50, 192.0.2.51"
    )
    detail = await _arp_alert_detail(db)
    assert [conflict["known_devices"] for conflict in detail["conflicts"]] == [
        [], [],
    ]


@pytest.mark.asyncio
async def test_arp_conflict_device_details_refresh_without_a_new_event(
    db,
    mock_event_bus,
):
    """A rename updates the stored names but is not a new notification."""
    await _insert_test_device(
        db, device_id=7, ip_address="192.0.2.10",
        mac_address="02:00:00:00:00:0A", hostname="old-name",
    )
    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)
    conflicts = [{
        "kind": "mac_observed_at_multiple_ips",
        "ip_addresses": ["192.0.2.10", "192.0.2.11"],
        "mac_addresses": ["02:00:00:00:00:0A"],
    }]
    await analyzer.record_arp_conflicts(conflicts)
    await db.execute("UPDATE devices SET custom_name = 'Renamed' WHERE id = 7")
    await db.commit()

    await analyzer.record_arp_conflicts(conflicts)

    detail = await _arp_alert_detail(db)
    assert detail["conflicts"][0]["known_devices"][0]["display_name"] == "Renamed"
    assert mock_event_bus.publish.await_count == 1


@pytest.mark.asyncio
async def test_legacy_arp_alert_gains_device_details_without_a_new_event(
    db,
    mock_event_bus,
):
    """Rows written before enrichment are filled in by the next scan."""
    await _insert_test_device(
        db, device_id=7, ip_address="192.0.2.10",
        mac_address="02:00:00:00:00:0A", hostname="printer",
    )
    conflict = {
        "kind": "mac_observed_at_multiple_ips",
        "ip_addresses": ["192.0.2.10", "192.0.2.11"],
        "mac_addresses": ["02:00:00:00:00:0A"],
    }
    await db.execute(
        """INSERT INTO home_alerts
           (alert_type, severity, title, detail, issue_key, device_count,
            created_at)
           VALUES ('security.arp_conflict', 'high', ?, ?,
                   'arp:identity-conflict', 1, ?)""",
        (
            "Conflicting ARP identity claims detected",
            json.dumps({
                "issue_key": "arp:identity-conflict",
                "conflict_count": 1,
                "conflicts": [conflict],
            }),
            _now_iso(),
        ),
    )
    await db.commit()
    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)

    await analyzer.record_arp_conflicts([conflict])

    detail = await _arp_alert_detail(db)
    assert detail["conflicts"][0]["known_devices"][0]["device_id"] == 7
    assert mock_event_bus.publish.await_count == 0


@pytest.mark.asyncio
async def test_resolved_arp_alert_keeps_the_conflicts_it_resolved(
    db,
    mock_event_bus,
):
    analyzer = SecurityInsightAnalyzer(db=db, event_bus=mock_event_bus)
    await analyzer.record_arp_conflicts([{
        "kind": "mac_observed_at_multiple_ips",
        "ip_addresses": ["192.0.2.10", "192.0.2.11"],
        "mac_addresses": ["02:00:00:00:00:0A"],
    }])
    open_detail = await _arp_alert_detail(db)

    await analyzer.record_arp_conflicts([])

    resolved = await _arp_alert_detail(db)
    assert resolved["conflicts"] == []
    assert resolved["conflict_count"] == 0
    assert resolved["resolved_at"]
    assert resolved["resolved_conflicts"] == open_detail["conflicts"]
