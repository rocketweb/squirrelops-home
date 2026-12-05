"""Routes for known-device drift: accept the current ports, read port history."""

from __future__ import annotations

import asyncio
import json

from tests.integration.conftest import seed_devices

_DETAIL = json.dumps({"services": [{"port": 22, "service_name": "SSH"}]})


def _run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


async def _seed_drift(db) -> tuple[int, int]:
    (device_id,) = await seed_devices(db, count=1)
    await db.execute(
        "UPDATE device_trust SET status = 'approved' WHERE device_id = ?", (device_id,)
    )
    for port in (22, 80):
        await db.execute(
            "INSERT INTO device_open_ports (device_id, port, protocol, first_seen, last_seen) "
            "VALUES (?, ?, 'tcp', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')",
            (device_id, port),
        )
    cursor = await db.execute(
        """INSERT INTO home_alerts
           (alert_type, severity, title, detail, device_id, issue_key, device_count)
           VALUES ('device.service_opened', 'high', 'device-1 started offering SSH',
                   ?, ?, ?, 1)""",
        (_DETAIL, device_id, f"drift:{device_id}"),
    )
    alert_id = cursor.lastrowid
    await db.execute(
        """INSERT INTO device_port_baselines
           (device_id, baseline_ports, observed_ports, candidate_ports, reported_ports,
            conclusive_scans, learning_started_at, established_at, alert_id, updated_at)
           VALUES (?, '[80]', '[22, 80]', '{}', '[22]', 5,
                   '2026-11-28T00:00:00Z', '2026-11-29T00:00:00Z', ?, '2026-12-01T00:00:00Z')""",
        (device_id, alert_id),
    )
    for port, change in ((22, "opened"), (80, "opened"), (443, "closed")):
        await db.execute(
            "INSERT INTO device_port_events (device_id, port, change, observed_at) "
            "VALUES (?, ?, ?, ?)",
            (device_id, port, change, f"2026-12-01T00:00:0{port % 10}Z"),
        )
    await db.commit()
    return device_id, alert_id


class TestAcceptPorts:
    def test_accept_resolves_drift_and_records_the_client(self, client, db) -> None:
        device_id, alert_id = _run(_seed_drift(db))

        response = client.post(f"/devices/{device_id}/ports/accept")

        assert response.status_code == 200
        data = response.json()
        assert data["device_id"] == device_id
        assert data["baseline_ports"] == [22, 80]
        assert data["resolved_alert_id"] == alert_id
        row = _run((_run(db.execute(
            "SELECT accepted_by, alert_id, reported_ports FROM device_port_baselines "
            "WHERE device_id = ?", (device_id,)
        ))).fetchone())
        assert row["accepted_by"] == "sha256:testfp"
        assert row["alert_id"] is None
        assert json.loads(row["reported_ports"]) == []
        alert = _run((_run(db.execute(
            "SELECT actioned_at, detail FROM home_alerts WHERE id = ?", (alert_id,)
        ))).fetchone())
        assert alert["actioned_at"] is not None
        assert json.loads(alert["detail"])["resolution"] == "expected"

    def test_accept_unknown_device_is_404(self, client) -> None:
        assert client.post("/devices/9999/ports/accept").status_code == 404


class TestPortEvents:
    def test_events_newest_first(self, client, db) -> None:
        device_id, _ = _run(_seed_drift(db))

        response = client.get(f"/devices/{device_id}/port-events")

        assert response.status_code == 200
        items = response.json()["items"]
        assert [(i["port"], i["change"]) for i in items] == [
            (443, "closed"), (22, "opened"), (80, "opened"),
        ]
        assert set(items[0]) == {
            "port", "protocol", "change", "service_name", "banner", "observed_at",
        }

    def test_events_limit(self, client, db) -> None:
        device_id, _ = _run(_seed_drift(db))
        response = client.get(f"/devices/{device_id}/port-events?limit=1")
        assert len(response.json()["items"]) == 1

    def test_events_unknown_device_is_404(self, client) -> None:
        assert client.get("/devices/9999/port-events").status_code == 404
