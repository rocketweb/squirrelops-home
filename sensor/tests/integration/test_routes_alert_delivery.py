"""Delivery state in the API: GET /status and GET /alerts/{id}."""

from __future__ import annotations

import asyncio


def _run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


async def _seed(db) -> int:
    cursor = await db.execute(
        "INSERT INTO home_alerts (alert_type, severity, title, detail) "
        "VALUES ('decoy.trip', 'high', 'Decoy tripped', '{}')"
    )
    alert_id = cursor.lastrowid
    await db.execute(
        """INSERT INTO alert_deliveries
           (alert_id, method, event_type, event_seq, state, attempts, next_attempt_at,
            last_error, raised_at, enqueued_at)
           VALUES (?, 'slack', 'alert.new', 1, 'pending', 2, '2026-12-02T10:00:00Z',
                   'AlertDeliveryError', '2026-12-02T10:00:00Z', '2026-12-02T10:00:00Z')""",
        (alert_id,),
    )
    await db.execute(
        """INSERT INTO alert_deliveries
           (alert_id, method, event_type, event_seq, state, attempts, next_attempt_at,
            raised_at, enqueued_at, delivered_at, finished_at)
           VALUES (?, 'webhook', 'alert.new', 1, 'delivered', 1, '2026-12-02T10:00:00Z',
                   '2026-12-02T10:00:00Z', '2026-12-02T10:00:00Z', '2026-12-02T10:00:01Z',
                   '2026-12-02T10:00:01Z')""",
        (alert_id,),
    )
    await db.execute(
        """INSERT INTO alert_delivery_methods
           (method, consecutive_failures, retry_after, failing_since, last_error)
           VALUES ('slack', 2, '2026-12-02T10:01:00Z', '2026-12-02T10:00:00Z',
                   'AlertDeliveryError')"""
    )
    await db.commit()
    return alert_id


def test_alert_detail_lists_each_methods_delivery_state(client, db) -> None:
    alert_id = _run(_seed(db))

    data = client.get(f"/alerts/{alert_id}").json()

    by_method = {entry["method"]: entry for entry in data["deliveries"]}
    assert by_method["slack"]["state"] == "pending"
    assert by_method["slack"]["attempts"] == 2
    assert by_method["slack"]["last_error"] == "AlertDeliveryError"
    assert by_method["slack"]["label"] == "Slack"
    assert by_method["webhook"]["state"] == "delivered"
    assert by_method["webhook"]["delivered_at"] == "2026-12-02T10:00:01Z"


def test_alert_list_does_not_carry_delivery_state(client, db) -> None:
    _run(_seed(db))
    item = client.get("/alerts").json()["items"][0]
    assert "deliveries" not in item or item["deliveries"] is None


def test_status_reports_configured_methods(client, db, sensor_config) -> None:
    _run(_seed(db))
    sensor_config["alert_methods"] = {
        "slack": {"enabled": True, "webhook_url": "https://hooks.example.invalid/SECRET"},
    }

    data = client.get("/system/status").json()

    assert data["alert_delivery"] == [{
        "method": "slack",
        "label": "Slack",
        "pending": 1,
        "failing_since": "2026-12-02T10:00:00Z",
        "last_delivered_at": None,
        "expired_24h": 0,
        "dropped_24h": 0,
    }]
    assert "SECRET" not in str(data)


def test_status_without_queued_methods_reports_none(client, db, sensor_config) -> None:
    sensor_config["alert_methods"] = {}
    assert client.get("/system/status").json()["alert_delivery"] == []
