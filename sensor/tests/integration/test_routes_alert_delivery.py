"""Delivery state in the API: GET /status and GET /alerts/{id}."""

from __future__ import annotations

import asyncio
import json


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


async def test_a_dismissed_name_poisoning_alert_confirmed_again_is_sent_as_new(
    db, event_bus
) -> None:
    """Review 3 (93de279), finding 1, on the production path: the real
    recorder, the app's Dismiss route, and the real dispatcher. The route
    committed ``read_at`` with no event, so the outbox kept the first episode
    open and judged the second confirmation, same title and severity,
    unchanged: the webhook got one ``alert.new`` for two confirmations."""
    from types import SimpleNamespace

    from squirrelops_home_sensor.alerts.dispatcher import AlertDispatcher
    from squirrelops_home_sensor.alerts.name_poisoning import NamePoisoningAlertRecorder
    from squirrelops_home_sensor.api.routes_alerts import mark_alert_read

    received: list[dict] = []

    async def webhook(payload: dict) -> None:
        received.append(payload)

    dispatcher = AlertDispatcher(
        [{"name": "webhook", "handler": webhook, "min_severity": "high"}], db=db
    )
    dispatcher.subscribe_to(event_bus)
    recorder = NamePoisoningAlertRecorder(db=db, event_bus=event_bus)
    finding = SimpleNamespace(
        source_ip="192.0.2.60", source_mac="00:00:5e:00:53:02", protocols=["llmnr"],
        addresses=["192.0.2.60"], confirmed_at=None,
    )

    await recorder.record(finding)
    await dispatcher.drain_once()
    alert_id = received[0]["id"]
    await mark_alert_read(alert_id, db=db, event_bus=event_bus, _auth={})
    await recorder.record(finding)
    await dispatcher.drain_once()

    cursor = await db.execute("SELECT read_at, detail FROM home_alerts WHERE id = ?", (alert_id,))
    row = await cursor.fetchone()
    assert row["read_at"] is None
    assert json.loads(row["detail"])["confirmation_count"] == 2
    assert [(p["id"], p["event_type"]) for p in received] == [
        (alert_id, "alert.new"), (alert_id, "alert.new")
    ]
