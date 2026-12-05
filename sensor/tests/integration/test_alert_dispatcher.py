"""Integration tests for the alert dispatcher.

The dispatcher subscribes to alert.new events on the event bus and
fans out to configured alert methods (Slack webhook, log file, future APNs).
Each method can have a minimum severity threshold.
"""

from __future__ import annotations

import json
import logging
from unittest.mock import AsyncMock, MagicMock

import pytest

from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog

# -- Harness --------------------------------------------------------
#
# Delivery is durable: alerts are queued per method and sent by drain_once().
# These tests drive the real queue through the real event bus.
from tests.integration.outbox_harness import (  # noqa: E402
    Clock,
    Endpoint,
    make_dispatcher,
    raise_alert,
    rows,
)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def event_bus(db, clock):
    """The event log stamps events with the test clock: delivery age and
    lateness are measured from when an event was raised."""
    return EventBus(EventLog(db, clock=clock))


# -- Tests -----------------------------------------------------------


class TestFanOut:
    """Dispatcher delivers each alert to every configured method."""

    @pytest.mark.asyncio
    async def test_dispatches_to_slack_and_log(self, db, event_bus, clock):
        slack, log = Endpoint(), Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("slack", slack), ("log", log)])

        await raise_alert(db, event_bus)
        assert len(log.sent) == 1, "the log method is written at once"
        await dispatcher.drain_once()

        assert len(slack.sent) == 1
        assert slack.sent[0]["alert_type"] == "decoy.trip"
        assert log.sent[0]["alert_type"] == "decoy.trip"

    @pytest.mark.asyncio
    async def test_dispatches_to_all_methods_even_if_one_fails(self, db, event_bus, clock):
        slack, log, webhook = Endpoint(failing=True), Endpoint(), Endpoint()
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("slack", slack), ("log", log), ("webhook", webhook)]
        )

        await raise_alert(db, event_bus)
        await dispatcher.drain_once()

        assert slack.attempts == 1
        assert len(log.sent) == 1
        assert len(webhook.sent) == 1

    @pytest.mark.asyncio
    async def test_failed_method_uses_backoff_without_logging_exception_text(
        self, db, event_bus, clock, caplog
    ):
        slack = Endpoint(failing=True)
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("slack", slack)],
            failure_backoff_base=10, failure_backoff_max=60,
        )

        with caplog.at_level(
            logging.ERROR,
            logger="squirrelops_home_sensor.alerts.dispatcher",
        ):
            await raise_alert(db, event_bus)
            await dispatcher.drain_once()
            await raise_alert(db, event_bus)
            await dispatcher.drain_once()
            clock.advance(10)
            await raise_alert(db, event_bus)
            await dispatcher.drain_once()

        # One probe per backoff interval, not one per alert.
        assert slack.attempts == 2
        assert len(caplog.records) == 2
        assert "SECRET-TOKEN" not in caplog.text
        assert "RuntimeError" in caplog.text


class TestSeverityFiltering:
    """Each method can have a minimum severity threshold."""

    @pytest.mark.asyncio
    async def test_filters_below_minimum_severity(self, db, event_bus, clock):
        slack, log = Endpoint(), Endpoint()
        dispatcher = make_dispatcher(
            db, event_bus, clock,
            [("slack", slack, {"min_severity": "high"}), ("log", log)],
        )
        await raise_alert(db, event_bus, severity="medium")
        await dispatcher.drain_once()

        assert slack.sent == []
        assert len(log.sent) == 1
        queued = await rows(db, "SELECT method FROM alert_deliveries")
        assert queued == [], "a filtered alert is never queued"

    @pytest.mark.asyncio
    async def test_dispatches_at_exact_threshold(self, db, event_bus, clock):
        slack = Endpoint()
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("slack", slack, {"min_severity": "high"})]
        )
        await raise_alert(db, event_bus, severity="high")
        await dispatcher.drain_once()
        assert len(slack.sent) == 1

    @pytest.mark.asyncio
    async def test_critical_always_dispatched(self, db, event_bus, clock):
        slack = Endpoint()
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("slack", slack, {"min_severity": "critical"})]
        )
        await raise_alert(db, event_bus, severity="critical")
        await dispatcher.drain_once()
        assert len(slack.sent) == 1

    @pytest.mark.asyncio
    async def test_low_alert_blocked_by_medium_threshold(self, db, event_bus, clock):
        handler = Endpoint()
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("test", handler, {"min_severity": "medium"})]
        )
        await raise_alert(db, event_bus, severity="low")
        await dispatcher.drain_once()
        assert handler.sent == []


class TestSlackPayload:
    """Slack handler produces correctly formatted payloads."""

    @pytest.mark.asyncio
    async def test_slack_payload_format_critical(self):
        from squirrelops_home_sensor.alerts.dispatcher import format_slack_payload

        alert_payload = {
            "alert_id": 42,
            "alert_type": "decoy.credential_trip",
            "severity": "critical",
            "title": "Credential used on file share",
            "detail": "passwords.txt downloaded from fake-nas",
            "source_ip": "192.168.1.99",
            "created_at": "2026-02-22T10:15:30.000Z",
        }

        slack_msg = format_slack_payload(alert_payload)

        # Must have text field (Slack API requirement)
        assert "text" in slack_msg
        assert "Credential used on file share" in slack_msg["text"]

        # Must have blocks for rich formatting
        assert "blocks" in slack_msg
        blocks = slack_msg["blocks"]
        assert len(blocks) >= 1

        # Verify severity emoji is in the header
        block_text = json.dumps(blocks, ensure_ascii=False)
        assert "\U0001f534" in block_text  # red circle for critical

        # Verify source IP is present
        assert "192.168.1.99" in block_text

    @pytest.mark.asyncio
    async def test_slack_payload_format_low(self):
        from squirrelops_home_sensor.alerts.dispatcher import format_slack_payload

        alert_payload = {
            "alert_id": 7,
            "alert_type": "system.learning_complete",
            "severity": "low",
            "title": "Learning period complete",
            "detail": "Network baseline established",
            "source_ip": None,
            "created_at": "2026-02-22T10:15:30.000Z",
        }

        slack_msg = format_slack_payload(alert_payload)

        assert "text" in slack_msg
        block_text = json.dumps(slack_msg["blocks"], ensure_ascii=False)
        assert "\U0001f535" in block_text  # blue circle for low

    @pytest.mark.asyncio
    async def test_slack_payload_includes_timestamp(self):
        from squirrelops_home_sensor.alerts.dispatcher import format_slack_payload

        alert_payload = {
            "alert_id": 1,
            "alert_type": "decoy.trip",
            "severity": "high",
            "title": "Decoy tripped",
            "detail": "Connection detected",
            "source_ip": "192.168.1.99",
            "created_at": "2026-02-22T10:15:30.000Z",
        }

        slack_msg = format_slack_payload(alert_payload)
        block_text = json.dumps(slack_msg["blocks"])
        assert "2026-02-22" in block_text


class TestSlackHandler:
    """Slack handler sends POST request to webhook URL."""

    @pytest.mark.asyncio
    async def test_slack_handler_posts_to_webhook(self):
        from squirrelops_home_sensor.alerts.dispatcher import create_slack_handler

        webhook_url = "https://hooks.slack.com/services/T00/B00/XXXX"

        mock_response = AsyncMock()
        mock_response.status = 200
        mock_response.raise_for_status = MagicMock()

        mock_session = AsyncMock()
        mock_session.post = AsyncMock(return_value=mock_response)
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=False)

        handler = create_slack_handler(
            webhook_url, session_factory=lambda: mock_session
        )

        alert_payload = {
            "alert_id": 1,
            "alert_type": "decoy.trip",
            "severity": "high",
            "title": "Decoy tripped",
            "detail": "Connection to fake-nas",
            "source_ip": "192.168.1.99",
            "created_at": "2026-02-22T10:00:00.000Z",
        }

        await handler(alert_payload)

        mock_session.post.assert_awaited_once()
        call_args = mock_session.post.call_args
        assert call_args[0][0] == webhook_url
        posted_json = call_args[1]["json"]
        assert "text" in posted_json
        assert "blocks" in posted_json

    @pytest.mark.asyncio
    async def test_slack_handler_replaces_url_bearing_client_errors(self):
        from squirrelops_home_sensor.alerts.dispatcher import (
            AlertDeliveryError,
            create_slack_handler,
        )

        webhook_url = "https://hooks.slack.com/services/SECRET/WEBHOOK"
        mock_session = AsyncMock()
        mock_session.post = AsyncMock(side_effect=RuntimeError(webhook_url))
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=False)
        handler = create_slack_handler(
            webhook_url, session_factory=lambda: mock_session
        )

        with pytest.raises(AlertDeliveryError) as exc_info:
            await handler({
                "alert_id": 1,
                "alert_type": "decoy.trip",
                "severity": "high",
                "title": "Decoy tripped",
                "detail": "Connection detected",
                "source_ip": "192.168.1.99",
                "created_at": "2026-07-23T10:00:00.000Z",
            })

        assert webhook_url not in str(exc_info.value)
        assert "RuntimeError" in str(exc_info.value)

    @pytest.mark.asyncio
    async def test_slack_handler_uses_credential_safe_http_error(self):
        from squirrelops_home_sensor.alerts.dispatcher import (
            AlertDeliveryError,
            create_slack_handler,
        )

        webhook_url = "https://hooks.slack.com/services/SECRET/WEBHOOK"
        mock_response = AsyncMock()
        mock_response.status = 403
        mock_session = AsyncMock()
        mock_session.post = AsyncMock(return_value=mock_response)
        mock_session.__aenter__ = AsyncMock(return_value=mock_session)
        mock_session.__aexit__ = AsyncMock(return_value=False)
        handler = create_slack_handler(
            webhook_url, session_factory=lambda: mock_session
        )

        with pytest.raises(AlertDeliveryError, match="HTTP 403") as exc_info:
            await handler({
                "alert_id": 1,
                "alert_type": "decoy.trip",
                "severity": "high",
                "title": "Decoy tripped",
                "detail": "Connection detected",
                "source_ip": "192.168.1.99",
                "created_at": "2026-07-23T10:00:00.000Z",
            })

        assert webhook_url not in str(exc_info.value)


class TestLogHandler:
    """Log handler writes structured JSON to the configured logger."""

    @pytest.mark.asyncio
    async def test_log_handler_writes_json(self, caplog):
        from squirrelops_home_sensor.alerts.dispatcher import create_log_handler

        handler = create_log_handler(logger_name="squirrelops.alerts.test")

        alert_payload = {
            "alert_id": 1,
            "alert_type": "decoy.trip",
            "severity": "high",
            "title": "Decoy tripped",
            "detail": "Connection to fake-nas:8445",
            "source_ip": "192.168.1.99",
            "created_at": "2026-02-22T10:00:00.000Z",
        }

        with caplog.at_level(logging.INFO, logger="squirrelops.alerts.test"):
            await handler(alert_payload)

        assert len(caplog.records) == 1
        record = caplog.records[0]

        # The log message should be valid JSON
        logged = json.loads(record.getMessage())
        assert logged["alert_type"] == "decoy.trip"
        assert logged["severity"] == "high"
        assert logged["source_ip"] == "192.168.1.99"


class TestEventBusIntegration:
    """Dispatcher subscribes to the event bus and queues alert events."""

    @pytest.mark.asyncio
    async def test_subscribes_to_alert_new_events(self, db, event_bus, clock):
        handler = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("test", handler)])

        await raise_alert(db, event_bus)
        await dispatcher.drain_once()

        assert len(handler.sent) == 1

    @pytest.mark.asyncio
    async def test_accepts_production_event_bus_shape(self, db, event_bus, clock):
        from squirrelops_home_sensor.alerts.dispatcher import AlertDispatcher

        handler = Endpoint()
        dispatcher = AlertDispatcher(
            [{"name": "test", "handler": handler, "min_severity": "low"}],
            db=db, clock=clock,
        )
        cursor = await db.execute(
            "INSERT INTO home_alerts (alert_type, severity, title, detail) "
            "VALUES ('decoy.trip', 'high', 'Decoy tripped', '{}')"
        )
        await db.commit()
        payload = {
            "id": cursor.lastrowid,
            "alert_type": "decoy.trip",
            "severity": "high",
            "title": "Decoy tripped",
            "created_at": "2026-02-22T10:00:00.000Z",
        }
        from squirrelops_home_sensor.events.log import EventLog

        seq = await EventLog(db).append("alert.new", payload)

        await dispatcher._on_alert_event({
            "seq": seq,
            "event_type": "alert.new",
            "payload": payload,
            "source_id": None,
        })
        await dispatcher.drain_once()

        assert len(handler.sent) == 1

    @pytest.mark.asyncio
    async def test_ignores_non_alert_events(self, db, event_bus, clock):
        handler = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("test", handler)])

        await event_bus.publish("device.discovered", {"device_id": 5, "ip": "192.0.2.10"})
        await dispatcher.drain_once()

        assert handler.sent == []
        assert await rows(db, "SELECT id FROM alert_deliveries") == []


class TestApnsStub:
    """APNs handler is a no-op stub for now."""

    @pytest.mark.asyncio
    async def test_apns_stub_does_not_raise(self):
        from squirrelops_home_sensor.alerts.dispatcher import create_apns_stub_handler

        handler = create_apns_stub_handler()

        alert_payload = {
            "alert_id": 1,
            "alert_type": "decoy.credential_trip",
            "severity": "critical",
            "title": "Credential used",
            "detail": "passwords.txt downloaded",
            "source_ip": "192.168.1.99",
            "created_at": "2026-02-22T10:00:00.000Z",
        }

        # Should complete without error
        await handler(alert_payload)


def test_slack_payload_prefers_a_summary_and_never_renders_a_detail_dict():
    """Producers that carry structured detail send a one-line summary alongside.

    Rendering the dict would reach the operator as a Python repr.
    """
    from squirrelops_home_sensor.alerts.dispatcher import format_slack_payload

    message = format_slack_payload({
        "alert_type": "decoy.trip",
        "severity": "critical",
        "title": "Write activity on Studio Build Mac from 10.0.0.9",
        "source_ip": "10.0.0.9",
        "created_at": "2026-10-18T03:00:00Z",
        "detail": {"ports": [445], "connection_count": 3},
        "summary": "ransomware intent, write activity stage, 3 connections",
        "intruder_intent": "ransomware",
        "narrative_stage": 4,
    })

    rendered = json.dumps(message)
    assert "ransomware intent, write activity stage, 3 connections" in rendered
    assert "{'ports'" not in rendered and "connection_count" not in rendered
    assert "*Intent:* ransomware" in rendered
    assert "*Stage:* write activity" in rendered


def test_slack_payload_falls_back_to_a_string_detail():
    from squirrelops_home_sensor.alerts.dispatcher import format_slack_payload

    message = format_slack_payload({
        "alert_type": "decoy.trip", "severity": "high", "title": "Decoy connection",
        "created_at": "2026-10-18T03:00:00Z", "detail": "Connection to fake-nas:8445",
    })
    assert "Connection to fake-nas:8445" in json.dumps(message)
    assert "Intent" not in json.dumps(message)
