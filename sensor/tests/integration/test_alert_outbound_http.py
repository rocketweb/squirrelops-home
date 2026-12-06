"""Outbound alert HTTP against real local servers (2.3.0 release review).

Issue #114: alert delivery posts only to the configured URL. A redirect is a
delivery failure and is never followed. These tests run each handler's own
default HTTP client, not a mock, against an endpoint that answers with a
redirect to a second server, and check the second server saw nothing.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer

from squirrelops_home_sensor.alerts.dispatcher import (
    AlertDeliveryError,
    ConfigurableAlertDispatcher,
    DeliveryNotConfiguredError,
    RedirectRefusedError,
    build_methods_from_config,
    configured_method_names,
    create_apns_handler,
    create_slack_digest_handler,
    create_slack_handler,
    create_webhook_handler,
)
from tests.integration.outbox_harness import Clock, deliveries, raise_alert, settle

ALERT = {
    "id": 7,
    "alert_type": "decoy.trip",
    "severity": "high",
    "title": "Decoy tripped",
    "summary": "Connection to a decoy",
    "source_ip": "192.0.2.50",
    "source_mac": "00:00:5e:00:53:01",
    "created_at": "2026-12-02T10:00:00Z",
    "event_type": "alert.new",
}


class Recorder:
    """A local HTTP server that records every request it is sent."""

    def __init__(self, status: int = 200) -> None:
        self.status = status
        self.requests: list[dict[str, Any]] = []
        self.location: str | None = None
        self.server: TestServer | None = None
        self.on_request = None

    async def _handle(self, request: web.Request) -> web.Response:
        self.requests.append({
            "method": request.method,
            "path": request.path,
            "headers": dict(request.headers),
            "body": await request.read(),
        })
        if self.on_request is not None:
            self.on_request()
        headers = {"Location": self.location} if self.location else None
        return web.Response(status=self.status, headers=headers, text="ok")

    async def start(self) -> Recorder:
        app = web.Application()
        app.router.add_route("*", "/{tail:.*}", self._handle)
        self.server = TestServer(app, host="127.0.0.1")
        await self.server.start_server()
        return self

    def url(self, path: str = "/hook") -> str:
        assert self.server is not None
        return str(self.server.make_url(path))

    async def close(self) -> None:
        if self.server is not None:
            await self.server.close()


@pytest.fixture
async def elsewhere() -> AsyncIterator[Recorder]:
    server = await Recorder().start()
    yield server
    await server.close()


@pytest.fixture
async def endpoint() -> AsyncIterator[Recorder]:
    server = await Recorder().start()
    yield server
    await server.close()


REDIRECTS = [301, 302, 303, 307, 308]


def _handlers(url: str):
    return {
        "webhook": create_webhook_handler(url, signing_secret="whsec-test"),
        "slack": create_slack_handler(url),
        "apns": create_apns_handler(url, relay_token="relay-test", device_token="device-test"),
    }


class TestRedirectsAreNotFollowed:
    @pytest.mark.parametrize("status", REDIRECTS)
    @pytest.mark.parametrize("method", ["webhook", "slack", "apns"])
    async def test_redirect_fails_the_send_and_reaches_no_other_host(
        self, endpoint, elsewhere, status, method, caplog
    ) -> None:
        endpoint.status = status
        endpoint.location = elsewhere.url("/collect?token=LOCATION-SECRET")
        handler = _handlers(endpoint.url())[method]

        with caplog.at_level(logging.DEBUG):
            with pytest.raises(RedirectRefusedError) as raised:
                await handler(dict(ALERT))

        assert len(endpoint.requests) == 1
        assert elsewhere.requests == [], "the body was re-sent to the redirect target"
        assert isinstance(raised.value, AlertDeliveryError)
        assert "LOCATION-SECRET" not in str(raised.value)
        assert all("LOCATION-SECRET" not in r.getMessage() for r in caplog.records)

    @pytest.mark.parametrize("status", [307, 308])
    async def test_slack_digest_does_not_follow_a_redirect(
        self, endpoint, elsewhere, status
    ) -> None:
        endpoint.status = status
        endpoint.location = elsewhere.url()
        handler = create_slack_digest_handler(endpoint.url())

        with pytest.raises(RedirectRefusedError):
            await handler([dict(ALERT)] * 6)

        assert elsewhere.requests == []

    @pytest.mark.parametrize("method", ["webhook", "slack", "apns"])
    async def test_a_2xx_answer_still_delivers(self, endpoint, method) -> None:
        await _handlers(endpoint.url())[method](dict(ALERT))
        assert len(endpoint.requests) == 1

    async def test_a_redirect_is_stored_as_a_delivery_failure_with_its_own_class(
        self, db, event_bus, endpoint, elsewhere
    ) -> None:
        endpoint.status = 307
        endpoint.location = elsewhere.url()
        config = {"alert_methods": {"webhook": {"enabled": True, "webhook_url": endpoint.url()}}}
        dispatcher = ConfigurableAlertDispatcher(config, db=db, clock=Clock())
        dispatcher.subscribe_to(event_bus)
        await raise_alert(db, event_bus)

        await dispatcher.drain_once()

        (row,) = await deliveries(db)
        assert (row["state"], row["last_error"]) == ("pending", "RedirectRefusedError")
        assert elsewhere.requests == []


# ---------------------------------------------------------------------------
# Finding 3: identifier setting read before each send
# ---------------------------------------------------------------------------


class TestIdentifierSettingDuringBacklog:
    async def test_turning_off_device_identifiers_applies_to_the_next_row(
        self, db, event_bus, endpoint
    ) -> None:
        import json

        config = {
            "alert_methods": {
                "webhook": {
                    "enabled": True,
                    "webhook_url": endpoint.url(),
                    "include_device_info": True,
                }
            }
        }

        def turn_off_identifiers() -> None:
            config["alert_methods"]["webhook"]["include_device_info"] = False
            endpoint.on_request = None

        endpoint.on_request = turn_off_identifiers
        dispatcher = ConfigurableAlertDispatcher(config, db=db, clock=Clock())
        dispatcher.subscribe_to(event_bus)
        for _ in range(3):
            async with event_bus.transaction(db) as events:
                cursor = await db.execute(
                    """INSERT INTO home_alerts (alert_type, severity, title, detail,
                                                source_ip, source_mac, created_at)
                       VALUES ('decoy.trip', 'high', 't', '{}', '192.0.2.50',
                               '00:00:5e:00:53:01', '2026-12-02T10:00:00Z')"""
                )
                await events.publish("alert.new", {
                    **ALERT, "id": cursor.lastrowid, "event_type": None,
                })
        await settle()

        await dispatcher.drain_once()

        sources = [json.loads(r["body"])["source"] for r in endpoint.requests]
        assert len(sources) == 3
        assert "mac" in sources[0]
        assert ["mac" in s for s in sources[1:]] == [False, False]


# ---------------------------------------------------------------------------
# Finding 7: push without a relay
# ---------------------------------------------------------------------------


# The app's macOS Notifications toggle writes exactly this.
APP_PUSH_TOGGLE = {"alert_methods": {"push": {"enabled": True, "min_severity": "low"}}}


class TestPushWithoutARelay:
    def test_enabled_push_without_a_relay_is_not_a_delivery_method(self) -> None:
        assert "apns" not in configured_method_names(APP_PUSH_TOGGLE)

    @pytest.mark.parametrize(
        "push",
        [
            {"enabled": True, "relay_url": "https://relay.example.invalid/push"},
            {"enabled": True, "device_token": "device-test"},
            {"enabled": True, "relay_url": "not a url", "device_token": "device-test"},
        ],
    )
    def test_push_needs_both_relay_settings(self, push) -> None:
        assert "apns" not in configured_method_names({"alert_methods": {"push": push}})

    def test_push_with_a_relay_and_device_is_a_delivery_method(self) -> None:
        config = {
            "alert_methods": {
                "push": {
                    "enabled": True,
                    "relay_url": "https://relay.example.invalid/push",
                    "device_token": "device-test",
                }
            }
        }
        assert [m["name"] for m in build_methods_from_config(config)] == ["log", "apns"]

    async def test_handler_without_settings_fails_instead_of_reporting_success(self) -> None:
        for relay_url, device_token in (("", "device-test"), ("https://r.invalid/p", "")):
            handler = create_apns_handler(relay_url, device_token=device_token)
            with pytest.raises(DeliveryNotConfiguredError):
                await handler(dict(ALERT))

    async def test_self_test_reports_push_without_a_relay_as_not_configured(
        self, db, event_bus
    ) -> None:
        import copy

        dispatcher = ConfigurableAlertDispatcher(
            copy.deepcopy(APP_PUSH_TOGGLE), db=db, clock=Clock()
        )

        assert "apns" not in dispatcher.method_names()
        assert await dispatcher.send_test_event("apns") == (False, "MethodNotConfigured")
        assert await dispatcher.send_test_event("slack") == (False, "MethodNotEnabled")
        health = await db.execute("SELECT * FROM alert_delivery_methods")
        assert await health.fetchall() == []

    async def test_alerts_are_not_queued_for_push_without_a_relay(self, db, event_bus) -> None:
        import copy

        dispatcher = ConfigurableAlertDispatcher(
            copy.deepcopy(APP_PUSH_TOGGLE), db=db, clock=Clock()
        )
        dispatcher.subscribe_to(event_bus)
        await raise_alert(db, event_bus)
        await dispatcher.drain_once()

        assert await deliveries(db) == []
