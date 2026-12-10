"""Durable alert delivery under concurrent change (2.3.0 release review).

The outbox sends while the rest of the sensor keeps running: an alert can
escalate, an operator can turn a method off, a database write can fail, and
a method can fail for days. Each test here drives one of those against the
real dispatcher, database, and event bus.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from datetime import timedelta
from typing import Any

import pytest

from squirrelops_home_sensor.alerts.dispatcher import AlertDispatcher
from squirrelops_home_sensor.alerts.outbox import DeliveryOutbox
from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from tests.integration.outbox_harness import (
    Clock,
    Endpoint,
    _payload,
    deliveries,
    delivery_alerts,
    make_dispatcher,
    raise_alert,
    recover,
    settle,
    settle_since,
    update_alert,
)
from tests.integration.outbox_harness import rows as _rows


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def event_bus(db, clock):
    """The event log stamps events with the test clock: delivery age and
    lateness are measured from when an event was raised."""
    return EventBus(EventLog(db, clock=clock))


class DuringSend(Endpoint):
    """Runs ``action`` while the first send is still in flight."""

    def __init__(self) -> None:
        super().__init__()
        self.action: Callable[[], Awaitable[None]] | None = None

    async def __call__(self, payload: dict[str, Any]) -> None:
        await super().__call__(payload)
        action, self.action = self.action, None
        if action is not None:
            await action()


async def _publish_update(db, event_bus, alert_id: int, *, severity: str, title: str, **extra):
    """Change an alert from inside a send, as a producer would.

    ``update_alert`` cannot be used inside a handler: its settle() would wait
    for the drain that is waiting on this handler.
    """
    before = asyncio.all_tasks()
    async with event_bus.transaction(db) as events:
        await db.execute(
            "UPDATE home_alerts SET severity = ?, title = ? WHERE id = ?",
            (severity, title, alert_id),
        )
        await events.publish(
            "alert.updated", {**_payload(alert_id, severity, title, "decoy.trip"), **extra}
        )
    # Let the dispatcher's event bus callback run its enqueue while this send
    # is still in flight.
    await settle_since(before)


# ---------------------------------------------------------------------------
# Finding 2: a change that arrives while a send is in flight
# ---------------------------------------------------------------------------


class TestChangeDuringSend:
    async def test_escalation_during_the_first_send_is_delivered_next(
        self, db, event_bus, clock
    ) -> None:
        webhook = DuringSend()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus, severity="medium", title="1 connection")
        webhook.action = lambda: _publish_update(
            db, event_bus, alert_id, severity="high", title="Port scan detected"
        )

        await dispatcher.drain_once()
        await settle()
        await dispatcher.drain_once()

        assert [(p["event_type"], p["severity"], p["title"]) for p in webhook.sent] == [
            ("alert.new", "medium", "1 connection"),
            ("alert.updated", "high", "Port scan detected"),
        ]
        rows = await deliveries(db)
        assert [(r["event_type"], r["state"]) for r in rows] == [
            ("alert.new", "delivered"),
            ("alert.updated", "delivered"),
        ]
        (notified,) = await _rows(db, "SELECT * FROM alert_delivery_notified")
        assert (notified["severity"], notified["title"]) == ("high", "Port scan detected")

    async def test_a_change_back_to_the_delivered_state_during_a_send_is_resent(
        self, db, event_bus, clock
    ) -> None:
        """The receiver ends on the alert's latest state, not the in-flight one.

        "b" is in flight when the alert returns to "a", which the receiver had
        before. The enqueue cancels the pending "b" as a no-op, but "b" was
        sent, so "a" is owed after the update cooldown.
        """
        webhook = DuringSend()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus, title="a")
        await dispatcher.drain_once()
        await update_alert(db, event_bus, alert_id, title="b")
        webhook.action = lambda: _publish_update(
            db, event_bus, alert_id, severity="high", title="a"
        )
        await dispatcher.drain_once()
        await settle()
        assert [p["title"] for p in webhook.sent] == ["a", "b"]

        await recover(dispatcher, clock, 300)

        assert [p["title"] for p in webhook.sent] == ["a", "b", "a"]

    async def test_an_unchanged_update_during_a_send_is_not_resent(
        self, db, event_bus, clock
    ) -> None:
        webhook = DuringSend()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus, title="a")
        webhook.action = lambda: _publish_update(
            db, event_bus, alert_id, severity="high", title="a"
        )
        await dispatcher.drain_once()
        await settle()
        await recover(dispatcher, clock, 300)

        assert [p["title"] for p in webhook.sent] == ["a"]
        # The update queued beside the send in flight is cancelled once the
        # send is acknowledged: the receiver already has it.
        assert [r["state"] for r in await deliveries(db)] == ["delivered", "cancelled"]

    async def test_a_dismissal_during_a_send_still_ends_the_episode(
        self, db, event_bus, clock
    ) -> None:
        webhook = DuringSend()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus, title="Decoy tripped")
        webhook.action = lambda: _publish_update(
            db, event_bus, alert_id, severity="high", title="Decoy tripped",
            read_at="2026-12-02T11:00:00Z",
        )
        await dispatcher.drain_once()
        await settle()

        await update_alert(db, event_bus, alert_id, title="Decoy tripped")
        await dispatcher.drain_once()

        assert len(webhook.sent) == 2, "the reactivation is fresh news"


# ---------------------------------------------------------------------------
# Finding 3: configuration changes during a backlog
# ---------------------------------------------------------------------------


class TestConfigurationDuringBacklog:
    async def _backlog(self, db, event_bus, clock, methods, count: int = 3) -> AlertDispatcher:
        dispatcher = AlertDispatcher(methods_provider=lambda: methods, db=db, clock=clock)
        dispatcher.subscribe_to(event_bus)
        for index in range(count):
            await raise_alert(db, event_bus, title=f"alert {index}")
        return dispatcher

    async def test_disabling_a_method_during_a_send_stops_the_rest_of_the_backlog(
        self, db, event_bus, clock
    ) -> None:
        old = DuringSend()
        methods = [{"name": "webhook", "handler": old, "min_severity": "low"}]
        dispatcher = await self._backlog(db, event_bus, clock, methods)

        async def disable() -> None:
            methods.clear()

        old.action = disable
        await dispatcher.drain_once()

        assert [p["title"] for p in old.sent] == ["alert 0"]
        assert [r["state"] for r in await deliveries(db)] == [
            "delivered", "cancelled", "cancelled",
        ]
        assert await delivery_alerts(db) == []

    async def test_a_changed_destination_takes_effect_for_the_next_row(
        self, db, event_bus, clock
    ) -> None:
        old = DuringSend()
        new = Endpoint()
        methods = [{"name": "webhook", "handler": old, "min_severity": "low"}]
        dispatcher = await self._backlog(db, event_bus, clock, methods)

        async def repoint() -> None:
            methods[0] = {"name": "webhook", "handler": new, "min_severity": "low"}

        old.action = repoint
        await dispatcher.drain_once()

        assert [p["title"] for p in old.sent] == ["alert 0"]
        assert [p["title"] for p in new.sent] == ["alert 1", "alert 2"]

    async def test_a_raised_minimum_severity_cancels_rows_below_it(
        self, db, event_bus, clock
    ) -> None:
        webhook = DuringSend()
        methods = [{"name": "webhook", "handler": webhook, "min_severity": "low"}]
        dispatcher = AlertDispatcher(methods_provider=lambda: methods, db=db, clock=clock)
        dispatcher.subscribe_to(event_bus)
        await raise_alert(db, event_bus, severity="high", title="first")
        await raise_alert(db, event_bus, severity="medium", title="medium")
        await raise_alert(db, event_bus, severity="critical", title="critical")

        async def raise_threshold() -> None:
            methods[0] = {**methods[0], "min_severity": "high"}

        webhook.action = raise_threshold
        await dispatcher.drain_once()

        assert [p["title"] for p in webhook.sent] == ["first", "critical"]
        assert [r["state"] for r in await deliveries(db)] == [
            "delivered", "cancelled", "delivered",
        ]

    async def test_a_digest_is_not_sent_to_a_method_disabled_before_it(
        self, db, event_bus, clock
    ) -> None:
        """The digest is built from due rows; the method is re-read before it goes."""
        from tests.integration.outbox_harness import Digest

        slack = Endpoint()
        digest = Digest()
        methods = [{
            "name": "slack", "handler": slack, "digest_handler": digest, "min_severity": "low",
        }]
        dispatcher = await self._backlog(db, event_bus, clock, methods, count=6)
        original_claim = dispatcher._claim

        async def claim_then_disable(name, delivery_ids, now):
            claims = await original_claim(name, delivery_ids, now)
            methods.clear()
            return claims

        dispatcher._claim = claim_then_disable  # type: ignore[method-assign]
        await dispatcher.drain_once()

        assert digest.batches == []
        assert slack.sent == []
        assert {r["state"] for r in await deliveries(db)} == {"cancelled"}


# ---------------------------------------------------------------------------
# Finding 4: an enqueue that fails
# ---------------------------------------------------------------------------


def _fail_next_upsert(dispatcher: AlertDispatcher) -> None:
    outbox = dispatcher._outbox
    original = outbox.insert_pending
    state = {"armed": True}

    async def flaky(**kwargs):
        if state["armed"]:
            state["armed"] = False
            raise OSError("database is locked")
        return await original(**kwargs)

    outbox.insert_pending = flaky  # type: ignore[method-assign]


class TestEnqueueFailure:
    async def test_a_failed_enqueue_is_retried_by_the_delivery_loop(
        self, db, event_bus, clock, caplog
    ) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        _fail_next_upsert(dispatcher)
        with caplog.at_level(logging.ERROR):
            first = await raise_alert(db, event_bus, title="first")
        second = await raise_alert(db, event_bus, title="second")

        await dispatcher.drain_once()

        assert sorted(p["id"] for p in webhook.sent) == [first, second]
        assert any("could not be queued" in r.getMessage() for r in caplog.records)

    async def test_a_failed_enqueue_is_replayed_after_a_restart(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint()
        first_run = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        _fail_next_upsert(first_run)
        first = await raise_alert(db, event_bus, title="first")
        second = await raise_alert(db, event_bus, title="second")
        # The second alert is queued and delivered before the process stops;
        # the first never made it into the queue.
        await first_run._drain_method("webhook")
        assert [p["id"] for p in webhook.sent] == [second]

        restarted = AlertDispatcher(
            [{"name": "webhook", "handler": webhook, "min_severity": "low"}],
            db=db, clock=clock,
        )
        await restarted.start()
        try:
            await asyncio.sleep(0)
            await restarted.drain_once()
        finally:
            await restarted.stop()

        assert [p["id"] for p in webhook.sent] == [second, first], (
            "the skipped alert is delivered once and the delivered one is not repeated"
        )

    async def test_an_event_that_never_queues_is_given_up_after_the_age_limit(
        self, db, event_bus, clock, caplog
    ) -> None:
        """A held event is reported, not dropped silently, 24 hours after it
        was raised: an expired row for each method that takes it and a
        ``system.delivery_failed`` alert."""
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        original = dispatcher._outbox.insert_pending
        broken = {"on": True}

        async def always_fails(**kwargs):
            if broken["on"]:
                raise OSError("disk I/O error")
            return await original(**kwargs)

        dispatcher._outbox.insert_pending = always_fails  # type: ignore[method-assign]
        stuck = await raise_alert(db, event_bus, title="stuck")
        broken["on"] = False
        await raise_alert(db, event_bus, title="fine")
        broken["on"] = True
        await dispatcher.drain_once()
        assert len(await _rows(db, "SELECT * FROM alert_delivery_held")) == 1

        clock.advance(24 * 3600 + 1)
        with caplog.at_level(logging.ERROR):
            await dispatcher.drain_once()
        await settle()

        assert await _rows(db, "SELECT * FROM alert_delivery_held") == []
        stuck_rows = [r for r in await deliveries(db) if r["alert_id"] == stuck]
        assert [(r["state"], r["last_error"]) for r in stuck_rows] == [("expired", "NotQueued")]
        (problem,) = await delivery_alerts(db)
        assert problem["actioned_at"] is None
        assert any("is not delivered" in r.getMessage() for r in caplog.records)
        assert [p["title"] for p in webhook.sent] == ["fine"]

    async def test_events_are_applied_in_log_order_whatever_order_callbacks_run(
        self, db, clock
    ) -> None:
        """The watermark means every alert event at or below it is queued or
        held. Events are read from the log in order, so a callback that runs
        late, early, or never changes nothing."""
        bus = EventBus(EventLog(db, clock=clock))
        webhook = Endpoint()
        dispatcher = AlertDispatcher(
            [{"name": "webhook", "handler": webhook, "min_severity": "low"}],
            db=db, clock=clock,
        )
        dispatcher._bus = bus  # serialize with the bus, but receive nothing live
        first = await raise_alert(db, bus, title="first")
        await raise_alert(db, bus, title="second")
        cursor = await db.execute("SELECT MAX(seq) FROM events")
        second_seq = (await cursor.fetchone())[0]

        await dispatcher._on_alert_event({"seq": second_seq})

        assert await DeliveryOutbox(db).watermark() == second_seq
        assert len(await deliveries(db)) == 2
        await dispatcher.drain_once()
        assert [p["title"] for p in webhook.sent] == ["first", "second"]
        assert first in {p["id"] for p in webhook.sent}


# ---------------------------------------------------------------------------
# Delivery problem alerts for drops while the method is healthy
# ---------------------------------------------------------------------------


class TestDropAlertResolution:
    async def test_a_queue_overflow_alert_resolves_after_a_quiet_hour_of_delivery(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("webhook", webhook)], max_pending_per_method=2
        )
        for index in range(3):
            await raise_alert(db, event_bus, severity="high", title=f"burst {index}")
        await settle()
        (problem,) = await delivery_alerts(db)
        assert problem["actioned_at"] is None
        await dispatcher.drain_once()
        await settle()

        clock.advance(30 * 60)
        await raise_alert(db, event_bus, title="later")
        await dispatcher.drain_once()
        await settle()
        assert (await delivery_alerts(db))[0]["actioned_at"] is None, "not yet quiet"

        clock.advance(31 * 60)
        await raise_alert(db, event_bus, title="quiet")
        await dispatcher.drain_once()
        await settle()

        (resolved,) = await delivery_alerts(db)
        assert resolved["actioned_at"] is not None
        assert resolved["action_note"] == "Delivery recovered"

    async def test_a_missing_event_alert_resolves_without_a_failure(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        await raise_alert(db, event_bus, title="pruned before it was sent")
        await db.execute("DELETE FROM events WHERE event_type = 'alert.new'")
        await db.commit()
        await dispatcher.drain_once()
        await settle()
        (problem,) = await delivery_alerts(db)
        assert problem["actioned_at"] is None

        clock.advance(61 * 60)
        await raise_alert(db, event_bus, title="next")
        await dispatcher.drain_once()
        await settle()

        assert (await delivery_alerts(db))[0]["actioned_at"] is not None

    async def test_a_failing_method_keeps_a_new_drop_alert_open(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("webhook", webhook)], max_pending_per_method=1
        )
        await raise_alert(db, event_bus, title="dropped")
        await raise_alert(db, event_bus, title="kept")
        await settle()
        clock.advance(2 * 3600)
        await dispatcher.drain_once()
        await settle()
        # The kept row was delivered just now, after the drop: that is a
        # success since the drop, and the hour since the drop has passed.
        assert (await delivery_alerts(db))[0]["actioned_at"] is not None

        clock.advance(10)
        webhook.failing = True
        for index in range(2):
            await raise_alert(db, event_bus, title=f"dropped again {index}")
        await settle()
        clock.advance(2 * 3600)
        await dispatcher.drain_once()
        await settle()
        reopened = (await delivery_alerts(db))[-1]
        assert reopened["actioned_at"] is None, "a failing method does not resolve it"


# ---------------------------------------------------------------------------
# Finding 16: a very long outage
# ---------------------------------------------------------------------------


class TestLongOutage:
    async def test_backoff_stays_capped_past_a_thousand_failures(self, db, clock) -> None:
        await db.execute(
            """INSERT INTO alert_delivery_methods (method, consecutive_failures)
               VALUES ('webhook', 1024)"""
        )
        await db.commit()
        outbox = DeliveryOutbox(db)

        # Outbox steps run inside the dispatcher's write transaction.
        async with transaction(db):
            health, delay = await outbox.record_failure(
                "webhook", "AlertDeliveryError", clock(), backoff_base=30.0, backoff_max=900.0
            )

        assert delay == 900.0
        assert health.consecutive_failures == 1025
        assert health.retry_after is not None
        from squirrelops_home_sensor.alerts.outbox import parse_iso

        assert parse_iso(health.retry_after) - clock() == timedelta(seconds=900)
