"""Durable alert delivery (squirrelops/docs/home-specs/2026-12-02-durable-alert-outbox.md).

Every alert that passes a method's minimum severity is delivered to that
method at least once, or the operator is told it was not. These tests drive
the real dispatcher against a real database and event bus, with a fake clock
and recording handlers.
"""

from __future__ import annotations

import asyncio
import json
import logging

import pytest

from squirrelops_home_sensor.alerts.dispatcher import (
    AlertDispatcher,
    format_response_event,
)
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from tests.integration.outbox_harness import (
    Clock,
    Digest,
    Endpoint,
    _payload,
    deliveries,
    delivery_alerts,
    make_dispatcher,
    raise_alert,
    recover,
    rows,
    settle,
    update_alert,
)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def event_bus(db, clock):
    """The event log stamps events with the test clock: delivery age and
    lateness are measured from when an event was raised."""
    return EventBus(EventLog(db, clock=clock))


async def _sensor_database(tmp_path):
    """A database file opened and migrated the way the sensor opens its own."""
    from squirrelops_home_sensor.__main__ import open_db, run_migrations

    db = await open_db(tmp_path / "squirrelops.db")
    await run_migrations(db)
    return db, EventBus(EventLog(db))


def _recent() -> str:
    from datetime import UTC, datetime

    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


async def _raise_at(db, event_bus, created_at: str, title: str) -> int:
    async with event_bus.transaction(db) as events:
        cursor = await db.execute(
            """INSERT INTO home_alerts (alert_type, severity, title, detail, source_ip,
                   created_at)
               VALUES ('decoy.trip', 'high', ?, '{}', '192.0.2.50', ?)""",
            (title, created_at),
        )
        alert_id = cursor.lastrowid
        await events.publish(
            "alert.new",
            {**_payload(alert_id, "high", title, "decoy.trip"), "created_at": created_at},
        )
    await settle()
    return alert_id


async def _delivery_alert_ids(db) -> set[int]:
    return {row["alert_id"] for row in await deliveries(db)}


async def _until(read, expected, timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if await read() == expected:
            return
        await asyncio.sleep(0.05)


# ---------------------------------------------------------------------------
# Retry and recovery
# ---------------------------------------------------------------------------


class TestRetry:
    async def test_two_failures_then_success_delivers_once_on_the_third_attempt(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint()
        webhook.fail_times = 2
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        await raise_alert(db, event_bus)

        await dispatcher.drain_once()
        await recover(dispatcher, clock, 31)
        await recover(dispatcher, clock, 61)

        assert webhook.attempts == 3
        assert len(webhook.sent) == 1
        sent = webhook.sent[0]
        assert sent["event_type"] == "alert.new"
        assert sent["delivery"]["attempt"] == 3
        assert sent["delivery"]["delayed_seconds"] == 92
        event = format_response_event(sent, include_device_info=False)
        assert event["delivery"] == {"attempt": 3, "delayed_seconds": 92}
        (row,) = await deliveries(db)
        assert row["state"] == "delivered"
        assert row["attempts"] == 3

    async def test_prompt_first_delivery_carries_no_delivery_field(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        await raise_alert(db, event_bus)
        await dispatcher.drain_once()

        assert "delivery" not in webhook.sent[0]
        assert "delivery" not in format_response_event(webhook.sent[0], include_device_info=False)

    async def test_alert_raised_during_backoff_is_delivered_after_recovery(
        self, db, event_bus, clock
    ) -> None:
        """The regression for the fire-once drop: the old dispatcher skipped
        every method in backoff and never sent the alert."""
        slack = Endpoint()
        slack.fail_times = 1
        dispatcher = make_dispatcher(db, event_bus, clock, [("slack", slack)])
        await raise_alert(db, event_bus, title="first")
        await dispatcher.drain_once()

        clock.advance(5)
        await raise_alert(db, event_bus, title="raised during backoff")
        await dispatcher.drain_once()
        assert slack.attempts == 1, "a method in backoff is not probed per alert"

        await recover(dispatcher, clock, 31)

        assert [p["title"] for p in slack.sent] == ["first", "raised during backoff"]

    async def test_delivery_loop_sleeps_through_a_backoff(self, db, event_bus, clock) -> None:
        dead = Endpoint(failing=True)
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("webhook", dead)], failure_backoff_base=30
        )
        await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        clock.advance(10)

        assert await dispatcher._seconds_until_next_due() == pytest.approx(20, abs=0.01)

    async def test_an_unreadable_due_time_does_not_stop_the_delivery_loop(
        self, db, event_bus, clock
    ) -> None:
        """A stored due time that does not parse falls back to the poll interval.

        The loop computes its sleep outside the drain's error guard, so a bad
        value there would end the task and stop every later delivery.
        """
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", Endpoint())])
        await raise_alert(db, event_bus)
        await db.execute("UPDATE alert_deliveries SET next_attempt_at = 'not a time'")
        await db.commit()

        assert await dispatcher._seconds_until_next_due() == dispatcher._poll_interval

    async def test_backoff_doubles_to_the_cap(self, db, event_bus, clock) -> None:
        dead = Endpoint(failing=True)
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("webhook", dead)],
            failure_backoff_base=30, failure_backoff_max=60,
        )
        await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        for seconds, attempts in ((29, 1), (2, 2), (59, 2), (2, 3), (61, 4)):
            clock.advance(seconds)
            await dispatcher.drain_once()
            assert dead.attempts == attempts, seconds


# ---------------------------------------------------------------------------
# Restart and crash safety
# ---------------------------------------------------------------------------


class TestRestart:
    async def test_pending_rows_are_sent_after_restart(self, db, event_bus, clock) -> None:
        down = Endpoint(failing=True)
        first = make_dispatcher(db, event_bus, clock, [("webhook", down)])
        await raise_alert(db, event_bus)
        await first.drain_once()
        # The method's backoff survives the restart, so wait it out.
        clock.advance(31)

        up = Endpoint()
        restarted = AlertDispatcher(
            [{"name": "webhook", "handler": up, "min_severity": "low"}], db=db, clock=clock
        )
        await restarted.start()
        try:
            await settle_restart(restarted, clock)
        finally:
            await restarted.stop()

        assert len(up.sent) == 1

    async def test_event_published_but_never_enqueued_is_replayed(self, db, clock) -> None:
        """A crash between publish and enqueue: the watermark replay catches it."""
        bus = EventBus(EventLog(db))  # no dispatcher subscribed: the crash window
        alert_id = await raise_alert(db, bus)

        webhook = Endpoint()
        dispatcher = AlertDispatcher(
            [{"name": "webhook", "handler": webhook, "min_severity": "low"}],
            db=db, clock=clock,
        )
        dispatcher.subscribe_to(bus)
        await dispatcher.start()
        try:
            await settle_restart(dispatcher, clock)
        finally:
            await dispatcher.stop()

        assert [p["id"] for p in webhook.sent] == [alert_id]

    async def test_restart_does_not_resend_what_was_enqueued(self, db, event_bus, clock) -> None:
        webhook = Endpoint()
        first = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        await raise_alert(db, event_bus)
        await first.drain_once()

        again = AlertDispatcher(
            [{"name": "webhook", "handler": webhook, "min_severity": "low"}],
            db=db, clock=clock,
        )
        await again.start()
        try:
            await settle_restart(again, clock)
        finally:
            await again.stop()

        assert len(webhook.sent) == 1

    async def test_upgrade_starts_the_watermark_at_existing_history(self, db, clock) -> None:
        row = (await rows(db, "SELECT last_seq FROM alert_delivery_watermark"))[0]
        latest = (await rows(db, "SELECT COALESCE(MAX(seq), 0) AS seq FROM events"))[0]
        assert row["last_seq"] == latest["seq"]


async def settle_restart(dispatcher: AlertDispatcher, clock: Clock) -> None:
    """After start(): let the delivery loop run once, then drain explicitly.

    Never call settle() here: the started loop task does not finish.
    """
    await asyncio.sleep(0)
    await dispatcher.drain_once()


# ---------------------------------------------------------------------------
# Coalescing and updates
# ---------------------------------------------------------------------------


class TestCoalescing:
    async def test_pending_new_then_two_updates_sends_one_new_with_the_latest_state(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint(failing=True)
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus, severity="medium", title="1 connection")
        await dispatcher.drain_once()

        await update_alert(db, event_bus, alert_id, severity="high", title="Port scan detected")
        await update_alert(
            db, event_bus, alert_id, severity="critical", title="Write activity detected"
        )
        webhook.failing = False
        await recover(dispatcher, clock)

        assert len(webhook.sent) == 1
        sent = webhook.sent[0]
        assert sent["event_type"] == "alert.new"
        assert (sent["severity"], sent["title"]) == ("critical", "Write activity detected")
        assert len(await deliveries(db)) == 1

    async def test_failed_first_delivery_does_not_suppress_a_later_update(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint(failing=True)
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus, title="Decoy tripped")
        await dispatcher.drain_once()
        # The first notice never got through and expired.
        clock.advance(25 * 3600)
        await dispatcher.drain_once()
        assert (await deliveries(db))[0]["state"] == "expired"

        webhook.failing = False
        await update_alert(db, event_bus, alert_id, title="Decoy tripped")
        await recover(dispatcher, clock)

        assert [p["title"] for p in webhook.sent if p["id"] == alert_id] == ["Decoy tripped"]

    async def test_unchanged_update_is_not_resent(self, db, event_bus, clock) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        for _ in range(20):
            await update_alert(db, event_bus, alert_id, title="Decoy tripped")
        await recover(dispatcher, clock)

        assert len(webhook.sent) == 1

    async def test_promoted_title_is_sent_as_an_update(self, db, event_bus, clock) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        await update_alert(db, event_bus, alert_id, title="Port scan detected")
        await dispatcher.drain_once()

        assert [p["event_type"] for p in webhook.sent] == ["alert.new", "alert.updated"]

    async def test_cooldown_holds_a_second_change_then_delivers_the_latest(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        await update_alert(db, event_bus, alert_id, title="a")
        await dispatcher.drain_once()

        clock.advance(10)
        await update_alert(db, event_bus, alert_id, title="b")
        await update_alert(db, event_bus, alert_id, title="c")
        await dispatcher.drain_once()
        assert [p["title"] for p in webhook.sent] == ["Decoy tripped", "a"]

        await recover(dispatcher, clock, 300)
        assert [p["title"] for p in webhook.sent] == ["Decoy tripped", "a", "c"]

    async def test_distinct_alerts_do_not_share_a_cooldown(self, db, event_bus, clock) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        first = await raise_alert(db, event_bus)
        second = await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        await update_alert(db, event_bus, first, title="x")
        await update_alert(db, event_bus, second, title="y")
        await dispatcher.drain_once()

        assert len(webhook.sent) == 4

    async def test_lifecycle_update_is_not_delivered(self, db, event_bus, clock) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        await update_alert(
            db, event_bus, alert_id, title="Resolved: no longer exposed",
            read_at="2026-12-02T11:00:00Z", actioned_at="2026-12-02T11:00:00Z",
            detail={"resolved_at": "2026-12-02T11:00:00Z"},
        )
        await dispatcher.drain_once()

        assert len(webhook.sent) == 1

    async def test_a_rename_is_not_delivered_and_leaves_the_episode_open(
        self, db, event_bus, clock
    ) -> None:
        """A device alert's title follows the device's name. That is not news:
        it pages no one, and a real change afterwards is still delivered."""
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        await update_alert(
            db, event_bus, alert_id, title="Decoy tripped by den-printer", update_kind="renamed"
        )
        await dispatcher.drain_once()
        assert [p["title"] for p in webhook.sent] == ["Decoy tripped"]

        await update_alert(db, event_bus, alert_id, title="Decoy tripped again")
        await dispatcher.drain_once()
        assert [p["title"] for p in webhook.sent] == ["Decoy tripped", "Decoy tripped again"]

    async def test_reactivation_starts_a_fresh_episode(self, db, event_bus, clock) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        await update_alert(
            db, event_bus, alert_id, title="Decoy tripped", read_at="2026-12-02T11:00:00Z"
        )
        await update_alert(db, event_bus, alert_id, title="Decoy tripped")
        await dispatcher.drain_once()

        assert len(webhook.sent) == 2


# ---------------------------------------------------------------------------
# Methods
# ---------------------------------------------------------------------------


class TestMethods:
    async def test_log_method_does_not_log_a_rename(self, db, event_bus, clock) -> None:
        log = Endpoint()
        make_dispatcher(db, event_bus, clock, [("log", log)])
        alert_id = await raise_alert(db, event_bus)
        await update_alert(
            db, event_bus, alert_id, title="Decoy tripped by den-printer", update_kind="renamed"
        )

        assert [p["title"] for p in log.sent] == ["Decoy tripped"]

    async def test_log_method_is_synchronous_and_never_queued(self, db, event_bus, clock) -> None:
        log = Endpoint()
        make_dispatcher(db, event_bus, clock, [("log", log)])
        await raise_alert(db, event_bus)

        assert len(log.sent) == 1
        assert await deliveries(db) == []

    async def test_below_minimum_severity_is_not_queued(self, db, event_bus, clock) -> None:
        slack = Endpoint()
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("slack", slack, {"min_severity": "high"})]
        )
        await raise_alert(db, event_bus, severity="medium")
        await raise_alert(db, event_bus, severity="high")
        await dispatcher.drain_once()

        assert [p["severity"] for p in slack.sent] == ["high"]

    async def test_one_failing_method_does_not_hold_back_another(
        self, db, event_bus, clock
    ) -> None:
        slack = Endpoint(failing=True)
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("slack", slack), ("webhook", webhook)])
        await raise_alert(db, event_bus)
        await dispatcher.drain_once()

        assert len(webhook.sent) == 1
        assert slack.sent == []

    async def test_disabling_a_method_cancels_its_queue_without_an_alert(
        self, db, event_bus, clock
    ) -> None:
        slack = Endpoint(failing=True)
        methods = [{"name": "slack", "handler": slack, "min_severity": "low"}]
        dispatcher = AlertDispatcher(methods_provider=lambda: methods, db=db, clock=clock)
        dispatcher.subscribe_to(event_bus)
        await raise_alert(db, event_bus)
        await dispatcher.drain_once()

        methods.clear()
        await dispatcher.drain_once()

        assert [row["state"] for row in await deliveries(db)] == ["cancelled"]
        assert await delivery_alerts(db) == []

    async def test_slack_backlog_is_one_digest_and_the_webhook_sends_each(
        self, db, event_bus, clock
    ) -> None:
        slack = Endpoint(failing=True)
        digest = Digest()
        webhook = Endpoint(failing=True)
        dispatcher = make_dispatcher(
            db, event_bus, clock,
            [("slack", slack, {"digest_handler": digest}), ("webhook", webhook)],
        )
        for index in range(6):
            await raise_alert(db, event_bus, title=f"alert {index}")
        await dispatcher.drain_once()
        slack.failing = webhook.failing = False

        await recover(dispatcher, clock)

        assert slack.sent == []
        assert len(digest.batches) == 1
        assert [p["title"] for p in digest.batches[0]] == [f"alert {i}" for i in range(6)]
        assert len(webhook.sent) == 6
        assert {row["state"] for row in await deliveries(db)} == {"delivered"}

    async def test_five_held_slack_alerts_are_sent_individually(
        self, db, event_bus, clock
    ) -> None:
        slack = Endpoint(failing=True)
        digest = Digest()
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("slack", slack, {"digest_handler": digest})]
        )
        for index in range(5):
            await raise_alert(db, event_bus, title=f"alert {index}")
        await dispatcher.drain_once()
        slack.failing = False
        await recover(dispatcher, clock)

        assert digest.batches == []
        assert len(slack.sent) == 5


# ---------------------------------------------------------------------------
# Bounds and the delivery-failed alert
# ---------------------------------------------------------------------------


class TestBounds:
    async def test_rows_older_than_24_hours_expire_and_raise_one_alert(
        self, db, event_bus, clock
    ) -> None:
        slack = Endpoint(failing=True)
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("slack", slack), ("webhook", webhook)])
        alert_id = await raise_alert(db, event_bus)
        await dispatcher.drain_once()

        clock.advance(24 * 3600 + 1)
        await dispatcher.drain_once()
        await settle()
        await dispatcher.drain_once()
        await settle()

        slack_rows = [r for r in await deliveries(db) if r["method"] == "slack"]
        assert [r["state"] for r in slack_rows if r["alert_id"] == alert_id] == ["expired"]
        (problem,) = await delivery_alerts(db)
        assert problem["issue_key"] == "delivery:slack"
        assert problem["severity"] == "medium"
        detail = json.loads(problem["detail"])
        assert detail["expired_24h"] == 1
        # Delivered through the other method, never queued for Slack itself.
        assert [p["alert_type"] for p in webhook.sent][-1] == "system.delivery_failed"
        assert not [r for r in slack_rows if r["alert_id"] == problem["id"]]

    async def test_a_recovery_recorded_after_the_failing_check_raises_no_problem(
        self, db, event_bus, clock
    ) -> None:
        """Fourth review audit, dispatcher. The delivery pass read the
        method's health (failing for over 30 minutes) in one transaction and
        reported the problem in a later one without checking it again; a
        test send that succeeded in between still got a fresh
        ``system.delivery_failed`` with no failure behind it. At d759416 one
        such alert is open; now the report re-checks inside its transaction."""
        from squirrelops_home_sensor.alerts.outbox import DeliveryOutbox

        slack = Endpoint(failing=True)
        dispatcher = make_dispatcher(db, event_bus, clock, [("slack", slack)])
        await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        clock.advance(31 * 60)
        stale = await DeliveryOutbox(db).health("slack")
        assert stale.failing_since is not None

        slack.failing = False
        assert await dispatcher.send_test_event("slack") == (True, None)
        await dispatcher._check_failing("slack", stale, clock())
        await settle()

        assert await delivery_alerts(db) == []

    async def test_overflow_drops_the_oldest_lowest_severity_and_keeps_critical(
        self, db, event_bus, clock
    ) -> None:
        down = Endpoint(failing=True)
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("webhook", down)], max_pending_per_method=3
        )
        critical = await raise_alert(db, event_bus, severity="critical", title="critical")
        clock.advance(1)
        low_old = await raise_alert(db, event_bus, severity="low", title="low old")
        clock.advance(1)
        high = await raise_alert(db, event_bus, severity="high", title="high")
        clock.advance(1)
        low_new = await raise_alert(db, event_bus, severity="low", title="low new")
        await dispatcher.drain_once()

        states = {r["alert_id"]: r["state"] for r in await deliveries(db) if r["method"] == "webhook"}
        assert states[low_old] == "dropped"
        assert {states[critical], states[high], states[low_new]} == {"pending"}
        (problem,) = await delivery_alerts(db)
        assert json.loads(problem["detail"])["dropped_24h"] == 1

    async def test_a_bus_without_transactional_publish_gets_the_report_after_commit(
        self, db, event_bus, clock
    ) -> None:
        """A bus that cannot publish inside a transaction still hears of a
        delivery problem: the event goes out once the alert row is committed."""
        published: list[tuple[str, dict]] = []

        class PlainBus:
            def subscribe(self, event_types, callback) -> None:
                return None

            async def publish(self, event_type, payload, source_id=None) -> int:
                cursor = await db.execute(
                    "SELECT 1 FROM home_alerts WHERE id = ?", (payload["id"],)
                )
                assert await cursor.fetchone() is not None, "published before commit"
                published.append((event_type, payload))
                return 0

        webhook = Endpoint()
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("webhook", webhook)], max_pending_per_method=1
        )
        await raise_alert(db, event_bus, title="dropped")
        await raise_alert(db, event_bus, title="kept")
        dispatcher._bus = PlainBus()
        await dispatcher._report_delivery_problem("webhook")

        assert [(t, p["alert_type"]) for t, p in published] in (
            [],  # already raised through the real bus when the row dropped
            [("alert.updated", "system.delivery_failed")],
        )
        await db.execute("DELETE FROM home_alerts WHERE alert_type = 'system.delivery_failed'")
        await db.commit()
        await dispatcher._report_delivery_problem("webhook")
        assert [(t, p["alert_type"]) for t, p in published][-1] == (
            "alert.new", "system.delivery_failed",
        )

    async def test_critical_rows_are_dropped_last(self, db, event_bus, clock) -> None:
        down = Endpoint(failing=True)
        make_dispatcher(db, event_bus, clock, [("webhook", down)], max_pending_per_method=2)
        ids = []
        for _ in range(3):
            ids.append(await raise_alert(db, event_bus, severity="critical", title="c"))
            clock.advance(1)

        states = {r["alert_id"]: r["state"] for r in await deliveries(db) if r["alert_id"] in ids}
        assert [states[i] for i in ids] == ["dropped", "pending", "pending"]

    async def test_thirty_minutes_of_failure_raises_once_and_recovery_resolves(
        self, db, event_bus, clock
    ) -> None:
        slack = Endpoint(failing=True)
        dispatcher = make_dispatcher(db, event_bus, clock, [("slack", slack)])
        await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        for _ in range(4):
            await recover(dispatcher, clock, 600)
        await recover(dispatcher, clock, 600)

        (problem,) = await delivery_alerts(db)
        assert problem["title"] == "Slack alert delivery failed"
        assert json.loads(problem["detail"])["failing_since"] is not None

        slack.failing = False
        await recover(dispatcher, clock)

        (problem,) = await delivery_alerts(db)
        assert json.loads(problem["detail"])["resolved_at"] is not None
        assert problem["actioned_at"] is not None


# ---------------------------------------------------------------------------
# Privacy, history, housekeeping
# ---------------------------------------------------------------------------


class TestPrivacyAndHousekeeping:
    async def test_no_url_or_exception_text_is_stored_or_logged(
        self, db, event_bus, clock, caplog
    ) -> None:
        dead = Endpoint(failing=True)
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", dead)])
        with caplog.at_level(logging.DEBUG):
            await raise_alert(db, event_bus)
            await dispatcher.drain_once()
            await recover(dispatcher, clock, 3600)

        stored = json.dumps(
            await rows(db, "SELECT * FROM alert_deliveries")
            + await rows(db, "SELECT * FROM alert_delivery_methods")
            + await rows(db, "SELECT detail, title FROM home_alerts")
        )
        assert "SECRET-TOKEN" not in stored
        assert "connection refused" not in stored
        assert "RuntimeError" in stored
        assert "SECRET-TOKEN" not in caplog.text

    async def test_history_clear_removes_delivery_rows(
        self, db, event_bus, clock, tmp_path
    ) -> None:
        """Clear history through the route's own function, not raw SQL."""
        from squirrelops_home_sensor.alerts.history import clear_alert_history

        down = Endpoint(failing=True)
        dispatcher = make_dispatcher(
            db, event_bus, clock, [("webhook", down), ("slack", Endpoint())]
        )
        await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        assert {row["state"] for row in await deliveries(db)} == {"pending", "delivered"}

        await clear_alert_history(db, backup_dir=tmp_path / "backups")

        assert await deliveries(db) == []

    async def test_history_clear_of_a_database_file_removes_delivery_rows(
        self, clock, tmp_path
    ) -> None:
        """The production path: a file database, cleared on its own connection."""
        from squirrelops_home_sensor.alerts.history import clear_alert_history

        db, event_bus = await _sensor_database(tmp_path)
        try:
            dispatcher = make_dispatcher(
                db, event_bus, clock,
                [("webhook", Endpoint(failing=True)), ("slack", Endpoint())],
            )
            await raise_alert(db, event_bus)
            await dispatcher.drain_once()
            assert len(await deliveries(db)) == 2

            await clear_alert_history(db, backup_dir=tmp_path / "backups")

            assert await deliveries(db) == []
        finally:
            await db.close()

    async def test_retention_purge_removes_delivery_rows_of_purged_alerts(
        self, db, event_bus, clock
    ) -> None:
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        dispatcher = make_dispatcher(
            db, event_bus, clock, [("webhook", Endpoint()), ("slack", Endpoint())]
        )
        old = await _raise_at(db, event_bus, "2026-01-02T10:00:00Z", "old")
        recent = await _raise_at(db, event_bus, _recent(), "recent")
        await dispatcher.drain_once()
        assert {row["alert_id"] for row in await deliveries(db)} == {old, recent}

        result = await AlertRetentionService(db=db, retention_days=30).purge()

        assert result.alerts_purged == 1
        assert {row["alert_id"] for row in await deliveries(db)} == {recent}

    async def test_retention_keeps_an_alert_until_its_notice_is_finished(
        self, db, event_bus, clock
    ) -> None:
        """Purging an alert with a notice still queued would cancel the notice
        without telling anyone. It goes on the first purge after the notice is
        delivered or reported."""
        from squirrelops_home_sensor.alerts.retention import AlertRetentionService

        webhook = Endpoint(failing=True)
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        old = await _raise_at(db, event_bus, "2026-01-02T10:00:00Z", "old")
        await dispatcher.drain_once()

        result = await AlertRetentionService(db=db, retention_days=30).purge()
        assert result.alerts_purged == 0
        assert [row["state"] for row in await deliveries(db)] == ["pending"]

        webhook.failing = False
        await recover(dispatcher, clock)
        assert [p["id"] for p in webhook.sent] == [old]
        result = await AlertRetentionService(db=db, retention_days=30).purge()
        assert result.alerts_purged == 1
        assert await deliveries(db) == []

    async def test_scheduled_retention_removes_delivery_rows_from_a_database_file(
        self, clock, tmp_path
    ) -> None:
        """The production path: the daily scheduler's own connection."""
        from squirrelops_home_sensor.alerts.retention import AlertRetentionScheduler

        db, event_bus = await _sensor_database(tmp_path)
        try:
            dispatcher = make_dispatcher(
                db, event_bus, clock, [("webhook", Endpoint()), ("slack", Endpoint())]
            )
            old = await _raise_at(db, event_bus, "2026-01-02T10:00:00Z", "old")
            recent = await _raise_at(db, event_bus, _recent(), "recent")
            await dispatcher.drain_once()
            assert len(await deliveries(db)) == 4

            scheduler = AlertRetentionScheduler(db=db, retention_days=30)
            await scheduler.start()
            await _until(lambda: _delivery_alert_ids(db), {recent})
            await scheduler.stop()

            assert old not in {row["alert_id"] for row in await deliveries(db)}
            assert {row["alert_id"] for row in await deliveries(db)} == {recent}
        finally:
            await db.close()

    async def test_finished_rows_older_than_seven_days_are_pruned(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        await raise_alert(db, event_bus)
        await dispatcher.drain_once()
        assert len(await deliveries(db)) == 1

        clock.advance(8 * 24 * 3600)
        await dispatcher.drain_once()

        assert await deliveries(db) == []

    async def test_event_for_a_cleared_alert_is_not_queued(self, db, event_bus, clock) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        await dispatcher._on_alert_event({
            "seq": 999, "event_type": "alert.new",
            "payload": _payload(12345, "high", "gone", "decoy.trip"),
        })
        assert await deliveries(db) == []


class TestDeliveryLoop:
    async def test_started_loop_delivers_a_new_alert_without_a_manual_drain(
        self, db, event_bus, clock
    ) -> None:
        webhook = Endpoint()
        dispatcher = make_dispatcher(db, event_bus, clock, [("webhook", webhook)])
        await dispatcher.start()
        try:
            # The delivery loop runs meanwhile: write as a producer does.
            async with event_bus.transaction(db) as events:
                cursor = await db.execute(
                    "INSERT INTO home_alerts (alert_type, severity, title, detail) "
                    "VALUES ('decoy.trip', 'high', 'Decoy tripped', '{}')"
                )
                await events.publish(
                    "alert.new",
                    _payload(cursor.lastrowid, "high", "Decoy tripped", "decoy.trip"),
                )
            for _ in range(200):
                if webhook.sent:
                    break
                await asyncio.sleep(0.01)
        finally:
            await dispatcher.stop()

        assert len(webhook.sent) == 1
