"""Delivery invariants of the durable alert outbox, checked by a model.

``outbox_model`` documents the invariants (I1 to I8) and the harness. The
scripted tests here reproduce each failure the 2.3.0 release reviews found,
step for step; each failed against 7f09bc9 for the reason in its docstring.
The randomized test then runs many seeded schedules of every operation the
outbox meets and checks the same invariants after every step.

Randomized runs: a default run checks fixed seeds plus a few fresh ones.
``OUTBOX_SCHEDULES=5000`` runs that many fresh seeds; ``OUTBOX_SEED=<n>``
replays one seed; ``OUTBOX_STEPS`` sets the steps per schedule;
``OUTBOX_DB_POINTS`` sets how often a database statement is a scheduling
point (default 0.15).
"""

from __future__ import annotations

import asyncio
import os
import random

import pytest

from tests.integration.outbox_model import (
    QUEUED_METHODS,
    World,
    run_schedule,
)


async def _world(
    tmp_path, *, methods=("webhook",), seed=1, db_point_rate=0.0, max_pending=500, **kwargs
) -> World:
    world = World(
        seed, db_point_rate=db_point_rate, tmp_path=tmp_path, max_pending=max_pending, **kwargs
    )
    await world.open()
    for method in QUEUED_METHODS:
        if method not in methods:
            world.configure(method, enabled=False)
    return world


async def _raise(world: World, severity: str = "high", title: str = "Decoy tripped") -> int:
    alert_id = await world.do(world.raise_alert(severity, title))
    await world.settle()
    return alert_id


async def _change(world: World, alert_id: int, **changes) -> None:
    await world.do(world.change(alert_id, **changes))
    await world.settle()


async def _drain(world: World) -> None:
    await world.do(world.dispatcher.drain_once(), "drain")
    await world.settle()


def _clean(world: World) -> None:
    assert world.oracle.violations == [], world.report()


# ---------------------------------------------------------------------------
# Review 2, finding 1 and table row 2: a stale severity check cancels a newer
# Critical event (I5, then I1).
# ---------------------------------------------------------------------------


async def test_a_raised_minimum_during_a_send_does_not_cancel_a_newer_critical_event(
    tmp_path,
) -> None:
    """On 7f09bc9 the worker judged row 2 by the Medium payload it rendered
    before the send and cancelled the row by id, which by then pointed at the
    Critical escalation: I5 (cancelled a deliverable event) and I1/I3 (the
    Critical event never reached the receiver and nobody was told)."""
    world = await _world(tmp_path)
    try:
        await _raise(world, "high", "first")
        second = await _raise(world, "medium", "second")
        drain = world.start(world.dispatcher.drain_once(), "drain")
        await world.run_until(lambda p: p.label == "send:webhook")
        world.configure("webhook", min_severity="high")
        world.start(world.change(second, severity="critical"), "escalate")
        await world.run_only(lambda p: not p.label.startswith("send:"))
        await world.settle()
        assert drain.done()
        await world.finish(keep_poison=False)
        _clean(world)
    finally:
        await world.close()


# ---------------------------------------------------------------------------
# Review 2, finding 2 and table row 3: a Slack digest after the destination
# changed (I4).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "change",
    [{"enabled": False}, {"version": 2}, {"identifiers": False}],
    ids=["disabled", "repointed", "identifiers-off"],
)
async def test_a_digest_uses_the_configuration_current_when_it_is_sent(
    tmp_path, change
) -> None:
    """On 7f09bc9 ``_takes`` read the configuration, then awaited the
    cancellation of a below-threshold row; the digest then went out through
    the handler captured before that wait: I4 (send started after the method
    was turned off, to a replaced destination, or with a stale identifier
    setting).

    The change is made at every point the drain waits, every database
    statement included, one schedule per point.
    """

    async def setup(world: World) -> None:
        await _raise(world, "low", "quiet")
        for index in range(6):
            await _raise(world, "high", f"burst {index}")
        world.configure("slack", min_severity="medium")

    tried = 0
    while True:
        world = await _world(
            tmp_path, methods=("slack",), digest_threshold=5, db_point_rate=1.0
        )
        try:
            await setup(world)
            drain = world.start(world.dispatcher.drain_once(), "drain")
            if not await _release_waits(world, drain, tried):
                break
            world.configure("slack", **change)
            await world.settle()
            await world.finish(keep_poison=False)
            _clean(world)
        finally:
            await world.close()
        tried += 1
    assert tried > 5


async def _release_waits(world: World, task, count: int) -> bool:
    """Release ``count`` waits of ``task``'s work; False if it finished first."""
    for _ in range(count + 1):
        await world.quiesce()
        if task.done() or not world.sched.parked:
            return False
        if _ == count:
            return True
        world.sched.release(min(world.sched.parked, key=lambda p: p.order))
    return True


# ---------------------------------------------------------------------------
# Review 2, finding 4 and table row 4: a failed first enqueue overtaken by an
# update, and a reactivated episode (I2, I1/I3).
# ---------------------------------------------------------------------------


async def test_an_update_that_overtakes_a_failed_first_enqueue_arrives_as_new(
    tmp_path,
) -> None:
    """On 7f09bc9 the escalation's row made the held ``alert.new`` look
    already queued, the watermark passed both, and the receiver got only
    ``alert.updated``: I2 (alert.updated before any alert.new)."""
    world = await _world(tmp_path)
    try:
        world.faults.enqueue_once = 1
        alert_id = await _raise(world, "medium", "1 connection")
        await _change(world, alert_id, severity="critical", title="Write activity")
        await _drain(world)
        await world.finish(keep_poison=False)
        _clean(world)
    finally:
        await world.close()


async def test_a_reactivated_alert_is_notified_again_after_its_first_notice_went_late(
    tmp_path,
) -> None:
    """On 7f09bc9 the first notice, delivered after the dismissal, restored the
    closed episode's summary, so the reactivation with the same title and
    severity was treated as a no-op: I1/I3 (episode 2 never notified)."""
    world = await _world(tmp_path)
    try:
        alert_id = await _raise(world, "high", "Decoy tripped")
        await world.do(world.dismiss(alert_id))
        await world.settle()
        await _drain(world)
        await _change(world, alert_id, reopen=True)
        await _drain(world)
        await world.finish(keep_poison=False)
        _clean(world)
    finally:
        await world.close()


# ---------------------------------------------------------------------------
# Review 2, finding 7: held events and the 24-hour limit (I6, I1).
# ---------------------------------------------------------------------------


async def test_a_held_event_replayed_after_a_long_outage_is_not_delivered_as_fresh(
    tmp_path,
) -> None:
    """On 7f09bc9 the first enqueue failure time lived in memory and the
    replay queued the event with a new enqueue time, so after a 25-hour
    outage it was delivered with no late marker: I6 (delivered 25 hours
    after it was raised)."""
    world = await _world(tmp_path)
    try:
        world.faults.enqueue_once = 1
        await _raise(world, "critical", "Write activity")
        world.clock.advance(25 * 3600)
        await world.restart()
        await world.settle()
        await _drain(world)
        await world.finish(keep_poison=False)
        _clean(world)
    finally:
        await world.close()


async def test_a_held_event_that_ages_out_while_running_is_reported(tmp_path) -> None:
    """On 7f09bc9 the held event was given up with a log line and no
    ``system.delivery_failed``: I1/I3 (never delivered, operator not told)."""
    world = await _world(tmp_path)
    try:
        alert_id = await world.do(world.raise_alert("critical", "Write activity"))
        world.faults.poisoned.add(alert_id)
        await world.settle()
        await _drain(world)
        world.clock.advance(24 * 3600 + 1)
        await _drain(world)
        await world.finish(keep_poison=True)
        _clean(world)
    finally:
        await world.close()


# ---------------------------------------------------------------------------
# Review 2, finding 8: retention manufactures a recovery (I7).
# ---------------------------------------------------------------------------


async def test_pruning_a_drop_does_not_resolve_its_delivery_problem(tmp_path) -> None:
    """On 7f09bc9 ``last_problem_at`` was read from rows that housekeeping
    prunes after seven days; once the dropped row was gone the problem
    resolved on the success from before the loss: I7."""
    world = await _world(tmp_path)
    try:
        await _raise(world, "high", "delivered")
        await _drain(world)
        world.clock.advance(60)
        await _raise(world, "high", "lost")
        lost_seq = max(world.oracle.by_seq)
        await world.do(world.delete_event(lost_seq))
        await _drain(world)
        world.clock.advance(8 * 24 * 3600)
        await _drain(world)
        await _drain(world)
        _clean(world)
    finally:
        await world.close()


# ---------------------------------------------------------------------------
# Review 2, finding 12: one held enqueue makes later enqueues more expensive
# (I8).
# ---------------------------------------------------------------------------


async def test_one_held_event_does_not_make_each_later_enqueue_scan_the_backlog(
    tmp_path,
) -> None:
    """On 7f09bc9 every enqueue re-read every alert event from the held
    watermark to the newest one, so N alerts behind one stuck event cost
    about N squared event reads: I8."""
    world = await _world(tmp_path)
    try:
        stuck = await world.do(world.raise_alert("high", "stuck"))
        world.faults.poisoned.add(stuck)
        await world.settle()
        count = 60
        before = world.event_rows_read
        for index in range(count):
            await _raise(world, "high", f"after {index}")
        reads = world.event_rows_read - before
        assert reads <= 4 * count + 40, f"{reads} event rows read for {count} enqueues"
        before = world.event_rows_read
        for _ in range(10):
            await _drain(world)
        reads = world.event_rows_read - before
        assert reads <= 4 * count + 40, f"{reads} event rows read by 10 delivery passes"
    finally:
        await world.close()


# ---------------------------------------------------------------------------
# Failures the randomized schedules found beyond the review
# ---------------------------------------------------------------------------


async def test_two_full_queues_do_not_feed_each_other_delivery_reports(tmp_path) -> None:
    """With two methods failing and both queues full, each drop refreshed
    that method's ``system.delivery_failed`` alert, the refresh was queued to
    the other full method, and it overflowed and dropped in turn: a loop
    without end (present on 7f09bc9). Delivery reports neither count toward
    the depth bound nor are dropped to make room."""
    world = await _world(
        tmp_path, methods=("webhook", "slack"), max_pending=2, digest_threshold=50
    )
    try:
        world.current_endpoint("webhook").mode = "refuse"
        world.current_endpoint("slack").mode = "refuse"
        for index in range(6):
            await world.do(world.raise_alert("high", f"burst {index}"))
        await asyncio.wait_for(world.settle(), 30)
        cursor = await world.db.execute("SELECT COUNT(*) FROM events")
        assert (await cursor.fetchone())[0] < 30
        await world.finish(keep_poison=False)
        _clean(world)
    finally:
        await world.close()


async def test_a_restart_between_an_expiry_and_its_report_still_reports(tmp_path) -> None:
    """The expiry committed, then the process stopped before the
    ``system.delivery_failed`` alert was raised: the operator was never told
    (present on 7f09bc9). The report is now owed in the same transaction as
    the expiry and made by the next pass."""
    world = await _world(tmp_path)
    try:
        world.current_endpoint("webhook").mode = "refuse"
        await _raise(world, "critical", "Write activity")
        await _drain(world)
        world.clock.advance(24 * 3600 + 1)
        world.start(world.dispatcher.drain_once(), "drain")
        await world.run_until(lambda p: p.label == "lock:_report_delivery_problem")
        await world.restart()
        await world.settle()
        await world.finish(keep_poison=False)
        _clean(world)
    finally:
        await world.close()


async def test_a_raised_minimum_still_delivers_an_alert_that_was_critical(tmp_path) -> None:
    """A Critical alert fell to Low while its first notice waited, and the
    method's minimum then rose to High. The row carried only the Low event
    and was cancelled, so the method never heard of the Critical alert
    (present on 7f09bc9). The row now goes back to the latest event the
    method still takes."""
    world = await _world(tmp_path)
    try:
        world.current_endpoint("webhook").mode = "refuse"
        alert_id = await _raise(world, "critical", "Write activity")
        await _drain(world)
        await _change(world, alert_id, severity="low", title="Decoy tripped")
        world.configure("webhook", min_severity="high")
        world.current_endpoint("webhook").mode = "ok"
        world.clock.advance(901)
        await _drain(world)
        await world.finish(keep_poison=False)
        _clean(world)
        sent = world.oracle.receipts[("webhook", world.oracle.alert_key(alert_id))]
        assert [(r.event_type, r.event.severity) for r in sent] == [("alert.new", "critical")]
    finally:
        await world.close()


async def test_retention_does_not_remove_an_alert_event_not_yet_read(tmp_path) -> None:
    """Retention deleted an alert event the outbox had not read yet (it was
    behind after a restart), and with it the alert, whose id a new alert then
    reused: the event was lost silently, or applied to the wrong alert.
    Retention now keeps alert events after the watermark and their alerts."""
    world = await _world(tmp_path)
    try:
        old = await world.do(world.raise_alert("high", "Decoy tripped"))
        # The outbox has not read it: its callback has not run.
        world.clock.advance(2 * 24 * 3600)
        await world.do(world.retention_purge())
        assert old in await world.alive()
        await world.settle()
        await _raise(world, "medium", "Port scan detected")
        await _drain(world)
        await world.finish(keep_poison=False)
        _clean(world)
    finally:
        await world.close()


async def test_an_event_read_before_clear_history_is_not_applied_to_a_reused_id(
    tmp_path,
) -> None:
    """The outbox reads a batch of events, then applies them one at a time.
    Clear History ran between two applies, a new alert took the cleared
    alert's id, and the rest of the batch was applied to the new alert with
    the old alert's raised time (found by a 250-step schedule). An event is
    applied only if it is still in the log. Since V26 the new alert also has
    a new id; the interleaving is kept."""
    world = await _world(tmp_path)
    try:
        old = await world.do(world.raise_alert("high", "Decoy tripped"))
        await world.do(world.change(old, title="Port scan detected"))
        world.start(world.dispatcher.drain_once(), "drain")
        await world.run_until(lambda p: p.label == "lock:_apply_logged")
        world.sched.release(min(world.sched.parked, key=lambda p: p.order))
        await world.run_until(lambda p: p.label == "lock:_apply_logged")
        world.clock.advance(5 * 24 * 3600)
        await world.do(world.clear_history())
        await world.do(world.retention_purge())
        new = await world.do(world.raise_alert("critical", "Write activity"))
        assert new != old, "alert ids are never reused (V26)"
        await world.settle()
        await _drain(world)
        await world.finish(keep_poison=False)
        _clean(world)
        sent = world.oracle.receipts.get(("webhook", world.oracle.alert_key(new)), [])
        assert [(r.event_type, r.event.title) for r in sent] == [("alert.new", "Write activity")]
    finally:
        await world.close()



# ---------------------------------------------------------------------------
# Review 3 (93de279), finding 1: the production dismissal path (I1/I3, I2).
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("close", ["dismiss", "action", "incident"])
async def test_a_reconfirmation_after_the_operator_closes_an_alert_is_new(
    tmp_path, close
) -> None:
    """On 93de279 ``PUT /alerts/{id}/read`` (the app's Dismiss),
    ``PUT /alerts/{id}/action`` and ``PUT /incidents/{id}/read`` committed
    ``read_at`` or ``actioned_at`` with no event, so the outbox kept the first
    episode open. The recorder's reconfirmation, same title and severity, was
    then judged unchanged and never queued: I1/I3 (episode 2 never notified).
    The harness had modelled a dismissal as an ``alert.updated`` it
    published itself, so it could not see this; it now dismisses through the
    routes, and its oracle closes the episode on the operation, not on an
    event."""
    world = await _world(tmp_path)
    try:
        alert_id = await _raise(world, "critical", "Credential used")
        await _drain(world)
        if close == "dismiss":
            await world.do(world.dismiss(alert_id))
        elif close == "action":
            await world.do(world.action(alert_id))
        else:
            other = await _raise(world, "low", "Port scan detected")
            incident = await world.do(world.group_incident([alert_id, other]))
            await world.do(world.read_incident(incident))
        await world.settle()
        await _change(world, alert_id, reopen=True)
        await _drain(world)
        await world.finish(keep_poison=False)
        _clean(world)
        sent = world.oracle.receipts[("webhook", world.oracle.alert_key(alert_id))]
        assert [(r.event_type, r.event.episode) for r in sent] == [
            ("alert.new", 1), ("alert.new", 2)
        ]
    finally:
        await world.close()


# ---------------------------------------------------------------------------
# Review 3, finding 4: a send in flight across Clear History (I5, I1).
# ---------------------------------------------------------------------------


async def test_a_send_from_before_clear_history_leaves_a_new_alert_with_its_id_alone(
    tmp_path,
) -> None:
    """On 93de279 the old send's failure went to ``release``, which found the
    new alert's pending row by alert id and method (Clear History had deleted
    the claimed row, and SQLite reused both the alert id and the delivery id),
    copied the old row's age onto it and deleted its severity history. A
    minute later the fresh Critical alert expired undelivered: I5 (expired
    before any owed event of it was 24 hours old). Since V26 neither id is
    reused; the interleaving is kept."""
    world = await _world(tmp_path)
    try:
        old = await _raise(world, "critical", "Write activity")
        world.clock.advance(24 * 3600 - 60)
        world.current_endpoint("webhook").fail_next = 1
        world.start(world.dispatcher.drain_once(), "drain")
        await world.run_until(lambda p: p.label == "send:webhook")
        await world.do(world.clear_history())
        new = await world.do(world.raise_alert("critical", "Credential used"))
        assert new != old, "alert ids are never reused (V26)"
        # The new alert is queued while the old send is still on the wire.
        await world.run_only(lambda p: not p.label.startswith("send:"))
        cursor = await world.db.execute(
            "SELECT id FROM alert_deliveries WHERE alert_id = ? AND state = 'pending'", (new,)
        )
        assert await cursor.fetchone() is not None
        await world.settle()  # The old send fails.
        world.clock.advance(61)
        await _drain(world)
        await world.finish(keep_poison=False)
        _clean(world)
        sent = world.oracle.receipts.get(("webhook", world.oracle.alert_key(new)), [])
        assert [(r.event_type, r.event.title) for r in sent] == [("alert.new", "Credential used")]
    finally:
        await world.close()


# ---------------------------------------------------------------------------
# Review 3, finding 10: held successors of one alert (I8).
# ---------------------------------------------------------------------------


async def test_held_successors_of_one_alert_cost_the_same_each_pass(tmp_path) -> None:
    """On 93de279 every delivery pass loaded every held event, then skipped
    those queued behind the alert's first one, so with one stuck event and
    32 updates the passes read about 560 held rows; and the successors, each
    due at once, kept the next wake at one second while the first event
    backed off: I8."""
    world = await _world(tmp_path)
    try:
        stuck = await world.do(world.raise_alert("high", "stuck"))
        world.faults.poisoned.add(stuck)
        await world.settle()
        await _drain(world)
        before = world.held_rows_read
        passes = 32
        for index in range(passes):
            await _change(world, stuck, title=f"update {index}")
            await _drain(world)
        reads = world.held_rows_read - before
        assert reads <= 4 * passes, f"{reads} held rows read by {passes} passes"
        cursor = await world.db.execute("SELECT COUNT(*) FROM alert_delivery_held")
        assert (await cursor.fetchone())[0] == passes + 1
        world.sched.free = True
        wake = await world.dispatcher._seconds_until_next_due()
        assert wake > 1.0, "the wake follows the stuck event's backoff"
    finally:
        await world.close()


async def test_the_poison_fault_goes_with_its_alert_not_its_id(tmp_path) -> None:
    """Harness fault model. The poison fault (an alert that can never be
    queued) was keyed by alert id, so after Clear History it fell on
    whatever reused the id, the outbox's own delivery reports included, and
    each report's give-up raised another a day later: a 300-step schedule
    (``OUTBOX_SEED=1605523355 OUTBOX_STEPS=300``) never quiesced. A new alert
    that reuses a poisoned alert's id is queued and delivered. Since V26 ids
    are not reused; the test keeps the sequence."""
    world = await _world(tmp_path)
    try:
        old = await world.do(world.raise_alert("high", "Decoy tripped"))
        world.faults.poisoned.add(old)
        await world.settle()
        await world.do(world.clear_history())
        new = await _raise(world, "critical", "Write activity")
        assert new != old, "alert ids are never reused (V26)"
        await _drain(world)
        sent = world.oracle.receipts.get(("webhook", world.oracle.alert_key(new)), [])
        assert [(r.event_type, r.event.title) for r in sent] == [("alert.new", "Write activity")]
        await world.finish(keep_poison=True)
        _clean(world)
    finally:
        await world.close()


# ---------------------------------------------------------------------------
# Randomized schedules
# ---------------------------------------------------------------------------

# Seeds 1 to 40, plus seeds that once found a failure (kept as regressions;
# a later harness change can alter the schedule a seed produces).
_FIXED_SEEDS = list(range(1, 41)) + [
    690661338, 1438899060, 1796558822, 1473031855, 1431974642, 1405835854,
    1854196698, 542814684, 1419706214, 695467578,
    # Review 3: a dismissal through the API that announced nothing (I2, I6).
    2061905973, 56566922,
    # The oracle judged a resolution against an expiry after it (I7).
    1281128371, 292356306,
    # Writers on the shared connection: a producer parked mid-transaction
    # across a clock step; the oracle took the event's raised time from its
    # commit, not from when it was written (I5). Found with OUTBOX_STEPS=250
    # (the first two) and 300 with OUTBOX_DB_POINTS=0.5 (the rest).
    223510578, 1920602809, 1362143233, 1271577551, 1479789695,
    # The oracle matched a receipt to the newest of two identical payloads
    # (I5), and counted a drop stamped the instant of a resolution as before
    # it (I7). Found with OUTBOX_STEPS=250.
    1546229907, 2106569428,
]


def _seeds() -> list[int]:
    if os.environ.get("OUTBOX_SEED"):
        return [int(os.environ["OUTBOX_SEED"])]
    extra = int(os.environ.get("OUTBOX_SCHEDULES", "0"))
    fresh = random.SystemRandom()
    if extra:
        return [fresh.randrange(1, 2**31) for _ in range(extra)]
    return _FIXED_SEEDS + [fresh.randrange(1, 2**31) for _ in range(10)]


@pytest.mark.parametrize("seed", _seeds())
async def test_random_schedules_keep_every_invariant(tmp_path, seed: int) -> None:
    steps = int(os.environ.get("OUTBOX_STEPS", "120"))
    rate = float(os.environ.get("OUTBOX_DB_POINTS", "0.15"))
    result = await run_schedule(seed, steps, tmp_path, db_point_rate=rate)
    assert result.violations == [], (
        f"OUTBOX_SEED={seed} reproduces this schedule\n{result.report}"
    )
