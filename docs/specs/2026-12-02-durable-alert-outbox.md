# Spec: Durable alert outbox

Status: built for 2.3.0 (schema V20, delivery state machine V23). Drafted 2026-12-02; owner
decisions recorded 2026-12-05 under "As built" at the end. Control surface. Where the design text
below and "As built" differ, "As built" is what shipped, and within "As built" the "Delivery
invariants and state machine" section supersedes the earlier release review fixes it names.

## Problem

Alert delivery to Slack, the Automation Webhook, Home Assistant Events, and the push relay is
fire-once. When a delivery fails, that event is never sent again, and every alert raised while the
method is paused is dropped for that method. A Critical alert can therefore be lost to an ordinary
outage, and anyone who can make the endpoint fail at the right moment can hide one.

## What exists today

Checked against `main` at c8896c0, `alerts/dispatcher.py`.

- `AlertDispatcher.dispatch` loops over methods. On a handler exception it sets
  `_DeliveryFailureState.retry_after` to `now + min(30 * 2^(failures-1), 900)` seconds and moves
  on. While `now < retry_after` the method is skipped for every alert. Nothing is queued.
- Failure state is in memory. A sensor restart forgets both the failures and the undelivered
  alerts.
- `record_delivered_summary` runs at the top of `dispatch`, before any handler. The
  `alert.updated` path compares against that summary and rate limits to one re-notification per
  five minutes, so an alert whose first delivery failed is still treated as already delivered.
- `docs/ALERT_WEBHOOK.md` documents this honestly: best effort, no retry, alerts during the pause
  are not sent.
- The events table is already a durable, ordered log (`events.seq`), and `EventLog.replay` reads
  it from a sequence number.

## Goal

Every alert that passes a method's minimum severity is delivered to that method at least once, or
the operator is told that it was not. Delivery state survives a restart and is visible in the app.

Non-goals: exactly-once delivery, delivery ordering across methods, or retrying to a different
host. Redirect handling is issue #114; this spec assumed redirects were not followed, which was not
true of the first 2.3.0 candidate. See "Release review fixes" under "As built".

## Design

### Queue

New table, schema V20 (as drafted; see "As built" for the shipped columns):

```sql
CREATE TABLE alert_deliveries (
    id              INTEGER PRIMARY KEY,
    alert_id        INTEGER NOT NULL REFERENCES home_alerts(id) ON DELETE CASCADE,
    method          TEXT NOT NULL,
    event_type      TEXT NOT NULL CHECK(event_type IN ('alert.new','alert.updated')),
    state           TEXT NOT NULL CHECK(state IN ('pending','delivered','expired','dropped')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT NOT NULL,
    last_error      TEXT,              -- exception class name only
    enqueued_at     TEXT NOT NULL,
    delivered_at    TEXT
);
CREATE INDEX idx_deliveries_due ON alert_deliveries(method, state, next_attempt_at);
CREATE UNIQUE INDEX idx_deliveries_open
    ON alert_deliveries(alert_id, method) WHERE state = 'pending';
```

The row stores no payload, URL, or secret. The event is rendered from the current `home_alerts`
row at send time, using the existing `format_response_event` and `format_slack_payload`. That
keeps secrets out of the queue and makes coalescing free: one pending row per alert and method
always sends the alert's latest state.

### Enqueue

`dispatch` stops calling handlers. For each method that accepts the severity it upserts the
pending row: insert if none, otherwise leave it (the pending send will carry the newer state). If
the pending row's `event_type` is `alert.new`, it stays `alert.new` so a receiver never sees an
update for an alert it was never told about.

Crash safety comes from the event log, not from a transaction spanning modules. The dispatcher
persists the last `events.seq` it has enqueued. On startup it replays `alert.new` and
`alert.updated` events after that watermark and enqueues them before accepting live events.

### Send

One worker task per method drains its due rows oldest first. Success marks the row `delivered`,
records the delivered summary for that method, and resets the method's backoff. Failure increments
`attempts`, stores the exception class name, and applies the existing backoff (30 s doubling to
900 s) to the method, not the row, so one dead endpoint is probed once per interval instead of
once per queued alert.

`record_delivered_summary` moves from the top of `dispatch` to the success path and becomes per
method. The five-minute `alert.updated` rate limit is then measured from the last successful
delivery.

### Bounds

- **Age.** A pending row older than 24 hours becomes `expired`. A block action triggered a day
  late does more harm than good.
- **Depth.** At most 500 pending rows per method. On overflow the oldest rows of the lowest
  severity become `dropped`. Critical rows are dropped last.
- **Late delivery is labelled.** The response event gains an optional `delivery` object,
  `{"attempt": 3, "delayed_seconds": 1840}`, present only when the first attempt failed. This is
  additive under `squirrelops.alert/1`. `sent_at` and the signature timestamp stay the real send
  time, so receivers that reject old signatures keep working, and automations can refuse to block
  on a stale event.
- **Slack after an outage.** If more than five rows are due for Slack when it recovers, send one
  digest message that lists them, then mark them delivered. The webhook and Home Assistant
  methods always send each event, because automations need each one.

### Visibility

- `GET /status` gains `alert_delivery`: per method, `pending`, `failing_since`,
  `last_delivered_at`, `expired_24h`, `dropped_24h`.
- `GET /alerts/{id}` gains per-method delivery state.
- The app shows a banner when a method has been failing for more than ten minutes ("Slack
  delivery failing since 02:10, 3 alerts queued") and a per-alert delivery line in Alert Detail.
- When a method fails continuously for 30 minutes, or any row expires or is dropped, the sensor
  raises `system.delivery_failed` (Medium, one open alert per method through `issue_key`). It is
  delivered through the app's WebSocket and through the other methods. It is never enqueued for
  the method it is about.

### Housekeeping

`alerts/retention.py` and the history clear in `alerts/history.py` delete delivery rows with their
alerts (the foreign key cascades; both paths must be checked for `PRAGMA foreign_keys`). Delivered
rows older than seven days are pruned. The `log` method stays synchronous and is not queued.

## Tests

Fail first, then pass.

- Handler fails twice, then succeeds: the alert is delivered once, on the third attempt, with
  `delivery.attempt == 3`.
- Alert raised while the method is in backoff is delivered after recovery. This is the regression
  test for the current drop; it must be seen failing on `main` first.
- Restart with pending rows: they are sent after startup. Restart between event publish and
  enqueue: the watermark replay enqueues the alert.
- `alert.new` pending, then two updates: one send, typed `alert.new`, carrying the latest title
  and severity.
- First delivery fails: the later `alert.updated` is not suppressed by the delivered-summary
  check.
- Age and depth bounds; Critical survives overflow; `system.delivery_failed` raised once and not
  queued for the failing method.
- No row, log line, or API field contains an endpoint URL or exception message text.

## Docs

`docs/ALERT_WEBHOOK.md` delivery section and the user guide's redelivery paragraph both change
from "not retried" to the bounded retry above, and gain the `delivery` field and the 24-hour
limit.

## Open questions

1. Is 24 hours the right age bound for every method, or should it be per method in Settings?
   Decided: fixed at 24 hours for every method, with no per-method setting for now.
2. Should a receiver be able to opt out of late events entirely (a per-method "drop if older than"
   setting), given that the `delivery` field already lets it decide? Decided: no opt-out for now;
   the `delivery` field is how a receiver decides.
3. Should the app-raised Sensor Disconnected Slack message use the same digest rule when the
   sensor comes back with a backlog? Decided: no; the app's own Sensor Disconnected Slack message
   is unchanged.

## As built for 2.3.0

Owner decisions of 2026-12-05 are final.

- **Schema.** V20 adds `alert_deliveries`, `alert_delivery_methods` (per-method failures,
  backoff, failing-since, last delivery, so a restart forgets neither), and
  `alert_delivery_watermark` (the last enqueued `events.seq`). `alert_deliveries` also has
  `event_seq`, a `cancelled` state for a method that was turned off, `last_attempt_at`,
  `finished_at`, and the `notified_severity` and `notified_title` baseline for the
  `alert.updated` rate limit. The tripwire self-test is V21.
- **Rendered from the event log, not the alert row.** A delivery row points at the alert's
  latest `events.seq`, and the send renders that event. The log carries every field the
  producer published (decoy name, campaign stage, summary), which the `home_alerts` row does
  not. A pending row is moved to the newer event when the alert changes, so one pending row per
  alert and method still sends the latest state. The row still stores no payload, URL, or
  secret.
- **The `delivery` field** appears when the first attempt failed and also on any send 60
  seconds or more after the row was queued, for example an update held by the five-minute
  limit.
- **Slack digests any burst** of more than five due rows, not only a backlog after an outage.
  The webhook and Home Assistant methods always send each event.
- **Age limit** is fixed at 24 hours for every method, with no per-method setting and no
  receiver opt-out for now.
- **Sensor Disconnected.** The app's own Sensor Disconnected Slack message is unchanged.
- **Test events** from the tripwire self-test bypass the queue: one send straight to the method
  under the envelope event `alert.test`, never retried or digested. A success clears the
  method's backoff; a failure changes nothing.
- **Regression evidence.** The backoff-drop scenario was run against the pre-outbox dispatcher
  from `main` (c8896c0): with the method in backoff, an alert raised five seconds after the
  first failure was never attempted, and after recovery neither alert was ever delivered.
  `test_alert_raised_during_backoff_is_delivered_after_recovery` covers it on the outbox.
- **Housekeeping.** Delivery rows are removed with their alerts by the foreign key cascade. Tests
  drive `clear_alert_history` and `AlertRetentionService` (and the daily scheduler on a database
  file) on coordinated connections, which turn on `PRAGMA foreign_keys`. (Since the write
  coordinator, both run on the sensor's shared connection; see "Shared-connection
  transactions".)

### Release review fixes (2026-12-05)

An external review of the 2.3.0 candidate (b1a084b) found these, each reproduced by a test that
failed first.

- **A send acknowledges only what it rendered.** (Superseded: a send now claims its row, so a
  newer event queues beside it. See "Delivery invariants and state machine".) The worker renders the row's event, and an
  enqueue during the send can move the row to a newer event, cancel it as a no-op update, or end
  the alert's episode. `DeliveryOutbox.acknowledge` marks the row delivered as of the event that
  was sent and returns the newer event if the row had moved. The dispatcher queues that one as
  `alert.updated` under the ordinary update rules (summary differs from what was just sent; update
  cooldown). A dismissal during a send clears that delivery's notified summary, so a later
  reactivation is still fresh news. `forget_notified` only touches deliveries of events before the
  closing event.
- **Configuration is read before every send.** (Tightened: read with nothing awaited between
  the read and the send, digests included.) A drain reads the method again after rendering and
  before each row. A method turned off has its queue cancelled; a new handler (URL, identifier
  setting) is used from the next row; rows below a raised minimum severity are cancelled. The
  digest decision uses the current configuration too.
- **The watermark is contiguous.** (Superseded: the watermark is now the cursor of one consumer
  that reads alert events from the log in order; an event that cannot be queued is persisted as
  held.) It now means every alert event at or below it is queued. It
  advances only over contiguous queued events, so an event whose enqueue failed, or one whose
  callback a later event overtook, holds it back and is replayed after a restart. Each delivery
  pass retries held events; a failure is logged as an error with its type only. Enqueue is
  idempotent per method (`queued_through`): an event at or below what the method already has for
  the alert is skipped, so a replay never resends and a late, older event never overwrites newer
  state. A held event is given up, with an error log, after the 24-hour delivery age.
- **Redirects are refused (#114).** Webhook, Slack, and APNs posts use `allow_redirects=False`;
  any 3xx raises `RedirectRefusedError`, a delivery failure under the method's backoff. Home
  Assistant already used `follow_redirects=False`. The app's Sensor Disconnected Slack message
  refuses redirects in its URLSession delegate.
- **Push needs its relay.** `alert_methods.push.enabled` is what the app's macOS Notifications
  toggle writes, and those banners come from the app. The sensor registers `apns` only with an
  http(s) relay URL and a device token. Without them push is not queued or listed in
  `alert_delivery`, a self-test that names it returns `MethodNotConfigured`, and the handler, if
  ever called without them, raises `DeliveryNotConfiguredError` instead of returning.
- **Drop and expiry alerts resolve.** (The evidence now lives in `alert_delivery_methods`, not in
  rows that housekeeping prunes.) A `system.delivery_failed` raised for a failing method still
  resolves on its first success. One raised for drops or expiries while the method was otherwise
  working (queue overflow, `EventMissing`) resolves once the method is not failing, has delivered
  since the last drop or expiry, and an hour (`PROBLEM_QUIET_AFTER`) has passed with none. The
  hour keeps the alert visible in the app; requiring a delivery after the drop means it never
  closes on a method that has not shown it works.
- **Backoff exponent is capped.** The exponent is capped at 64 before the 900-second cap, so a
  failure count past 1,024 still stores its retry time.

### Delivery invariants and state machine (second release review, 2026-12-05)

The second review of the 2.3.0 candidate (7f09bc9) found more races in the outbox, each in an
interleaving the earlier fixes had not considered. Rather than patch them one at a time, the
delivery guarantees were written down as invariants, a randomized interleaving harness was
built to check them against an oracle, and the state transitions were restructured until the
harness found nothing.

**Invariants.** Per alert and per delivery method; the receiver of a method is every endpoint
it has pointed at.

- **I1 At least once or reported.** Every alert event at or above the method's minimum
  severity, as of when the method is evaluated for that event, is delivered, or the operator is
  told through `system.delivery_failed` (expiry, drop, or a held event that cannot be queued).
  Nothing disappears silently, across restarts and retention pruning included. An event counts
  as delivered when the receiver later gets a state of the alert at least as new, or when the
  receiver's last state of the alert in that episode already equals the alert's latest state.
  An alert the operator deleted (Clear History, retention) owes nothing.
- **I2 New before updated.** A receiver never gets `alert.updated` for an alert episode it has
  not got `alert.new` for. If an update arrives when the episode's `alert.new` was never
  delivered (failed enqueue, cancelled, dropped, expired), what is sent is an `alert.new`
  carrying the latest state. A reactivated (dismissed or resolved, then reopened) alert is a new
  episode and is notified again, as `alert.new`.
- **I3 Eventual latest state.** Once deliveries succeed and no new events arrive, the last thing
  the receiver got for an episode reflects the latest title and severity the method takes,
  subject to the five-minute update cooldown.
- **I4 No stale destination.** After a configuration change is committed (method disabled, URL
  changed, identifier setting changed, minimum severity raised), no further send uses the old
  configuration, except a request already on the wire. Slack digests included. The
  configuration is read immediately before each network call with nothing awaited in between.
- **I5 No stale cancellation.** Nothing is cancelled, acknowledged, or expired on the strength
  of a state older than the row's current event. Every row transition is a compare-and-set on
  the row id and the event sequence it applies to.
- **I6 Honest timing.** The `delivery` lateness field and the 24-hour age limit are measured
  from when the event was first raised (`events.created_at`, persisted), so a restart never
  makes an old event look fresh; lateness is computed when the send starts. An event that ages
  out while held raises `system.delivery_failed`.
- **I7 Honest recovery.** A delivery problem alert resolves only on evidence after the problem:
  a successful send after the last drop or expiry, stored per method in
  `alert_delivery_methods`, which retention pruning cannot erase.
- **I8 Bounded work.** One stuck event does not make each later enqueue scan or copy everything
  since the watermark. Each event is read from the log once; held events are retried on a
  timer, not per new event.

**State machine.** A row in `alert_deliveries` is `pending`, `sending` (claimed by a send in
flight), or finished (`delivered`, `expired`, `dropped`, `cancelled`). At most one row per
alert and method is `pending` and at most one is `sending`. Every transition names the row id
and the event sequence it expects.

- *Enqueue.* One consumer reads alert events from the log in order; the watermark is its
  cursor, advanced in the same transaction as each event's effect. Applying an event advances
  the alert's episode (`alert_delivery_episodes`) and, for each method that takes it, inserts a
  pending row or folds the event into the existing one. An event whose apply fails is held
  (`alert_delivery_held`, with when it was raised) past the watermark, and later events of the
  same alert are held behind it, so an alert's events always apply in order. A held event is
  retried on the next pass, then with backoff, and at once by a new process; 24 hours after it
  was raised it is given up as an expired row for each method that takes it, and reported. An
  event bus callback only wakes the consumer, so a callback that runs late, early, or never
  changes nothing.
- *Claim.* A due pending row is claimed for one send. The event type is decided then, from
  what the method was last told (`alert_delivery_notified`): the first notice of an episode is
  `alert.new`; an update equal to what the receiver holds is cancelled; an update inside the
  cooldown waits. A row whose latest event is below a raised minimum goes back to the latest
  event the method still takes (`alert_delivery_levels` records the latest event per severity);
  with none, it is cancelled.
- *Send.* The configuration and the clock are read, then the send starts, with nothing awaited
  in between. A success acknowledges exactly the claimed event and records it as what the
  method was told. A failure returns the row to `pending`, merged with any newer pending row
  (keeping the older raised time), marks what the method was told as uncertain (the request may
  have arrived, so an update back to it is sent rather than skipped), and backs off the method.
  A claim stranded by a crash or by a failure to record an outcome is released on the next
  pass.
- *Problems.* A drop or expiry records `last_problem_at`, clears `delivered_since_problem`, and
  sets `report_due` in the same transaction. The `system.delivery_failed` alert, the event
  announcing it, and clearing `report_due` are one transaction, so a restart between the two
  still reports it on the next pass. Resolution checks the stored evidence and resolves in the
  same transaction.

**Schema V23.** Rebuilds `alert_deliveries` with the `sending` state, `episode`, and
`raised_at`, moving `notified_severity` and `notified_title` to `alert_delivery_notified`; adds
`alert_delivery_notified`, `alert_delivery_episodes`, `alert_delivery_held`, and
`alert_delivery_levels`; and adds `last_problem_at`, `delivered_since_problem`, and
`report_due` to `alert_delivery_methods`. Existing rows and state are carried over.

**Other changes the harness forced.**

- Rows of `system.delivery_failed` alerts neither count toward a method's 500-row bound nor are
  dropped for it. With two methods failing and both queues full, each drop's report overflowed
  the other queue, whose drop's report overflowed the first: a loop without end. They are
  bounded already, one open alert per other method.
- Retention keeps an alert while a notice is still owed for it (queued, being sent, held, or in
  an alert event the outbox has not read yet) and keeps those events. Deleting one cancelled the
  notice silently, and the newest alert's id could be reused by a new alert before the outbox
  read the old event. An event is applied only if it is still in the log, so one read before a
  Clear History is never applied to a new alert that took the cleared alert's id.
- `EventLog` and `AlertRetentionService` take an optional clock, so tests can stamp events and
  judge age with the clock the dispatcher uses. Production is unchanged.

**Harness.** `sensor/tests/integration/outbox_model.py` runs the real dispatcher, database,
and event bus under a cooperative scheduler that parks work before every lock region, every
send and response, every bus callback, and a random share of database statements, and releases
one piece at a time. It interleaves raising, updating, escalating, resolving, and reactivating
alerts; dismissing and actioning them and reading incidents through the production API routes; Clear History; retention; pruning finished rows; transient and persistent
enqueue failures and transient write failures; endpoints that succeed, refuse, redirect, or lose
the response after the receiver has the request; every configuration change; delivery passes;
self-test sends; restarts (every task stops and uncommitted writes are rolled back); and clock
steps from a second to 25 hours. An oracle that never reads the dispatcher's own decisions as
truth checks I2, I4, and I6 at each send, I5 and I7 at each step, and I1 and I3 at quiescence
after healing every endpoint. `test_alert_outbox_invariants.py` replays each review finding as
a scripted schedule (each failed on 7f09bc9 for the stated reason) and runs fixed and fresh
random schedules; `OUTBOX_SCHEDULES`, `OUTBOX_SEED`, `OUTBOX_STEPS`, and `OUTBOX_DB_POINTS` run
longer or replay one.

### Third release review fixes (2026-12-05)

The third review of the 2.3.0 candidate (93de279) found these, each reproduced by a test that
failed first for the stated reason.

- **The operator's dismissal ends the episode.** `PUT /alerts/{id}/read` (the app's Dismiss
  and Dismiss All), `PUT /alerts/{id}/action`, and `PUT /incidents/{id}/read` committed
  `read_at` or `actioned_at` with no event, so the outbox kept the episode open and a
  reconfirmation with the same title and severity was judged unchanged and never sent. Each
  route now writes in `EventBus.transaction`, as the recorders do, and publishes
  `alert.updated` for every alert it changed, with the alert as `GET /alerts` lists it (an
  incident's latest alert carries its `alert_count`). A route that changes nothing writes
  nothing and opens no transaction. The harness had modelled a dismissal as an event it
  published itself; it now calls the routes, and its oracle closes an episode on the
  operation, not on an event, so a route that tells the outbox nothing fails I1/I3 or I2.
- **A send's outcome checks its claim.** Clear History can delete a claimed row mid-send,
  and SQLite then reused the alert id and the row id (since V26 it does not; the check
  stays). `release` copied the old age onto the
  new alert's pending row and deleted its severity history, and the fresh Critical expired.
  Every outcome now first checks the claim is still there as claimed (row id, event
  sequence, alert, method, episode, `sending`); if not, it changes no row and marks nothing
  uncertain.
- **V23 takes any `detail` text.** The episode backfill read `json_extract(detail)` without
  `json_valid`, and an unread alert with plain-text detail stopped the migration.
- **V23 keeps what an open V22 row folded.** A V22 row folded every event of its alert after
  the method's previous row, whenever those events were raised: a V22 restart replay queues
  events raised before it, so a Critical `alert.new` and a Low update replayed together
  become one row pointing at the Low event. The row's events are every event of the alert
  still in the log after the previous row still in the table, or every one if there is
  none. One exception: an `alert.updated` row with no earlier row left may follow a
  delivered row V22 housekeeping pruned (seven days after it finished; a pending row was
  queued within a day of V22's last pass), so its events raised more than six days before it
  was queued are not its own. The latest of each severity goes to `alert_delivery_levels`,
  so the replayed Critical is still owed at High; and `raised_at` is when the first was
  raised, never later than `enqueued_at`, so an expired event is not sent as fresh. The
  upgrade tests produce the V22 rows with the released V22 dispatcher
  (`sensor/tests/legacy/v22_delivery/`).
- **V23 carries every V22 loss.** Method problem state now comes from expired and dropped
  rows and from an open `system.delivery_failed` alert (problem open, no success since),
  inserting a method row where none existed. A loss with no success after it and no open
  alert is reported on the first pass.
- **Held successors cost nothing per pass.** A pass reads only each alert's first held event;
  the ones behind it are read one at a time once it is released. The wake is computed from
  those first events, so a stuck event's backoff is no longer cut to one second by its
  successors.
- **Two harness corrections** found by longer random batches after these fixes. The poison
  fault (an alert that can never be queued) now goes with its alert when Clear History or
  retention deletes it; keyed by id, it fell on the outbox's own delivery reports that reused
  the id, and the run never quiesced. The I7 oracle judges each resolution against the
  successes and problems up to the moment it was published; it had counted an expiry that
  came after the resolution.

### Shared-connection transactions (2026-12-05)

Findings 2, 3, and 9 of the third review were not outbox bugs but one property of the whole
sensor: every writer shared one SQLite connection, and SQLite's transaction belongs to the
connection. An API route's commit could persist half of a recorder's write (a Critical row with
no event) or an acknowledgment without its receiver summary; an empty `EventBus.transaction`
committed another writer's pending update and a failing one rolled it back; a recorder that read
an alert before Clear History updated a new alert that took the id; and the name-poisoning
recorder's own connection took the bus lock and SQLite's write lock in the opposite order to a
shared-connection writer. Each is reproduced in `test_shared_connection_writes.py`, failing on
353934b for the stated reason.

- **One write coordinator** (`db/coordinator.py`) owns every write transaction of the shared
  connection: an asyncio lock, `BEGIN IMMEDIATE`, commit on success, rollback on any exception
  or cancellation, both run to completion. A nested `transaction()` joins as a savepoint. The
  connection refuses `commit()`, `rollback()`, raw transaction control, and any write from code
  that does not hold the transaction (`PRAGMA query_only` for everyone else).
- **The bus has no lock of its own.** `EventBus.transaction` is a coordinator transaction whose
  events are written in it and announced after it commits; `serialized()`,
  `publish_serialized`, `broadcast_persisted`, and `isolated_transaction` are gone. The
  dispatcher's `_transaction()` is a coordinator transaction, and every read that decides a
  write is made inside one. Sends never are: `_send` refuses to run inside a transaction.
- **Clear History and retention** run on the shared connection inside coordinator transactions;
  Clear History takes its backup with the coordinator held, just before the transaction that
  clears. The name-poisoning recorder uses `EventBus.transaction`. Nothing writes through a
  second connection, so the lock order is the coordinator, then SQLite's write lock.
- **Ids are never reused** (schema V26): `home_alerts`, `incidents`, and `alert_deliveries` are
  rebuilt with `AUTOINCREMENT`, and `sqlite_sequence` starts above every id still referenced,
  event payloads included. A stale writer's update by id finds no row and is treated as gone.
  The claim identity check (`still_claimed`) and the "event still in the log" check remain.
- **Invariants.** I1 to I8 are unchanged. The scripted tests that asserted an id was reused
  after Clear History now assert it is not, keeping their interleavings.
- **Harness.** Every write transaction's wait for the coordinator is a scheduling point
  (`Interleaver`), so producers, the API routes, Clear History, retention, pruning, and a real
  recorder (the decoy handler, raising credential-trip alerts) interleave with the dispatcher
  at random points, their statements included, instead of running atomically. A random step
  cancels a writer where it waits, before its transaction or between two of its statements,
  and the delivery pass too. The oracle observes only committed state: never while a
  transaction is open, and before Clear History, retention, or pruning deletes rows, with the
  coordinator held (`TransactionObserver.acquired`). It takes an event's raised time from when
  the event was written (its `created_at`), not from when its transaction committed: a producer
  can now wait mid-transaction while the harness clock moves (longer random batches found this
  as false I5 expiries). The same batches found two more oracle faults, both false reports: an
  acknowledgement now counts as received when the receiver got the same content (two refreshes
  of a delivery problem alert can carry identical payloads, and a receipt was matched to the
  newer), and a drop stamped the same instant as a resolution counts as after it (the two
  transactions are serialized, and resolving needs a success after the last problem).
- **Stress.** `test_write_concurrency_stress.py` runs the recorders, the API writes, Clear
  History, and the dispatcher at once with random and mid-transaction cancellations and checks
  `integrity_check`, `foreign_key_check`, and that every stored alert and incident has its
  announcing event and every such event a stored row.

