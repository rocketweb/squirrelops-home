# Spec: Durable alert outbox

Status: built for 2.3.0 (schema V20). Drafted 2026-12-02; owner decisions recorded 2026-12-05
under "As built" at the end. Control surface. Where the design text below and "As built" differ,
"As built" is what shipped.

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
  file) through their own connections, each of which turns on `PRAGMA foreign_keys`.

### Release review fixes (2026-12-05)

An external review of the 2.3.0 candidate (b1a084b) found these, each reproduced by a test that
failed first.

- **A send acknowledges only what it rendered.** The worker renders the row's event, and an
  enqueue during the send can move the row to a newer event, cancel it as a no-op update, or end
  the alert's episode. `DeliveryOutbox.acknowledge` marks the row delivered as of the event that
  was sent and returns the newer event if the row had moved. The dispatcher queues that one as
  `alert.updated` under the ordinary update rules (summary differs from what was just sent; update
  cooldown). A dismissal during a send clears that delivery's notified summary, so a later
  reactivation is still fresh news. `forget_notified` only touches deliveries of events before the
  closing event.
- **Configuration is read before every send.** A drain reads the method again after rendering and
  before each row. A method turned off has its queue cancelled; a new handler (URL, identifier
  setting) is used from the next row; rows below a raised minimum severity are cancelled. The
  digest decision uses the current configuration too.
- **The watermark is contiguous.** It now means every alert event at or below it is queued. It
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
- **Drop and expiry alerts resolve.** A `system.delivery_failed` raised for a failing method still
  resolves on its first success. One raised for drops or expiries while the method was otherwise
  working (queue overflow, `EventMissing`) resolves once the method is not failing, has delivered
  since the last drop or expiry, and an hour (`PROBLEM_QUIET_AFTER`) has passed with none. The
  hour keeps the alert visible in the app; requiring a delivery after the drop means it never
  closes on a method that has not shown it works.
- **Backoff exponent is capped.** The exponent is capped at 64 before the 900-second cap, so a
  failure count past 1,024 still stores its retry time.

