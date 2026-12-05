# Spec: Tripwire self-test

Status: built for 2.3.0 (schema V21). Drafted 2026-12-02; owner decisions recorded 2026-12-05
under "As built" at the end. Control surface, with one decoy-surface constraint called out
below. Where the design text below and "As built" differ, "As built" is what shipped.

## Problem

A decoy that listens but cannot raise an alert is worse than no decoy, because the operator
believes they are covered. Today nothing proves the full path from "a connection reached a decoy"
to "the operator was told". The first time the path is exercised end to end is during a real
intrusion.

## What exists today

Checked against `main` at c8896c0.

- `decoys/orchestrator.py` `check_health` calls each decoy's `health_check()` on the configured
  interval (default 1800 s) and restarts a decoy that fails. It answers "is the listener up", not
  "does a connection become an alert".
- The app raises a Sensor Disconnected alert when the sensor stops answering for five minutes
  (`app/Sources/SquirrelOpsHome/Connection/SensorConnectionService.swift`). That covers the sensor
  process, not the alert path inside it.
- `GET /health` is an unauthenticated liveness probe. `GET /status` reports counts and the Studio
  Build Mac status. Neither reports when detection last worked.
- There is no route that sends a test event through an alert method.
- `alerts/decoy_handler.py` turns `decoy.trip` and `decoy.credential_trip` events into alerts and
  already has branches that keep evidence without alerting (discovery probes, trusted scanners).

## Goal

The sensor proves on a schedule, and on demand, that each active decoy still turns a connection
into an alert, and that each configured delivery method still accepts an event. The app shows when
that was last proven and raises an alert when it stops being true.

Non-goals: measuring decoy realism, or load testing.

## Design

### Stages

A run walks four stages and records the first one that fails.

| Stage | What is proven | How |
|---|---|---|
| 1. Listener | The decoy accepts a connection on its advertised address and port | The sensor connects from its own host |
| 2. Evidence | The connection produced a `decoy_connections` row and a `decoy.trip` event | Read back by the run's probe id |
| 3. Alert path | The decoy handler would have raised an alert for it | The handler reaches the alert-creation call with the probe marked as a self-test |
| 4. Delivery | Each enabled method accepts an event | On demand only: one clearly labelled test event per method, envelope event `alert.test` |

Stage 4 does not run on the schedule. A daily test message in Slack trains people to ignore the
channel. On the schedule, stage 4 is replaced by a read of delivery health (last successful
delivery per method and any current failure state; see the durable outbox spec).

### Recognising a probe

Before connecting, the run registers `(source_port, decoy_id, nonce)` in an in-memory table with a
ten-second expiry. The decoy handler looks up the event's source address and port after the event
is recorded. A match marks the evidence row `self_test = 1`, completes stages 2 and 3, and stops
before creating a user-visible alert or publishing `alert.new`.

**Decoy-surface constraint.** The lookup happens in the alert handler, after the decoy has
already produced its response. No decoy listener, emulator, or guest may branch on the registry.
The bytes and timing a decoy returns to a self-test probe must be identical to what any other
client gets, and a snapshot test must show it. A probe that the decoy treated specially would
prove nothing and would add a fingerprint.

The registry is not reachable from the API. A LAN client cannot mark its own connection as a test.

### What a local probe cannot prove

Fake hosts bind their virtual IPs as loopback aliases, with proxy ARP and port forwarding in
front. A connection from the sensor host reaches the listener without crossing proxy ARP or the
forwarding rules. A green local run therefore does not prove that a LAN device can reach the fake
host.

The LAN path is proven by a second mode, **Test from this Mac**, offered only when the paired app
runs on a different machine than the sensor. The app asks the sensor for a probe ticket
(`POST /system/self-test/ticket`, client certificate required, returns decoy address, port, and
nonce, valid ten seconds), connects to the decoy itself, and the sensor matches the ticket by the
app's source address and port. Result: the same four stages, with stage 1 crossing the real
network path.

Each run probes exactly one fake host, which the sensor draws with a CSPRNG; the ticket request
names only the app's source port. A run that connected to every fake host in turn would show
anyone watching the LAN which hosts are decoys. The mode runs only on demand.

### Schedule

Once per day at a per-install random minute, plus once after startup when decoys have settled,
plus on demand from the app (`POST /system/self-test`). Runs are serialized with decoy lifecycle
operations so a restart in progress is reported as "skipped, decoy restarting", not as a failure.
A decoy skipped in two consecutive local runs fails the second at stage 1 with the reason
"skipped twice: decoy restarting", which raises `system.tripwire_failed`.

### Results

New table, schema V21:

```sql
CREATE TABLE self_test_runs (
    id          INTEGER PRIMARY KEY,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    mode        TEXT NOT NULL CHECK(mode IN ('scheduled','on_demand','from_app')),
    result      TEXT NOT NULL CHECK(result IN ('passed','failed','partial','skipped')),
    detail      TEXT NOT NULL      -- JSON: per decoy, last stage passed and reason
);
```

`decoy_connections` gains `self_test INTEGER NOT NULL DEFAULT 0`. Self-test rows are excluded
from connection counts, campaign grading, and the Recent Connections card, and pruned after seven
days.

`GET /status` gains `tripwire: {last_passed_at, last_run_at, result, failing: [...]}`.

### Alerts and app

- A failed run raises `system.tripwire_failed` (High), one open alert through `issue_key`
  `tripwire:self-test`, naming each decoy and the stage it failed. It resolves on the next passing
  run.
- No passing run for 48 hours raises the same alert with the reason "not verified".
- The app's dashboard shows "Detection last verified: today 04:12" and turns the line amber when
  the last pass is older than 36 hours. Each decoy row shows its own last verified time.
- The app also evaluates staleness locally from the last value it received, so a sensor that is
  up but stuck still produces a warning.

## Studio Build Mac

Phase 1 covers its synthetic API listeners like any other decoy. Those listeners grade each
request into a per-source campaign before the alert handler sees it, so grading leaves the probe
out: the composition root gives the campaign store a callable backed by the registry's read-only
`expects` lookup, and the store skips saving an observation the callable claims after computing
the same advanced state any client gets. No decoy module imports the registry.

An SSH or SMB login self-test
would exercise the guest log channel and peer attribution, which is the most valuable path to
prove and the most sensitive: it means a real login with the planted password and a self-test
exemption on a credential trip. That is phase 2 and needs a deception review of its own before
any design is written in this repository.

## Tests

Fail first, then pass.

- A decoy whose handler subscription is disconnected fails at stage 3 and raises
  `system.tripwire_failed`. This is the case the feature exists for.
- A probe produces no `home_alerts` row, no `alert.new` event, and no delivery.
- Snapshot test: decoy response bytes for a registered probe equal those for an unregistered
  connection.
- An unregistered connection from the sensor's own address still raises a normal alert.
- Expired or reused nonce is rejected; a ticket issued to one client certificate cannot be used
  from another source address.
- Self-test rows do not change `connection_count`, campaign stage, or incident grouping.
- 48-hour staleness alert; resolution on the next pass.

## Open questions

1. Should on-demand stage 4 send to every enabled method at once, or let the operator pick one?
   Built: every enabled method at once from the app; the route also accepts a list of method
   names.
2. For a single-Mac install, is there an acceptable way to prove the LAN path, or is "local path
   verified, LAN path not verified" the honest display? Built: the honest display, "Local path
   verified; network path not verified".
3. Does the Linux sensor container reach its own published decoy ports in a way that exercises
   the sidecar's `publish_listener` path, or does it also need the from-app mode? Deferred while
   the Linux release is paused.

## As built for 2.3.0

Owner decisions of 2026-12-05 are final.

- **Schema.** V21 adds `self_test_runs` and `decoy_connections.self_test`. The durable alert
  outbox is V20.
- **Test events.** Stage 4 sends each enabled method one labelled event straight to the method,
  outside the delivery queue, under the envelope event `alert.test` with alert type
  `system.tripwire_test`. Receivers keyed on `alert.new` never see one. The scheduled run reads
  stored delivery health from the outbox instead (`AlertDispatcher.delivery_health`).
- **Test from this Mac probes one random fake host per run.** The ticket route takes no decoy
  id. The sensor draws a ready fake host (a Scouts host or the Studio Build Mac) with
  `secrets.SystemRandom`, host first so a host with many services is not favoured, then one of
  its services; an install without fake hosts draws a classic listener. A client certificate
  holds at most one outstanding ticket (a second is refused with 409), and the app refuses a
  second run while one is in flight. Each run records `lan_verified_at` for the decoy it proved,
  and the app lists every fake host with when its network path was last proven, so coverage
  builds up over several runs. Nothing schedules this mode.
- **Network path not verified.** When the app runs on the sensor's own Mac and no network path
  has been proven, the detection card says "Local path verified; network path not verified" (or
  "Network path not verified" while the local path has not passed) instead of staying silent.
- **Skipped twice counts as failed.** A decoy skipped as restarting in two consecutive local
  runs fails the second at stage 1, reason "skipped twice: decoy restarting", raising
  `system.tripwire_failed`. App probes do not break or extend a run of skips.
- **Studio campaign grading.** Self-test observations are left out of grading rather than
  advanced and restored; the control-surface campaign guard was removed. A real observation that
  lands during a probe is graded normally.
- **Snapshot coverage.** The byte-for-byte snapshot covers every classic decoy type, a Scouts
  fake host's HTTP and banner listeners, and the Studio Build Mac API listener, masking only the
  Date header and the dev server's per-request id.
- **Linux sidecar publish path** (open question 3) is deferred while the Linux release is
  paused.
