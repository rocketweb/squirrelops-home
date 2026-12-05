# Spec: Known-device drift

Status: built for SquirrelOps Home 2.3.0 (schema V18), 2026-12-05. Control surface. The draft
below is kept as written; [As built](#as-built) records what changed and the owner's decisions.

## Problem

Once a device is approved, the product stops asking questions about it. A camera that starts
listening on a remote shell port, or a smart plug that suddenly serves a web admin page, is the
clearest sign a home network gives that a device was taken over or reflashed. The scan already
collects the data every cycle and then throws the change away.

## What exists today

Checked against `main` at c8896c0.

- `scanner/loop.py` scans a fixed list, `DEFAULT_SCAN_PORTS` (24 TCP ports), on every device each
  cycle. Nothing passes a different list to `ScanLoop`.
- `devices/manager.py` `_persist_open_ports` replaces a device's rows in `device_open_ports`
  (port, protocol, service name, banner, first seen, last seen). Ports that are no longer open
  are deleted. Ports whose latest probe was inconclusive are kept. No record of the change
  survives.
- `security/port_risks.py` raises grouped `security.port_risk` alerts for a fixed table of risky
  services. An alert reflects "this port is open", not "this port just opened".
- `device.mac_changed` (High) and `device.new` or `device.verification_needed` (Medium) cover
  identity. Nothing covers behaviour of an approved device.
- The open-port set feeds the fingerprint matcher as a 0.10-weight Jaccard signal. That is
  matching, not alerting.

### Finding while writing this spec

`port_risks.py` has rules for Telnet (23), FTP (21), MySQL (3306), and PostgreSQL (5432).
`DEFAULT_SCAN_PORTS` contains none of them, and the scan loop is the only writer of
`device_open_ports`. Those four rules can never fire. This is logged as issue #120. This spec
fixes it by making the scan list a superset of every port a rule or drift class refers to, with a
test that keeps it so.

## Goal

Tell the operator when an approved device starts offering a service it did not offer before, with
enough debounce that firmware updates and flaky probes do not make the alert worthless.

Non-goals: traffic analysis, connection baselines (`connection_baselines` stays dormant), or
alerting on unapproved devices, which already carry an open alert.

## Design

### Record every change

New table, next schema version:

```sql
CREATE TABLE device_port_events (
    id           INTEGER PRIMARY KEY,
    device_id    INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    port         INTEGER NOT NULL,
    protocol     TEXT NOT NULL DEFAULT 'tcp',
    change       TEXT NOT NULL CHECK(change IN ('opened','closed','banner_changed')),
    service_name TEXT,
    banner       TEXT,
    observed_at  TEXT NOT NULL
);
CREATE INDEX idx_port_events_device ON device_port_events(device_id, observed_at);
```

`_persist_open_ports` computes the difference between the stored set and the conclusive results
of this scan before it writes, and inserts one event per change in the same transaction. An
inconclusive probe produces no event, matching the existing retention rule. Events are evidence
even when no alert is raised, and they give the planned incident timeline its device history.

### When a change becomes an alert

A new open port raises `device.service_opened` only when all of these hold:

1. The device's trust status is `approved`.
2. The device is not one of the sensor's own decoys (`DECOY_DEVICE_FILTER`) and is not the sensor
   host.
3. The device has a baseline: at least three conclusive scans spread over at least 24 hours since
   it was approved. Before that, changes are recorded and nothing alerts. This also keeps the
   first enrichment after upgrade quiet.
4. The port was conclusively closed in the baseline and is conclusively open in two consecutive
   scans. One scan is not enough.

Severity by class of service, not by a second port table: `port_risks.py` gains a `drift_class`
on each rule and a small table for ports that are only interesting when they appear.

| Class | Examples | Severity |
|---|---|---|
| Remote shell or desktop | 22, 23, 2323, 3389, 5900, 5555 | High |
| File or database service | 21, 445, 548, 3306, 5432 | High |
| Web admin or API | 80, 443, 8080, 8443, 8123 | Medium |
| Other scanned port | the rest of the list | Medium |

One open alert per device, keyed `issue_key = drift:<device_id>`. Further changes on the same
device update that alert (`alert.updated` when the title or severity changes) and never open a
second. The title names the device and the service: "Living Room Camera started offering SSH".

A closed port and a changed banner are recorded as events and shown in Alert Detail and on the
device page. They do not alert in the first release.

### Operator actions

- **Expected.** Accepts the device's current port set as its baseline, resolves the alert, and
  records the accepting client certificate. A firmware update is one click.
- **Investigate.** The existing What To Do card, with text for this type: check for a firmware
  update or a setting changed in the vendor app, and isolate the device if neither explains it.
- Marking the device as no longer trusted reuses the existing reject path.

### Scan list

`DEFAULT_SCAN_PORTS` becomes derived: the union of the discovery ports it holds today, every port
named by a `port_risks.py` rule, and every port in a drift class. A unit test fails if a rule
names a port the scan does not cover. Adding roughly eight ports to a 24-port list is within the
existing bounds (100 concurrent connections, 2 s per port).

### Response contract and privacy

`device.service_opened` is additive under `squirrelops.alert/1`. `source` is the device that
changed. `docs/ALERT_WEBHOOK.md` must say that Medium drift is not a reason to block, and the
example automation should key on High.

The summary string must not carry the MAC address when device identifiers are excluded. Issue
#113 is that exact leak in the existing device alert summaries; this alert type must be covered
by its fix and by a test of its own.

## Tests

Fail first, then pass.

- Approved device with a baseline, port 22 closed then open in two consecutive scans: one High
  alert. Open in one scan only: an event, no alert.
- The same sequence on an `unknown` device, on a device approved an hour ago, and on a mimic
  decoy address: events only.
- An inconclusive probe between two open results neither resets nor satisfies the two-scan rule.
- A second new port on a device with an open drift alert updates it; no second alert.
- "Expected" resolves the alert, and the same port set raises nothing afterwards.
- Every port in a `port_risks.py` rule is in the scan list. Seen failing on `main` first.
- Summary and Slack payload omit the MAC when identifiers are off.
- Migration from schema 13; events cascade when a device is deleted, and
  `EventLog.prune_orphaned_events` leaves no replayable drift alert for a deleted device.

## Open questions

1. Is a two-scan debounce right at the Lite profile's 15-minute interval, where it means a
   30-minute delay on a High alert? A fast confirm rescan of the one device would cut that.
2. Should UDP services (SNMP 161, TFTP 69) be in scope? The scanner is TCP connect only today.
3. Should a banner change on a remote shell port alert, since it can mean the service was
   replaced?

## As built

What 2.3.0 ships, where it differs from the draft above.

### Changes from the draft

- **Schema V18.** Besides `device_port_events`, V18 adds `device_port_baselines`, one row per
  device: the ports it offered while the sensor learned it, the ports seen since, the ports waiting
  for a second confirming scan, the ports already reported, the count of conclusive scans, when
  learning started and ended, the open alert, and who accepted the current baseline. It also adds
  `device_open_ports.banner_identity`.
- **Banner changes compare a stable identity**, not the raw banner. The identity keeps the part of
  a response that names the service and its version and drops values that change on every
  connection (an HTTP `Date` header, a MySQL scramble, clock times), so an unchanged service is
  never recorded as `banner_changed`. Rows from before V18 start with no identity, and the next
  scan fills it in without recording a change.
- **A port the baseline never probed is learned quietly.** Ports added to the scan list in this
  release do not alert on devices that already offered them.
- **The scan list** is the union of the discovery ports, every `port_risks.py` rule port, and the
  drift-only ports, with a test that keeps it so. It adds FTP (21), Telnet (23 and 2323), Android
  Debug Bridge (5555), MySQL (3306), and PostgreSQL (5432), which also lets the FTP, Telnet, MySQL,
  and PostgreSQL security insights fire (issue #120). Of these, Squirrel Scouts copies only FTP
  onto mimic decoys, after a deception review.
- **MySQL is probed weekly once known open.** MariaDB blocks a client host after
  `max_connect_errors` (default 100) connections in a row that never log in, and a connect-only
  probe counts. The count resets only on a successful login from that host, a server restart, or
  FLUSH HOSTS, none of which the sensor causes. The first build probed a known-open 3306 once a
  day, which still reaches the limit in about 100 days. On 2026-12-05 the owner set it to once a
  week, about two years to the limit. A port not known open is still probed every scan. As a
  result, a new MySQL service on an approved device can take up to a week to confirm, and a
  stopped one up to a week to clear.
- **The two-scan debounce applies at every profile** (open question 1 is still open). At the Lite
  profile's 15-minute interval a new service alerts about 30 minutes after it appears; no fast
  confirm rescan was built.
- **Operator actions.** Expected is `POST /devices/{id}/ports/accept`, and the device's port
  history is `GET /devices/{id}/port-events`.
- **Identifiers in outbound text.** The drift summary names services and ports and never a MAC or
  IP address. Issue #113 was fixed in the dispatcher for every alert type, so with Include Device
  Identifiers off no title carries a MAC and no summary carries a MAC or IP address.

### Owner decisions

- **UDP services are deferred** (open question 2). The scanner stays TCP connect only.
- **Alerting on a banner change on a remote shell port is deferred** (open question 3). Banner
  changes are recorded as `banner_changed` events and shown in Port History, and do not alert.

