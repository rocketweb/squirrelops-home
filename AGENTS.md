# SquirrelOps Home Agent Instructions

This repository ships a deception product. Read the Deception Integrity Rule below before making
any security-motivated change.

## Primary Source of Truth

1. `docs/DEVELOPMENT.md` for build, test, and local run workflows.
2. `docs/SECURITY_MODEL.md` for trust zones and threat model.
3. `docs/USER_GUIDE.md` for operator-facing behavior.
4. `docs/RELEASE_SECURITY.md` for signing and release posture.

## Deception Integrity Rule

Parts of this product are supposed to look weak. A scanner flagging a decoy is the product working,
not a defect. A security audit that "fixes" the apparent weaknesses of a decoy destroys the feature
and leaves a fingerprint behind.

**Control surface. Harden aggressively.**

- `sensor/src/squirrelops_home_sensor/api/` (routes, deps, config secrets)
- `sensor/src/squirrelops_home_sensor/alerts/`
- Update checking, install, packaging, and signing scripts
- The macOS app under `app/`

**Decoy surface. No change ships without a deception review.**

- `sensor/src/squirrelops_home_sensor/decoys/` including `credentials.py`, `orchestrator.py`, and `types/mimic.py`
- `sensor/src/squirrelops_home_sensor/scouts/` where decoy hosts and services are generated
- Decoy naming, banners, and any attacker-visible response content

A decoy sends exactly what the software it imitates sends, and nothing more. **Never** add rate
limiting, security headers, authentication, lockouts, or modern TLS that the original does not
have, and never remove verbose errors, version banners, or headers the original sends, security
headers included. When unsure, capture the original and match it.

**Always fine** on the decoy surface: typed exceptions plus internal debug logging, replacing
`assert` with an explicit raise, and swapping a non-cryptographic PRNG for a CSPRNG where the
output format is unchanged.

The test: does the change alter what an attacker *sees*, or only what an attacker can *predict*?
Changing predictability is good. Changing appearance needs review.

Canonical rule, full surface classification, review checklist, and testing notes live in the
umbrella repo at `squirrelops/docs/deception-integrity.md`.

## Public Disclosure Rule

This repository, its pull requests, issues, release notes, and tags are public. Never put real
machine names, hostnames, IP or MAC addresses, serial numbers, local usernames or home paths, Wi-Fi
names, or other details of a real test environment into any of them. Use neutral labels such as
"test host A" and documentation values (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, MAC
prefix `00:00:5e:00:53`). Where a test needs a private or CGNAT address, pick one that names no real
host. Product names such as "Studio Build Mac" and `studio-mini`, and the commit author identity,
are not covered.

## Known Gotchas

Each one matched the code on 2026-09-25.

Sensor (Python):

- aiosqlite returns tuples by default. Set `db.row_factory = aiosqlite.Row` for `row["column"]`
  access.
- Config defaults to `subnet: "auto"`, which must be resolved to a real CIDR before it is passed to
  the helper.
- The macOS ARP scanner returns unpadded MAC octets (`0:0:5e:0:53:a`), so `normalize_mac` pads
  each octet with `zfill(2)`.
- Every write on the shared connection goes inside `transaction(db)` (or `EventBus.transaction`)
  from `db/coordinator.py`. The connection refuses `commit()`, `rollback()`, raw `BEGIN` or
  `SAVEPOINT`, and any write from code outside the open transaction; never hold one across a
  network or helper call. See "Database Writes" in `docs/DEVELOPMENT.md`.
- Reads from outside a write transaction go to a read-only connection pool and see only
  committed data (the database is in WAL mode). A read that decides whether an alert is raised,
  suppressed, or what it says belongs inside that alert's transaction. Copy the database only
  with SQLite's backup API, never `squirrelops.db` alone. See "Reading: WAL and committed reads"
  in `docs/DEVELOPMENT.md`.
- Alert, incident, and delivery ids are never reused (V26): an update by id that matches no row
  means the row is gone. Treat it as gone, not as an error.
- `DeviceManager` uses SQLite-assigned IDs (`cursor.lastrowid`), not a counter that resets on
  restart. `DeviceManager.load_known_devices()` must run at startup (`ScanLoop.run()` calls it), or
  every device is duplicated on each restart.
- The multi-signal fingerprint matcher needs non-MAC signals, so MAC-only ARP results depend on the
  direct MAC pre-match in `process_scan_result`.
- `bind_listener` in `privileged/xpc.py` does not work on macOS: fd passing over JSON fails across
  processes. Mimic decoys use port forwarding instead.
- `_get_mimicked_device_ids()` matches on `json_extract(d.config, '$.template_id')`. A
  `LIKE '%' || id || '%'` pattern false-matches (ID 3 matches 30, 31 and 33).
- `/decoys` returns every decoy type, mimics included. Do not add a `decoy_type != 'mimic'` filter
  there; the app needs authoritative mimic state from the API.
- Stale WebSocket events that reference deleted rows replay as phantom decoys or alerts.
  `EventLog.prune_orphaned_events()` runs at startup and on entity deletion to prevent it.
- `decoy_connections.self_test = 1` marks tripwire self-test evidence. Any new count, listing,
  grading, or export over `decoy_connections` must filter `self_test = 0`, and nothing under
  `decoys/` or `scouts/` may import `selftest/` (a test enforces it).
- Grouped security alerts deduplicate on the `issue_key` column (for example `port_risk:ssh:22`):
  one alert per issue with an `affected_devices` JSON array. The alert reactivates (clears
  `read_at`) when new devices appear.

App and helper (Swift):

- CI and the release workflow build the app with Xcode 16.2 (Swift 6.0); a current local Xcode
  does not reproduce this. Under Swift 6.0 a closure written in `@MainActor` code and passed to an
  Objective-C completion handler (for example `getDeliveredNotifications`) is main-actor isolated
  and traps when the framework calls it on its own queue. Swift 6.2 and later import those
  handlers as `@Sendable`, so local builds and tests pass. Use the `async` form, which resumes on
  the caller's actor. Home 2.3.0 shipped this crash.
- `SquirrelOpsHelper` is single-threaded RPC over a Unix socket, so a long operation blocks every
  call queued behind it.
- WebSocket event payloads must match the Swift Codable model shapes exactly (for example `id`, not
  `device_id`, with every required field present).
- `WSEventProcessor` batches ALL WebSocket event types (devices, alerts, decoys, system status) into
  one 200 ms flush. Applying an event during a delegate callback causes NSTableView
  reentrant-layout warnings.
- macOS mDNSResponder answers reverse DNS for aliased IPs with the machine's real hostname. mDNS
  service registration only partly masks this.
