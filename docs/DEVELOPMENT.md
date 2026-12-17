# SquirrelOps Home Development Guide

Local development setup for working on the sensor, macOS app, and privileged helper.

---

## Prerequisites

| Tool | Version | Install |
|------|---------|---------|
| macOS | 14 (Sonoma)+ | Apple Silicon Mac |
| Xcode | 16+ | Mac App Store or `xcode-select --install` |
| Python | 3.11+ | `brew install python@3.11` |
| uv | 0.10.2 (required) | `curl -LsSf https://astral.sh/uv/0.10.2/install.sh \| sh` |

The supported macOS app and native sensor require Apple Silicon (ARM64).
Intel Macs are not supported. This includes the Home 2.3 releases; the source
builders' architecture options are not a broader hardware-support commitment.

Sensor CI, release builds, and the macOS installer require uv 0.10.2 exactly.
The Linux container build pins its own uv image.

---

## Repository Structure

```
squirrelops-home/
├── app/            Swift macOS app + privileged helper (Package.swift)
├── sensor/         Python sensor package (pyproject.toml)
├── scripts/        Build, install, and signing scripts
├── docs/           Documentation
├── site/           Update site and manifest
├── VERSION         Home distribution version
└── APP_VERSION     macOS app version
```

The sensor version is independently authoritative in `sensor/pyproject.toml`.
Compatibility is determined by explicit API and helper protocol versions, not
by requiring component version strings to match.

---

## First-Time Setup

### 1. Install the Privileged Helper

The packaged sensor delegates privileged operations to a Swift helper daemon that runs as root. The helper accepts RPC only from root and the dedicated `_squirrelops` service account. A sensor run directly as your login user cannot use the helper, so ARP scanning, virtual IP aliases, and port forwarding are unavailable in that mode and are reported as unavailable.

The helper serves one RPC at a time, and an ARP scan of a full /24 can hold it for
40 seconds. `MacOSPrivilegedOps` therefore queues calls behind a client-side lock
outside each call's timeout, so a port-forward load does not spend its budget waiting
and then time out mid-apply. A port-forward RPC that still times out raises
`HelperOutcomeUnknownError`: the helper may apply the rules after the sensor gave up, so
`PortForwardManager` does not issue a second blind anchor load to "restore" the previous
state. Every load is named with a per-process nonce and sequence number, and the helper
records the name of the last load it applied. On a timeout the manager asks the helper
for that name (`getPortForwardGeneration`, which waits its turn behind the load itself).
A matching name means the load landed late and the caller keeps its state; an older name
means the helper is alive and never applied it, so the previous rules are reloaded at
once; no answer leaves the outcome unknown, and the manager restores its in-memory view,
returns failure, and reconciles the live anchor with a retried reload once the helper
answers again. A rejected request is different: the helper answered, the previous rules
are still live, and the restore reload runs at once, with the same retry if it fails.

```bash
sudo bash scripts/dev-install-helper.sh
```

This builds the helper from `app/` via Swift Package Manager and installs it as a system launchd daemon for root-level RPC testing. Full end-to-end helper testing requires the `.pkg` service account setup:

| Item | Path |
|------|------|
| Binary | `/Library/PrivilegedHelperTools/com.squirrelops.helper` |
| Launchd plist | `/Library/LaunchDaemons/com.squirrelops.helper.plist` |
| Socket | `/var/run/squirrelops-helper.sock` |
| Logs | `/var/log/com.squirrelops.helper.log` |

The helper starts immediately and persists across reboots (`KeepAlive: true`).

To update after changing helper source code:

```bash
sudo bash scripts/dev-install-helper.sh
```

To remove:

```bash
sudo bash scripts/dev-install-helper.sh --uninstall
```

### 2. Install Sensor Dependencies

```bash
cd sensor
uv sync
```

---

## Running Locally

### Sensor

```bash
cd sensor
uv run python -m squirrelops_home_sensor --port 8443
```

From `sensor/`, the default run loads built-in defaults, then any saved runtime
settings in `sensor/data/config.yaml`, with environment overrides applied last.
Its default SQLite data directory is `sensor/data/`. An explicit `--config`
file supplies the base configuration and resolves a relative data directory
beside that file.

Useful flags:

| Flag | Description |
|------|-------------|
| `--port 8443` | API port (default 8443) |
| `--config path/to/config.yaml` | Custom config file |
| `--no-tls` | Disable TLS and force a loopback-only bind (for quick testing) |

With TLS the API listens on the helper-verified LAN address and `127.0.0.1`
on macOS, and on `127.0.0.1` alone where no LAN is verified (a Linux source
run without the network helper). Set `sensor.bind_addresses` (or
`SQUIRRELOPS_SENSOR__BIND_ADDRESSES=198.51.100.7,127.0.0.1`) to choose the
addresses yourself; see "Where the Sensor API Listens" in the
[User Guide](USER_GUIDE.md). A source run on a Mac that also runs the packaged
sensor needs another `--port`: port 8443 on `127.0.0.1` is already taken, and
the sensor exits with code 78 after saying so.

### macOS App

```bash
cd app
bash build-app.sh
open "$(bash build-app.sh --print-bundle-path)"
```

> **Note:** Building the app does not install the privileged helper. Use `dev-install-helper.sh` for root-level RPC testing; full packaged sensor access requires the service account and installer setup described in [First-Time Setup](#1-install-the-privileged-helper).

Build the ARM64 guest first to enable Studio Build Mac; see
[Studio Mini guest](#studio-mini-guest). Debug app builds without the guest
report Studio as unavailable. Release app builds require the validated bundle.

### Running Tests

```bash
cd sensor
uv run pytest tests/ -q
```

Run a specific test file or class:

```bash
uv run pytest tests/unit/test_mimic_server.py -q
uv run pytest tests/unit/test_scout_engine.py::TestGetMimicCandidates -q
```

Classic decoys present nothing that is a literal in the source: every
attacker-visible value comes from `decoys/profile.py`, compiled per decoy from
the deployment secret and the corpora under `decoys/corpora/`. Three tests
guard that. `tests/unit/test_decoy_profile.py` pins the compiler's
determinism and corpus bounds. `tests/unit/test_decoy_entropy_properties.py`
compiles each decoy type under sixteen seeds and fails if an observable is
constant that the imitated software does not hold constant, and lints the
decoy modules for version, server, or date-shaped literals. The route snapshot
in `tests/unit/test_classic_factory_presentation.py` is taken under a fixed
test seed; a changed hash is a deception review, not a value to update.

```bash
uv run pytest tests/unit/test_decoy_profile.py tests/unit/test_decoy_entropy_properties.py -q
```

Golden files under `sensor/tests/golden/` pin what the dev server decoy and the
name-poisoning tripwire put on the wire. A failing golden test is a deception
or detection review, not a value to update. After that review, regenerate the
dev server's `.env` snapshot and the tripwire's wire goldens:

```bash
cd sensor
SQUIRRELOPS_UPDATE_GOLDEN=1 uv run pytest tests/unit/test_dev_server_env_snapshot.py -q
SQUIRRELOPS_UPDATE_WIRE_GOLDEN=1 uv run pytest tests/unit/test_name_wire_golden.py tests/unit/test_name_connect_golden.py -q
```

The dev server decoy's response templates and their test vectors are generated
from captures of the real software. Changing them is a deception review.

App lock security-key tests use in-memory CTAPHID devices and software
authenticators, so they need no hardware. To check a real FIDO2 key, attach it
and run the opt-in diagnostic, which lists FIDO HID devices and reads
`authenticatorGetInfo` and the PIN retry count. It needs no touch and never
creates credentials:

```bash
cd app
SQUIRRELOPS_FIDO_DIAGNOSTIC=1 swift test --filter FIDOHardwareDiagnostic
```

AI setup checks are covered by
`sensor/tests/integration/test_ai_diagnostics.py` and
`app/Tests/SquirrelOpsHomeTests/AIConnectionStateTests.swift`. The sensor tests
use provider fixtures and a disposable loopback HTTP server, never configured
cloud credentials. They exercise the production prompts and response parsers,
catalog formats, authentication, response bounds, cancellation, and stale settings.
Set `SQUIRRELOPS_AI_UI_OUTPUT` to an absolute output directory when running the
compiled app tests to save the six light/dark AI control renderings.

Shutdown regressions in `sensor/tests/unit/test_runtime_shutdown.py` use real
SIGTERM and SIGINT in disposable child processes. The managed server cleans up
the sensor runtime inside Uvicorn's signal-capture scope, before signal replay
can terminate the process or interrupt asynchronous teardown. Keep these tests
when updating Uvicorn; mocking signal replay hides the failure.

To repeat the signal checks against an extracted installer's isolated Python,
set `SQUIRRELOPS_TEST_SENSOR_PYTHON` to its absolute `python/bin/python3` path and
run `pytest tests/unit/test_runtime_shutdown.py -k server_signal -q` from
`sensor/`. The child uses Python isolated mode and the test verifies that its
sensor module belongs to the selected runtime. These checks do not start the
installed sensor, guest VM, helper, or packet filter.

The sensor launchd template sets a finite `ExitTimeOut` of 60 seconds. The
system-defined default can be only five seconds, shorter than mDNS goodbye
and the scan loop's ten-second drain alone. Both package preinstall scripts
and the uninstaller wait up to 70 seconds for sensor job removal; the helper
keeps its ten-second check. These are separate from installer startup checks.
An expired wait still fails closed and does not authorize releasing protection
around a surviving guest.

On macOS, run the opt-in launchd regression as the console user, not root:

```bash
cd sensor
SQUIRRELOPS_TEST_LAUNCHD=1 uv run pytest tests/unit/test_launchd_shutdown.py -q
```

This creates and removes one uniquely named user-domain job. It exercises the
real managed server signal handler and scan drain, with fake mDNS, guest, and
database resources and no network listeners. `SQUIRRELOPS_TEST_SENSOR_PYTHON`
also selects an extracted package runtime for this test. A passing disposable
job is not real-VM restart or upgrade acceptance; repeat those separately on
the attended test machine before release.

## Database Writes: the Write Coordinator

The sensor keeps one SQLite connection for its whole life and shares it
between the API routes, the alert recorders, the alert outbox, the scan loop,
device management, retention, Clear History, and the rest. SQLite transactions
belong to a connection, not to a coroutine. Before 2.3.0 any coroutine's
`commit()` committed whatever every other coroutine had pending, any
`rollback()` discarded it, and a cancellation between two statements left half
a write for the next committer. `sensor/src/squirrelops_home_sensor/db/coordinator.py`
makes every write transaction exclusive and whole. Its module docstring is the
reference; this section is the working summary.

### Writing to the database

Every write goes inside a transaction of the connection's coordinator:

```python
from squirrelops_home_sensor.db.coordinator import transaction

async with transaction(db):
    row = await db.execute("SELECT ... FROM home_alerts WHERE id = ?", (alert_id,))
    ...
    await db.execute("UPDATE home_alerts SET ... WHERE id = ?", (..., alert_id))
```

- `transaction(db)` waits for the coordinator's lock, begins with
  `BEGIN IMMEDIATE`, and yields. A clean exit commits. Any exception,
  cancellation included, rolls back. The commit or rollback always runs to
  completion; a cancellation that arrives meanwhile is delivered after it.
- A row change and the event that announces it go in one
  `EventBus.transaction`: `async with bus.transaction(db) as events:` then
  `await events.publish(...)`. The event is written in the transaction and
  fanned out to subscribers only after it commits, in sequence order.
  `bus.publish(...)` outside a transaction opens one for the event; inside
  one it joins it.
- Read inside the transaction anything that decides the write: whether to
  raise, suppress, or update an alert, and what it says. Reads outside a
  transaction see only committed data (below), but nothing stops the row
  changing before your write. A value that must be read before slow work
  (a router query, a network probe) is checked again inside the
  transaction that writes, as the exposure audit does with the Router Guard
  pin.
- Keep transactions short. Never send on the network, call the privileged
  helper, sleep, or wait on another task inside one: every other writer waits.
  Do the side effect first and record it in a short transaction afterwards, or
  record the intent, do the side effect outside, then record the outcome.
  `coordinator_for(db).require_no_transaction("...")` refuses slow work at
  the call site (the outbox's send uses it). A transaction held longer than
  two seconds is logged with the holder's stack while it is still held, and
  recorded in `db.coordinator.long_holds`.
- An update by id that finds no row means the row is gone (Clear History or
  retention deleted it). Alert, incident, and delivery ids are never reused
  (migration V26), so treat that as gone: change nothing and announce nothing.

### Reading: WAL and committed reads

The database runs in SQLite's WAL journal mode. `connect_database` sets it
when the connection opens; the mode is stored in the database file, so the
file always has `squirrelops.db-wal` and `squirrelops.db-shm` beside it while
the sensor runs. When the sensor closes the database cleanly it checkpoints
the WAL into the main file and removes both.

Readers outside a write transaction only ever see committed data:

- Statements from the code that holds the open transaction (and every write)
  run on the shared connection, as before.
- Every other `execute` and `execute_fetchall` is a committed read. It runs
  on one of `READ_POOL_SIZE` (3) read-only connections to the same file
  (`ReadPool` in `db/coordinator.py`; `query_only` on, no transaction
  control, no `ATTACH`). In WAL mode a reader never waits for the writer and
  never sees a page the writer has not committed. The read runs to
  completion on the reader's thread and returns its rows whole
  (`CommittedCursor`), so no statement stays open between awaits and pins
  an old snapshot.
- So the API's GET handlers, `verify_client_cert`, `/system/status` and its
  replay cursor, WebSocket authentication and replay, every event-bus
  subscriber's reads (the recorders' lookups, the dispatcher's), and the
  scan loop's reads all read the last committed snapshot, with no change
  at their call sites. A read that decides a write still belongs inside
  that write's transaction, on the shared connection.
- A private `:memory:` database (tests) cannot be opened twice. There,
  committed reads wait until no transaction is open and run whole on the
  shared connection before any later `BEGIN`: the same guarantee,
  serialized. `db.committed_reads` says which (`"reader pool"` or
  `"serialized"`). Tests that need a writer and a reader at once use a file
  database (`open_db`).
- Events reach subscribers, the WebSocket fan-out included, only after the
  transaction that wrote them commits (`after_commit`). WebSocket replay
  reads the log in pages of committed events, up to the highest sequence
  committed when it began; one writer commits at a time in sequence order,
  so no lower sequence can commit after a higher one is read.

Why it matters: SQLite reuses an AUTOINCREMENT id or event sequence whose
transaction rolled back (the `sqlite_sequence` update rolls back with the
row). Before 2.3.0 a reader on the shared connection could return an alert
id or replay cursor from a transaction that then rolled back, and the next
committed alert reused it: the app skipped that alert on replay, and Dismiss
on the stale id marked it read. V26 stops reuse of committed ids; committed
reads stop the app ever seeing one that was not.

Anything that copies the database must take the WAL into account. Use
SQLite's backup API (Clear History's recovery backup, the name-probe lab's
scratch copy, the package preinstall's `.backup`), never a plain file copy of
`squirrelops.db` alone, and switch the copy to `journal_mode=DELETE` so it is
one standalone file. Restoring a copy means stopping the sensor and deleting
any `squirrelops.db-wal` and `squirrelops.db-shm` first: SQLite applies a
`-wal` file to whatever database file sits beside it. To inspect a stopped
sensor's database by hand, run
`sqlite3` as the sensor's user (`sudo -u _squirrelops`), or open it with
`?immutable=1` when no `-wal` file exists: a connection as another user can
leave `-wal` and `-shm` files the sensor cannot open.

### Nesting

A `transaction(db)` opened by code already inside one, in the same task or a
task it started inside the transaction, joins it as a SAVEPOINT. The nested
block commits with the outer transaction. An exception that leaves the nested
block rolls back only that block's writes and drops the after-commit
callbacks (events) it registered; the outer code decides what happens next. So
a helper that writes opens `transaction(db)` itself: called alone it is
atomic, called from a larger transaction it is part of it. The query helpers in
`db/queries.py` and every migration work this way. A task started inside a
transaction counts as its holder only while that transaction is open; start
independent background work outside transactions.

### Lock order

There is one lock: the coordinator's. The event bus has no ordering lock of
its own; its order is the coordinator's (one transaction writes events at a
time, and its events are announced after it commits and before the next one
begins). Clear History and retention run inside coordinator transactions on
the shared connection; the name-poisoning recorder uses `EventBus.transaction`
like every other recorder. SQLite's write lock is taken only by `BEGIN
IMMEDIATE`, after the coordinator's lock, so the order is always: coordinator,
then SQLite. Nothing in the sensor writes through a second connection. If a
future writer must, it holds `transaction(db)` on the shared connection for
its whole duration before it begins its own: then no shared-connection writer
can hold SQLite's write lock while it waits for anything the other connection
holds.

### The guard

`open_db` returns a `CoordinatedConnection` in autocommit mode. On it:

- `commit()` and `rollback()` raise `TransactionControlError`, and so do
  `BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`, and `RELEASE` statements and
  `executescript` inside a transaction (it would commit first). Use
  `execute_script(db, script)` for a multi-statement script.
- Any statement from code that does not hold the open transaction runs with
  `PRAGMA query_only` on, so a write outside the coordinator raises
  `WriteOutsideTransactionError` instead of joining someone else's
  transaction. This holds in production.
- `tests/unit/test_write_coordinator.py` asserts that the production
  connection is guarded and that no sensor module calls `commit()`,
  `rollback()`, or issues transaction control itself.

The test suite turns on test mode (`tests/conftest.py`): test code may seed
rows with direct statements while no transaction is open, and its `commit()`
is then a no-op. Sensor code never may: a statement with any sensor frame on
its stack is held to the production rule, so a test that reaches an
unconverted write path fails with `WriteOutsideTransactionError`. Test code
that writes while sensor work may hold a transaction (a delivery loop running
in the background, say) writes as a producer does, inside
`bus.transaction(db)`. Open test connections with `connect_database`, not
`aiosqlite.connect`; `coordinator_for` refuses an unguarded connection.

### Concurrency tests

- `tests/integration/test_committed_reads.py` reproduces the fourth review's
  uncommitted-read failures (an alert id and replay cursor that rolled back,
  a scanner exemption that never committed) with real writers paused inside
  their transactions on a file database.
- `tests/integration/test_shared_connection_writes.py` reproduces the third
  release review's shared-connection failures with real writers paused
  between two of their statements, and the stale-writer cases after Clear
  History.
- `tests/integration/test_write_concurrency_stress.py` runs the real
  recorders, the operator's API writes, Clear History, and the outbox at once
  on one file database, cancels a share of them at random, some inside their
  transaction, and checks `PRAGMA integrity_check`, `foreign_key_check`, and
  that every stored alert and incident has its announcing event and every
  such event a stored row. `STRESS_SEEDS=<n>` runs that many fresh seeds,
  `STRESS_SEED=<n>` replays one, and `STRESS_OPS` sets the writers per seed.
- The alert outbox invariant harness
  (`tests/integration/test_alert_outbox_invariants.py`) runs the API routes,
  Clear History, retention, producers, and a real recorder on the shared
  connection at random interleaving points and cancels writers mid-transaction;
  `OUTBOX_SCHEDULES`, `OUTBOX_SEED`, `OUTBOX_STEPS`, and `OUTBOX_DB_POINTS` run
  longer batches.

## Schema Migrations

`sensor/src/squirrelops_home_sensor/db/migrations.py` holds every migration and
the runner, `apply_migrations`, which the sensor calls at startup before
anything else uses the database.

### How a migration is identified

A version number alone does not say which migration ran. During 2.3.0 testing
an unreleased local build registered its own migration as version 14 on a
2.2.1 database; later 2.3.0 builds saw 14 recorded, skipped their own 14 (the
name-probe tables), and the sensor failed on the missing tables.

So from version 14 on, each migration has an identity: its version, a name,
and a probe.

```python
@_migration(version=17, name="network_identity_pins", probe=_probe_v17)
async def _apply_v17(db: aiosqlite.Connection) -> None:
    ...
```

- The **name** is stable. Once any build, release or test, has shipped it, it
  never changes and is never reused.
- The **probe** returns what the migration creates that the database lacks
  (tables, columns, indexes, a rebuilt table's AUTOINCREMENT key), as short
  descriptions; an empty list means its schema is present. It checks only
  what stays true after every later migration: V23 rebuilds
  `alert_deliveries`, V24 rebuilds `idx_port_mappings_active`, and V26 rebuilds
  three tables, so the earlier probes do not ask for what those change.
- `schema_version` has a `name` column, added by the runner when missing. Rows
  from before it, and rows any other build writes with only `(version,
  applied_at)`, have a NULL name. Older builds can still record their versions.

Each migration runs as one write transaction (`RegisteredMigration`). A named
migration then runs its own probe and records its version and name in the
same transaction, so a migration that did not produce its schema is rolled
back, and a recorded name always means the schema was there when it was
recorded.

### The runner's rule

For each named migration, in ascending version order:

| `schema_version` row for its version | Probe | Runner |
| --- | --- | --- |
| none | not run | applies it |
| its own name | passes | skips it |
| its own name | fails | logs an error (the schema was changed outside the sensor) and applies it again |
| NULL name | passes | records its name without running it (an earlier 2.3.0 build applied it) |
| NULL name | fails | logs a warning (another build used the number) and applies it |
| another name | not run | logs a warning and applies it; its row replaces the other's |

A version the release does not list is left alone. What another build's
migration created (tables, columns) is never removed. Versions 1 to 13 have no
names: they are pending only while above the highest recorded version, as the
2.2.x runner had it.

Because a named migration can run on a database where it already applied,
every one of them must be idempotent: create with `IF NOT EXISTS`, add a column
only when missing, rebuild a table only when it lacks the new shape, and only
raise a sequence. It can also run after higher-numbered ones, so it must not
depend on their absence.

### Adding a migration

1. Take the next free version and a new name. Write the body idempotently and
   its probe, register it with `@_migration(version=..., name=..., probe=...)`,
   add it to `_MIGRATIONS`, and raise `SCHEMA_VERSION` in `db/schema.py`.
2. If it rebuilds or changes something an earlier migration created, check
   that the earlier probes still pass afterwards.
3. `tests/unit/test_migration_identity.py` runs every named migration twice,
   with its row missing, with its row unnamed, and with its row under another
   name, on a populated database, and checks that each probe fails before its
   migration runs and passes after. New migrations are picked up from
   `_MIGRATIONS`.

### Local and test builds

A build made for local testing must never take a version a release might use.
Give an unreleased migration a version from 9000 up
(`LOCAL_BUILD_VERSIONS_FROM`; no release migration takes one, and a test
enforces it) and a name of its own. The released runner ignores versions it
does not list, and when the feature ships it gets a real version and a probe;
a NULL or foreign row at that version can no longer block it.

### When a migration fails at startup

The sensor starts nothing else. It logs one critical line naming the version
and migration, writes the same line to `data/schema-migration-failed`, waits
`SCHEMA_FAILURE_RETRY_SECONDS` (five minutes), and exits with status 65
(`EXIT_SCHEMA_MIGRATION_FAILED`). launchd's `KeepAlive` then starts it again,
so the migration is retried every few minutes, not every `ThrottleInterval`.
The file is removed once the schema is current. The package's `postinstall`
clears a stale file before it starts the sensor and fails the install with
that line if the file appears during the startup handoff. Operator steps are in
the user guide under "The Sensor Will Not Start After an Upgrade".

### Upgrade tests

- `tests/integration/test_upgrade_from_v2_2_1.py` loads a 2.2.1 database
  (`tests/fixtures/sensor-v2.2.1-schema.sql`, created by the `sensor-v2.2.1`
  tag's own runner and checked against the tag when it is fetched) and
  upgrades it straight to the current schema. It also rebuilds the database
  that failed in 2.3.0 testing: the foreign version 14, then 15 to 22 and 23 to
  26 as the release candidates applied them, then the current runner.
- `TestUpgradeFromV13` in `tests/unit/test_migrations.py` upgrades a populated
  schema-13 database built by the current code.

---

## Architecture: Privileged Helper

The helper (`SquirrelOpsHelper`) is a Swift binary that runs as root via
launchd. It exposes two independent local channels:

| Caller | Channel | Authorization | Scope |
|--------|---------|---------------|-------|
| Python sensor | `/var/run/squirrelops-helper.sock` JSON-RPC | root or `_squirrelops` peer UID | Fixed privileged network operations |
| Signed macOS app | `com.squirrelops.helper.enrollment` XPC Mach service | Release app identifier, Team ID, Apple anchor, and console UID; exact root-installed app CDHash for explicit local tests | Forward one bounded CSR to the local sensor |

```
┌────────────────────────┐         JSON-RPC / Unix socket         ┌────────────────────────┐
│  Python Sensor         │───────────────────────────────────────►│  SquirrelOpsHelper     │
│  (runs as _squirrelops)│    /var/run/squirrelops-helper.sock    │  (runs as root)        │
│                        │◄───────────────────────────────────────│                        │
└────────────────────────┘                                        └────────────────────────┘
```

**Selected network RPC methods:**

| Method | Purpose |
|--------|---------|
| `runARPScan` | Discover devices on the subnet via ARP |
| `addIPAlias` | Publish an isolated virtual IP with a loopback /32 and scoped proxy ARP |
| `removeIPAlias` | Remove virtual IP alias |
| `setupPortForwards` | Configure pfctl rdr rules for privileged ports |
| `clearPortForwards` | Remove pfctl rules |

**Why a helper?** macOS requires root for raw sockets (ARP), `ifconfig` alias manipulation, and `pfctl` rules. Rather than running the entire sensor as root, only the helper runs privileged. Its socket is `root:_squirrelops` mode `0660`, and peer credentials are checked again after connection.

The app never receives access to the network-operation RPC channel. For local
enrollment it generates a Keychain-backed private key, sends a CSR through the
signed-app XPC service, and confirms the pending certificate over mutual TLS.
The app pins the helper's Developer ID requirement before resuming that XPC
connection; an explicit local-test package pins the exact root-installed helper
CDHash instead.
The sensor enrollment socket is not an HTTP or LAN listener and accepts only a
root peer. A source-built app cannot satisfy the production code-signing
requirement, so use the setup-key flow for ordinary source development. The
explicit local-test package is a separate controlled path: the package pins
its installed ad-hoc app requirement and assigns each build a fresh Keychain
namespace so it cannot trigger access prompts for an earlier build's private
keys.

TCP service scanning on macOS uses bounded, unprivileged connections directly
from the Python sensor. Passive DNS capture is not currently supported on
macOS and is not advertised by the helper.

PF development tests use injected command runners and `pfctl -n` for syntax
validation. They do not load rules. `PFListenerGuardTests` covers translation
tags, socket-owner UID checks, failed quarantine writes, state-cleanup retries,
and UID changes. The native CLT test runner needs an absolute test-bundle path
for app resource lookup. Live PF acceptance is a separate release gate.

**For the native Linux package**, see [Linux installer testing](LINUX_INSTALLER_TESTING.md).
The Debian package bundles a standalone CPython 3.12 runtime and locked wheels.
The target only needs systemd and the package's declared dependencies.

**On Linux/Docker**, the source Compose configuration runs the sensor as an
unprivileged UID on a private bridge with all capabilities dropped. Only the
constrained `network-helper` sidecar uses host networking and
`CAP_NET_RAW`/`CAP_NET_ADMIN`. Container publication remains blocked pending
independent review of that boundary; see [Release security](RELEASE_SECURITY.md).

---

## Debugging

### Helper not responding

```bash
# Check if the daemon is loaded
sudo launchctl print system/com.squirrelops.helper

# Check if the socket exists
ls -la /var/run/squirrelops-helper.sock

# View helper logs
tail -f /var/log/com.squirrelops.helper.log

# Restart the helper
sudo launchctl kickstart -k system/com.squirrelops.helper

# Reinstall from source
sudo bash scripts/dev-install-helper.sh
```

### Test helper connectivity manually

```bash
echo '{"jsonrpc":"2.0","method":"runARPScan","params":{"subnet":"192.0.2.0/24"},"id":1}' \
  | sudo nc -U /var/run/squirrelops-helper.sock
```

### Sensor shows 0 devices

The helper isn't running or isn't reachable. Check the socket and helper logs as above.

### Fill Capacity returns `{"deployed": 0}` or 503

- **503 with "Privileged helper is not running"**: Helper isn't installed. Run `dev-install-helper.sh`.
- **200 with `{"deployed": 0}`**: No eligible unrepresented source devices. Run scouts first to refresh service profiles, then use Fill Capacity.

### Sensor warnings about virtual IP alias failures

```
Failed to add IP alias 192.0.2.200 on en0
```

The helper isn't running or can't execute `ifconfig`. Reinstall and check logs.

---

## Build Pipeline

### Local builds

| Target | Command |
|--------|---------|
| Sensor (editable) | `cd sensor && uv sync` |
| App (debug) | `cd app && bash build-app.sh` |
| App (release) | `cd app && BUILD_CONFIG=release bash build-app.sh` |
| Installer (.pkg) | `bash scripts/build-pkg.sh` |

#### macOS 27 development-tool caveat

On the reviewed macOS 27.0 build (26A428), the available CLT macOS 27 SDK
referenced an unavailable SwiftUI macro plugin. The installed macOS 26.5 SDK
successfully compiled the app, helper, guest runtime, and all test targets:

```bash
cd app
DEVELOPER_DIR=/Library/Developer/CommandLineTools swift build \
  --sdk /Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk \
  --scratch-path .build/ui-refresh --build-tests \
  -Xswiftc -plugin-path \
  -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing
```

Both build scripts now resolve the output with `swift build --show-bin-path`
using the same configuration, architecture, SDK, and scratch directory as the
compilation. They do not fall back to an older output directory. To assemble a
release app with the SDK verified on this Mac, run from the repository root:

```bash
DEVELOPER_DIR=/Library/Developer/CommandLineTools \
SQUIRRELOPS_SWIFT_SDK=/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk \
SQUIRRELOPS_SWIFT_SCRATCH_PATH=.build/final-readiness-release \
BUILD_CONFIG=release bash app/build-app.sh
```

`SQUIRRELOPS_SWIFT_SDK` is optional; the selected toolchain's default SDK remains
the default. `SQUIRRELOPS_SWIFT_SCRATCH_PATH` defaults to `app/.build`; relative
values are resolved from `app/`. To query an existing build without rebuilding
or signing it, use the same environment with
`bash app/build-app.sh --print-bundle-path`. The package builder uses this query
and inherits both options. Preserve needed previous package artifacts before
running it: `build-pkg.sh` cleans `build/pkg`.

The local release app bundle was built successfully with these options. That
does not establish signed-installer or upgrade acceptance. Do not substitute a
stale app from another directory or disable package checks. Xcode license
acceptance is a separate operator action; these tests did not accept it.

### Studio Mini guest

The guest runtime records bounded internal relay checkpoints for listener
activation/readability, TCP acceptance before the MainActor handoff, guest
connection setup, first reads, EOF and I/O failures. The sensor writes validated
records to its existing private rotating log as `Guest relay checkpoint ...`.
These are diagnostics, not decoy hits, authentication evidence or proof that
the client received a response.

Diagnostics use a separate asynchronous stderr channel, capped at 512 records
plus a truncation marker per guest process. Exhaustion never limits connections
or suppresses ordinary hit telemetry. A fresh host-only marker distinguishes
runtime checkpoints from guest console text; it is not sent into the persona
or guest and is redacted from the retained stderr tail. Records contain fixed
stage/direction labels, service port, per-process connection ID, sequence and
numeric errno only. No peer names, file contents, credentials or exception
descriptions are logged. Correlate sequence/connection IDs within one process,
not across a restart. Asynchronous records are best effort near process exit.

`RuntimeDiagnosticsTests` exercises real loopback `TCPListener` sockets,
pre-MainActor checkpoints and blocked diagnostic sinks. `SocketRelayTests`
checks instrumented byte parity and setup-failure cleanup.
`test_deep_deception_guest_runtime.py` covers validation, log redaction, chunk
framing, guest-console spoof rejection, log budgets and restart reset. These
local tests do not establish the Mini's PF/content-filter/VSOCK LAN behavior.

Classic lifecycle ownership is an explicit allowlist: `file_share`,
`dev_server`, and `home_assistant`. Resume, profile changes, deferred recovery,
capacity checks, and manual controls must leave `deep`, `mimic`, and unknown
families untouched. Unknown types must not fall back to the HTTP file-share
factory. The API still lists all decoy families.

Run the persisted-state regression before accepting a restart or upgrade fix:

```bash
cd sensor
uv run pytest tests/integration/test_classic_decoy_ownership.py \
  tests/integration/test_deep_decoy_orchestrator.py \
  tests/unit/test_packaged_decoy_restart.py -q
```

The deep lifecycle test closes and reopens a real SQLite database, optionally
replays migrations, then runs classic startup before deep startup. Guest,
alias, and forwarding operations are fakes. It checks that enabled Studio
services resume, stopped hosts remain stopped, and planted credentials persist.
This is not evidence of a successful macOS installer upgrade or LAN reachability.

After expanding the exact candidate installer with `pkgutil --expand-full`,
set `SQUIRRELOPS_TEST_SENSOR_PYTHON` to its
`sensor.pkg/Payload/Library/SquirrelOps/sensor/python/bin/python3.12` and run
`tests/unit/test_packaged_decoy_restart.py` again. The test launches that
interpreter with `-I` and verifies the imported module is inside the extracted
runtime, preventing the checkout from masking a stale package.

The deep-decoy guest is an architecture-specific release input. Build it with
Docker Buildx, then pass the exact directory to the app builder:

```bash
bash guest/studio-mini/build-guest.sh "$(uname -m)"
python3 scripts/verify-guest-bundle.py \
  "guest/studio-mini/build/$(uname -m)" \
  --architecture "$(uname -m)"
SQUIRRELOPS_GUEST_BUNDLE="guest/studio-mini/build/$(uname -m)" \
  bash app/build-app.sh
```

The base image must match the exact digest in
`guest/studio-mini/package-inputs.lock.json`. That lock also pins the retained
APK archive and each package's bytes for both architectures. Builds validate
archive contents, verify Alpine package signatures, and install with networking
disabled. `packages.lock` checks the complete installed inventory;
`packages.world` preserves the original top-level package requests. There is
no fallback to live package repositories. Missing unpublished archives stop
the build; use `SQUIRRELOPS_GUEST_PACKAGE_ARCHIVE` for an explicit local archive
subject to the same checks. The current lock, used from Home 2.1.1 through 2.3.0, uses the immutable
[guest-inputs-20261003-v1 prerelease](https://github.com/rocketweb/squirrelops-home/releases/tag/guest-inputs-20261003-v1).
That separate build-input publication includes both APK archives, a source
companion, notices, an inventory, and a checksum manifest bound by its signed
tag. It is not an installer release.

See the [guest build instructions](../guest/studio-mini/README.md) for the
maintainer-only online capture workflow and review requirements. Refreshing
packages requires both clean offline builds and a new ARM64 guest runtime test,
not merely accepting an inventory diff. The required Supply Chain CI check now
depends on both architecture builds. The Home release
workflow builds both ARM64 and x86_64 guest bundles on Linux, downloads them
into the macOS job, selects the package architecture, and validates the copied
app resource before signing.

The x86_64 guest build is build coverage, not Intel Mac release support.
The supported Home 2.4 macOS package contains the ARM64 app, native runtime,
and guest. Perform macOS runtime and installed-package acceptance on Apple
Silicon; Intel execution is not a release gate for this ARM64-only release.

The guest builder stages the root filesystem outside Docker's injected `/etc`
mounts, then installs the reviewed `guest/studio-mini/network/` files. Bundle
verification checks the actual gzip/newc contents for persona-consistent local
hostname resolution and loopback-only DNS. Do not replace this check with a
manifest hash check: a correctly hashed archive can still contain builder DNS.
The guest keeps zero network devices and no external resolver.

`sensor/tests/unit/test_guest_network_packaging.py` covers identity consistency,
builder leakage, duplicates, links and malformed archives. The opt-in
`sensor/tests/integration/test_guest_resolver_live.py` uses the same runtime and
bundle environment as the live test below. It measures fresh Samba negotiation
and synthetic authentication before any SMB warmup, checks DNS identity fields,
and requires completion within five seconds. It also verifies guest-local name
resolution and an SMB file roundtrip. This is local loopback evidence, not a
Mini LAN, PF, filter or installed-upgrade acceptance result.

For a local live acceptance, build the guest and the debug app as shown above,
then run the opt-in test. The debug app builder ad-hoc signs the nested runtime
with only `app/entitlements/deception-guest.entitlements`; release signing is a
separate Developer ID step.

```bash
cd sensor
SQUIRRELOPS_DECEPTION_RUNTIME="$(BUILD_CONFIG=debug bash ../app/build-app.sh --print-bundle-path)/Contents/Library/Helpers/com.squirrelops.deception-guest" \
SQUIRRELOPS_GUEST_BUNDLE=../guest/studio-mini/build/arm64 \
uv run pytest tests/integration/test_deep_deception_live_guest.py -q -s
```

When querying either bundle path, keep the same SDK, scratch directory,
architecture, and toolchain environment used for its build.

This opt-in test boots the real VM, authenticates an install-specific SSH
login, runs the macOS persona commands, exercises SFTP read and write behavior,
and uses a real SMB client to list shares and read, write, and delete a bounded
file through Samba. It also verifies that a host-only canary is absent, the
guest exposes no network interface beyond loopback, and both relayed protocols
emit connection telemetry. It also reads the guest's authentication log
channel and checks that every accepted SSH and SMB login maps back to exactly
one client connection. The SMB client is a development-only dependency and
does not enter the sensor distribution.

The same test checks SMB responses after a client write-side half-close,
repeated authenticated SSH and SMB close-and-reconnect cycles beyond the
16-slot pool size, and clean runtime exit while both protocol sockets are open. It uses loopback
listeners in a disposable VM, not the installed sensor or its virtual IPs.
`SocketRelayTests` separately exercises deterministic delayed workers,
exact-once descriptor/lease release, cancellation, and concurrent byte parity.

The follow-up availability test adds unauthenticated banner grabs, failed
passwords followed by a valid login, and a full 16-slot pool. It leaves one
client silent after the guest closes, then checks that the real 30-second
half-close deadline restores that slot and records capacity rejection exactly
once. Guest connection setup is bounded at 10 seconds. Unit tests cover late
callbacks, blocked writers, deadline cancellation, and responses that continue
past the idle interval while making progress.

Cross-device Finder and `smbutil` acceptance through the production virtual IP
and packet-filter rules, Time Machine discovery, Bonjour discovery from another
LAN device, and signed-package containment remain mandatory manual deception
review checks before a release is approved.

For standalone Mac testing, the debug build of `app/build-app.sh` creates a
fresh local-test UUID and signs the bundle ad hoc. Run the builder once, then
reopen that same bundle for every switch and relaunch check. Use
`bash app/build-app.sh --print-bundle-path` with the same build environment to
find it without rebuilding. Never copy the marker to a different build.
A new signature accessing the old items can trigger a login Keychain password
dialog for each certificate and key. A rebuild starts unpaired. The marker
alone does not authorize the debug app to use the installed enrollment helper.

An explicit local-test package requires `SQUIRRELOPS_LOCAL_TEST_BUILD=1` and
the one-time root-owned opt-in printed by the builder. The build writes a UUID
into the app's local-test marker. That UUID is used only to isolate test
Keychain items. Release builds have no marker and continue to use the stable
`io.squirrelops.home` Keychain service.

The local-test marker also tells the helper to bind its enrollment Mach service
to the exact designated requirement of the root-owned app in `/Applications`.
The helper fails closed if that requirement is not a single ad-hoc `cdhash`, or
if the installed bundle or marker can be changed by a non-root user. Release
packages always use the fixed Developer ID requirement.

The sensor package postinstall allows up to 45 seconds to observe either two
valid health responses or one stable launchd-owned sensor PID. Persisted mimic
recovery can exceed macOS's 600-second component-script limit, so it continues
under launchd after that verified handoff. Do not increase the script wait to
cover decoy count. Doing so can make an otherwise healthy upgrade fail when
PackageKit terminates the script.

The Build Local Sensor setup view treats that handoff as initialization, not a
failure. It probes localhost every three seconds for up to 20 minutes, displays
exact elapsed time, and pairs as soon as the authenticated API is available.
Keep the timeout policy in `LocalSensorStartupPolicy` so setup tests can verify
the boundary without sleeping. The view must retain the remote-sensor path
while local recovery is in progress.

The source Linux Compose file deliberately has no guessed LAN. Set the directly
connected private CIDR and host IPv4 address explicitly. Replace both example
values with the ones for your host.

```bash
cd sensor
SQUIRRELOPS_LAN_IP=192.168.1.12 SQUIRRELOPS_SUBNET=192.168.1.0/24 docker compose up --build
```

### Release workflow

Releases are manual deployments from protected `main`. Pushing a tag does not
run publication code. The workflow requires the operator to enter an existing
protected tag and its full commit SHA, then verifies both against `main`.

Every publishing job uses the protected `release` environment. Component
identity and distribution releases are intentionally separate:

1. A protected `app-vX.Y.Z` tag identifies the exact app component source.
2. `Release Sensor` verifies `sensor-vX.Y.Z` and builds native amd64 and
   arm64 Debian packages. The protected publisher attests the packages,
   checksums, source archive, metadata and verification guide. A sensor tag
   alone also serves as the embedded component identity for Home.
3. `Release Home Distribution` verifies `home-vX.Y.Z`, confirms that the
   embedded app and sensor source exactly match their existing component tags,
   and builds the signed and notarized macOS package.
4. Both paths check that their component version sources, GitHub-verified
   signed tag, commit, and protected `main` agree.
5. Both require release immutability, the pinned reviewed tag-ruleset revision,
   and the independently reviewed release environment
6. Each generates `SHA256SUMS`, component release metadata, canonical verification
   instructions, and, for Home releases, the exact
   `squirrelops-home.rb` Homebrew cask candidate and all three third-party
   source/inventory/notice companions
7. Each uploads and attests every asset on a draft release
8. Each verifies GitHub's asset digests and publishes the immutable release last

The workflow does not publish the source-only macOS installer, use PyPI, write
to `main`, update the website, or update a Homebrew tap. GitHub's editable
release description only points readers to the checksummed and attested
`RELEASE-VERIFICATION.md` asset. Website and Homebrew changes are separate
reviewed pull requests based on `release-metadata.json` and the attested cask
candidate.

Every Home package build runs `scripts/prepare-third-party.py` on the staged
ARM64 guest and Python environment. It verifies complete source coverage and
copies notices and an inventory into the sensor payload. The source archive,
inventory and notices are written beside the installer in `build/pkg/output/`.
Keep those companion files with a local test installer. Release preparation
requires `--third-party` to point to that directory; changed or missing files
stop publication. Source downloads are cached by SHA-256 under
`build/third-party-cache/` and reverified on every use. The large source archive
is not installed on the user's Mac. See [third-party notes](THIRD_PARTY.md).

For a source-lock refresh, retain exact missing Alpine origin/commit pairs with
`scripts/retain-alpine-sources.py --inventory <reviewed-origins.json> --output <new-directory>`.
The inventory has an `origins` array of `origin` and `commit` objects. Only a
reviewed source-free recipe may set `recipe_only: true`. The capture never
executes APKBUILD or uploads anything. Review its recipe Git-blob and source
SHA-512 evidence before updating `third-party/sources.lock.json`. Release builds
consume that checked-in lock; they never regenerate it from live upstream data.

Release builds fail closed if signing, notarization, immutability, or
environment approval is missing. Configure all controls in
[Release security](RELEASE_SECURITY.md) before tagging a release.

Before tagging:

Complete the [signing identity preflight](RELEASE_SECURITY.md#signing-identity-preflight).
The repository's Rocket Web tagger address must be present on the selected GPG
key and verified in its GitHub registration. Local signature validity alone is
not enough. Preserve published tags if an identity mismatch is discovered.

```bash
# Update only the versions whose shipped components changed:
# VERSION (Home distribution), APP_VERSION, sensor/pyproject.toml,
# sensor/uv.lock, scripts/install.sh, PreviewData, documentation, and notes.
git diff --check
cd sensor && uv lock --check && uv run pytest && uv run ruff check .
cd ../app && swift test
cd ..

# Confirm main is current, then create the applicable protected signed tag.
git fetch origin
test "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)"
git tag -s app-vX.Y.Z -m "SquirrelOps Home App X.Y.Z"
git push origin app-vX.Y.Z
git tag -s sensor-vX.Y.Z -m "SquirrelOps Home Sensor X.Y.Z"
git push origin sensor-vX.Y.Z
# After applicable component identity and release gates are verified:
git tag -s home-vX.Y.Z -m "SquirrelOps Home X.Y.Z"
git push origin home-vX.Y.Z
```

Before dispatching, run the remote tag-object and signature verification in
[the Home release procedure](RELEASE_SECURITY.md#home-release-procedure).
Stop if any tag is not GitHub-verified or its object or target differs from the
reviewed record. The Home tag must target the reviewed release commit;
unchanged component tags may target older commits, but their embedded source
must match the workflow's component-source checks.

Do not dispatch `Release Sensor` while Linux publication is blocked. The Home
workflow verifies both component tags but does not publish a Linux image.
When both publication paths are approved and needed, verify the Sensor release
before dispatching Home.
After publication, verify each immutable release and attestation. Verify the
package digest and notarization for Home releases and both Debian package
digests and source archive for Sensor releases before opening website and Homebrew promotion pull requests.
