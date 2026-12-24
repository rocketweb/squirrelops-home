# Notification relay

The sandbox accepts explicitly allowlisted Mac and Linux lab senders. Only the development
iPhone app includes the lab enrollment controls. The relay never forwards
management traffic. The legacy Vercel endpoint in `api/push.ts` is separate
and excluded from the container. Never use its shared credential for this protocol.

## Local verification

Run from the repository root with Node 26.12, npm, uv and Xcode installed.

```sh
(cd relay && npm ci --ignore-scripts && npm run typecheck && npm test && npm audit --omit=dev)
(cd sensor && uv sync --locked && uv run --locked pytest tests/unit/test_phone_wire.py)
(cd sensor && uv run --locked python ../relay/test/loopback.py)
(cd sensor && uv run --locked python ../relay/test/loopback.py --production-fixture)
swift test --package-path wire/swift
docker build --platform linux/amd64 --provenance=false -t squirrelops-relay:sandbox relay
```

The loopback test generates isolated keys, a temporary store, and synthetic
Apple responses. It exercises signed requests, challenge proof, six-digit
comparison, activation, a WebSocket, decryption, an acknowledgment and
deletion. The optional `--keychain` argument exercises the Mac lab signer
without sending its private key to Python or connecting to Apple.

## Production relay

Production uses `fly.production.toml`, a separate app, APNs key, database,
volume, sensor signer and device receipts. A production build will only
offer enrollment with a production sensor. A matching capability means the
sensor has an identity. It does not certify relay access or delivery.

1. Keep `PRODUCTION_ENROLLMENT=disabled`. Validate the manifest with
   `fly config validate --strict --config fly.production.toml` in `relay/`.
   Check the app is `squirrelops-push-production` and the only attached
   volume will be encrypted `relay_production_data` in the primary region.
   Deploy one writer. Never mount a sandbox copy as `/data/production.sqlite`.
   The relay verifies the SQLite application ID before migration.
2. For an authorized, isolated Linux sensor, check `sudo squirrelops phones list`.
   If unconfigured, run `sudo squirrelops phones identity --environment production`.
   Record only the compressed public key in the approved sender inventory.
   Restart the sensor and verify the same identity and environment. Provisioning
   alone starts no delivery. An existing sandbox identity cannot be repurposed.
   Preserve its store and pairings. Use a distinct sensor for production.
3. Register a Production, Topic Specific APNs key for `io.squirrelops.iphone`.
   Keep the download in protected storage. Only after approval, pass
   `PRODUCTION_APNS_TEAM_ID`, `PRODUCTION_APNS_KEY_ID`,
   `PRODUCTION_APNS_KEY_BASE64` (the complete PEM encoded once) and
   `PRODUCTION_SENDERS` through a private pipe to
   `fly secrets import --stage --app squirrelops-push-production`.
   Senders are 1 to 128 unique lowercase compressed public keys separated
   by commas without whitespace. Do not copy a sensor private key or reuse
   sandbox credentials. Verify secret names without printing values.
4. Build locally and pass the image ID to `bash test/check-image.sh`.
   This offline check uses generated credentials, starts the packaged
   entrypoint, checks non-root operation, SQLite and PROXY v1, then restarts.
   Record the image ID and registry digest. After approval deploy that digest
   with `--config fly.production.toml --app squirrelops-push-production --ha=false --strategy immediate`.
   Verify the running digest, volume, app and machine count. Keep logging to
   aggregate counters. Never log tokens, request bodies, routes or IP addresses.
5. Verify ownership, DNS and the certificate for `push.squirrelops.io` before
   sending data. The edge terminates TLS on TCP 443 with HTTP/1.1 and PROXY v1.
   Confirm HTTPS `/health` returns 200. It tests database access only.
   Keep new enrollment closed until authorized. A closed relay rejects new
   requests, claims, completion and approval. Existing routes can still
   deliver, renew and be removed.
6. For approved acceptance only, pin the intended sender, enable enrollment
   in a reviewed deployment, and verify a distribution-signed app and extension.
   Check a fresh Apple challenge, owner approval, encrypted notification,
   generic locked banner, offline tap, authenticated evidence, token change
   and removal. Check the route stays gone across restart. Close enrollment
   again after acceptance. Do not equate provider acceptance with receipt.

For a suspected signing failure, close enrollment and inspect aggregate
results. A 400 BadDeviceToken may indicate an environment mismatch. Only
410 removes the matching token generation. For emergency suspension of
**all** delivery, disable automatic start and stop the machine. Confirm
the endpoint stays offline and direct sensor management still works.
Restore only after reconciling route deletions and generations, verifying
the approved digest and rechecking credentials. Rotate with a fresh
production-only key for the same topic. Replace the key ID and material
together, prove a fresh delivery and retire the previous key after approval.
Never fall back to sandbox. Volume snapshots alone do not satisfy the
replicated backup and restore requirement. Complete the recovery, privacy
and release checks below before opening public enrollment.

## Self-service enrollment

The production manifest keeps enrollment disabled and the public limit at
zero. Staging a new image does not authorize changing either value. Verify
the effective configuration on the running writer after any approved change.
Sandbox accepts only its configured senders.

| Production enrollment | Public limit | New invitations |
| --- | --- | --- |
| disabled | any | Closed, including completion and approval |
| enabled | 0 or omitted | Pinned senders only |
| enabled | 1 through 100 | Pinned senders and bounded self-service |

The public limit counts distinct senders with active routes, including
pinned senders. Pinned senders retain their separate exception. Keep their
number small. The server allows 128 simultaneous WebSockets including those
still authenticating. Reserve capacity for replacement connections. Begin
with a small cohort. Do not infer a sustained capacity from the loopback test.

On native Linux, use `sudo squirrelops phones list`. Only on an
unconfigured host, use `sudo squirrelops phones identity --environment production`.
The private key stays local. No manual sender upload is needed for public
admission. A public sensor must sign its enrollment request. Registration
requires the challenge delivered to the Apple token, an encrypted claim,
and the original sender's signed approval of that exact claim. The sensor
requires a separate approver. A valid challenge proves receipt, not purchase.

Invitation slots expire after ten minutes. A pending request cannot reserve
a delivery slot. Capacity is checked again in the approval transaction.
The eight-route limit per sender, per-source and per-token limits and
one connection per active sender apply. Public grants belong to individual
routes. Closing enrollment keeps existing delivery, removal and token
rotation working. To pause admissions, disable enrollment and restart with
the same volume and verified image. Check an existing route and verify that
a new invitation is rejected. The public cap alone does not revoke routes.

### Expiry and deletion

An approved registration expires after 30 days without an authenticated
sensor connection. Round the deadline up to the next UTC hour to limit
writes. An authenticated beat renews eligible routes for that sensor.
Initial approval and the first v4 migration also establish a deadline.
Phone token replacement, app activity, restart and recovery never extend it.
After expiry the route cannot deliver, renew or reserve a slot. Cleanup runs
at startup and every 30 seconds while online. Foreign keys remove dependent
public grants, pending rotations and rate history. Enroll again for alerts.
Direct sensor pairing is independent.

Invitation state lasts at most ten minutes before becoming unusable. The
relay keeps signed request nonces for 601 seconds and push rate history
for up to 24 hours before normal cleanup. Deletion removes a live grant
immediately when the relay accepts it. Offline cleanup must be retried.
Backup copies and the isolated migration snapshot require a separately
verified disposal schedule. Confirm that schedule before publishing
retention terms or taking public registrations.

## Replication and restoration

The image pins [Litestream 0.5.21](https://github.com/benbjohnson/litestream/releases/tag/v0.5.21)
by archive checksum. The [Tigris configuration](https://litestream.io/guides/tigris/)
uses a separate private bucket in the same Fly organization. Use a
dedicated, bucket-scoped credential. Never attach a bucket automatically
to the live Fly app. That can restart the writer. Do not mix sandbox,
drill and live replica objects. Treat the replica as sensitive. It includes
provider registrations, identity metadata, challenge state, token hashes
and sealed warnings. Confirm access policy, storage encryption, deletion,
retention and residency before uploading registrations.

Require US-only recovery storage. Before a drill or credential staging,
use a private multi-region bucket with location constraint `usa`. Use
the same bucket and credentials throughout the preflight and drill. In a
private process with `BUCKET_NAME`, `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` supplied from the credential store, run
`python ops/check_storage.py` with boto3 installed. The check reads
location, policy and ACLs and verifies anonymous listing is forbidden.
A bucket-only read-write key can be denied the administrative ACL read.
In that case verify the exact bucket in the organization dashboard. Check
private access, disabled object ACLs, owner-only membership and no external
sharing. Record the check and use `--reviewed-sharing` for this operation.
It covers only a denied ACL read. Never use an admin key for replication.
Any other failure stops the operation. Verify lifecycle, retention and recovery
separately. Never attach a default global bucket to the writer. Keep the
operator check outside the runtime image.

1. Keep admissions closed. Record the current image digest, release flags,
   active count, schema version and rollback owner. Test the new image against
   a disposable fixture first. Keep one writer and use the existing volume.
   A missing, unrecognized or empty production database stops startup.
   For an approved v2 upgrade only, set `PRODUCTION_UPGRADE_FROM=2` on a
   single closed deployment without replica credentials and with cap zero.
   Use 3 only for a known v3 source. The process verifies the SQLite online
   backup at `/data/production.sqlite.before-v4/previous.sqlite` before
   applying the public grant and expiry changes in one transaction. A prior
   backup directory blocks retry against an old schema. Investigate before
   proceeding. Verify `migration_backup_verified`, schema 4, unchanged grant
   count and type, existing delivery and health. Remove the upgrade flag
   before configuring replication. Record a disposal deadline for the copy.
2. Separately stage the three production secrets
   `PRODUCTION_REPLICA_BUCKET`, `PRODUCTION_REPLICA_KEY_ID` and
   `PRODUCTION_REPLICA_SECRET` via a protected pipe. No partial set is
   valid. Start only on the existing, verified writer database. Ensure
   there is a single writer and no other process using the replica prefix.
3. The non-root supervisor passes only storage credentials and runtime settings
   to the backup process. Initial sync and a matching positive transaction
   number from the running daemon gate admissions. Continuous sync
   targets 60 seconds between uploads when dirty. Daily snapshots target
   seven days of retention. Let Litestream expire snapshots and associated
   increments together. Do not configure an independent age-only object
   rule that could remove part of an active restore chain. Neither interval guarantees a recovery point
   or hard deletion deadline. Check actual object age, compaction and lifecycle.
   See [Litestream configuration](https://litestream.io/reference/config/).
4. Verify `replication_verified`, a new remote transaction after a controlled
   change, then an independent restore. Every minute a private local socket
   check requests a synchronous flush. A missing socket, 25-second probe
   timeout, mismatched position, backup error or unexpected process exit
   latches admissions closed and emits `replication_check_required`.
   Keep serving existing routes. Investigate and restart after verification.
   HTTP health checks SQLite, not replica freshness. Monitor storage separately.
5. Run the offline drill with `LITESTREAM=/path/to/litestream node test/replica-drill.ts`
   from `relay/`. CI also exercises the packaged Linux binary without a
   network. Repeat against separate object storage using only synthetic data
   before accepting the production path. Test token replacement and deletion
   across a restart. Verify storage cost and recovery time.

The additional loopback S3 rehearsal uses disposable credentials and the
same configuration generator with a local endpoint and path-style addressing.
Run from `relay/` using an absolute path to the pinned binary.

```sh
LITESTREAM=/path/to/litestream uv run --no-project --with 'moto[server]==5.2.7' python test/object-drill.py
```

This verifies object upload, restoration, deletion and generation changes
against an emulator. It does not establish cloud access, retention or cost.

### Verify the closed production replica

After the US placement and privacy preflight, confirm the approved single
writer is in the US, enrollment is disabled, the public limit is zero and
the relay reports `replication_verified`. Use an authenticated Fly CLI and
the sensor Python environment. Set `BUCKET_NAME` to the reviewed US bucket.
Only run the following sequence when authorized to write one short-lived
replay record and restore the database in memory on the writer.

```sh
# From relay/
proof_dir=$(mktemp -d)
proof="$proof_dir/status.sha256"
../sensor/.venv/bin/python ops/verify_production.py mark --proof "$proof"
# Allow a sync interval, then require the marker in both copies.
../sensor/.venv/bin/python ops/verify_production.py present --proof "$proof" --bucket "$BUCKET_NAME"
# After the ten-minute replay window, sweep and subsequent sync, repeat.
../sensor/.venv/bin/python ops/verify_production.py expired --proof "$proof" --bucket "$BUCKET_NAME"
```

The first command signs a status request for a random, nonexistent route
with a disposable key. It saves only a hash of the public identity. Reuse
that same file for both checks. An absent marker alone proves nothing.
No notification or registration is created. Record both successful results
and the time of each. Stop on failure and check writer health, memory,
storage access, the sync position and temporary directory cleanup.

The restore command runs as the relay user using the writer's existing
bucket credentials. It reads the replica into a private RAM directory,
checks SQLite integrity and foreign keys, takes a separate online snapshot
and compares registration state. It repeats reconciliation without a trusted
snapshot to verify that no route is reactivated. It removes the temporary
copies and returns counts and elapsed time. This exercises data recovery
on a healthy writer. A lost writer requires the separate procedure below.
Check the age of production snapshots after a full retention cycle.
The isolated `test/retention-drill.mjs` shortens the intervals to test
pruning and a subsequent restore without production data.

### Quarantine a restore

Stop all writers and freeze changes. Keep admissions closed and prevent
provider traffic in recovery. Work in a private directory with umask 077.
Use a read-only recovery credential for the storage download. Use the
same endpoint, bucket, region and path as the supervisor. Download into
a new file with `litestream restore -config private.yml -o raw.sqlite /data/production.sqlite`.
Never serve that file directly.

Reconcile against a separate, trustworthy, current v4 database taken
after the last accepted mutation. Never substitute a second copy of the
replica. The tool can check integrity, environment and equality. Only
the operator can establish freshness and independence.

```sh
node src/recovery.ts raw.sqlite reviewed --frozen-current frozen.sqlite
```

The output directory must not exist. Only exact matches for route, sender,
token target, generation, secret hashes and grant type survive. Rate history
and unexpired nonces come from the current database. Retain only unexpired
registrations and take their deadline from that same authority. Pending invitations,
token replacements and held outage notices are discarded. A sender must
refresh its notice before silence detection resumes. Review the aggregate
retained, discarded and missing counts. Investigate every discrepancy.

When current ownership or deletion history cannot be established, require
new approvals for everyone. The following command prepares an empty
registry without changing either input or the live store.

```sh
node src/recovery.ts raw.sqlite fresh --discard-routes
```

Before any separately approved cutover, verify the candidate offline,
use a fresh replica destination and wait out the full 601-second signed
request replay window if nonce history was lost. Validate route removal,
changed registrations, one allowed delivery, outage grace and direct
management without the relay. Keep the previous volume quarantined.
Rollback requires a matching image and reconciled database. After new
writes, never roll back to a stale backup to bypass reconciliation.

### Reverse a closed v2 or v3 migration

Pause the writer, verify enrollment stayed closed throughout, and take a
fresh, frozen SQLite online backup of the current v4 database. Keep that
backup, the original migration snapshot and the matching verified v2 or v3 image.
With the candidate tools offline, use a new private destination.

```sh
node src/writer.ts --rollback-closed frozen-v4.sqlite previous.sqlite rollback
```

The original snapshot determines the target schema. A v3 rollback keeps
the empty public admission table. Any public route in the frozen writer
or the v3 snapshot blocks rollback. The tool rejects unexpected grants, uses current tokens and
deletions, and discards expired routes, pending approvals and rotations.
Check the output against the frozen writer. Only after cutover approval,
install the complete output database on a clean volume with no stale WAL,
keep enrollment closed and verify the prior image with that volume. Maintain
the original v4 volume in quarantine. The old image cannot enforce the new
expiry policy. Use this only for a short rollback before public admission.
Once public registration begins, use a compatible v4 image and reconcile
the current registry before restoring delivery.

## Sandbox deployment

Use only the sandbox app specified in
`fly.toml`. Provision one encrypted 1 GB volume named `relay_data` in the
primary region. Route TCP 443 via managed TLS and PROXY v1. Verify both
ownership and TLS before use. Only the HTTP/1.1 handshake is supported.
Do not publish the raw internal port. The service consumes the proxy header
for short-lived limits and rejects unframed traffic.

Use a topic-specific sandbox APNs key for `io.squirrelops.iphone`. Keep it
in Keychain. Stage `APNS_KEY_BASE64`, `APNS_KEY_ID`, `APNS_TEAM_ID` and
`SANDBOX_SENDER` with `fly secrets import --stage` through a private pipe.
The first field is the Base64 encoding of the entire PEM file. The sender
field contains only the lowercase hex compressed P-256 **public** key from
the lab signer. The optional `SANDBOX_LINUX_SENDER` pins a second compressed
public key, generated on the Linux test host. The private key stays there.
Keep all credentials out of Docker build arguments, shell
history, captured output and version control.

Build the signer once on the test Mac. Preserve the same binary and
Keychain entry for subsequent tests.

```sh
mkdir -p build/iphone
swiftc relay/test/SandboxKey.swift -o build/iphone/SandboxKey
```

Stage a locally verified image with `fly deploy --local-only --build-only --push`
from `relay/`. Compare its registry digest with the tested image. Deploy
the approved immutable image to one machine.

```sh
cd relay
fly config validate
fly deploy --image "$APPROVED_IMAGE" --ha=false --strategy immediate
fly status
fly certs check push-sandbox.squirrelops.io
curl --fail --silent --show-error https://push-sandbox.squirrelops.io/health
```

The process drops root privileges before loading the service. SQLite
migrations run transactionally on the mounted volume before the listener
starts. Schema v2 records the attempt count and next retry time for each held outage warning. Back up v1
before upgrading. A v1 binary cannot open a v2 volume. Each notice gets
up to four attempts, with delays of at least 30, 60 and 120 seconds or
longer if the provider requests it. Permanent refusal discards the notice
and preserves the route. An unknown schema version stops startup. A healthy
response has status 200 and an empty body. Verify single-machine placement,
the attached volume and signed sandbox enrollment separately. An issued
certificate alone says nothing about machine readiness.

## Linux test path

Run `PYTHONPATH=sensor/src sensor/.venv/bin/python relay/test/linux_sensor.py local`
to exercise the real Critical alert recorder with a synthetic finding in a
temporary database. The loopback test passes the encrypted alert through the
real WebSocket listener and APNs adapter with a simulated Apple response.

For physical testing, use the private launcher on the test Mac. It runs
the staged test under the unprivileged sensor account. Use a private
terminal. Never capture the QR, six digits or tokens. The launcher takes
`probe` for a signed enrollment and cancellation plus a TLS WebSocket
challenge, `send` for the interactive test and `cleanup` after interruption.
The test directory must be owner-only. It contains a dedicated sandbox
signing key and independent test storage. Keep it outside the installed service.

Follow step 1 below, scan the invitation, then enter the six digits shown
on the phone into the Linux prompt. Leave the terminal connected. Check
for a labelled delivery test and a simulated Critical finding, including
the generic locked banner and the decrypted history after unlocking.
Type `REPEAT` in the terminal to send another pair of labelled test alerts.
Type `DONE` and press Return to remove the route. Use **Remove alerts**
on the phone to erase the local test registration. Normal sensor pairing
is independent. Never point the fixture at a monitoring database.

## Paired Linux sensor in development

The native development sensor starts without recipients. On a dedicated
test sensor, `sudo squirrelops phones identity --environment sandbox` provisions
a signing key in its secret store and prints its public identity. Without
`--environment`, `identity` only reads an existing identity. The sandbox
must explicitly allowlist that identity before enrollment. Provisioning
does not add it to the relay or start delivery. Never copy a lab key into
a production sensor or share a signer between running sensors.

Use the [iPhone enrollment flow](../docs/USER_GUIDE.md#pair-an-iphone-with-a-linux-sensor).
The phone calls the sensor over mutual TLS and the relay sends the Apple
challenge. The administrator compares the number shown by
`sudo squirrelops phones confirm` with the recipient's number and types
`APPROVE` or `CANCEL`. Never put the number in a command argument.
Check `sudo squirrelops phones list` for pending requests and delivery status.
Use `sudo squirrelops phones remove ID` to stop delivery without revoking
management. The last removal stops background delivery. The sensor retries
pending cleanup automatically, including after restart. Confirm with the
list command. Use `sudo squirrelops phones cleanup` to retry immediately. Pending cleanup can leave a missed check-in
warning at the relay until it expires. Separately use
`sudo squirrelops clients list` and `sudo squirrelops clients revoke ID`
for lost management credentials. Check independently invited phones too.

## Physical iPhone test with the alternate Mac sender

1. Install the development-signed app with its extension over the existing
   build. Choose **Receive alerts only** from Settings or the welcome
   screen. Allow notifications.
2. In a private Mac terminal at the repository root, run
   `PYTHONPATH=sensor/src sensor/.venv/bin/python relay/test/sandbox_sender.py`.
   Use a large terminal window. Keep the QR and comparison code private.
3. Choose **Scan alert invitation**. Confirm on the phone. Wait for the Apple
   challenge. Compare the six digits independently and type `MATCH` in
   the terminal only if they agree. Mismatch or timeout requires a fresh
   invitation. Remove any old test registration first.
4. With Wi-Fi and VPN off, lock the phone. The sender queues two synthetic
   pushes, ordinary and urgent, ten seconds apart. Record what iOS actually
   displays, including whether it honors urgency. Check for generic banners.
   Unlock, reopen the test page and verify two decrypted summaries.
   Provider acceptance alone does not prove delivery or presentation.
5. Choose **Remove alerts**. Verify that the test history
   disappears and the existing sensor pairing remains usable. This test
   exercises only the Mac lab sender.

## Operations and recovery

- The service logs aggregate frame, connection, result and absence counts
  once per minute. Never enable HTTP body, request header, APNs path,
  IP address or registration token logs. Hosting and Apple can observe
  delivery metadata. Only the recipient should see plaintext.
- Compare changes between adjacent counter reports. The provider slowdown
  total includes HTTP 429 and 5xx responses, transport timeouts, transport
  errors, connection backoff and unspecified retries. Local route limits
  have a separate counter. These counts cannot confirm presentation or
  identify a specific recipient.
- On provider refusals, check topic, deployment environment, team, key ID and
  clock. Stop further tests during configuration errors. Challenge a changed
  registration before replacing it. A stale invalidation cannot delete a newer
  generation. A provider outage cannot be reported through the same provider.
- For key rotation, create a replacement for the same environment and
  topic, update the three signing secrets together, restart and prove delivery
  before revoking the old key. Never use production credentials for testing.
- For rollback, stop new enrollments, check the schema version and redeploy
  the last verified compatible digest against the same volume. For an initial
  failed deployment, stop the machine and disable automatic startup before
  leaving the sandbox offline. Preserve credentials and data for diagnosis.
- Before a schema change, use SQLite's online backup API. A local regression
  test restores a backup into a new store and checks the absence grace period.
  Never restore a stale route to service without reconciling deletions and
  token generations. If validity is unknown, start with an empty store and
  require fresh approval. Do not copy a live SQLite file without its WAL.
- For retirement, remove phone registrations, stop the machine, revoke the
  sandbox key and remove only sandbox DNS and storage after explicit approval.
  This has no effect on direct sensor access.
- Public enrollment stays disabled. An independently verified restore from
  continuous replica storage, deletion reconciliation, privacy and cost review,
  end-to-end physical acceptance, native sensor integration and independent
  release signoff are still required before public use.
