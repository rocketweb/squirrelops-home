# Release security

The release workflow fails closed unless the repository trust controls below
remain configured exactly as reviewed. The workflow does not create tags, bump
versions, publish from a branch, update `main`, update the website, or update a
Homebrew tap.

Do not prepare or dispatch a Home or Sensor release until the applicable
security review and remote controls are complete.

Home 2.x is a **macOS-only distribution release**. It includes the native
sensor inside the Apple Silicon installer. It does not publish a Linux
installer or container. Building the embedded decoy guest on Linux, or creating
a signed `sensor-v*` component tag, does not change that scope.

## Native Linux release policy

Container publication remains blocked. The Compose installation gives the sensor a
fixed private bridge address, a fixed non-root identity, a read-only root
filesystem, `no-new-privileges`, and a drop-all capability set. Host networking
plus `NET_RAW` and `NET_ADMIN` now exist only in the `network-helper`
companion.

The native Debian package shares the host network namespace. The sensor
runs under a system account with an empty capability bounding set. Its helper
checks the account UID on the socket and holds only NET_RAW and NET_ADMIN.
Native forwarding must use a protected alias and an exact listener owned by the
sensor UID. The helper rechecks the listeners and firewall rules every 30 seconds.
It withdraws its state at stop.
Native startup, the service sandbox, listener ownership over time, cleanup and
recovery need independent review alongside the Compose boundary. Local unsigned
test builds do not create an apt repository or authorize publication.

The helper exposes a bounded Unix-socket JSON RPC authenticated with Linux peer
credentials. It allows LAN and host status, ARP and multicast discovery, mDNS advertising,
owned virtual addresses, exact sensor-bound listener publication, and
SquirrelOps-owned packet-filter state. Native startup may request quarantine
before allocation. The helper verifies that an unowned address is absent
and installs no rules for it. It applies isolation when it takes ownership,
before adding the address.

The helper also listens for configured name queries, sends bounded name
probes and can check a responding LAN host with a constrained TCP connection.
Router Guard observes DHCP and IPv6 router advertisements, sends a Router
Solicitation and reads resolver settings. Reply capture uses the verified
local IPv4 address. Include these operations in the privilege review whenever
the helper dispatch list or its imports change.

The helper rejects out-of-subnet addresses, caller-selected forwarding
destinations, arbitrary commands and oversized requests. The helper
removes only aliases it owns. In Compose, the sensor mounts the helper
socket volume read-only and cannot access the Docker socket.

The `Release Sensor` workflow requires `linux_release.mode` to be
`native-deb-reviewed` in `.github/release-policy.json`. Its scope is the
native Debian packages for amd64 and arm64. Compose and macOS reviews
cannot authorize those packages. The Home workflow has its own protected
approvals and publishes only macOS assets.

For 2.5.0 the release owner approved the 71 native inputs in
`2.5.0-1~test39` based on eight prior reviews and isolated upgrade,
rollback and recovery tests on amd64 and arm64. The eighth review covered
test38. The owner accepted one exception for the subsequent helper fix in
`privileged/linux_sidecar.py`. That change received no further independent
review. The owner made that decision at `2026-12-24T06:04:14Z`.

Both test environments exercised the final helper fix. After removal of
the last alias, a journal write and its periodic retry failed. A later
mDNS update saved the current state and restored health without clearing
the rules twice. In a separate test the monitor retried a refused request
to clear an empty set of rules without waiting for another client request.
These results cover unsigned development packages. The protected packages
still need acceptance on both architectures.

Two of those inputs then changed for Router Guard:
`security/network_identity.py` and `subprocess_security.py`. An independent
reviewer approved both at commit `05515a4`, in pull request 127. The helper
still runs one function from the first file, `parse_resolv_conf`, which did
not change. The second file adds `netstat` and `sysctl` to the shared
executable allowlist for macOS. Only the macOS observer in the first file
passes either name, and no Linux root entry point runs that observer.
The evidence was unsigned `1~test127` packages for amd64 and arm64, unpacked
in Debian 13 containers and not installed. The service sandbox, upgrade and
rollback were not exercised again. The other 69 inputs keep their 2.5.0
approval. The reviewer made that decision at `2026-12-31T20:42:45Z`.

Pull request 128 then split that allowlist by platform, so
`subprocess_security.py` changed again. On Linux the tools that only macOS
code runs no longer resolve, `netstat` and `sysctl` among them. An
independent reviewer approved the file at commit `f1c9f91`. The reviewer
read the diff and the pull request description and did not run the tests.
No Debian package was built from that commit, and the helper was not run as
root. The other 70 inputs keep their earlier approvals. The UTC
`reviewed_at` records this decision.

Before merging, check the decision and recovery evidence against the exact
candidate. Compare `NATIVE_INPUTS`, `NATIVE_HELPER_INPUTS`,
`NATIVE_ROOT_INPUTS` and `NATIVE_BUILD_INPUTS` with the packaging directory,
helper, root CLI, phone console, recovery code, dependency lock and package
builder. The checker follows static first-party imports inside functions
and package initializers. Check dynamic loading separately.

Any further change to a pinned input requires independent review and a new
digest. Set the mode to `blocked` and the timestamp to `null` while that
work is pending. An unset digest blocks release. The checker also rejects
container publication paths.

The 2.4.0 review at `a7135c0` identified a stale systemd failure that can
block a package change after successful cleanup. The
[recovery procedure](LINUX_INSTALLER_TESTING.md#when-removal-or-an-upgrade-stops)
retains the removal guard and requires the operator to verify cleanup before
clearing the failure.

A protected sensor tag identifies the component. The release also requires
remote control verification, acceptance of the exact packages and separate
authorization to publish.

## macOS release support

The macOS app and native sensor support Apple Silicon (ARM64) on macOS 14
(Sonoma) or later. Intel Macs are not supported. Home 2.x has no supported
Intel or universal macOS installer.

Validate the final macOS installer, app, native runtime, and embedded guest as
ARM64. Installed upgrade, restart, LAN/PF, containment, and signed/notarized
artifact acceptance apply to this supported architecture. Intel execution is
not a Home 2.x release gate. Source builders retain x86_64 options and the
workflow builds both guest architectures for build coverage; neither establishes
Intel Mac support. Linux architecture support and release approval are separate.

Home 2.3.0 adds no entitlement. The app lock reads USB FIDO security keys
through IOKit HID, which the unsandboxed app can do without an entitlement or a
privacy prompt, so `app/entitlements/app.entitlements` still holds only the
sandbox-off and network-client keys. A signed build that gains a USB, HID, or
other new entitlement has changed and needs review before release.

## Required GitHub settings

Keep these settings in place for every release:

The Home 2.x package also has an indivisible guest-artifact boundary. Release
automation builds ARM64 and x86_64 Studio Mini guests from the reviewed Alpine
image digest. `guest/studio-mini/package-inputs.lock.json` additionally pins
retained APK archives and each package's size and SHA-256. Archive validation
rejects unlisted files, unsafe paths, links, duplicates, and missing inputs.
Alpine's own signature verification remains required inside the pinned image.
Package installation runs offline, then checks the complete installed inventory
against `guest/studio-mini/packages.lock`. No live-repository fallback is allowed.
Both clean guest builds are prerequisites of the required Supply Chain CI check.
The macOS job downloads the freshly built
private artifact, selects the exact package architecture, and rejects any
unexpected file, symlink, writable file, digest mismatch, architecture
mismatch, changed resource ceiling, changed containment declaration, or changed
socket/service map. The build-time verifier also streams the initramfs and
requires reviewed hostname, hosts and resolver files; matching hashes do not
authorize Docker builder DNS or hostname leakage. No external DNS access or
guest network device is added. The guest runtime is signed separately with only the
virtualization entitlement before the outer app signature is applied. Do not
substitute a locally cached guest, floating container tag, or pre-existing
release asset.

The failed Home 2.1.0 build showed why an inventory lock alone is insufficient:
the pinned base image still resolved newer dependencies from a live repository.
Its mismatch check correctly stopped publication. Home 2.1.1 added retained
package bytes rather than bypassing that check. Existing 2.1.0 tags were left
unchanged.

Home packaging also verifies source coverage against the actual guest and
Python payload inventories. The final Home release must include
`THIRD-PARTY-SOURCES.tar`, `THIRD-PARTY-INVENTORY.json` and
`THIRD-PARTY-NOTICES.txt`, covered by checksums and attestations. Missing or
changed companion inputs stop packaging/publication. See
[third-party distribution notes](THIRD_PARTY.md). This does not authorize
Linux publication, alter the product license or change the immutable APK archive.

Package refresh is a separate maintainer action, never part of a normal release
build. Review inventory changes and deception behavior, run both offline builds
and current ARM64 guest acceptance, then approve archive retention/publication.
Home 2.1.1 through 2.3.0 use the approved, immutable
[guest-inputs-20261003-v1 prerelease](https://github.com/rocketweb/squirrelops-home/releases/tag/guest-inputs-20261003-v1).
The signed archive-only tag points to source baseline
`300569ba15c375a77201cccfe7c27dc2d0da888e` and binds the asset checksum manifest;
it is not a tag of the new build integration. GitHub release attestation and
freshly downloaded asset checksums were verified. No Actions capture provenance
is claimed for these locally retained inputs. Normal CI and release builds must
use the reviewed public URLs and verify the locked bytes. Local archive overrides
are useful for review, not evidence of public availability.

The source companion and notices cover the retained APKs. Each Home release
attaches the full third-party source companion, which adds the base-image
supplement and the installer's Python runtime and dependencies (see
[third-party distribution notes](THIRD_PARTY.md)). The archive release does not
change the latest Home installer or authorize a Linux sensor publication.

1. Enable **release immutability**. The workflow checks the repository setting
   before building and again immediately before publication. A published
   immutable release locks its tag and assets and receives a GitHub release
   attestation. Existing releases are not made immutable retroactively.
2. Protect `main` with a ruleset that requires pull requests, required status
   checks, at least one independent approval, dismissal of stale approvals, and
   approval of the last push, plus resolution of review threads. Restrict
   deletion and block force pushes. Do not enable **restrict updates** on
   `main`: that rule permits only bypass actors to push and would also block
   compliant pull-request merges when the bypass list is empty. Do not
   configure any bypass actor, including administrators, roles, users, teams,
   integrations, or deploy keys. Include the exact check-run name
   `Verify release and package controls` as a strict required check and pin
   that check to the exact GitHub Actions App integration ID. Do not use the
   GitHub UI's composite workflow/job label as the context. A context-only
   required check is rejected because another writer could report the same
   context.
3. Add one active tag ruleset for legacy `v*` tags and the current `home-v*`,
   `app-v*`, and `sensor-v*` component tags. Enable **restrict creations**,
   **restrict updates**, and **restrict deletions** with no exclusions. Limit
   bypass to exactly one dedicated release-signer **User** with
   `bypass_mode=always`. Require hardware-backed authentication for that
   account. Team, `OrganizationAdmin`, `RepositoryRole`, integration,
   deploy-key, additional, and pull-request-only bypass actors are rejected.
   The workflow requires a GitHub-verified signed annotated tag.
4. Create a `release` environment. Add exactly one dedicated independent
   required reviewer, a release-reviewer **User**. Enable
   **prevent self-review**, disallow
   administrator bypass, and restrict deployments to protected `main`. This
   User must differ from the tag-bypass User. Move all Apple signing and
   notarization secrets into this environment. Store the Developer ID
   Application and Developer ID Installer identities as separate modern
   AES-256/PBKDF2 PKCS#12 bundles in
   `APPLE_APPLICATION_CERTIFICATE_P12` and
   `APPLE_INSTALLER_CERTIFICATE_P12`, with their shared export password in
   `APPLE_CERTIFICATE_PASSWORD`. Do not retain or upload the legacy combined
   RC2 bundle. Store notarization credentials as `APPLE_ID`, `APPLE_TEAM_ID`,
   and `APPLE_APP_PASSWORD`.
5. Require hardware-backed passkeys or security keys for maintainers. Remove
   classic and broad personal access tokens. Prefer the short-lived
   `GITHUB_TOKEN`, OIDC, or narrowly scoped fine-grained credentials.
6. Restrict Actions to reviewed actions pinned by full commit SHA. Require
   review for changes under `.github/workflows/`, release scripts, package
   scripts, `VERSION`, `APP_VERSION`, and the dependency lockfile. Keep the supply-chain
   check required so its pull-request dependency review blocks newly
   introduced moderate-or-higher vulnerabilities, and keep Dependabot enabled
   for GitHub Actions, the sensor container base in `/sensor`, and the `uv`
   lock. Version updates arrive monthly as one grouped pull request per
   ecosystem. Security updates arrive when an advisory is published, grouped
   per ecosystem. Python minor and major updates to the sensor image are
   ignored; digest refreshes are not. The guest's Alpine digest is outside
   Dependabot and changes only through the package refresh procedure.

Only the pinned tag-bypass User can dispatch a release. The workflow queries
its own run record and the environment review history, then requires at least
one `approved` decision for the pinned environment ID and name. Every matching
decision must come from the distinct pinned reviewer User and must be
`approved`; an approval from a different User or any rejected matching entry
fails closed. It also rejects self approval, administrator bypass, ambiguous
review history, reruns, and any actor or triggering-actor mismatch.

GitHub hides ruleset bypass actors unless the caller can write the ruleset.
Create a dedicated GitHub App installed only on this repository with
`Administration: read`, `Actions: read`, and `Contents: read`. The App
installation itself must not have Administration write permission. Store its
client ID and private key as `RELEASE_POLICY_APP_CLIENT_ID` and
`RELEASE_POLICY_APP_PRIVATE_KEY` in the protected `release` environment. The
workflow mints a repository-scoped installation token only after approval,
passes it only to the read-only policy checker, and revokes it at job end. Do
not substitute a PAT or reuse this App for general automation. Administration
write is forbidden: release-commit code must never be able to mutate the
controls it is verifying.

Review the complete ruleset with an administrator, then record its numeric
`id`, server-controlled `updated_at`, and the dedicated User's numeric actor ID
as `tag_bypass_user_id` in `.github/release-policy.json` through a reviewed pull
request. Also pin the main ruleset's `id` and `updated_at`, plus the distinct
release environment's server-controlled `updated_at` and the
environment ID, name, and release-reviewer User actor ID. Record the
non-null GitHub Actions App source ID for the required supply-chain check as
`main_ruleset.required_check_integration_id`. The live repository check source
is the GitHub-owned GitHub Actions App, integration ID `15368`; that exact ID is
pinned in policy. The current policy records nonzero control IDs and reviewed
timestamps. Those checked-in pins are not evidence that the remote controls
still match; the checker must verify them for each release. The Linux review
timestamp belongs to the native package review. A reviewer
substitution or any pinned control change blocks publication.

The read-only App cannot see `bypass_actors`. That is deliberate. An
administrator independently reviews the exact bypass list, then pins the
ruleset's server-controlled `updated_at` and expected dedicated User ID through
the protected pull-request path. The release checker requires the same
ruleset ID and exact `updated_at`; any bypass change necessarily changes that
timestamp and blocks publication without giving release code write authority.

The environment endpoint requires the `Actions: read` permission. Every job
that checks it explicitly grants only `actions: read`; an API error, a missing
field, or a permission regression stops the release. Do not add a broad PAT or
an unauthenticated fallback. Fix the repository setting or token permission
instead.

## Signing identity preflight

Check the signing identity **before creating or pushing release tags**. A good
local GPG signature does not establish GitHub's identity verification.

This repository uses `Matt MacDougall <matt.macdougall@rocketweb.com>` in its
repository-local Git configuration. Do not substitute a personal address to
make a signature check pass. The effective tagger address must also appear on
the selected GPG public key, and that identity must be registered and verified
on the GitHub account that owns the key.

Run these read-only checks from the release checkout:

```bash
git config --local --get user.name
git config --local --get user.email
git var GIT_COMMITTER_IDENT
SIGNING_KEY="$(git config --get user.signingkey)"
test -n "$SIGNING_KEY"
gpg --list-keys --keyid-format=long "$SIGNING_KEY"
SIGNER_LOGIN="$(gh api user --jq .login)"
gh api "users/${SIGNER_LOGIN}/gpg_keys" \
  --jq '.[] | {key_id, emails, can_sign}'
```

Compare the effective tagger address with the selected key's identities and the
matching GitHub key record. Stop if the address is missing or is not verified.
Check account email verification in GitHub Settings when API access is not
available. Do not broaden CLI permissions just to inspect account settings.
The authenticated GitHub User ID must also match the separately pinned
`tag_bypass_user_id`; correct email identities do not replace that check.

### Correcting an email mismatch

GitHub checks both the key identity and the account's verified address. See
[GitHub's email verification requirements](https://docs.github.com/en/authentication/troubleshooting-commit-signature-verification/using-a-verified-email-address-in-your-gpg-key)
and [its procedure for adding a key identity](https://docs.github.com/en/authentication/managing-commit-signature-verification/associating-an-email-with-your-gpg-key).

Before changing a signing identity or its account registration, obtain explicit
approval for that key and address. Preserve the existing public-key export and
registered public-key record. Add the missing identity to the existing key,
retain its other identities, and export only the updated **public** key. Verify
that its primary fingerprint is unchanged before updating GitHub's registration.
Never upload or log private key material, passphrases, recovery codes or tokens.
Leave interactive sign-in, passkey and two-factor checks to the account owner.

GitHub can reject an updated public export because its subkeys are already
registered. That is not a reason to generate a different key or remove subkeys.
If replacement requires deleting the old account registration, confirm that
exact deletion at the point of action. Match the primary key and subkey IDs,
keep the original and replacement public exports ready, and replace only the
matching GPG registration. Leave SSH authentication keys unchanged. Registration
removal can affect verification status until the public key is registered again.

Keep the original public-key registration as recovery evidence. If registration
replacement fails, restore only that registration from the verified backup;
do not replace the private key or change release tags. A local identity addition
alone does not update GitHub. Confirm the registered identity and recheck each
existing tag through GitHub after the public-key update.

If tags have already been pushed and GitHub reports `bad_email`, preserve their
tag-object IDs and target commits. Do not delete, force-push or re-sign them to
work around verification. Do not dispatch the release until GitHub verifies
the existing signatures. Other verification failures require their own diagnosis.

## Home release procedure

Before the version bump, bring the documentation up to date with everything
the release contains. Review `git log home-v<previous>..HEAD` against
`README.md`, `docs/USER_GUIDE.md`, `docs/SECURITY_MODEL.md`,
`docs/ALERT_WEBHOOK.md`, `docs/DEVELOPMENT.md`, this document, and the release
notes, and land the corrections in the release pull request. The tag fixes
the documentation in the release's source snapshot; documentation on `main`
can still be corrected afterwards without a new version.

After the release changes pass review, CI and the applicable live security
acceptance gates:

```bash
git fetch origin
test "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)"
DISTRIBUTION_VERSION="$(tr -d '[:space:]' < VERSION)"
APP_VERSION="$(tr -d '[:space:]' < APP_VERSION)"
SENSOR_VERSION="$(
  awk -F'"' '/^version = / { print $2; exit }' sensor/pyproject.toml
)"
git tag -s "app-v${APP_VERSION}" \
  -m "SquirrelOps Home App ${APP_VERSION}"
git tag -s "sensor-v${SENSOR_VERSION}" \
  -m "SquirrelOps Home Sensor ${SENSOR_VERSION}"
git tag -s "home-v${DISTRIBUTION_VERSION}" \
  -m "SquirrelOps Home ${DISTRIBUTION_VERSION}"
git verify-tag "app-v${APP_VERSION}"
git verify-tag "sensor-v${SENSOR_VERSION}"
git verify-tag "home-v${DISTRIBUTION_VERSION}"
git push --atomic origin \
  "app-v${APP_VERSION}" \
  "sensor-v${SENSOR_VERSION}" \
  "home-v${DISTRIBUTION_VERSION}"
```

Only the dedicated tag-ruleset bypass identity creates these signed tags. The
separate environment reviewer approves the workflow after confirming GitHub
shows every required tag signature as verified.

After pushing, verify the remote annotated tag objects, their exact targets and
GitHub's signature result before dispatching the workflow:

```bash
(
set -euo pipefail
REVIEWED_COMMIT="$(git rev-parse HEAD)"
test "$(git rev-parse "home-v${DISTRIBUTION_VERSION}^{commit}")" = "$REVIEWED_COMMIT"
for TAG in "app-v${APP_VERSION}" "sensor-v${SENSOR_VERSION}" \
  "home-v${DISTRIBUTION_VERSION}"; do
  EXPECTED_TAG_OBJECT="$(git rev-parse "$TAG")"
  EXPECTED_TAG_COMMIT="$(git rev-parse "${TAG}^{commit}")"
  TAG_OBJECT="$(
    gh api "repos/rocketweb/squirrelops-home/git/ref/tags/${TAG}" \
      --jq '.object | select(.type == "tag") | .sha'
  )"
  test -n "$TAG_OBJECT"
  test "$TAG_OBJECT" = "$EXPECTED_TAG_OBJECT"
  gh api "repos/rocketweb/squirrelops-home/git/tags/${TAG_OBJECT}" \
    | jq -e --arg tag "$TAG" --arg commit "$EXPECTED_TAG_COMMIT" \
      '.tag == $tag and .object.type == "commit" and .object.sha == $commit
       and .verification.verified == true and .verification.reason == "valid"'
done
)
```

Record the tag-object IDs as well as the release commit. Local `git verify-tag`
and the remote verification above are separate requirements.
Previously released component tags may point to older commits if their embedded
source is unchanged. Do not move them to the Home commit. Verify source parity
using the app and sensor path lists in the workflow's
`Require exact protected refs and independent versions` step; tag-signature
verification alone does not prove that parity.

Do not rerun a failed release workflow. GitHub retains approvals on a rerun,
so the workflow requires `run_attempt == 1`. Preserve and inspect the failed
draft, remove only that draft after independent review, and start a fresh
manual dispatch.

Create protected, signed `app-vX.Y.Z` and `sensor-vX.Y.Z` component tags for
the exact embedded sources. When Linux publication is approved, release the
independently versioned sensor with the `Release Sensor` workflow. While Linux
publication remains blocked, do not dispatch that workflow; the signed sensor
tag is component identity only. Release the signed macOS distribution with
`Release Home Distribution` and a protected `home-vX.Y.Z` tag. Enter the full
40-character commit SHA. The Home workflow verifies that:

- the dispatched workflow, protected `main`, typed commit, and tag all resolve
  to the same commit;
- the distribution `VERSION`, `APP_VERSION`, sensor Python project, Linux
  installer, and release notes are internally consistent without forcing the
  component versions to match;
- a Home package embeds app and sensor source identical to the existing
  protected `app-vX.Y.Z` and `sensor-vX.Y.Z` component tags;
- release immutability and active rules for `home-v*`, `app-v*`, and
  `sensor-v*` tags are enabled;
- the release environment has the pinned identity and configuration, prevents
  self-review, disallows administrator bypass, and deploys only from protected
  branches;
- the fresh workflow run was dispatched by the pinned tag-bypass User and has
  at least one matching approval, with every matching decision approved by the
  distinct pinned reviewer User;
- the tag ruleset ID and server-controlled update time still match the
  independently reviewed policy pin, and the dispatcher is the separately
  pinned tag-bypass User;
- every build checks out the verified commit SHA;
- signing and notarization credentials are available only after environment
  approval;
- both architecture-specific deep-decoy guests are rebuilt from the pinned
  image digest and complete package inventory for build coverage, and the
  supported ARM64 macOS package contains the validated ARM64 guest;
- the macOS package, generated `squirrelops-home.rb`, checksums, and
  `release-metadata.json` are attested;
- canonical release notes and verification commands are rendered into
  `RELEASE-VERIFICATION.md`, included in `SHA256SUMS`, and attested with the
  other immutable assets; GitHub's editable release title and description are
  only convenience pointers to that file;
- all assets are uploaded to a draft and their GitHub-computed digests match
  immediately before the release is published;
- every draft and immutable-state check resolves the annotated tag through the
  Git ref and tag-object APIs to the exact reviewed commit; GitHub Release
  `targetCommitish` is treated only as metadata because it is non-authoritative
  when the tag already exists;
- the draft bytes and remote controls are then rechecked, and publication is
  accepted only after bounded checks confirm the exact tag, target commit,
  asset set, asset digests, `isDraft=false`, `isImmutable=true`, and a valid
  `gh release verify`.

The Home workflow has separate protected approvals for input verification,
package building, and publication. Keep the publish job awaiting approval until
required acceptance of the exact signed and notarized package is recorded.
The private `macos-pkg` Actions artifact is retained for one day. A local ad-hoc
installer is not a substitute. Home publication does not upload an OCI archive,
publish a GHCR tag, or promote a Linux installer.

## Separate Sensor release procedure

Leave the workflow idle until the boundary review, real hardware acceptance
and separate release authorization are complete. The protected `sensor-vX.Y.Z`
tag must identify the same reviewed commit as protected main.

The Sensor workflow builds revision `1` for amd64 and arm64 and smoke tests
each packaged runtime. The build jobs have read-only access and retain the
packages for one day. Before approving publication, compare each downloaded
checksum with the build log and run the [installer checks](LINUX_INSTALLER_TESTING.md)
on the matching architecture. Confirm clean install, pairing, restart,
upgrade with preserved data, rollback and removal. If either artifact expires
or changes, repeat acceptance on the new bytes.

The read-only amd64 build also collects the locked source distributions
for the packaged Python dependencies, including Scapy. The publisher checks
that both architectures have the same Python package names and versions.
It verifies each cached source against the checked-in locks offline and
stops on a missing or changed input. The resulting `SENSOR-PYTHON-SOURCES.tar`
contains the Python dependencies, an inventory, the locks and the build recipe.
It covers Python distributions installed in `site-packages`. Review the
standalone interpreter and bundled native libraries separately.

The publisher validates the packages against source, stages both packages,
the Python source archive, `SHA256SUMS`, `sensor-release-metadata.json` and
`SENSOR-RELEASE-VERIFICATION.md`, and attests all six files. It verifies provenance, policy, the tag and exact
draft before publication, then checks the immutable release. The Sensor
release leaves the latest Home release selected. This procedure publishes
no container image or apt repository.

## Post-release website manifest

Do not update `site/public/manifest.json` to a future version before its
immutable GitHub Release exists. The existing manifest must continue to point
at the latest release that users can actually download.

After a Home release succeeds, open a separate reviewed pull request based on
the attested `release-metadata.json`, `SHA256SUMS`, and published release:

1. Verify the immutable `home-vX.Y.Z` release and download its attested metadata
   and checksums.
2. Update the distribution and app versions, `home-vX.Y.Z` package and release
   URLs, and exact package SHA-256 in `site/public/manifest.json`.
3. Do not advertise a Linux image or sensor release that was not published.
   Link only to a verified, published Sensor release. A component tag alone
   does not provide downloadable packages.
4. Update the site's static fallback version and download URL to the same
   published Home release.
5. Require normal CI and independent pull-request approval, merge the manifest
   PR, and verify the deployed `/manifest.json` and package URL byte-for-byte.

The release workflow intentionally cannot push this update to protected
`main`. Website state therefore remains a separately reviewed post-release
publication action.

## Independent verification

Download `RELEASE-VERIFICATION.md` first. Treat that attested asset as the
canonical notes and command source; GitHub's release title and description can
still be edited after publication. These commands apply only to an immutable
Home release. Use the exact version and independently reviewed tag commit,
not a local test package. In a fresh directory, download all nine Home assets
from that pinned release and verify provenance, bytes and the macOS signature
before opening the installer:

```bash
(
set -e
RELEASE_TAG=home-vX.Y.Z
RELEASE_COMMIT=REVIEWED_40_CHARACTER_COMMIT
test "${#RELEASE_COMMIT}" -eq 40
gh release verify "$RELEASE_TAG" --repo rocketweb/squirrelops-home
gh release download "$RELEASE_TAG" --repo rocketweb/squirrelops-home \
  --pattern RELEASE-VERIFICATION.md \
  --pattern SquirrelOpsHome-X.Y.Z.pkg \
  --pattern SquirrelOpsHome-X.Y.Z.pkg.sha256 \
  --pattern squirrelops-home.rb \
  --pattern release-metadata.json \
  --pattern SHA256SUMS \
  --pattern THIRD-PARTY-SOURCES.tar \
  --pattern THIRD-PARTY-INVENTORY.json \
  --pattern THIRD-PARTY-NOTICES.txt
for ASSET in RELEASE-VERIFICATION.md SquirrelOpsHome-X.Y.Z.pkg \
  SquirrelOpsHome-X.Y.Z.pkg.sha256 squirrelops-home.rb \
  release-metadata.json SHA256SUMS THIRD-PARTY-SOURCES.tar \
  THIRD-PARTY-INVENTORY.json THIRD-PARTY-NOTICES.txt; do
  gh attestation verify "$ASSET" \
    --repo rocketweb/squirrelops-home \
    --signer-workflow rocketweb/squirrelops-home/.github/workflows/release.yml \
    --signer-digest "$RELEASE_COMMIT" \
    --source-digest "$RELEASE_COMMIT" \
    --source-ref refs/heads/main || exit 1
done
shasum -a 256 -c SHA256SUMS
pkgutil --check-signature SquirrelOpsHome-X.Y.Z.pkg
spctl --assess --type install --verbose=2 SquirrelOpsHome-X.Y.Z.pkg
)
```

Home assets contain no Linux installer or container digest. For a separately
authorized, published Sensor release, use its attested
`SENSOR-RELEASE-VERIFICATION.md`, `sensor-release-metadata.json` and
`release-sensor.yml` provenance instead. A component-only sensor tag is not
a downloadable Linux release.

The checksum catches accidental corruption. The attestation binds the artifact
to this repository, workflow, and protected source ref. Neither proves that the
reviewed source is vulnerability-free.

The workflow checks GitHub's `verification.verified` result for the signed tag,
but that does not pin an out-of-band signer key fingerprint. A compromised
GitHub account may be able to register a different signing key. Offline
verification against a hardware-backed GPG or minisign key whose fingerprint
is pinned on independent channels remains the stronger additional trust
anchor.

## Verify a native Linux installer

In an empty directory, use GitHub CLI to verify the immutable Sensor
release and its instructions. Substitute the version and independently
verified 40-character source commit for the two placeholders.

~~~bash
(
set -euo pipefail
repo=rocketweb/squirrelops-home
tag=sensor-vX.Y.Z
commit=REVIEWED_40_CHARACTER_COMMIT
[[ "$commit" =~ ^[0-9a-f]{40}$ ]]
gh release verify "$tag" --repo "$repo"
gh release download "$tag" --repo "$repo"
for file in SENSOR-RELEASE-VERIFICATION.md SHA256SUMS; do
  gh attestation verify "$file" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release-sensor.yml" \
    --signer-digest "$commit" --source-digest "$commit" --source-ref refs/heads/main
done
sha256sum --check SHA256SUMS
)
~~~

Stop if any command fails. Follow the verified
`SENSOR-RELEASE-VERIFICATION.md` to check the package attestation for your
architecture and install it.

## Website and Homebrew promotion

`release-metadata.json`, `RELEASE-VERIFICATION.md`, and the generated
`squirrelops-home.rb` are the only promotion handoff. The metadata contains
the exact release commit, package URL and SHA-256, verification-document
SHA-256 and cask SHA-256. It contains no container digest. The cask contains the same
versioned package URL and SHA-256.

After the immutable release is published:

1. Verify the release and `release-metadata.json`.
2. Open a pull request in `mattmacrocket/squirrelops.io` that copies the exact
   package SHA-256 to the `/macos` page.
3. Copy the exact attested `squirrelops-home.rb` into a separate, reviewed tap
   or `homebrew-cask` pull request. Confirm its version, URL, and `sha256`
   against `release-metadata.json`; do not publish it directly from the release
   workflow.
4. Require CI and human review in each repository before merge. Never let the
   release workflow push directly to either default branch.
5. Test a clean `brew install --cask` and uninstall before merging the tap pull
   request.

A second repository under the same compromised account is useful against an
accidental release mutation, but it is not a fully independent trust channel.
Use a separate organization, credential, or reviewer for the website and tap
if account-compromise resistance is the goal.

Run `ruby -c`, `brew style --cask`, and `brew audit --cask --new` in the target
tap. If upstream `homebrew-cask` reports an acceptance blocker such as its
notability threshold, publish through the reviewed tap instead of bypassing the
audit.

If a post-create step fails, the workflow deliberately preserves the draft,
uploaded assets, and logs as forensic evidence. After an independent review,
delete only that draft manually before retrying the same reviewed commit.
Never request tag cleanup and never reuse or overwrite draft assets in place.

In the separate Sensor workflow, if image promotion or verification fails while
GitHub still authoritatively
reports a draft, the workflow re-resolves the final semver tag and deletes it
only when it still equals this run's expected digest. It preserves the draft
for forensic review. If GitHub state is ambiguous or published, or if the
container tag is absent or changed, the workflow refuses deletion. Review that
state manually; never delete a protected tag or recreate an immutable release.
