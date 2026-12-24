# SquirrelOps Home

**Local-first home network security with high-signal deception.**

This README describes the Home 2.4 feature set. The Home package, macOS app,
and sensor have independent versions. For published packages and their exact
component versions, use [Home releases](https://github.com/rocketweb/squirrelops-home/releases)
and the attested `RELEASE-VERIFICATION.md` attached to the selected release.

- **Network-aware honeypots:** automatically selects HTTP file-directory, development-server, and Home Assistant-style decoys from discovered service ports, with a file-directory fallback
- **Squirrel Scouts:** probes discovered services and builds fake hosts with one service decoy per observed port, sharing a virtual IP and hostname. HTTP samples and protocol banners provide partial service emulation.
- **Studio Build Mac:** a macOS-shaped target with real OpenSSH and Samba in a disposable Linux guest with no network adapter or host file access, plus synthetic Ollama, OpenAI-compatible, and MCP endpoints. An SSH or SMB login with its planted password is a credential trip, attributed to the LAN peer that made it. If the runtime cannot resolve the peer, the alert still fires with the source shown as unknown.
- **Decoy alerts:** unexpected decoy activity produces High alerts, titled and graded by what the visitor did; a write request (PUT, PATCH, or DELETE) to the Studio Build Mac's model or MCP endpoints is graded as write activity and is Critical. File changes made over SSH or SMB are not observed. Recognized planted-credential use, by HTTP submission or Studio login, produces Critical alerts. Automatic printer discovery is retained as evidence without an intrusion alert.
- **Device alerts:** a device you have not approved raises a Medium alert the first time it appears, once per device, and another when the fingerprint matcher is unsure it is the device it matched. Approving a device stops both for it and leaves any alert already raised in place. A MAC address change on a known device raises a High alert
- **New services on known devices:** the sensor learns what each approved device normally offers and alerts when it starts offering something new, for example a camera that starts accepting SSH (High for remote access, file, and database services). Closed ports and changed banners are recorded in the device's port history without an alert.
- **Trusted scanners:** mark your own scanning device so its decoy connections are kept as evidence without raising Decoy Trip alerts. Credential trips stay Critical for every device.
- **Per-install decoy presentation:** classic decoy server versions, directory listings, and login page details, and the Studio Build Mac's project story, are drawn per install from the encrypted deployment secret, so the public source does not reveal what any install presents
- **Device fingerprinting:** discovers reachable devices on the selected IPv4 LAN using ARP, MAC OUI, TCP port probes, and mDNS/SSDP or optional Home Assistant enrichment, with optional AI classification for unresolved devices
- **Believable decoy naming:** fake hosts use ordinary home and business names by default, with optional AI suggestions informed by observed hostname patterns
- **Security insights:** flags risky exposed services, with affected devices grouped by issue, and ARP identity conflicts (an IP answering from several MAC addresses, or a MAC answering at several IPs), collected in one alert that names the known device behind each address. The port scan covers every port an insight refers to, including FTP, Telnet, MySQL, and PostgreSQL.
- **Router Guard:** pins the network's own router, DHCP server, DNS resolvers, and IPv6 routers, and raises an alert when any of them changes from what you accepted (Critical for a router impersonation). Values pinned on first use wait on the dashboard until you confirm them. An intended change, such as a replaced router, is one **This was me** click. It observes only and never blocks.
- **Internet exposure audit:** every 30 minutes the macOS sensor asks your router which ports it forwards from the internet and names the device behind each one. It only reads, and only from a router Router Guard vouches for. A forward you set up on purpose is one **Expected** click.
- **Name-poisoning tripwire:** optional and off by default. When turned on in Settings, the sensor makes a few name lookups of its own each day, and a device that answers lookups for names no device owns raises a Critical Name Poisoning alert. Answering such lookups is a common first step in capturing credentials on a home network.
- **Honey names:** the Dev Server decoy's bait names a host that exists nowhere on your network. A device that looks that name up raises a High Bait Followed alert, because whoever fetched the bait is now using it.
- **Credential bait:** plants synthetic passwords, SSH keys, tokens, and .env files that may contain AWS keys, database URIs, and GitHub PATs. Supported requests that submit recognized bait trigger Critical alerts; downloading a bait file alone produces ordinary decoy activity.
- **Detection self-test:** the sensor proves on a schedule that each decoy still turns a connection into an alert, and raises a High alert when one does not. **Test from this Mac** checks the network path to one fake host from a second Mac. Classic listeners that stop answering are restarted by a scheduled health check.
- **Local by default:** inventory and alerts stay in local SQLite; configuration stays in local YAML and an encrypted secret store. Cloud AI and external alert delivery require explicit configuration.
- **macOS notifications:** native Notification Center alerts, menu-bar status, and High/Critical prompts in the paired Mac app, with optional Slack delivery from the sensor. If the sensor stops answering for five minutes, the app raises a Sensor Disconnected alert and sends it to Slack itself.
- **Retried delivery:** alerts for Slack, the Automation Webhook, Home Assistant Events, and push wait in a queue on the sensor until the method accepts them, across restarts, for up to 24 hours. A method that keeps failing raises an Alert Delivery Failed alert through your other methods.
- **App lock:** optional. The Mac app can require Touch ID or a USB FIDO2 security key at every launch and after the Mac sleeps or locks. While locked it shows nothing about your network, and monitoring continues.
- **Response contract:** optional Automation Webhook (JSON, HMAC-SHA256 signed when a signing secret is set) and Home Assistant Events methods deliver one documented event per alert, `squirrelops.alert/1`, for your own router or Home Assistant automation. The sensor itself never blocks a device. See the [alert webhook reference](docs/ALERT_WEBHOOK.md).
- **Home Assistant integration:** matches HA registry devices by MAC address to enrich names, areas, manufacturers, and models, and can fire `squirrelops_alert` events for automations

Passive DHCP fingerprinting of devices and automatic connection-baseline
learning are not active in this runtime. APNs sender and relay code exists, but app token registration and an
iPhone client are not implemented.

## How It Works

SquirrelOps Home runs a sensor on your network that does four things:

1. **Discovers and fingerprints** reachable devices on the selected IPv4 LAN using ARP scanning, TCP port probing, discovery metadata, and IEEE OUI lookups
2. **Deploys decoy services** on available host ports or checked virtual IPs, using HTTP presentations, service samples, and Studio's real SSH/SMB guest
3. **Watches the network's own infrastructure:** the router, DHCP server, DNS resolvers, and IPv6 routers, and the ports the router forwards from the internet
4. **Records decoy activity and raises alerts** for unexpected interactions, recognized credential use, bait that was followed, and security findings from scans

The macOS app is your control plane: pair it with the sensor, view your device inventory, manage decoys, configure alerts, and respond to incidents.

```
┌──────────────────────────┐       TLS + WebSocket       ┌──────────────────────────┐
│  macOS App               │◄───────────────────────────►│  Sensor                  │
│  (SwiftUI)               │           REST API          │  (Python/FastAPI)        │
│                          │                             │                          │
│  • Dashboard             │                             │  • ARP/port scanning     │
│  • Device inventory      │                             │  • Device fingerprinting │
│  • Decoy management      │                             │  • Decoy orchestrator    │
│  • Squirrel Scouts       │                             │  • Squirrel Scouts       │
│  • Alert feed            │                             │  • Deep-decoy runtime    │
│  • Settings              │                             │  • Event bus + SQLite    │
└──────────────────────────┘                             └──────────────────────────┘
```

## Architecture

The Python sensor combines active device scanning and classification, a
ClownPeanuts HTTP emulator for classic decoys, Scout fingerprinting and mimic
orchestration, and Studio's synthetic API listeners. A separate unprivileged
Virtualization.framework runtime hosts Studio's OpenSSH and Samba guest.

After pairing, the app and sensor communicate using mutual TLS. Packaged local
enrollment uses the signed helper's XPC service and a Keychain-backed P-256 key;
remote setup-key pairing uses HMAC-SHA256 and HKDF before issuing the client certificate.

The documented trust boundaries and intentional exceptions are in the
[security model](docs/SECURITY_MODEL.md).

### Decoy Types

| Type | What It Mimics | Credential Behavior |
|------|---------------|---------------------|
| File Share | Python-served HTTP directory listing with an nginx-style banner; no SMB or AFP server | `passwords.txt` and a generated RSA private key |
| Dev Server | A JavaScript web framework's development server behind a custom server: its development error and 404 pages, `/api/health` JSON, and `/.env` served as a static file, reproduced from captured responses of the real software | A synthetic `.env` file whose database host is a honey name |
| Home Assistant | Static login form, `/api/` authentication error, and `/auth/token` rejection; no running HA instance | A generated HA-style token recognized if submitted |
| Mimic | Observed HTTP samples, banners, local TLS identity, and mDNS records grouped by source device; partial protocol emulation | Generated bait files on one supported HTTP service per host |
| Studio Build Mac | Real SSH/SFTP and Samba shares in a disposable Linux guest with macOS-shaped content; synthetic model/MCP APIs run in the sensor | Install-specific guest login, API, and source tokens; an SSH or SMB login with the planted password is a credential trip |

The classic decoys do not run nginx, the web frameworks they imitate, or Home Assistant.
Mimic SSH banners do not provide SSH negotiation or a shell. Studio's SSH and
SMB services implement those real protocols. Its Time Machine share advertises
Samba's Apple extensions; a complete Time Machine backup/restore is unverified.
Studio's model and MCP APIs return synthetic data and do not run inference or execute tools.
Studio's guest reports SSH and SMB logins to the host over a fixed log channel,
so a login maps to one LAN peer, or is reported with an unknown source when the
runtime cannot resolve it; shell commands and file operations inside the guest
are not observed.

Each install draws its classic decoys' server versions, directory listings, and
login page details, and the Studio Build Mac's project, repository, model, and
tool names, from its encrypted deployment secret. A restart presents the same
values, except the Dev Server's uptime, which counts from the decoy's start as a
running server's does. The repository contains no install's drawn values. The guest image
still fixes the Studio Build Mac's hostname, user name, organization, and share
names.

### Credential Types

The classic credential generator supports these seven formats. Default
deployment uses passwords and SSH keys for File Share, an `.env` file for Dev
Server, and a token detector for Home Assistant. The `.env` file contains a
random subset of secret-like settings; each listed format is not guaranteed
to appear in every deployment.

| Credential | Format |
|------------|--------|
| Password pairs | `username:AdjNoun1234!` (8-12 per decoy) |
| AWS Access Key | `AKIA` + 16 alphanumeric chars |
| Database URI | `postgresql://user:pass@host:5432/db` |
| SSH Private Key | Parseable PEM-formatted RSA-2048 key |
| HA Token | 183-char base64-like string |
| .env File | Multi-line config with mixed secrets |
| GitHub PAT | `ghp_` + 36 alphanumeric chars |

### Squirrel Scouts

Squirrel Scouts is an optional subsystem that makes the deception layer significantly more convincing:

1. **Scout Engine** probes open ports on discovered devices to collect bounded HTTP samples, TLS certificate metadata, protocol banners, and mDNS service types
2. **Fake-host templates** group every observed service from one source device under one virtual IP and hostname. Each port remains a separate service decoy so its behavior and evidence stay protocol-specific.
3. **Virtual IPs** are allocated from verified-free addresses in your subnet (.200-.250 range), published with scoped proxy ARP, and bound as isolated loopback /32 addresses so they cannot expose unrelated sensor-host ports
4. **Port Forwarding** (pfctl on macOS, iptables on Linux) redirects privileged ports (22, 80, 443) to high ports where the unprivileged mimic servers bind
5. **mDNS Services** are registered via zeroconf under a persistent, editable, device-appropriate hostname. HTTPS services use a persistent certificate generated for the fake host rather than copying a real device's private identity.

The result is a set of grouped fake hosts whose service samples resemble systems
already present on the network. HTTP bait retrieval records a decoy trip;
recognized credential submission raises a Critical alert.

On macOS, these virtual IPs use proxy ARP through the Mac's physical interface. They therefore share its Layer 2 MAC address, and a reverse-DNS lookup may still return the Mac's real hostname. This release improves service-level realism but does not claim to be indistinguishable from a separate physical device to an advanced Layer 2 scan.

### Resource Profiles

The sensor adapts to available resources:

| Profile | Scan Interval | Host-listener Ceiling | Fake-host Ceiling | Classification |
|---------|--------------|----------------|-------------------|----------------|
| **Lite** | 15 min | 3 | Disabled | Local signature DB only |
| **Standard** | 5 min | 3 | Up to 5 | Optional configured AI |
| **Full** | 1 min | 3 | Up to 10 | Optional configured AI |

The ceiling counts fake hosts, not service rows. Squirrel Scouts deploys at most one fake host for each eligible real source device, so a network with six eligible sources produces at most six fake hosts even in Full mode. A multi-port host has one service-decoy row per observed port and can therefore contribute several rows.

## Installation

### Native Linux sensor

A dedicated Debian-based host with systemd can keep monitoring while your Mac
sleeps. The amd64 and arm64 Debian packages include Python and install two
services. The sensor runs without capabilities. Only its network helper
receives `NET_RAW` and `NET_ADMIN`. Pair from the Mac app and use the
sidebar to switch sensors. If you’re testing SquirrelOps 2.5, you can also
[pair an iPhone](docs/USER_GUIDE.md#pair-an-iphone-with-a-linux-sensor).
Phone alerts require separate enrollment. Studio Build Mac requires a Mac.

For a published build, find the `sensor-vX.Y.Z` release in
[GitHub Releases](https://github.com/rocketweb/squirrelops-home/releases).
Verify the [release and attestations](docs/RELEASE_SECURITY.md#verify-a-native-linux-installer)
before following its `SENSOR-RELEASE-VERIFICATION.md`. See the
[Linux guide](docs/LINUX_INSTALLER_TESTING.md) for system requirements,
pairing, backup and recovery.

### Sensor: Linux/NAS (Docker)

Container publication remains on hold. The 2.0 tree separates the
unprivileged sensor from a constrained `network-helper` companion. The sensor
uses a private bridge, a fixed non-root identity, a read-only root filesystem,
and no Linux capabilities. Only the helper receives host networking,
`NET_RAW`, and `NET_ADMIN` through a peer-authenticated, allow-listed Unix
socket API.

The Sensor workflow covers native Debian packages only.
The Home workflow publishes macOS artifacts only. See
[Release security](docs/RELEASE_SECURITY.md).

### macOS App and Sensor

Requires macOS 14 (Sonoma) or later on Apple Silicon (ARM64). Intel Macs are
not supported. This applies to both the macOS app and the native sensor.

Use the signed and notarized `.pkg`. It contains the app, sensor, locked Python
dependencies, and privileged helper. Do not use the old standalone
`install-macos.sh` release asset. That script could fall back to an unpinned
package index when it was separated from the source tree.

Choose a published `home-vX.Y.Z` release and download its
`RELEASE-VERIFICATION.md`. Before following that document, verify release
immutability and its attestation against the Home release workflow, exact
signed-tag source commit, and `refs/heads/main`. The commands are documented in
[independent verification](docs/RELEASE_SECURITY.md#independent-verification).

Use the verified document's version-specific commands to download the package
and checksum, verify the package attestation, Developer ID signature and
notarization, and install. That document supplies the exact component versions
and package digest; GitHub's editable release description is a convenience pointer.

The source-checkout-only `scripts/install-macos.sh` remains available for
development. It requires the local `sensor/uv.lock`, exact `uv` version, and
fails closed if the locked source project is absent.

### macOS App

Download from [GitHub Releases](https://github.com/rocketweb/squirrelops-home/releases), or build from source:

```bash
cd app && bash build-app.sh
open "$(bash build-app.sh --print-bundle-path)"
```

For the supported Apple Silicon (ARM64) build, use Swift 6.0 and macOS 14+
(Sonoma). The source build options do not extend the supported Mac hardware.
Use the same SDK and scratch-directory options for building and querying the
bundle. See the [documented macOS 27 toolchain caveat](docs/DEVELOPMENT.md#macos-27-development-tool-caveat).

To use Studio Build Mac from source, first build its ARM64 guest with Docker
Buildx as described in [Studio Mini guest setup](docs/DEVELOPMENT.md#studio-mini-guest).
A debug app can build without the guest, but Studio will be unavailable;
release builds require the validated guest bundle.

## Pairing

Packaged local setup normally enrolls through the signed helper without a setup
key. Remote sensors are discovered via mDNS (`_squirrelops._tcp`) and use a
one-time 100-bit setup key. The remote pairing flow:

1. App discovers sensor on the local network
2. Sensor generates a setup key at startup. It is shown in the startup banner and stored as `pairing-key` inside the private sensor data directory (`--show-pairing-code` retrieves it)
3. User retrieves the setup key with the administrator-only packaged command and enters it in the app
4. App and sensor perform a versioned HMAC-SHA256 transcript proof, then derive a session key with HKDF
5. App generates a CSR, sensor issues a client certificate signed by its CA
6. All subsequent communication uses mutual TLS. The one-time setup key is invalidated after use

Packaged installs do not expose the setup key over a local socket. Process
identity checks cannot prove which process is using a connected descriptor
after file-descriptor passing. `pairing.allow_unsigned_local: true` enables a
source-development-only socket and reduces the local trust boundary to the
logged-in user.

## Development

### Build & Test

```bash
# App (Swift 6, macOS 14+)
(cd app && swift build && swift test)

# Sensor (Python 3.11+)
(cd sensor && uv run pytest)

# Docker source build only. Container publication remains blocked.
docker compose -f sensor/docker-compose.yml build
```

### Project Structure

```
app/          SwiftUI macOS app + privileged helper
sensor/       Python sensor and test suite
relay/        APNs push notification relay (Vercel Edge Function)
site/         Distribution site (get.squirrelops.io)
scripts/      Install scripts and tooling
docs/         User guide and documentation
```

### Sensor Module Layout

```
sensor/src/squirrelops_home_sensor/
├── alerts/        Alert dispatch (Slack, webhook, HA events) with a durable delivery queue, decoy/device handlers, incident grouping, retention
├── api/           FastAPI HTTP routers, WebSocket, dependency injection
├── config/        YAML config with env var overrides
├── db/            SQLite schema (v26), migrations
├── decoys/        Classic, mimic, and isolated deep-decoy orchestration, honey-name listener
├── devices/       Device manager, classifier, signatures, OUI
├── events/        Pub/sub event bus with audit log
├── fingerprint/   Multi-signal compositor and matcher
├── integrations/  Home Assistant registry client
├── network/       Virtual IP allocation, port forwarding
├── privileged/    macOS helper RPC and constrained Linux sidecar RPC
├── scanner/       ARP/port/mDNS/SSDP scanning
├── scouts/        Scout engine, scheduler, mimic orchestrator, templates, mDNS
├── secrets/       Keychain, encrypted file storage
├── security/      Port risks, security insights, known-device drift, Router Guard, internet exposure audit, name-poisoning tripwire
└── selftest/      Detection self-test
```

## Design Principles

- **Detection:** scans and decoys help investigate activity without blocking real devices. The sensor never blocks a device or changes a router, and the internet exposure audit only reads the router's forwards; the optional response contract hands any block to your own automation.
- **Bounded observation:** no inspection of unrelated traffic. Scout probes read service samples and decoys inspect requests sent to them. The honey-name listener reads only the question in multicast DNS lookups every host on the subnet receives, and on Linux Router Guard reads DHCP server answers and IPv6 router advertisements that reach the sensor host.
- **Local storage:** SQLite inventory and evidence, YAML configuration, and encrypted configuration secrets
- **Scoped listeners:** classic decoys use available host ports; fake hosts publish mDNS services on isolated virtual addresses
- **Conflict handling:** virtual addresses are checked before allocation, excluded from inventory, and evacuated when an active real device claims them. Reserve the pool outside DHCP; sleeping devices can still conflict.
- **Immediate decoy detection:** decoy alerts do not depend on a learning period; automatic baseline collection is not connected to the runtime

## License

SquirrelOps Home is open source under the [Mozilla Public License 2.0](LICENSE)
(`MPL-2.0`). You can run it at home or at work without a license fee. If you
distribute a build, tell recipients where to get the source for the MPL-covered
files, including any changes you made to them.

This license applies to the project code in this revision. For an earlier
release, see the license distributed with that version. Bundled components
retain their [own licenses](docs/THIRD_PARTY.md). The [trademark policy](TRADEMARK_POLICY.md)
covers the SquirrelOps name, logo and app icon.
