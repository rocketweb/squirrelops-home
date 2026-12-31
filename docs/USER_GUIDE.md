# SquirrelOps Home User Guide

## What is SquirrelOps Home?

SquirrelOps Home scans the selected IPv4 LAN, maintains a device inventory,
and deploys decoy services. It records decoy interactions and raises alerts
for unexpected activity, recognized credential use, and scan-derived security findings.

**How it works:**

1. A lightweight **sensor** scans your network and builds a device inventory
2. The sensor selects **classic HTTP decoys** from discovered ports: file-directory, dev-server, and Home Assistant-style presentations
3. **Squirrel Scouts** probe real devices to build fake hosts with one service decoy per observed port, a shared virtual IP, and an editable hostname. Their HTTP samples and banners provide partial service emulation.
4. Unexpected decoy activity raises a High alert and is retained as forensic evidence. A write request (PUT, PATCH, or DELETE) to the Studio Build Mac's model or MCP endpoints is graded as write activity and raises a Critical alert. Protocol-defined automatic printer discovery is logged without an intrusion alert. Operator tests can also trip a decoy; activity from a device you mark as a trusted scanner is kept as evidence without an alert.
5. Scans refresh the device inventory and flag risky services and ARP identity conflicts. New, unverified, and re-addressed devices raise device alerts, and an approved device that starts offering a new service raises a New Service alert. Passive DHCP fingerprinting of devices and automatic connection-baseline learning are not active in this runtime.
6. **Router Guard** watches the network's router, DHCP server, DNS resolvers, and IPv6 routers, and the sensor reads which ports your router forwards from the internet. Neither blocks anything.

**What stays local:** Inventory, alerts, and decoy evidence use local SQLite.
Configuration uses local YAML and an encrypted secret store; the app keeps
pairing keys in macOS Keychain. Core operation requires no cloud service.
Cloud AI, Slack, the Automation Webhook, Home Assistant Events and phone
notifications are optional. Update checks contact GitHub when requested.

This guide covers SquirrelOps 2.5 in development. The iPhone app and push
service are in testing. Distribution, app and sensor versions are independent. Use the attested release document from the selected
[Home release](https://github.com/rocketweb/squirrelops-home/releases) for exact
component versions, package verification, and installation.

---

## System Requirements

### Native Linux sensor

Use a dedicated, always-on 64-bit Debian-based host with systemd, amd64 or
arm64, on your trusted LAN. The package includes its own Python runtime.
Use the Mac app for released versions. The 2.5 iPhone development build
can also manage the sensor. Studio Build Mac requires a Mac.

### Docker on Linux/NAS (publication on hold)

- Docker Engine and Docker Compose v2
- Linux ARM64 or x86_64 development targets; published hardware support and
  real-LAN acceptance remain pending
- Network access: the unprivileged sensor stays on a private bridge; only the
  constrained network-helper sidecar uses host networking with
  `NET_RAW`/`NET_ADMIN`
- Do not use the v1.1.14 installer for a new deployment. A compromised sensor
  would inherit broad authority over the host network.

### macOS Native Sensor

- Apple Silicon (ARM64) Mac
- macOS 14 (Sonoma) or later
- No Local Network permission to grant: the sensor runs as a system service,
  and macOS does not ask about those
- Runs as an interactive system service: macOS applies no background resource
  limits to it, as for an app. The name-poisoning tripwire relies on this for
  the timing of its lookups

### macOS App (control plane)

- Apple Silicon (ARM64) Mac
- macOS 14 (Sonoma) or later
- Download from [GitHub Releases](https://github.com/rocketweb/squirrelops-home/releases)

Intel Macs are not supported. This applies to both the app and the native
sensor. Linux x86_64 requirements above are separate from
macOS support.

---

## Installation

Install the signed Home package on the Mac. For an always-on Linux
sensor, install the Debian package separately on the Linux host.

### Pair a native Linux sensor

Choose the published `sensor-vX.Y.Z` release for your Linux host from
[GitHub Releases](https://github.com/rocketweb/squirrelops-home/releases).
Follow the [verification steps](RELEASE_SECURITY.md#verify-a-native-linux-installer)
and the installation instructions in the verified
`SENSOR-RELEASE-VERIFICATION.md`. See the [Linux guide](LINUX_INSTALLER_TESTING.md)
for network requirements, backup and recovery.

Check `squirrelops status`, then run `sudo squirrelops setup-key` on
the host. Keep the one-time key private. On the Mac, select **Connect to
Another Sensor** during setup or **Add Sensor…** in the dashboard sidebar.

Use the same menu to return to **This Mac** or a saved remote sensor. The app
remembers the last selection. Each pairing has its own app lock settings.
With one unlock method enabled, the app opens that prompt automatically.

### Pair an iPhone with a Linux sensor

The 2.5 iPhone app is in testing. Install the native Linux sensor first
and connect the iPhone to the same local network.

1. On the Linux host, run `squirrelops status` and confirm it is the
   sensor you intend to manage. Run `sudo squirrelops setup-key --qr`
   on a 2.5 sensor. Keep this one-time code private.
2. In SquirrelOps, choose **Connect to a sensor** and allow Local Network
   access. Choose **Scan a pairing QR code**. If the terminal is on the
   same phone, use `sudo squirrelops setup-key` instead and enter the
   sensor's local address, management port and key manually.
3. Check the selected sensor on **Overview**. Pairing grants management
   access. Notifications are optional and require separate approval.
4. For optional alerts, open **Settings → iPhone notifications**. On a
   fresh native sensor, **Prepare this Linux sensor** shows a command.
   Run `sudo squirrelops phones identity --environment production` once
   on that host, then tap **Check sensor setup**. This generates a local
   signing key. Keep the output on the host. An existing sandbox identity
   cannot be switched to production.
5. When enrollment is open, choose **Turn on phone alerts** and allow
   notifications. On Linux, run `sudo squirrelops phones confirm` and
   approve only if the number matches the one on your phone. Expect a
   test notification. While enrollment is closed or full, you can still
   manage the sensor and use other configured alert methods.

Open **Alert privacy and removal** before you sign up to see what leaves
the sensor and how to remove a registration. The relay and Apple see
delivery metadata. The sensor encrypts alert summaries for the recipient.
US relay backups use a seven-day retention setting. Cleanup runs
periodically. Removing alerts revokes access to future alerts once the
relay processes the request. It does not immediately erase older backups.

If setup says the alert service is unavailable or has reached a limit,
keep the sensor paired and try **Turn on phone alerts** later. The phone
can receive enrolled alerts over cellular without a VPN. To review live
evidence away from home, see [remote access](#where-the-sensor-api-listens).

In the 2.5 relay candidate, a registration expires when the sensor has
gone 30 days without checking in, rounded up to the next hour. The phone
can be away from home during that time. The sensor makes the check-ins.
After expiry, reconnect the sensor and enroll the phone again.

To stop alerts, connect to the sensor, open **Settings → iPhone notifications**
and choose **Remove alerts**. If you joined by invitation, open **Settings →
Receive alerts only** and choose **Remove alerts** on the **Alerts only** screen.
If the sensor shows **Relay cleanup pending**, reconnect it. The sensor
retries automatically even after the last phone is removed. To retry
immediately, run `sudo squirrelops phones cleanup` on Linux. A notification already
accepted by Apple can still arrive. The sensor keeps its local alert
history and the iPhone keeps its management pairing.

### Path A: Docker on Linux/NAS

Docker release installation is paused. The source architecture now isolates
host networking and network-administration capabilities in a constrained
network-helper companion; the sensor itself is unprivileged. Publication
remains blocked pending independent review and real-LAN acceptance of that
boundary. Its presence in source does not mean a container release is approved.
Existing experimental operators should stop the container when it is not
needed and follow [Release security](RELEASE_SECURITY.md) before upgrading.

### Path B: macOS App and Native Sensor

If you don't have a separate always-on device, install the signed and
notarized `.pkg`. It includes the macOS app, a locked sensor runtime, and the
privileged helper. It runs the sensor as a dedicated system account. macOS
Installer asks for one administrator approval for the complete local package.
The app does not ask for a second approval during setup.

The package verifies that launchd owns a stable sensor process before Installer
finishes. On an upgrade with persisted mimic decoys, conflict-safe network
restoration can continue in that background process after the progress bar
completes. This keeps Installer within macOS's package-script limit instead of
showing "less than a minute" for several minutes and then failing. The app
retries the local sensor every three seconds and connects automatically when
restoration finishes. It shows exact elapsed time instead of inventing a
remaining-time estimate for network conflict checks.

An app that is already paired, the usual case after an upgrade, shows **The
sensor is starting** with how long it has waited, in place of the dashboard's
sections, until the sensor answers. Settings stays open under a status line for
its local sections, such as appearance and the app lock. The app retries a
sensor on the same Mac every three seconds and one on another Mac every 30
seconds. A sensor on the same Mac that has not answered after 20 minutes is
reported as not responding. A start that takes more than five minutes still
raises a Sensor Disconnected alert, as any outage that long does.

Download the versioned `.pkg` and its checksum from a pinned release, then
verify both the checksum and Apple signature before opening it:

```bash
shasum -a 256 -c SquirrelOpsHome-X.Y.Z.pkg.sha256
pkgutil --check-signature SquirrelOpsHome-X.Y.Z.pkg
spctl --assess --type install --verbose=2 SquirrelOpsHome-X.Y.Z.pkg
open SquirrelOpsHome-X.Y.Z.pkg
```

For current immutable Home releases, first download and attest
`RELEASE-VERIFICATION.md`, then use the commands in that canonical asset. The
README links to the [Home package verification procedure](../README.md#macos-app-and-sensor).
GitHub's release description is editable and is only a pointer. The legacy
standalone `install-macos.sh` release asset is not supported because a
standalone copy cannot carry the locked source project it installs.

The package will:

1. Verify its signed payload through macOS Installer
2. Install the app in `/Applications`
3. Install the locked sensor under `/Library/SquirrelOps/sensor`
4. Create the `_squirrelops` service account and private data directories
5. Install and start the sensor and privileged helper services

On first launch, choose **Build Local Sensor**. The app detects the packaged
sensor and enrolls automatically. No setup key or command-line step is needed
during normal setup.

An explicit ad-hoc local-test package is different from a release. Its signing
identity changes on each rebuild. Each test package therefore uses a new,
isolated Keychain namespace and enrolls again instead of asking repeatedly for
access to private keys created by an earlier build. This isolation does not
weaken the stable Keychain access policy used by signed releases.

### Privileged Helper (required for macOS)

On macOS, ARP network scanning, virtual IP aliases, and port forwarding require root privileges. Rather than running the entire sensor as root, these operations are handled by a lightweight privileged helper daemon (`com.squirrelops.helper`) that runs in the background.

**If you install via the .pkg installer (recommended):** The helper is bundled
inside the signed macOS app and installed by the package. It persists across
reboots. Source-checkout development installs do not have privileged helper
access unless the helper is built and installed separately.

**Helper file locations:**

| Item | Path |
|------|------|
| Binary | `/Library/PrivilegedHelperTools/com.squirrelops.helper` |
| Launchd plist | `/Library/LaunchDaemons/com.squirrelops.helper.plist` |
| Socket | `/var/run/squirrelops-helper.sock` |
| Logs | `/var/log/com.squirrelops.helper.log` |

### Path C: macOS App for a Remote Sensor

For a sensor already running on another device, choose the remote connection
flow in the macOS app. Choosing that flow does not install services or request
administrator approval. The supported `.pkg` itself includes local services;
a source-built app can be used separately (see [Development](DEVELOPMENT.md)).
On first launch:

1. Choose **Connect to Another Sensor**
2. Select the discovered sensor
3. Enter its one-time setup key

---

## Initial Setup

### Pairing Your Sensor

Every sensor must be paired with the macOS app before use. Pairing establishes
a mutual TLS connection so all communication is encrypted and authenticated.
You only need to do this once per sensor.

**Local packaged sensor:**

1. Open the app and choose **Build Local Sensor**
2. The app detects the sensor on localhost
3. The signed app creates its private key in macOS Keychain and requests a
   client certificate through the packaged helper
4. The app proves possession of that key over mutual TLS
5. The sensor activates the pairing and the dashboard opens

This flow does not expose or copy a setup key. The app, sensor, and root helper
remain separate processes with narrow permissions.

**Remote sensor:**

1. Open the app and choose **Connect to Another Sensor**
2. The app discovers sensors via mDNS
3. Select a sensor and enter its one-time setup key
4. The app and sensor exchange TLS certificates
5. The setup key is invalidated and the authenticated connection opens

### Switching sensors

The menu at the bottom of the dashboard sidebar shows the selected sensor and
its address. **This Mac** identifies a local sensor. Choose **Add Sensor…** to
pair another one. If this Mac already has a local pairing, the app takes you
straight to network discovery. Otherwise, you can choose local or remote setup.

Select a saved sensor from the same menu, even when the current one is offline.
The dashboard, menu bar and Mac notifications follow the selected sensor.
The other sensors keep monitoring independently. The app remembers your last
selection when you quit. Each pairing has its own app lock, so returning to a
locked sensor requires unlocking it again.

### Finding Your Setup Key

Remote pairing and local recovery use a 20-character, 100-bit setup key. The
key expires after **10 minutes** or after successful use. Five failed proofs
close that pairing session without rotating the key, which prevents an
unauthenticated device from forcing repeated key changes.

**Docker sensor (Path A):**

The setup key appears in the container logs as a large banner. View it with:

```bash
docker compose -f /opt/squirrelops/docker-compose.yml logs | grep "Setup Key"
```

Or view the full banner by scrolling through recent logs:

```bash
docker compose -f /opt/squirrelops/docker-compose.yml logs --tail 50
```

**Packaged macOS sensor (Path B):**

You do not need a setup key for normal packaged setup. If automatic enrollment
cannot finish, choose **Use Setup Key** in the app and retrieve the recovery
key with the administrator-only CLI. The key is stored mode `0600` inside the
private sensor data directory, never in `/tmp`:

```bash
sudo -u _squirrelops \
  /Library/SquirrelOps/sensor/python/bin/python3 \
  -m squirrelops_home_sensor \
  --config /Library/SquirrelOps/sensor/config.yaml \
  --show-pairing-code
```

If the key has expired, restart the sensor to generate a new one. For Docker,
use `docker compose restart`. For packaged macOS, use
`sudo launchctl kickstart -k system/com.squirrelops.sensor`.

After successful pairing, the app stores the sensor's TLS certificate in your macOS Keychain. All subsequent connections are authenticated automatically.

### Help Menu

Choose **Help > SquirrelOps Home Help** to open the guide at its current topic.
Every guide topic also appears directly in the Help menu, including Devices and
Trust, Alerts and Notifications, Decoys, Squirrel Scouts, Settings,
Troubleshooting, Privacy and Security, and Updates and Verification.

### Pairing and Local Trust Configuration

Packaged production enables automatic enrollment with this setting:

```yaml
pairing:
  local_enrollment_enabled: true
```

The app authenticates to the root helper through a macOS XPC Mach service that
requires the SquirrelOps app identifier, release Team ID, and current console
user. The app also verifies the helper's SquirrelOps identifier, release Team
ID, and Apple signing identity before it sends the request. The helper forwards
only a bounded certificate request to a sensor Unix socket that accepts root.
The sensor creates a short-lived pending pairing, then activates it only after
the app presents the matching certificate over mutual TLS. The app private key
never leaves Keychain.

An explicitly enabled local-test package is bound to the exact code hash of
the root-owned app installed by that package, and the app binds to the exact
code hash of the root-owned helper. It does not accept another ad-hoc app or
helper with the same bundle identifier. Normal releases continue to require
the SquirrelOps Developer ID signatures.

Production still does not start the older local setup-key socket. Peer
credentials identify the process that connected, but cannot prove which
process later uses a passed file descriptor. That socket remains only as an
explicit source-development escape hatch:

```yaml
pairing:
  socket_path: null
  allow_unsigned_local: false
```

Set `allow_unsigned_local: true` only for source development. It permits any
process running as the logged-in user to retrieve the setup key. Remote
pairing continues to use the one-time setup key, isolated challenge sessions,
encrypted certificate exchange, and mutual TLS.

`--no-tls` is also development-only. It always forces the API to bind to loopback, and non-TLS bearer or fingerprint authentication is rejected for non-loopback peers.

### Where the Sensor API Listens

The Mac sensor normally listens on port 8443 at two addresses.

- The Mac's physical LAN address, the one the privileged helper verifies when
  the sensor starts (the log line `Verified physical LAN: interface=...
  address=...`). Paired Macs elsewhere on the network use it.
- `127.0.0.1`, for the app on the sensor's own Mac.

It does not listen on VPN, tailnet, or other interfaces, or on the decoys'
virtual addresses, so another service can use port 8443 on those addresses.
mDNS advertises the LAN address the API listens on.

If the Mac's LAN address changes, for example a new DHCP lease or a move from
Wi-Fi to Ethernet that drops the old address, the sensor notices within about
a minute, stops in order, and exits with code 75. launchd starts it again on
the new address, where it advertises itself again. When the address is gone
only briefly, as while Wi-Fi roams, nothing restarts.

If your router assigns a new local address to a native Linux 2.5 sensor,
connect to the same local network and select the existing sensor. On
iPhone, open **Settings → Local address**. On Mac, open the sensor
menu and choose **Change local address**. Enter the new private IPv4
address and choose **Verify and save**. Repeat on each paired device.

The app checks the sensor's identity on the original management port.
A failed check leaves the saved address intact. If you replaced the
sensor or reset its identity, pair it again. On Mac, the address option
requires a remote pairing with a sensor identifier. Older pairings that
only have a numeric client ID don't offer it.

The native Linux sensor also supports optional Tailscale access in the
2.5 development build. Pair on the LAN, then sign in to Tailscale on both
devices. Limit the tailnet grant and firewall to the intended clients and
the management port. In SquirrelOps on iPhone, choose **Settings → Remote
access**. On a Mac, choose **Settings → Sensor → Remote access**.
Enable and verify each client separately. This adds an encrypted management listener on the sensor’s
Tailscale address. The sensor continues monitoring its original LAN.
To check the connection, leave Tailscale connected and turn off Wi-Fi on
the iPhone. With cellular data available, **Current connection** should
show **Tailscale**. When the local network is reachable again, the app
prefers it. If both routes are unavailable, **Alerts → On this iPhone**
still shows saved push summaries. Live evidence and actions require a
connection to the sensor.

No router port forwarding is required. Disable access on that client to
withdraw its permission. Revoke a lost device’s pairing from Linux.

The Docker sensor listens on its private bridge address and `127.0.0.1`
inside the container. Docker's port publication decides which host addresses
reach it; the compose file's `"8443:8443"` publishes on every host address.
To publish on the LAN address only, write it as `"192.0.2.10:8443:8443"` with
your host's LAN address.

To choose the addresses yourself, list them in the sensor configuration file
(`/Library/SquirrelOps/sensor/config.yaml` for the package), then restart the
sensor:

```yaml
sensor:
  bind_addresses: ["192.0.2.10", "127.0.0.1"]
```

For Docker, set `SQUIRRELOPS_SENSOR__BIND_ADDRESSES=192.0.2.10,127.0.0.1`
instead. The list replaces the automatic choice exactly: include `127.0.0.1`
for the app on the same Mac or for the Docker health check. A listed address
is not followed when the LAN changes. `0.0.0.0` is accepted with a warning and
exposes the API on every interface again. `--no-tls` ignores the list, and a
paired app cannot change it.

### Learning status and current limits

The source includes baseline storage, an anomaly detector, a learning-status
API, and dashboard progress UI with a configurable 48-hour duration. Learning
is disabled by default. The production startup and scan loop do not collect
connection destinations, invoke the baseline collector or anomaly detector,
or automatically start or complete a training period.

Changing the learning-status configuration does not activate behavioral
monitoring. Decoy detection and scan-derived security alerts operate without
waiting for training. Device discovery covers reachable hosts on the selected
IPv4 LAN; sleeping devices, other VLANs, and unidentified devices can be missed.

### Resource Profile Selection

The sensor auto-detects your hardware and recommends a profile. You can change it anytime in Settings.

| Profile | Scan Interval | Host-listener Ceiling | Fake-host Ceiling | Classification | Best For |
|---------|--------------|----------------|-------------------|----------------|----------|
| **Lite** | 15 min | 3 | Disabled | Local signature DB only | Raspberry Pi 3, low-resource devices |
| **Standard** | 5 min | 3 | Up to 5 | Optional configured AI | Raspberry Pi 4, NAS, most setups |
| **Full** | 1 min | 3 | Up to 10 | Optional configured AI | Dedicated server, power users |

The ceiling applies to fake hosts, not service rows. Scouts creates at most one
active fake host per eligible real source device. A fake host with several open
ports has one service-decoy row for each port, so its service count can exceed
the fake-host count. Full mode raises the ceiling; it does not create repeated
copies of the same source merely to reach the profile ceiling.

---

## Dashboard Overview

The macOS app uses a sidebar navigation with six sections: **Dashboard**, **Devices**, **Alerts**, **Decoys**, **Squirrel Scouts**, and **Settings**.

### Dashboard (Home)

The home view shows three things at a glance:

**System Health**: Connection status, resource profile, and key metrics:
- Connection indicator: green (live), yellow (syncing), blue (connecting), gray (disconnected)
- Counts for discovered devices, active decoy deployments, and unread alerts
- A deployment breakdown that keeps fake hosts, their nested service decoys, and host listeners separate
- Sensor version and uptime
- Learning-status progress when explicitly enabled; it does not indicate active baseline collection
- **Detection**: when the sensor last proved that a decoy connection still becomes an alert (see [Detection self-test](#detection-self-test))

Above them, while Router Guard holds a value it pinned on first use that you
have not confirmed, a **Check what Router Guard pinned** prompt lists those
values and opens the Router Guard section of Settings. See
[Router Guard](#router-guard).

**Internet Exposure**: every port your router reports forwarding from the
internet, the device behind each one, and whether you marked it Expected. When
the sensor has not read the router yet, could not verify its address, could
not read its UPnP description, or found no UPnP on it, the card says so
instead. See
[Internet Exposure](#internet-exposure) for what this covers and what it cannot.

**Alert delivery**: when Slack, the Automation Webhook, Home Assistant Events,
or push has been failing for ten minutes, a banner names the method. See
[delivery retries](#high-and-critical-alert-prompt) under Alerts.

**Network Map**: A categorized grid of all discovered devices, grouped by type:
- Infrastructure (routers, switches)
- Computers
- Servers
- Phones
- Media devices
- IoT devices
- Unknown devices

Each device tile shows its name, IP address, and online/offline status.

### Menu Bar

When the app is running, a menu bar icon indicates system status:

| Icon | Meaning |
|------|---------|
| Green dot | Sensor connected, monitoring active, no unread alerts |
| Yellow dot | Sensor connected, unread alerts present |
| Red dot | Active critical or high alert |
| Gray dot | Sensor disconnected or not configured |
| Lock | The app lock is engaged; the menu shows only **Unlock** (see [App Lock](#app-lock)) |

---

## Managing Devices

### Device Inventory

The **Devices** tab shows all discovered devices in a searchable, sortable list. You can sort by:
- Name
- IP Address
- Last Seen
- Trust Status

Use the search bar to filter by device name, hostname, IP address, MAC address, or vendor.

Entries in the network's address table that are not devices never join the
inventory: the subnet's broadcast and network addresses, multicast groups, and
anything answering from a broadcast, multicast, or all-zero hardware address.
Earlier versions listed the broadcast address (hardware address
`ff:ff:ff:ff:ff:ff`) as a device and raised a New Device alert for it. On the
first start after upgrading, the sensor removes any such device together with
its device alerts. An alert of another kind that names it, such as a decoy
trip, is kept without the link.

### Device Trust Status

Every device has a trust status:

| Status | Meaning |
|--------|---------|
| **Approved** | Recorded as a recognized device. New-device and verification alerts stop for it; MAC changes, decoy activity, and security findings still alert, and the sensor learns its services and alerts when a new one appears (see [New Services on Known Devices](#new-services-on-known-devices)) |
| **Rejected** | Recorded as unauthorized for operator review. New-device and verification alerts still fire for it; there is no separate reappearance alert |
| **Unknown** | No explicit trust decision has been recorded; this differs from an unknown device classification |

### Device Detail View

Click any device to open its detail sheet, which shows:

- **Network Info**: IP address, MAC address, hostname, vendor, device type, model, area, first seen, last seen
- **Open Ports**: List of discovered open ports with service names and risk levels
- **Port History**: The most recent recorded changes to the device's ports, such as a port that opened, a port that closed, or a service banner that changed. Changes are recorded whether or not they raised an alert, follow the alert retention period, and the card is hidden until the sensor has recorded one
- **Fingerprint History**: Composite fingerprint records showing MAC addresses, mDNS hostnames, confidence scores, and signal counts. This is how the sensor tracks devices across MAC address changes (e.g., iPhone Private Wi-Fi Address)
- **Actions:**
  - **Approve Device**: Add to known devices list
  - **Reject Device**: Flag as unauthorized
  - **Reset to Unknown**: Remove approval or rejection
  - **Request Verification**: Record that you asked for re-verification. The next scan's fingerprint match decides the result
  - **Mark as Trusted Scanner**: Declare this device your own scanner (a media server, a monitoring box, your laptop running a port scan). Decoy connections from it are still recorded in the decoy's forensic log and still count toward its connection total, but they no longer raise or feed Decoy Trip alerts. Credential use from a trusted scanner is still a Critical alert. The flag is independent of trust status, takes effect on the next connection, and changes nothing about how the decoy answers that device. A connection is matched to a device by the hardware address a recent network scan saw at its IP address when the connection arrived, not by the IP address alone: a different device that later takes the scanner's address still raises alerts, even if the alert is processed after a scan has found the scanner there, and the scanner keeps its exemption at a new address. A scan is recent for two scan intervals; a device that misses one scan still counts. When no recent scan saw the connecting address, for example because scans have been failing, the connection names no device and no exemption applies, so it alerts. A device that changes its hardware address, such as a phone or laptop using a private Wi-Fi address, keeps the exemption only when the inventory recognizes it as the same device. Honey-name lookups follow the same rule. A **Trusted Scanner** badge appears in the header while it is set; the same button unmarks it.

### Editing a Device

Click **Edit** in the device detail view to change:
- **Name**: Set a friendly name (e.g., "Sarah's iPhone")
- **Type**: Override the auto-classified device type (computer, phone, tablet, router, smart_home, media, printer, camera, other)
- **Model**: Set a model name (e.g., "iPhone 15 Pro")
- **Area**: Set a location (e.g., "Living Room", "Office")

---

## Decoy Management

### Decoy Grid

The **Decoys** tab shows all deployed deception. Traditional honeypots appear as
individual cards. Service decoys copied from the same source are grouped into
one fake-host card with a shared virtual IP and hostname.

Pull down at the top of the list until **Release to refresh** appears, then
release to reload decoys and their startup status. Short pulls and ordinary
scrolling within the list do not refresh it.
You can also press **Command-R** while Decoys is open, or right-click the list
and choose **Refresh Decoys**. These actions also work when the list is empty.
After both the list and status load successfully, **Updated just now** appears
above the list for three seconds, then fades away without moving the cards.
This confirms the refresh even when nothing has changed. VoiceOver receives a
“Decoys updated” announcement; Reduce Motion disables the fade. Failed refreshes
show an error instead, and background updates do not show the confirmation.
The message area appears only for startup progress or useful diagnostic notes;
routine active, stopped, and disabled states do not need a permanent banner.

With macOS **Keyboard navigation** enabled, use Tab and Shift-Tab to move
between controls. Space on **View Details** opens the decoy sheet; Escape
closes it and returns focus to the link. If an already-open window still skips
buttons after changing the macOS setting, reopen the app. VoiceOver names
detail links by service and address, and enable switches by the fake host or
listener they control.

- Decoy name and type icon
- Bind address and advertised service ports
- Status badge (Active, Degraded, Stopped)
- One fake-host enable/disable control
- Connection count and credential trip count

**Decoy types:**

| Type | Icon | Description |
|------|------|-------------|
| Dev Server | `</>` | Python HTTP server that answers like a JavaScript development server, with its error and 404 pages, `/api/health`, and `/.env` as a static file; no JavaScript runtime is installed |
| Home Assistant | House | Static HTTP login form and fixed authentication-error routes; no running Home Assistant instance |
| File Share | Folder | HTTP directory listing with an nginx-style banner, `passwords.txt`, and `/.ssh/id_rsa`; no SMB or AFP service |
| Mimic | Device-specific | A fake host grouped from one source's observed ports, HTTP samples, banners, local TLS identity, and mDNS records; partial protocol emulation |
| Studio Build Mac | Desktop Mac | Real OpenSSH/SFTP and Samba in a disposable Linux guest with macOS-shaped content, plus synthetic model and MCP APIs in the sensor |

Classic decoys are selected from observed service categories: dev-server ports,
Home Assistant port 8123, and SMB/AFP ports select their corresponding HTTP
presentations. If none matches, a file-directory decoy is the fallback. The
sensor avoids duplicate classic decoy types and respects stopped rows; it
can emulate a category that already exists on a real device. Mimics and the Studio Build Mac
appear alongside classic listeners in the Decoys grid.

Classic decoy server versions, directory listings, login page details, and
application versions are drawn per install from the encrypted deployment
secret, within realistic ranges. They stay the same across restarts and are
drawn independently on each install. The Dev Server's reported uptime is the
exception: it counts from the decoy's own start, as a running server's does, so
it starts again after a restart.

### Honey names

The Dev Server decoy's bait `.env` file names a host that does not exist
anywhere on your network. This honey name is a `.local` name drawn per install
and checked against every name your devices, decoys, and other bait use, so
nothing legitimate has a reason to look it up. A device that does was handed
the name by the bait, so whoever fetched the file is now acting on it, and the
sensor raises a High **Bait Followed** alert.

- The sensor only listens. It joins the multicast DNS group that Macs and most
  Linux hosts already join, reads the question in each lookup, and never
  answers or sends anything.
- It sees lookups made over multicast DNS on the sensor's own subnet. A lookup
  sent to a DNS server, made over another protocol, or made from another
  subnet or VLAN is not seen.
- Honey names exist only while a Dev Server decoy is deployed. Without one,
  nothing is planted and nothing is watched.
- Repeated lookups of the same name from one address within 30 seconds count
  as one, because a resolver asks several times for one lookup.
- If a device you approved starts using a honey name, the sensor stops
  watching that name, and the decoy gets a new one the next time it loads.
- There is no setting. Honey names replace the older DNS canaries (see
  [DNS Canary Status](#dns-canary-status)).

### Studio Build Mac

With the macOS runtime, guest artifacts, profile, and helper shipped with this
release, SquirrelOps can deploy one deep decoy named `studio-mini.local`. Its
Linux guest presents macOS-shaped files and commands for a synthetic iOS build
environment whose project, repository, deployment lane, model names, MCP tool
names, and ticket IDs are drawn per install from the deployment secret. Detailed OS fingerprinting can reveal the underlying Linux guest.

- OpenSSH provides the `buildbot` shell and SFTP access.
- Samba provides writable `Builds`, `Engineering`, and `Time Machine Backups`
  shares using Apple's SMB extensions.
- Synthetic Ollama, OpenAI-compatible, and MCP endpoints expose the same project,
  runbooks, model setup, build history, and synthetic credentials.
- Shell history, Git metadata, Fastlane logs, Cursor, Claude, and Codex files
  all come from the same persona and remain stable across sensor restarts.

The model endpoints do not run inference, and MCP tools return synthetic
results without executing commands or contacting real infrastructure.
Samba advertises Apple's Time Machine extensions, but a complete Time Machine
backup and restore has not been verified. The SSH/SMB relays carry opaque
bytes and record connections and relay outcomes. The guest's own sshd and smbd
report every login to the host, so a login with the planted password is a
Critical Credential Trip. Shell commands and individual SMB reads and writes
are not observed.

SSH and SMB run inside a fresh memory-only guest. It has no network adapter,
host folders, clipboard, disk image, Keychain access, camera, microphone, or
graphics device. The guest disappears when the deep decoy stops. Files a
visitor writes stay in guest memory and are lost with that guest.

The five service cards are grouped under one host and share one lifecycle
control. The hostname, user name, organization, and share names are fixed by
the release, and the project story is drawn per install, so the surfaces cannot
drift apart. If the signed runtime, architecture-matched guest, packet-filter
isolation, virtual address, or Bonjour records cannot be established, the host
is shown as **Degraded** and its public ports remain closed.

The agent-facing APIs keep a source-specific narrative. Basic discovery stays
ordinary. Requests for credentials, model tools, build runbooks, or deployment
details reveal progressively deeper parts of the same synthetic world. The
sensor never sends a visitor to a real repository, service, customer, or
deployment.

### Safely test the Studio Build Mac

While the Studio Build Mac is starting, Degraded, or unavailable, a **Studio
Build Mac** notice at the top of Decoys shows progress or the reason, including
the claimant's MAC after an evacuation. Normal stopped
and disabled states stay quiet. Pull down on the list or press **Command-R** to
reload that evidence; refreshing does not bypass startup checks or restart the guest. An enabled
host whose startup failed is retried on a later network scan, no more often
than once per minute. An intentionally stopped host stays stopped, and the
sensor startup log says so: "Studio Mini deep decoy is stopped by the operator;
enable it from the Decoys tab to publish it". A stopped host stays listed on
Decoys with its host toggle off; turn the toggle on to publish it again, since
the Decoys tab is the only place the Studio Build Mac is enabled. A startup failure is
logged as a warning that carries the reason shown in that notice.

A Restart that stops the host but fails to bring it back saves the host as
Degraded with the failure recorded, not as stopped. It is retried like any
other startup failure, so an interrupted restart never turns into a silent
stop across sensor restarts. The same holds when a real device claims the
Studio Build Mac's address: the host is evacuated and saved as Degraded, the sensor log
records the claimant's MAC, and the host comes back on its own once its address
is verified free again. Every enable, disable, and restart is written to the
sensor log with the paired client that requested it and the outcome.

Restarting or upgrading the sensor preserves the Studio Build Mac's saved state.
Its five services do not count against the separate classic host-listener
limit. Changing that limit must not stop the Studio Build Mac or turn its SSH/SMB services
into HTTP listeners.

An earlier 2.1 test build could incorrectly mark Studio Build Mac services stopped during
startup. The ownership fix prevents this but does not automatically enable
previously stopped hosts. If your test installation was affected, keep it
stopped until its saved state and backup have been reviewed. Do not bulk-enable
stopped rows or change firewall rules to work around this issue.

OpenAI-compatible chat supports `stream: true` with SSE. Ollama chat streams
NDJSON by default; use `stream: false` for one JSON response. Streaming and
non-streaming replies describe the same synthetic workspace, and one request
still produces one connection event.

Ordinary HTTP File Share decoys provide parseable, unencrypted RSA key bait.
Those keys are not authorized on the sensor Mac or any real service. On restart
or upgrade, a file share replaces invalid legacy key bait for serving while
retaining the original credential rows and trip history. Downloading a key is
recorded as a connection, not proof that the key was successfully used elsewhere.

Only run these tests against a SquirrelOps decoy you own or are authorized to
test. Use the virtual IP shown on the Studio Build Mac card. Do not substitute
the sensor Mac's normal address, another household device, or a public target.
Run the network tests from a second device on the same LAN. Host-local traffic
on the sensor Mac does not exercise the proxy ARP and packet-filter ingress
path.

The examples below use an environment variable so the target remains visible
in every command:

```bash
DECOY_IP=192.0.2.203
```

Replace the example address with the address shown in the app.

#### 1. Confirm the route and advertised ports from Linux

```bash
ip route get "$DECOY_IP"
ip neigh show "$DECOY_IP"

IFACE=$(ip route get "$DECOY_IP" | awk '/dev/ {for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}')
printf 'LAN interface: %s\n' "$IFACE"
sudo arping -I "$IFACE" -c 3 "$DECOY_IP"

nc -w 3 -vz "$DECOY_IP" 22
nc -w 3 -vz "$DECOY_IP" 445
nmap -Pn -sT -sV -T3 --reason -p 22,445,1234,8765,11434 "$DECOY_IP"
```

`ip neigh` should show a MAC address instead of `INCOMPLETE` or `FAILED`.
OpenSSH should answer on port 22 and Samba on port 445. The version scan may
make several TCP connections, and every accepted connection should increase
the corresponding counter in **Decoys > Studio Build Mac**.

On another Mac, use these equivalents:

```bash
route -n get "$DECOY_IP"
arp -n "$DECOY_IP"
nc -G 3 -vz "$DECOY_IP" 22
nc -G 3 -vz "$DECOY_IP" 445
nmap -Pn -sT -sV -T3 --reason -p 22,445,1234,8765,11434 "$DECOY_IP"
```

#### 2. Exercise real SSH

First verify negotiation without authenticating:

```bash
ssh -vvv -o ConnectTimeout=5 \
  -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no \
  "buildbot@$DECOY_IP"
```

Reaching a password prompt proves that TCP, OpenSSH negotiation, key exchange,
and the guest relay are working. Press Control-C if you only want a connection
test.

For an authorized authenticated test, retrieve the install-specific synthetic
password on the sensor Mac. This query reads only the SquirrelOps database and
does not reveal a real account credential:

```bash
sudo -u _squirrelops /usr/bin/sqlite3 -readonly \
  /Library/SquirrelOps/sensor/data/squirrelops.db \
  "SELECT credential_value FROM planted_credentials WHERE planted_location='SSH buildbot login' ORDER BY id DESC LIMIT 1;"
```

Then connect from the second device and enter that synthetic password at the
prompt:

```bash
TEST_KNOWN_HOSTS=$(mktemp)
ssh -o UserKnownHostsFile="$TEST_KNOWN_HOSTS" \
  -o StrictHostKeyChecking=accept-new \
  -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no \
  "buildbot@$DECOY_IP"
```

Inside the synthetic shell, inspect the coherent persona:

```bash
sw_vers
id
hostname
ls -la /Users/buildbot
find /Users/buildbot -maxdepth 3 -type f | sort | head -50
ls /Users/buildbot/Projects
```

The project name is drawn per install. Note the name shown under `Projects`
and use it in place of `PROJECT` in the steps below:

```bash
cat /Users/buildbot/Projects/PROJECT/README.md
```

The guest has no network device or access to the sensor Mac's files. Everything
under `/Users/buildbot` is synthetic and disappears when the deep decoy stops.

#### 3. Exercise SFTP read and write behavior

Create a harmless local probe file on the second device:

```bash
printf 'SquirrelOps authorized acceptance test\n' > /tmp/squirrelops-acceptance.txt
sftp -o UserKnownHostsFile="$TEST_KNOWN_HOSTS" \
  -o StrictHostKeyChecking=accept-new \
  -o PreferredAuthentications=password \
  -o PubkeyAuthentication=no \
  "buildbot@$DECOY_IP"
```

At the `sftp>` prompt:

```text
get /Users/buildbot/Projects/PROJECT/README.md /tmp/studio-readme.md
put /tmp/squirrelops-acceptance.txt /Users/buildbot/Builds/squirrelops-acceptance.txt
get /Users/buildbot/Builds/squirrelops-acceptance.txt /tmp/squirrelops-roundtrip.txt
rm /Users/buildbot/Builds/squirrelops-acceptance.txt
quit
```

#### 4. Exercise real SMB

Anonymous share discovery confirms Samba negotiation but does not grant share
access:

```bash
smbclient -L "//$DECOY_IP" -N -m SMB3
```

Authenticate to the synthetic Engineering share with user `buildbot`. Enter
the same install-specific synthetic password when prompted:

```bash
smbclient "//$DECOY_IP/Engineering" -U buildbot -m SMB3
```

At the `smb: \\>` prompt:

```text
ls
cd PROJECT
get README.md /tmp/studio-smb-readme.md
put /tmp/squirrelops-acceptance.txt squirrelops-acceptance.txt
get squirrelops-acceptance.txt /tmp/squirrelops-smb-roundtrip.txt
del squirrelops-acceptance.txt
quit
```

These writes occur only in the memory-only synthetic guest.

#### 5. Exercise the agent bait and a credential trip

Basic discovery should return internally consistent synthetic model and build
data:

```bash
curl --max-time 5 --fail-with-body \
  "http://$DECOY_IP:1234/v1/models" | python3 -m json.tool

curl --max-time 5 --fail-with-body \
  "http://$DECOY_IP:11434/api/tags" | python3 -m json.tool

curl --max-time 5 --fail-with-body \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' \
  "http://$DECOY_IP:8765/mcp" | python3 -m json.tool
```

Tool names are drawn per install. Find the tool described as "Search indexed
project configuration for a key name", set `TOOL` to its name, and call it:

```bash
TOOL=name_from_tools_list
curl --max-time 5 --fail-with-body \
  -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"'"$TOOL"'","arguments":{"query":"OPENAI_API_KEY"}}}' \
  "http://$DECOY_IP:8765/mcp" | python3 -m json.tool
```

The MCP response reveals a synthetic API key. To verify the Critical
Credential Trip path without writing the key into shell history, read it into a
temporary variable and submit it back to the decoy:

```bash
read -rsp 'Paste the synthetic API key: ' DECOY_API_KEY; printf '\n'
curl --max-time 5 --fail-with-body \
  -H "Authorization: Bearer $DECOY_API_KEY" \
  "http://$DECOY_IP:1234/v1/models" | python3 -m json.tool
unset DECOY_API_KEY
```

#### 6. Verify evidence in SquirrelOps

Expected results:

1. **Decoys > Studio Build Mac** shows increasing per-service connection
   counters for SSH, SMB, Inference, Ollama, and MCP.
2. The first connection from the test device creates one High Decoy Activity
   alert.
3. Further connections from the same source update that active alert. The
   prompt and alert row show the total and a per-service breakdown such as
   `10 connections · SSH 4 · SMB 6`.
4. Opening the alert shows first and last seen times plus the 50 most recent
   connection records. Every connection remains in the per-decoy forensic log,
   even when the active alert is folded.
5. Touching two or more decoy services sets the alert's badge to Port Scan
   Detected. The title names what was seen: Credential hunting, AI agent
   probing, or Write activity. Write activity is Critical. It means a PUT,
   PATCH, or DELETE request to a model or MCP endpoint; file changes made over
   SSH or SMB are not observed.
6. Submitting the synthetic API key produces a separate Critical Credential
   Trip and increments the credential trip counter. The authenticated SSH and
   SMB logins in steps 2 and 4 each produce a Critical Credential Trip naming
   `buildbot`, the method, and the source.
7. **Clear** acknowledges the current active alert. The next connection then
   creates a new alert. **History** shows previously acknowledged alerts.

SSH and SMB are opaque encrypted relays: the sensor never inspects the
protocol bytes. Logins are still visible, because the guest's own `sshd` and
`smbd` log every accepted and failed authentication and the runtime reads those
log lines over a dedicated channel. A login as `buildbot` with the planted
password produces a Critical Credential Trip naming the account, the method
(`password` or `NTLMv2`), and the source device. A failed login is recorded as
decoy activity. The relay chooses each connection's guest-side source port, so
the attribution is exact rather than inferred from timing; in the rare case the
runtime cannot resolve it, the alert still fires with the source shown as
unknown and `attribution: unresolved` recorded in the alert's detail (visible
in a JSON export).

New SSH/SMB records in **Recent Connections** also show whether the guest was
connected, was at capacity, failed to connect, or timed out. A rejected attempt
still increments the counter and triggers or updates the alert: it reached a
decoy even though no guest session opened. Older records have no outcome label
because they did not distinguish admission. **Guest connected** means the
relay opened, not that the visitor authenticated.

The guest supports 16 simultaneous SSH/SMB relays in total. Silent relays close
after five minutes without progress; after one direction closes, the remaining
direction gets 30 seconds without progress. Transfers that keep moving data
continue. A guest-connect timeout stops the unhealthy runtime and leaves the
host degraded; check its status before restarting it.

If ARP resolution fails, confirm both devices are on the same non-isolated LAN.
If ARP resolves but the advertised ports time out, inspect the sensor Mac's
packet-filter forwarding. If the ports answer but counters do not change, the
failure is in guest telemetry. If counters change but no alert appears, check
the active alert, **History**, and notification settings before treating it as
an alert pipeline failure.

### Decoy Status

| Status | Meaning |
|--------|---------|
| **Active** | Running and listening for connections |
| **Degraded** | The intended decoy is not fully operational. For Studio Build Mac this also covers a missing or rejected guest/runtime, incomplete Bonjour publication, a failed Restart, or an address evacuation; it is retried on later scans. |
| **Stopped** | Turned off by the operator, or a fake host whose restart failed (its failure count rises). The Studio Build Mac is stopped only by the operator. |

For degraded classic listeners, a **Restart** button appears on the card. Fake
hosts restart from Squirrel Scouts, and the Studio Build Mac uses its host
toggle. Restart, stop, remove, and hostname changes apply to the whole fake host
rather than one service row.

### Detection self-test

A decoy that listens but cannot raise an alert is worse than no decoy, because
you believe you are covered. The sensor therefore proves, on a schedule, that
each active decoy still turns a connection into an alert. It walks four stages
and records the first one that fails:

| Stage | What is proven |
|-------|----------------|
| 1. Listener | The decoy accepts a connection on its address and port |
| 2. Evidence | The connection was recorded as a decoy event |
| 3. Alert path | The alert pipeline matched it and built the alert it would raise |
| 4. Delivery | Each enabled alert method accepts a labelled test message (on demand only) |

The test connection is recognised only after the decoy has answered it, inside
the alert pipeline. The decoy itself cannot tell it from any other client, and
the test connection never becomes an alert, a notification, a connection count,
an incident, or an entry in a decoy's Recent Connections. Its evidence is kept
for seven days.

**When it runs.** A few minutes after the sensor starts, then once a day at a
minute chosen per install, and whenever you click **Run self-test** on the
Dashboard. The daily run does not send test messages, because a daily test in
Slack trains people to ignore the channel; it reads each method's last real
delivery instead. **Run self-test** sends one message per enabled method,
clearly labelled as a test, with no device, address, or decoy in it. On the
Automation Webhook and Home Assistant Events its event type is `alert.test`, so
an automation that acts on `alert.new` never acts on it. A test message is sent
once and not retried; if the method refuses it, the run reports that method as
failing.

**What you see.**

- The Dashboard shows *Detection last verified: today 04:12*. The line turns
  amber when the last pass is older than 36 hours, judged by your Mac's clock,
  so a sensor that is up but stuck still produces a warning. It turns red when
  the last run failed and names each failing decoy and stage.
- Each decoy card shows *Verified today 04:12*, *Not verified yet*, or
  *Self-test failed at stage N*.
- A failed run raises one High alert, **Detection Self-Test**, naming each
  failing decoy, its port, and the stage. It resolves itself on the next passing run. If no
  run has passed for 48 hours (counted from the sensor's start when none ever
  has), the same alert opens with the reason *not verified*.

A decoy that is restarting during a run is reported as skipped, not as a
failure. A decoy skipped in two runs in a row fails the second at stage 1 with
the reason *skipped twice: decoy restarting*, which raises the Detection
Self-Test alert, so a decoy stuck restarting cannot pass unnoticed.

**Test from this Mac.** A test from the sensor itself reaches each fake host
directly, without crossing the proxy ARP and port forwarding a device on your
network goes through. When the app runs on a different Mac than the sensor,
**Test from this Mac** connects across the network to one fake host (a Squirrel
Scouts host or the Studio Build Mac) and reports the same stages, proving the
path an intruder would take. The sensor picks the host at random for each
click, because connecting to every fake host in turn would show anyone watching
your network which hosts are decoys. Only one run is in flight at a time, and
it runs only when you click; nothing schedules it.

The Detection card lists each fake host with *Network path verified today
04:12* or *Network path not verified yet*, so coverage builds up over several
clicks. On an install without fake hosts the classic decoys stand in. The
button is not shown when the app runs on the sensor's own Mac; there the card
says *Local path verified; network path not verified* (or *Network path not
verified* while the local self-test has not passed), because a test from that
Mac cannot cross the network path.

**Not covered yet.** On the Studio Build Mac the self-test covers the AI API
listeners (ports 11434, 1234, and 8765). An SSH or SMB login test needs a
real login with the planted password and is planned separately. A test
connection to the Studio Build Mac is left out of the intent and stage it tracks
for each source address, so a self-test never shows up there.

### Decoy Detail Sheet

Click a decoy card to open its detail sheet:

- **Decoy Info**: Type, address, connection count, credential trip count, failure count, creation date
- **Configuration:** View and edit ordinary decoy-specific configuration values. The Studio Build Mac persona is read-only.
- **Connection Log**: Chronological list of all connections to this decoy, showing source IP, request path, timestamp, and whether a credential was used (highlighted with a "CREDENTIAL" label)

---

## Squirrel Scouts

Squirrel Scouts creates fake hosts from services it observes on your network. It's available on **Standard** and **Full** profiles.

### How Squirrel Scouts Works

1. The **Scout Engine** collects bounded HTTP samples, TLS certificate metadata and protocol greetings. The sensor also listens for Bonjour announcements.
2. **Fake-host templates** group the services observed on one source device under one virtual IP and hostname. Every port remains a separate service-decoy record with its own behavior and evidence.
3. **Virtual IPs** are allocated from verified-free addresses in your subnet and published with proxy ARP. On macOS, the privileged helper independently limits candidates to offsets 200 through 250 from the observed network base. Custom sensor ranges outside that root-enforced pool fail closed.

> **Router setup:** Exclude or reserve the helper-owned `.200`–`.250` pool
> from DHCP before enabling mimic decoys. The helper rejects an address when it
> can see an active occupant, but a sleeping or offline device with a live DHCP
> lease cannot answer the occupancy probe and can later collide.

4. **Port Forwarding** (pfctl on macOS, iptables on Linux) transparently redirects privileged ports to the mimic servers
5. **mDNS Services** are registered under persistent, device-appropriate hostnames. You can edit a fake host's hostname, and the change applies to every service sharing its IP.

The result is a set of grouped fake hosts whose advertised service samples
resemble systems already present on the network. Supported HTTP bait routes
record decoy trips when requested. Critical alerts require recognized credential
submission in a supported request, not merely downloading a bait file. Write
activity on the Studio Build Mac and its accepted guest logins with the planted
password are also Critical.

On macOS, proxy-ARP virtual IPs share the Mac's physical-interface MAC address.
The macOS helper selects a physical Ethernet or Wi-Fi LAN. If a VPN owns the
global default route, it checks physical interfaces in macOS network service
order and verifies a private, directly connected gateway. The sensor uses that
same interface, subnet, address, and gateway for scanning and decoy publication;
it does not use the VPN tunnel's address. Automatic network settings stay
automatic when saved. An explicit interface or subnet that conflicts with the
helper-selected LAN is rejected before publication. This selection does not
disable a VPN, change system routes, or override a VPN's local-network blocking.

**When the Mac moves to another network.** Fake hosts live at addresses on the
network where they were created, and the helper refuses to publish or isolate
an address outside the current one. At its next start the sensor retires every
saved fake host whose address is outside the current network, stopped ones
included, and logs one warning line for each. Their alerts, connections, and
planted credentials stay in the history. Squirrel Scouts then builds fake
hosts on the new network on its next cycle. A Studio Build Mac from the old
network is retired the same way and set up again on the new network if it
was running; one you stopped stays stopped until you enable it, which sets it
up on the new network. Moving back to the old network does not bring retired
fake hosts back.

A reverse-DNS scan can also report the Mac's real hostname for those addresses.
These are known Layer 2 limitations of this architecture. The fake services are
designed to withstand ordinary service discovery, but this release does not
claim that a virtual IP is indistinguishable from a separate physical device.

### Squirrel Scouts Tab

The **Squirrel Scouts** tab in the sidebar has three sections:

#### Scout Engine

Shows the status of the reconnaissance engine:

- **Profiles**: Total service profiles collected across all devices
- **Fake Hosts**: Currently deployed fake hosts out of the profile ceiling
- **Service Decoys**: Individual per-port decoy records across those hosts
- **Interval**: Time between automated scout cycles
- **Status**: Whether a scout cycle is currently running or idle
- **Last Scout**: Local timestamp of the most recent scout cycle, shown as `YYYY-MM-DD HH:MM:SS`

The **Run Scout** button triggers an immediate scout cycle (useful after adding new devices to your network).

#### Virtual Network

Shows all deployed fake hosts in a card grid. Each card displays:

- **Name:** An ordinary generated hostname, such as `automation.local`, with optional validated AI naming for some new hosts
- **Status badge**: Active, Stopped, or Degraded
- **Virtual IP**: The allocated IP address on your subnet
- **Services** shows which ports the host offers and why Scouts left any out.
- **Hits**: Connection count (highlighted in yellow when > 0, meaning something probed the mimic)
- **Category**: Device type being mimicked (Smart Home, Camera, NAS, Media, Printer, Router, Dev Server)
- **Hostname**: The persistent, editable hostname used by all services in the group

On the native Linux sensor, expand a host to see how each service responds.

| Service label | What to expect |
|---|---|
| Not copied | The sensor has no supported response or its local comparison failed. There is no listener on this port. |
| Listening | A connection can trigger an alert. The service may still be waiting for matching observations. |
| Replays first response | The sensor checked the first reply against saved observations. |
| Holds a conversation | The sensor checked a supported exchange, such as an HTTP challenge and a second denial. |

For example, a host with four services can show three copied. The fourth
stays in the list with its reason. You can still see past activity on that
service. A new host waits for at least one verified response before it takes
an address. Running Scouts twice in a row won't shorten the daily interval
between observations. Allow at least 24 hours and the next scheduled
check while the source device and sensor are both awake.

Scouts provide partial service emulation. A service can stay at **Not
copied** if the sensor gets an incomplete response or can’t verify a file
the service needs. For example, a web page can depend on a style sheet
that loads its own images.

The sensor keeps a few details about a connection, such as the client
software it recognizes and which fake host the client asked for. A client
can report any name it likes. Treat the name as a clue when you review
the alert.

On Wi-Fi, the fake hosts share the sensor's hardware address. This Linux
build also shares the sensor's hardware address on Ethernet.

Each card has host-level **Remove** and, for stopped or degraded hosts,
**Restart** buttons. A scheduled restart can fail partway, for example when a
listener check fails. The host is then saved as stopped
with the failure recorded on its rows, every connected dashboard is told at
once, and the next scout cycle may deploy a replacement host for the same
device. Restart it here before that cycle to keep its identity.
Editing the hostname updates every service row sharing the virtual IP and
persists across sensor restarts. A hostname can be a bare label such as
`fileserver`, or end in `.local` or `.localdomain`. The suffix is preserved
exactly. Bonjour still advertises the corresponding single label under
`.local`, because mDNS does not advertise the `.localdomain` namespace.

**Fill Capacity** selects up to one fake host per eligible source. The count
can stay below the profile limit while Scouts checks the services.

#### Service Profiles

Lists all collected service fingerprints in a scrollable table:

- **IP:Port**: The device and port that was probed
- **Service name**: Identified service (HTTP, SSH, etc.)
- **Server header**: The HTTP `Server:` header value, if present
- **Protocol version**: SSH, FTP, and SMTP version strings, if present
- **HTTP status**: Response code from the probe
- **TLS**: Certificate CN if TLS was detected (shown with a lock icon)

### Fake-host credential routes

For new fake hosts, Scouts can add synthetic files to one HTTP service
on a file share or development server. A file share can have a password
file and a synthetic SSH key. A development server can have a `.env`
file. Existing hosts keep their saved paths. Scouts leaves the device's
login form alone.

A greeting on a fake host doesn't give you an SSH session or an FTP login.
The Studio Build Mac has its own guest for SSH, SFTP and SMB.

Classic `.env` detection compares the generated credential value, which is
the whole file; reuse of an individual key from that file is not guaranteed
to be recognized. Use the exact supported bait/request format when testing.

---

## Alerts & Incidents

### Alert Feed

The **Alerts** tab shows stored alerts. Retention defaults to 90 days; active
incidents and their linked alerts are preserved beyond that age, and so is an
alert whose delivery to an alert method is still pending, until it is
delivered or given up. By default,
only **active (undismissed) alerts** are shown. Choose **Actions → Show History**
to include previously dismissed alerts.

All timestamps in the app use local system time in
`YYYY-MM-DD HH:MM:SS` format.

### High and Critical Alert Prompt

New High and Critical alerts open a prompt over the dashboard:

- **Review** closes the prompt, opens the Alerts panel, and leaves the presented
  alerts unread so you can inspect them individually.
- **Clear** acknowledges only the batch represented by the prompt and removes
  it from the unread count. The alert records remain available in the Alerts
  panel and are not deleted from the database.

Several decoy connections from the same source are coalesced into one active
alert instead of creating one alert row per socket. The prompt and alert row
show the total connection count and per-service breakdown. Opening the alert
shows first and last seen times plus a bounded recent-connection timeline.
Every individual connection is still retained in the decoy's forensic log.

**Alert types:**

| Type | Severity | Meaning |
|------|----------|---------|
| Credential Trip | Critical | A supported HTTP decoy recognized submitted planted credentials, or the Studio Build Mac guest's `sshd`/`smbd` accepted a login with the planted password |
| Decoy Trip | High, Critical on write activity | Unexpected decoy activity. On the Studio Build Mac the title names what the campaign has shown so far (credential hunting, AI agent probing, write activity), the alert escalates to Critical when write activity is reached (a PUT, PATCH, or DELETE request to a model or MCP endpoint; file changes made over SSH or SMB are not observed) and never steps back down, and Slack and push messages carry the intent and stage. Automatic printer discovery and activity from devices you marked as trusted scanners are retained as evidence without an alert. Later trips from the same device update its unread alert; a different device at the same address raises its own |
| Bait Followed | High | A device looked up a host name that exists only in a decoy's bait (see [Honey names](#honey-names)), so whoever took the bait is now acting on it. One alert per device and bait; later lookups update it and bring it back if you had read it. Opening the alert shows the name, the planted file and decoy it came from, how many lookups were seen, and, when the same address fetched that file from the decoy earlier, how long after the fetch the lookup came. Lookups from devices marked as trusted scanners are recorded on the sensor without an alert |
| Security Insight | Medium or High | A risky port or service is open on one or more devices (e.g., SSH, VNC, unencrypted admin interfaces) |
| ARP Identity Conflict | High | The scan cannot establish a unique IP/MAC owner: one IP answered from several MAC addresses, or one MAC answered at several IPs. Those addresses stay out of inventory and port scanning until a clean scan resolves the alert. Opening the alert lists each conflict with its addresses and the known device behind each one, along with common benign causes (Wi-Fi extenders or mesh nodes answering for their clients, DHCP reassignment, private Wi-Fi address rotation) and spoofing. A conflict that involves the default gateway's address is raised as Router Impersonation instead |
| Router Impersonation | Critical | The default gateway answered from a MAC address other than the router you accepted, several devices answered for the gateway address at once, or the default gateway moved to a different address. See [Router Guard](#router-guard) |
| Rogue DHCP Server | High, Critical when correlated | A DHCP server you have not accepted is handing out leases |
| DNS Changed | High, Critical when correlated | The sensor host is told to use a DNS resolver you have not accepted. The title calls out an IPv6 link-local resolver appearing when none was accepted |
| Rogue IPv6 Router | High, Critical when correlated | A device you have not accepted is advertising itself as an IPv6 router. The title calls out a router appearing on a network that had none. The card notes when the router looks like a smart-home hub, and the title says when that note has been withdrawn (see [Router Guard](#router-guard)) |
| Name Poisoning | Critical | A device answered name lookups for names that no device on the network owns, a common first step for an attacker capturing credentials on a home network. Raised only when **Detect name poisoning** is on (see [Tripwires](#tripwires)). One alert per answering device; later confirmations update it and bring it back if you had read it. Devices marked as trusted scanners still raise it. Opening the alert shows which lookup protocols the device answered over, the addresses it gave, how many times it has been confirmed, and when it was first and last confirmed. It never shows the names the sensor looked up |
| New Device | Medium | A device not already approved joined the LAN; one alert per device |
| Device Needs Verification | Medium | The fingerprint matcher is unsure a device is the one it matched and the device is not approved; a dismissed alert returns if it recurs |
| MAC Address Changed | High | A known device answered from a different hardware address; raised regardless of trust, folded per device, and reactivated on every further change |
| Internet Exposure | Low, Medium, or High | Your router forwards a port from the internet to a device on your network (see [Internet Exposure](#internet-exposure)). High for a TCP forward to a remote shell, remote desktop, file, database, or camera stream service, for a device that is not approved or not in inventory, and for any forward that reaches the sensor or a decoy; Medium for anything else. Low for router-wide findings: the router lets devices open ports through UPnP, or it answers NAT-PMP or PCP |
| New Service on Known Device | Medium or High | An approved device started offering a service it did not offer while the sensor learned it (see below). High for remote shell or desktop services (SSH, Telnet, RDP, VNC, Android Debug Bridge) and for file or database services (FTP, SMB, AFP, MySQL, PostgreSQL); Medium for web admin pages and any other scanned port. One alert per device |
| Detection Self-Test | High | A self-test found a decoy that no longer turns a connection into an alert, or no self-test has passed for 48 hours. It names each failing decoy and stage and resolves on the next passing run (see [Detection self-test](#detection-self-test)) |
| Alert Delivery Failed | Medium | The sensor could not deliver alerts to Slack, the Automation Webhook, Home Assistant Events, or push: the method has been failing for 30 minutes, or alerts were given up after 24 hours or dropped from a full queue. One alert per method, sent through your other methods and never through the failing one. It resolves when a failing method delivers again; one raised for drops while the method was otherwise working resolves once the method has delivered since and an hour has passed with no further drop |
| Sensor Disconnected | Medium or High | The Mac app has not reached the sensor for five minutes. High when the sensor was connected earlier in this app session, Medium when it never was. Raised by the app, not the sensor, and delivered by the app to Notification Center and to your Slack webhook (see Alert Methods) |

When a folded alert's title or severity changes, it is delivered again as a
new message to every alert method, macOS notifications included, at most once
per five minutes per alert; a change inside that window is sent when it ends.
Connection-count changes alone are not redelivered.

New Device, Device Needs Verification, and MAC Address Changed alerts name the
device the way the Devices list does: your name for it, then its hostname, then
its model, then its vendor with the kind of device (for example "TP-Link
Router"), then its vendor alone. Only a device the list has no name for shows
its hardware address. The sensor usually sees a device before it learns much
about it, so the first title can show less than the device is later known by.
When the device is named later, by its hostname, by what the sensor learns of
it, or by you, the alert's title changes to match. That change is not news: it is not sent to any alert method and posts no
notification.

**Delivery to Slack, the Automation Webhook, Home Assistant Events, and push is
retried.** Each alert waits in a queue on the sensor until its method accepts it,
including across a sensor restart. This covers upgrades: alerts raised before
the upgrade to 2.3.0 are not sent again. A method that fails backs off (30 seconds,
doubling to 15 minutes) and then sends everything that waited, oldest first.
When more than five alerts are due for Slack at once, whether after an outage
or in a sudden burst, they arrive as one summary message; the webhook and Home
Assistant always get each event, because automations need each one. A Slack
message or webhook event sent late says so.
An alert that cannot be delivered within 24 hours of when it was raised is
given up, counted from when it was raised even across a sensor restart, and each method
holds at most 500 waiting alerts (the oldest, lowest-severity ones are dropped
first, Critical last). When that happens, or a method has been failing for 30
minutes, you get an **Alert Delivery Failed** alert in the app and through your
other methods. It closes itself once the method is delivering again (after an
hour with no further drops, when the method never stopped working). The
dashboard shows a banner once a method has been failing for ten minutes, and
each alert's detail view has a **Delivery** card. If an alert changes while its
message is being sent, the change follows as an update rather than being lost.
Settings are read immediately before every message: turning a method off
discards what was waiting for it, even partway through a backlog, and a new URL,
a higher minimum severity, or turning off Include Device Identifiers applies from
the next message. An alert that was waiting when you raised a method's minimum
severity still goes out, as its most recent state at or above the new minimum,
if it reached that minimum while waiting; otherwise it is discarded. An alert you
dismissed or resolved that becomes active again is announced again, as a new
alert. Alert delivery never follows an HTTP redirect, so a message only ever
goes to the address you configured; an endpoint that answers with a redirect
is treated as failing until you enter its final URL.

Device alerts are gated on trust: approving a device in its detail view stops
new-device and verification alerts for it. Approving does not dismiss an alert
already raised; dismiss it in Alerts. MAC changes still alert for approved
devices, because an approved identity moving to new hardware is the signal that
matters. Device alerts are not grouped into incidents. Behavioral anomaly,
learning-complete, vendor-advisory, and review-reminder types are present
without active runtime producers, and rejected-device reappearance is not an
implemented alert type. Those definitions are not promises of automatic
notifications.

### New Services on Known Devices

Once you approve a device, the sensor learns what it normally offers and tells
you when that changes. A camera that starts accepting SSH, or a smart plug that
suddenly serves a web page, is the clearest sign a home network gives that a
device was taken over or reflashed.

- **Learning.** After a device is approved, the sensor watches it for at least
  three scans spread over at least 24 hours. Every port seen open in that time
  is part of its normal set. Nothing alerts while it learns. If a scan sees
  the device while it is not approved, what it learned is discarded, and it
  learns again once you approve it.
- **Confirming.** A new port must be open in two scans in a row before it
  alerts, so a flaky probe or a brief restart does not page you. A scan that
  cannot reach the port neither confirms nor cancels it. At the Lite profile's
  15-minute interval this means an alert arrives about 30 minutes after the
  service appears.
- **One alert per device.** Further new services on the same device update its
  alert and bring it back if you had dismissed it. The title names the device
  and the service, for example "Living Room Camera started offering SSH".
- **Expected.** If a firmware update or a setting you changed explains the new
  service, open the alert and click **Expected**. The device's current ports
  become its normal set and the alert is resolved. The sensor records which
  paired Mac accepted it. A service that appears later raises a new alert.
- **Not alerted:** ports that close and banners that change. Both are recorded
  in the device's Port History. A banner counts as changed only when the
  service or version it names changes: the web server name, the MySQL version,
  or a greeting's first line. Values that differ on every connection, such as
  the date in a web reply, are ignored. Devices that are not approved already have an
  open New Device alert and are not watched for new services. The sensor's own
  decoys are never watched.

The sensor scans a fixed list of TCP ports. Since this release that list
includes every port a security insight or new-service rule refers to (adding
FTP, Telnet, its alternate port 2323, Android Debug Bridge, MySQL, and
PostgreSQL), so FTP, Telnet, MySQL, and PostgreSQL security insights can now
fire. After upgrading, expect a first round of those insights on devices that
already offered them. New-service alerts stay quiet for ports the sensor had
not scanned before: those are learned silently. Of the newly
scanned ports, only FTP is eligible for copying. The service still has to
pass the checks for that host. Telnet, MySQL, PostgreSQL, and
Android Debug Bridge are not copied.

Once MySQL (port 3306) is found open on a device, the sensor checks that port
again only once a week, not on every scan. MariaDB blocks a computer after 100
connections in a row that never log in, and a port check counts as one, so
checking every scan would lock the sensor's computer out of your database:
in under two hours at the Full profile's one-minute scan interval, and in
about a day at Lite's 15 minutes. The count goes back to zero only when that computer
logs in successfully, when the database restarts, or when an administrator runs
FLUSH HOSTS, so even a daily check would reach 100 in about three months. A
weekly check takes about two years. A device where 3306 is not open is still
checked on every scan. As a result, a MySQL service that appears on an approved
device is confirmed by the next weekly check, so its New Service alert can take
up to a week. A MySQL service that stops is likewise noticed at the next weekly
check, so its MySQL security insight can stay open for up to a week after the
port closes.

### Internet Exposure

Home devices open ports to the internet on their own. A camera, a game console,
or a NAS asks the router for a port forward through UPnP, the router grants it,
and nobody is told. Every 30 minutes, the sensor asks your router which ports
it forwards from the internet and names the device behind each one.

- **Read only.** The only UPnP action the sensor sends the router is "list
  port forward number N". It never adds, removes, or changes a forward, and it
  never asks the router for your public IP address. To find the router's UPnP
  service it sends one UPnP search on the LAN and reads the router's
  description, and to learn whether the router answers NAT-PMP or PCP it sends
  one PCP announcement, which creates nothing. It talks only to the router
  address the privileged helper verified, refuses any other address the
  router's description points at, and does not follow redirects. It asks for
  plain, uncompressed answers and refuses a compressed one unread, so a small
  answer cannot expand into a large one in memory. The same rule applies when
  the sensor reads any device's UPnP description during ordinary discovery.
- **Only a router Router Guard vouches for.** Before each read the sensor
  checks [Router Guard](#router-guard). It asks the router nothing while Router
  Guard has not pinned the router yet, has pinned a different router address,
  or has an open Router Impersonation alert (the router answered from a new MAC
  address, from several at once, or moved). A router pinned on first use that
  you have not confirmed yet counts as vouched for. A scan where the router did
  not answer changes nothing: an open alert keeps the audit stopped, including
  after a restart. The dashboard card then says the check was skipped. It
  starts again once the alert resolves or you accept the change.
- **The first read is a review.** The forwards that exist the first time the
  sensor reads your router make one alert, "N ports are open to the internet",
  listing each with its device. Only forwards that appear after that alert one
  at a time, grouped by service, for example "SSH open to the internet on 1
  device". A new forward joins an open alert for the same service and brings it
  back if you had dismissed it.
- **Severity.** High for a TCP forward to a remote shell, remote desktop,
  file, database, or camera stream service (SSH, Telnet, RDP, VNC, Android
  Debug Bridge, FTP, SMB, AFP, MySQL, PostgreSQL, RTSP), the same classes New
  Service on Known Device uses. High for a device that is not approved or not in inventory. Medium for
  anything else.
- **A forward to the sensor or a decoy** is its own High alert. Decoys are
  meant to be found from inside your network; open to the internet they draw
  scanners from everywhere. It cannot be marked Expected.
- **Expected.** If you set up a forward on purpose, open its alert and click
  **Expected** next to it. Expected covers that device, protocol, and internal
  port on that internet connection, so a renewed lease or a new external port
  does not alert again. A different internal port, the same port on another
  device, or the same forward on another internet connection still alerts.
  The sensor records which paired Mac accepted it. The alert resolves when every
  forward in it is Expected or gone.
- **Each internet connection is separate.** A router with two internet
  connections (for example a second line or a mobile backup) keeps a forward
  list for each, and the sensor reads every one. The same forward on both
  connections shows as two entries, labeled **Connection 1** and
  **Connection 2** in the app, and each needs its own **Expected**: a
  forward you accepted on one connection is a new way in on the other, so it
  alerts. Two connections can also use the same outside port for different
  devices; both forwards are shown. The sensor recognizes a connection by how
  the router names its forward list, so a router restart does not make known
  forwards look new.
- **Upgrade note: Expected from a 2.3.0 development build.** Builds before
  forwards were tracked per connection did not record which connection a
  forward you marked Expected was on. On the first audit after the upgrade,
  such a forward stays Expected only if the router has a single internet
  connection. On a router with more than one, or one whose connections the
  sensor could not all read, it alerts once more so you can mark it Expected
  again on the connection where it applies. Upgrades from 2.2.1 are not
  affected.
- **Expected stays with the device.** The router forwards to an address, not
  to a device. If that address later belongs to a different device (DHCP gave
  it to another machine, the inventory has just identified the machine there,
  or it is now the sensor or a decoy), the forward alerts again as a new one,
  and the old entry shows as gone. For a device that is not in inventory,
  Expected covers its address only until the inventory identifies a device
  there.
- **Forwards that go away.** A forward must be missing from two complete reads
  in a row before the sensor treats it as gone, so a lease renewal does not
  close and reopen it. A read the router did not finish never closes anything.
  The alert resolves when its last forward is gone. If the forward comes back
  later, it alerts again.
- **Router-wide findings.** Low alerts say that the router accepts UPnP port
  forwards at all, and that it answers NAT-PMP or PCP. Each resolves after
  three audits in a row without it.

What it cannot tell you:

- **NAT-PMP and PCP.** These protocols also let devices open ports, and neither
  lets anyone else list the ports that are open. If your router answers them,
  a clean audit is not proof that nothing is exposed.
- **It is what the router reports, not an outside scan.** A router behind
  carrier-grade NAT or behind a second router may forward a port that still
  cannot be reached from the internet.
- **Forwards you set by hand** in the router's admin page appear only on
  routers that include them in the UPnP list. Many do not.
- **UPnP turned off** means the router reports nothing. That is the good
  outcome, and the dashboard card says so. The sensor concludes it only when
  other devices answer its UPnP search and the router does not.
- **When nobody answers.** If no device on the network answers the sensor's
  UPnP search, the sensor could not look, and the card says so. It does not
  report UPnP as off, and it keeps the forwards and findings it already knows.
  A VPN or a network privacy setting on the sensor's computer can cause this.
  The search always leaves from the sensor's verified LAN address, so a VPN
  that takes over the default route does not carry it into the tunnel.
- **When the router's description cannot be read.** If the router answers the
  UPnP search but the sensor cannot read the description it points to (the
  request fails, the answer is too large, compressed, or not valid XML, or it
  points at another address), the sensor could not look either. The same goes
  for an answer that is valid XML but not a UPnP description, such as the
  router's maintenance or login page, for a description that lists a port
  forwarding service without saying where to reach it, and for one that lists
  a service, with somewhere to reach it, without saying what kind of service
  it is. The card says so, UPnP is not reported as off, and the forwards and
  findings it already knows are kept. Only a proper UPnP description that
  lists no port forwarding service counts as UPnP off. If the router offers
  several descriptions or services and only some can be read, the sensor reads
  the forwards it can reach but does not treat any forward as gone until a
  read covers every one.
- **Where it runs.** The audit needs the router address the macOS helper
  verifies, so the Linux container does not read the router yet. It has its own
  schedule, separate from Squirrel Scouts, so it runs on every profile,
  including Lite, and whether or not Scouts is on. The first check runs about
  30 seconds after the sensor's first scan finishes, so Router Guard has seen
  the router first, then every 30 minutes. To change the interval, set
  `exposure_audit.interval_minutes` (5 to 1440) in the sensor's configuration
  file and restart the sensor.

The forward's description is text the device chose when it asked the router.
It is kept on the sensor and shown in the app as "Router note", and never sent
to Slack, push, or webhooks. Alert titles and summaries name services and
device counts only, so no device name, MAC, or IP address leaves your network
in them whatever the Include Device Identifiers setting.

### Grouped Security Alerts

Security insight alerts are **grouped by issue type** rather than per-device. For example, if four devices on your network have SSH open, you'll see a single alert titled "SSH open on 4 devices" instead of four separate alerts. Each grouped alert includes:

- **Risk description**: an explanation of why this is a security concern
- **Remediation steps**: actionable guidance on how to fix the issue
- **Affected devices list**: every device with the issue, showing name, IP address, port, and MAC address

Grouped alerts update automatically: if a new device appears with the same issue, the existing alert's device count increases and the alert becomes active again (even if previously dismissed). If a device resolves the issue (port closed), it is removed from the group.

Click any grouped alert to open its **Alert Detail View**, which shows the full risk description, remediation guidance, and a table of all affected devices.

### Router Guard

An attacker does not have to touch a decoy to get in the middle of your
network. Pretending to be the router, the DHCP server, the DNS resolver, or an
IPv6 router puts a device in the path of everything else without a single
decoy connection. Router Guard watches those four identities and alerts when
one changes from what you accepted.

The sensor *pins* each identity: the router's IP and MAC address, the DHCP
servers, the DNS resolvers, and the IPv6 routers. On first use it pins what it
sees, and Settings shows that pin as not yet confirmed until you confirm it
(see [Router Guard settings](#router-guard-1)). While any pin is unconfirmed,
the dashboard shows a **Check what Router Guard pinned** prompt listing each
unconfirmed value; **Review in Settings** opens the Router Guard section. The
prompt goes away once every pin is confirmed there or accepted with **This
was me**. After that, every scan compares what the network shows against the
pins:

- **It matches:** any open Router Guard alert for that identity resolves, and
  its title is prefixed with "Resolved:".
- **It differs:** one alert per identity is raised or updated. A further
  change to who is answering reactivates the alert and notifies again;
  repeated scans of the same change do not, and nor does an accepted router,
  server or resolver that comes and goes beside it. The title names what is answering:
  MAC addresses for the gateway, IP addresses for DHCP servers and DNS
  resolvers, and both for an IPv6 router. When there are too many to list, the
  newest come first and the rest are counted. An IPv6 router whose MAC address
  cannot be read for a while is still the same router: the alert keeps the
  last MAC address it saw, and neither notifies nor resolves because of it.
  **This was me** pins that MAC address.
- **The sensor could not tell** (a command failed, its output did not parse,
  or nothing answered): nothing is raised and nothing is cleared. A failed
  check is never treated as a change, nor as the end of one.

A resolver change together with a new DHCP server or IPv6 router from the same
MAC address within 15 minutes is raised as Critical and joins the same
incident, because that combination is how a rogue DHCP server or router
redirects DNS. When the link only shows on an alert that is already open, for
example because the router's MAC address could not be read at first, that alert
turns Critical and notifies again but stays in its own incident.

**Smart-home hubs.** A Matter or Thread smart-home hub, such as an Amazon Echo,
Apple TV, HomePod, or Google Nest hub, is an IPv6 router: it announces a route
to its Thread network, and on a network without IPv6 it also announces a
private (ULA, `fd00::/8`) prefix. Adding one raises a Rogue IPv6 Router alert,
at the same severity as any other new IPv6 router. When every new router
announces only that much, the alert says it looks like a smart-home hub: its
routes are all ULA `/64` networks, any prefix it announces is ULA, and its
announcement says it is not a default router.
The card lists the ULA prefixes under **ULA Prefixes**. If you just added a
hub, click **This was me**; that pins the router's address and MAC address
like any other IPv6 router. The note is an explanation, not an exemption: a
rogue device can announce exactly the same way, so if you did not add a hub,
find the device first.

The note is left off when the sensor could not read what the router
announces, and while a DNS Changed alert is open: the sensor cannot tell which
router named a DNS resolver, so an unaccepted resolver change from any device
counts against the note. An alert never shows it once the device behind the
router has changed the resolvers, which includes every Rogue IPv6 Router alert
raised as Critical, or once a router on it has announced what a hub never
does. A sensor on Linux does not read what a router announces yet, so it never
shows the note either.

Once shown, the note is taken back if the sensor host's DNS resolvers change
while the alert is open, or if the router starts to announce what a hub never
does: a default route, a DNS resolver, a public prefix, or a route that is not
a ULA `/64` network. The alert is reactivated, its title gains
"smart-home hub note withdrawn", and you are notified again. A note taken back
does not return on that alert. A notification says how the router looked when
it appeared, because it can arrive after the note has gone.

If the sensor merely can no longer read what the router announces, or the hub
stops announcing its route (an unplugged hub does, some time before it leaves
the router list), the note goes quietly: the alert is not reactivated and you
are not notified. It comes back the same way when the sensor can see the
hub's announcement again. A resolver change in between still counts as taking
the note back. The prefixes on the card follow what the router announces now,
also without a notification. A card that is already open shows such a quiet
change the next time you open it.

**This was me.** If you replaced your router, changed its DNS settings, or
turned on IPv6, open the alert and click **This was me**, then confirm. The
sensor pins what it currently sees, records which paired client accepted it,
and resolves the alert. It refuses the acceptance if the network changed again
since the alert was shown, or if the sensor cannot see that identity right now:
its latest check could not tell (see above), or no scan has reported it within
two scan intervals and ten minutes. The alert stays open, and you can accept
once a scan sees the change again. It also refuses to accept the router while several
devices are answering for the gateway address at once, because only one of
them can be your router: disconnect the one you do not recognize, and the alert
resolves once only your router answers. Without an acceptance an alert stays
open.

Router Guard only observes. It never blocks a device or changes router
settings. Do not wire these alert types to an automatic block: when you
replace your router, the new router is the device the alert names.

**Where the observations come from.** On macOS the sensor reads its own host's
state: the live default route, the DHCP lease (`ipconfig getpacket`), the
resolver configuration (`scutil --dns`), and the IPv6 router, neighbor and
prefix tables (`ndp`), alongside the ARP scan. To describe a new IPv6 router it
also reads the IPv6 routing table (`netstat`) and the system's own IPv6 router
list (`sysctl`), which records whether a router's announcement offered a
default route. On Linux the network helper listens
for DHCP servers answering and for IPv6 routers announcing themselves, and
reads the host's resolver list. It sends no DHCP traffic. When it starts it
sends one IPv6 Router Solicitation, as any host does when its network
connection comes up.

**Limits:**

- **Host cache.** On macOS the gateway check reads the sensor host's own ARP
  cache, so it sees an impersonation aimed at the sensor host or at the whole
  network. An ARP spoof aimed only at one other device is not visible.
- **Linux ARP sweep.** On Linux the network helper does not read the host's
  ARP cache. Each scan it sends one ARP request for every address on the LAN
  and records the replies that reach the sensor host within three seconds:
  answers to its own requests, and any other reply that claims an address and
  is sent to the sensor host or broadcast. It keeps every distinct reply for
  an address, so a device that answers for the gateway address alongside the
  router within those three seconds shows up as the gateway answering from
  more than one MAC address. A spoofer that stays quiet during the sweep is not
  seen in that scan. An ARP spoof aimed only at another device, whose replies
  go to that device and not to the sensor host, is not visible on Linux
  either.
- **First use.** Trust on first use cannot tell whether the router was already
  being impersonated when the sensor started. Check the pins once, against the
  router's label or its admin page, and confirm them: the dashboard prompt
  stays until you do.
- **macOS DHCP.** On macOS the DHCP check reads the server that granted the
  host's current lease. A second, rogue DHCP server that has not answered the
  sensor host is not visible until the lease renews from it.
- **Linux DHCP.** On Linux the DHCP check sees the servers whose answers reach
  the sensor host: answers to the host itself, and answers that other devices
  ask to have broadcast. A rogue server that answers other devices only
  directly is not visible. A server that answers the sensor host when it joins
  the network is seen, whichever answer the host accepts. When the helper
  starts while the host already holds a lease, the check reports unknown until
  the host next renews, which is normally half the lease time. A server counts
  as present for a day after it was last seen, so with a lease longer than two
  days the check also reports unknown between renewals. A Rogue DHCP Server
  alert resolves a day after the rogue was last seen, once your own server has
  been seen again.
- **Smart-home hub note.** Router Guard pins an IPv6 router's address and MAC
  address, not what it announces. A router you accepted as a hub that later
  starts offering a default route or DNS resolvers raises nothing. The
  sensor cannot tell which router named a DNS resolver; a DNS change is still
  caught by the DNS Changed alert, and an open one keeps the note off. The
  note describes what the sensor's own host was offered on the interface it
  scans from. On a Mac connected to the same network twice, the system uses a
  hub's route on one connection at a time and can move it to the other, so the
  note can be missing, or come and go quietly.
- **IPv6 on Linux.** Routers announce themselves at least every half hour.
  Until the sensor has listened that long, a router that stops announcing does
  not by itself resolve an alert. For the same reason the first IPv6 router
  pin waits until the helper has listened for half an hour, so a router that
  missed the helper's one solicitation is pinned with the rest instead of
  later raising an alert as new. Settings shows no IPv6 router pin until then.
- **DNS on Linux.** The network helper reads the resolver list in its own
  container's `/etc/resolv.conf`. That file is a copy the container runtime
  writes when the helper's container starts, so a later change to the host's
  DNS settings may not reach it until the helper restarts. A list that names
  only loopback addresses, such as a local caching stub at `127.0.0.53`, says
  nothing about the LAN's resolvers, and the DNS check reports unknown:
  nothing is pinned, raised, or cleared. Loopback entries in a list that also
  names other resolvers are ignored.
- **Mesh and failover.** Replacing router hardware, a mesh system electing a
  new primary node, or a failover router taking over produces one alert. Click
  **This was me** once and it stops.

### Filtering Alerts

The toolbar provides multiple filtering dimensions:

- **Severity menu**: All, Critical, High, Medium, Low
- **Type menu**: All Types, Decoy Trip (including credential trips and Bait Followed), New Device (including verification alerts), MAC Changed, New Service, Security (port risks, internet exposure, ARP identity conflicts, name poisoning, and Router Guard), System (Sensor Disconnected, Alert Delivery Failed, Detection Self-Test)
- **Dates**: Click the calendar button to filter by date range (From/To)
- **Search**: Free-text search across alert titles, source IPs, and alert types
- **Actions → Show History**: Show or hide previously dismissed alerts

All filters combine (AND logic). The menus display the selected filters; a note appears when history is included.

### Alert Detail View

Click any alert in the feed to open a detail sheet showing the full context of
the alert. The header shows the severity indicator, title, alert type badge
(e.g., "Decoy Activity", "Port Scan Detected", "Credential Accessed"), severity
label, and timestamp. Below it, each alert type shows the cards that match what
it records, and a card with nothing recorded is hidden:

- **Decoy alerts:** **Source** (IP address, MAC address if the device was
  identified, hostname, vendor, device ID), **Intrusion Details** (folded
  connection count, per-service totals, latest destination port, protocol,
  first and last seen times, request path for HTTP detections, detection
  method), **Recent Connections** (up to 50 timestamped service and port
  entries), **Credential Access** for credential trips (the recognized
  credential, username, auth method, and request path), and **Decoy** (name
  and ID)
- **New device and verification alerts:** **Device** and **Details**
- **MAC address changes:** **Device** and **MAC Address Change**
- **New services on known devices:** **New Services** (each service with its
  port and severity, the learned baseline, recent port changes, and the
  **Expected** button while the alert is open) and **Device**
- **Internet exposure:** **Port Forwards** (each forward with its service,
  device and LAN address, external and internal port, severity, the router note,
  any reason it is High, its state, and an **Expected** button while the alert
  is open)
- **ARP identity conflicts:** **Conflicts**, listing each address pair and the
  known device behind each address
- **Port risk alerts:** **Affected Devices**
- **Router Guard alerts:** **Network Identity**, showing what you accepted,
  when and how it was pinned, what the sensor sees now, and each device
  answering, with the **This was me** button while the alert is open. A new
  IPv6 router that looks like a smart-home hub also shows its **ULA Prefixes**
  and a note saying so, or a warning once that note has been taken back
- **Name poisoning:** **Source** and **Details** (the protocols the device
  answered over, the addresses it gave, the confirmation count, and the first
  and last confirmation)
- **Bait Followed:** **Source**, **Details** (the name looked up, where it was
  planted, the lookup protocol and count, when the bait was fetched and how long
  before the lookup, and first and last seen), and **Decoy**
- **Other alerts**, such as Detection Self-Test and Alert Delivery Failed:
  **Source** when there is one, and **Details** with every field the sensor
  recorded
- **Delivery:** each alert method the alert was queued for (Slack, Automation
  Webhook, Home Assistant Events, push) and whether it was delivered, is being
  retried, or was given up
- Every type ends with **What To Do** guidance

Click **Done** to close the detail sheet.

### Incidents

Related alerts from the same source are grouped into **incidents**. Click any incident-type alert in the feed to open the incident detail view, which shows:

- Incident ID, severity, and status (Active or Closed)
- Source IP and MAC address
- Time span (first alert to last alert)
- Summary description
- **Child alerts**: Expandable list of all alerts in the incident

Use **Dismiss All** to acknowledge all alerts in an incident at once.

### Exporting Alerts

Choose **Actions → Export…** in the alert feed toolbar to save alerts as JSON:

1. Choose a date range or click **Export All** for the entire retention window
2. Select a save location in the standard macOS save dialog
3. The export file is named `squirrelops-alerts-YYYY-MM-DD.json`

This is useful for preserving alert history beyond the 90-day retention window.

### Dismissing Alerts

There are several ways to dismiss alerts:

- **Dismiss button**: Each active alert has a dismiss button (×) on its right side, available without hovering
- **Context menu**: Right-click any alert and select **Dismiss**
- **Detail view**: Open a grouped alert's detail view and click the **Dismiss** button
- **Bulk dismiss**: Choose **Actions → Dismiss All** to acknowledge all active alerts, including ones hidden by the current filters

Dismissed alerts are hidden from the default feed view but remain accessible via **Actions → Show History**. The unread count badge on the Alerts sidebar item updates automatically.

Dismissing a grouped security alert is like saying "I've seen this, I know about it." If the situation changes, for example a new device appears with the same risky port, the alert automatically becomes active again so you don't miss the change.

---

## Settings

Select **Settings** in the sidebar, then choose a tab.

| Tab | What you can change or check |
|---|---|
| General | Appearance, App lock and software updates on this Mac |
| Alerts | Notification channels and minimum severity for each |
| Protection | Router Guard, device matching, tripwires and credential decoys |
| Integrations | Home Assistant and optional AI classification and decoy naming |
| Sensor | Resource profile, sensor address, component versions and uptime |

To switch sensors, use the sensor menu at the bottom of the sidebar. Choose a saved sensor or **Add Sensor…** to pair another one.

### Appearance

Choose between **System** (follows macOS setting), **Light**, and **Dark** appearance modes. Default is System.

### App Lock

Turn on **Lock SquirrelOps Home on this Mac** to require Touch ID or a
security key when the app launches, after the Mac sleeps and when the screen locks.

Open **Settings > General > App lock**.

1. Click **Set Up** next to Touch ID and touch the sensor, or click **Add
   Security Key…**, give the key a name, and touch it when asked: once to
   create its credential and once to prove it unlocks. If the key has a PIN,
   you enter it first. If several keys are plugged in, you first touch the one
   to add. A key with its own fingerprint reader and no PIN uses that reader.
2. Turn on **Lock SquirrelOps Home on this Mac**. If
   more than a minute has passed since you last confirmed with Touch ID or a
   key, confirm once more.

Any FIDO2 (CTAP2) security key connected by USB works, for example a YubiKey 5.
NFC and Bluetooth connections and older U2F-only keys are not supported. Set a
PIN on the key: a key with no PIN and no fingerprint reader unlocks the app
with a touch alone, so anyone holding it can unlock.

Enrol more than one method if you can, for example Touch ID and a key, or two
keys. There is no password fallback. Touch ID needs a Mac or Magic Keyboard with
Touch ID; if you only use a keyboard without it, use a security key.

Adding a key that is already added is refused, before any PIN is asked for,
however many keys you have. Removing Touch ID or a key only stops it unlocking
SquirrelOps Home on this Mac; to use it again, set it up or add it again.

**Unlock.** If you set up only Touch ID or only security keys, the prompt opens
automatically when the lock screen comes forward. The same applies when Settings
asks you to confirm an App Lock change. If you use both, choose **Unlock with
Touch ID** or **Use security key**. Canceling an unlock leaves the app locked.
Use the button on the lock screen to try again.

To use a security key, insert it, enter its PIN if it has one, and touch it. If several keys are plugged in, touch the one you want. The
menu bar's **Unlock** brings the lock screen forward.

**When it locks.** At every launch, when the Mac goes to sleep, when the screen
locks, and when you switch to another user or the login window. A display that
sleeps without locking the screen does not lock the app, and there is no idle
timer.

**What is hidden while locked.**

- The window shows only the lock screen: no devices, alerts, decoys, or settings.
- The menu bar shows a lock icon, and its menu says "SquirrelOps Home is
  locked", nothing about alerts.
- Notifications say only "SquirrelOps Home: alert received. Unlock to view.",
  with no title, device, address, or severity. Detailed notifications already in
  Notification Center are withdrawn when the app locks.
- The High and Critical alert prompt is replaced by the same notice on the lock
  screen.

**What is not affected.** Monitoring continues while the app is locked: the app
stays connected to the sensor and alerts keep arriving. Slack, the Automation
Webhook, Home Assistant, and other paired Macs receive exactly what they did
before; the lock only covers this app on this Mac.

**Changing it.** Adding the first method needs no confirmation. After that,
turning the lock on or off and adding or removing Touch ID or a key asks you to
confirm with Touch ID or a key first. One confirmation covers further changes
for a minute; unlocking the app does not count as one. You cannot remove the
last method while the lock is on. If the fingerprints on the Mac change, Touch
ID stops unlocking SquirrelOps Home and its button reads **Set Up Again**:
unlock with a key, then set Touch ID up again. If Touch ID was your only method,
use **Reset This Mac**. This stops someone who knows the login password from
adding their own finger.

**If you lose your key or Touch ID stops working.** Choose **Reset This Mac** on
the lock screen. It deletes this Mac's pairing with the sensor and its lock
settings. The app opens the last other sensor you used, or returns to setup if
there are no other pairings. Pairing with a sensor on another
machine needs its setup key (see [Finding Your Setup Key](#finding-your-setup-key));
pairing with a sensor on this Mac is automatic. Nothing on the sensor is lost,
and the old pairing stays recorded there.

**If the app says it cannot verify its lock.** The lock settings are signed by
this Mac's pairing key, and from the first method you add, even with the lock
off, the pairing remembers that the lock was set up. If the lock settings were
then deleted or changed, the app does not open unlocked and does not connect to
the sensor. Reset this Mac and pair again, then set the lock up again. If the
app cannot read its Keychain at all, it says it cannot read its settings and
offers **Try Again**; it does not connect then either.

**Limits.** The lock is a privacy screen against someone using the Mac while you
are away from it. It does not protect against someone who knows this Mac's login
password or has an administrator account. On the Mac that runs the sensor,
someone at the unlocked Mac can reset the app and pair it again without a setup
key; you would notice because the app is unpaired or the lock is gone, and the
sensor shows an extra pairing.

### Resource Profile

Switch between **Lite**, **Standard**, and **Full** profiles. Each profile shows
its scan interval, host-listener ceiling, fake-host ceiling, and classification
method. Changes take effect immediately. Switching from Lite to Standard/Full
enables Squirrel Scouts. The ceiling does not guarantee that many fake hosts;
the available count is limited by eligible, uniquely represented source
devices and verified-free virtual IPs.

### Alert Methods

Configure how alerts are delivered. Each method has an enable/disable toggle and a minimum severity picker (All, Medium+, High+, Critical only):

**macOS Notifications:** Local Notification Center banners and sounds, subject
to macOS permission and Focus settings. The paired app must be running.

**iPhone notifications in 2.5**

Before upgrading, save a matching backup of the database, configuration,
identity and encrypted credentials. Version 2.5 removes the old manual APNs
settings and cancels pending deliveries to that relay. The Mac notification
preference stays in place. No phone is enrolled automatically.

For the development build, use [iPhone setup](#pair-an-iphone-with-a-linux-sensor) with a
push-enabled test sensor. Allow notifications and compare the approval
digits with the Linux console before confirming. An enrolled phone can
receive alerts while the Mac is off. The phone needs an internet connection
for push. It needs a direct connection to the sensor to load live evidence
or change settings. See [remote access](#where-the-sensor-api-listens).

**Menu Bar Alerts**: The menu bar icon changes color to indicate alert status.

**Slack Webhook**: Posts alert summaries to a Slack channel via an incoming webhook URL.

**Automation Webhook:** Posts one JSON event per alert, schema
`squirrelops.alert/1`, to an endpoint you run. The event names the source IP
and (by default) MAC address and device, the decoy and port, the alert type,
severity, title and summary, and the campaign intent and stage when the deep
decoy supplied them. Set a **Signing Secret** and each request carries an
HMAC-SHA256 signature your receiver verifies. This is how you connect
SquirrelOps to a router or controller that can block a device: the sensor
reports, your automation acts. The full contract, request format, signature
recipe, and a Home Assistant example are in [ALERT_WEBHOOK.md](ALERT_WEBHOOK.md).

**Home Assistant Events:** Fires the same event as a native Home Assistant event
named `squirrelops_alert`, through the Home Assistant integration (see
[Home Assistant](#home-assistant) below). Nothing is sent until that integration
is enabled with a URL and token. This method always includes the source MAC and
device id, since the event stays on your LAN.

**Where deliveries come from.** The sensor sends every alert it raises (decoy
trips, credential trips, security insights, device alerts) through the methods
above. One alert cannot come from the sensor: that the sensor itself is
unreachable. The app sends that one (**Sensor Disconnected**) itself, to
Notification Center and to the same Slack webhook, honoring the Slack minimum
severity. To make that possible the app keeps a copy of the webhook URL in its
own macOS Keychain entry from the moment you type it in Settings; the sensor
redacts the URL in every response, so there is no other time the app sees it.
Clearing the Webhook URL field removes the app's copy. Like the sensor, the app
refuses webhook redirects and reports a failed send.

When Slack is enabled, additional options appear:
- **Webhook URL**: Your Slack incoming webhook URL
- **Minimum Severity**: Which alerts trigger a Slack message
- **Include Device Identifiers**: When enabled, MAC addresses and device IDs are included in Slack messages. A warning reminds you that this data will leave your local network. When it is off, no MAC address appears anywhere in a Slack message, the title included, and the summary line under the title carries no IP address either: each one reads `[hidden]`. This covers every alert type, for example the MAC Address Changed summary and Router Guard titles that name a MAC. The alert in the app still shows everything. The source IP field stays, as before.

### Router Guard

Lists what the sensor accepts as your network's router (vendor, IP and MAC
address), DHCP server, DNS resolvers, and IPv6 routers, and when each was
pinned. A value pinned on first use is marked as not yet confirmed and has a
**Confirm** button. Check it against your router's label or admin page before
confirming; if you do not recognize it, do not confirm. The dashboard's
**Check what Router Guard pinned** prompt opens this section and stays on the
dashboard until every pin is confirmed. See [Router Guard](#router-guard) for
how the alerts work.

### Device Matching (Fingerprint Threshold)

Controls how strictly devices must match their composite fingerprint to be auto-approved when they reconnect with a different MAC address:

| Setting | Threshold | Behavior |
|---------|-----------|----------|
| **Relaxed** | 0.60 | More permissive, with fewer verification-needed events and a higher chance of misidentification |
| **Standard** | 0.75 | Default, balanced between convenience and security |
| **Strict** | 0.90 | More restrictive, requiring a closer fingerprint match for auto-approval |

When a returning device's fingerprint confidence falls between 0.50 and the
threshold, the device manager publishes a verification-needed event instead of
auto-approval. That event raises a Device Needs Verification alert unless the
device is approved; review device identity and trust in Devices.

### Tripwires

**Detect name poisoning** watches for a device that answers name lookups for
names no device on your network owns, a common first step for an attacker
capturing credentials on a home network. It is off by default because it adds a
small amount of network traffic from the sensor: a few name lookups a day,
fewer at night. When it is on, a device caught answering raises a Critical
**Name Poisoning** alert naming the device, or its address when it is not in
your inventory.

The change takes effect without a sensor restart, but the first lookups go out
at the next scheduled time, which can be hours later. The sensor also confirms
a finding before it alerts, so an alert can take a day or more to appear after
a device starts answering.

On the macOS sensor the lookups use NetBIOS, the protocol the Mac's own
file-sharing clients use, and only when the sensor knows its subnet; without
one it sends nothing. When the Mac has more than one address on that subnet,
for example Ethernet and Wi-Fi on the same network, each lookup goes out from
each of those addresses in turn, as the Mac's own clients send it. A Linux sensor uses only the protocols its host's resolver
uses, which can be none. It cannot catch a device that only listens, a device
that answers only particular names or particular devices, answers over a
protocol the sensor does not use (on macOS, a device that answers only
multicast DNS), devices on another subnet or VLAN, or a DNS server that gives
false answers.

### Credential Decoys

Set the credential filename for new **HTTP File Share** decoys. The default is
`passwords.txt`; examples include `credentials.env` and `secrets.txt`. The sensor
reads this setting at startup, so a saved change applies to newly created HTTP
File Share decoys after a sensor restart. Existing decoys retain their stored
filenames. This setting does not change Studio Build Mac's real SMB shares or
SSH files, which use their own persona content and synthetic credentials.

Synthetic credentials are exposed on supported HTTP decoy routes. Requesting
`/.env` or `/passwords.txt` records ordinary decoy activity. A **Critical**
credential alert requires a supported handler to recognize a planted value
submitted in the request. Banner-only services do not implement authentication.
The Studio Build Mac's SSH/SMB relays stay opaque, but an accepted guest login with the
planted password is reported by the guest's own daemons and raises the same
Critical alert.

### DNS Canary Status

The older DNS canaries are not available. Legacy `decoys.dns_canaries` settings
are ignored at startup with a warning, and runtime attempts to configure them
are rejected. Honey names replace them and need no setting: the Dev Server
decoy's bait names a `.local` host that does not exist, and the sensor raises a
Bait Followed alert when a device looks it up. See [Honey names](#honey-names).

### Home Assistant

Connect a local Home Assistant instance for richer device data (names,
manufacturers, models, and areas from its device registry):

- **Enable Home Assistant**: turns the integration on.
- **URL**: your Home Assistant address, for example
  `http://homeassistant.local:8123`. The sensor connects only after the address
  resolves to a LAN address.
- **Long-Lived Access Token**: created in your Home Assistant profile. It is
  stored in the sensor's encrypted secret store and redacted from configuration
  responses.

The same connection carries **Home Assistant Events** (see Alert Methods) when
that method is turned on.

### Optional AI Device Classification and Decoy Naming

This section appears only when the resource profile is **Standard** or **Full**.

Choose **None**, **LM Studio**, **Ollama**, **OpenRouter**,
**Fireworks.ai**, or another OpenAI-compatible endpoint.

- LM Studio defaults to `http://localhost:1234/v1`.
- Ollama defaults to `http://localhost:11434/v1`.
- OpenRouter uses its fixed HTTPS API. Enter a model slug such as
  `provider/model` and your OpenRouter key.
- Fireworks.ai uses its fixed HTTPS API. Enter a model name such as
  `accounts/account/models/model` and your Fireworks key.
- A custom provider requires its OpenAI-compatible base URL.

Cloud keys are sent only to the selected provider's canonical HTTPS endpoint.
Changing providers clears the previous provider's saved key before the new
configuration is activated. Provider changes take effect immediately without
restarting the sensor.

To check the connection:

1. Choose the provider and enter its endpoint and API key, if required. Changes
   save automatically. The checks wait for the current save to finish.
2. Click **Connect and load models**. Choose a model from the searchable
   **Choose model** list, or enter its ID manually. **Refresh models** reloads
   the catalog without generating text. A successful catalog request does not
   prove that the key has generation permission, credits, or access to a model.
3. Click **Test model**. The sensor sends two small synthetic requests using
   the same classification and naming prompts and response parsers used during
   normal operation. The result reports success, elapsed time, or a specific
   connection, authentication, quota, model, or response-format problem.

These checks run on the **sensor**, not the dashboard Mac. `localhost` therefore
means the sensor's computer. Tests never use real device data or create decoys.
Cloud providers may charge for the two generation requests; local providers may
load the selected model into memory. Opening Settings does not run either check.
Each test request caps output at 512 tokens, and the whole check has a 50-second
deadline. A slow model load or a reasoning model that exhausts that budget can
fail this bounded test even if a longer request could succeed.

LM Studio, Ollama, OpenRouter, and compatible custom servers use their models
endpoint. LM Studio's catalog depends on its just-in-time loading setting.
Fireworks uses its account-scoped catalog: the account in an entered
`accounts/account/models/model` ID, or `fireworks` if none is provided. A listed
Fireworks model may still require a deployment; enter a deployment-specific ID
manually when needed. Unsupported discovery does not prevent manual entry or
testing. Known non-text model types are excluded when the provider identifies
them; unknown capabilities remain selectable and require testing.

Changing the provider, endpoint, key, or model clears the previous test result.
Results are temporary and describe only the configuration tested at that time.
Both the app and sensor must include the AI setup controls; an older sensor
cannot serve the new checks.

The sensor uses AI device classification only when the local signature database
cannot fully classify a newly discovered device. It waits until the scan's port
and discovery enrichment is complete, then the prompt can include the device's
OUI prefix, sanitized DNS and mDNS names, open TCP port numbers, detected
service names, mDNS service types, and available UPnP name,
manufacturer, model, and server metadata. It does not include fingerprint
hashes, connection destinations, the device's full MAC address, or any device
IP address. An accepted response supplies manufacturer, device type, model,
and confidence. AI does not analyze alerts, inspect packet contents, choose
decoy targets, or take autonomous action.

The classifier can accept DHCP option codes when supplied, but the current
scan loop does not collect them.

Fake hosts use simple home and business names such as `files`, `media`,
`office`, `backup`, `printer`, and `automation`. SquirrelOps does not add a
generic numeric or hexadecimal host identifier unless several real hostnames
show that the network uses terminal identifiers. When AI is configured, the
sensor sends a bounded, sanitized sample of observed real-device hostnames and
asks for pattern-aware suggestions for half of a new deployment batch, rounded up.
Suggestions are validated locally, cannot reuse real or sensor hostnames, and
never rename an existing fake host. A failed or invalid suggestion falls back
to deterministic naming without interrupting deployment.

### Sensor

Displays sensor information:
- Sensor name and URL
- Software version
- Sensor ID

### Updates

Shows the installed Home distribution and sensor versions with a **Check for Updates** button. The app queries published `home-v*` releases on GitHub only when you click the button. Update checks and installations are never automatic.

---

## Troubleshooting

### Sensor Not Discovered During Pairing

**Symptoms:** The macOS app doesn't find the sensor on the network.

**Possible causes:**
- The sensor hasn't finished starting: wait 30 seconds after running the install script, then check logs
- The Mac and sensor are on different subnets/VLANs: they must be on the same Layer 2 network for mDNS discovery
- mDNS traffic is being blocked: check your router's firewall settings for multicast DNS (port 5353)
- The sensor has no LAN address to offer: it advertises only the LAN address its API listens on, and a sensor listening on `127.0.0.1` alone is not advertised

**Docker sensor:**
```bash
docker compose -f /opt/squirrelops/docker-compose.yml logs -f
```

**macOS sensor:**
```bash
tail -f /Library/SquirrelOps/sensor/logs/squirrelops-sensor.log
```

### Sensor Keeps Restarting: Port 8443 Is in Use

**Symptoms:** The app shows "Could not connect to the server" or stays
Disconnected, and the sensor log repeats a critical line such as
`API port 8443 is already in use on 127.0.0.1:8443`.
`sudo launchctl print system/com.squirrelops.sensor` shows
`last exit code = 78`.

Another program is listening on port 8443 on an address the sensor needs: its
LAN address, `127.0.0.1`, or every address of the Mac. The sensor starts
nothing else when this happens: no decoys, virtual addresses, or
packet-filter rules. It logs one line and exits with code 78, and launchd
starts it again. Each failure in a row waits longer before exiting, from 30
seconds up to 5 minutes, so the log does not fill.

Find the program holding the port:

```bash
sudo lsof -nP -iTCP:8443 -sTCP:LISTEN
```

A second copy of the sensor, such as one run from source while the package is
installed, or a local web server or development proxy, are common causes.
Stop that program or move it to another port, then start the sensor without
waiting for its next attempt:

```bash
sudo launchctl kickstart -k system/com.squirrelops.sensor
```

Before 2.3.0 the sensor also failed this way when a service held port 8443 on
a different address, for example Tailscale Serve on the Mac's tailnet address,
because the sensor listened on every address. That no longer conflicts; see
[Where the Sensor API Listens](#where-the-sensor-api-listens).

If the line says the address is not assigned to this host, a
`sensor.bind_addresses` entry names an address the Mac does not have. Correct
or remove the entry.

Sensor exit codes under launchd:

| Code | Meaning |
|------|---------|
| 0 | Stopped normally |
| 75 | The LAN address changed; launchd starts the sensor on the new one |
| 78 | The API port could not be bound on an address the sensor needs |

### Can't Find the Setup Key

**Symptoms:** The app is asking for a setup key but you don't know where to find it.

Normal local package setup enrolls automatically and does not ask for a setup
key. The key is needed for a remote sensor or when you choose **Use Setup Key**
after automatic local enrollment cannot finish. See
[Finding Your Setup Key](#finding-your-setup-key) for detailed instructions.
The quickest methods are:

- **Docker:** `docker compose -f /opt/squirrelops/docker-compose.yml logs | grep "Setup Key"`
- **Packaged macOS:** use the packaged CLI command in
  [Finding Your Setup Key](#finding-your-setup-key)

If neither works, the sensor may not be running. Check the sensor status first.

### Setup Key Expired

**Symptoms:** The code was rejected even though you entered it correctly.

The setup key expires after 10 minutes or successful use. Restart the sensor to generate a fresh key:

- **Docker:** `docker compose -f /opt/squirrelops/docker-compose.yml restart`
- **macOS:** `sudo launchctl kickstart -k system/com.squirrelops.sensor`

Then retrieve the new code using the methods above.

### App Shows "Disconnected" (Gray Dot)

**Symptoms:** Menu bar icon is gray, dashboard shows "Disconnected."

**Possible causes:**
- The sensor process has stopped
- Network connectivity between the Mac and sensor device is broken
- The sensor crashed and hasn't restarted
- Port 8443 is in use on one of the sensor's addresses (see
  [Sensor Keeps Restarting: Port 8443 Is in Use](#sensor-keeps-restarting-port-8443-is-in-use))
- A decoy-heavy packaged upgrade is still restoring persisted virtual IPs and
  listeners under launchd

**For Docker sensor:** Check if the container is running:
```bash
docker compose -f /opt/squirrelops/docker-compose.yml ps
```

If it's stopped, start it:
```bash
docker compose -f /opt/squirrelops/docker-compose.yml up -d
```

**For macOS sensor:** Check if the service is loaded:
```bash
sudo launchctl print system/com.squirrelops.sensor
```

If it is not running, restart it:
```bash
sudo launchctl kickstart -k system/com.squirrelops.sensor
```

If `launchctl print` shows the service disabled, clear the override first:
```bash
sudo launchctl enable system/com.squirrelops.sensor
```

Upgrades clear this override automatically and record launchctl's own error in
the install log.

If the service is running immediately after an upgrade, allow restoration to
finish. Standard and Full profiles can take several minutes because every
persisted virtual IP is quarantined, checked for a physical-network conflict,
and restored before its listener is exposed. Do not rerun Installer while that
same stable sensor process is still initializing. Build Local Sensor keeps
checking automatically for 20 minutes and shows how long it has waited. The
Sensor Not Responding screen appears only after that recovery window expires.

The app reconnects automatically on a 30-second interval. After five minutes
of disconnection it raises a **Sensor Disconnected** alert: High if the sensor
had been connected earlier in this app session, Medium if it never was. The
alert is created by the app, so it is not persisted by the sensor, but it is
delivered the same way sensor alerts are: a macOS notification (subject to your
macOS Notifications setting) and a Slack message when Slack is enabled and the
alert meets your Slack minimum severity. The Slack message comes from the Mac
running the app, which is the point: it still arrives when the sensor host has
been stopped.

### The Sensor Will Not Start After an Upgrade

**Symptoms:** The installer reports "Sensor could not bring its database up to
date", or the app stays disconnected after an upgrade, and
`sudo launchctl print system/com.squirrelops.sensor` shows `last exit code = 65`.

At first start the sensor brings its database to the new release's schema.
If a step fails, it starts nothing else: it logs one critical line naming the
step, for example

```
[CRITICAL] squirrelops_home_sensor: Sensor cannot start: schema migration V14 (name_probe_observations) failed: ...
```

writes the same line to `/Library/SquirrelOps/sensor/data/schema-migration-failed`,
waits five minutes, and exits with status 65. launchd then starts it again and
the step is retried, so a passing problem (a full disk, say) clears on its
own. Each step is all or nothing, so the database is left as the last
completed step left it; nothing is half applied.

- Keep the critical line from `/Library/SquirrelOps/sensor/logs/squirrelops-sensor.log`
  for the report.
- Do not delete or edit the database. Upgrades keep a copy of the data
  directory from before the upgrade in `/Library/SquirrelOps/backups`.
- To retry at once (after freeing disk space, for example), run
  `sudo launchctl kickstart -k system/com.squirrelops.sensor`.

`last exit code = 3` is a different failure: the sensor started everything
and then could not open its HTTPS port (8443), usually because another program
listens on that port on one of the Mac's addresses (some VPN and tunnel
clients do). `sudo lsof -nP -iTCP:8443 -sTCP:LISTEN` shows which.

### No Alerts Appearing

**Symptoms:** Sensor is connected but no alerts show up.

**Possible causes:**
- **Filtered by design:** Device alerts do not fire for approved devices, and decoy activity from trusted scanners is kept as evidence without an alert. Behavioral and rejected-device-reappearance alerts are not connected to the runtime.
- **Minimum severity:** Check each alert method's minimum severity in Settings > Alerts. The app sets new methods to High.
- **Decoys haven't been deployed**: Check the Decoys tab. If no decoys are deployed, the sensor may not have found suitable ports or addresses.

### Decoy Shows "Degraded"

**Symptoms:** A decoy card shows a "Degraded" status badge.

**What happened:** The service could not be fully started or published. Causes
include unavailable networking, helper failure, missing Studio Build Mac artifacts,
packet-filter checks, or Bonjour registration failure. For a classic listener
it can also mean the scheduled health check could not restart it (step 3); the
badge alone does not say which, so check the sensor log.

**What to do:**
1. Click the **Restart** button on the decoy card
2. If it degrades again, check the sensor logs for the underlying error
3. Classic listeners are checked on a schedule. Every
   `decoys.health_check_interval` seconds (30 minutes by default) the sensor
   checks each active classic listener and restarts one that stopped
   answering. If that restart fails, the listener is marked Degraded at once
   and tried again: `decoys.restart_max_attempts` restarts in all (3 by
   default), spread evenly over `decoys.restart_window_seconds` (5 minutes by
   default). With the defaults that is at the failed check, then 100 and 200
   seconds later, whatever the check interval. A listener still down after
   those attempts stays Degraded and is retried every 30 minutes, and again
   after network scans. **Failures** in the decoy's details counts the
   restarts in a row that failed; as soon as one works it returns to 0 and the
   badge to Active. Setting `decoys.restart_max_attempts` to 0 turns automatic
   restarts off: a listener that stops answering is marked Degraded at its
   first failed check and stays down until you click **Restart** or enable it
   again, also after the sensor restarts. Neither the 30-minute retry nor the
   retry after network scans brings it back. A listener that could not start
   because the network was not up yet is still started once networking
   returns. The sensor reads these settings at startup, so a change takes
   effect after a sensor restart.
4. This scheduled restart covers classic listeners only. Fake hosts and the
   Studio Build Mac keep their own retries: a fake host whose restart failed
   is replaced on a later Squirrel Scouts cycle, and an enabled Studio Build
   Mac whose startup failed is retried on a later network scan.
5. For a fake host, the helper log names the failing listener endpoint and
   condition (no listening socket, a foreign owner, a wrong bind, or more than
   one process). A port-forward load that times out is treated as unknown and
   reconciled; a critical log entry follows only after six reconcile attempts
   fail.

### Sensor Shows 0 Devices (macOS)

**Symptoms:** Dashboard shows 0 devices, sensor logs show no ARP scan results.

**Cause:** The privileged helper (`com.squirrelops.helper`) isn't running. On macOS, ARP scanning requires the helper daemon for raw socket access.

**What to do:**
1. Reinstall the signed SquirrelOps Home package if the helper is missing
2. Verify the helper is running: `sudo launchctl print system/com.squirrelops.helper`
3. Check helper logs: `tail -f /var/log/com.squirrelops.helper.log`
4. Restart the sensor after the helper is running

### Mimic Decoys Not Deploying

**Symptoms:** The Virtual Network section in Squirrel Scouts is empty, or Fill Capacity returns an error.

**Possible causes:**
- **Helper not running (macOS):** Fill Capacity returns a "Privileged helper is not running" error. The helper is required for creating isolated virtual IPs. Reinstall the signed package, or see the [helper documentation](#privileged-helper-required-for-macos) above.
- **Scouts haven't run yet**: Click **Run Scout** to refresh service profiles and fill available mimic capacity
- **Profile is Lite**: Mimic decoys require Standard or Full profile. Switch profiles in Settings.
- **No suitable candidates**: The scout engine needs eligible real devices with observed service ports. It creates one fake host per source, so a Full profile can legitimately have fewer than 10 fake hosts.
- **Virtual IPs exhausted**: On macOS, the privileged helper always enforces offsets 200 through 250 from the observed network base. Every address is checked on the physical LAN before use; real devices are skipped, so fewer slots may be available.

**macOS 27 recovery testing:** If a mimic briefly appears and then disappears,
logs reporting the Mac's own Ethernet MAC as an IP conflict can indicate the
Python interface-identity redaction issue. The recovery build reads identities
through the authenticated helper. A `decoy_hosts.bind_address` uniqueness error
is separate: stopped Studio Build Mac hosts still reserve their addresses, and new mimics
must skip those reservations. Do not delete the database or history to work
around either issue. Classic listeners also need to bind to the selected LAN,
not a VPN's default-route address.

### Settings Won't Save

**Symptoms:** Error messages appear when changing settings.

**Possible causes:**
- The sensor is disconnected: changes are sent to the sensor via the API and require an active connection
- Check the sensor logs for API errors

### Cloud AI Classification or Decoy Naming Not Working

**Symptoms:** Devices show as "Unknown Device" even in Standard mode.

**Possible causes:**
- No API key configured: go to Settings > Integrations > AI classification and decoy naming and enter your API key
- Invalid API key: the sensor falls back silently to the local signature database
- No model configured: enter the provider's exact model identifier
- The cloud AI endpoint is unreachable: check your internet connection

The sensor always falls back to local classification and deterministic decoy names if AI is unavailable. No alert is generated for provider failures.

### Recovering Legacy macOS Network State

An upgrade from a pre-2.0 installation stops if it cannot prove that every old
SquirrelOps loopback alias, proxy-ARP publication, and PF rule is gone. This is
intentional: the installer will not treat the sensor-writable legacy database
as trusted root instructions.

First inspect the recorded legacy rows and the live state. These commands do
not change the system:

```bash
sudo /usr/bin/sqlite3 -readonly -separator ' | ' \
  /Library/SquirrelOps/sensor/data/squirrelops.db \
  'SELECT DISTINCT ip_address, interface FROM virtual_ips WHERE released_at IS NULL;'
sudo /sbin/pfctl -a com.apple/squirrelops -sr
sudo /sbin/pfctl -a com.apple/squirrelops -sn
/sbin/ifconfig lo0 | /usr/bin/awk '$1 == "inet" { print }'
/usr/sbin/arp -an | /usr/bin/grep -i published
```

Review every reported IP and interface. Do not remove an address assigned to a
physical interface, and do not delete a published ARP entry owned by another
application. If the database is missing or corrupt, or ownership is unclear,
stop and request support rather than guessing.

For each IP that you have independently confirmed is a stale SquirrelOps
virtual IP, run the following with its exact recorded interface:

```bash
IP=192.0.2.200
INTERFACE=en0
sudo /usr/sbin/arp -d "$IP" pub ifscope "$INTERFACE"
sudo /sbin/ifconfig lo0 inet "$IP" -alias
```

After every confirmed SquirrelOps alias and proxy entry is absent, clear only
the dedicated SquirrelOps PF anchor and verify the result:

```bash
sudo /sbin/pfctl -a com.apple/squirrelops -F all
sudo /sbin/pfctl -a com.apple/squirrelops -sr
sudo /sbin/pfctl -a com.apple/squirrelops -sn
/sbin/ifconfig lo0 | /usr/bin/awk '$1 == "inet" { print }'
/usr/sbin/arp -an | /usr/bin/grep -i published || true
```

The two PF queries should print no rules, the stale `/32` alias should be gone
from `lo0`, and no stale SquirrelOps entry should be marked `published`. Then
run the current package again.

### Uninstalling

**Docker sensor:**
```bash
docker compose -f /opt/squirrelops/docker-compose.yml down -v
sudo rm -rf /opt/squirrelops
```

**macOS sensor:**
```bash
sudo bash /Library/SquirrelOps/sensor/uninstall.sh
```

The uninstaller stops the services and asks before deleting the private sensor
data. It also removes installer-created backups that can contain pairing
material.

---

## Privacy & Security

### What Stays on Your Network

Device inventory, alert history, scan results, and decoy evidence use local
SQLite. Non-secret configuration uses local YAML, configuration credentials
use an encrypted secret store, and the app's pairing keys use macOS Keychain.
After pairing, app management traffic uses mutual TLS over your local network.

### What Can Leave Your Network (Only If You Enable It)

| Feature | Data Sent | Destination | How to Disable |
|---------|-----------|-------------|----------------|
| **Enrolled iPhone alerts (2.5 test)** | Provider registration, routing metadata and encrypted alert summaries | SquirrelOps test relay and Apple Push Notification service | Remove phone alerts in Settings. Removing the alert route keeps the management pairing. |
| **Cloud AI Classification and Decoy Naming** | Classification: OUI prefix, sanitized DNS and mDNS names, open port numbers, detected services, mDNS service types, and available UPnP metadata. DHCP option codes are supported if supplied, but are not collected by the current scanner. Naming: a bounded, sanitized hostname sample. No fingerprint hashes, connection destinations, device IPs, full MAC addresses, packet contents, alerts, or credentials. | Your selected cloud or custom AI provider, using your own API key | Choose **None** or switch to Lite |
| **Slack Webhooks** | Alert title, severity, type, summary, timestamp, and source IP. MAC addresses and device ids only if you enable "Include Device Identifiers"; with it off, no MAC address appears anywhere in the message and the summary carries no IP address. | Your Slack workspace | Toggle off in Settings > Alerts |
| **Automation Webhook** | The `squirrelops.alert/1` event: alert id, type, severity, title, summary, timestamps, source IP, decoy name and port, campaign intent and stage, sensor id and version. Source MAC and device id unless you turn off "Include Device Identifiers" (on by default for this method). With it off, the title carries no MAC address and the summary no MAC or IP address. | The endpoint URL you configured | Toggle off in Settings > Alerts |
| **Home Assistant Events** | The same `squirrelops.alert/1` event, including source MAC and device id (the app has no toggle for this method) | Your Home Assistant instance, LAN addresses only | Toggle off in Settings > Alerts |
| **Update Checks** | Standard request metadata, such as your public IP address and HTTP headers | GitHub Releases API | Don't click "Check for Updates" |

With LM Studio or Ollama on the local network, classification and naming data
stay on that network.

### App Lock on This Mac

The optional [App Lock](#app-lock) hides the app on this Mac behind Touch ID or a
security key. Its settings stay in this Mac's Keychain, signed with the pairing
key; nothing about the lock is sent to the sensor or anywhere else.

### Certificate Pinning

After pairing, the macOS app trusts only the certificate authority that the
sensor created for this install, saved during pairing, and rejects a sensor
certificate that authority did not sign. It does not check the host name in
the certificate, because the app reaches the sensor by mDNS name, LAN address,
or localhost. The app does not pin the sensor's individual certificate. Mutual
TLS also requires each peer to prove possession of its corresponding private
key.

### What the Sensor Does NOT Do

- **No inspection of unrelated traffic:** The sensor does not capture other devices' traffic. It reads only messages that reach its host anyway: the honey-name listener reads the question in multicast DNS lookups, and on Linux, Router Guard's network helper reads DHCP server answers and IPv6 router advertisements. Neither stores packets. Scout probes read bounded service samples; decoys inspect HTTP requests sent to them. Studio Build Mac SSH/SMB relays observe connection metadata without parsing those protocols, and the runtime reads the guest daemons' login log lines.
- **Decoy forwarding:** Packet-filter rules publish and isolate owned virtual
  decoy addresses. The product does not implement a general device-blocking
  policy. Reserve its address pool and investigate reported IP conflicts.
- **No scanning beyond your network**: The sensor only monitors subnets it has direct Layer 2 adjacency to.
- **No router changes:** The internet exposure audit only reads the router's UPnP port forward list, and its PCP announcement creates nothing. It never adds or removes a forward and never asks the router for your public IP address.
- **No product analytics:** There is no usage-analytics sender. Optional cloud
  classification and alert delivery send the specific data listed above.
- **No auto-updates**: The sensor never updates itself without your explicit confirmation.

### Virtual IP Safety

Virtual IPs used by mimic and Studio Build Mac decoys are:
- Allocated from helper-enforced offsets 200 through 250 from the observed network base on macOS. Reserve that pool outside DHCP; occupancy checks cannot detect sleeping lease holders.
- Excluded from the sensor's own scan loop to prevent false device discoveries
- Scheduled for evacuation if an active real device claims the same IP. The
  affected fake host stops and its alias is withdrawn when cleanup succeeds;
  failed cleanup retains isolation rules rather than authorizing exposure. An
  evacuated Studio Build Mac is saved as Degraded, not stopped, and is retried once
  its address is verified free again.

On macOS, the virtual IPs are published through proxy ARP and therefore share
the sensor Mac's physical MAC address. The sensor advertises distinct mDNS
services and an editable hostname, but it cannot override every client's
reverse-DNS view. Distinct virtual MAC addresses require a different virtual
Ethernet or VM-style network architecture.

### Port Forwarding Safety

On macOS, the sensor uses pfctl packet filter rules (loaded into a dedicated `com.apple/squirrelops` anchor) to redirect privileged ports to mimic servers. These rules:
- Only affect traffic destined for virtual IPs (never your real devices)
- Are removed during orderly sensor shutdown when cleanup succeeds; failed alias removal retains isolation rules for safety
- Do not modify the system's `pf.conf` or interfere with existing firewall rules
- Are loaded under a name the helper remembers. A load that times out is treated
  as unknown and reconciled against the load the helper reports as applied

### Credential Safety

The `planted_credentials` table contains generated deception bait. Separately,
operator-supplied Home Assistant tokens, AI keys, and every alert-method field
other than `enabled`, `min_severity`, `include_device_info`, and `relay_url`
(including Slack and Automation Webhook URLs and the signing secret) are stored in the encrypted secret store and redacted from
configuration responses. The Mac app additionally keeps the Slack webhook URL
in its own Keychain entry so it can report a sensor outage to Slack; that copy
is written only when you enter the URL in Settings and is removed when you
clear the field. Pairing and TLS keys are also retained locally.
Synthetic bait must never be replaced with real service credentials.
