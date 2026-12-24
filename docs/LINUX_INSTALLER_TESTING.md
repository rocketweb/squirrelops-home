# Native Linux installation and testing

Use a dedicated Debian-based computer on your trusted private LAN. The
package includes Python. You can use the Mac app or test the
[2.5 iPhone build](USER_GUIDE.md#pair-an-iphone-with-a-linux-sensor) on the same network. Studio Build Mac
and local signed-app enrollment require a Mac.

### Before testing a 2.5 upgrade

Use a disposable installation. Version 2.5 retires manually configured
APNs delivery. It removes the old relay credentials and cancels pending
deliveries. It keeps the Mac preference and other alert methods. Back up
the database with the SQLite backup API and preserve the matching
configuration, encrypted vault, passphrase and identities. Keep the backup
private. A rollback requires the matching old state and binaries. Reconcile
revoked clients before bringing a restored sensor online.

For a published package, start with the [release verification steps](RELEASE_SECURITY.md#verify-a-native-linux-installer).
Use the verified `SENSOR-RELEASE-VERIFICATION.md` from the same release for
installation. [Continue with pairing](#install-and-pair) after installation.
The build commands and test package filenames below are for local testing
on disposable hosts.

## Build on a development machine

Run from the repository root with Docker Buildx and target architecture
support. Use a different Debian revision for each build you intend to compare.

~~~sh
REVISION=1~test1 scripts/build-linux-deb.sh arm64
REVISION=1~test1 scripts/build-linux-deb.sh amd64
cd sensor/dist/linux
shasum -a 256 *.deb > SHA256SUMS
~~~

The version before the hyphen follows the sensor component in
`sensor/pyproject.toml`. This branch builds sensor 2.5.0. The builder uses
the pinned uv distribution manifest for standalone CPython 3.12.12. It
requires hashes for the wheel-only runtime and build dependencies exported
from the lock. The sensor wheel is built locally. The private runtime lives
at `/opt/squirrelops/python`.

For release rehearsals, use revision `1` in a separate output directory
with a clean sensor tree and project license. This includes production
database migrations and records the Git commit in `SOURCE.txt`. The native
release check rejects a package built from a different commit. For an
unpublished build, get the corresponding source from the builder.

The package puts the Mozilla Public License 2.0 in
`/usr/share/doc/squirrelops-sensor/copyright` alongside `NOTICE.txt` and
`SOURCE.txt`. The installed sensor wheel also keeps its license and notices.
Third-party packages retain their own terms.

Keep local `~test` packages,
which use reserved test migration numbers, out of that directory. Test
upgrade and rollback on a disposable copy before moving a live sensor.
Never install an unsigned candidate from an untrusted source.

## Install and pair

Start with 64-bit Debian, Raspberry Pi OS or Ubuntu with systemd, one active
IPv4 default route on a directly connected private /22 through /30 network
and TCP 8443 free. Start wired. Test Wi-Fi separately. Use a fresh host
without a Compose installation or an existing squirrelops account.

For local tests, copy the package for the output of `dpkg --print-architecture` and its
trusted checksum file to a clean directory. The checksums verify the local
transfer. They do not authenticate a release.

~~~sh
arch=$(dpkg --print-architecture)
package="squirrelops-sensor_2.5.0-1~test1_${arch}.deb"
grep -F "  $package" SHA256SUMS | sha256sum --check &&
    sudo apt install "./$package"
squirrelops status
squirrelops doctor
sudo squirrelops setup-key
~~~

Stop on a checksum mismatch. Installation starts the helper and waits for the
sensor's local TLS health check. Status shows the interface, LAN address,
subnet, gateway, readiness and firewall repairs. Doctor reports the current
route and sleep target masks. An unmasked target means sleep is possible.
Actual recorded sleep and coverage gaps appear separately in System Health.
A large wall-clock correction can resemble sleep.

On an iPhone with the test build, allow Local Network access and choose
**Connect to a sensor**. Run `sudo squirrelops setup-key --qr` on the host
and choose **Scan a pairing QR code**. If your terminal is on the same
phone, use `sudo squirrelops setup-key` instead and enter the address,
port and key manually. Check the sensor name on **Overview**.
[Phone alerts](USER_GUIDE.md#pair-an-iphone-with-a-linux-sensor) require
separate enrollment. This test build keeps public enrollment closed.

On a Mac, allow Local Network access and choose **Connect to Another Sensor**.
Select the discovered sensor or choose **Enter sensor address manually**.
Use its private LAN address and management port, then enter the setup key.
With the default sensor name,
the native Linux entry includes its hostname to distinguish it from other sensors. The key
expires after ten minutes or one use. Allow up to 30 seconds for rotation.
Keep it out of logs and screenshots. Check System Health and run the local
self-test, then use Test from this Mac to check the network path separately.
A local pass alone proves only the local listener path.

### Check remote access in the 2.5 test build

Pair locally first. Tailscale must already be connected on the sensor and
the client. Restrict inbound access to the intended clients and the sensor
management port. In SquirrelOps on Mac, choose **Settings → Sensor → Remote
access**. On iPhone, choose **Settings → Remote access**. Enable and verify
each client separately. If Local Network permission is off, check Privacy &
Security on the Mac before retrying the pairing.

Check dashboard data and live events away from the LAN. Confirm the LAN
connection returns on Wi-Fi. Disable remote access on the last client and
verify that only local management remains. Repeat the check after a service
restart. The operator controls network policy and inbound connections.

### Check switching on the Mac

With a sensor already paired, open the sensor menu at the bottom of the
dashboard sidebar. Choose **Add Sensor…** and pair the Linux sensor. Confirm
that its name and address appear, then switch back to **This Mac**. Repeat
with a second remote sensor. Verify that each dashboard loads its own devices,
alerts and Scouts, including when one sensor is offline. Enable app lock for
one pairing and verify that returning to it requires unlocking. Quit and open
the app again to check that it remembers the last selection.

## Troubleshooting and recovery

~~~sh
systemctl status squirrelops-sensor squirrelops-helper
sudo journalctl -u squirrelops-sensor -u squirrelops-helper -b --no-pager
sudo cat /etc/squirrelops/lan.conf
~~~

An ambiguous route fails closed. For multiple default routes, identify the
intended LAN yourself, then put the two lines below in the root-owned
`/etc/squirrelops/lan.conf` with the actual device and subnet.

~~~text
SQUIRRELOPS_NETWORK_INTERFACE=eth0
SQUIRRELOPS_LAN_SUBNET=192.168.1.0/24
~~~

Run `sudo dpkg --configure squirrelops-sensor` if installation was interrupted.
For an installed host, stop the sensor with `sudo systemctl stop squirrelops-sensor`
before editing the pin. Verify helper cleanup as described below. After
correcting the pin, run `sudo systemctl start squirrelops-sensor`.
On DHCP changes within the same subnet the sensor should rebind automatically.
A router change still requires checking Router Guard. Mixed legacy and nft
iptables rules require resolving the host firewall configuration. Never flush
the host firewall as a troubleshooting step.

## Check fake hosts after startup

On a host with Scouts enabled, record the number of copied services on the
Scouts cards. Exclude services marked **Not copied**. Let startup finish,
then restart the sensor and check again after the address ownership check.
A healthy API alone doesn't establish that the service ports came back.

Keep the host awake through the next daily observation. Take a second
reading of the same service cards after at least 24 hours and the next
scheduled Scout pass. Manual runs share the daily limit. Check the reason
on each service that stays at **Listening** or **Not copied**.

- **One reply saved** means the sensor needs another observation. A restart
  during the check leaves the daily limit in place across all ports on that
  device.
- **Last check failed** means the sensor kept the earlier reply.
- **Replies differed** means the sensor needs another matching observation.
  A missing page resource or an incomplete greeting can also keep a service
  off the network.

Check that old connection history stays with the correct service when the
primary port changes. Restart the sensor and compare the cards again.

For a local check, run the following as root on the test host. It prints
counts only. Compare the published count to Scouts. With no active fake
hosts, zero is expected and this check doesn't exercise recovery.

~~~sh
python3 - <<'CHECK'
import json
import pathlib
import subprocess

state = json.loads(pathlib.Path("/run/squirrelops-helper/network-helper-state.json").read_bytes())
rules = state["mimic_rules"]
listeners = subprocess.check_output(["ss", "-lntH"], text=True)
bound = {line.split()[3] for line in listeners.splitlines()}
ready = sum(f"{rule['to_ip']}:{rule['to_port']}" in bound for rule in rules)
print(f"{len(rules)} published, {ready} listening")
if ready != len(rules):
    raise SystemExit(1)
CHECK
~~~

The command checks local listeners. It does not verify access from a
second device. Keep helper state private.

## Optional response packs

The native sensor looks in `/etc/squirrelops/packs` at startup. A normal
installation can leave this directory absent. A pack can supplement a
service that already passed the sensor’s local check. Invalid or ambiguous
data leaves the original service in place. The installer contains no
product packs.

Keep a separate backup of any locally installed packs. Move a pack
outside this directory and restart the sensor to disable it. Check the
Scouts cards and the local listeners again after restart.

## Upgrade, rollback and removal

Run `sudo systemctl stop squirrelops-sensor squirrelops-helper` before taking an
encrypted backup of the entire private
`/var/lib/squirrelops` directory and `/etc/squirrelops/lan.conf`. Preserve
ownership and permissions. For a separate database snapshot use the SQLite
backup API. A lone database file can miss committed WAL changes. Include the hidden `.secret_passphrase`, encrypted
`secrets.enc`, database and TLS identity. Losing the passphrase can make the
secret store unreadable. Anyone with both files can recover the secrets.

Keep the old verified package. The installer records whether the service is
running when the upgrade starts. If you stopped a running sensor for backup,
start it again before upgrading or run `sudo systemctl start squirrelops-sensor`
afterward. Disabled and masked units keep their boot settings. Earlier test
packages that stopped the service without recording its state use the enabled
setting as a fallback.

Install the new local file with
`sudo apt install ./new-package.deb`. Check health and confirm the Mac
reconnects without pairing again. For rollback stop the service and use
`sudo apt install --allow-downgrades ./old-package.deb` with the exact saved
filename. Only downgrade in place between schema-compatible builds.
Otherwise quarantine the new state and restore the pre-upgrade backup before
starting the old runtime. Do not overwrite newer operator data.

`sudo apt remove squirrelops-sensor` stops both units and removes the
runtime. Verify that the virtual addresses and SquirrelOps-owned chains
are gone. Private state and the service account remain for recovery.
Purging removes the LAN pin and still retains private sensor data.

### When removal or an upgrade stops

The package checks the helper's systemd result and its private journal at
`/run/squirrelops-helper/network-helper-state.json`. A failed start can leave
the result set to `exit-code` even when cleanup succeeded. Starting with
2.5, the removal script accepts that result only when the journal is gone
and systemd reports a successful exit for the single helper cleanup command.
An upgrade from an earlier release still runs the installed removal script.

The helper records each intended address before adding it. Version 5
journals include the original subnet and interface. After a LAN change,
cleanup uses that recorded network and checks the exact host address and
interface before removal. Normal startup refuses the mismatched journal.

Stop both services before checking. An aborted upgrade can restart them.
Use the same firewall backend the helper used. On a host with both backends,
check `iptables-nft-save` and `iptables-legacy-save` separately.

~~~sh
sudo systemctl stop squirrelops-sensor.service squirrelops-helper.service
sudo systemctl show squirrelops-helper.service -p Result -p ExecStopPost
sudo journalctl -b -u squirrelops-helper.service --no-pager
sudo ls -la /run/squirrelops-helper/
ip -4 addr show
sudo iptables-save
~~~

Stop here if cleanup failed or you still see the journal, sensor aliases
or `SQUIRRELOPS_MIMIC` rules. Resolve the cleanup error first. Restore
the original LAN pin and firewall tools where possible, start and stop the
sensor, then repeat the checks. Keep the journal intact. Older helpers
cannot read the current format.

If the failure was in startup, confirm that the cleanup command succeeded,
the journal is gone, and every sensor alias and owned rule is gone. Only
then clear the old failure and retry the package operation.

~~~sh
sudo systemctl reset-failed squirrelops-helper.service
sudo systemctl show squirrelops-helper.service -p Result
~~~

The result should now be `success`. If you cannot verify cleanup, keep
the current package installed while you investigate.

## Compose installations

The separate Compose installer writes `/opt/squirrelops/squirrelops`. Use
`sudo /opt/squirrelops/squirrelops status`, `doctor` or `setup-key`. These
commands execute inside the sensor container. The helper can report an
unknown readiness verdict when it cannot inspect the host's sleep settings.
The Compose API port is pinned to the installed LAN address. A changed
address requires regenerating the Compose configuration. Never install
both layouts in the same prefix.

## Release acceptance

Run the native Debian packages on ARM64 and AMD64. A server running
Linux on ARM64 hardware qualifies for the ARM64 check. A Raspberry Pi is
optional. Record the CPU architecture, OS, package digest and whether the
test used a host, VM or container. An emulated CPU only covers build and
smoke tests.

### Verify iPhone setup without a Mac

The architecture check above covers the package. For iPhone acceptance,
use a physical iPhone and a sensor on the same private LAN. A remote cloud
VM cannot demonstrate local discovery or the full setup flow.

1. Start with a fresh AMD64 host. Follow the published verification and
   install steps, then scan the pairing QR code. Record the elapsed time.
   Check readiness, the device list, trust decisions, a decoy and local
   detection before enabling phone alerts.
2. Repeat on native ARM64. Use a terminal on the phone, enter the address
   and one-time key manually and keep camera access off. After installation,
   test local management without internet. Check the instructions shown
   when discovery is unavailable and when notification permission is denied.
3. For the separate delivery check, restore internet access and use an
   approved test registration. With the Macs off and the app backgrounded,
   trigger a controlled decoy event on the lab LAN. Check the saved summary
   on cellular with the VPN off. Reconnect through the owner VPN or LAN,
   then check live evidence and read state against the sensor. Record a
   simulated notification separately from an actual decoy event.

Keep setup keys, QR codes, network identifiers and captures out of the
test report. Record the app build, package digest, OS versions, hardware
classes, protocol and relay revision, time and outcome.

### Verify the host lifecycle

Use an isolated private LAN. On a shared server, keep the test services,
addresses and firewall in their own environment with no route to the
public or production network. Check installation, pairing, service
restart, boot, upgrade, rollback and removal on both architectures. Record
a guest restart separately from a host reboot.

Use the local network for Wi-Fi discovery, visitor addresses, Router Guard
pins, UPnP, LAN self-test, firewall reload, DHCP renumbering and router
replacement. Record which system covered each check and any gaps. Exercise
Docker restart separately for Compose. Keep lab captures private. Record
the cross-platform deception review and independent privilege review before
considering a release.
