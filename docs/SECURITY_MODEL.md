# Security model

SquirrelOps Home separates the desktop app, unprivileged sensor, and root
network helper. The app and sensor communicate with mutual TLS after a
one-time pairing flow. The helper's network-operation socket accepts only root
and the dedicated sensor UID. A separate signed-app XPC service is limited to
local certificate enrollment.

## macOS sandbox boundary

The app and helper are intentionally not App Sandbox processes. The desktop
app inspects the system LaunchDaemon state, invokes `launchctl`, and supports a
source-development Unix pairing socket. The helper must own Unix sockets and
state under `/var`, execute fixed system networking tools, and update packet
filter and interface state. Those operations are incompatible with the App
Sandbox entitlement model used by Mac App Store apps.

Signed builds use Hardened Runtime for both executables. Library-validation
disabling entitlements are forbidden. The helper remains a narrowly
authorized service rather than moving root privileges into the app or sensor.

## LAN API exposure

The default macOS sensor API listens on two addresses: the physical LAN
address the privileged helper verifies at startup, so a paired app elsewhere on
the LAN can reach it, and `127.0.0.1`, for the app on the sensor's own Mac. It
never binds the wildcard address, so VPN, tailnet and other interfaces, and the
decoys' virtual addresses, carry no API listener. mDNS advertises exactly the
LAN address the API listens on. Both addresses are bound before any decoy,
virtual address, or packet-filter rule is created; if one is taken the sensor
logs one critical line and exits with code 78 without publishing anything. When
the verified LAN address later changes, the sensor stops in order and exits
with code 75 so launchd starts it on the new address.

Linux sensors ask the helper for the routed interface, gateway, subnet
and host address before binding. The native service binds that address and
loopback. The container binds the bridge address and loopback, and Docker
publishes only on the host IPv4 address checked by the helper. A pin mismatch
stops startup. The sensor rechecks the route every 30 seconds and exits for
restart on a change or two consecutive verification failures.

### Optional native Linux Tailscale access

The 2.5 native service starts without remote grants. Each active manager
opts in through its own authenticated local connection. The sensor reads
only the active IPv4 address on tailscale0 in the shared address range.
Its separate management socket binds both the interface and address,
requires a client certificate during TLS and checks the pairing's active
grant before dispatch. Setup is unavailable over that listener. The
service reconciles grants and interface changes every three seconds,
closing existing connections on revocation. A listener failure leaves the
LAN service running. Neither monitoring nor mDNS moves to the tailnet.

Both Apple clients use a scoped ATS exception for the shared IPv4 range
to permit manual evaluation of the pinned private CA. Sensor routes
require HTTPS and WSS. Clients refuse redirects, validate the original
CA, check the authenticated sensor ID on the alternate route, and use
Keychain to retain the verified destination. A shared-range IP alone
does not prove Tailscale membership. Administrators must separately limit
inbound access through their tailnet policy and host firewall.

A local address change keeps the management port and requires an
authenticated read at the proposed private IPv4 address. The clients
verify the original CA and sensor ID and reject a response from the
remote listener. This check cannot fall back to the saved Tailscale
address. On Mac the app verifies and replaces the active pairing seal,
retaining the App Lock generation and the other pairings. A session or
selection change invalidates an outstanding check.

### Listener overrides

Outside managed Linux installs an operator can replace the automatic addresses
with `sensor.bind_addresses` in the configuration file or
`SQUIRRELOPS_SENSOR__BIND_ADDRESSES`. A paired client can neither change nor
persist that setting through `PUT /config`. `--no-tls` development runs listen
on `127.0.0.1` only, whatever the setting says.

Every protected HTTP route requires a verified client
certificate, the WebSocket authenticates the same certificate, proxy headers
are ignored, and plaintext development authentication is restricted to a
literal loopback peer. mDNS is discovery only and is not an authorization
boundary.

Control WebSocket frames must be JSON objects. Malformed authentication is
rejected; malformed messages after authentication close the connection with a
protocol error. Replay cursors must be nonnegative signed-64-bit integers, not
booleans or coerced strings. These checks apply to the management API, not to
decoy protocols.

Routes added in 2.3.0 follow the same rule. Each requires a paired client
certificate. There is no separate read-only role, so any paired client can
read these and accept a change. An acceptance records the accepting
certificate's fingerprint with the pin, forward, or learned port set it
changed:

- `GET /network/pins` and `POST /network/pins/accept` (Router Guard, below).
- `GET /exposure` and `POST /exposure/mappings/{id}/expected` (internet
  exposure audit, below). A forward to the sensor or a decoy cannot be marked
  Expected.
- `GET /devices/{id}/port-events` and `POST /devices/{id}/ports/accept`
  (known-device drift: accepting makes the device's current ports its learned
  set).
- `GET /system/self-test`, `POST /system/self-test`,
  `POST /system/self-test/ticket`, and
  `POST /system/self-test/ticket/{nonce}/result` (detection self-test, below).
  An on-demand run sends one labelled test event to each enabled alert method.
- `GET /alerts/{id}` gains `deliveries`, `GET /system/status` gains
  `alert_delivery` and `tripwire`, and `PUT /config` accepts `tripwires`.

Remote pairing and local enrollment use the same nonempty, trimmed client name
with a 128-character maximum and no ASCII control characters. The app aborts
remote pairing if secure nonce generation fails, before sending a proof or
storing credentials.

## Mobile management and recovery

The iPhone is a full manager. App Lock defaults to on and uses iOS device
owner authentication on launch and after backgrounding. A failed or cancelled
prompt leaves the dashboard hidden. An explicit change to that preference
also requires device authentication. The lock protects the user interface.
Revoke the certificate on the sensor if the phone is lost.

The QR is a bearer invitation. It contains the address, port, sensor ID, CA
fingerprint, one-time key and expiry. The holder can obtain full access before
it expires. Hiding the display does not revoke it. On Linux, an administrator
requests a QR on an interactive terminal. The service account checks host
status, address, key age and the live loopback endpoint against its own CA.
Manual entry uses the same pairing protocol. Once paired, the phone checks
the pinned sensor identity and authenticates with its individual certificate
on the LAN or an owner-managed VPN.

The same sensor CA issues both server and client certificates. The Mac
and iPhone check the server role against the pinned CA. For older server
certificates without a server authentication extension, the clients also
recognize the specific sensor subject and extension layout. A manager's
certificate cannot serve as a sensor certificate. If Mac enrollment is
interrupted after completion, the Mac checks the current manager and its
certificate revision over an authenticated connection before requesting
removal. If the sensor cannot confirm that identity, review the pairing
from another manager or the host console.

The native Linux sensor owns a private mode 0600 Unix socket at
`/run/squirrelops-sensor/clients.sock`. The server requires a root peer. The root
CLI checks socket ownership, mode, type and service peer UID. It lists clients
and submits a revision-bound revocation after confirmation. It never opens the
sensor database. Loss of this socket leaves monitoring running. Recovery
requires repairing the runtime directory or service. The commit callback
revokes live sessions and invalidates outstanding setup state even when the
request is cancelled during commit.

Development phone alerts require separate consent. An authenticated manager
can request a recipient but cannot approve its own linked registration.
Linux verifies the console peer or rechecks the selected manager certificate.
The approver must review the exact recipient claim. The relay handles the
Apple token and an opaque route. It has no sensor management API. The sensor keeps
pending invitations in memory. Relay-side challenges and invitations
are temporary SQLite records with a ten-minute expiry. The sensor persists the device public
key, link, settings and delivery state. The app keeps control credentials
separate from notification decryption keys shared with the extension.

The production relay can admit an unlisted sensor only during an explicitly
opened enrollment window with a positive capacity limit. A sender signs
each request. A challenge to the recipient and the sender's approval are
required before the relay grants delivery for that route. The relay cannot
verify the human comparison independently. The sensor enforces it. An
unlisted sender loses delivery authority with its last route. Closing
enrollment leaves delivery, token rotation and deletion available.

For the 2.5 candidate, the relay renews route deadlines on authenticated
sensor contact. Registration expires after 30 days of inactivity, rounded
up to the next hour. A phone token change cannot extend the deadline.
Expiry blocks delivery and frees public capacity even before the next
cleanup sweep. Startup and periodic cleanup remove dependent grants and
pending replacements. Direct management pairings remain valid.

The public admission switch requires replica credentials. Before accepting
new grants, the supervisor checks that a synchronous flush confirms matching
local and remote transaction numbers. A failed or stalled check pauses
new grants until an operator verifies storage and restarts the service.
The existing delivery, rotation and revocation paths remain available.

The production relay replicates SQLite to a private US multi-region
bucket. The backup contains sensitive registration tokens and sealed
payloads. The relay targets a sync each minute and a snapshot each day.
Litestream manages a seven-day retention window. Pruning is asynchronous.
Keep a separate inventory of migration copies and volume snapshots. A replica can lag revocations or token rotations. Restore to
quarantine and reconcile with a frozen, current registry independently of
the replica. Without that registry, require fresh enrollment for every
recipient. Recovery uses the current registry’s expiry deadline and never
renews an expired grant. Relay recovery confers no sensor management access.

Revoking a manager cancels pending requests involving it, stops its linked
route and cancels queued sends. Existing independent recipients keep their
access to future notifications. A committed cleanup record survives a relay
failure. Cleanup retries after a restart even without any active phones.
The host console can also retry immediately. Provider-accepted messages
cannot be recalled. A missed check-in warning can still arrive during cleanup.

Settings writes serialize with reads and compare opaque revisions under the
lock. A change invalidates all overlapping views. Legacy writes remain
unconditional. Delivery tests recheck the selected revision after probing
and before sending. An existing manager can remove another manager only
with a matching revision. Legacy clients can still remove themselves.

The iPhone notification extension has a separate identity and shares a
device-only alert Keychain group with the app. Management credentials stay
in the app's private group. Alert summaries are accessible after first unlock
and pruned on access. Generic notification text avoids showing alert details
before authentication. Provider registration is independent of management
authentication. The relay is under development and has no management role.

## Automatic local enrollment

The signed macOS package installs the app, unprivileged sensor, and root helper
together, but they remain separate processes. Bundling does not remove a trust
boundary or place the sensor's LAN API in the root helper.

The app generates a P-256 private key in macOS Keychain and sends only a
certificate signing request to the helper. The helper's enrollment Mach
service requires the `com.squirrelops.home` signing identifier, the release
Team ID, an Apple generic code-signing anchor, and the current console UID. It
does not expose the helper's network RPC methods to the app.

The app also pins the privileged helper before resuming its outbound XPC
connection. Developer ID releases require the `com.squirrelops.helper`
identifier, release Team ID, and Apple signing anchor. Explicit local-test
packages instead require the exact designated `cdhash` of the root-owned,
non-writable helper installed at the fixed privileged-helper path.

The helper forwards a bounded JSON enrollment request to
`/Library/SquirrelOps/sensor/run/enrollment.sock`. The socket is mode `0600`,
is made private before it begins listening, and the sensor verifies that the
connecting peer UID is root. A stale non-directory entry at that exact path is
removed without following symlinks so an interrupted launch cannot block the
sensor from restarting. There is no local enrollment HTTP endpoint and no
enrollment listener on the LAN.

For a local device invitation the same signed XPC client can ask the helper
to send a fixed pairing request over this socket. The signed app checks that
the local sensor is selected and unlocked, asks for device authentication
from an administrator or system administrator authorization, and checks
its lock state again. The helper authenticates the app and console user.
The app enforces the interactive prompt. The sensor returns the current
short-lived invitation only over the private channel. There is no LAN API
to read the key. The Mac app hides the invitation on deactivation or after
at most 90 seconds.

For local enrollment the sensor issues a short-lived pending client certificate. The app must then
connect to the protected API with that certificate and confirm the matching
fingerprint before the pairing becomes active. Pending enrollments expire
after five minutes, are capped, and use idempotent request identifiers so a
response-loss retry cannot create another certificate or substitute another
CSR. Authentication lookups ignore all pending rows.

Developer ID releases keep one stable Keychain service and code requirement
across upgrades. Explicit ad-hoc local-test packages instead carry a unique
build UUID and store their credentials in an isolated Keychain service. A test
build therefore never broadens an existing item's access list or reads private
keys protected for a different ad-hoc CDHash. The UUID is isolation metadata,
not an authorization secret. Production packages do not contain it.

For an explicit local-test package, the helper copies the exact `cdhash`
designated requirement from the root-owned app installed in `/Applications`
and applies it to the enrollment Mach service. It refuses local enrollment if
the app, marker, or containing bundle directories are not root-owned or are
writable by another user. A generic ad-hoc bundle identifier is never enough.
Developer ID releases do not use this exception and continue to require the
fixed app identifier, Team ID, and Apple signing anchor.

Package scripts run inside the single administrator-approved Installer
transaction. The sensor script verifies helper compatibility, launchd job
ownership, and a stable daemon handoff. Long persisted-decoy restoration stays
inside the unprivileged sensor supervised by launchd. Installer does not gain
or retain root authority on behalf of the app after the transaction finishes.
If post-move validation rejects a newly installed helper or launchd plist, the
app package removes that unverified privileged artifact before failing.

## Development setup-key socket

The cross-user Unix pairing socket is disabled in packaged production
configuration. Source development can explicitly enable it with
`pairing.allow_unsigned_local`. Its permissive filesystem mode only permits a
console-user connection; peer UID and macOS audit-token validation remain the
authorization boundary. The parent directory is not writable by the console
user, and the server refuses to replace a non-socket path.

## Untrusted LAN device probes

The running sensor performs ARP and selected TCP port scans, with mDNS/SSDP or
Home Assistant enrichment. It does not collect client DHCP fingerprints or
connection destinations. The passive listeners it does run are bounded and
described below: the honey-name listener, and Router Guard's DHCP and router
advertisement listener in the Linux network helper. The baseline collector and anomaly detector have
standalone tests but are not wired into sensor startup. A learning status in
the API or app therefore does not establish automatic behavioral monitoring.

Classic decoys and Scout mimics emulate selected HTTP routes and protocol
banners. Only Studio's guest provides real SSH/SFTP and SMB. Recognized bait
submitted to a supported HTTP handler can produce a Critical alert; bait-file
retrieval alone is ordinary decoy activity. The guest relays stay opaque, but
the guest's own `sshd` and `smbd` report each accepted and failed login to the
runtime, and an accepted login with the planted password is a Critical alert.
Commands and file access inside the guest remain unobserved. A decoy alert is
evidence to investigate, and can also be caused by an operator or scanner. Automatic IPP
printer-discovery requests are retained without an intrusion alert.

The source of the classic decoys is public, so what a decoy presents must not
be learnable from it. Every attacker-visible value a classic decoy serves (its
claimed server version, the names, dates and sizes in a directory listing, the
hostname and version on a login page, an application's version) is
compiled per decoy from the install's deployment secret with HKDF, drawing from
version-frequency and naming corpora shipped as data. Each value is drawn
independently per install and per decoy, so reading the source tells an
attacker the possible values but not which ones a given install presents. Any
single value can coincide with another install's, as it would between real
devices, and a restart reproduces the same presentation. The Dev Server's
reported uptime is not drawn: it counts from the decoy's own start, offset by a
few seconds drawn per start, as a restarted server's would. Two tests enforce this in CI: one compiles the decoys under
many seeds and fails if any observable is constant that the imitated software
does not itself hold constant, and one scans the decoy modules for version,
server, or date-shaped string literals. Draws stay inside their corpora; a
random-looking value would be its own tell.

The Studio Build Mac persona follows the same rule for everything an attacker
reads out of its files and agent endpoints: the project and its product name,
the MCP server name, version, and tool names, the local model names and their
digests, the ticket and branch labels, and the password's word are drawn per
install from the persona corpus. The hostname, username, organization, and
share names are baked into the guest image and stay fixed until the guest is
built per install.

### Honey-name listener

Honey names are `.local` hosts that exist only inside a planted bait file (the
Dev Server decoy's `.env`). Each is drawn per install and checked against
every name the network, the decoys, the other bait, and the tripwire use. The
listener that watches for them is passive: it joins the IPv4 mDNS group on the
sensor's LAN interface, parses only the question section of each query, with a
bounded datagram size and at most 16 questions, and never sends. It watches at
most 256 names and ignores queries from the sensor's own addresses. A match
publishes `decoy.bait_followed`. The alert names the device and the planted
file; its outbound summary never carries the looked-up name.

In the constrained Linux deployment the network helper runs the same receiver
on the host network, through two methods: one sets the watch list and accepts
only honey-name-shaped names, the other returns matching queries. The helper
drops queries from the host, its decoy aliases, and outside the configured
LAN.

The sensor changes its record of what is watched only when the listener
acknowledges a new watch list. Each refresh, and on Linux each poll of the
helper, compares a digest of the list the listener holds with the one the
sensor wants and installs it again when they differ, so a failed or lost
update, or a listener that failed to start, is retried rather than left
stale. Work after a match is bounded at each step: the sensor's publishing
queue and the alert handler's honey-name queue each hold at most 256
lookups, and a lookup arriving at a full queue is dropped, counted, and
logged. One dropped by the alert handler stays in the event log without an
alert. The
helper buffers at most 256 matches between polls; it reports how many it
overwrote before they were read, and the sensor counts and logs them.

### Trusted scanners

An operator can mark a device as a trusted scanner from its detail view, through
the paired-client API. The mark is read at event time. The device it applies to
is named by the hardware address an ARP sweep saw at the connection's source IP
within the last two scan intervals, recorded with the event when the connection
or honey-name lookup arrives, so a sweep that later gives the address to the
scanner cannot excuse an earlier connection. A failed or empty sweep refreshes
nothing, so its predecessor's answers age out. With no recent sighting the
event names no device and nothing is excused. That device's decoy connections
are recorded and counted but do not create or update Decoy Trip alerts.
Credential trips always alert. A host that takes over a trusted scanner's IP
address has a different hardware address and still alerts. The mark never
changes a decoy's responses.

### Detection self-test probes

The tripwire self-test connects to each decoy from the sensor host and must not
become an alert. Before connecting, a run binds its source port and registers
`(source address, source port, decoy)` in an in-memory table with a ten-second
expiry. The decoy alert handler claims an entry only after the decoy has
answered and the event is recorded. No decoy listener, emulator, guest, or
Scout imports the table; a test enforces that. A match is marked as self-test
evidence and stops before an alert row exists. Each entry matches one
connection. A snapshot test checks, for every classic decoy type, a fake host's
HTTP and banner listeners, and the Studio Build Mac's API listener, that a
registered probe receives the same bytes as an unregistered client.

On macOS a decoy's virtual IP lives on `lo0`, so a probe from the sensor host
reaches it over loopback. The helper's PF default-deny for each virtual IP
therefore covers every ingress interface except `lo0`: a packet arrives on
`lo0` only from a process on the same Mac, never from a LAN peer, so passing
it there changes nothing a neighbor can reach. Every other interface still
drops anything that did not come through a tagged redirect or a published
port. A process on the sensor's own Mac that connects to a decoy is recorded as
a decoy connection like any other.

The table has no API. The one way in is a probe ticket for **Test from this
Mac**: `POST /system/self-test/ticket` requires a verified client certificate,
refuses callers on the sensor host, and binds the entry to the address the
certificate called from and to a port of 1024 or above that the caller names.
The caller cannot name a decoy. Each ticket is one run and probes one fake host,
which the sensor draws with a CSPRNG (a host first, then one of its services),
so a run never connects to every decoy in turn where a LAN observer could list
them. A paired client holds at most one ticket at a time, and the app refuses a
second run while one is in flight. A nonce is redeemable once, by the
certificate it was issued to, within ten seconds. A LAN client without a paired
certificate cannot mark its own connection as a test. Runs from the app happen
only on demand; nothing schedules them.

Even a matched connection never hides credential use: only a plain
`decoy.trip` can match, so a `decoy.credential_trip` always raises its Critical
alert.

On the Studio Build Mac, the AI listeners grade each request into a per-source
campaign before the alert handler sees it. Grading leaves self-test probes out.
The composition root hands the campaign store a callable backed by the table's
read-only `expects` lookup; the decoy package never imports the table. The
store advances an observation exactly as for any client and builds the response
from that state, then skips saving it when the callable claims the connection.
The campaign is never changed, so nothing has to be put back, and real activity
from the same address in that window is graded normally.

SSDP and Scout probes may connect to self-signed HTTPS services. Certificate
verification is intentionally disabled only for these credential-free
fingerprinting requests. Targets are restricted to private LAN addresses,
SSDP description requests are pinned to the UDP responder address, redirects
and environment proxies are disabled, and response sizes and deadlines are
bounded. SSDP description and UPnP SOAP requests ask for identity encoding and
refuse a compressed answer before any decoder runs, then read the raw body and
check the limit before keeping each chunk, so the size bound covers the bytes
kept in memory and not only the bytes on the wire. Probe results are untrusted
observations, never authentication input.

### Router Guard

Router Guard compares the network's gateway, DHCP servers, DNS resolvers, and
IPv6 routers against operator-accepted pins in `network_identity_pins`. It is
an observer: it never blocks, never changes router settings, and never reads
traffic contents.

On macOS it adds no helper RPC. The sensor process runs read-only queries of
its own host state (`route -n get`, `ipconfig getpacket`, `scutil --dns`,
`ndp -rn`, `ndp -an`, `ndp -pn`, `netstat -rnW -f inet6`,
`sysctl -x net.inet6.icmp6.nd6_drlist`) through the executable allowlist
described under
[Secrets and executable integrity](#secrets-and-executable-integrity), with
bounded output and timeouts. `route`, `ipconfig`, `ndp`, `netstat`, and
`sysctl` are on the macOS allowlist for this, and on no other.

The prefix table, the IPv6 routing table and the kernel's IPv6 router list
only describe a new IPv6 router (the smart-home hub note on a Rogue IPv6
Router alert). Everything in them comes from the router's own advertisement,
so a rogue router chooses it: the note never lowers severity, never resolves
or suppresses an alert, and is never part of a pin. A failure to read any of
them leaves the router list unchanged, and with it the alert's severity,
title and dismissal; only the note and the prefixes it describes go away. The
sources that could be read still count: one sign of what a hub never does is
enough to take the note back, whatever else is missing. A command that prints
more than 4 MiB is stopped and counts as one that could not be read.

The note has to be earned from what the sensor can see, and what it cannot
see counts against it:

- A router with no default route in the routing table may still offer one,
  because the kernel installs one default router per interface and keeps the
  rest waiting. The sensor reads the kernel's router list for the entry the
  kernel itself marks as never eligible to be the default router, which it
  does only for an advertisement with a router lifetime of zero. `ndp -rn`
  prints that list without the mark. Without the kernel's record for a
  router, the sensor does not know, and shows no note.
- A route to a single address through the router counts as a route like any
  other, so it fails the rule that every route is a ULA `/64` network. Only a
  host route inside a route through the same router is ignored: the kernel
  creates those when the wider route is used.
- macOS keeps no record of which router named a DNS resolver. An open DNS
  Changed alert from any device therefore keeps the note off, and one that
  opens later takes it back, however far apart the two changes are.

A note that was shown and taken back reactivates the alert and changes its
title, because the dispatcher notifies again about an alert that was not
dismissed only when its title or severity changes. (A dismissed alert that is
reactivated always notifies again.) That is the one way the note reaches a
title, and it only ever adds a warning. Every other change to the note is
stored without reactivating the alert or notifying, and none of them moves the
time the router appeared, which the 15-minute correlation window is measured
from.

The state is kept in the alert for its lifetime. A withdrawn note does not
return. An alert never gains the note after a resolver change from the device
behind the router, or after a router on it announced what a hub never does: a
rogue router cannot earn the note by behaving once it has been reported. An
alert that is already Critical counts as escalated by a resolver change,
including one that an earlier release raised.

On Linux the constrained network helper answers one new method,
`observe_network_identity`, which takes no parameters and uses the helper's
own configured interface. It is reported as an optional capability, so a
sensor paired with an older helper keeps running and treats every Router
Guard observation from it as unknown.

The helper observes DHCP servers and IPv6 routers passively, so a probe on a
timer cannot give the sensor away:

- A packet listener on the helper's own interface, not promiscuous, whose
  filter passes only DHCP server answers and Router Advertisements. It stores
  no packets. It keeps a bounded table of server and router addresses with
  their MAC addresses, and each entry expires: a DHCP server a day after it was
  last seen, a router after its advertised lifetime within the RFC 4861
  bounds. Only DHCP OFFER, ACK, and NAK messages with a server identifier
  count, and only advertisements from a link-local source with hop limit 255,
  as RFC 4861 requires. A packet the listener cannot parse is dropped.
- No DHCP traffic is sent at all, so no lease is taken.
- One Router Solicitation when the listener first starts, from the host's
  link-local address with a source link-layer address option, shaped like the
  kernel's own at link up. A listener that restarts does not solicit again,
  and a host without a usable link-local address sends none.

DHCP servers and gateways outside the configured LAN are dropped before they
reach the sensor. Resolvers are not filtered that way, because a public
resolver is a legitimate configuration. Every observation is untrusted input: an observation
that fails or does not parse is treated as unknown, which neither raises nor
resolves an alert.

Accepting a change (`POST /network/pins/accept`) is a paired-client action
behind mutual TLS. The sensor records the accepting client certificate's
fingerprint with the new pin and keeps the superseded pin as an audit row. It
accepts only the value it currently observes, or the active pin itself (to
confirm a first-use pin), and refuses a gateway that several MAC addresses are
claiming at once. An observation stops being current when a later check of the
same identity is unknown or when no scan has reported it within two scan
intervals and ten minutes; without a current observation only the active pin
can be confirmed, and that resolves no alert. Trust on first use cannot detect an impersonation already in
place when the sensor starts, so the app shows first-use pins as unconfirmed
and asks the operator to check them, on the dashboard until every pin is
confirmed or accepted. A source whose list may still be incomplete, the Linux
helper's IPv6 router list before it has listened for a full advertisement
interval, establishes no first-use pin: a router that had not announced yet
would otherwise be pinned as absent and later reported as new.

### Name-poisoning tripwire

When the operator turns on **Detect name poisoning**, the sensor looks up names
that no device on the network owns, over the name protocols its host uses:
NetBIOS on macOS, as its file-sharing clients use it, and on Linux whichever of
mDNS and LLMNR the host's resolver uses. A device that answers is the evidence. The setting is off by
default, and changing it is a paired-client action behind mutual TLS
(`PUT /config`).

On macOS, and on a Linux sensor that runs on the host network, the sensor
process sends the lookups itself. On macOS it sends each lookup from each of
the host's addresses on the configured LAN in turn, as the Mac's own clients
do, and from no address outside it. In the constrained Linux deployment the
network helper sends them, through methods reported together as the optional
`name_probe` capability: one reports the protocols the host's resolver uses,
the other performs a lookup. The helper validates every request against its
own limits, uses only protocols it reported, and sends from its own interface,
which the sensor cannot choose. It adds no Linux capability for this.

Every answer is untrusted input. The helper drops answers from its own
addresses and from outside the configured LAN, and returns a bounded number.
The alert names the answering device and the addresses it gave, never the name
the sensor asked for, and neither does any webhook, Home Assistant or Slack
delivery. Probe names are drawn per install and checked against every name the
network, the decoys, and the bait use, so the public source does not reveal
which names an install asks for and no real device owns one.

### Internet exposure audit

On its own schedule (every 30 minutes by default, independent of Squirrel
Scouts) the sensor reads the gateway's UPnP port mapping table. It is control surface and read only. The only SOAP action the
client can build is `GetGenericPortMappingEntry`; it cannot send
`AddPortMapping`, `DeletePortMapping`, or `GetExternalIPAddress`. The gateway
is the address the privileged helper verified (`lan_context`). Without one
the audit sends nothing. On Linux the helper performs SSDP discovery and the
unprivileged sensor sends the read-only gateway requests. Router Guard must
still confirm the gateway. Only SSDP answers from
the gateway address are used, each description is fetched from that same
address, and a control URL whose host is not the gateway's IPv4 literal is
refused before any request. The M-SEARCH is sent from the verified LAN
address (`IP_MULTICAST_IF`); if that cannot be set, nothing is sent rather
than letting the search follow a VPN's route. When no LAN host answers, the
audit records that it could not look and changes no state, so silence never
reads as "UPnP off". The same holds when the gateway answers but a description
it offers cannot be read (a refused LOCATION, a failed or refused fetch, XML
that does not parse, well-formed XML that is not a UPnP device description such
as a maintenance page, or a declared WAN connection service the sensor cannot
use, such as one without a control URL): the audit records
`description_unreadable` and changes no state. Only a well-formed UPnP device
description (a `root` element in the `urn:schemas-upnp-org:device-1-0`
namespace with a typed `device`) that declares no WAN connection service
counts as "UPnP off". If some descriptions or services were read and others
were not, the table read is marked incomplete, so it can add mappings but never
conclude one is gone. Redirects and environment proxies are disabled, each answer is capped
at 64 KiB on the wire and in memory (compressed answers are refused), and
parsed with `defusedxml`, and a read stops at 256 entries and two minutes. Each run also requires Router Guard's gateway
pin to be intact for the verified gateway address, and otherwise records
`gateway_unverified` and sends nothing. Intact means a gateway pin exists for
that address (a first-use pin the operator has not confirmed counts), no Router
Guard gateway alert is open (a changed MAC, a move, or several MACs claiming
the address), and the latest gateway observation, if any, matches the pin. No
pin at all is not intact: nothing vouches for the gateway yet. An unknown
observation proves nothing either way, so the last conclusion stands, and the
open alert is in the database, so a change seen before a restart still stops
the audit after it. The first run waits for the first completed scan, so
Router Guard has observed the gateway before the audit asks.

The NAT-PMP check sends one PCP ANNOUNCE to UDP 5351 on the gateway. ANNOUNCE
creates nothing and its answer carries no external address, and the probe
never sends NAT-PMP opcode 0, whose answer is the public address.

An operator's "Expected" is keyed on the WAN connection service and the
device (or, for a device not in inventory, its address) and never passes to
another device or another internet connection. The router forwards to an
address, so when the address behind an active mapping comes to lead to a
different device, to a device the inventory has just identified, or to the
sensor or a decoy, the old row ends and the forward is recorded and alerted as
a new mapping. A mapping to the sensor or a decoy can never be accepted.

A gateway with several internet connections lists one table per WAN
connection service, and each table is its own: two connections can use the
same external port for different internal destinations. The audit tags every
entry with the service that listed it and the ledger keys each row on that
service as well as on protocol, external port, internal address, and internal
port (schema V24), so an accepted forward on one connection cannot hide a
forward to the sensor on another. A service is named by its family
(`WANIPConnection` or `WANPPPConnection`) and its control URL's path, which the
router's firmware fixes; the port is left out because many UPnP servers pick a
new one at each start, and two services that would share a name (one path on
two ports) are named by their full control URLs instead. The same forward on a
second connection is a second way in, so it is a new exposure that alerts, and
Expected on one connection does not cover it.

A mapping's description is chosen by whichever device asked for it. It is
bounded, stripped of control and format characters, stored locally, and shown
as plain text in the app. It never enters an alert title or summary, and
exposure alert payloads carry no source address, MAC, or device id, so outbound
channels receive services and counts only (#113).

### Device identifiers in outbound alerts

Every outbound method has an Include Device Identifiers setting except push,
which never carries identifiers. With it off, the dispatcher leaves out
`source.mac` and `source.device_id` (Slack's MAC and device id fields), and it
also applies a rule to the free text, whatever produced the alert: no MAC
address in the title, and neither a MAC nor an IP address in the summary.
Each is replaced by `[hidden]` (`alerts/identifiers.py`). The rule sits in
the dispatcher rather than in each producer, so device alerts, Router Guard
claimants, ARP conflicts, and any later alert type are covered, and so are
rows written by an earlier version and sent again. Titles keep IP addresses
because the source IP is a documented field of every channel that has one.
The stored alert and the app are unchanged.

### Alert delivery queue

Outbound delivery to Slack, the Automation Webhook, Home Assistant Events, and
push goes through a queue in the sensor's database (`alert_deliveries`,
schema V20), so an outage, or anyone who can make an endpoint fail at the
right moment, cannot silently drop an alert. A queue row holds the alert, the
method, the event it renders, its state and attempt count, and the title and
severity last delivered. It holds no rendered message, endpoint URL, or
secret: each send is built from the alert at send time, under the identifier
rules in force then. A failure is recorded as an exception class name only, so
an endpoint's error text never reaches the database or the app. What cannot
be delivered within 24 hours, or is dropped from the 500-entry bound per
method, raises `system.delivery_failed` through the other methods.
`ALERT_WEBHOOK.md` has the delivery semantics.

### Outbound alert destinations

An alert goes only to the destination the operator configured (#114). The
Automation Webhook and Slack posts are made with redirect
following off, and any 3xx answer is a delivery failure (`RedirectRefusedError`)
that is retried under the method's backoff. A 307 or 308 would otherwise re-post
the signed event or device identifiers to the
`Location` host; the `Location` value is never logged or stored. Home Assistant
Events use the LAN-pinned client with redirects off, and the app's own Sensor
Disconnected Slack message refuses redirects in its URLSession delegate.

Each send reads the method's configuration at that moment. Turning a method
off, or changing its URL or Include Device Identifiers, takes effect for the
next row of a backlog already being sent, so an operator who disables a
misdirected endpoint stops further disclosure after the request in flight.
In 2.5 the Mac notification toggle controls local banners. The sensor
removes legacy APNs credentials, cancels pending manual deliveries and
rejects attempts to set them again. Phone alerts require a separate
confirmed registration. The relay receives the provider token directly
from the phone. See the [notification protocol](../wire/FORMAT.md).

## Deep-decoy guest boundary

### macOS virtual-IP forwarding

The helper renders redirects without an unconditional `rdr pass`. Each redirect
sets a private PF tag. A separate TCP filter rule requires that tag, the exact
destination, the selected ingress interface, and the kernel-observed socket
owner UID. The helper resolves `_squirrelops` itself; an RPC caller cannot
choose the allowed UID. Missing, root, or unknown UIDs cannot authorize TCP
publication. Untagged backend-port probes and other traffic still reach the
virtual IP's default-deny rule. ICMP echo behavior is unchanged.

The pre-load and post-load exact listener checks remain. The kernel rule adds
a UID boundary, not process-ID pinning. If a post-load check fails, the helper
attempts block-only quarantine and connection-state cleanup independently.
Failure on one endpoint does not skip cleanup of later endpoints. Incomplete
recovery returns an error, retains cleanup work for retry, and cannot authorize
a new alias publication from the cached state.

Existing PF states can bypass new filter evaluation. Endpoint and allowed-UID
changes therefore require state cleanup; a guarded rule is not proof that all
old states are gone. Rule-generation tests, injected recovery failures, and the
macOS syntax parser cover the source change. Live listener replacement, state
reuse, upgrade from older rules, and second-machine LAN acceptance remain
release gates.

### Disposable guest

The Studio Build Mac runs real OpenSSH and Samba inside a disposable Linux
Virtualization.framework guest, with macOS-shaped files and command responses.
The separately signed guest runtime is unprivileged. Its virtual machine has
no network device, persistent disk, shared directory, clipboard, USB, camera,
microphone, audio, graphics, or input device. A fixed Virtio socket device is
its only application data path.

The sensor generates one bounded persona archive in memory and writes it to
the runtime's anonymous standard-input pipe. The runtime transfers it once to
the guest. The guest cannot read the sensor's filesystem or initiate a LAN or
internet connection. SSH and SMB listeners are opaque byte relays to two fixed
guest socket ports, under the same connection ceiling as the VM. Neither the
sensor nor runtime parses attacker-controlled SSH or SMB messages.

Before relaying, the runtime writes one line to the guest side of each
connection: a TCP source port it allocated from a fixed pool. A guest shim
binds that port toward `sshd` or `smbd`, so the daemons' own authentication
logs name the connection and the runtime maps it back to the LAN peer exactly.
A connection the runtime cannot attribute is refused rather than relayed. The
guest's syslog ring reaches the runtime over a third fixed socket port that
carries only `logread` output; the runtime bounds each line, matches two fixed
daemon log formats, and emits a structured record with the attributed peer or
an explicit unresolved marker. Attacker-chosen fields in those records, such as
usernames, are bounded and restricted to printable ASCII before the sensor
stores them. Readiness requires this channel, so a guest without it never
publishes its ports.

The shared host ceiling remains 16 connections. A guest socket must connect
within 10 seconds; a missed callback invalidates that VM's connector and stops
the runtime rather than accumulating uncancellable Virtio requests. Late
callbacks close their sockets. Active relays expire after five minutes without
byte progress, or 30 seconds without progress after either direction reaches
EOF. Progress renews the applicable deadline; active transfers have no absolute
session-duration limit. Cancellation interrupts I/O but retains descriptor
ownership and admission until both workers finish. Nonblocking I/O and bounded
polls let workers observe cancellation even if socket shutdown misses a wakeup.

Guest sshd exempts `127.0.0.1/32` from per-source penalties because every Virtio
relay appears at that address. Its `MaxStartups 16` matches the host ceiling.
This prevents one visitor's scan from penalizing all later SSH visitors. The
guest's two relay listeners queue 16 pending connects for the same reason: the
host connects admitted relays concurrently, and a vsock listener whose accept
queue is full resets the connect, which the host would otherwise record as a
failed relay and release the admission slot.
Connection evidence distinguishes guest-connected, capacity-rejected,
guest-connect-failed, and guest-connect-timeout outcomes. Rejected attempts
remain decoy hits; a connected guest channel is not proof of authentication.

The guest kernel, initramfs, containment declaration, resources, services, and
SHA-256 digests are validated before packaging and again before launch. Release
artifacts must be root-owned and non-writable by other accounts. A linked,
writable, oversized, wrong-architecture, missing, or malformed artifact leaves
the host degraded with packet-filter deny rules in place.

Ollama, OpenAI-compatible, and MCP presentations run as bounded unprivileged
sensor listeners on private backend ports. They accept limited request sizes
and deadlines, return only synthetic data, and persist only source address,
classified intent, narrative stage, and decoy evidence. They do not invoke a
model, tool, repository, command, or external service.

## App lock

The optional app lock (2.3.0) is a privacy screen for the macOS app against
someone using the Mac while it is unlocked and unattended.

### Threat model

In scope: a person at the unlocked Mac who does not know the macOS login
password. They may open the app, read notifications or the menu bar, and use
`security` or Keychain Access to delete or add Keychain items and read item
attributes and certificates.

Out of scope: anyone with the login password or an administrator account (they
can use the login keychain, run code as the user, or replace the app), what
other paired Macs and alert channels receive, and data the operating system
captured while the app was unlocked. On a Mac that runs the sensor, local
enrollment re-pairs a reset app without a setup key, so there the lock is
tamper-evident rather than a barrier to a deliberate reset.

While locked, the window and menu bar render no sensor data, notifications
carry only a fixed notice, and the sensor connection continues. A locked app
that detects tampering, or cannot read the Keychain, does not connect at all.

### Authenticators

Touch ID uses the biometrics-only policy with no password fallback and is bound
to the biometry domain state captured at enrolment, so a fingerprint added later
does not unlock the app. Security keys speak CTAP2 over CTAPHID directly through
IOKit, USB HID only, with no AuthenticationServices or associated domain, no
NFC or Bluetooth transport, and no U2F fallback. The app is not sandboxed and
needs no added entitlement for this. Credentials are non-discoverable ES256
credentials for the fixed, never-resolved RP ID `squirrelops-home.local`, with
no extensions. Attestation is not verified: any authenticator that produces
valid ES256 assertions for the enrolled credential is accepted. A key with a
PIN always requires it, through PIN/UV auth protocol two where the key
supports it; a key with built-in user verification and no PIN uses that; a key
with neither unlocks on user presence alone, so possession of that key is
enough. Once a key enrolled with user verification, every unlock requires it.
Each unlock checks the RP ID hash, user presence, user verification where
required, the ES256 signature over freshly random client data, and that a
reported sign counter advanced; the new counter is stored before the app
unlocks, and a failed store fails the unlock.

Changing the lock (turning it on or off, adding or removing a method) requires
a confirmation by an enrolled method within the last 60 seconds, except adding
the first method. Unlocking is not a confirmation, and any lock trigger clears
one.

### Storage binding

The lock configuration is a Keychain item per pairing, signed with the pairing
identity's private key, the same key that authenticates the Mac to the sensor
over mutual TLS. The signature covers the pairing's credential identifier and
client certificate digest, so the record cannot be edited, forged, or moved
from another pairing without using that key, which another process cannot do
without the login keychain password.

Deletion is detected through the pairing record, which carries a seal by the
same key over the pairing fields, the CA and client certificate digests, and a
`lockEverEnabled` marker written before the first lock record. With the marker
set, a missing or unverifiable lock record is treated as tampering: the app
shows only Reset This Mac and does not connect. Deleting the pairing record
itself unpairs the app, which then holds no sensor data and must pair again.
Pairing records from earlier versions are sealed on first launch only if no
lock record exists and the record was written within an hour of the client
certificate's notBefore; an unsealed record written later is refused. That
rule relies on the Keychain modification date, which is the residual risk
recorded in the spec.

Both records are written by deleting and re-adding the Keychain item, never by
updating it, so an item planted in advance with an open access list cannot
collect copies of what the app writes. The seal also records the newest lock
record generation, and an older lock record is refused as a replay.

The Keychain pairing item holds the selected sensor and the other saved
pairings. Each entry retains its own identity and signed seal. The app verifies
the selected entry and its lock before switching, clears the previous session
and any recent identity confirmation, and evaluates the target lock again.
Only the selected pairing has an active connection. Sensor-assigned numeric
pairing IDs can repeat across sensors.

Reset This Mac deletes the selected lock record, pairing identity and pairing
entry. Other saved pairings keep their locks. Reset does not revoke the pairing
on the sensor.

## Secrets and executable integrity

### AI setup diagnostics

The paired-client-only `POST /config/ai/models` and `POST /config/ai/test` routes
use a snapshot of the sensor's saved AI configuration and credentials. They
accept no caller-supplied prompt, device data, or destination. Cloud provider
origins stay fixed; custom destinations must be explicitly configured. Redirects
and environment proxies are disabled, TLS verification stays enabled, and URLs
with embedded credentials, query strings, or fragments are rejected.

Discovery is bounded to five catalog pages, 1,000 models, and 2 MiB per response.
Generation tests use synthetic fixtures, two requests of at most 512 output
tokens each, and the production prompts/parsers. Each diagnostic has a
50-second overall deadline. One diagnostic can run at a time, with at most six
starts per minute per sensor. These limits apply only to the management API.
No decoy protocol is changed. Upstream error bodies and exception strings are
not returned to the app. Configuration changes during a request invalidate its
result; the UI separately rejects completions from an older settings revision.

### Stored secrets

The sensor never acts on the network it watches: it does not block, isolate, or
reconfigure anything. Response is delegated to the operator's own systems
through the documented `squirrelops.alert/1` event (see `ALERT_WEBHOOK.md`).
That event is signed with HMAC-SHA256 over a timestamp and the exact body when
a signing secret is configured, so a receiver can refuse unsigned or replayed
events before it blocks anything. The webhook URL and signing secret are stored
in the encrypted secret store and redacted from configuration responses. The
Home Assistant variant sends only to a LAN-resolved address, the same rule as
the device-enrichment calls. The Automation Webhook can post to any http or
https URL the operator enters, on or off the LAN, and by default the event
includes the source MAC. Plain http is accepted, so only the signature protects
such an event in transit.

TLS keys and configuration credentials are stored in the encrypted secret
store. Runtime YAML contains non-secret configuration only. Legacy plaintext
configuration credentials are migrated and scrubbed at startup. Alert methods
accept arbitrary fields; every string field not on the public allow-list
(`enabled`, `include_device_info`, `min_severity`, `relay_url`) is treated as a
credential by both the API boundary and the vault, so a new method's secret is
redacted on read and vaulted at rest without anyone adding its name to a list.
The YAML keeps a marker in place of each vaulted value so hydration knows which
fields to fetch.

The Mac app holds one configuration credential of its own: a copy of the Slack
webhook URL, in a Keychain generic-password item under the app's service name.
The sensor redacts the URL in every configuration response, so the copy is
written only when the operator enters the URL in Settings and is deleted when
the field is cleared. The app uses it for the single alert the sensor cannot
send, Sensor Disconnected, and posts through an ephemeral URLSession so neither
the URL nor the message is cached on disk. The app posts only to an https URL.
Its enabled flag and minimum severity are kept in app preferences; only the URL
is in Keychain. APNs relay credentials are never held by the app.

Python components resolve operating-system tools through an absolute path
allowlist, never the service `PATH`. An allow-listed path is accepted only if
the resolved binary is a root-owned, non-group/other-writable regular
executable, and every directory along both the literal and resolved paths is
root-owned and not group/other writable. Symlink chains are followed rather
than rejected, because the packaged Linux layout routes these tools through
`/etc/alternatives`; directory write permission, not link ownership, is what
governs whether a name can be swapped.

The allowlist is one list per platform, and each holds only the tools that
platform's own code runs. macOS lists `ifconfig`, `ipconfig`, `ndp`, `netstat`,
`route`, `scutil` and `sysctl`. Linux lists `busctl`, `ip`, `nmap` and the
`iptables` tools. The Linux root helper imports the same module, so a name on
the Linux list is a program root code there can resolve. A macOS tool is not
on it, and asking for one on Linux fails the same way as asking for a name on
no list. A platform that is neither resolves nothing.

A tool that is simply absent resolves to an absolute path so the caller fails
with `FileNotFoundError` and never falls back to `PATH`. A tool that is present
but fails the trust check raises `UntrustedExecutableError`, which is never
reported as an ordinary operational failure:

- Paths that execute as root (`iptables-restore`, `iptables-save`, `ip addr`,
  `nmap`) log at CRITICAL and re-raise. Refusing to run an untrusted binary as
  root is not a degraded mode.
- Best-effort probes (mDNS and decoy interface enumeration) still degrade to an
  empty result, because a bind-address lookup should not take the sensor down,
  but they log the refusal at ERROR rather than folding it into a DEBUG line.

Dynamic Python plugins are accepted only from a non-writable directory and
regular files owned by an explicitly trusted UID. Packaged operation does not
currently load third-party plugins.
