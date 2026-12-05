# Spec: Internet exposure audit

Status: built for SquirrelOps Home 2.3.0 (schema V19, with the WAN service key in V24), 2026-12-05. Control surface. The draft
below is kept as written; [As built](#as-built) records what changed and the owner's decisions.

## Problem

Home devices open ports to the internet on their own. A camera, a game console, or a NAS asks the
router for a port mapping through UPnP, the router grants it, and nobody is told. The operator
believes the network is closed and it is not. The product knows every device on the LAN and never
asks the router what it is exposing.

## What exists today

Checked against `main` at c8896c0.

- `scanner/ssdp_scanner.py` sends an SSDP M-SEARCH (`ST: ssdp:all`), parses responses, and
  fetches each device description from its `LOCATION` URL, with `_is_safe_location_url` refusing
  non-local targets and a cap of 64 URLs. It reads friendly name, manufacturer, and model for
  device enrichment and stops there.
- On Linux the M-SEARCH goes through the sidecar (`ssdp_msearch`); on macOS the sensor sends it
  locally.
- Nothing reads a router's port mapping table. Nothing speaks NAT-PMP or PCP.
- `security/analyzer.py` already groups findings into one alert per issue through `issue_key`
  with an `affected_devices` list, and reactivates the alert when new devices appear.

## Goal

Show the operator every port the router says it forwards from the internet, name the device
behind each one, and alert when a new mapping appears.

Non-goals: removing or changing a mapping (the product never touches the router), confirming
exposure from outside the network (that needs an external service and breaks local-first), and
auditing manually configured port forwards on routers that do not report them over UPnP.

## Design

### Reading the table

1. From the SSDP results already collected, select devices whose description declares an
   `InternetGatewayDevice` (v1 or v2) and find its `WANIPConnection` or `WANPPPConnection`
   service control URL.
2. Accept the control URL only if its host is the gateway address from `lan_context` (and, once
   Router Guard exists, only if the gateway pin is intact). No redirects. Bounded response size.
   Parse with `defusedxml`, which the sensor already uses.
3. Call `GetGenericPortMappingEntry` with index 0 upward until the router returns the
   out-of-range fault, capped at 256 entries. This action only reads. No other action is ever
   sent: no `AddPortMapping`, no `DeletePortMapping`.
4. Each entry gives external port, protocol, internal client, internal port, description, enabled
   flag, and lease duration. Join the internal client to the device inventory by IP address.

The audit runs on the Squirrel Scouts interval rather than every scan cycle. It is a handful of
requests to one host.

### What cannot be enumerated

NAT-PMP and PCP let a device open a mapping without UPnP, and neither protocol lets a third
party list other clients' mappings. The audit can only detect that the gateway answers NAT-PMP
(one request to UDP 5351) and report that as a Low finding: "Your router lets devices open ports
without asking, and it does not report which ones." The user guide must say that a clean audit
on such a router is not proof of no exposure.

### Findings and alerts

One new type, `security.internet_exposure`, grouped the way port risks are.

| Finding | Severity | Grouping (`issue_key`) |
|---|---|---|
| New mapping to a remote shell, remote desktop, file, database, or camera stream port | High | `exposure:<proto>:<internal_port>` |
| New mapping to any other port | Medium | `exposure:<proto>:<internal_port>` |
| Mapping whose internal client is an unapproved or unknown device | High | same key, flagged in detail |
| Mapping whose internal client is the sensor host or one of its decoy addresses | High | `exposure:sensor` |
| Router accepts UPnP port mapping at all | Low | `exposure:upnp-enabled` |
| Router answers NAT-PMP or PCP | Low | `exposure:natpmp-enabled` |

The service classes are the ones the known-device drift spec adds to `port_risks.py`, so the two
features agree on what "risky" means.

**First run is a review, not a storm.** Mappings that exist when the feature first runs produce
one grouped alert, "N ports are open to the internet", listing each with its device. Only mappings
that appear afterwards alert individually. A mapping that disappears resolves its entry, and the
alert closes when the last entry is gone, using the existing cleared-insight handling.

Operator actions: **Expected** accepts a mapping (keyed on device, protocol, and internal port, so
a changed external port or a renewed lease does not re-alert), and the What To Do card explains
how to turn off UPnP on the router or remove the mapping in the device's own app.

### Data model

New table, next schema version:

```sql
CREATE TABLE port_mappings (
    id             INTEGER PRIMARY KEY,
    protocol       TEXT NOT NULL,
    external_port  INTEGER NOT NULL,
    internal_ip    TEXT NOT NULL,
    internal_port  INTEGER NOT NULL,
    device_id      INTEGER REFERENCES devices(id) ON DELETE SET NULL,
    description    TEXT,
    accepted_at    TEXT,
    accepted_by    TEXT,
    first_seen     TEXT NOT NULL,
    last_seen      TEXT NOT NULL,
    removed_at     TEXT
);
```

### Privacy

- The router's external IP address is the household's public address. The audit does not need
  it, so it does not call `GetExternalIPAddress`.
- The mapping description is text chosen by the device that asked for the mapping. Treat it as
  untrusted: bounded length, stored locally, shown in the app, and left out of Slack and webhook
  summaries.
- Outbound summaries name the service and the device count. Device names and addresses follow the
  existing per-method Include Device Identifiers rule. Issue #113 applies here too: no MAC or IP
  in the summary string when identifiers are off.

## Limits to state in the user guide

- The audit reports what the router says. It is not an outside scan, and a router behind
  carrier-grade NAT or a second router may forward a port that is still unreachable from the
  internet.
- Port forwards set by hand in the router's admin page appear only on routers that include them
  in the UPnP table. Many do not.
- Routers with UPnP turned off report nothing, which is the good outcome and is shown as such.

## Tests

Fail first, then pass.

- SOAP fixtures for IGD v1 and v2, the out-of-range fault, a malformed entry, and an oversized
  response. Fixtures use documentation addresses only.
- A control URL on any host other than the gateway is refused and no request is sent to it. A
  redirect response is not followed.
- First run with three mappings: one grouped alert. A fourth mapping later: one new alert.
- Accepted mapping with a changed external port raises nothing; a changed internal port does.
- A mapping to a decoy address raises `exposure:sensor`.
- The request log contains only `GetGenericPortMappingEntry`.
- Summary and Slack payload contain no description text and no identifiers when identifiers are
  off.

## Open questions

1. Should the audit also cover IGD v2's IPv6 firewall pinholes (`WANIPv6FirewallControl`)? It
   matters once Router Guard starts tracking IPv6 on the LAN.
2. On the Linux deployment, can the sensor container reach the gateway's control URL directly, as
   it does for `LOCATION` fetches, or does the request need to move to the sidecar?
3. Is "exposure to the sensor host or a decoy" ever intended, for example an operator who wants an
   internet-facing decoy? If so it needs an explicit setting, not an accepted alert.

## As built

What 2.3.0 ships, where it differs from the draft above.

### Changes from the draft

- **Schema V19.** `port_mappings` has three columns the draft did not: `alert_id` (the alert that
  reported the row; Clear History sets it to NULL, which keeps a reported mapping quiet),
  `missed_reads` (consecutive complete reads without the mapping), and `sensor_target` (a mapping
  to the sensor host or a decoy). Protocol and port columns carry CHECK constraints, and a unique
  index covers active rows by protocol, external port, internal address, and internal port. A
  second table, `exposure_audit_state`, is a single row: when the first complete read set up the
  review, the last run's outcome, and the router-wide Low findings with their alerts. Removed rows
  are purged after 90 days.
- **The first-run review has its own key.** The mappings present at the first complete read make
  one alert keyed `exposure:review`. Mappings that appear later group by
  `exposure:<proto>:<internal_port>`, and a mapping to the sensor or a decoy by `exposure:sensor`.
- **Removal takes two complete reads.** A mapping counts as removed only after it is missing from
  two consecutive complete reads, so a lease renewal does not close and reopen it. An incomplete
  read never removes anything.
- **Router-wide Low findings resolve after three misses.** `exposure:upnp-enabled` and
  `exposure:natpmp-enabled` each resolve after three consecutive audits without the finding.
- **NAT-PMP and PCP are detected with one PCP ANNOUNCE** to UDP 5351 on the gateway. ANNOUNCE
  creates nothing and its answer carries no external address. The probe never sends NAT-PMP
  opcode 0, whose answer is the household's public address.
- **Silence is not "UPnP off".** When no LAN host answers the SSDP search, the audit records
  `discovery_silent` and changes nothing it already knows. UPnP is reported off only when other
  hosts answer and the gateway does not. The search leaves from the verified LAN address, so a VPN
  that takes the default route does not carry it into the tunnel.
- **An unreadable description is not "UPnP off" either.** When the gateway offers a description
  the sensor cannot read (a LOCATION it will not fetch or past the eight-location cap, a failed
  or refused fetch, XML that does not parse), the audit records `description_unreadable` and
  changes no UPnP or mapping state; a NAT-PMP answer from the same run still counts.
  `GatewayDiscovery.descriptions_unread` carries the count, and `parse_igd_description` returns
  None for a document it could not parse, distinct from the complete, empty result of a readable
  one with no WAN service. When some descriptions yield WAN services and others could not be
  read, the merged table is marked incomplete: it can add mappings but never removes one.
- **Only a UPnP description can say "no UPnP".** A gateway that serves a well-formed maintenance
  or login page where its description should be used to look like a gateway with no WAN service,
  and three such audits resolved a real `exposure:upnp-enabled` finding. `parse_igd_description`
  now returns None unless the document is a well-formed UPnP device description: a `root`
  element in the `urn:schemas-upnp-org:device-1-0` namespace with a `device` child that names its
  `deviceType`. Its result (`IgdDescription`) is complete only when every WAN connection service
  the document declares is usable. A declared WAN connection service without a control URL, with
  one that does not resolve, of a version the reader does not know, or under a root device that
  is not an Internet Gateway Device makes the description unread; it used to be skipped as
  though absent. Usable services from such a document are still read, under the incomplete-table
  rule above. A document without the UPnP namespace whose root is still an Internet Gateway
  Device is read for its services but never complete.
- **Bounded in memory, not only on the wire.** The description and SOAP readers send
  `Accept-Encoding: identity`, refuse any answer with another `Content-Encoding` before a
  decoder runs, and read the raw body with the limit checked before each chunk is kept
  (`read_bounded_body`). The draft's "bounded response size" was measured on HTTPX's decoded
  stream, which inflates each wire chunk whole: a 48 KiB gzip answer allocated over 100 MiB before
  rejection. Decoding incrementally with a cap was the alternative; refusing compression is
  simpler and loses nothing, because UPnP devices answer in plain XML.
- **Expected never passes to another device.** The ledger finds an active row by protocol,
  external port, internal address, and internal port, because that is what the router keys on.
  When that row's device, or whether it is the sensor or a decoy, differs from what the address
  leads to now, the row ends (`removed_at`) and the forward is inserted as a new row, which
  inherits only an acceptance for its own device and alerts if it has none. A device not in
  inventory is keyed on its address; an acceptance given then does not pass to a device the
  inventory later identifies there, and a known device's acceptance never passes to its old
  address. An alert that resolves because its forward moved says "no longer reaches the same
  device" rather than "no longer open".
- **Every WAN service is its own table (schema V24).** The audit reads every WAN connection
  service the gateway declares. It used to merge their entries on protocol and external port
  alone, so when two internet connections used one external port for different internal
  destinations only the first survived: an accepted NAS forward on one connection hid a forward
  to the sensor on another, and no alert was raised. The audit now tags each entry with the
  identity of the service that listed it (`PortMappingEntry.wan_service`) and drops only exact
  repeats within one service. `port_mappings.wan_service` holds that identity and leads the unique
  index over active rows, so a row is found by service, protocol, external port, internal address,
  and internal port. A service's identity (`wan_service_identity`) is its family
  (`WANIPConnection` or `WANPPPConnection`, version dropped) and its control URL's path and query.
  The port is left out because many UPnP servers pick a new port at each start, and keying on it
  would make every forward look new after a router restart; the version is left out because v1
  and v2 of a service at one control URL serve one table. When two services would share an
  identity (one path on two ports or schemes), `distinct_identities` names each by its full
  control URL. The schema change is V24; V23 is held for a change built alongside this one, and
  the gap-filling migration runner applies it when it lands. Rows from before V24 have no service:
  the next read adopts each active one into the first service that lists the same router key,
  and a legacy row nobody lists is removed as usual. The adopted row keeps its acceptance only
  when the audit read the gateway's complete service list (`PortMappingTable.wan_services`) and
  the adopting service is the only one on it, and so the only one listing the key. Otherwise the
  acceptance may have been for another connection: the row is adopted without it, leaves the
  alert that reported it, and alerts again for the operator to confirm once.
- **Own schedule.** The draft ran the audit on the Squirrel Scouts interval, and the first build
  did, as a Scouts cycle hook. Turning Scouts off (the Lite profile, or `scouts.enabled: false`)
  then silently stopped it. The audit now has its own scheduler in the sensor lifecycle. It waits
  for the first completed scan, so Router Guard has seen the gateway, then 30 seconds, then runs
  every `exposure_audit.interval_minutes` (default 30, the Scouts default it used to follow).
- **Gateway pin wiring.** Every run needs both the helper-verified gateway and an intact Router
  Guard gateway pin for that address, or it records `gateway_unverified` and sends nothing. Intact
  means a gateway pin exists for that address (an unconfirmed first-use pin counts), no Router
  Guard gateway alert is open (a changed MAC, a moved gateway, or several MACs claiming it), and
  the latest gateway observation, if any, matches the pin. No pin is not intact. An unknown
  observation changes nothing, matching Router Guard's rule, and the open alert keeps the audit
  stopped across a restart.
- **Identifiers in outbound text.** Exposure titles and summaries name services and counts only,
  and exposure alert payloads carry no source address, MAC, or device id. Issue #113 was fixed in
  the dispatcher for every alert type: with Include Device Identifiers off, no title carries a MAC
  and no summary carries a MAC or IP address.

### Owner decisions

- **Expected is per WAN service.** Acceptance is keyed on WAN service, device (or address),
  protocol, and internal port. The same device, protocol, and internal port reached through a
  second WAN service is a second way in from the internet, so it is a new exposure: it alerts and
  needs its own Expected. A router that lists one forward on two services therefore shows it
  twice. An acceptance on a pre-V24 row that is already removed passes to no later mapping,
  because the sensor cannot tell which connection it covered.

- **Exposure to the sensor host or a decoy is never acceptable** (open question 3). There is no
  setting for an internet-facing decoy, and an `exposure:sensor` alert cannot be marked Expected.
- **IPv6 firewall pinholes are deferred** (open question 1). The audit reads only the IPv4 port
  mapping table.
- **Linux runs no audit** (open question 2) until a helper-verified gateway exists there. Without
  one the audit records `no_gateway` and sends nothing.

