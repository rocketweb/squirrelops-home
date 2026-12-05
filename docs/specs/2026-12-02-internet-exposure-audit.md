# Spec: Internet exposure audit

Status: draft for review, 2026-12-02. Not scheduled. Control surface.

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
