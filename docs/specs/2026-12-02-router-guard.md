# Spec: Router Guard

Status: draft for review, 2026-12-02. Not scheduled. Control surface.

## Problem

SquirrelOps Home catches a visitor who touches a decoy. It does not catch an attacker who never
touches one and instead impersonates the network's own infrastructure: the default gateway, the
DHCP server, the DNS resolver, or an IPv6 router on a LAN that never had one. Each of those puts
the attacker in the path of every device without opening a single connection to a decoy.

## What exists today

Checked against `main` at c8896c0.

- `scanner/loop.py` `_inventory_arp_results` quarantines an IP claimed by several MACs, or a MAC
  seen at several IPs, and `security/analyzer.py` `record_arp_conflicts` raises one grouped
  `security.arp_conflict` alert (High, issue key `arp:identity-conflict`). The gateway is treated
  like any other address.
- The macOS helper's `getLANContext` already returns `gateway_ip` (`privileged/xpc.py`
  `lan_context`), and `__main__.py` logs it at startup. Nothing stores the gateway's MAC.
- The ARP scan on macOS is a ping sweep followed by a read of the host's own ARP cache
  (`app/Sources/SquirrelOpsHelper/ARPScanner.swift`). The sensor therefore sees ARP as its own
  host sees it.
- Nothing reads the host's DHCP lease, resolver list, or IPv6 router list. Nothing in
  `sensor/src` listens for IPv6 router advertisements. The README states the product watches the
  selected IPv4 LAN.

## Goal

Raise a high-signal alert when the identity of the gateway, DHCP server, DNS resolvers, or IPv6
routers changes from what the operator has accepted, and make an intended change (a new router) a
one-click acknowledgement.

Non-goals: blocking, changing router settings, inspecting traffic contents, or detecting a
targeted ARP spoof aimed only at a third device (see Limits).

## Design

One new component, `NetworkIdentityMonitor` in `security/network_identity.py`, owns a small pin
store and four observers. Each observer returns the current observation; the monitor compares it
with the accepted pin and raises or resolves an alert.

| Pin | Observation source, macOS | Observation source, Linux | Alert type | Severity |
|---|---|---|---|---|
| Gateway IP to MAC | ARP results already collected each scan cycle, plus `gateway_ip` from `lan_context` | Same, from the sidecar's `arp_scan` | `security.router_impersonation` | Critical |
| DHCP server | Lease read: `ipconfig getpacket <interface>` (server identifier, router, DNS options) | Active probe in the sidecar, which already holds `CAP_NET_RAW` and ships scapy | `security.rogue_dhcp` | High |
| DNS resolvers | `scutil --dns`, resolvers for the LAN interface | Host resolver list read by the sidecar | `security.dns_changed` | High |
| IPv6 routers | `ndp -rn` joined with `ndp -an` for link-layer addresses | Router advertisements observed by the sidecar | `security.rogue_ipv6_router` | High |

Rules:

1. **Trust on first use, shown to the operator.** On the first cycle after upgrade the monitor
   pins what it sees and the app shows the pinned values in Settings ("Router: vendor, address,
   pinned on date"). The pin is not silently trusted forever: the first-run screen asks the
   operator to confirm the router vendor.
2. **Gateway contested or changed.** If the gateway IP answers from a MAC other than the pin, or
   the existing conflict detector reports the gateway IP claimed by several MACs, raise
   `security.router_impersonation` instead of folding it into the grouped ARP conflict alert. The
   alert names the pinned device and the new claimant, with the known device behind each address
   as the ARP conflict alert already does.
3. **Second DHCP server.** A lease or offer from a server identifier that is not pinned raises
   `security.rogue_dhcp`. On Linux the probe is one DHCPDISCOVER with the broadcast flag, sent with
   the sensor's own MAC, collecting offers for a bounded window. No DHCPREQUEST is ever sent, so no
   lease is taken. Probe at most once per hour, with jitter.
4. **Resolver change.** A resolver outside the pinned set raises `security.dns_changed`. An IPv6
   link-local resolver appearing on a LAN whose pin has no IPv6 resolver is called out in the
   title, because that is the signature of a DHCPv6 takeover.
5. **New IPv6 router.** A router not in the pinned set raises `security.rogue_ipv6_router`. If the
   pin says "no IPv6 router on this LAN", the title says so.
6. **Escalation.** A resolver change and a new IPv6 router or DHCP server from the same MAC within
   one incident window escalate the incident to Critical through the existing
   `max(current, new)` rule in `alerts/incidents.py`.
7. **Acknowledgement.** Each alert carries a "This was me" action. It calls
   `POST /network/pins/accept` with the pin kind and the observed value, records the accepting
   client certificate fingerprint, re-pins, and resolves the alert. Without it the alert stays
   open and re-notifies only on a material change, as `alert.updated` does today.

All macOS observations run in the sensor process through `trusted_executable` in
`subprocess_security.py`. **No new helper RPC is added.** The helper is single-threaded and
issue #93 already shows ARP scans starving port-forward calls; a DHCP offer window in the helper
would make that worse.

## Data model

New table, next schema version:

```sql
CREATE TABLE network_identity_pins (
    id            INTEGER PRIMARY KEY,
    kind          TEXT NOT NULL CHECK(kind IN ('gateway','dhcp_server','dns_resolver','ipv6_router')),
    value         TEXT NOT NULL,          -- canonical JSON for the kind
    accepted_by   TEXT,                   -- client cert fingerprint, NULL for first-use pins
    accepted_at   TEXT NOT NULL,
    superseded_at TEXT
);
CREATE INDEX idx_pins_kind_active ON network_identity_pins(kind) WHERE superseded_at IS NULL;
```

Superseded rows are kept as the audit trail of what the network looked like and who accepted each
change. Alerts reuse `home_alerts` with `issue_key` values `netid:gateway`, `netid:dhcp`,
`netid:dns`, `netid:ipv6-router`, so each kind has at most one open alert.

## Response contract

Four new `alert.type` values are additive under `squirrelops.alert/1`. `source.mac` is the
claimant. `docs/ALERT_WEBHOOK.md` must say plainly: do not auto-block on these types. If the
claimant is a legitimately replaced router, blocking its MAC takes the network down.

## Limits to state in the user guide

- The sensor sees ARP through its own host's cache. A spoof that poisons only one other victim and
  never broadcasts is not visible. Pin comparison across scans catches the common broadcast case.
- First-use pinning cannot detect an impersonation that was already in place at install.
- On macOS the DHCP check reads the sensor host's own lease, so it detects a rogue server only
  once that server wins a renewal for the sensor host. An active probe on macOS is deferred until
  it can run without the helper (see Open questions).
- Mesh systems and failover routers can legitimately move the gateway MAC. The acknowledgement
  flow handles this; the docs should say to expect one alert after replacing hardware.

## Tests

Each bug-shaped case is written to fail first, then pass.

- Gateway MAC change between two scan snapshots raises one Critical alert; the same change after
  `pins/accept` raises none.
- Gateway IP in an `ip_claimed_by_multiple_macs` conflict raises `router_impersonation` and is
  absent from the grouped ARP conflict alert's affected list.
- Parser fixtures for `ipconfig getpacket`, `scutil --dns`, `ndp -rn`, and `ndp -an`, using
  documentation addresses only (`192.0.2.0/24`, `2001:db8::/32`, MAC prefix `00:00:5e:00:53`).
- Unparseable or missing command output produces "unknown", never "changed". A failed observation
  must not raise an alert or clear one.
- Probe rate limit and jitter on Linux; no DHCPREQUEST is ever emitted.
- Migration from schema 13 on a populated database.

## Rollout

Phase 1: gateway pin, resolver pin, IPv6 router pin, macOS lease read, Linux DHCP probe, app
Settings card and acknowledgement. Phase 2: macOS active DHCP probe.

## Open questions

1. Can the unprivileged macOS sensor bind UDP 68 with `SO_REUSEPORT` alongside the system DHCP
   client on the supported macOS versions? If yes, the active probe needs no helper. Needs a spike.
2. Do `ipconfig getpacket`, `scutil --dns`, and `ndp` return full output under the sensor's
   service account and sandbox? Verify on a packaged install, not a dev shell.
3. In the Linux deployment, which process can see the host's resolver list and IPv6 neighbor
   table: the sensor container or only the sidecar?
4. Should `security.arp_conflict` on non-gateway addresses stay High now that the gateway case is
   split out?
