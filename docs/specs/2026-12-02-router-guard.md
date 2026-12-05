# Spec: Router Guard

Status: built for 2.3.0 (schema V17). Drafted 2026-12-02; updated 2026-12-05 to describe what was
built. Control surface.

## Problem

SquirrelOps Home catches a visitor who touches a decoy. It does not catch an attacker who never
touches one and instead impersonates the network's own infrastructure: the default gateway, the
DHCP server, the DNS resolver, or an IPv6 router on a LAN that never had one. Each of those puts
the attacker in the path of every device without opening a single connection to a decoy.

## What existed before

Checked against `main` at c8896c0, when this spec was drafted.

- `scanner/loop.py` `_inventory_arp_results` quarantines an IP claimed by several MACs, or a MAC
  seen at several IPs, and `security/analyzer.py` `record_arp_conflicts` raises one grouped
  `security.arp_conflict` alert (High, issue key `arp:identity-conflict`). The gateway was treated
  like any other address.
- The macOS helper's `getLANContext` already returns `gateway_ip` (`privileged/xpc.py`
  `lan_context`), and `__main__.py` logs it at startup. Nothing stored the gateway's MAC.
- The ARP scan on macOS is a ping sweep followed by a read of the host's own ARP cache
  (`app/Sources/SquirrelOpsHelper/ARPScanner.swift`). The sensor therefore sees ARP as its own
  host sees it.
- Nothing read the host's DHCP lease, resolver list, or IPv6 router list. Nothing in
  `sensor/src` listened for IPv6 router advertisements.

## Goal

Raise a high-signal alert when the identity of the gateway, DHCP server, DNS resolvers, or IPv6
routers changes from what the operator has accepted, and make an intended change (a new router) a
one-click acknowledgement.

Non-goals: blocking, changing router settings, inspecting traffic contents, or detecting a
targeted ARP spoof aimed only at a third device (see Limits).

## Design as built

One component, `NetworkIdentityMonitor` in `security/network_identity.py`, owns the pin store and
compares one observation per kind each scan cycle with the accepted pin. The scan loop calls
`observe_cycle` with the cycle's ARP inventory and conflicts; the monitor returns the conflicts
that do not involve the gateway, and only those reach the grouped ARP conflict alert.

| Pin | Observation source, macOS | Observation source, Linux | Alert type | Severity |
|---|---|---|---|---|
| Gateway IP to MAC | ARP results already collected each scan cycle, with the live gateway from `route -n get -ifscope <interface> default` (falling back to `gateway_ip` from `lan_context`) | Same ARP inventory, from the network helper's `arp_scan`, with the gateway from `ip -4 route show default dev <interface>` in the helper | `security.router_impersonation` | Critical |
| DHCP server | Lease read: `ipconfig getpacket <interface>` (server identifier) | Passive listener in the network helper: DHCP OFFER, ACK and NAK answers that reach the host. No DHCP traffic is sent | `security.rogue_dhcp` | High |
| DNS resolvers | `scutil --dns`, scoped resolvers for the LAN interface | The network helper's own `/etc/resolv.conf` | `security.dns_changed` | High |
| IPv6 routers | `ndp -rn` joined with `ndp -an` for link-layer addresses | Router Advertisements seen by the network helper's passive listener, after one Router Solicitation when the listener first starts | `security.rogue_ipv6_router` | High |

Rules, as built:

1. **Trust on first use, shown to the operator.** The first known observation of a kind is pinned
   with `accepted_by` NULL, and Settings shows it as not yet confirmed with a Confirm button. While
   any active pin is unconfirmed, the app's dashboard shows a "Check what Router Guard pinned"
   prompt that lists each unconfirmed value and opens the Router Guard section of Settings. The
   prompt reads `GET /network/pins` and disappears once every pin is confirmed in Settings or
   accepted from an alert. An observation whose list may still be incomplete
   (`absence_reliable` false: the Linux IPv6 router list before the helper has listened for
   1800 seconds) establishes no first-use pin, so a router that missed the solicitation does not
   later raise "IPv6 router appeared on a network that had none".
2. **Gateway contested or changed.** If the gateway IP answers from a MAC other than the pin, the
   gateway moves to another address, or the conflict detector reports a conflict that involves the
   gateway IP (several MACs claiming it, or one MAC answering at the gateway IP and its own
   address), the monitor raises `security.router_impersonation` and removes that conflict from the
   grouped ARP conflict alert. The alert names the pinned device and each claimant, with the known
   device behind each address. Two MACs claiming the gateway on first use raise the alert with
   nothing pinned.
3. **Second DHCP server.** A server identifier that is not pinned raises `security.rogue_dhcp`. On
   Linux the helper never sends DHCPDISCOVER or any other DHCP message: a timer-driven probe would
   repeat on a rhythm no ordinary host has and anyone on the segment could see it. It records
   server answers that reach the host, keeps each server for 24 hours after it was last seen, and
   reports "no server seen" as unknown, never as "no DHCP server".
4. **Resolver change.** A resolver outside the pinned set raises `security.dns_changed`. A subset of
   the pinned set is not a change. An IPv6 link-local resolver appearing on a LAN whose pin has no
   IPv6 resolver is called out in the title, because that is the signature of a DHCPv6 takeover.
5. **New IPv6 router.** A router not in the pinned set, or a pinned router address answering from a
   different link-layer address, raises `security.rogue_ipv6_router`. If the pin says "no IPv6
   router on this LAN", the title says so.
6. **Escalation.** A resolver change and a new DHCP server or IPv6 router whose claimants share a
   MAC within 15 minutes raise the later alert as Critical and record the partner alert. The
   startup wiring hands the alert pipeline's `IncidentGrouper` to the monitor, so a new Router
   Guard alert joins the same incident and the incident escalates through the existing
   `max(current, new)` rule in `alerts/incidents.py`.
7. **Acknowledgement.** Each alert carries a "This was me" action. It calls
   `POST /network/pins/accept` with the pin kind and the observed value, records the accepting
   client certificate fingerprint, re-pins, and resolves the alert. The sensor accepts only the
   value it currently observes or the active pin itself (confirming a first-use pin), and answers
   409 for anything else. An observation is current until an unknown observation of the same
   kind supersedes it or no scan has reported the kind for two scan intervals plus ten minutes;
   with none current, the 409 says the sensor cannot see the identity, and confirming the pin
   resolves nothing. It refuses a contested gateway (several MACs at once) with 422, and the
   alert marks itself not acceptable, because only one claimant can be the router. Confirming the
   old pin while an alert is open leaves the alert open. Without an acceptance the alert stays open
   and re-notifies only when its title or severity changes.
8. **Automatic resolution.** When a known observation matches the pin again, any open alert for
   the kind resolves with the note "Automatically resolved: the network matches the accepted
   identity again" and a "Resolved:" title. An empty observation whose absence is not reliable
   never resolves. A failed or unparseable observation is unknown and neither raises nor clears.

All macOS observations run in the sensor process through `trusted_executable` in
`subprocess_security.py`; `route`, `ipconfig` and `ndp` were added to its allowlist. **No new
helper RPC is added on macOS.** The helper is single-threaded and issue #93 already shows ARP scans
starving port-forward calls. On Linux the network helper serves one new method,
`observe_network_identity`, reported as an optional capability so an older helper leaves every
host observation unknown.

## Data model

Schema version 17, `_apply_v17` in `db/migrations.py`:

```sql
CREATE TABLE network_identity_pins (
    id            INTEGER PRIMARY KEY,
    kind          TEXT NOT NULL CHECK(kind IN ('gateway','dhcp_server','dns_resolver','ipv6_router')),
    value         TEXT NOT NULL,          -- canonical JSON for the kind
    accepted_by   TEXT,                   -- client cert fingerprint, NULL for first-use pins
    accepted_at   TEXT NOT NULL,
    superseded_at TEXT
);
CREATE UNIQUE INDEX idx_pins_kind_active ON network_identity_pins(kind) WHERE superseded_at IS NULL;
```

The active-pin index is unique, not only an index: two active pins for one kind would make the
comparison ambiguous. A stored pin that no longer validates raises instead of reading as "no pin",
which would silently re-pin whatever is on the network now.

Router Guard merged after later schema versions had been numbered (the integration branch reaches
V21), so a database can record a higher version before V17. `apply_migrations` applies every
migration from V14 on whose own version is not recorded, even when a higher version is, in
ascending order (`_GAP_FILL_FROM_VERSION`). V17 therefore runs on a database that already has V18
to V21, and is written with `IF NOT EXISTS` so it does not depend on their absence. Versions below
14 keep the original "above the highest recorded" rule.

Superseded rows are kept as the audit trail of what the network looked like and who accepted each
change. Alerts reuse `home_alerts` with `issue_key` values `netid:gateway`, `netid:dhcp`,
`netid:dns`, `netid:ipv6-router`, so each kind has at most one open alert.

## Response contract

Four `alert.type` values are additive under `squirrelops.alert/1`. `source.mac` is the claimant.
`docs/ALERT_WEBHOOK.md` says plainly: do not auto-block on these types. If the claimant is a
legitimately replaced router, blocking its MAC takes the network down.

## Limits stated in the user guide

- On macOS the sensor sees ARP through its own host's cache. A spoof that poisons only one other
  victim and never broadcasts is not visible. Pin comparison across scans catches the common
  broadcast case.
- On Linux the helper's ARP sweep (`srp` with `multi=True`, one request per LAN address, three
  second window) keeps every distinct reply that reaches the sensor host, so a claimant answering
  alongside the router in the same window is a contested gateway. A claimant that stays quiet
  during the sweep is not seen in that scan; a spoof aimed only at another device is not visible.
- First-use pinning cannot detect an impersonation that was already in place at install. The
  dashboard prompt asks the operator to check.
- On macOS the DHCP check reads the sensor host's own lease, so it detects a rogue server only
  once that server wins a renewal for the sensor host.
- On Linux the DHCP check sees only server answers that reach the sensor host. After the helper
  starts while the host holds a lease, the check is unknown until the next renewal, and with a
  lease longer than two days it is unknown between renewals.
- On Linux an IPv6 router that stops announcing does not resolve an alert until the helper has
  listened for 1800 seconds, and the first IPv6 router pin waits for the same window.
- On Linux the helper reads its own container's resolver list, a copy written when its container
  starts, which may not follow a later host DNS change. A list of loopback stubs only leaves DNS
  unknown.
- Mesh systems and failover routers can legitimately move the gateway MAC. The acknowledgement
  flow handles this; the docs say to expect one alert after replacing hardware.

## Tests

Each bug-shaped case was written to fail first, then pass.

- Gateway MAC change between two scan snapshots raises one Critical alert; the same change after
  `pins/accept` raises none.
- Gateway IP in an identity conflict raises `router_impersonation` and is absent from the grouped
  ARP conflict alert's affected list.
- Parser fixtures for `ipconfig getpacket`, `scutil --dns`, `ndp -rn`, `ndp -an`, `route -n get`
  and `resolv.conf`, using documentation addresses only (`192.0.2.0/24`, `2001:db8::/32`, MAC
  prefix `00:00:5e:00:53`).
- Unparseable or missing command output produces "unknown", never "changed". A failed observation
  neither raises nor clears an alert.
- The Linux helper sends no DHCP traffic and one Router Solicitation per helper run.
- An incomplete Linux IPv6 router window establishes no first-use pin, and a complete one does.
- Startup hands Router Guard the same incident grouper as the alert pipeline.
- The dashboard prompt is shown while any pin is unconfirmed and hidden when every pin is
  confirmed, when nothing is pinned, and for pin kinds the app does not know.
- V17 runs on a database that already records a higher version.

## Rollout

Phase 1, built for 2.3.0: gateway pin, resolver pin, IPv6 router pin, macOS lease read, Linux
passive DHCP and Router Advertisement listener, app Settings card, dashboard first-run prompt, and
acknowledgement. Phase 2: macOS active DHCP probe.

## Owner decisions, 2026-12-05

- Linux passive DHCP coverage, and the gap after a helper restart while the host holds a lease, are
  accepted as documented while Linux release installation stays paused.
- `security.arp_conflict` on non-gateway addresses stays High.
- The macOS active DHCP probe, including the UDP 68 spike, stays in phase 2.

## Open questions

1. Can the unprivileged macOS sensor bind UDP 68 with `SO_REUSEPORT` alongside the system DHCP
   client on the supported macOS versions? **Deferred** to phase 2 with the macOS active DHCP
   probe (owner decision, 2026-12-05).
2. Do `ipconfig getpacket`, `scutil --dns`, and `ndp` return full output under the sensor's
   service account and sandbox? **Deferred** to release verification on a packaged install; it
   has not been checked outside a dev shell. A command that fails or prints nothing usable is
   treated as unknown, so the failure mode is a silent kind, not a false alert.
3. In the Linux deployment, which process can see the host's resolver list and IPv6 router
   information? **Answered:** only the network helper, which runs with host networking and
   `CAP_NET_RAW`. It reads its own container's `/etc/resolv.conf` and learns IPv6 routers by
   listening for Router Advertisements, not from the host's neighbor table. The sensor container
   asks it through `observe_network_identity`.
4. Should `security.arp_conflict` on non-gateway addresses stay High now that the gateway case is
   split out? **Answered:** yes, it stays High (owner decision, 2026-12-05).
