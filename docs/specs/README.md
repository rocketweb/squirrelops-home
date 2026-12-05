# Feature specs

Design specs for SquirrelOps Home features. Each one keeps its original
problem statement and design, and states at the top whether it was built and
for which release. Where a spec has an "As built" section, that section
describes what was built and overrides the design text above it. The
operator-facing behavior is in the [user guide](../USER_GUIDE.md), and trust
boundaries are in the [security model](../SECURITY_MODEL.md).

| Spec | Feature | Status |
|------|---------|--------|
| [Router Guard](2026-12-02-router-guard.md) | Pins the router, DHCP server, DNS resolvers, and IPv6 routers and alerts when one changes | Built for 2.3.0 (schema V17) |
| [Known-device drift](2026-12-02-known-device-drift.md) | Learns each approved device's services and alerts on a new one | Built for 2.3.0 (schema V18) |
| [Internet exposure audit](2026-12-02-internet-exposure-audit.md) | Reads the router's UPnP port forwards and names the device behind each | Built for 2.3.0 (schema V19, WAN service key V24) |
| [Durable alert outbox](2026-12-02-durable-alert-outbox.md) | Queues and retries alert delivery to Slack, the webhook, Home Assistant, and push | Built for 2.3.0 (schema V20) |
| [Tripwire self-test](2026-12-02-tripwire-self-test.md) | Proves on a schedule that each decoy still turns a connection into an alert | Built for 2.3.0 (schema V21) |
| [App lock](2026-12-05-app-lock.md) | Optional Touch ID or security key lock for the macOS app | Built for 2.3.0 (macOS app only) |

The name-poisoning tripwire, honey names, and the rebuilt dev server decoy were
also built for 2.3.0 and have no spec here. The user guide covers what an
operator needs to know about them.
