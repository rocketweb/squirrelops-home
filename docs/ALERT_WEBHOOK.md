# Alert webhook and Home Assistant events

SquirrelOps Home detects and reports. It never blocks a device, changes a
firewall rule, or touches your router. The response contract exists so that
something you run can: a router or controller API, a Home Assistant automation,
a SIEM, a script. The sensor posts one event per alert, in one documented
shape, optionally signed, and stops there.

Two delivery methods carry the contract:

- **Automation Webhook** (`alert_methods.webhook`): an HTTP POST of the event to
  an endpoint you choose.
- **Home Assistant Events** (`alert_methods.home_assistant`): the same event
  fired as a native Home Assistant event named `squirrelops_alert`, through the
  Home Assistant integration you have already configured for device enrichment.

Both are configured in the app under Settings > Alert Methods, each with its own
minimum severity. Both are off by default. The app sets each method's minimum
severity to High until you change it; a hand-edited configuration with no
`min_severity` delivers every alert.

## When an event is sent

- `alert.new`: a new alert row was created, or an alert that was dismissed or
  resolved became active again. Each such episode of an alert is announced
  with `alert.new` before any `alert.updated` for it.
- `alert.updated`: an open alert changed in a way a person would notice, which
  means its severity or title changed (for example a decoy connection becoming a
  port scan, or a campaign reaching write activity). Connection-count bumps alone
  do not produce an event. Re-notifications are rate limited to one per five
  minutes per alert; a change inside that window is held and sent when it ends.
- `alert.test`: a labelled test message, sent only when the operator runs the
  detection self-test (see Test messages below). It is never an alert.

### Delivery and retries

Each alert is queued for each method whose minimum severity it meets, and the
queue survives a sensor restart. Delivery is at least once, within limits:

- An alert and its event are stored together. If the sensor stops just after
  storing an alert, the alert is sent after the restart.
- A failed send is retried. The method, not the event, backs off: 30 seconds,
  doubling to at most 15 minutes however long the outage lasts, so a dead
  endpoint is probed once per interval rather than once per queued alert.
  Alerts raised while the method is backing off wait in the queue and are sent
  when it recovers.
- One queued event per alert. If an alert changes while its event is waiting,
  the waiting event is sent once, carrying the alert's latest title, severity,
  and summary. An alert you were never told about arrives as `alert.new`, never
  as `alert.updated`, including when its first event was dropped, expired, or
  could not be queued.
- A change during a send is not lost. A send counts only for the version of the
  alert it carried. If the alert changes while that request is in flight, the
  newer version follows as `alert.updated`, under the usual update rules: only
  if its title or severity differs from what was just sent, and not within five
  minutes of the previous update. If the send failed in a way that leaves it
  unknown whether your endpoint got it, the newer version is sent even if it
  matches what was sent before.
- An alert that could not be queued at all, for example during a brief database
  error, is kept and retried: on the next delivery pass, then backing off to at
  most 15 minutes, and at once after a sensor restart. Later events of the same
  alert wait behind it, so they still arrive in order. The sensor logs each such
  failure as an error.
- An event that cannot be delivered within **24 hours** of when it was raised is
  given up, whether it was waiting in the queue or could not be queued, and
  however many restarts came between. Each method
  holds at most 500 waiting events; beyond that the oldest of the lowest
  severity are dropped first, and Critical events last. Either case, and a method
  failing for 30 minutes, raises a `system.delivery_failed` alert (Medium, one
  per method) in the app and through your other methods, never through the
  method it is about. These alerts are not counted toward, or dropped for, the
  500-event limit. That alert resolves on its own: for a failing method, when
  the method delivers again; for events dropped or given up while the method
  was otherwise working (a full queue, or an event removed before it could be
  sent), once the method has delivered since and an hour has passed with no
  further drop. Until then it stays open in the app.
- A late event says so (see `delivery` below). `sent_at` and the signature
  timestamp are always the real send time, so a receiver that rejects old
  signatures keeps working.
- The Automation Webhook and Home Assistant Events always send each event on
  its own, because an automation needs each one. Only Slack, which is outside
  this contract, combines a burst of more than five due events into one digest
  message.
- Turning a method off cancels its waiting events, including the rest of a
  backlog that is being sent at that moment. The method's settings are read
  again immediately before every send, Slack digests included, so a changed URL,
  a raised minimum severity, or turning off **Include Device Identifiers**
  applies from the next send on. A waiting alert whose latest state is below a
  raised minimum severity is sent as the latest state the method still takes
  (an alert that was Critical and has since dropped to Low still reaches a
  method that now takes High and up, as the Critical alert it was); a waiting
  alert that was never at or above the new minimum is cancelled.
- Redirects are never followed (#114). A 3xx answer is a delivery failure,
  recorded as `RedirectRefusedError` and retried under the method's backoff;
  the event and its signature never go to the `Location` host, and the
  `Location` value is not logged. Configure the endpoint's final URL.
- Upgrading to 2.3.0 does not send alerts raised before the upgrade again. A
  delivery still waiting at the upgrade is carried over with the severities
  and age of the events the method took at its minimum severity in the
  configuration at upgrade, so it is sent unless it is more than a day old.
- Exactly-once is not promised: a crash between a successful send and recording
  it sends that event again on restart. Deduplicate on `alert.id` plus
  `alert.title` if that matters to your automation.
- Since 2.3.0 an `alert.id` is never reused, even after Clear History or the
  90-day retention purge, so an id your automation holds names one alert for
  good. Ids continue past the highest one you have seen.

The method's state is shown in the app (a banner when a method has been failing
for more than ten minutes, and a Delivery card on each alert) and in
`GET /system/status` under `alert_delivery`.

**Test messages.** When the operator clicks **Run self-test**, every enabled
method receives one event whose envelope `event` (and `X-SquirrelOps-Event`
header) is `alert.test`, with `alert.type` set to `system.tripwire_test`,
severity `low`, `alert.id` set to `null`, and a title that says it is a test. A
receiver keyed on `alert.new` never sees one. It carries no source address,
MAC, device, or decoy, so an automation that acts on those fields has nothing
to act on. Drop or log `alert.test` if your receiver should not page anyone
for it.

A test message is not part of the queue described above. It is sent once, at
the moment of the run, straight to the method, and never retried, digested, or
labelled with `delivery`. Whether the endpoint accepted it is the self-test's
answer for that method. A refusal changes nothing about queued alerts; an
acceptance ends the method's backoff, since the endpoint is evidently back. The
daily self-test sends no test message and reads each method's queue state
instead.

A failing detection self-test raises an ordinary `system.tripwire_failed` alert
(severity `high`) through the same path.

## Event shape, `squirrelops.alert/1`

```json
{
  "schema": "squirrelops.alert/1",
  "event": "alert.updated",
  "sent_at": "2026-10-19T03:00:04Z",
  "sensor": {"id": "6b1f3c2e-...", "version": "2.3.0"},
  "alert": {
    "id": 42,
    "type": "decoy.trip",
    "severity": "critical",
    "title": "Write activity on Studio Build Mac from 192.0.2.77",
    "summary": "ransomware intent, write activity stage, 9 connections",
    "created_at": "2026-10-19T03:00:00.000000Z"
  },
  "source": {"ip": "192.0.2.77", "mac": "00:00:5E:00:53:77", "device_id": 12},
  "decoy": {"id": 7, "name": "Studio Build Mac", "port": 445, "protocol": "tcp"},
  "campaign": {"intent": "ransomware", "stage": 4, "stage_label": "write activity"},
  "delivery": {"attempt": 3, "delayed_seconds": 1840}
}
```

Field notes:

- `schema` changes only when a field is removed or its meaning changes. New
  optional fields may appear under the same schema; ignore keys you do not know.
- `alert.severity` is one of `low`, `medium`, `high`, `critical`.
- `alert.type` values include `decoy.trip`, `decoy.credential_trip`,
  `decoy.bait_followed`, `device.new`, `device.verification_needed`,
  `device.mac_changed`, `device.service_opened`, `security.arp_conflict`,
  `security.name_poisoning`, `security.port_risk`, `security.internet_exposure`,
  `security.vendor_advisory`, and the four Router Guard types
  `security.router_impersonation`, `security.rogue_dhcp`,
  `security.dns_changed`, and `security.rogue_ipv6_router`, and the sensor's
  own `system.delivery_failed` and `system.tripwire_failed`. Automate blocks
  only on the types you mean to; the `system.*` types are never about a
  device.
- `security.name_poisoning` is Critical and names a device that answered name
  lookups no device on the network owns, which is how credential-capture tools
  intercept other devices' connections. It is raised only when the operator has
  turned on **Detect name poisoning** in Settings. Isolating `source.mac`
  automatically on this type is a reasonable policy: a device that does this is
  either compromised or running an attack tool, and devices marked as trusted
  scanners still raise it. Later confirmations from the same device update the
  open alert rather than open a new one.
- `decoy.bait_followed` is High and names a device that looked up a host name
  found only in a decoy's bait. Its summary names the planted file and the
  decoy, never the name itself. Later lookups from the same device for the same
  bait update the open alert.
- **Do not auto-block on the Router Guard types.** They report that the
  identity of the gateway, DHCP server, DNS resolvers, or an IPv6 router
  changed. When you replace or reset your router, the new hardware is the
  claimant, and blocking its MAC address takes the whole network down. Route
  these types to a person, not to a block action. For these types `source.ip`
  and `source.mac` describe a claimant, which may be your own new router.
- `device.service_opened` means an approved device started offering a service
  it did not offer while the sensor learned it. `source` is that device. Its
  `summary` names the services and ports and never carries a MAC or IP address.
  Medium (a web admin page or another scanned port) is not a reason to block:
  firmware updates do this. High (remote shell, remote desktop, file, or
  database service) is worth isolating while you check. It is sent as
  `alert.updated` when another service appears on the same device.
- `security.internet_exposure` means the router reports forwarding a port from
  the internet to a device on the LAN, or (Low) that the router lets devices
  open ports through UPnP, NAT-PMP, or PCP. It is grouped by service and
  `source` is always empty: one alert can cover several devices. Its `summary`
  names the service, port, and device count only, never a device name, address,
  or the text the device gave the router. High includes any forward that
  reaches the sensor or one of its decoys. Block on the router, not on a device.
- `source.mac` and `source.device_id` are present only when device identifiers
  are included. The Automation Webhook has an **Include Device Identifiers**
  toggle, on by default because the MAC address is what a controller blocks on;
  turn it off if the endpoint is outside your network. Home Assistant Events
  includes them and the app offers no toggle for it, since the event stays on
  your LAN. With identifiers
  off, the free text follows the same rule: `title` carries no MAC address, and
  `summary` carries neither a MAC nor an IP address. Each one is replaced by
  `[hidden]`, so an `alert.updated` can carry the same `title` as the event
  before it when only a MAC address changed, as when another device takes over
  the gateway's address. Never parse an address out of `title` or `summary`; use
  `source`. `source.ip` is unchanged.
- For a Studio Build Mac login the runtime could not attribute to a LAN peer,
  `source.ip` is the string `unknown` and `source.mac` is absent. Never pass it
  to a block action.
- `decoy` is `null` for alerts that did not come from a decoy. `campaign` is
  `null` unless the deep decoy supplied intent and stage. `stage_label` is
  `null` for a stage number this version does not name.
- `delivery` is present only when the event is late: it took more than one
  attempt or was sent a minute or more after it was raised (a retry, an outage,
  or an update held by the five-minute limit). `attempt` counts from 1 and
  `delayed_seconds` is the time from when the oldest change it carries was
  raised to when the send started, across sensor restarts. Use it to refuse to block
  on a stale event, for example when `delayed_seconds` is over 600.
- `title` is bounded to 256 characters, `summary` to 512, `decoy.name` to 128.
- Nothing else rides along: no event sequence numbers, no read or action
  markers, no raw detail blobs, no credentials.

## HTTP request

```
POST <your endpoint>
Content-Type: application/json
User-Agent: squirrelops-home-sensor/2.3.0
X-SquirrelOps-Schema: squirrelops.alert/1
X-SquirrelOps-Event: alert.updated
X-SquirrelOps-Signature: t=1760000000,v1=<hex>
```

The body is the event as compact JSON with sorted keys. Any 2xx response is
success. Anything else is a delivery failure, a redirect included (the sensor
does not follow it), and the event stays queued and is retried as described
under Delivery and retries. Treat the app or the sensor API
as the record of truth, not the endpoint.
`http://` and `https://` endpoints are both accepted; a LAN endpoint over
`http://` is fine when combined with a signing secret.

## Verifying the signature

Set a **Signing Secret** in the app and the sensor adds
`X-SquirrelOps-Signature`. The value is `t=<unix seconds>,v1=<hex>` where

```
v1 = HMAC-SHA256(secret, "<t>." + raw_request_body)
```

Verify against the exact bytes you received, compare in constant time, and
reject events whose `t` is older than you are willing to accept (five minutes is
a reasonable window). Python:

```python
import hashlib, hmac, time

def verify(headers, body: bytes, secret: str, max_age: int = 300) -> bool:
    parts = dict(p.split("=", 1) for p in headers["X-SquirrelOps-Signature"].split(","))
    if abs(time.time() - int(parts["t"])) > max_age:
        return False
    expected = hmac.new(secret.encode(), f"{parts['t']}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(parts["v1"], expected)
```

Without a signing secret the header is absent and anyone who can reach your
endpoint can post an event shaped like this one. Do not let an unsigned event
trigger a block.

## Home Assistant

With the Home Assistant integration enabled (URL and long-lived token) and
**Home Assistant Events** turned on, each alert fires an event of type
`squirrelops_alert` whose data is exactly the object above. The sensor only
sends to the configured Home Assistant URL after resolving it to a LAN address,
the same rule the device-enrichment calls follow.

```yaml
automation:
  - alias: Isolate a device that reached write activity on a decoy
    trigger:
      - platform: event
        event_type: squirrelops_alert
    condition:
      - condition: template
        value_template: >
          {{ trigger.event.data.alert.severity == 'critical'
             and trigger.event.data.alert.type == 'decoy.trip'
             and trigger.event.data.source.mac is defined }}
    action:
      - service: notify.mobile_app_your_phone
        data:
          title: "Decoy write activity"
          message: >
            {{ trigger.event.data.alert.title }}
            ({{ trigger.event.data.source.mac }})
      # Add your controller's block service here. The sensor does not block.
```

## Acting on it

The sensor is the witness, not the enforcer. A typical response chain:

1. Receive the event (webhook endpoint, Home Assistant, n8n, a small script).
2. Verify the signature and the age.
3. Decide on `alert.type`, `alert.severity`, and `campaign.stage`. A single
   `decoy.trip` at stage 0 from an unknown device is worth a look; `critical`
   with `stage 4` is worth an immediate isolation. For
   `device.service_opened`, key an isolation on `high` only.
   The Router Guard types are the exception: notify a person, never block.
4. Call your controller with `source.mac` (UniFi, Omada, OPNsense and similar
   all block or isolate by MAC or by the client it maps to). Keep the block
   list in the controller, where you can see and undo it.
5. Keep the event. It is the record of what the decoy saw.

A device you have marked as a **trusted scanner** does not raise decoy-trip
alerts and therefore produces no event; credential trips still do. Devices are
told apart by hardware address, not IP address: a device that takes over a
trusted scanner's address still raises alerts, and a `decoy.trip` alert is
updated only by later trips from the same device, so its `source.mac` names
the device that tripped it.

## Secrets and privacy

The endpoint URL and signing secret are stored in the sensor's encrypted secret
store and redacted in every configuration response, like the Slack webhook URL.
What leaves your network is listed in the user guide's data table: for this
method, exactly the fields above, to the endpoint you configured.
