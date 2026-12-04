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

- `alert.new`: a new alert row was created.
- `alert.updated`: an open alert changed in a way a person would notice, which
  means its severity or title changed (for example a decoy connection becoming a
  port scan, or a campaign reaching write activity). Connection-count bumps alone
  do not produce an event. Re-notifications are rate limited to one per five
  minutes per alert; a change inside that window is held and sent when it ends.

### Delivery and retries

Each alert is queued for each method whose minimum severity it meets, and the
queue survives a sensor restart. Delivery is at least once, within limits:

- A failed send is retried. The method, not the event, backs off: 30 seconds,
  doubling to at most 15 minutes, so a dead endpoint is probed once per interval
  rather than once per queued alert. Alerts raised while the method is backing
  off wait in the queue and are sent when it recovers.
- One queued event per alert. If an alert changes while its event is waiting,
  the waiting event is sent once, carrying the alert's latest title, severity,
  and summary. An alert you were never told about arrives as `alert.new`, never
  as `alert.updated`.
- An event that cannot be delivered within **24 hours** is given up. Each method
  holds at most 500 waiting events; beyond that the oldest of the lowest
  severity are dropped first, and Critical events last. Either case, and a method
  failing for 30 minutes, raises a `system.delivery_failed` alert (Medium, one
  per method) in the app and through your other methods, never through the
  method it is about.
- A late event says so (see `delivery` below). `sent_at` and the signature
  timestamp are always the real send time, so a receiver that rejects old
  signatures keeps working.
- Turning a method off cancels its waiting events.
- Exactly-once is not promised: a crash between a successful send and recording
  it sends that event again on restart. Deduplicate on `alert.id` plus
  `alert.title` if that matters to your automation.

The method's state is shown in the app (a banner when a method has been failing
for more than ten minutes, and a Delivery card on each alert) and in
`GET /system/status` under `alert_delivery`.

## Event shape, `squirrelops.alert/1`

```json
{
  "schema": "squirrelops.alert/1",
  "event": "alert.updated",
  "sent_at": "2026-10-19T03:00:04Z",
  "sensor": {"id": "6b1f3c2e-...", "version": "2.2.1"},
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
  `device.new`, `device.verification_needed`, `device.mac_changed`,
  `security.arp_conflict`, `security.port_risk`, and
  `security.vendor_advisory`. Automate blocks only on the types you mean to.
- `source.mac` and `source.device_id` are present only when device identifiers
  are included. The Automation Webhook has an **Include Device Identifiers**
  toggle, on by default because the MAC address is what a controller blocks on;
  turn it off if the endpoint is outside your network. Home Assistant Events
  always includes them, since the event stays on your LAN.
- For a Studio Build Mac login the runtime could not attribute to a LAN peer,
  `source.ip` is the string `unknown` and `source.mac` is absent. Never pass it
  to a block action.
- `decoy` is `null` for alerts that did not come from a decoy. `campaign` is
  `null` unless the deep decoy supplied intent and stage. `stage_label` is
  `null` for a stage number this version does not name.
- `delivery` is present only when the event is late: it took more than one
  attempt or was sent a minute or more after it was queued (a retry, an outage,
  or an update held by the five-minute limit). `attempt` counts from 1 and
  `delayed_seconds` is the time since it was queued. Use it to refuse to block
  on a stale event, for example when `delayed_seconds` is over 600.
- `title` is bounded to 256 characters, `summary` to 512, `decoy.name` to 128.
- Nothing else rides along: no event sequence numbers, no read or action
  markers, no raw detail blobs, no credentials.

## HTTP request

```
POST <your endpoint>
Content-Type: application/json
User-Agent: squirrelops-home-sensor/2.2.1
X-SquirrelOps-Schema: squirrelops.alert/1
X-SquirrelOps-Event: alert.updated
X-SquirrelOps-Signature: t=1760000000,v1=<hex>
```

The body is the event as compact JSON with sorted keys. Any 2xx response is
success. Anything else is a delivery failure, and the event stays queued and is
retried as described under Delivery and retries. Treat the app or the sensor API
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
   with `stage 4` is worth an immediate isolation.
4. Call your controller with `source.mac` (UniFi, Omada, OPNsense and similar
   all block or isolate by MAC or by the client it maps to). Keep the block
   list in the controller, where you can see and undo it.
5. Keep the event. It is the record of what the decoy saw.

A device you have marked as a **trusted scanner** does not raise decoy-trip
alerts and therefore produces no event; credential trips still do.

## Secrets and privacy

The endpoint URL and signing secret are stored in the sensor's encrypted secret
store and redacted in every configuration response, like the Slack webhook URL.
What leaves your network is listed in the user guide's data table: for this
method, exactly the fields above, to the endpoint you configured.
