# SquirrelOps management API v2

Start with a paired sensor. Use its pinned CA and the manager's client certificate for HTTPS and WSS, including over Tailscale. A different address still has to prove the same identity. Keep addresses, keys, event cursors and resource revisions separate for each sensor.

The [OpenAPI document](management-v2.openapi.json) describes paired HTTP operations. It excludes liveness, pairing and local enrollment. Some older operations still return open-ended objects. The [synthetic fixture](vectors/management.json) includes manager records, capabilities and a replay exchange. The sensor tests check its records against the API.

## Check support before showing controls

Read `GET /system/capabilities` over the authenticated connection. Both protocol versions are 2. Treat a missing or unknown feature version as unavailable. An unreachable sensor or a rejected certificate is a connection failure. Only a verified 404 on the capabilities route selects the older baseline.

| Sensor response | Client behavior |
| --- | --- |
| 2.4 baseline | Read existing status, devices and alerts. Explain which new controls need an upgrade. |
| `managers: 1` | Read `GET /pairing`. Quote the selected manager's revision in `If-Match` when revoking access. |
| `conditional_settings: 1` | Review and edit configuration, alert methods and resource profile with a separate revision for each view. |
| `conditional_device_edits: 1` | Read `/devices/{device_id}` before editing. Require an ETag to save a name or notes. |
| `tailscale: 1` | Check `/system/tailscale` for the current pairing. Enabling access requires the local network. |
| `phone_alerts: 1` | Require the advertised enrollment mode, `apns_relay` and exactly one matching environment flag. Debug requires `sandbox_push: 1`. Release requires `production_push: 1`. If both or neither are present, keep direct management available and decline enrollment. No Android dispatch. |

Treat numeric IDs and sequence numbers as signed 64-bit integers. Keep phone and enrollment IDs as opaque strings. Phone expiry, check and acceptance times in this development API are Unix seconds. Scan times are ISO 8601 strings. A missing `last_scan_at` means no completed scan is available in the retained event log.

## Save a reviewed change

1. Read the resource and keep the complete quoted `ETag`.
2. Send only the edited fields and copy that tag verbatim into `If-Match`. For a delivery test, use the tag from `/config/alert-methods`.
3. On HTTP 412, retain the draft and show the current values before asking the user to save again. A scan can change the device representation. Older managers can also write without a tag.

Phone preferences use a numeric `revision` in the PATCH body. Every phone mutation requires an `Idempotency-Key`. Use a fresh UUID for each user action. After an interrupted creation request, check pending enrollments before trying again. The invitation is returned once. Only the assigned approver can read the comparison and claim. Keep those values out of logs.

| HTTP response | Example or action |
| --- | --- |
| 403 | Check the active pairing and the operation's access requirements. |
| 404 | `{"detail":"Phone request unavailable"}` |
| 409 | `{"detail":"Review the current phone request"}` |
| 412 | `{"detail":"Reload the current device before editing"}` |
| 422 | Correct invalid fields before retrying. |
| 428 | Review the target pairing and send its revision. |
| 429 | Respect the delay in `Retry-After` when present. |
| 503 | Check sensor or relay availability. Keep local management available when the relay is offline. |

## Follow changes

Read `event_seq` from `/system/status` before fetching the collections. Open `/ws/events` over WSS, send `{"type":"auth"}`, wait for `auth_ok`, then request replay with that cursor. An example event follows.

```json
{"type":"event","seq":43,"event_type":"phone.updated","payload":{"id":"00000000000000000000000000000001","state":"active","revision":2}}
```

Refresh the relevant authorized list after `phone.updated`, `phone.removed` or `phone.enrollment.updated`. A provider acceptance does not establish that a banner appeared on the handset. On a resync close, fetch a fresh snapshot and replay from its cursor.

## Check schema changes

Run these commands from the repository root with the sensor dependencies installed. Generation uses an empty configuration and requires no live sensor.

```sh
sensor/.venv/bin/python wire/management.py --check
# After an intentional API change
sensor/.venv/bin/python wire/management.py
git diff -- wire/management-v2.openapi.json
```
