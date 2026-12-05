"""Include Device Identifiers off means no MAC reaches the method, summary included (#113).

Device alert summaries carried ``MAC <address>`` (New Device, Device Needs
Verification) and ``MAC <old> to <new>`` (MAC Address Changed), and the Slack
and push formatters sent the summary as is. Router Guard, ARP conflict,
name-poisoning, and bait-followed summaries can carry addresses too.

The rule, for every outbound channel whose Include Device Identifiers is off
(push has no toggle and is always off):

* no MAC address appears anywhere in what is sent, title included;
* the summary carries no IP address either.

With the toggle on, nothing is removed. Every address here is a
documentation value.
"""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

import pytest

from squirrelops_home_sensor.alerts import bait_followed, name_poisoning
from squirrelops_home_sensor.alerts.device_handler import DeviceAlertHandler
from squirrelops_home_sensor.alerts.dispatcher import (
    create_apns_handler,
    create_home_assistant_event_handler,
    format_response_event,
    format_slack_digest,
    format_slack_payload,
)
from squirrelops_home_sensor.security.analyzer import _arp_conflict_summary
from squirrelops_home_sensor.security.network_identity import (
    DNS_RESOLVER,
    GATEWAY,
    Claimant,
    NetworkIdentityMonitor,
    Observation,
    dns_value,
    gateway_value,
)
from tests.fake_event_transactions import TransactionalFake

DEVICE_IP = "192.0.2.30"
OLD_MAC = "00:00:5e:00:53:30"
NEW_MAC = "00:00:5e:00:53:31"
ROUTER_IP = "192.0.2.1"
ROUTER_MAC = "00:00:5e:00:53:01"
IMPOSTOR_MAC = "00:00:5e:00:53:66"
ROGUE_RESOLVER = "198.51.100.53"
RESOLVER_V6 = "2001:db8::53"

# Any MAC, padded or not, colon or dash separated, any case.
_MAC = re.compile(r"(?<![0-9a-f])(?:[0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2}(?![0-9a-f])", re.I)
_ADDRESSES = (DEVICE_IP, ROUTER_IP, ROGUE_RESOLVER, RESOLVER_V6, "192.0.2.77", "192.0.2.78")


class FakeEventBus(TransactionalFake):
    def __init__(self) -> None:
        self.published: list[tuple[str, dict[str, Any]]] = []
        self._subscribers: dict[str, list[Any]] = {}
        self._seq = 0

    async def publish(self, event_type, payload, source_id=None) -> int:
        self._seq += 1
        self.published.append((event_type, payload))
        return self._seq

    def subscribe(self, event_types, callback) -> None:
        for event_type in event_types:
            self._subscribers.setdefault(event_type, []).append(callback)

    async def deliver(self, event_type: str, payload: dict[str, Any]) -> None:
        self._seq += 1
        for callback in self._subscribers.get(event_type, []):
            await callback({"seq": self._seq, "event_type": event_type, "payload": payload})

    def alerts(self) -> list[dict[str, Any]]:
        return [p for t, p in self.published if t in ("alert.new", "alert.updated")]


# -- Producers -----------------------------------------------------------------


async def _device_alerts(db) -> list[dict[str, Any]]:
    """New Device, Device Needs Verification, and MAC Address Changed payloads."""
    bus = FakeEventBus()
    DeviceAlertHandler(db=db, event_bus=bus).subscribe_to(bus)
    seen = "2026-12-01T08:00:00.000000Z"
    for device_id, hostname in ((7, None), (8, "camera-1")):
        await db.execute(
            "INSERT INTO devices (id, ip_address, mac_address, hostname, vendor, device_type, "
            "first_seen, last_seen) VALUES (?, ?, ?, ?, 'ExampleCam', 'camera', ?, ?)",
            (device_id, DEVICE_IP, OLD_MAC, hostname, seen, seen),
        )
    await db.commit()
    device = {
        "id": 7, "ip_address": DEVICE_IP, "mac_address": OLD_MAC, "hostname": None,
        "vendor": "ExampleCam", "device_type": "camera", "trust_status": "unknown",
    }
    await bus.deliver("device.new", device)
    await bus.deliver("device.verification_needed", device)
    for new_mac in (NEW_MAC, OLD_MAC):
        await bus.deliver(
            "device.mac_changed",
            {"device_id": 8, "old_mac": OLD_MAC if new_mac == NEW_MAC else NEW_MAC,
             "new_mac": new_mac, "confidence": 0.8},
        )
    alerts = bus.alerts()
    assert {a["alert_type"] for a in alerts} == {
        "device.new", "device.verification_needed", "device.mac_changed"
    }
    return alerts


async def _router_guard_alerts(db, event_bus) -> list[dict[str, Any]]:
    published: list[dict[str, Any]] = []

    async def record(event: dict) -> None:
        published.append(event["payload"])

    event_bus.subscribe(["alert.new", "alert.updated"], record)
    monitor = NetworkIdentityMonitor(db, event_bus)
    await monitor.evaluate(Observation(kind=GATEWAY, value=gateway_value(ROUTER_IP, ROUTER_MAC)))
    await monitor.evaluate(
        Observation(
            kind=GATEWAY,
            value=gateway_value(ROUTER_IP, IMPOSTOR_MAC),
            claimants=(Claimant(ip=ROUTER_IP, mac=IMPOSTOR_MAC),),
        )
    )
    await monitor.evaluate(Observation(kind=DNS_RESOLVER, value=dns_value([ROUTER_IP])))
    await monitor.evaluate(
        Observation(
            kind=DNS_RESOLVER,
            value=dns_value([ROGUE_RESOLVER, RESOLVER_V6]),
            claimants=(Claimant(ip=ROGUE_RESOLVER, mac=IMPOSTOR_MAC),),
        )
    )
    for _ in range(10):  # the bus schedules each callback as its own task
        await asyncio.sleep(0)
    assert {p["issue_key"] for p in published} == {"netid:gateway", "netid:dns"}
    return published


def _summary_only_alerts() -> list[dict[str, Any]]:
    """Producers whose summaries can name a MAC or an IP address."""
    base = {
        "severity": "high", "created_at": "2026-12-01T08:00:00Z",
        "source_ip": DEVICE_IP, "source_mac": OLD_MAC, "device_id": 7,
    }
    arp = _arp_conflict_summary([
        {"kind": "ip_claimed_by_multiple_macs", "ip_addresses": [ROUTER_IP],
         "mac_addresses": [ROUTER_MAC, IMPOSTOR_MAC]},
        {"kind": "mac_observed_at_multiple_ips", "ip_addresses": ["192.0.2.77", "192.0.2.78"],
         "mac_addresses": [IMPOSTOR_MAC]},
    ])
    poisoning = name_poisoning.summary(
        {"device_name": OLD_MAC, "protocols": ["llmnr"], "confirmation_count": 2}
    )
    bait = bait_followed.summary({"device_name": OLD_MAC, "lookup_count": 2})
    assert DEVICE_IP not in arp and ROUTER_IP in arp
    assert OLD_MAC in poisoning and OLD_MAC in bait
    return [
        {**base, "id": 1, "alert_type": "security.arp_conflict",
         "title": "2 conflicting ARP identity claims detected", "summary": arp},
        {**base, "id": 2, "alert_type": "security.name_poisoning",
         "title": f"Name poisoning from {OLD_MAC}", "summary": poisoning},
        {**base, "id": 3, "alert_type": "decoy.bait_followed",
         "title": "Planted bait was followed", "summary": bait},
    ]


@pytest.fixture
async def every_alert(db, event_bus) -> list[dict[str, Any]]:
    return [
        *await _device_alerts(db),
        *await _router_guard_alerts(db, event_bus),
        *_summary_only_alerts(),
    ]


# -- Channels ------------------------------------------------------------------


class _Response:
    status = 200


class _PushSession:
    def __init__(self, sent: list[dict[str, Any]]) -> None:
        self._sent = sent

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc) -> None:
        return None

    async def post(self, url, **kwargs):
        self._sent.append(kwargs["json"])
        return _Response()


class _HomeAssistant:
    def __init__(self, sent: list[dict[str, Any]]) -> None:
        self._sent = sent

    async def fire_event(self, event_type: str, event: dict[str, Any]) -> bool:
        self._sent.append(event)
        return True


async def _outbound(payload: dict[str, Any], *, include: bool) -> dict[str, tuple[str, str]]:
    """Per channel: (everything sent, as JSON text; the summary line alone)."""
    sent: dict[str, tuple[str, str]] = {}
    webhook = format_response_event(payload, include_device_info=include)
    sent["webhook"] = (json.dumps(webhook), webhook["alert"]["summary"] or "")

    ha_events: list[dict[str, Any]] = []
    await create_home_assistant_event_handler(
        "http://ha.invalid", "token", include_device_info=include,
        client_factory=lambda: _HomeAssistant(ha_events),
    )(payload)
    sent["home_assistant"] = (json.dumps(ha_events), ha_events[0]["alert"]["summary"] or "")

    slack = format_slack_payload(payload, include_device_info=include)
    detail = [
        block["text"]["text"] for block in slack["blocks"]
        if block["type"] == "section" and "text" in block
    ]
    sent["slack"] = (json.dumps(slack), " ".join(detail))
    digest = format_slack_digest([payload], include_device_info=include)
    sent["slack_digest"] = (json.dumps(digest), "")

    if not include:
        pushes: list[dict[str, Any]] = []
        await create_apns_handler(
            "https://relay.invalid/push", device_token="t",
            session_factory=lambda: _PushSession(pushes),
        )(payload)
        sent["push"] = (json.dumps(pushes), pushes[0]["body"])
    return sent


@pytest.mark.asyncio
async def test_no_mac_reaches_a_method_with_identifiers_off(every_alert) -> None:
    leaks = []
    for payload in every_alert:
        for channel, (everything, _summary) in (await _outbound(payload, include=False)).items():
            if _MAC.search(everything):
                leaks.append((payload["alert_type"], channel, _MAC.findall(everything)))
    assert leaks == []


@pytest.mark.asyncio
async def test_no_summary_carries_an_address_with_identifiers_off(every_alert) -> None:
    leaks = []
    for payload in every_alert:
        for channel, (_everything, summary) in (await _outbound(payload, include=False)).items():
            found = [address for address in _ADDRESSES if address in summary]
            if found or _MAC.search(summary):
                leaks.append((payload["alert_type"], channel, summary))
    assert leaks == []


@pytest.mark.asyncio
async def test_push_never_carries_a_mac(every_alert) -> None:
    # Push has no Include Device Identifiers toggle: it is always off.
    for payload in every_alert:
        pushes: list[dict[str, Any]] = []
        await create_apns_handler(
            "https://relay.invalid/push", device_token="t",
            session_factory=lambda sent=pushes: _PushSession(sent),
        )(payload)
        assert not _MAC.search(json.dumps(pushes)), payload["alert_type"]


@pytest.mark.asyncio
async def test_identifiers_on_keeps_them(db) -> None:
    alerts = await _device_alerts(db)
    changed = next(a for a in alerts if a["alert_type"] == "device.mac_changed")
    sent = await _outbound(changed, include=True)
    webhook = json.loads(sent["webhook"][0])
    assert webhook["source"]["mac"] in (NEW_MAC, OLD_MAC)
    # The old address is in the summary only; an opted-in method still gets it.
    assert OLD_MAC in sent["webhook"][1] and NEW_MAC in sent["webhook"][1]
    assert OLD_MAC in sent["slack"][0]


@pytest.mark.asyncio
async def test_device_alert_summaries_keep_what_identifies_nothing(db) -> None:
    alerts = await _device_alerts(db)
    new = next(a for a in alerts if a["alert_type"] == "device.new")
    changed = next(a for a in alerts if a["alert_type"] == "device.mac_changed")
    off_new = (await _outbound(new, include=False))["slack"][1]
    off_changed = (await _outbound(changed, include=False))["webhook"][1]
    assert "ExampleCam camera" in off_new and "trust unknown" in off_new
    assert off_changed.startswith("ExampleCam, MAC [hidden] to [hidden]")
