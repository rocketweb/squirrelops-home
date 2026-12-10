"""Turn device lifecycle events into alert rows.

Subscribes to ``device.new``, ``device.mac_changed``, and
``device.verification_needed``. The device manager has published these since
the inventory was written; nothing consumed them, so a rogue host joining the
LAN appeared in the device list and nowhere an operator would be told.

Trust is the gate. A device the operator or the fingerprint matcher has
already approved is not news when it appears or needs verification, so those
two events alert only for ``unknown`` or ``rejected`` trust. A MAC change is
different: an approved identity suddenly answering from a different hardware
address is the spoofing signal, so it alerts regardless of trust and
reactivates a dismissed alert on every further change.

One alert per device per kind, keyed through ``issue_key``, so a flapping
device cannot page repeatedly.

A title names the device the way the Devices list does: the operator's name,
then the hostname, then the model, then the vendor with the kind of device
("TP-Link Router"), then the vendor alone, and the hardware address only where
the list has no name at all. ARP usually sees a device before mDNS, DHCP, or
the operator names it, so a title written then can carry less than the device
is later known by. ``device.updated`` (and a rename through the API) brings
every alert of the device up to its current name with an ``alert.updated``
marked ``update_kind: renamed``, which the app shows and outbound delivery
does not send. Device alerts do not join incidents: an
incident is an attack session against decoys from one source, and a device
joining the network is not that.

An alert row and its event are written in one transaction, so a stored alert
is always delivered. The handler reads the alert it updates in that same
transaction; an update that finds no row (the alert was cleared or purged)
is treated as gone and announces nothing.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from typing import Any

import aiosqlite

from squirrelops_home_sensor.alerts.types import (
    AlertType,
    Severity,
    severity_for_alert_type,
)

logger = logging.getLogger(__name__)

_MAX_RECENT_CHANGES = 10
_ALERTING_TRUST = frozenset({"unknown", "rejected"})
_RENAME_BATCH = 200

# Each device alert kind's title, around the device's name and address.
_TITLE_PREFIX = {
    AlertType.DEVICE_NEW.value: "New device: ",
    AlertType.DEVICE_VERIFICATION_NEEDED.value: "Device needs verification: ",
    AlertType.DEVICE_MAC_CHANGED.value: "MAC address changed for ",
}


class EventBusProtocol:
    def transaction(self, db: aiosqlite.Connection) -> Any: ...
    def subscribe(self, event_types: list[str], callback: Any) -> Any: ...


class DeviceAlertHandler:
    """Create and refresh alert rows for device lifecycle events."""

    def __init__(self, *, db: aiosqlite.Connection, event_bus: Any) -> None:
        self._db = db
        self._event_bus = event_bus
        self._event_lock = asyncio.Lock()

    def subscribe_to(self, event_bus: Any) -> None:
        event_bus.subscribe(
            ["device.new", "device.mac_changed", "device.verification_needed"],
            self._on_device_event,
        )
        event_bus.subscribe(["device.updated"], self._on_device_updated)

    async def refresh_titles(self, device_id: int | None = None) -> int:
        """Bring device alert titles up to their devices' current names.

        With no ``device_id``, every device alert: run at startup, it fixes
        titles written before the device was named. Returns how many changed.
        """
        async with self._event_lock:
            return await refresh_device_alert_titles(
                self._db, self._event_bus, device_id=device_id
            )

    async def _on_device_updated(self, event: dict[str, Any]) -> None:
        payload = event.get("payload")
        device_id = _coerce_id(payload.get("id")) if isinstance(payload, dict) else None
        if device_id is None:
            return
        try:
            await self.refresh_titles(device_id)
        except Exception:
            logger.exception("Failed to rename the alerts of device %d", device_id)

    # -- Event entry -----------------------------------------------------

    async def _on_device_event(self, event: dict[str, Any]) -> None:
        event_type = event.get("event_type", "")
        payload = event.get("payload")
        seq = event.get("seq")
        if not isinstance(payload, dict):
            logger.error("Ignored %s with a non-object payload", event_type)
            return
        if not isinstance(seq, int) or isinstance(seq, bool) or seq <= 0:
            logger.error("Ignored %s without a valid source event sequence", event_type)
            return
        async with self._event_lock:
            try:
                # What the handler reads (the existing alert, the device) and
                # what it writes are one write transaction, so a clear or
                # another writer cannot fall between the read and the write.
                async with self._event_bus.transaction(self._db):
                    if event_type == "device.new":
                        await self._on_new_device(payload, seq)
                    elif event_type == "device.verification_needed":
                        await self._on_verification_needed(payload, seq)
                    elif event_type == "device.mac_changed":
                        await self._on_mac_changed(payload, seq)
            except Exception:
                logger.exception("Failed to create alert for %s event", event_type)

    # -- device.new / device.verification_needed -------------------------

    async def _on_new_device(self, payload: dict[str, Any], seq: int) -> None:
        device_id = _coerce_id(payload.get("id"))
        if device_id is None:
            logger.error("Ignored device.new without a device id")
            return
        if payload.get("trust_status") not in _ALERTING_TRUST:
            return
        issue_key = f"device:new:{device_id}"
        # A device is new once. If an alert ever existed for it, even a
        # dismissed one, there is nothing to say again.
        if await self._existing(issue_key) is not None:
            return
        await self._insert(
            AlertType.DEVICE_NEW,
            title=_title(AlertType.DEVICE_NEW.value, _display_name(payload), payload.get("ip_address")),
            detail=_device_detail(payload),
            device_id=device_id,
            source_ip=_text(payload.get("ip_address")),
            source_mac=_text(payload.get("mac_address")),
            issue_key=issue_key,
            seq=seq,
        )

    async def _on_verification_needed(self, payload: dict[str, Any], seq: int) -> None:
        device_id = _coerce_id(payload.get("id"))
        if device_id is None:
            logger.error("Ignored device.verification_needed without a device id")
            return
        if payload.get("trust_status") not in _ALERTING_TRUST:
            return
        issue_key = f"device:verify:{device_id}"
        existing = await self._existing(issue_key)
        if existing is not None:
            if existing["read_at"] is None:
                return
            # Dismissed, and the matcher is unsure again: bring it back
            # rather than opening a second row for the same question.
            await self._reactivate(existing, detail=_device_detail(payload))
            return
        await self._insert(
            AlertType.DEVICE_VERIFICATION_NEEDED,
            title=_title(
                AlertType.DEVICE_VERIFICATION_NEEDED.value,
                _display_name(payload),
                payload.get("ip_address"),
            ),
            detail=_device_detail(payload),
            device_id=device_id,
            source_ip=_text(payload.get("ip_address")),
            source_mac=_text(payload.get("mac_address")),
            issue_key=issue_key,
            seq=seq,
        )

    # -- device.mac_changed ----------------------------------------------

    async def _on_mac_changed(self, payload: dict[str, Any], seq: int) -> None:
        device_id = _coerce_id(payload.get("device_id"))
        old_mac = _text(payload.get("old_mac"))
        new_mac = _text(payload.get("new_mac"))
        if device_id is None or not old_mac or not new_mac:
            logger.error("Ignored device.mac_changed with an incomplete payload")
            return
        device = await self._device_row(device_id)
        if device is None:
            logger.error("Ignored device.mac_changed for unknown device %d", device_id)
            return
        confidence = payload.get("confidence")
        change = {
            "old_mac": old_mac,
            "new_mac": new_mac,
            "confidence": confidence if isinstance(confidence, (int, float)) else None,
            "observed_at": _now(),
        }
        issue_key = f"device:mac_changed:{device_id}"
        existing = await self._existing(issue_key)
        if existing is not None:
            detail = _load_detail(existing["detail"])
            recent = detail.get("recent_changes")
            recent = list(recent) if isinstance(recent, list) else []
            recent.append(change)
            detail.update(
                {
                    "old_mac": old_mac,
                    "new_mac": new_mac,
                    "confidence": change["confidence"],
                    "change_count": int(detail.get("change_count") or 0) + 1,
                    "last_changed": change["observed_at"],
                    "recent_changes": recent[-_MAX_RECENT_CHANGES:],
                }
            )
            await self._reactivate(existing, detail=detail, source_mac=new_mac)
            return
        name = _display_name(device)
        await self._insert(
            AlertType.DEVICE_MAC_CHANGED,
            title=_title(AlertType.DEVICE_MAC_CHANGED.value, name, device["ip_address"]),
            detail={
                "device_name": name,
                "ip_address": device["ip_address"],
                "hostname": device["hostname"],
                "vendor": device["vendor"],
                "old_mac": old_mac,
                "new_mac": new_mac,
                "confidence": change["confidence"],
                "change_count": 1,
                "first_changed": change["observed_at"],
                "last_changed": change["observed_at"],
                "recent_changes": [change],
            },
            device_id=device_id,
            source_ip=device["ip_address"],
            source_mac=new_mac,
            issue_key=issue_key,
            seq=seq,
        )

    # -- Persistence -----------------------------------------------------

    async def _existing(self, issue_key: str) -> aiosqlite.Row | None:
        async with self._db.execute(
            "SELECT * FROM home_alerts WHERE issue_key = ? ORDER BY id DESC LIMIT 1",
            (issue_key,),
        ) as cursor:
            return await cursor.fetchone()

    async def _device_row(self, device_id: int) -> aiosqlite.Row | None:
        async with self._db.execute(
            "SELECT id, ip_address, mac_address, hostname, vendor, custom_name, "
            "model_name, device_type FROM devices WHERE id = ?",
            (device_id,),
        ) as cursor:
            return await cursor.fetchone()

    async def _insert(
        self,
        alert_type: AlertType,
        *,
        title: str,
        detail: dict[str, Any],
        device_id: int,
        source_ip: str | None,
        source_mac: str | None,
        issue_key: str,
        seq: int,
    ) -> None:
        severity: Severity = severity_for_alert_type(alert_type)
        now = _now()
        detail_json = json.dumps(detail, sort_keys=True)
        async with self._event_bus.transaction(self._db) as transaction:
            # Same guard as the decoy handler: an event that predates a history
            # clear must not resurrect a row the operator just removed.
            cursor = await self._db.execute(
                """INSERT INTO home_alerts
                   (alert_type, severity, title, detail, source_ip, source_mac,
                    device_id, issue_key, device_count, created_at)
                   SELECT ?, ?, ?, ?, ?, ?, ?, ?, 1, ?
                   WHERE NOT EXISTS (
                       SELECT 1 FROM events
                       WHERE event_type = 'alerts.history_cleared' AND seq >= ?
                   )""",
                (
                    alert_type.value, severity.value, title, detail_json,
                    source_ip, source_mac, device_id, issue_key, now, seq,
                ),
            )
            if cursor.rowcount != 1:
                logger.info("Ignored pre-clear %s event at sequence %d", alert_type.value, seq)
                return
            alert_id = cursor.lastrowid
            if alert_id is None:
                raise RuntimeError("Device alert insert did not return an ID")
            await transaction.publish(
                "alert.new",
                {
                    "id": alert_id,
                    "alert_type": alert_type.value,
                    "severity": severity.value,
                    "title": title,
                    "source_ip": source_ip,
                    "source_mac": source_mac,
                    "device_id": device_id,
                    "created_at": now,
                    "incident_id": None,
                    "read_at": None,
                    "actioned_at": None,
                    "summary": _summary(detail),
                    "issue_key": issue_key,
                    "alert_count": None,
                    "device_count": 1,
                    "source_event_seq": seq,
                },
                source_id=f"device:{device_id}",
            )

    async def _reactivate(
        self,
        existing: aiosqlite.Row,
        *,
        detail: dict[str, Any],
        source_mac: str | None = None,
    ) -> None:
        async with self._event_bus.transaction(self._db) as transaction:
            detail_json = json.dumps(detail, sort_keys=True)
            cursor = await self._db.execute(
                """UPDATE home_alerts
                   SET detail = ?,
                       source_mac = COALESCE(?, source_mac),
                       read_at = NULL,
                       actioned_at = NULL
                   WHERE id = ?""",
                (detail_json, source_mac, existing["id"]),
            )
            if cursor.rowcount != 1:
                # Gone: cleared or purged since it was read. Ids are never
                # reused, so no other alert has it; there is nothing to say.
                logger.info(
                    "Device alert %d is gone; not reactivated", existing["id"]
                )
                return
            await transaction.publish(
                "alert.updated",
                {
                    "id": existing["id"],
                    "alert_type": existing["alert_type"],
                    "severity": existing["severity"],
                    "title": existing["title"],
                    "source_ip": existing["source_ip"],
                    "source_mac": source_mac or existing["source_mac"],
                    "device_id": existing["device_id"],
                    "created_at": existing["created_at"],
                    "incident_id": existing["incident_id"],
                    "read_at": None,
                    "actioned_at": None,
                    "summary": _summary(detail),
                    "issue_key": existing["issue_key"],
                    "alert_count": None,
                    "device_count": 1,
                },
                source_id=f"device:{existing['device_id']}",
            )


# -- Names ---------------------------------------------------------------------

_DEVICE_ALERTS = f"""
    SELECT a.*, d.custom_name AS device_custom_name, d.hostname AS device_hostname,
           d.model_name AS device_model_name, d.vendor AS device_vendor,
           d.device_type AS device_device_type, d.mac_address AS device_mac_address
    FROM home_alerts a JOIN devices d ON d.id = a.device_id
    WHERE a.alert_type IN ({",".join("?" for _ in _TITLE_PREFIX)})
"""


async def refresh_device_alert_titles(
    db: aiosqlite.Connection, event_bus: Any, *, device_id: int | None = None
) -> int:
    """Retitle device alerts whose device's name has changed.

    A committed read finds the stale titles, so the common case (nothing
    changed, which is every scan's ``device.updated``) takes no write lock.
    Each batch then reads and writes in one write transaction, changing a
    title only if it is still the one read, and announces each change.
    """
    stale = [row["id"] for row in await _device_alert_rows(db, device_id) if _renamed(row)]
    renamed = 0
    for start in range(0, len(stale), _RENAME_BATCH):
        batch = stale[start:start + _RENAME_BATCH]
        async with event_bus.transaction(db) as transaction:
            for row in await _device_alert_rows(db, None, alert_ids=batch):
                title = _renamed(row)
                if title is None:
                    continue
                cursor = await db.execute(
                    "UPDATE home_alerts SET title = ? WHERE id = ? AND title = ?",
                    (title, row["id"], row["title"]),
                )
                if cursor.rowcount != 1:
                    continue
                renamed += 1
                await transaction.publish(
                    "alert.updated",
                    {
                        "id": row["id"],
                        "alert_type": row["alert_type"],
                        "severity": row["severity"],
                        "title": title,
                        "source_ip": row["source_ip"],
                        "source_mac": row["source_mac"],
                        "device_id": row["device_id"],
                        "created_at": row["created_at"],
                        "incident_id": row["incident_id"],
                        "read_at": row["read_at"],
                        "actioned_at": row["actioned_at"],
                        "summary": _summary(_load_detail(row["detail"])),
                        "issue_key": row["issue_key"],
                        "alert_count": None,
                        "device_count": 1,
                        "update_kind": "renamed",
                    },
                    source_id=f"device:{row['device_id']}",
                )
    if renamed:
        logger.info("Renamed %d device alert(s) to their devices' current names", renamed)
    return renamed


async def _device_alert_rows(
    db: aiosqlite.Connection,
    device_id: int | None,
    *,
    alert_ids: list[int] | None = None,
) -> list[aiosqlite.Row]:
    sql = _DEVICE_ALERTS
    params: list[Any] = list(_TITLE_PREFIX)
    if device_id is not None:
        sql += " AND a.device_id = ?"
        params.append(device_id)
    if alert_ids is not None:
        sql += f" AND a.id IN ({','.join('?' for _ in alert_ids)})"
        params.extend(alert_ids)
    async with db.execute(sql + " ORDER BY a.id", params) as cursor:
        return list(await cursor.fetchall())


def _renamed(row: aiosqlite.Row) -> str | None:
    """The title the alert should have, or ``None`` if it already has it."""
    name = _display_name(
        {
            "custom_name": row["device_custom_name"],
            "hostname": row["device_hostname"],
            "model_name": row["device_model_name"],
            "vendor": row["device_vendor"],
            "device_type": row["device_device_type"],
            "mac_address": row["device_mac_address"] or row["source_mac"],
        }
    )
    title = _title(row["alert_type"], name, row["source_ip"])
    return None if title == row["title"] else title


def _title(alert_type: str, name: str, ip_address: object) -> str:
    return f"{_TITLE_PREFIX[alert_type]}{name} ({_text(ip_address) or '?'})"


# -- Helpers -------------------------------------------------------------------


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _coerce_id(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        return None
    return value


def _text(value: object) -> str | None:
    if isinstance(value, str) and value:
        return value[:128]
    return None


# The kind-of-device words the app's Devices list puts after a vendor
# (DeviceSummary+ViewHelpers.swift, deviceTypeDisplayNames). A test reads the
# app's table and fails if the two differ.
DEVICE_KIND_LABELS: dict[str, str] = {
    "computer": "Computer",
    "smartphone": "Phone",
    "smart_tv": "TV",
    "speaker": "Speaker",
    "smart_speaker": "Speaker",
    "network_equipment": "Router",
    "nas": "NAS",
    "sbc": "SBC",
    "camera": "Camera",
    "streaming": "Streaming",
    "thermostat": "Thermostat",
    "smart_home": "Smart Home",
    "smart_lighting": "Light",
    "iot_device": "IoT Device",
    "gaming_console": "Console",
    "game_console": "Console",
}


def _display_name(fields: Any) -> str:
    """The name the Devices list shows, else the hardware address."""

    def field(key: str) -> str | None:
        if isinstance(fields, dict):
            return _text(fields.get(key))
        return _text(fields[key]) if key in fields.keys() else None

    for key in ("custom_name", "hostname", "model_name"):
        value = field(key)
        if value:
            return value
    vendor = field("vendor")
    if vendor and vendor != "Unknown":
        kind = DEVICE_KIND_LABELS.get(field("device_type") or "")
        return _text(f"{vendor} {kind}" if kind else vendor) or vendor
    return field("mac_address") or "unknown device"


def _device_detail(payload: dict[str, Any]) -> dict[str, Any]:
    keys = (
        "ip_address", "mac_address", "hostname", "vendor", "device_type",
        "model_name", "custom_name", "area", "trust_status", "first_seen", "last_seen",
    )
    return {key: payload.get(key) for key in keys if payload.get(key) is not None}


def _summary(detail: dict[str, Any]) -> str:
    """One line for Slack and push, built from what the detail actually holds.

    Outbound handlers render a string; the detail dict is for the app and the
    row. Sending the dict would reach an operator as a Python repr.

    A new or unverified device's MAC is not repeated here: it is the alert's
    ``source_mac``, which each method sends only with Include Device
    Identifiers on. A MAC change names both addresses, since the old one is
    in no other field. The dispatcher hides them, and any other address, for
    a method with identifiers off (#113).
    """
    parts: list[str] = []
    vendor = detail.get("vendor")
    device_type = detail.get("device_type")
    if vendor or (device_type and device_type != "unknown"):
        parts.append(" ".join(str(x) for x in (vendor, device_type) if x))
    if detail.get("new_mac"):
        parts.append(f"MAC {detail.get('old_mac')} to {detail['new_mac']}")
        count = detail.get("change_count")
        if isinstance(count, int) and count > 1:
            parts.append(f"{count} changes")
    if detail.get("trust_status"):
        parts.append(f"trust {detail['trust_status']}")
    return ", ".join(parts)


def _load_detail(raw: object) -> dict[str, Any]:
    try:
        decoded = json.loads(raw) if isinstance(raw, str) else None
    except (json.JSONDecodeError, TypeError, ValueError):
        decoded = None
    return decoded if isinstance(decoded, dict) else {}
