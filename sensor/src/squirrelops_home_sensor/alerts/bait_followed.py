"""Turn a honey-name lookup into evidence and, unless excused, an alert.

A device that looks up a honey name has read the planted file that carries it.
Every lookup is kept as a ``canary_observations`` row. A device the operator
marked as their own scanner keeps that evidence and raises no alert, the same
rule as a decoy trip: a scanner that harvests hostnames from the files it
crawls would otherwise alert on every run.

One open alert per device and bait file, keyed through ``issue_key``
(``bait:<credential>:<mac>``, or ``bait:<credential>:ip:<address>`` while the
hardware address is unknown). A repeat lookup updates that alert and brings it
back if it was read. A new alert joins the source's incident, so a scan, the
file fetch, and the lookup read as one story. The alert row and its event
are written in one transaction, so a stored alert is always delivered.

The alert names the bait file and decoy. Only the row's detail, which stays on
the sensor and in the app, carries the name that was looked up; the summary
sent to outbound channels does not.
"""

from __future__ import annotations

import json
import logging
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from typing import Any, Protocol

import aiosqlite

from squirrelops_home_sensor.alerts.types import AlertType, severity_for_alert_type
from squirrelops_home_sensor.events.attribution import observed_hardware

logger = logging.getLogger(__name__)

TITLE = "A device looked up a name that only exists in planted bait"
_RISK = (
    "A host name that exists only inside a planted bait file was looked up on "
    "the network. Something on this device read that file and is trying to "
    "use what it found."
)
_REMEDIATION = (
    "Identify the device and check what it is running. If it is not yours, "
    "disconnect or isolate it. If it is a security scanner you run, mark it as "
    "a trusted scanner."
)
_TYPE = AlertType.DECOY_BAIT_FOLLOWED


class EventBus(Protocol):
    def transaction(self, db: aiosqlite.Connection) -> AbstractAsyncContextManager[Any]: ...


class IncidentGrouper(Protocol):
    async def process_alert(self, alert_id: int, *, source_event_seq: int) -> None: ...


def issue_key_for(credential_id: int, source_ip: str, source_mac: str | None) -> str:
    if source_mac:
        return f"bait:{credential_id}:{source_mac.lower()}"
    return f"bait:{credential_id}:ip:{source_ip}"


class BaitFollowedRecorder:
    """Persist honey-name lookups and raise or update their alerts.

    Callers serialise calls (the decoy alert handler holds its event lock).
    """

    def __init__(
        self,
        *,
        db: aiosqlite.Connection,
        event_bus: EventBus,
        incident_grouper: IncidentGrouper | None = None,
    ) -> None:
        self._db = db
        self._bus = event_bus
        self._grouper = incident_grouper

    async def record(self, payload: dict[str, Any], *, source_event_seq: int) -> int | None:
        """Record one lookup. Returns the alert's id, or ``None`` if none was raised."""
        source_ip = payload.get("source_ip")
        credential_id = payload.get("credential_id")
        honey_name = payload.get("honey_name")
        if (
            not isinstance(source_ip, str)
            or not source_ip
            or isinstance(credential_id, bool)
            or not isinstance(credential_id, int)
            or not isinstance(honey_name, str)
        ):
            logger.error("Ignored a honey-name lookup with an invalid payload")
            return None
        # The hardware address recorded when the lookup arrived. A lookup
        # published before that was recorded carries only ``source_mac``.
        hardware = observed_hardware(payload)
        observed_mac = _mac(hardware.mac) if hardware.checked else _mac(payload.get("source_mac"))
        observed_at = _bounded(payload.get("timestamp"), 64) or _now()

        # The observation, and the alert it raises, are one write
        # transaction: a crash or a cancellation keeps both or neither. The
        # credential and the device, which decide whether there is an alert
        # (the trusted-scanner exemption) and what it says, are read in it:
        # only committed rows, as they stand when the alert is written, can
        # decide it.
        async with self._bus.transaction(self._db) as transaction:
            credential = await self._credential(credential_id)
            if credential is None:
                logger.warning("Ignored a lookup for a honey name with no planted credential")
                return None
            device = await self._device(source_ip, observed_mac, unseen=hardware.checked)
            source_mac = observed_mac or (
                str(device["mac_address"]).lower() if device and device["mac_address"] else None
            )
            await self._db.execute(
                """INSERT INTO canary_observations
                   (credential_id, canary_hostname, queried_by_ip, queried_by_mac,
                    event_seq, observed_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    credential_id, honey_name[:255], source_ip, source_mac,
                    source_event_seq, observed_at,
                ),
            )

            if device is not None and device["trusted_scanner"]:
                logger.info(
                    "Recorded a honey-name lookup from trusted scanner %s without raising an alert",
                    source_ip,
                )
                return None

            decoy_id = credential["decoy_id"] if credential["decoy_exists"] else None
            decoy_name = _bounded(payload.get("decoy_name"), 128) or credential["decoy_name"]
            planted_location = credential["planted_location"]
            fetched_at = await self._last_fetch(decoy_id, source_ip, planted_location, observed_at)
            issue_key = issue_key_for(credential_id, source_ip, source_mac)

            existing = await self._open_alert(issue_key)
            if existing is None and source_mac:
                existing = await self._open_alert(issue_key_for(credential_id, source_ip, None))
            if existing is not None:
                await self._reactivate(
                    transaction,
                    existing,
                    observed_at=observed_at,
                    fetched_at=fetched_at,
                    issue_key=issue_key,
                    source_ip=source_ip,
                    source_mac=source_mac,
                    device=device,
                )
                return int(existing["id"])
            alert_id = await self._insert(
                transaction,
                self._new_detail(
                    payload,
                    credential_id=credential_id,
                    honey_name=honey_name,
                    planted_location=planted_location,
                    decoy_name=decoy_name,
                    issue_key=issue_key,
                    observed_at=observed_at,
                    fetched_at=fetched_at,
                    device=device,
                ),
                issue_key=issue_key,
                source_ip=source_ip,
                source_mac=source_mac,
                device=device,
                decoy_id=decoy_id,
                decoy_name=decoy_name,
                source_event_seq=source_event_seq,
            )
        if alert_id is None:
            return None
        logger.warning("Raised bait-followed alert %d for %s", alert_id, source_ip)
        if self._grouper is not None:
            await self._grouper.process_alert(alert_id, source_event_seq=source_event_seq)
        return alert_id

    @staticmethod
    def _new_detail(
        payload: dict[str, Any],
        *,
        credential_id: int,
        honey_name: str,
        planted_location: str | None,
        decoy_name: str | None,
        issue_key: str,
        observed_at: str,
        fetched_at: tuple[str, int] | None,
        device: aiosqlite.Row | None,
    ) -> dict[str, Any]:
        detail: dict[str, Any] = {
            "issue_key": issue_key,
            "honey_name": honey_name[:255],
            "planted_location": planted_location,
            "credential_id": credential_id,
            "protocol": _bounded(payload.get("protocol"), 16) or "mdns",
            "lookup_count": 1,
            "first_seen": observed_at,
            "last_seen": observed_at,
        }
        if decoy_name:
            detail["decoy_name"] = decoy_name
        if fetched_at is not None:
            detail["fetched_at"] = fetched_at[0]
            detail["fetch_to_lookup_seconds"] = fetched_at[1]
        detail.update(_device_detail(device))
        return detail

    # -- Queries ---------------------------------------------------------------

    async def _credential(self, credential_id: int) -> dict[str, Any] | None:
        async with self._db.execute(
            """SELECT credential.planted_location, credential.decoy_id,
                      decoy.name AS decoy_name, decoy.id IS NOT NULL AS decoy_exists
               FROM planted_credentials credential
               LEFT JOIN decoys decoy ON decoy.id = credential.decoy_id
               WHERE credential.id = ?""",
            (credential_id,),
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return None
        return {
            "planted_location": row["planted_location"],
            "decoy_id": row["decoy_id"],
            "decoy_name": row["decoy_name"],
            "decoy_exists": bool(row["decoy_exists"]),
        }

    async def _device(
        self, source_ip: str, source_mac: str | None, *, unseen: bool = False
    ) -> aiosqlite.Row | None:
        """The inventory device that made the lookup, if it can be told.

        A hardware address names the device. With one in hand and no device
        that has it, the source is a device the inventory does not know yet;
        the row last seen at the address belongs to another device and must
        not lend it a name or a trusted-scanner exemption. With none because
        no recent sweep had seen the address (``unseen``), nothing names the
        device. Only a lookup whose producer had no sweep to consult falls
        back to the address.
        """
        if source_mac:
            async with self._db.execute(
                "SELECT * FROM devices WHERE lower(mac_address) = ? "
                "ORDER BY last_seen DESC LIMIT 1",
                (source_mac,),
            ) as cursor:
                return await cursor.fetchone()
        if unseen:
            return None
        async with self._db.execute(
            "SELECT * FROM devices WHERE ip_address = ? ORDER BY last_seen DESC LIMIT 1",
            (source_ip,),
        ) as cursor:
            return await cursor.fetchone()

    async def _last_fetch(
        self,
        decoy_id: int | None,
        source_ip: str,
        planted_location: str | None,
        observed_at: str,
    ) -> tuple[str, int] | None:
        """When this source last fetched the bait file, and how long before the lookup."""
        if decoy_id is None or not planted_location:
            return None
        # Timestamps are compared parsed, not as text: rows written by different
        # producers end in "Z" or "+00:00".
        async with self._db.execute(
            """SELECT timestamp FROM decoy_connections
               WHERE decoy_id = ? AND source_ip = ? AND request_path = ?
               ORDER BY id DESC LIMIT 50""",
            (decoy_id, source_ip, "/" + planted_location.lstrip("/")),
        ) as cursor:
            rows = await cursor.fetchall()
        try:
            looked_up = _parse(observed_at)
        except ValueError:
            return None
        latest: tuple[datetime, str] | None = None
        for row in rows:
            try:
                fetched = _parse(str(row["timestamp"]))
            except ValueError:
                continue
            if fetched <= looked_up and (latest is None or fetched > latest[0]):
                latest = (fetched, str(row["timestamp"])[:64])
        if latest is None:
            return None
        return latest[1], int((looked_up - latest[0]).total_seconds())

    async def _open_alert(self, issue_key: str) -> aiosqlite.Row | None:
        async with self._db.execute(
            "SELECT * FROM home_alerts WHERE alert_type = ? AND issue_key = ? "
            "AND actioned_at IS NULL ORDER BY id DESC LIMIT 1",
            (_TYPE.value, issue_key),
        ) as cursor:
            return await cursor.fetchone()

    # -- Writes ----------------------------------------------------------------

    async def _insert(
        self,
        transaction: Any,
        detail: dict[str, Any],
        *,
        issue_key: str,
        source_ip: str,
        source_mac: str | None,
        device: aiosqlite.Row | None,
        decoy_id: int | None,
        decoy_name: str | None,
        source_event_seq: int,
    ) -> int | None:
        severity = severity_for_alert_type(_TYPE)
        device_id = device["id"] if device is not None else None
        now = _now()
        cursor = await self._db.execute(
            """INSERT INTO home_alerts
               (alert_type, severity, title, detail, source_ip, source_mac,
                device_id, decoy_id, issue_key, device_count, risk_description,
                remediation, created_at)
               SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?
               WHERE NOT EXISTS (
                   SELECT 1 FROM events
                   WHERE event_type = 'alerts.history_cleared' AND seq >= ?
               )""",
            (
                _TYPE.value,
                severity.value,
                TITLE,
                json.dumps(detail, sort_keys=True),
                source_ip,
                source_mac,
                device_id,
                decoy_id,
                issue_key,
                _RISK,
                _REMEDIATION,
                now,
                source_event_seq,
            ),
        )
        if cursor.rowcount != 1:
            return None
        alert_id = cursor.lastrowid
        if alert_id is None:
            raise RuntimeError("Bait-followed alert insert did not return an id")
        await transaction.publish(
            "alert.new",
            {
                "id": alert_id,
                "alert_type": _TYPE.value,
                "severity": severity.value,
                "title": TITLE,
                "source_ip": source_ip,
                "source_mac": source_mac,
                "device_id": device_id,
                "decoy_id": decoy_id,
                "decoy_name": decoy_name,
                "created_at": now,
                "incident_id": None,
                "read_at": None,
                "actioned_at": None,
                "detail": detail,
                "summary": summary(detail),
                "issue_key": issue_key,
                "alert_count": None,
                "device_count": 1,
                "source_event_seq": source_event_seq,
            },
            source_id=source_ip,
        )
        return int(alert_id)

    async def _reactivate(
        self,
        transaction: Any,
        existing: aiosqlite.Row,
        *,
        observed_at: str,
        fetched_at: tuple[str, int] | None,
        issue_key: str,
        source_ip: str,
        source_mac: str | None,
        device: aiosqlite.Row | None,
    ) -> None:
        detail = _load(existing["detail"])
        detail["issue_key"] = issue_key
        detail["lookup_count"] = int(detail.get("lookup_count") or 0) + 1
        detail["last_seen"] = observed_at
        if fetched_at is not None and "fetched_at" not in detail:
            detail["fetched_at"] = fetched_at[0]
            detail["fetch_to_lookup_seconds"] = fetched_at[1]
        detail.update(_device_detail(device))
        device_id = device["id"] if device is not None else existing["device_id"]
        await self._db.execute(
            """UPDATE home_alerts
               SET detail = ?, issue_key = ?, source_ip = ?,
                   source_mac = COALESCE(?, source_mac),
                   device_id = COALESCE(?, device_id),
                   read_at = NULL
               WHERE id = ?""",
            (
                json.dumps(detail, sort_keys=True),
                issue_key,
                source_ip,
                source_mac,
                device_id,
                existing["id"],
            ),
        )
        await transaction.publish(
            "alert.updated",
            {
                "id": existing["id"],
                "alert_type": existing["alert_type"],
                "severity": existing["severity"],
                "title": existing["title"],
                "source_ip": source_ip,
                "source_mac": source_mac or existing["source_mac"],
                "device_id": device_id,
                "decoy_id": existing["decoy_id"],
                "decoy_name": detail.get("decoy_name"),
                "created_at": existing["created_at"],
                "incident_id": existing["incident_id"],
                "read_at": None,
                "actioned_at": None,
                "detail": detail,
                "summary": summary(detail),
                "issue_key": issue_key,
                "alert_count": None,
                "device_count": 1,
            },
            source_id=source_ip,
        )


# -- Helpers -------------------------------------------------------------------


def summary(detail: dict[str, Any]) -> str:
    """One outbound line: who, which bait, how soon. Never the looked-up name."""
    parts: list[str] = []
    name = detail.get("device_name")
    if name:
        parts.append(str(name)[:64])
    location = detail.get("planted_location")
    decoy = detail.get("decoy_name")
    if location and decoy:
        parts.append(f"used a host from {str(location)[:64]} on {str(decoy)[:64]}")
    elif location:
        parts.append(f"used a host from {str(location)[:64]}")
    seconds = detail.get("fetch_to_lookup_seconds")
    if isinstance(seconds, int) and not isinstance(seconds, bool):
        parts.append(f"{_duration(seconds)} after fetching it")
    count = detail.get("lookup_count")
    if isinstance(count, int) and count > 1:
        parts.append(f"looked up {count} times")
    return "; ".join(parts)


def _duration(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds} s"
    if seconds < 3600:
        return f"{seconds // 60} min"
    if seconds < 86400:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} d"


def _device_detail(device: aiosqlite.Row | None) -> dict[str, Any]:
    if device is None:
        return {}
    keys = device.keys()
    detail: dict[str, Any] = {}
    for key in ("custom_name", "hostname", "mac_address"):
        if key in keys and device[key]:
            detail["device_name"] = str(device[key])[:128]
            break
    for key in ("hostname", "vendor"):
        if key in keys and device[key]:
            detail[key] = str(device[key])[:128]
    return detail


def _mac(value: object) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    return value.lower()[:32]


def _bounded(value: object, limit: int) -> str | None:
    return value[:limit] if isinstance(value, str) and value else None


def _load(raw: object) -> dict[str, Any]:
    try:
        decoded = json.loads(raw) if isinstance(raw, str) else None
    except (TypeError, ValueError):
        decoded = None
    return decoded if isinstance(decoded, dict) else {}


def _parse(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
