"""Turn a confirmed name-poisoning finding into an alert row.

One open alert per answering device, keyed through ``issue_key``
(``poison:<mac>``, or ``poison:ip:<address>`` when the device's hardware
address is not known yet). A later confirmation from the same device updates
that row and brings it back if the operator had read it. Once the operator has
actioned the alert, a new confirmation opens a new one.

Devices marked as the operator's own scanner still alert: that mark excuses
scans of decoys, not answering other devices' lookups. The detail records the
mark so the app can say so.

The alert carries what was observed (who answered, over which protocols, with
which addresses) and never the names that were looked up.

The alert row is written in the same transaction as the caller's ``consume``
step, which marks the evidence the finding used. Either both are stored or
neither is, so a failed write leaves the evidence free to confirm again.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import aiosqlite

from squirrelops_home_sensor.alerts.types import AlertType, severity_for_alert_type

logger = logging.getLogger(__name__)

TITLE = "A device is answering lookups for names that do not exist"
_RISK = (
    "Something on the network answered name lookups for names that no device "
    "owns. Tools that do this redirect other devices' connections to "
    "themselves to capture credentials. It usually means an attacker or "
    "malware is active on the LAN."
)
_REMEDIATION = (
    "Identify the device and disconnect or isolate it. Change passwords used "
    "on this network recently, starting with any typed into a prompt that "
    "appeared unexpectedly."
)
_PROTOCOL_LABELS = {"mdns": "mDNS", "llmnr": "LLMNR", "nbns": "NetBIOS"}
_MAX_ADDRESSES = 16
_SAVEPOINT = "name_poisoning_alert"


@dataclass(frozen=True)
class _Pending:
    """An alert event to publish once its row is committed."""

    event_type: str
    payload: dict[str, Any]
    issue_key: str


def issue_key_for(source_ip: str, source_mac: str | None) -> str:
    return f"poison:{source_mac.lower()}" if source_mac else f"poison:ip:{source_ip}"


class NamePoisoningAlertRecorder:
    """Persist confirmed findings and publish alert events."""

    def __init__(self, *, db: aiosqlite.Connection, event_bus: Any) -> None:
        self._db = db
        self._bus = event_bus
        self._lock = asyncio.Lock()

    async def record(
        self,
        finding: Any,
        *,
        consume: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        """Store the alert for ``finding`` and run ``consume`` atomically.

        ``consume`` runs inside the transaction that writes the alert row and
        must not commit. If either fails, or the task is interrupted, both
        roll back. The alert event is published only after the commit.
        """
        async with self._lock:
            try:
                pending = await self._write(finding, consume)
            except Exception:
                logger.exception("Failed to record a name-poisoning alert")
                raise
            await self._bus.publish(
                pending.event_type, pending.payload, source_id=f"issue:{pending.issue_key}"
            )
            if pending.event_type == "alert.new":
                logger.warning(
                    "Raised name-poisoning alert %d for %s",
                    pending.payload["id"],
                    pending.payload["source_ip"],
                )

    async def _write(self, finding: Any, consume: Callable[[], Awaitable[None]] | None) -> _Pending:
        await self._db.execute(f"SAVEPOINT {_SAVEPOINT}")
        try:
            if consume is not None:
                await consume()
            pending = await self._stage(finding)
        except BaseException:
            await self._db.execute(f"ROLLBACK TO SAVEPOINT {_SAVEPOINT}")
            await self._db.execute(f"RELEASE SAVEPOINT {_SAVEPOINT}")
            raise
        await self._db.execute(f"RELEASE SAVEPOINT {_SAVEPOINT}")
        await self._db.commit()
        return pending

    async def _stage(self, finding: Any) -> _Pending:
        """Write the alert row without committing; return its event."""
        source_ip: str = finding.source_ip
        source_mac: str | None = finding.source_mac
        issue_key = issue_key_for(source_ip, source_mac)
        device = await self._device(source_ip, source_mac)
        now = _now()

        existing = await self._open_alert(issue_key)
        if existing is None and source_mac:
            # The first confirmation may have been keyed by address before
            # the device's hardware address was known.
            existing = await self._open_alert(issue_key_for(source_ip, None))

        protocols = sorted(set(finding.protocols))
        addresses = sorted(set(finding.addresses))[:_MAX_ADDRESSES]
        if existing is None:
            detail: dict[str, Any] = {
                "issue_key": issue_key,
                "protocols": protocols,
                "answered_addresses": addresses,
                "confirmation_count": 1,
                "first_confirmed": finding.confirmed_at or now,
                "last_confirmed": finding.confirmed_at or now,
            }
            detail.update(_device_detail(device))
            return await self._insert(issue_key, detail, source_ip, source_mac, device, now)

        detail = _load(existing["detail"])
        detail["issue_key"] = issue_key
        detail["protocols"] = sorted(set(detail.get("protocols") or []) | set(protocols))
        detail["answered_addresses"] = sorted(
            set(detail.get("answered_addresses") or []) | set(addresses)
        )[:_MAX_ADDRESSES]
        detail["confirmation_count"] = int(detail.get("confirmation_count") or 0) + 1
        detail["last_confirmed"] = finding.confirmed_at or now
        detail.update(_device_detail(device))
        return await self._reactivate(existing, issue_key, detail, source_ip, source_mac, device)

    # -- Queries ---------------------------------------------------------------

    async def _open_alert(self, issue_key: str) -> aiosqlite.Row | None:
        async with self._db.execute(
            "SELECT * FROM home_alerts WHERE alert_type = ? AND issue_key = ? "
            "AND actioned_at IS NULL ORDER BY id DESC LIMIT 1",
            (AlertType.SECURITY_NAME_POISONING.value, issue_key),
        ) as cursor:
            return await cursor.fetchone()

    async def _device(self, source_ip: str, source_mac: str | None) -> aiosqlite.Row | None:
        if source_mac:
            async with self._db.execute(
                "SELECT * FROM devices WHERE lower(mac_address) = ? "
                "ORDER BY last_seen DESC LIMIT 1",
                (source_mac.lower(),),
            ) as cursor:
                row = await cursor.fetchone()
            if row is not None:
                return row
        async with self._db.execute(
            "SELECT * FROM devices WHERE ip_address = ? ORDER BY last_seen DESC LIMIT 1",
            (source_ip,),
        ) as cursor:
            return await cursor.fetchone()

    # -- Writes ----------------------------------------------------------------

    async def _insert(
        self,
        issue_key: str,
        detail: dict[str, Any],
        source_ip: str,
        source_mac: str | None,
        device: aiosqlite.Row | None,
        now: str,
    ) -> _Pending:
        severity = severity_for_alert_type(AlertType.SECURITY_NAME_POISONING)
        device_id = device["id"] if device is not None else None
        cursor = await self._db.execute(
            """INSERT INTO home_alerts
               (alert_type, severity, title, detail, source_ip, source_mac,
                device_id, issue_key, device_count, risk_description,
                remediation, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)""",
            (
                AlertType.SECURITY_NAME_POISONING.value,
                severity.value,
                TITLE,
                json.dumps(detail, sort_keys=True),
                source_ip,
                source_mac,
                device_id,
                issue_key,
                _RISK,
                _REMEDIATION,
                now,
            ),
        )
        alert_id = cursor.lastrowid
        if alert_id is None:
            raise RuntimeError("Name-poisoning alert insert did not return an id")
        return _Pending(
            "alert.new",
            {
                "id": alert_id,
                "alert_type": AlertType.SECURITY_NAME_POISONING.value,
                "severity": severity.value,
                "title": TITLE,
                "source_ip": source_ip,
                "source_mac": source_mac,
                "device_id": device_id,
                "created_at": now,
                "incident_id": None,
                "read_at": None,
                "actioned_at": None,
                "detail": detail,
                "summary": summary(detail),
                "issue_key": issue_key,
                "alert_count": None,
                "device_count": 1,
            },
            issue_key,
        )

    async def _reactivate(
        self,
        existing: aiosqlite.Row,
        issue_key: str,
        detail: dict[str, Any],
        source_ip: str,
        source_mac: str | None,
        device: aiosqlite.Row | None,
    ) -> _Pending:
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
        return _Pending(
            "alert.updated",
            {
                "id": existing["id"],
                "alert_type": existing["alert_type"],
                "severity": existing["severity"],
                "title": existing["title"],
                "source_ip": source_ip,
                "source_mac": source_mac or existing["source_mac"],
                "device_id": device_id,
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
            issue_key,
        )


# -- Helpers -------------------------------------------------------------------


def summary(detail: dict[str, Any]) -> str:
    parts: list[str] = []
    name = detail.get("device_name")
    if name:
        parts.append(str(name)[:64])
    protocols = [
        _PROTOCOL_LABELS.get(str(protocol), str(protocol))
        for protocol in detail.get("protocols") or []
    ]
    if protocols:
        parts.append("answered over " + ", ".join(protocols))
    count = detail.get("confirmation_count")
    if isinstance(count, int) and count > 1:
        parts.append(f"confirmed {count} times")
    return "; ".join(parts)


def _device_detail(device: aiosqlite.Row | None) -> dict[str, Any]:
    if device is None:
        return {}
    keys = device.keys()
    detail: dict[str, Any] = {}
    name = None
    for key in ("custom_name", "hostname", "mac_address"):
        if key in keys and device[key]:
            name = str(device[key])[:128]
            break
    if name:
        detail["device_name"] = name
    for key in ("hostname", "vendor"):
        if key in keys and device[key]:
            detail[key] = str(device[key])[:128]
    if "trusted_scanner" in keys:
        detail["trusted_scanner"] = bool(device["trusted_scanner"])
    return detail


def _load(raw: object) -> dict[str, Any]:
    try:
        decoded = json.loads(raw) if isinstance(raw, str) else None
    except (TypeError, ValueError):
        decoded = None
    return decoded if isinstance(decoded, dict) else {}


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
