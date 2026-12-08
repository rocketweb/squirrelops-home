"""Internet exposure audit: the ports the router forwards from the internet.

Home devices open ports to the internet on their own. A camera, a game
console, or a NAS asks the router for a mapping through UPnP, the router
grants it, and nobody is told. This audit reads the gateway's UPnP port
mapping table on its own schedule (``ExposureAuditScheduler``, every 30
minutes by default), names the device behind each mapping, and alerts when a
new one appears.

Rules (squirrelops/docs/home-specs/2026-12-02-internet-exposure-audit.md):

1. Read only, and only the verified gateway (``network.upnp_igd``). The
   product never changes a mapping and never asks for the public address.
   Nothing is sent unless the helper verified the gateway address and Router
   Guard's gateway pin is intact (``RouterGuardGatewayCheck``).
2. The first complete read is a review, not a storm: the mappings that exist
   then make one grouped alert, ``exposure:review``. Only mappings that appear
   afterwards alert individually, grouped by ``exposure:<proto>:<port>``.
3. A mapping to the sensor host or one of its decoys is ``exposure:sensor``,
   High, and cannot be marked Expected.
4. High for remote shell, remote desktop, file, database, and camera stream
   ports (``port_risks.is_high_risk_exposure``) and for an unapproved or
   unknown device; Medium otherwise.
5. "Expected" is keyed on WAN service, device, protocol, and internal port,
   so a changed external port or a renewed lease does not alert again. A
   device the inventory does not know is keyed on its address until the
   inventory names it. The router forwards to an address, so when that
   address comes to lead to a different device (a DHCP change, a device newly
   named, the sensor or a decoy), the old row ends and the forward is a new
   mapping: Expected never passes from one device to another.
   A gateway with several internet connections lists a table for each WAN
   connection service. Every row is keyed on the service it came from as well
   as on what the router keys it on, so two services may use one external
   port for different destinations and both are seen. The same forward
   through a second WAN service is a second way in from the internet: a new
   exposure that alerts, and Expected never passes from one service to
   another. A row from before services were told apart (V24) keeps Expected
   when it is adopted only if the gateway has that one WAN service; on any
   other gateway the operator confirms it again.
6. A mapping is gone only after ``REMOVAL_CONFIRM_READS`` consecutive complete
   reads without it. An incomplete read never removes anything. An alert
   closes when its last entry is gone or accepted.
7. Router-wide Low findings: the router accepts UPnP mappings at all
   (``exposure:upnp-enabled``), and it answers NAT-PMP or PCP, whose mappings
   no third party can list (``exposure:natpmp-enabled``). Each resolves after
   ``LOW_FINDING_MISSES`` consecutive audits without it.

Privacy: the mapping description is text the device chose. It is stored
locally and shown in the app, and never enters a title or summary. Titles and
summaries name services and counts only, so no device name, MAC, or IP reaches
an outbound channel whatever its Include Device Identifiers setting (#113).
Alert payloads carry no ``source_ip``, ``source_mac``, or ``device_id``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

import aiosqlite

from squirrelops_home_sensor.alerts.types import AlertType, Severity
from squirrelops_home_sensor.db.coordinator import transaction as write_transaction
from squirrelops_home_sensor.devices.decoy_filter import is_decoy_device_ip
from squirrelops_home_sensor.events.types import EventType
from squirrelops_home_sensor.network.upnp_igd import (
    GatewayDiscovery,
    PortMappingEntry,
    PortMappingTable,
    WanConnectionService,
    distinct_identities,
)
from squirrelops_home_sensor.security.network_identity import (
    ALERT_TYPE_FOR_KIND,
    ISSUE_KEY_FOR_KIND,
    compare,
)
from squirrelops_home_sensor.security.network_identity import (
    GATEWAY as GATEWAY_PIN_KIND,
)
from squirrelops_home_sensor.security.port_risks import drift_port, is_high_risk_exposure

logger = logging.getLogger(__name__)

REMOVAL_CONFIRM_READS = 2
LOW_FINDING_MISSES = 3
AUDIT_DEADLINE_SECONDS = 120.0
# The Squirrel Scouts default the audit ran on before it had its own timer.
DEFAULT_AUDIT_INTERVAL_MINUTES = 30
AUDIT_INITIAL_DELAY_SECONDS = 30.0
SCHEDULER_STOP_TIMEOUT_SECONDS = 10.0
REMOVED_RETENTION = timedelta(days=90)

ISSUE_REVIEW = "exposure:review"
ISSUE_SENSOR = "exposure:sensor"
ISSUE_UPNP = "exposure:upnp-enabled"
ISSUE_NATPMP = "exposure:natpmp-enabled"

FLAG_SENSOR = "sensor_or_decoy"
FLAG_UNKNOWN = "unknown_device"
FLAG_UNAPPROVED = "unapproved_device"

_NAME_LIMIT = 64
_SUMMARY_SERVICES = 3
_ALERT_TYPE = AlertType.SECURITY_INTERNET_EXPOSURE.value

MAPPING_RISK = (
    "Your router forwards this port from the internet to a device on your "
    "network, so anyone on the internet can try to connect to it. Remote "
    "shell, remote desktop, file, database, and camera services are the ones "
    "attackers look for first. A device usually opens a forward itself through "
    "UPnP, without telling you."
)
MAPPING_REMEDIATION = (
    "If you did not set this up on purpose, remove it. Turn off remote access "
    "or port forwarding in the device's own app (look for Remote Access, Cloud "
    "Access, or UPnP), or turn off UPnP in your router's admin page, usually "
    "under Advanced or NAT settings, then restart the device. If you need to "
    "reach the device from outside, the vendor's cloud app or a VPN is safer "
    "than a forwarded port. If you meant to forward it, mark it Expected."
)
REVIEW_RISK = (
    "This is the first time SquirrelOps read your router's port forwards. Each "
    "one below lets anyone on the internet try to connect to a device on your "
    "network. Devices usually open these themselves through UPnP, without "
    "telling you. From now on SquirrelOps alerts on each new one."
)
SENSOR_RISK = (
    "Your router forwards a port from the internet to the SquirrelOps sensor "
    "or one of its decoys. Decoys are meant to be found by someone already "
    "inside your network. Open to the internet, they draw scanners from "
    "everywhere, bury real alerts, and tell the world what the sensor is."
)
SENSOR_REMEDIATION = (
    "Remove the forward in your router's admin page, or turn off UPnP there. "
    "A forward to the sensor or a decoy cannot be marked Expected."
)
UPNP_RISK = (
    "Your router lets any device on your network open ports to the internet "
    "through UPnP, without asking you. SquirrelOps reads and reports those "
    "forwards, but a compromised device can use the same feature."
)
UPNP_REMEDIATION = (
    "If nothing on your network needs it, turn off UPnP in your router's admin "
    "page. Some game consoles and video calling apps use it. If you keep it on, "
    "SquirrelOps reports each port a device opens."
)
NATPMP_RISK = (
    "Your router lets devices open ports without asking, and it does not "
    "report which ones. It answers NAT-PMP or PCP, which let any device open a "
    "port to the internet. Unlike UPnP, neither protocol lets SquirrelOps list "
    "the ports that are open, so a clean audit on this router is not proof "
    "that nothing is exposed."
)
NATPMP_REMEDIATION = (
    "If nothing on your network needs it, turn off NAT-PMP (sometimes called "
    "PCP or Port Mapping Protocol) in your router's admin page."
)

_SEVERITY_RANK = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


def issue_key_for(protocol: str, internal_port: int) -> str:
    return f"exposure:{protocol}:{internal_port}"


# -- Inputs and results ----------------------------------------------------------


@dataclass(frozen=True)
class GatewayContext:
    """The verified gateway and the sensor's own address on the LAN."""

    gateway_ip: str
    sensor_ip: str


@dataclass(frozen=True)
class RouterReport:
    """What one audit learned from the gateway.

    ``igd_found`` is None when the audit did not look, True when the gateway
    announced a WAN connection service, and False when it did not. ``table``
    is the merged read of every service, or None when there was nothing to
    read. ``natpmp`` is None when the probe did not run.
    """

    igd_found: bool | None
    table: PortMappingTable | None
    natpmp: bool | None


@dataclass(frozen=True)
class RecordResult:
    new_alerts: int
    updated_alerts: int
    # The gateway stopped being vouched for before the read was applied.
    gateway_unverified: bool = False


@dataclass(frozen=True)
class AcceptResult:
    mapping_id: int
    accepted_at: str
    resolved_alert_ids: list[int]
    updated_alert_ids: list[int]


@dataclass(frozen=True)
class AuditOutcome:
    status: str
    new_alerts: int = 0


class MappingNotFoundError(LookupError):
    """No port mapping with that id."""


class SensorMappingNotAcceptableError(ValueError):
    """A forward to the sensor or a decoy needs a setting, not "Expected"."""


# -- The ledger ------------------------------------------------------------------


@dataclass
class _State:
    established_at: str | None = None
    last_run_at: str | None = None
    last_status: str | None = None
    last_read_complete: int | None = None
    upnp_active: int | None = None
    upnp_misses: int = 0
    upnp_alert_id: int | None = None
    natpmp_active: int | None = None
    natpmp_misses: int = 0
    natpmp_alert_id: int | None = None


@dataclass
class _Pending:
    events: list[tuple[str, dict[str, Any], str]] = field(default_factory=list)
    new_alerts: int = 0
    updated_alerts: int = 0


class ExposureLedger:
    """Persist what the router reports and keep the exposure alerts current.

    Parameters
    ----------
    db:
        Open aiosqlite connection with schema V24+ (``port_mappings.wan_service``)
        and ``aiosqlite.Row`` rows.
    event_bus:
        Event bus for ``alert.new`` and ``alert.updated``. Its write
        transactions serialize the ledger with Clear History and with the
        API's "Expected" action, which shares this class.
    clock:
        Returns the current UTC time. Injected by tests.
    sensor_ip:
        The sensor host's LAN address. A mapping to it is ``exposure:sensor``.
        Decoy addresses are looked up in the database.
    """

    def __init__(
        self,
        *,
        db: aiosqlite.Connection,
        event_bus: Any,
        clock: Callable[[], datetime] | None = None,
        sensor_ip: str | None = None,
    ) -> None:
        self._db = db
        self._bus = event_bus
        self._clock = clock or (lambda: datetime.now(UTC))
        self._sensor_ip = sensor_ip

    # -- Recording a read ----------------------------------------------------

    async def record(
        self,
        report: RouterReport,
        *,
        status: str = "ok",
        gateway_still_trusted: Callable[[], Awaitable[bool]] | None = None,
    ) -> RecordResult:
        """Apply one audit's findings. Returns how many alerts it raised.

        Every entry in ``report.table`` must name the WAN service it came
        from (``PortMappingEntry.wan_service``); the audit sets it.

        ``gateway_still_trusted`` is asked again inside the write
        transaction, before anything is applied: Router Guard may have
        found the gateway changed while the audit was talking to it. If it
        no longer vouches for the gateway, the read is discarded and the
        run is recorded as ``gateway_unverified``.
        """
        if report.table is not None and any(not e.wan_service for e in report.table.entries):
            raise ValueError("Every port mapping entry must name its WAN service")
        pending = _Pending()
        # The alert rows and their events are one write transaction, which
        # Clear History cannot interleave with. A cancelled audit rolls back whole.
        async with self._bus.transaction(self._db) as transaction:
            now_iso = _iso(self._clock())
            state = await self._load_state()
            if gateway_still_trusted is not None and not await gateway_still_trusted():
                state.last_run_at = now_iso
                state.last_status = "gateway_unverified"
                await self._save_state(state, now_iso)
                return RecordResult(0, 0, gateway_unverified=True)
            table = report.table

            if table is not None:
                seen, new_ids, touched = await self._apply_table(table, now_iso)
                establishing = table.complete and state.established_at is None
                if establishing:
                    state.established_at = now_iso
                    await self._discard_unconfirmed(seen, now_iso)
                    await self._raise_review(seen, now_iso, pending)
                elif state.established_at is not None:
                    await self._raise_new(new_ids, now_iso, pending)
                for alert_id in sorted(touched):
                    await self._refresh_alert(alert_id, now_iso, pending)
                state.last_read_complete = 1 if table.complete else 0

            await self._observe_low(
                state, "upnp", report.igd_found, ISSUE_UPNP, now_iso, pending
            )
            await self._observe_low(
                state, "natpmp", report.natpmp, ISSUE_NATPMP, now_iso, pending
            )
            await self._purge_removed(now_iso)

            state.last_run_at = now_iso
            state.last_status = status
            await self._save_state(state, now_iso)
            for event_type, payload, source_id in pending.events:
                await transaction.publish(event_type, payload, source_id=source_id)
        return RecordResult(pending.new_alerts, pending.updated_alerts)

    async def record_status(self, status: str) -> None:
        """Record an audit that stopped before it read the router."""
        # One write transaction: a scheduler stop that cancels the audit
        # mid-write rolls it back whole.
        async with write_transaction(self._db):
            now_iso = _iso(self._clock())
            state = await self._load_state()
            state.last_run_at = now_iso
            state.last_status = status
            await self._save_state(state, now_iso)

    async def _apply_table(
        self, table: PortMappingTable, now_iso: str
    ) -> tuple[set[int], list[int], set[int]]:
        """Upsert this read's mappings. Returns (seen ids, new ids, touched alerts).

        A row is found by its WAN service and by what the router keys a
        mapping on within one service: protocol, external port, internal
        address, and internal port. A row recorded before the ledger kept WAN
        services apart (``wan_service`` NULL, schema before V24) is adopted by
        the first entry in this read with the same router key: it takes that
        entry's service and carries on. Its acceptance carries on only when
        that service is the gateway's one and only WAN service, as far as the
        audit can tell. Otherwise the operator may have approved the forward
        on another connection, so the adopted row loses its acceptance and is
        reported again, once, for them to confirm. A legacy row no entry
        adopts is missed like any other.
        """
        cursor = await self._db.execute(
            "SELECT * FROM port_mappings WHERE removed_at IS NULL"
        )
        rows = [dict(row) for row in await cursor.fetchall()]
        active = {_key(row): row for row in rows if row["wan_service"] is not None}
        legacy = {_key4(row): row for row in rows if row["wan_service"] is None}
        # Which services list each router key in this read.
        listed_by: dict[tuple[str, int, str, int], set[str]] = {}
        for entry in table.entries:
            if entry.enabled and entry.wan_service:
                listed_by.setdefault(
                    (entry.protocol, entry.external_port, entry.internal_client,
                     entry.internal_port),
                    set(),
                ).add(entry.wan_service)
        seen: set[int] = set()
        new_ids: list[int] = []
        touched: set[int] = set()

        for entry in table.entries:
            if not entry.enabled:
                continue
            key = (
                entry.wan_service, entry.protocol, entry.external_port,
                entry.internal_client, entry.internal_port,
            )
            row = active.get(key)
            if row is None:
                row = legacy.pop(key[1:], None)
                if row is not None:
                    sole_service = table.wan_services is not None and (
                        set(table.wan_services) == listed_by[key[1:]] == {entry.wan_service}
                    )
                    if await self._adopt_legacy(
                        row, entry.wan_service, keep_acceptance=sole_service, touched=touched
                    ):
                        new_ids.append(row["id"])
                    active[key] = row
            device = await self._device_for_ip(entry.internal_client)
            device_id = device["id"] if device is not None else None
            sensor_target = await self._is_sensor_target(entry.internal_client)
            if row is not None and row["id"] in seen:
                continue
            if row is not None and _same_target(row, device_id, sensor_target):
                await self._db.execute(
                    """UPDATE port_mappings
                       SET last_seen = ?, missed_reads = 0, description = ?
                       WHERE id = ?""",
                    (now_iso, entry.description, row["id"]),
                )
                seen.add(row["id"])
                continue
            if row is not None:
                # The router forwards to an address, and the address now
                # leads somewhere else: another device after a DHCP change, a
                # device the inventory has just named, or the sensor or one
                # of its decoys. The row and its acceptance belong to what was
                # there before, so it ends here and the forward is recorded
                # as a new mapping for whatever holds the address now.
                await self._db.execute(
                    "UPDATE port_mappings SET removed_at = ? WHERE id = ?",
                    (now_iso, row["id"]),
                )
                if row.get("alert_id") is not None:
                    touched.add(row["alert_id"])

            accepted_at, accepted_by = (None, None)
            if not sensor_target:
                accepted_at, accepted_by = await self._inherited_acceptance(
                    entry.wan_service, device_id, entry.internal_client,
                    entry.protocol, entry.internal_port,
                )
            cursor = await self._db.execute(
                """INSERT INTO port_mappings
                   (wan_service, protocol, external_port, internal_ip, internal_port,
                    device_id, description, accepted_at, accepted_by, first_seen,
                    last_seen, sensor_target)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    entry.wan_service, entry.protocol, entry.external_port,
                    entry.internal_client, entry.internal_port, device_id,
                    entry.description, accepted_at, accepted_by, now_iso, now_iso,
                    int(sensor_target),
                ),
            )
            mapping_id = cursor.lastrowid
            if mapping_id is None:
                raise RuntimeError("Port mapping insert did not return an id")
            active[key] = {"id": mapping_id}
            seen.add(mapping_id)
            if accepted_at is None:
                new_ids.append(mapping_id)

        if table.complete:
            for row in [*active.values(), *legacy.values()]:
                if row["id"] in seen:
                    continue
                missed = int(row.get("missed_reads") or 0) + 1
                removed_at = now_iso if missed >= REMOVAL_CONFIRM_READS else None
                await self._db.execute(
                    "UPDATE port_mappings SET missed_reads = ?, removed_at = ? WHERE id = ?",
                    (missed, removed_at, row["id"]),
                )
                if removed_at is not None and row.get("alert_id") is not None:
                    touched.add(row["alert_id"])
        return seen, new_ids, touched

    async def _adopt_legacy(
        self,
        row: dict[str, Any],
        wan_service: str,
        *,
        keep_acceptance: bool,
        touched: set[int],
    ) -> bool:
        """Give a pre-V24 row the WAN service that lists it.

        Without ``keep_acceptance`` an accepted row loses its acceptance and
        leaves the alert that reported it, and True is returned: the row is
        to be reported afresh for the operator to confirm.
        """
        if keep_acceptance or row["accepted_at"] is None:
            await self._db.execute(
                "UPDATE port_mappings SET wan_service = ? WHERE id = ?",
                (wan_service, row["id"]),
            )
            row["wan_service"] = wan_service
            return False
        logger.info(
            "Port mapping %d was approved before the sensor told WAN connections "
            "apart and is listed where that approval may not apply; it is reported "
            "again for confirmation",
            row["id"],
        )
        await self._db.execute(
            """UPDATE port_mappings
               SET wan_service = ?, accepted_at = NULL, accepted_by = NULL, alert_id = NULL
               WHERE id = ?""",
            (wan_service, row["id"]),
        )
        if row["alert_id"] is not None:
            touched.add(row["alert_id"])
        row.update(wan_service=wan_service, accepted_at=None, accepted_by=None, alert_id=None)
        return True

    async def _discard_unconfirmed(self, seen: set[int], now_iso: str) -> None:
        """Mappings from reads before the first complete one that it did not list.

        They were never reported. Closing them now means that if they come
        back, they are news, not a silent continuation of an unreviewed row.
        """
        cursor = await self._db.execute(
            "SELECT id FROM port_mappings WHERE removed_at IS NULL AND alert_id IS NULL"
        )
        for row in await cursor.fetchall():
            if row["id"] not in seen:
                await self._db.execute(
                    "UPDATE port_mappings SET removed_at = ? WHERE id = ?",
                    (now_iso, row["id"]),
                )

    async def _raise_review(self, seen: set[int], now_iso: str, pending: _Pending) -> None:
        ids = await self._unreported(seen)
        if not ids:
            return
        await self._create_alert(ISSUE_REVIEW, ids, now_iso, pending)

    async def _raise_new(self, new_ids: list[int], now_iso: str, pending: _Pending) -> None:
        groups: dict[str, list[int]] = {}
        for mapping_id in await self._unreported(set(new_ids)):
            row = await self._mapping(mapping_id)
            if row is None:
                continue
            issue = (
                ISSUE_SENSOR if row["sensor_target"]
                else issue_key_for(row["protocol"], row["internal_port"])
            )
            groups.setdefault(issue, []).append(mapping_id)

        for issue, ids in groups.items():
            existing = await self._open_alert(issue)
            if existing is None:
                await self._create_alert(issue, ids, now_iso, pending)
                continue
            await self._db.executemany(
                "UPDATE port_mappings SET alert_id = ? WHERE id = ?",
                [(existing["id"], mapping_id) for mapping_id in ids],
            )
            # A new exposure is news even if the operator dismissed the alert.
            await self._db.execute(
                "UPDATE home_alerts SET read_at = NULL WHERE id = ?", (existing["id"],)
            )
            await self._refresh_alert(existing["id"], now_iso, pending, notify=True)

    async def _unreported(self, ids: set[int]) -> list[int]:
        """Active, unaccepted, not-yet-reported mappings among ``ids``, in order."""
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        cursor = await self._db.execute(
            f"""SELECT id FROM port_mappings
                WHERE id IN ({placeholders})
                  AND removed_at IS NULL
                  AND accepted_at IS NULL
                  AND alert_id IS NULL
                ORDER BY id""",
            sorted(ids),
        )
        return [row["id"] for row in await cursor.fetchall()]

    # -- Alerts --------------------------------------------------------------

    async def _create_alert(
        self, issue: str, mapping_ids: list[int], now_iso: str, pending: _Pending
    ) -> None:
        cursor = await self._db.execute(
            """INSERT INTO home_alerts
               (alert_type, severity, title, detail, issue_key, device_count,
                risk_description, remediation, created_at)
               VALUES (?, ?, ?, '{}', ?, 0, ?, ?, ?)""",
            (
                _ALERT_TYPE,
                Severity.MEDIUM.value,
                "Port open to the internet",
                issue,
                REVIEW_RISK if issue == ISSUE_REVIEW
                else SENSOR_RISK if issue == ISSUE_SENSOR
                else MAPPING_RISK,
                SENSOR_REMEDIATION if issue == ISSUE_SENSOR else MAPPING_REMEDIATION,
                now_iso,
            ),
        )
        alert_id = cursor.lastrowid
        if alert_id is None:
            raise RuntimeError("Exposure alert insert did not return an id")
        await self._db.executemany(
            "UPDATE port_mappings SET alert_id = ? WHERE id = ?",
            [(alert_id, mapping_id) for mapping_id in mapping_ids],
        )
        rendered = await self._render(alert_id, issue, now_iso)
        await self._write(alert_id, rendered)
        row = await self._required_alert(alert_id)
        pending.events.append(("alert.new", _payload(row, rendered), f"issue:{issue}"))
        pending.new_alerts += 1

    async def _refresh_alert(
        self,
        alert_id: int,
        now_iso: str,
        pending: _Pending,
        *,
        notify: bool = False,
    ) -> bool:
        """Re-render an alert from its mappings. Returns True when it resolved.

        An alert that gained a mapping publishes an update (``notify``). One
        that resolved publishes an update with its lifecycle timestamps set,
        which delivery methods skip and the app applies. Losing some entries
        but not all is a silent refresh, as the port risk analyzer does, so a
        shrinking alert never pages anyone.
        """
        row = await self._alert(alert_id)
        if row is None:
            return False
        detail = _load(row["detail"])
        was_resolved = bool(detail.get("resolved_at"))
        rendered = await self._render(alert_id, row["issue_key"], now_iso, detail)
        resolves = rendered.active == 0 and not was_resolved
        if resolves:
            rendered.detail["resolved_at"] = now_iso
            await self._write(alert_id, rendered, resolved_at=now_iso)
        else:
            if was_resolved:
                rendered.detail["resolved_at"] = detail["resolved_at"]
            await self._write(alert_id, rendered)
        if resolves or (notify and not was_resolved):
            refreshed = await self._required_alert(alert_id)
            pending.events.append(
                ("alert.updated", _payload(refreshed, rendered), f"issue:{row['issue_key']}")
            )
            pending.updated_alerts += 1
        return resolves

    async def _write(
        self, alert_id: int, rendered: _Rendered, *, resolved_at: str | None = None
    ) -> None:
        if resolved_at is None:
            await self._db.execute(
                """UPDATE home_alerts
                   SET severity = ?, title = ?, detail = ?, device_count = ?
                   WHERE id = ?""",
                (
                    rendered.severity.value, rendered.title,
                    json.dumps(rendered.detail, sort_keys=True),
                    rendered.device_count, alert_id,
                ),
            )
            return
        await self._db.execute(
            """UPDATE home_alerts
               SET severity = ?, title = ?, detail = ?, device_count = 0,
                   read_at = COALESCE(read_at, ?),
                   actioned_at = COALESCE(actioned_at, ?),
                   action_note = COALESCE(action_note, ?)
               WHERE id = ?""",
            (
                rendered.severity.value, rendered.title,
                json.dumps(rendered.detail, sort_keys=True),
                resolved_at, resolved_at, rendered.resolution_note, alert_id,
            ),
        )

    async def _render(
        self,
        alert_id: int,
        issue: str,
        now_iso: str,
        previous: dict[str, Any] | None = None,
    ) -> _Rendered:
        cursor = await self._db.execute(
            "SELECT * FROM port_mappings WHERE alert_id = ? ORDER BY id", (alert_id,)
        )
        rows = [dict(row) for row in await cursor.fetchall()]
        entries = [await self._entry(row) for row in rows]
        moved = False
        for row in rows:
            if await self._moved_on(row):
                moved = True
                break
        active = [entry for entry in entries if entry["state"] == "active"]
        graded = active or entries
        severity = max(
            (Severity(entry["severity"]) for entry in graded),
            key=_SEVERITY_RANK.__getitem__,
            default=Severity.MEDIUM,
        )
        device_keys = {entry["device_id"] or entry["internal_ip"] for entry in active}
        accepted_only = not active and entries and all(
            entry["state"] == "accepted" for entry in entries
        )
        title, summary = _describe(issue, active, entries, moved=moved)
        detail: dict[str, Any] = {
            "issue_key": issue,
            "mappings": entries,
            "active_count": len(active),
            "device_count": len(device_keys),
        }
        if issue.startswith("exposure:") and issue.count(":") == 2:
            _, protocol, port = issue.split(":")
            detail.update(
                protocol=protocol,
                internal_port=int(port),
                service_name=_service_label(protocol, int(port)),
            )
        return _Rendered(
            title=title,
            summary=summary,
            severity=severity,
            detail=detail,
            device_count=len(device_keys),
            active=len(active),
            resolution_note=(
                "Marked as expected" if accepted_only
                else "Automatically resolved: these forwards are gone or now reach a different device"
                if moved
                else "Automatically resolved: the router no longer forwards these ports"
            ),
        )

    async def _moved_on(self, row: dict[str, Any]) -> bool:
        """Whether this row ended because its address now leads elsewhere.

        ``_apply_table`` ends such a row and records the same forward as a new
        row in the same read, so the successor's ``first_seen`` is the old
        row's ``removed_at``. A forward that went away and later came back
        is a different read, so it never matches.
        """
        if row["removed_at"] is None:
            return False
        cursor = await self._db.execute(
            """SELECT 1 FROM port_mappings
               WHERE id > ? AND first_seen = ? AND wan_service IS ? AND protocol = ?
                 AND external_port = ? AND internal_ip = ? AND internal_port = ?
               LIMIT 1""",
            (
                row["id"], row["removed_at"], row["wan_service"], row["protocol"],
                row["external_port"], row["internal_ip"], row["internal_port"],
            ),
        )
        return await cursor.fetchone() is not None

    async def _entry(self, row: dict[str, Any]) -> dict[str, Any]:
        device = await self._device(row["device_id"]) if row["device_id"] is not None else None
        flags: list[str] = []
        if row["sensor_target"]:
            flags.append(FLAG_SENSOR)
        elif device is None:
            flags.append(FLAG_UNKNOWN)
        elif device["trust_status"] != "approved":
            flags.append(FLAG_UNAPPROVED)
        severity = (
            Severity.HIGH
            if flags or (row["protocol"] == "tcp" and is_high_risk_exposure(row["internal_port"]))
            else Severity.MEDIUM
        )
        state = (
            "accepted" if row["accepted_at"]
            else "removed" if row["removed_at"]
            else "active"
        )
        return {
            "mapping_id": row["id"],
            "wan_service": row["wan_service"],
            "protocol": row["protocol"],
            "external_port": row["external_port"],
            "internal_ip": row["internal_ip"],
            "internal_port": row["internal_port"],
            "device_id": row["device_id"],
            "device_name": _device_name(device) if device is not None else (
                "This sensor or a decoy" if row["sensor_target"] else "Unknown device"
            ),
            "trust_status": device["trust_status"] if device is not None else None,
            "service_name": _service_label(row["protocol"], row["internal_port"]),
            "severity": severity.value,
            "flags": flags,
            "description": row["description"],
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "accepted_at": row["accepted_at"],
            "removed_at": row["removed_at"],
            "state": state,
            "can_mark_expected": state == "active" and not row["sensor_target"],
        }

    async def _open_alert(self, issue: str) -> aiosqlite.Row | None:
        cursor = await self._db.execute(
            """SELECT * FROM home_alerts
               WHERE alert_type = ? AND issue_key = ? AND device_count > 0
                 AND actioned_at IS NULL
               ORDER BY id DESC LIMIT 1""",
            (_ALERT_TYPE, issue),
        )
        return await cursor.fetchone()

    async def _required_alert(self, alert_id: int) -> aiosqlite.Row:
        """An alert this transaction just wrote; its absence is a bug."""
        row = await self._alert(alert_id)
        if row is None:
            raise RuntimeError(f"Exposure alert {alert_id} disappeared mid-transaction")
        return row

    async def _alert(self, alert_id: int) -> aiosqlite.Row | None:
        cursor = await self._db.execute(
            "SELECT * FROM home_alerts WHERE id = ? AND alert_type = ?",
            (alert_id, _ALERT_TYPE),
        )
        return await cursor.fetchone()

    # -- Router-wide Low findings --------------------------------------------

    async def _observe_low(
        self,
        state: _State,
        name: str,
        observed: bool | None,
        issue: str,
        now_iso: str,
        pending: _Pending,
    ) -> None:
        if observed is None:
            return
        active_attr, misses_attr, alert_attr = (
            f"{name}_active", f"{name}_misses", f"{name}_alert_id"
        )
        active = getattr(state, active_attr)
        if observed:
            setattr(state, misses_attr, 0)
            if active == 1:
                return
            setattr(state, active_attr, 1)
            alert_id = await self._create_low_alert(issue, now_iso, pending)
            setattr(state, alert_attr, alert_id)
            return

        if active != 1:
            setattr(state, active_attr, 0)
            return
        misses = getattr(state, misses_attr) + 1
        setattr(state, misses_attr, misses)
        if misses < LOW_FINDING_MISSES:
            return
        setattr(state, active_attr, 0)
        setattr(state, misses_attr, 0)
        alert_id = getattr(state, alert_attr)
        setattr(state, alert_attr, None)
        if alert_id is not None:
            await self._resolve_low_alert(alert_id, issue, now_iso, pending)

    async def _create_low_alert(self, issue: str, now_iso: str, pending: _Pending) -> int:
        title, summary, risk, remediation = _low_text(issue)
        detail = {"issue_key": issue, "summary": summary}
        cursor = await self._db.execute(
            """INSERT INTO home_alerts
               (alert_type, severity, title, detail, issue_key, device_count,
                risk_description, remediation, created_at)
               VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)""",
            (
                _ALERT_TYPE, Severity.LOW.value, title,
                json.dumps(detail, sort_keys=True), issue, risk, remediation, now_iso,
            ),
        )
        alert_id = cursor.lastrowid
        if alert_id is None:
            raise RuntimeError("Exposure finding insert did not return an id")
        row = await self._required_alert(alert_id)
        pending.events.append(
            ("alert.new", _low_payload(row, summary), f"issue:{issue}")
        )
        pending.new_alerts += 1
        return alert_id

    async def _resolve_low_alert(
        self, alert_id: int, issue: str, now_iso: str, pending: _Pending
    ) -> None:
        row = await self._alert(alert_id)
        if row is None:
            return
        detail = _load(row["detail"])
        detail["resolved_at"] = now_iso
        title = (
            "Resolved: the router no longer offers UPnP port mapping"
            if issue == ISSUE_UPNP
            else "Resolved: the router no longer answers NAT-PMP or PCP"
        )
        await self._db.execute(
            """UPDATE home_alerts
               SET title = ?, detail = ?, read_at = COALESCE(read_at, ?),
                   actioned_at = COALESCE(actioned_at, ?),
                   action_note = COALESCE(action_note, ?)
               WHERE id = ?""",
            (
                title, json.dumps(detail, sort_keys=True), now_iso, now_iso,
                "Automatically resolved after repeated audits", alert_id,
            ),
        )
        refreshed = await self._required_alert(alert_id)
        pending.events.append(
            ("alert.updated", _low_payload(refreshed, None), f"issue:{issue}")
        )
        pending.updated_alerts += 1

    # -- Operator action -----------------------------------------------------

    async def accept(self, mapping_id: int, *, accepted_by: str | None) -> AcceptResult:
        """Mark a mapping Expected.

        Acceptance is keyed on WAN service, device (or address, for an
        unknown device), protocol, and internal port: every active mapping
        with that key is accepted, and later mappings with it are accepted as
        they appear. The same forward through another WAN service is not
        covered. ``accepted_by`` is the accepting client certificate
        fingerprint.
        """
        pending = _Pending()
        resolved: list[int] = []
        updated: list[int] = []
        async with self._bus.transaction(self._db) as transaction:
            row = await self._mapping(mapping_id)
            if row is None:
                raise MappingNotFoundError(mapping_id)
            if row["sensor_target"]:
                raise SensorMappingNotAcceptableError(mapping_id)
            now_iso = _iso(self._clock())
            device_clause, device_args = _accept_key_clause(row["device_id"], row["internal_ip"])
            cursor = await self._db.execute(
                f"""SELECT id, alert_id FROM port_mappings
                    WHERE removed_at IS NULL AND accepted_at IS NULL
                      AND sensor_target = 0 AND wan_service IS ?
                      AND protocol = ? AND internal_port = ? AND {device_clause}""",
                (row["wan_service"], row["protocol"], row["internal_port"], *device_args),
            )
            matches = [dict(match) for match in await cursor.fetchall()]
            if row["accepted_at"] is None and all(m["id"] != mapping_id for m in matches):
                matches.append({"id": mapping_id, "alert_id": row["alert_id"]})
            await self._db.executemany(
                "UPDATE port_mappings SET accepted_at = ?, accepted_by = ? WHERE id = ?",
                [(now_iso, accepted_by, match["id"]) for match in matches],
            )
            for alert_id in sorted({m["alert_id"] for m in matches if m["alert_id"] is not None}):
                if await self._refresh_alert(alert_id, now_iso, pending):
                    resolved.append(alert_id)
                else:
                    updated.append(alert_id)
            accepted_at = now_iso if matches else row["accepted_at"]
            for event_type, payload, source_id in pending.events:
                await transaction.publish(event_type, payload, source_id=source_id)
        return AcceptResult(
            mapping_id=mapping_id,
            accepted_at=accepted_at,
            resolved_alert_ids=resolved,
            updated_alert_ids=updated,
        )

    # -- Status --------------------------------------------------------------

    async def status(self) -> dict[str, Any]:
        """Every mapping the router reports now, and the router-wide findings."""
        state = await self._load_state()
        cursor = await self._db.execute(
            "SELECT * FROM port_mappings WHERE removed_at IS NULL ORDER BY id"
        )
        mappings = [await self._entry(dict(row)) for row in await cursor.fetchall()]
        return {
            "established_at": state.established_at,
            "last_run_at": state.last_run_at,
            "last_status": state.last_status,
            "last_read_complete": (
                None if state.last_read_complete is None else bool(state.last_read_complete)
            ),
            "upnp_enabled": None if state.upnp_active is None else bool(state.upnp_active),
            "natpmp_enabled": None if state.natpmp_active is None else bool(state.natpmp_active),
            "mappings": mappings,
        }

    # -- Persistence ---------------------------------------------------------

    async def _load_state(self) -> _State:
        cursor = await self._db.execute("SELECT * FROM exposure_audit_state WHERE id = 1")
        row = await cursor.fetchone()
        if row is None:
            return _State()
        return _State(
            established_at=row["established_at"],
            last_run_at=row["last_run_at"],
            last_status=row["last_status"],
            last_read_complete=row["last_read_complete"],
            upnp_active=row["upnp_active"],
            upnp_misses=int(row["upnp_misses"] or 0),
            upnp_alert_id=row["upnp_alert_id"],
            natpmp_active=row["natpmp_active"],
            natpmp_misses=int(row["natpmp_misses"] or 0),
            natpmp_alert_id=row["natpmp_alert_id"],
        )

    async def _save_state(self, state: _State, now_iso: str) -> None:
        await self._db.execute(
            """INSERT INTO exposure_audit_state
               (id, established_at, last_run_at, last_status, last_read_complete,
                upnp_active, upnp_misses, upnp_alert_id,
                natpmp_active, natpmp_misses, natpmp_alert_id, updated_at)
               VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                   established_at = excluded.established_at,
                   last_run_at = excluded.last_run_at,
                   last_status = excluded.last_status,
                   last_read_complete = excluded.last_read_complete,
                   upnp_active = excluded.upnp_active,
                   upnp_misses = excluded.upnp_misses,
                   upnp_alert_id = excluded.upnp_alert_id,
                   natpmp_active = excluded.natpmp_active,
                   natpmp_misses = excluded.natpmp_misses,
                   natpmp_alert_id = excluded.natpmp_alert_id,
                   updated_at = excluded.updated_at""",
            (
                state.established_at, state.last_run_at, state.last_status,
                state.last_read_complete,
                state.upnp_active, state.upnp_misses, await self._live(state.upnp_alert_id),
                state.natpmp_active, state.natpmp_misses, await self._live(state.natpmp_alert_id),
                now_iso,
            ),
        )

    async def _live(self, alert_id: int | None) -> int | None:
        """The alert id if its row still exists (Clear History may have run)."""
        if alert_id is None:
            return None
        return alert_id if await self._alert(alert_id) is not None else None

    async def _purge_removed(self, now_iso: str) -> None:
        """Drop long-gone, never-accepted rows so a churning table stays bounded.

        Accepted rows are kept: they carry the operator's decision forward to
        the next mapping with the same device, protocol, and internal port.
        """
        cutoff = _iso(_parse_iso(now_iso) - REMOVED_RETENTION)
        await self._db.execute(
            """DELETE FROM port_mappings
               WHERE removed_at IS NOT NULL AND removed_at < ?
                 AND accepted_at IS NULL""",
            (cutoff,),
        )

    async def _mapping(self, mapping_id: int) -> aiosqlite.Row | None:
        cursor = await self._db.execute(
            "SELECT * FROM port_mappings WHERE id = ?", (mapping_id,)
        )
        return await cursor.fetchone()

    async def _inherited_acceptance(
        self,
        wan_service: str,
        device_id: int | None,
        internal_ip: str,
        protocol: str,
        internal_port: int,
    ) -> tuple[str | None, str | None]:
        """An earlier acceptance for this WAN service, device, protocol, and port.

        A row recorded before V24 has no WAN service and keeps its acceptance
        only when it is adopted on a gateway with that one service
        (``_apply_table``): otherwise the sensor cannot tell which connection
        it was on.
        """
        device_clause, device_args = _accept_key_clause(device_id, internal_ip)
        cursor = await self._db.execute(
            f"""SELECT accepted_at, accepted_by FROM port_mappings
                WHERE accepted_at IS NOT NULL AND sensor_target = 0 AND wan_service = ?
                  AND protocol = ? AND internal_port = ? AND {device_clause}
                ORDER BY accepted_at DESC LIMIT 1""",
            (wan_service, protocol, internal_port, *device_args),
        )
        row = await cursor.fetchone()
        return (row["accepted_at"], row["accepted_by"]) if row is not None else (None, None)

    async def _device_for_ip(self, ip: str) -> aiosqlite.Row | None:
        cursor = await self._db.execute(
            "SELECT id FROM devices WHERE ip_address = ? ORDER BY last_seen DESC, id DESC LIMIT 1",
            (ip,),
        )
        return await cursor.fetchone()

    async def _device(self, device_id: int) -> aiosqlite.Row | None:
        cursor = await self._db.execute(
            """SELECT d.id, d.hostname, d.vendor, d.device_type, d.custom_name,
                      t.status AS trust_status
               FROM devices d
               LEFT JOIN device_trust t ON t.device_id = d.id
               WHERE d.id = ?""",
            (device_id,),
        )
        return await cursor.fetchone()

    async def _is_sensor_target(self, ip: str) -> bool:
        if self._sensor_ip is not None and ip == self._sensor_ip:
            return True
        return await is_decoy_device_ip(self._db, ip)


# -- The audit -----------------------------------------------------------------


class _MappingReader(Protocol):
    async def read_port_mappings(self, service: WanConnectionService) -> PortMappingTable: ...


class InternetExposureAudit:
    """Ask the gateway what it forwards, then hand the answer to the ledger.

    Parameters
    ----------
    ledger:
        The ``ExposureLedger`` that records results and raises alerts.
    gateway:
        Returns the verified gateway and sensor address, or None when the
        sensor has not verified its LAN (the audit then sends nothing).
    discover:
        Runs one SSDP search and reports the gateway's WAN connection
        services and how many LAN hosts answered
        (``SSDPScanner.gateway_services``).
    client_factory:
        Builds a mapping reader pinned to the gateway (``IGDClient``).
    nat_pmp_probe:
        Answers whether the gateway speaks NAT-PMP or PCP, or None to skip.
    gateway_pin_intact:
        Called with the gateway address the audit is about to ask. Returns
        False unless Router Guard vouches for that gateway
        (``RouterGuardGatewayCheck``). The audit then sends nothing, because
        the address it would trust may belong to an impostor.
    """

    def __init__(
        self,
        *,
        ledger: ExposureLedger,
        gateway: Callable[[], GatewayContext | None],
        discover: Callable[[str], Awaitable[GatewayDiscovery]],
        client_factory: Callable[[str], _MappingReader],
        nat_pmp_probe: Callable[[str, str], Awaitable[bool]] | None,
        gateway_pin_intact: Callable[[str], Awaitable[bool]] | None = None,
        deadline_seconds: float = AUDIT_DEADLINE_SECONDS,
    ) -> None:
        self._ledger = ledger
        self._gateway = gateway
        self._discover = discover
        self._client_factory = client_factory
        self._nat_pmp_probe = nat_pmp_probe
        self._gateway_pin_intact = gateway_pin_intact
        self._deadline = deadline_seconds
        self._lock = asyncio.Lock()

    async def run(self) -> AuditOutcome:
        """One audit. Never raises for a router problem; logs and records it."""
        async with self._lock:
            context = self._gateway()
            if context is None:
                await self._ledger.record_status("no_gateway")
                return AuditOutcome("no_gateway")
            if self._gateway_pin_intact is not None and not await self._gateway_pin_intact(
                context.gateway_ip
            ):
                logger.warning("Internet exposure audit skipped: the gateway pin is not intact")
                await self._ledger.record_status("gateway_unverified")
                return AuditOutcome("gateway_unverified")

            try:
                async with asyncio.timeout(self._deadline):
                    report, status = await self._query(context)
            except TimeoutError:
                logger.warning("Internet exposure audit timed out after %.0fs", self._deadline)
                await self._ledger.record_status("timeout")
                return AuditOutcome("timeout")
            except Exception:
                # A router or socket problem must not look like a clean audit,
                # and must not change what the ledger already knows.
                logger.exception("Internet exposure audit failed before reading the router")
                await self._ledger.record_status("error")
                return AuditOutcome("error")

            if status == "discovery_silent":
                logger.warning(
                    "Internet exposure audit heard no SSDP answer from any LAN host; "
                    "the router's UPnP state is unknown"
                )
            elif status == "description_unreadable":
                logger.warning(
                    "Internet exposure audit could not read the gateway's UPnP "
                    "description; the router's UPnP state is unknown"
                )
            pin_intact = self._gateway_pin_intact
            result = await self._ledger.record(
                report,
                status=status,
                gateway_still_trusted=(
                    None
                    if pin_intact is None
                    else lambda: pin_intact(context.gateway_ip)
                ),
            )
            if result.gateway_unverified:
                logger.warning(
                    "Internet exposure audit discarded: the gateway pin stopped "
                    "being intact while the router was read"
                )
                return AuditOutcome("gateway_unverified")
            return AuditOutcome(status, result.new_alerts)

    async def _query(self, context: GatewayContext) -> tuple[RouterReport, str]:
        discovery = await self._discover(context.gateway_ip)
        table: PortMappingTable | None = None
        if discovery.services:
            client = self._client_factory(context.gateway_ip)
            services = distinct_identities(discovery.services)
            table = _merge(
                [(service, await client.read_port_mappings(service)) for service in services]
            )
            if table.refused and not table.answered:
                table = None
            elif table.complete and not discovery.complete:
                # A description the gateway offered could not be read, and it
                # may hold a WAN service this read never asked. What was read
                # still counts, but it cannot prove a mapping went away.
                table = replace(table, complete=False)
            if table is not None:
                table = replace(
                    table,
                    wan_services=(
                        tuple(service.identity for service in services)
                        if discovery.complete
                        else None
                    ),
                )
        natpmp = None
        if self._nat_pmp_probe is not None:
            natpmp = await self._nat_pmp_probe(context.gateway_ip, context.sensor_ip)

        if discovery.services:
            return RouterReport(igd_found=True, table=table, natpmp=natpmp), "ok"
        if not discovery.complete:
            # The gateway offered a description and the sensor could not
            # read it: it could not look, which is not "UPnP is off". The
            # NAT-PMP answer is a separate exchange with a gateway the sensor
            # can reach, so it still counts.
            return (
                RouterReport(igd_found=None, table=None, natpmp=natpmp),
                "description_unreadable",
            )
        if discovery.lan_audible:
            # Other hosts answered and the gateway, read in full, offered no
            # WAN service.
            return RouterReport(igd_found=False, table=None, natpmp=natpmp), "no_upnp"
        # Nobody answered: the sensor could not hear the LAN, which says
        # nothing about the router. A silent NAT-PMP probe on the same path
        # proves nothing either; an answer still counts.
        if natpmp is False:
            natpmp = None
        return RouterReport(igd_found=None, table=None, natpmp=natpmp), "discovery_silent"


class RouterGuardGatewayCheck:
    """Whether Router Guard vouches for the gateway the audit is about to ask.

    Intact means all of these hold:

    * Router Guard holds a gateway pin. A first-use pin the operator has not
      confirmed counts: it is what the sensor has trusted since it first saw
      the network. No pin means Router Guard has not seen the gateway yet, or
      saw it contested before it could pin, so nothing vouches for it.
    * The pin is for this address. A pin for another gateway says nothing
      about this one.
    * No Router Guard gateway alert is open. Both a changed gateway (a new
      MAC or address) and a contested one (several MACs) keep one open until
      the network matches the pin again or the operator accepts the change.
      The alert is in the database, so it holds across a restart.
    * The latest gateway observation this run, if there is one, matches the
      pin. This covers a change whose alert was removed by Clear History.

    An unknown observation (the gateway did not answer ARP, the ARP inventory
    was degraded) is not evidence either way. Router Guard neither raises nor
    clears on one, so the last conclusion stands: intact stays intact, and an
    open alert keeps the audit stopped. A pin that cannot be read counts as
    not intact.
    """

    def __init__(self, monitor: Any, db: aiosqlite.Connection) -> None:
        self._monitor = monitor
        self._db = db

    async def __call__(self, gateway_ip: str) -> bool:
        problem = await self.problem(gateway_ip)
        if problem is not None:
            logger.warning("Router Guard does not vouch for the gateway: %s", problem)
            return False
        return True

    async def problem(self, gateway_ip: str) -> str | None:
        """Why the pin is not intact for ``gateway_ip``, or None when it is."""
        try:
            pin = await self._monitor.store.active(GATEWAY_PIN_KIND)
        except Exception:
            logger.exception("Could not read the gateway pin")
            return "the gateway pin could not be read"
        if pin is None:
            return "Router Guard has not pinned the gateway yet"
        if not _same_address(pin.value.get("ip"), gateway_ip):
            return "Router Guard pinned a different gateway address"
        if await self._gateway_alert_open():
            return "Router Guard reports the gateway changed or is contested"
        latest = self._monitor.latest_observation(GATEWAY_PIN_KIND)
        if latest is not None and latest.value is not None:
            if compare(GATEWAY_PIN_KIND, pin.value, latest.value).entries:
                return "the latest gateway observation does not match the pin"
        return None

    async def _gateway_alert_open(self) -> bool:
        cursor = await self._db.execute(
            """SELECT 1 FROM home_alerts
               WHERE alert_type = ? AND issue_key = ? AND device_count > 0
               LIMIT 1""",
            (
                ALERT_TYPE_FOR_KIND[GATEWAY_PIN_KIND].value,
                ISSUE_KEY_FOR_KIND[GATEWAY_PIN_KIND],
            ),
        )
        return await cursor.fetchone() is not None


def _same_address(left: object, right: object) -> bool:
    try:
        return ipaddress.ip_address(str(left)) == ipaddress.ip_address(str(right))
    except ValueError:
        return False


class ExposureAuditScheduler:
    """Run the audit on its own timer, whatever Squirrel Scouts is doing.

    The first audit waits for the first completed scan, so Router Guard has
    observed the gateway (and pinned it on first use) before the audit asks
    whether the pin is intact, then for ``initial_delay_seconds``. After that
    it runs every ``interval_seconds``. An audit that raises is logged and the
    schedule continues. ``stop`` lets an audit in progress finish for up to
    ``stop_timeout_seconds``, then cancels it.
    """

    def __init__(
        self,
        run: Callable[[], Awaitable[object]],
        event_bus: Any,
        *,
        interval_seconds: float = DEFAULT_AUDIT_INTERVAL_MINUTES * 60.0,
        initial_delay_seconds: float = AUDIT_INITIAL_DELAY_SECONDS,
        stop_timeout_seconds: float = SCHEDULER_STOP_TIMEOUT_SECONDS,
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("The exposure audit interval must be positive")
        self._run = run
        self._bus = event_bus
        self._interval = float(interval_seconds)
        self._initial_delay = max(0.0, float(initial_delay_seconds))
        self._stop_timeout = float(stop_timeout_seconds)
        self._first_scan = asyncio.Event()
        self._shutdown = asyncio.Event()
        self._subscription: Any = None
        self._task: asyncio.Task[None] | None = None

    @property
    def interval_seconds(self) -> float:
        return self._interval

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def start(self) -> None:
        if self.running:
            return
        self._shutdown.clear()
        self._subscription = self._bus.subscribe(
            [EventType.SYSTEM_SCAN_COMPLETE], self._on_scan_complete
        )
        self._task = asyncio.create_task(self._loop(), name="internet-exposure-audit")
        logger.info(
            "Internet exposure audit scheduled every %.0f minutes after the first scan",
            self._interval / 60,
        )

    async def stop(self) -> None:
        self._shutdown.set()
        if self._subscription is not None:
            self._bus.unsubscribe(self._subscription)
            self._subscription = None
        task, self._task = self._task, None
        if task is None:
            return
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=self._stop_timeout)
        except TimeoutError:
            logger.warning(
                "Internet exposure audit did not stop in %.0fs; cancelling it",
                self._stop_timeout,
            )
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        except asyncio.CancelledError:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            raise

    async def _on_scan_complete(self, event: dict[str, Any]) -> None:
        self._first_scan.set()

    async def _wait(self, event: asyncio.Event, timeout: float | None) -> bool:
        """Wait for ``event`` or shutdown. Returns False on shutdown."""
        waiters = [asyncio.ensure_future(self._shutdown.wait())]
        if event is not self._shutdown:
            waiters.append(asyncio.ensure_future(event.wait()))
        try:
            await asyncio.wait(waiters, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for waiter in waiters:
                waiter.cancel()
            await asyncio.gather(*waiters, return_exceptions=True)
        return not self._shutdown.is_set()

    async def _loop(self) -> None:
        if not await self._wait(self._first_scan, None):
            return
        if not await self._wait(self._shutdown, self._initial_delay):
            return
        while not self._shutdown.is_set():
            try:
                await self._run()
            except Exception:
                logger.exception("Internet exposure audit failed")
            if not await self._wait(self._shutdown, self._interval):
                return


def _merge(
    reads: Iterable[tuple[WanConnectionService, PortMappingTable]],
) -> PortMappingTable:
    """One table from every WAN service's read; complete only if each was.

    Each entry is tagged with the identity of the service that listed it.
    Two services are separate tables: one may forward an external port to
    the NAS and another the same port to the sensor, so nothing is merged
    across services. Only an exact repeat (same service, protocol, external
    port, internal address, and internal port) is dropped, which is what a
    router that declares two versions of one service at one control URL
    returns.
    """
    reads = list(reads)
    tables = [table for _, table in reads]
    entries: list[PortMappingEntry] = []
    seen: set[tuple[str, str, int, str, int]] = set()
    for service, table in reads:
        for entry in table.entries:
            tagged = replace(entry, wan_service=service.identity)
            key = (
                tagged.wan_service, tagged.protocol, tagged.external_port,
                tagged.internal_client, tagged.internal_port,
            )
            if key not in seen:
                seen.add(key)
                entries.append(tagged)
    return PortMappingTable(
        entries=tuple(entries),
        complete=bool(tables) and all(table.complete for table in tables),
        answered=any(table.answered for table in tables),
        refused=any(table.refused for table in tables),
    )


# -- Rendering -----------------------------------------------------------------


@dataclass
class _Rendered:
    title: str
    summary: str
    severity: Severity
    detail: dict[str, Any]
    device_count: int
    active: int
    resolution_note: str


def _service_label(protocol: str, port: int) -> str:
    if protocol == "tcp":
        name = drift_port(port).service_name
        if not name.startswith("port "):
            return name
    return f"Port {port}/{protocol}"


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _describe(
    issue: str,
    active: list[dict[str, Any]],
    entries: list[dict[str, Any]],
    *,
    moved: bool = False,
) -> tuple[str, str]:
    """Title and outbound summary. Services and counts only, never identities.

    ``moved`` means at least one entry ended because its address now leads
    to a different device, so "no longer open" would not be true.
    """
    devices = len({entry["device_id"] or entry["internal_ip"] for entry in active})
    if issue == ISSUE_REVIEW:
        if not active and moved:
            return (
                "Resolved: no port from the review reaches the same device",
                "The router no longer forwards any port from the first review to the "
                "device it reached then. Some now reach a different device.",
            )
        if not active:
            return (
                "Resolved: no ports from the review are open to the internet",
                "The router no longer forwards any port from the first review.",
            )
        count = len(active)
        verb = "is" if count == 1 else "are"
        services = [
            f"{entry['service_name']} ({entry['internal_port']}/{entry['protocol']})"
            for entry in active[:_SUMMARY_SERVICES]
        ]
        more = count - len(services)
        listed = ", ".join(services) + (f" and {more} more" if more else "")
        return (
            f"{_plural(count, 'port')} {verb} open to the internet",
            f"{_plural(count, 'port')} {verb} forwarded from the internet: {listed}.",
        )
    if issue == ISSUE_SENSOR:
        if not active:
            return (
                "Resolved: no port forward reaches the sensor",
                "The router no longer forwards a port to the sensor or a decoy.",
            )
        return (
            "A port forward from the internet reaches the sensor or a decoy",
            f"{_plural(len(active), 'port forward')} from the internet "
            f"{'reaches' if len(active) == 1 else 'reach'} the sensor host or one of its decoys.",
        )

    sample = active[0] if active else (entries[0] if entries else None)
    if sample is None:
        label, port, protocol = "A port", 0, "tcp"
    else:
        label, port, protocol = sample["service_name"], sample["internal_port"], sample["protocol"]
    if not active and moved:
        return (
            f"Resolved: {label} no longer reaches the same device",
            f"The router no longer forwards {label} to the device it reached before. "
            "It now reaches a different device.",
        )
    if not active:
        return (
            f"Resolved: {label} is no longer open to the internet",
            f"The router no longer forwards {label} from the internet.",
        )
    where = label if label.startswith("Port ") else f"{label} ({port}/{protocol})"
    return (
        f"{label} open to the internet on {_plural(devices, 'device')}",
        f"{where} is forwarded from the internet to {_plural(devices, 'device')}.",
    )


def _low_text(issue: str) -> tuple[str, str, str, str]:
    if issue == ISSUE_UPNP:
        return (
            "Router lets devices open ports with UPnP",
            "The router accepts UPnP port mappings from devices on the network.",
            UPNP_RISK,
            UPNP_REMEDIATION,
        )
    return (
        "Router lets devices open ports without reporting them",
        "The router answers NAT-PMP or PCP, so devices can open ports it does not list.",
        NATPMP_RISK,
        NATPMP_REMEDIATION,
    )


def _payload(row: aiosqlite.Row, rendered: _Rendered) -> dict[str, Any]:
    return {
        "id": row["id"],
        "alert_type": _ALERT_TYPE,
        "severity": rendered.severity.value,
        "title": rendered.title,
        "summary": rendered.summary,
        "source_ip": None,
        "source_mac": None,
        "device_id": None,
        "created_at": row["created_at"],
        "incident_id": None,
        "read_at": row["read_at"],
        "actioned_at": row["actioned_at"],
        "issue_key": row["issue_key"],
        "alert_count": None,
        "device_count": row["device_count"],
    }


def _low_payload(row: aiosqlite.Row, summary: str | None) -> dict[str, Any]:
    payload = {
        "id": row["id"],
        "alert_type": _ALERT_TYPE,
        "severity": row["severity"],
        "title": row["title"],
        "source_ip": None,
        "source_mac": None,
        "device_id": None,
        "created_at": row["created_at"],
        "incident_id": None,
        "read_at": row["read_at"],
        "actioned_at": row["actioned_at"],
        "issue_key": row["issue_key"],
        "alert_count": None,
        "device_count": 0,
    }
    if summary is not None:
        payload["summary"] = summary
    return payload


def _device_name(device: aiosqlite.Row) -> str:
    """Operator name, then hostname, then vendor and type. Never an address."""
    for key in ("custom_name", "hostname"):
        value = device[key]
        if isinstance(value, str) and value.strip():
            return value.strip()[:_NAME_LIMIT]
    parts = [
        value for value in (device["vendor"], device["device_type"])
        if isinstance(value, str) and value.strip() and value != "unknown"
    ]
    return " ".join(parts)[:_NAME_LIMIT] if parts else "A device"


def _accept_key_clause(device_id: int | None, internal_ip: str) -> tuple[str, tuple[Any, ...]]:
    """Rows for the same device: the same device id, or, for a device the
    inventory does not know, the same address with no device.

    The two never mix. An acceptance given while the address had no known
    device does not pass to a device the inventory later finds there, and an
    acceptance for a known device does not pass to its old address.
    """
    if device_id is None:
        return "(device_id IS NULL AND internal_ip = ?)", (internal_ip,)
    return "device_id = ?", (device_id,)


def _same_target(row: dict[str, Any], device_id: int | None, sensor_target: bool) -> bool:
    """Whether an active row still describes what its address leads to now."""
    return row["device_id"] == device_id and bool(row["sensor_target"]) == sensor_target


def _key4(row: dict[str, Any]) -> tuple[str, int, str, int]:
    """What the router keys a mapping on within one WAN service."""
    return (row["protocol"], row["external_port"], row["internal_ip"], row["internal_port"])


def _key(row: dict[str, Any]) -> tuple[str | None, str, int, str, int]:
    """A row's identity in the ledger: its WAN service and router key."""
    return (row["wan_service"], *_key4(row))


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _load(raw: object) -> dict[str, Any]:
    try:
        decoded = json.loads(raw) if isinstance(raw, str) else None
    except (json.JSONDecodeError, TypeError, ValueError):
        decoded = None
    return decoded if isinstance(decoded, dict) else {}
