"""Known-device drift: an approved device starts offering a new service.

A camera that starts listening on a remote shell port, or a smart plug that
suddenly serves a web admin page, is the clearest sign a home network gives
that a device was taken over or reflashed. The scan already collects each
device's open ports every cycle; this monitor compares them with what the
device offered while the sensor learned it.

Rules (docs/specs/2026-12-02-known-device-drift.md):

1. Only devices whose trust status is ``approved``. A device that leaves
   approved trust loses its baseline and starts learning again when it is
   approved again. Unapproved devices already carry an open alert.
2. Never the sensor's own decoys. The scan loop already keeps decoy addresses
   and the sensor host out of inventory; this checks the decoy filter again.
3. A baseline first: at least ``BASELINE_MIN_SCANS`` conclusive scans spread
   over at least ``BASELINE_MIN_SPAN``. Every port seen open while learning is
   part of the baseline, so the first enrichment after upgrade stays quiet.
4. A port alerts only when it was conclusively closed in the baseline and is
   conclusively open in ``CONFIRM_SCANS`` consecutive conclusive scans. An
   inconclusive probe neither resets nor satisfies the count. A port the
   baseline never probed (a later release scans more ports) is learned
   quietly instead.

One alert per device, keyed ``drift:<device_id>``. A further new service
updates that alert and reactivates it if it was dismissed. The operator's
"Expected" action accepts the device's current ports as its baseline and
resolves the alert; a later new service opens a fresh one.

Closed ports and changed banners are recorded as ``device_port_events`` by the
device manager. They are shown as evidence and do not alert.

The outbound summary names services only. It never carries a MAC or IP
address, so the per-method Include Device Identifiers setting governs those
through ``source`` alone (issue #113).
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import aiosqlite

from squirrelops_home_sensor.alerts.types import AlertType, Severity
from squirrelops_home_sensor.devices.decoy_filter import is_decoy_device_ip
from squirrelops_home_sensor.security.port_risks import DriftPort, drift_port

logger = logging.getLogger(__name__)

BASELINE_MIN_SCANS = 3
BASELINE_MIN_SPAN = timedelta(hours=24)
CONFIRM_SCANS = 2

_RECENT_EVENTS = 10
_NAME_LIMIT = 64

RISK_DESCRIPTION = (
    "An approved device started accepting connections on a service it did not "
    "offer while SquirrelOps learned it. A firmware update or a setting changed "
    "in the vendor's app can do this. So can a device that was taken over or "
    "reflashed, which is why a new remote shell, file, or database service is "
    "graded High."
)
REMEDIATION = (
    "Check whether the device installed a firmware update or whether someone "
    "changed a setting in its app. If either explains the new service, mark it "
    "Expected. If neither does, disconnect the device or move it to an isolated "
    "network, then reset it to factory settings and update its firmware."
)
EXPECTED_NOTE = "Marked as expected; the device's current services are now its baseline"


def issue_key_for_device(device_id: int) -> str:
    return f"drift:{device_id}"


@dataclass(frozen=True)
class DevicePortObservation:
    """One device's port results from one completed scan."""

    device_id: int
    open_ports: frozenset[int]
    inconclusive_ports: frozenset[int]
    scanned_ports: frozenset[int]


@dataclass(frozen=True)
class AcceptResult:
    """What the operator's "Expected" action changed."""

    device_id: int
    baseline_ports: list[int]
    accepted_at: str
    resolved_alert_id: int | None


@dataclass
class _Baseline:
    device_id: int
    learning_started_at: str
    baseline_ports: set[int] = field(default_factory=set)
    observed_ports: set[int] = field(default_factory=set)
    candidate_ports: dict[int, int] = field(default_factory=dict)
    reported_ports: set[int] = field(default_factory=set)
    conclusive_scans: int = 0
    established_at: str | None = None
    alert_id: int | None = None
    accepted_by: str | None = None
    accepted_at: str | None = None

    @classmethod
    def from_row(cls, row: aiosqlite.Row) -> _Baseline:
        return cls(
            device_id=row["device_id"],
            learning_started_at=row["learning_started_at"],
            baseline_ports=_port_set(row["baseline_ports"]),
            observed_ports=_port_set(row["observed_ports"]),
            candidate_ports=_candidate_map(row["candidate_ports"]),
            reported_ports=_port_set(row["reported_ports"]),
            conclusive_scans=int(row["conclusive_scans"] or 0),
            established_at=row["established_at"],
            alert_id=row["alert_id"],
            accepted_by=row["accepted_by"],
            accepted_at=row["accepted_at"],
        )


class PortDriftMonitor:
    """Compare approved devices' conclusive port results with their baseline.

    Parameters
    ----------
    db:
        Open aiosqlite connection with schema V14+ and ``aiosqlite.Row`` rows.
    event_bus:
        Event bus for ``alert.new`` and ``alert.updated``. Its ordering lock
        serializes the monitor with Clear History and with the API's
        "Expected" action, which shares this class.
    clock:
        Returns the current UTC time. Injected by tests.
    """

    def __init__(
        self,
        *,
        db: aiosqlite.Connection,
        event_bus: Any,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._db = db
        self._bus = event_bus
        self._clock = clock or (lambda: datetime.now(UTC))

    # -- Scan path -------------------------------------------------------

    async def observe(self, observations: Iterable[DevicePortObservation]) -> int:
        """Apply one scan's observations. Returns the number of new alerts."""
        pending: list[tuple[str, dict[str, Any], str]] = []
        async with self._bus.serialized():
            try:
                for observation in observations:
                    await self._db.execute("SAVEPOINT port_drift_device")
                    try:
                        event = await self._observe_device(observation)
                    except Exception:
                        await self._db.execute("ROLLBACK TO SAVEPOINT port_drift_device")
                        await self._db.execute("RELEASE SAVEPOINT port_drift_device")
                        logger.exception(
                            "Drift analysis failed for device %d", observation.device_id
                        )
                        continue
                    await self._db.execute("RELEASE SAVEPOINT port_drift_device")
                    if event is not None:
                        pending.append(event)
                await self._db.commit()
            except Exception:
                await self._db.rollback()
                raise

        # Publish after releasing the ordering lock, as the security analyzer
        # does. A clear that ran first suppresses events for removed rows.
        for event_type, payload, source_id in pending:
            await self._bus.publish(event_type, payload, source_id=source_id)
        return sum(1 for event_type, _, _ in pending if event_type == "alert.new")

    async def _observe_device(
        self, observation: DevicePortObservation
    ) -> tuple[str, dict[str, Any], str] | None:
        device = await self._device_row(observation.device_id)
        if device is None:
            return None
        if device["trust_status"] != "approved" or await is_decoy_device_ip(
            self._db, device["ip_address"]
        ):
            await self._db.execute(
                "DELETE FROM device_port_baselines WHERE device_id = ?",
                (observation.device_id,),
            )
            return None

        conclusive = set(observation.scanned_ports - observation.inconclusive_ports)
        if not conclusive:
            return None
        open_now = set(observation.open_ports) - set(observation.inconclusive_ports)
        closed_now = conclusive - open_now
        now = self._clock()
        now_iso = _iso(now)

        baseline = await self._load(observation.device_id)
        if baseline is None:
            baseline = _Baseline(
                device_id=observation.device_id,
                learning_started_at=now_iso,
            )
        baseline.conclusive_scans += 1

        if baseline.established_at is None:
            baseline.baseline_ports |= open_now
            baseline.observed_ports |= conclusive
            learned_for = now - _parse_iso(baseline.learning_started_at)
            if (
                baseline.conclusive_scans >= BASELINE_MIN_SCANS
                and learned_for >= BASELINE_MIN_SPAN
            ):
                baseline.established_at = now_iso
            await self._save(baseline, now_iso)
            return None

        # A port the baseline never probed tells us nothing about change.
        unseen = conclusive - baseline.observed_ports
        baseline.observed_ports |= unseen
        baseline.baseline_ports |= unseen & open_now

        newly_reported: set[int] = set()
        for port in sorted(open_now - baseline.baseline_ports - baseline.reported_ports):
            count = baseline.candidate_ports.get(port, 0) + 1
            if count >= CONFIRM_SCANS:
                newly_reported.add(port)
                baseline.candidate_ports.pop(port, None)
            else:
                baseline.candidate_ports[port] = count
        for port in closed_now:
            baseline.candidate_ports.pop(port, None)

        event = None
        if newly_reported:
            baseline.reported_ports |= newly_reported
            event = await self._raise(device, baseline, newly_reported, now_iso)
        await self._save(baseline, now_iso)
        return event

    async def _raise(
        self,
        device: aiosqlite.Row,
        baseline: _Baseline,
        newly_reported: set[int],
        now_iso: str,
    ) -> tuple[str, dict[str, Any], str]:
        existing = await self._alert_row(baseline.alert_id)
        previous_detail = _load_detail(existing["detail"]) if existing is not None else {}
        reported_at = {
            service.get("port"): service.get("reported_at")
            for service in previous_detail.get("services", [])
            if isinstance(service, dict)
        }
        entries = _ordered(drift_port(port) for port in baseline.reported_ports)
        severity = max(entry.severity for entry in entries)
        name = _device_name(device)
        title = _title(name, entries)
        detail = {
            "device_id": device["id"],
            "device_name": name,
            "ip_address": device["ip_address"],
            "mac_address": device["mac_address"],
            "vendor": device["vendor"],
            "device_type": device["device_type"],
            "services": [
                {
                    "port": entry.port,
                    "protocol": "tcp",
                    "service_name": entry.service_name,
                    "drift_class": entry.drift_class.value,
                    "severity": entry.severity.value,
                    "reported_at": reported_at.get(entry.port) or now_iso,
                }
                for entry in entries
            ],
            "new_ports": sorted(newly_reported),
            "baseline_ports": sorted(baseline.baseline_ports),
            "baseline_established_at": baseline.established_at,
            "recent_port_events": await self._recent_events(device["id"]),
        }
        summary = _summary(entries)
        issue_key = issue_key_for_device(device["id"])

        if existing is not None:
            await self._db.execute(
                """UPDATE home_alerts
                   SET severity = ?, title = ?, detail = ?, source_ip = ?,
                       source_mac = ?, read_at = NULL, actioned_at = NULL
                   WHERE id = ?""",
                (
                    severity.value, title, json.dumps(detail, sort_keys=True),
                    device["ip_address"], device["mac_address"], existing["id"],
                ),
            )
            return (
                "alert.updated",
                _payload(
                    alert_id=existing["id"],
                    severity=severity,
                    title=title,
                    device=device,
                    created_at=existing["created_at"],
                    summary=summary,
                    issue_key=issue_key,
                ),
                f"device:{device['id']}",
            )

        cursor = await self._db.execute(
            """INSERT INTO home_alerts
               (alert_type, severity, title, detail, source_ip, source_mac,
                device_id, issue_key, device_count, risk_description,
                remediation, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)""",
            (
                AlertType.DEVICE_SERVICE_OPENED.value,
                severity.value,
                title,
                json.dumps(detail, sort_keys=True),
                device["ip_address"],
                device["mac_address"],
                device["id"],
                issue_key,
                RISK_DESCRIPTION,
                REMEDIATION,
                now_iso,
            ),
        )
        alert_id = cursor.lastrowid
        if alert_id is None:
            raise RuntimeError("Drift alert insert did not return an id")
        baseline.alert_id = alert_id
        return (
            "alert.new",
            _payload(
                alert_id=alert_id,
                severity=severity,
                title=title,
                device=device,
                created_at=now_iso,
                summary=summary,
                issue_key=issue_key,
            ),
            f"device:{device['id']}",
        )

    # -- Operator action -------------------------------------------------

    async def accept_current_ports(
        self, device_id: int, *, accepted_by: str | None
    ) -> AcceptResult | None:
        """Accept the device's current open ports as its baseline.

        Resolves the device's open drift alert, if any. Returns None when the
        device does not exist. ``accepted_by`` is the accepting client
        certificate fingerprint and is stored with the baseline only.
        """
        pending: tuple[str, dict[str, Any], str] | None = None
        async with self._bus.serialized():
            try:
                device = await self._device_row(device_id)
                if device is None:
                    return None
                now_iso = _iso(self._clock())
                cursor = await self._db.execute(
                    "SELECT port FROM device_open_ports WHERE device_id = ? ORDER BY port",
                    (device_id,),
                )
                current = [int(row[0]) for row in await cursor.fetchall()]

                baseline = await self._load(device_id)
                alert = await self._alert_row(baseline.alert_id if baseline else None)
                if alert is None:
                    alert = await self._latest_unresolved_alert(device_id)

                if baseline is not None:
                    baseline.baseline_ports = set(current)
                    baseline.observed_ports |= set(current)
                    baseline.candidate_ports = {}
                    baseline.reported_ports = set()
                    baseline.alert_id = None
                    baseline.accepted_by = accepted_by
                    baseline.accepted_at = now_iso
                    await self._save(baseline, now_iso)

                resolved_alert_id = None
                if alert is not None:
                    detail = _load_detail(alert["detail"])
                    detail.update(
                        {
                            "resolution": "expected",
                            "resolved_at": now_iso,
                            "accepted_ports": current,
                        }
                    )
                    await self._db.execute(
                        """UPDATE home_alerts
                           SET detail = ?, read_at = COALESCE(read_at, ?),
                               actioned_at = ?, action_note = ?
                           WHERE id = ?""",
                        (
                            json.dumps(detail, sort_keys=True),
                            now_iso, now_iso, EXPECTED_NOTE, alert["id"],
                        ),
                    )
                    resolved_alert_id = alert["id"]
                    refreshed = await self._alert_row(alert["id"])
                    if refreshed is None:
                        raise RuntimeError("Resolved drift alert disappeared mid-transaction")
                    pending = (
                        "alert.updated",
                        {
                            **_payload(
                                alert_id=refreshed["id"],
                                severity=Severity(refreshed["severity"]),
                                title=refreshed["title"],
                                device=device,
                                created_at=refreshed["created_at"],
                                summary=None,
                                issue_key=refreshed["issue_key"],
                            ),
                            "read_at": refreshed["read_at"],
                            "actioned_at": refreshed["actioned_at"],
                        },
                        f"device:{device_id}",
                    )
                await self._db.commit()
            except Exception:
                await self._db.rollback()
                raise

        if pending is not None:
            event_type, payload, source_id = pending
            await self._bus.publish(event_type, payload, source_id=source_id)
        return AcceptResult(
            device_id=device_id,
            baseline_ports=current,
            accepted_at=now_iso,
            resolved_alert_id=resolved_alert_id,
        )

    # -- Persistence -----------------------------------------------------

    async def _device_row(self, device_id: int) -> aiosqlite.Row | None:
        cursor = await self._db.execute(
            """SELECT d.id, d.ip_address, d.mac_address, d.hostname, d.vendor,
                      d.device_type, d.custom_name, t.status AS trust_status
               FROM devices d
               LEFT JOIN device_trust t ON t.device_id = d.id
               WHERE d.id = ?""",
            (device_id,),
        )
        return await cursor.fetchone()

    async def _load(self, device_id: int) -> _Baseline | None:
        cursor = await self._db.execute(
            "SELECT * FROM device_port_baselines WHERE device_id = ?", (device_id,)
        )
        row = await cursor.fetchone()
        return _Baseline.from_row(row) if row is not None else None

    async def _save(self, baseline: _Baseline, now_iso: str) -> None:
        await self._db.execute(
            """INSERT INTO device_port_baselines
               (device_id, baseline_ports, observed_ports, candidate_ports,
                reported_ports, conclusive_scans, learning_started_at,
                established_at, alert_id, accepted_by, accepted_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(device_id) DO UPDATE SET
                   baseline_ports = excluded.baseline_ports,
                   observed_ports = excluded.observed_ports,
                   candidate_ports = excluded.candidate_ports,
                   reported_ports = excluded.reported_ports,
                   conclusive_scans = excluded.conclusive_scans,
                   learning_started_at = excluded.learning_started_at,
                   established_at = excluded.established_at,
                   alert_id = excluded.alert_id,
                   accepted_by = excluded.accepted_by,
                   accepted_at = excluded.accepted_at,
                   updated_at = excluded.updated_at""",
            (
                baseline.device_id,
                json.dumps(sorted(baseline.baseline_ports)),
                json.dumps(sorted(baseline.observed_ports)),
                json.dumps({str(k): v for k, v in sorted(baseline.candidate_ports.items())}),
                json.dumps(sorted(baseline.reported_ports)),
                baseline.conclusive_scans,
                baseline.learning_started_at,
                baseline.established_at,
                baseline.alert_id,
                baseline.accepted_by,
                baseline.accepted_at,
                now_iso,
            ),
        )

    async def _alert_row(self, alert_id: int | None) -> aiosqlite.Row | None:
        if alert_id is None:
            return None
        cursor = await self._db.execute(
            "SELECT * FROM home_alerts WHERE id = ? AND alert_type = ?",
            (alert_id, AlertType.DEVICE_SERVICE_OPENED.value),
        )
        return await cursor.fetchone()

    async def _latest_unresolved_alert(self, device_id: int) -> aiosqlite.Row | None:
        cursor = await self._db.execute(
            """SELECT * FROM home_alerts
               WHERE issue_key = ? AND alert_type = ?
               ORDER BY id DESC LIMIT 1""",
            (issue_key_for_device(device_id), AlertType.DEVICE_SERVICE_OPENED.value),
        )
        row = await cursor.fetchone()
        if row is None or _load_detail(row["detail"]).get("resolution"):
            return None
        return row

    async def _recent_events(self, device_id: int) -> list[dict[str, Any]]:
        cursor = await self._db.execute(
            """SELECT port, protocol, change, service_name, observed_at
               FROM device_port_events
               WHERE device_id = ?
               ORDER BY observed_at DESC, id DESC
               LIMIT ?""",
            (device_id, _RECENT_EVENTS),
        )
        return [
            {
                "port": row["port"],
                "protocol": row["protocol"],
                "change": row["change"],
                "service_name": row["service_name"],
                "observed_at": row["observed_at"],
            }
            for row in await cursor.fetchall()
        ]


# -- Helpers -------------------------------------------------------------------


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _parse_iso(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _port_set(raw: object) -> set[int]:
    try:
        decoded = json.loads(raw) if isinstance(raw, str) else []
    except (json.JSONDecodeError, TypeError, ValueError):
        return set()
    if not isinstance(decoded, list):
        return set()
    return {
        int(value) for value in decoded
        if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 65536
    }


def _candidate_map(raw: object) -> dict[int, int]:
    try:
        decoded = json.loads(raw) if isinstance(raw, str) else {}
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}
    if not isinstance(decoded, dict):
        return {}
    result: dict[int, int] = {}
    for key, value in decoded.items():
        try:
            port = int(key)
        except (TypeError, ValueError):
            continue
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            result[port] = value
    return result


def _load_detail(raw: object) -> dict[str, Any]:
    try:
        decoded = json.loads(raw) if isinstance(raw, str) else None
    except (json.JSONDecodeError, TypeError, ValueError):
        decoded = None
    return decoded if isinstance(decoded, dict) else {}


def _ordered(entries: Iterable[DriftPort]) -> list[DriftPort]:
    """Most severe first, then by port, so the title leads with what matters."""
    return sorted(entries, key=lambda entry: (-_rank(entry.severity), entry.port))


def _rank(severity: Severity) -> int:
    return [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL].index(severity)


def _device_name(device: aiosqlite.Row) -> str:
    """Operator name, then hostname, then vendor and type.

    Never the MAC or IP address: the name goes into the title, which every
    delivery method sends whatever its identifier setting.
    """
    for key in ("custom_name", "hostname"):
        value = device[key]
        if isinstance(value, str) and value.strip():
            return value.strip()[:_NAME_LIMIT]
    parts = [
        value for value in (device["vendor"], device["device_type"])
        if isinstance(value, str) and value.strip() and value != "unknown"
    ]
    if parts:
        return " ".join(parts)[:_NAME_LIMIT]
    return "An approved device"


def _title(name: str, entries: list[DriftPort]) -> str:
    names = [entry.service_name for entry in entries]
    if len(names) == 1:
        offered = names[0]
    elif len(names) == 2:
        offered = f"{names[0]} and {names[1]}"
    else:
        more = len(names) - 2
        offered = f"{names[0]}, {names[1]} and {more} more service{'s' if more > 1 else ''}"
    return f"{name} started offering {offered}"


def _summary(entries: list[DriftPort]) -> str:
    services = ", ".join(
        f"{entry.service_name} on {entry.port}/tcp ({entry.severity.value})"
        for entry in entries
    )
    return f"New services on an approved device: {services}"


def _payload(
    *,
    alert_id: int,
    severity: Severity,
    title: str,
    device: aiosqlite.Row,
    created_at: str,
    summary: str | None,
    issue_key: str,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": alert_id,
        "alert_type": AlertType.DEVICE_SERVICE_OPENED.value,
        "severity": severity.value,
        "title": title,
        "source_ip": device["ip_address"],
        "source_mac": device["mac_address"],
        "device_id": device["id"],
        "created_at": created_at,
        "incident_id": None,
        "read_at": None,
        "actioned_at": None,
        "issue_key": issue_key,
        "alert_count": None,
        "device_count": 1,
    }
    if summary is not None:
        payload["summary"] = summary
    return payload
