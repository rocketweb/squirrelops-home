"""Decoy alert handler -- converts decoy events into alerts.

Subscribes to ``decoy.trip`` and ``decoy.credential_trip`` events on the
event bus. For actionable events it:

1. Inserts a ``home_alerts`` row and its ``alert.new`` event in one
   transaction, so the ``AlertDispatcher`` can deliver notifications (Slack,
   APNS, log) even if the sensor stops before subscribers hear of it.
2. Groups the alert into an incident via ``IncidentGrouper``.

Every connection is still written to ``decoy_connections`` and reflected in
the service counter. Protocol-defined automatic discovery traffic is kept as
forensic evidence without being promoted to an intrusion alert.
"""

from __future__ import annotations

import asyncio
import json
import logging
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

import aiosqlite

from squirrelops_home_sensor.alerts.bait_followed import BaitFollowedRecorder
from squirrelops_home_sensor.alerts.types import (
    AlertType,
    Severity,
    severity_for_alert_type,
)
from squirrelops_home_sensor.db.queries import (
    get_credential_by_value,
    increment_decoy_connection_count,
    increment_decoy_credential_trip_count,
    insert_decoy_connection,
    mark_credential_tripped,
)
from squirrelops_home_sensor.decoys.session import TripPayload
from squirrelops_home_sensor.events.attribution import observed_hardware
from squirrelops_home_sensor.selftest.registry import (
    ProbeOutcome,
    ProbeRegistry,
    ProbeTicket,
)

logger = logging.getLogger(__name__)

_IPP_DISCOVERY_PATHS = frozenset({"/ipp/print"})
_MAX_RECENT_CONNECTIONS = 50
# Honey-name lookups waiting to be recorded. One worker records them in order;
# past this a new one is dropped and counted. Its event stays in the event log.
_MAX_QUEUED_BAIT_EVENTS = 256


# -- Protocols for dependency injection ------------------------------------

class EventBusProtocol(Protocol):
    async def publish(self, event_type: str, payload: dict[str, Any], source_id: str | None = None) -> int: ...
    def subscribe(self, event_types: list[str], callback: Any) -> Any: ...
    def transaction(self, db: aiosqlite.Connection) -> AbstractAsyncContextManager[Any]: ...


class IncidentGrouperProtocol(Protocol):
    async def process_alert(
        self,
        alert_id: int,
        *,
        source_event_seq: int,
    ) -> None: ...


@dataclass(frozen=True)
class _AlertDraft:
    alert_type: AlertType
    severity: Severity
    title: str
    detail: dict[str, Any]
    source_ip: Any
    source_mac: str | None
    device_id: int | None
    decoy_id: Any
    dest_port: Any
    created_at: str


# -- Handler ---------------------------------------------------------------

class DecoyAlertHandler:
    """Converts decoy trip events into persisted alerts.

    Parameters
    ----------
    db:
        Open aiosqlite connection.
    event_bus:
        The sensor event bus for subscribing and publishing.
    incident_grouper:
        Groups alerts by source IP into incidents.  May be ``None`` to
        skip incident grouping.

    The device behind a connection is named by the hardware address its
    producer recorded when the connection arrived (``source_hardware``); see
    ``_source_device``. The handler never consults the scan cache itself:
    by the time a trip is processed, a newer sweep may have given the address
    to another device.
    """

    def __init__(
        self,
        *,
        db: aiosqlite.Connection,
        event_bus: EventBusProtocol,
        incident_grouper: IncidentGrouperProtocol | None = None,
        probe_registry: ProbeRegistry | None = None,
    ) -> None:
        self._db = db
        self._event_bus = event_bus
        self._incident_grouper = incident_grouper
        self._bait_followed = BaitFollowedRecorder(
            db=db, event_bus=event_bus, incident_grouper=incident_grouper
        )
        self._probe_registry = probe_registry
        # EventBus schedules subscriber callbacks independently. Serialize the
        # read-modify-write alert path so a fast port scan cannot race several
        # "first" alerts into the database.
        self._event_lock = asyncio.Lock()
        # Honey-name lookups arrive at the rate a LAN device chooses to send
        # them, so they wait in a bounded queue for one worker rather than as
        # a task each behind ``_event_lock``.
        self._bait_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(
            maxsize=_MAX_QUEUED_BAIT_EVENTS
        )
        self._bait_worker: asyncio.Task[None] | None = None
        self._bait_closed = False
        self._unlogged_bait_drops = 0
        # Honey-name lookups dropped because the queue was full.
        self.dropped_lookups = 0

    def subscribe_to(self, event_bus: EventBusProtocol) -> None:
        """Subscribe to decoy events on the given event bus."""
        event_bus.subscribe(
            ["decoy.trip", "decoy.credential_trip"],
            self._on_decoy_event,
        )
        event_bus.subscribe(["decoy.bait_followed"], self._enqueue_bait_followed)

    async def stop(self) -> None:
        """Record the honey-name lookups already queued, then end the worker."""
        self._bait_closed = True
        worker = self._bait_worker
        if worker is None:
            return
        if not worker.done():
            await self._bait_queue.join()
        worker.cancel()
        try:
            await worker
        except asyncio.CancelledError:
            pass
        self._bait_worker = None

    async def _enqueue_bait_followed(self, event: dict[str, Any]) -> None:
        """Event bus callback for honey-name lookups: queue, never wait."""
        if self._bait_closed:
            logger.info("Ignored a honey-name lookup published during shutdown")
            return
        try:
            self._bait_queue.put_nowait(event)
        except asyncio.QueueFull:
            self.dropped_lookups += 1
            self._unlogged_bait_drops += 1
            if self._unlogged_bait_drops == 1:
                logger.warning(
                    "Honey-name lookups are arriving faster than their alerts can be "
                    "recorded; dropping new ones until the backlog clears"
                )
            return
        if self._bait_worker is None or self._bait_worker.done():
            self._bait_worker = asyncio.create_task(
                self._bait_loop(), name="decoy-alert-honey-names"
            )

    async def _bait_loop(self) -> None:
        while True:
            event = await self._bait_queue.get()
            try:
                await self._on_decoy_event(event)
            except Exception:
                logger.exception("Failed to handle a honey-name lookup")
            finally:
                self._bait_queue.task_done()
            if self._unlogged_bait_drops and self._bait_queue.empty():
                logger.warning(
                    "Dropped %d honey-name lookups before their alerts were recorded "
                    "(%d since start); each is still in the event log",
                    self._unlogged_bait_drops,
                    self.dropped_lookups,
                )
                self._unlogged_bait_drops = 0

    async def _on_decoy_event(self, event: dict[str, Any]) -> None:
        """Event bus callback for decoy trip events."""
        event_type = event.get("event_type", "")
        payload = event.get("payload", {})
        if not isinstance(payload, dict):
            logger.error("Ignored %s callback with an invalid payload", event_type)
            return
        source_event_seq = event.get("seq")
        if (
            not isinstance(source_event_seq, int)
            or isinstance(source_event_seq, bool)
            or source_event_seq <= 0
        ):
            logger.error(
                "Ignored %s callback without a valid source event sequence",
                event_type,
            )
            return

        if event_type == "decoy.bait_followed":
            # A lookup of a honey name: evidence always, an alert unless the
            # device is the operator's own scanner. Not a connection, so no
            # decoy_connections row or counter change.
            async with self._event_lock:
                try:
                    await self._bait_followed.record(
                        payload, source_event_seq=source_event_seq
                    )
                except Exception:
                    logger.exception("Failed to record a honey-name lookup")
            return

        async with self._event_lock:
            ticket = self._claim_probe(event_type, payload)
            if ticket is not None:
                await self._handle_probe(ticket, payload, source_event_seq)
                return
            try:
                is_new_alert = False
                suppressed_as_trusted = False
                if event_type == "decoy.credential_trip":
                    alert_id = await self._create_alert(
                        AlertType.DECOY_CREDENTIAL_TRIP,
                        payload,
                        source_event_seq=source_event_seq,
                    )
                    is_new_alert = alert_id is not None
                elif event_type == "decoy.trip":
                    if self._is_discovery_probe(payload):
                        alert_id = None
                        logger.debug(
                            "Recorded automatic service discovery from %s "
                            "on port %s without raising an alert",
                            payload.get("source_ip", "unknown"),
                            payload.get("dest_port", "?"),
                        )
                    elif payload.get("credential_used"):
                        # The matching credential event is critical and carries
                        # the same connection. Avoid a redundant high alert.
                        alert_id = None
                        logger.debug(
                            "Deferred credential-bearing decoy trip to its "
                            "critical credential alert"
                        )
                    else:
                        alert_id, is_new_alert, suppressed_as_trusted = (
                            await self._create_or_update_trip_alert(
                                payload,
                                source_event_seq=source_event_seq,
                            )
                        )
                else:
                    return

                if (
                    alert_id is None
                    and not suppressed_as_trusted
                    and not self._is_discovery_probe(payload)
                    and not payload.get("credential_used")
                ):
                    logger.info(
                        "Ignored pre-clear %s event at sequence %d",
                        event_type,
                        source_event_seq,
                    )
                elif (
                    alert_id is not None
                    and is_new_alert
                    and self._incident_grouper is not None
                ):
                    await self._incident_grouper.process_alert(
                        alert_id,
                        source_event_seq=source_event_seq,
                    )

            except Exception:
                logger.exception("Failed to create alert for %s event", event_type)

            # Persist the forensic connection record and counters independently,
            # so an alert failure cannot discard the underlying evidence.
            try:
                await self._persist_event(event_type, payload)
            except Exception:
                logger.exception("Failed to persist decoy %s record", event_type)

    def _claim_probe(
        self, event_type: str, payload: dict[str, Any]
    ) -> ProbeTicket | None:
        """Recognise a tripwire self-test probe, after the decoy answered it.

        Only a plain ``decoy.trip`` can match. Credential use always takes the
        real path, so a holder of a probe ticket cannot hide one.
        """
        if (
            self._probe_registry is None
            or event_type != "decoy.trip"
            or payload.get("credential_used")
        ):
            return None
        source_ip = payload.get("source_ip")
        source_port = self._coerce_int(payload.get("source_port"))
        decoy_id = self._coerce_int(payload.get("decoy_id"))
        if not isinstance(source_ip, str) or source_port is None or decoy_id is None:
            return None
        return self._probe_registry.claim(
            source_ip=source_ip,
            source_port=source_port,
            decoy_id=decoy_id,
        )

    async def _handle_probe(
        self,
        ticket: ProbeTicket,
        payload: dict[str, Any],
        source_event_seq: int,
    ) -> None:
        """Prove stages 2 and 3 for a probe and stop before any alert exists.

        The evidence row is written with ``self_test = 1`` and the decoy's
        counters are left alone. The handler then takes the same decision a
        stranger's connection gets and builds the complete alert, but never
        inserts it, groups it, or publishes ``alert.new``.
        """
        evidence_row_id: int | None = None
        try:
            evidence_row_id = await insert_decoy_connection(
                self._db,
                decoy_id=int(payload["decoy_id"]),
                source_ip=str(payload.get("source_ip", "unknown")),
                port=int(payload.get("dest_port") or 0),
                timestamp=payload.get("timestamp")
                or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                protocol=payload.get("protocol"),
                request_path=payload.get("request_path"),
                event_seq=source_event_seq,
                intruder_intent=payload.get("intruder_intent"),
                narrative_stage=payload.get("narrative_stage"),
                interaction_type=payload.get("interaction_type"),
                self_test=True,
            )
            if self._is_discovery_probe(payload):
                ticket.complete(
                    ProbeOutcome(
                        event_seq=source_event_seq,
                        evidence_row_id=evidence_row_id,
                        alert_path_reached=False,
                        reason="the handler filed the probe as service discovery",
                    )
                )
                return
            # Trusted-scanner status belongs to a source, not to the path a
            # stranger's connection takes, so the probe does not consult it.
            await self._build_alert(AlertType.DECOY_TRIP, payload)
        except Exception as exc:
            logger.exception("Tripwire self-test probe failed in the alert handler")
            ticket.complete(
                ProbeOutcome(
                    event_seq=source_event_seq,
                    evidence_row_id=evidence_row_id,
                    alert_path_reached=False,
                    reason=f"alert handler error ({type(exc).__name__})",
                )
            )
            return
        logger.debug(
            "Tripwire self-test probe reached the alert path for decoy %s",
            payload.get("decoy_id"),
        )
        ticket.complete(
            ProbeOutcome(
                event_seq=source_event_seq,
                evidence_row_id=evidence_row_id,
                alert_path_reached=True,
            )
        )

    @staticmethod
    def _is_discovery_probe(payload: dict[str, Any]) -> bool:
        """Recognize protocol-defined client discovery that we solicited.

        A printer-profile mimic advertises ``rp=ipp/print`` over Bonjour.
        Normal print clients then POST Get-Printer-Attributes to that exact
        resource without user interaction. It is useful forensic activity, but
        not evidence of an intrusion. A connect-only scan, a request to another
        path, or any credential use remains actionable.
        """
        if payload.get("credential_used"):
            return False
        raw_port = payload.get("dest_port")
        if isinstance(raw_port, bool) or not isinstance(raw_port, (int, str)):
            return False
        try:
            port = int(raw_port)
        except ValueError:
            return False
        if port != 631:
            return False

        raw_path = payload.get("request_path")
        if not isinstance(raw_path, str):
            return False
        path = raw_path.partition("?")[0].rstrip("/") or "/"
        return path.casefold() in _IPP_DISCOVERY_PATHS

    async def _create_or_update_trip_alert(
        self,
        payload: dict[str, Any],
        *,
        source_event_seq: int,
    ) -> tuple[int | None, bool, bool]:
        """Create one unread alert per source and fold its scan burst into it.

        ``decoy_connections`` remains the one-row-per-connection forensic log.
        ``home_alerts`` is the human attention surface, so repeated hits from
        one source update the same unread alert instead of producing hundreds
        of indistinguishable high-severity rows.

        Returns the alert's id (``None`` if none was written), whether it is
        new, and whether the source is a trusted scanner, which raises none.
        """
        source_ip = str(payload.get("source_ip") or "unknown")
        async with self._event_bus.transaction(self._db) as transaction:
            # Fold repeat hits from one device, not one address: when the ARP
            # sweep names a hardware address, an alert recorded for a different
            # one belongs to the device that held the address before. An alert
            # recorded before any hardware address was known can still fold.
            device, source_mac = await self._source_device(payload)
            if device is not None and device["trusted_scanner"]:
                # The operator said this device is theirs: keep the forensic
                # record and the decoy counters, skip the alert. Decided in
                # the transaction that would write the alert, so only a
                # committed flag, as it stands now, can suppress one. The
                # device is the one ``_source_device`` names: a device that
                # takes a trusted scanner's old address does not inherit its
                # exemption. Credential use never reaches this branch.
                logger.info(
                    "Recorded decoy activity from trusted scanner %s "
                    "on port %s without raising an alert",
                    source_ip,
                    payload.get("dest_port", "?"),
                )
                return None, False, True
            cursor = await self._db.execute(
                """SELECT alert.*, incident.status AS incident_status
                   FROM home_alerts alert
                   LEFT JOIN incidents incident ON incident.id = alert.incident_id
                   WHERE alert.alert_type = ?
                     AND alert.source_ip = ?
                     AND (
                         ? IS NULL
                         OR alert.source_mac IS NULL
                         OR lower(alert.source_mac) = lower(?)
                     )
                     AND alert.read_at IS NULL
                     AND alert.actioned_at IS NULL
                     AND (
                         alert.incident_id IS NULL
                         OR incident.status = 'active'
                     )
                   ORDER BY alert.id DESC
                   LIMIT 1""",
                (AlertType.DECOY_TRIP.value, source_ip, source_mac, source_mac),
            )
            existing = await cursor.fetchone()
            if existing is None:
                alert_id = await self._insert_alert(
                    transaction,
                    AlertType.DECOY_TRIP,
                    payload,
                    source_event_seq=source_event_seq,
                )
                return alert_id, alert_id is not None, False

            now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            detail = self._merged_trip_detail(existing, payload, observed_at=now)
            endpoint_count = len(detail["endpoints"])
            new_severity, title = trip_presentation(
                source_ip=source_ip,
                dest_port=payload.get("dest_port", detail.get("dest_port", "?")),
                decoy_name=detail.get("decoy_name") or payload.get("decoy_name"),
                strongest_intent=_clean_intent(detail.get("strongest_intent")),
                max_stage=_clean_stage(detail.get("max_narrative_stage")),
                endpoint_count=endpoint_count,
            )
            # Severity only ever rises. A row that reached write activity stays
            # Critical even if the next connection is a plain probe.
            try:
                prior_severity = Severity(str(existing["severity"]))
            except ValueError:
                prior_severity = Severity.HIGH
            severity = max(prior_severity, new_severity, key=lambda s: s._rank)
            detail_json = json.dumps(detail)

            # A device unknown at the first trip may be named by this one.
            update_cursor = await self._db.execute(
                """UPDATE home_alerts
                   SET title = ?, detail = ?, severity = ?,
                       source_mac = COALESCE(source_mac, ?),
                       device_id = COALESCE(device_id, ?)
                   WHERE id = ?
                     AND read_at IS NULL
                     AND actioned_at IS NULL
                     AND NOT EXISTS (
                         SELECT 1
                         FROM events
                         WHERE event_type = 'alerts.history_cleared'
                           AND seq >= ?
                     )""",
                (
                    title,
                    detail_json,
                    severity.value,
                    source_mac,
                    device["id"] if device is not None else None,
                    int(existing["id"]),
                    source_event_seq,
                ),
            )
            if update_cursor.rowcount != 1:
                alert_id = await self._insert_alert(
                    transaction,
                    AlertType.DECOY_TRIP,
                    payload,
                    source_event_seq=source_event_seq,
                )
                return alert_id, alert_id is not None, False

            incident_id = existing["incident_id"]
            if incident_id is not None:
                await self._db.execute(
                    """UPDATE incidents
                       SET last_alert_at = ?,
                           summary = ?
                       WHERE id = ? AND status = 'active'""",
                    (
                        now,
                        self._scan_summary(
                            source_ip=source_ip,
                            connection_count=int(detail["connection_count"]),
                            endpoint_count=endpoint_count,
                        ),
                        int(incident_id),
                    ),
                )

            # Announce the row as it now stands, with what this trip filled in.
            cursor = await self._db.execute(
                "SELECT * FROM home_alerts WHERE id = ?", (int(existing["id"]),)
            )
            updated = await cursor.fetchone()
            if updated is None:
                raise RuntimeError("Folded decoy alert disappeared mid-transaction")
            await transaction.publish(
                "alert.updated",
                {
                    "id": int(updated["id"]),
                    "alert_type": AlertType.DECOY_TRIP.value,
                    "severity": updated["severity"],
                    "title": updated["title"],
                    "source_ip": source_ip,
                    "source_mac": updated["source_mac"],
                    "created_at": updated["created_at"],
                    "incident_id": incident_id,
                    "read_at": None,
                    "actioned_at": None,
                    "alert_count": None,
                    "connection_count": int(detail["connection_count"]),
                    "ports": detail["ports"],
                    "service_counts": detail["service_counts"],
                    "intruder_intent": detail.get("intruder_intent"),
                    "narrative_stage": detail.get("narrative_stage"),
                    "summary": trip_summary(detail),
                    "device_id": self._coerce_int(updated["device_id"]),
                    "decoy_id": self._coerce_int(updated["decoy_id"]),
                    "decoy_name": detail.get("latest_decoy_name") or detail.get("decoy_name"),
                    "dest_port": self._coerce_int(
                        payload.get("dest_port", detail.get("dest_port"))
                    ),
                    "protocol": detail.get("protocol"),
                    "source_event_seq": source_event_seq,
                },
                source_id=source_ip,
            )
        logger.info(
            "Updated decoy activity alert %d for %s (%d connections, "
            "%d endpoints)",
            int(existing["id"]),
            source_ip,
            int(detail["connection_count"]),
            endpoint_count,
        )
        return int(existing["id"]), False, False

    @staticmethod
    def _merged_trip_detail(
        existing: aiosqlite.Row,
        payload: dict[str, Any],
        *,
        observed_at: str,
    ) -> dict[str, Any]:
        try:
            decoded = json.loads(existing["detail"])
        except (json.JSONDecodeError, TypeError, ValueError):
            decoded = {}
        detail = decoded if isinstance(decoded, dict) else {}

        ports: set[int] = set()
        raw_ports = detail.get("ports", [])
        if isinstance(raw_ports, list):
            for raw_port in raw_ports:
                port = DecoyAlertHandler._coerce_int(raw_port)
                if port is not None:
                    ports.add(port)
        for raw_port in (detail.get("dest_port"), payload.get("dest_port")):
            port = DecoyAlertHandler._coerce_int(raw_port)
            if port is not None:
                ports.add(port)

        decoy_ids: set[int] = set()
        raw_decoy_ids = detail.get("decoy_ids", [])
        if isinstance(raw_decoy_ids, list):
            for raw_decoy_id in raw_decoy_ids:
                decoy_id = DecoyAlertHandler._coerce_int(raw_decoy_id)
                if decoy_id is not None:
                    decoy_ids.add(decoy_id)
        for raw_decoy_id in (existing["decoy_id"], payload.get("decoy_id")):
            decoy_id = DecoyAlertHandler._coerce_int(raw_decoy_id)
            if decoy_id is not None:
                decoy_ids.add(decoy_id)

        endpoints: set[str] = set()
        raw_endpoints = detail.get("endpoints", [])
        if isinstance(raw_endpoints, list):
            endpoints.update(
                endpoint
                for endpoint in raw_endpoints
                if isinstance(endpoint, str)
            )
        existing_port = detail.get("dest_port")
        if existing_port is not None:
            endpoints.add(
                f"{existing['decoy_id'] or 'unknown'}:{existing_port}"
            )
        raw_port = payload.get("dest_port")
        raw_decoy_id = payload.get("decoy_id")
        if raw_port is not None:
            endpoints.add(f"{raw_decoy_id or 'unknown'}:{raw_port}")
        if not endpoints:
            endpoints.update(f"unknown:{port}" for port in ports)

        raw_connection_count = detail.get("connection_count", 1)
        try:
            connection_count = max(1, int(raw_connection_count)) + 1
        except (TypeError, ValueError):
            connection_count = 2

        service_counts: dict[str, int] = {}
        raw_service_counts = detail.get("service_counts")
        if isinstance(raw_service_counts, dict):
            for raw_service_port, raw_count in raw_service_counts.items():
                service_port = DecoyAlertHandler._coerce_int(raw_service_port)
                count = DecoyAlertHandler._coerce_int(raw_count)
                if service_port is not None and count is not None and count > 0:
                    service_counts[str(service_port)] = count
        if not service_counts:
            prior_port = DecoyAlertHandler._coerce_int(detail.get("dest_port"))
            if prior_port is not None:
                prior_count = max(1, connection_count - 1)
                service_counts[str(prior_port)] = prior_count
        current_port = DecoyAlertHandler._coerce_int(payload.get("dest_port"))
        if current_port is not None:
            service_key = str(current_port)
            service_counts[service_key] = service_counts.get(service_key, 0) + 1

        recent_connections: list[dict[str, Any]] = []
        raw_recent_connections = detail.get("recent_connections")
        if isinstance(raw_recent_connections, list):
            recent_connections.extend(
                item for item in raw_recent_connections if isinstance(item, dict)
            )
        if not recent_connections:
            prior_port = DecoyAlertHandler._coerce_int(detail.get("dest_port"))
            if prior_port is not None:
                recent_connections.append(
                    DecoyAlertHandler._connection_evidence(
                        {
                            "dest_port": prior_port,
                            "protocol": detail.get("protocol", "tcp"),
                            "decoy_id": existing["decoy_id"],
                            "decoy_name": detail.get("decoy_name"),
                            "timestamp": detail.get("first_seen")
                            or existing["created_at"],
                        },
                        observed_at=existing["created_at"],
                    )
                )
        recent_connections.append(
            DecoyAlertHandler._connection_evidence(
                payload,
                observed_at=observed_at,
            )
        )
        recent_connections = recent_connections[-_MAX_RECENT_CONNECTIONS:]

        detail.update(
            {
                "dest_port": payload.get("dest_port", detail.get("dest_port")),
                "protocol": payload.get(
                    "protocol",
                    detail.get("protocol", "tcp"),
                ),
                "ports": sorted(ports),
                "decoy_ids": sorted(decoy_ids),
                "endpoints": sorted(endpoints),
                "connection_count": connection_count,
                "service_counts": service_counts,
                "first_seen": detail.get("first_seen") or existing["created_at"],
                "last_seen": observed_at,
                "recent_connections": recent_connections,
            }
        )
        if len(endpoints) >= 2:
            detail["detection_method"] = "decoy_port_scan"
        latest_intent = _clean_intent(payload.get("intruder_intent"))
        latest_stage = _clean_stage(payload.get("narrative_stage"))
        if latest_intent is not None:
            detail["intruder_intent"] = latest_intent
            detail["strongest_intent"] = _stronger_intent(
                _clean_intent(detail.get("strongest_intent")), latest_intent
            )
        if latest_stage is not None:
            detail["narrative_stage"] = latest_stage
            prior_max = _clean_stage(detail.get("max_narrative_stage"))
            detail["max_narrative_stage"] = max(latest_stage, prior_max or 0)
        if payload.get("request_path"):
            detail["latest_request_path"] = payload["request_path"]
        if payload.get("decoy_name"):
            detail["latest_decoy_name"] = payload["decoy_name"]
        return detail

    @staticmethod
    def _connection_evidence(
        payload: dict[str, Any],
        *,
        observed_at: str,
    ) -> dict[str, Any]:
        """Return a bounded, display-safe record for one folded connection."""
        evidence: dict[str, Any] = {
            "protocol": str(payload.get("protocol") or "tcp")[:32],
            "timestamp": (
                str(payload["timestamp"])[:64]
                if payload.get("timestamp")
                else observed_at
            ),
        }
        dest_port = DecoyAlertHandler._coerce_int(payload.get("dest_port"))
        if dest_port is not None:
            evidence["dest_port"] = dest_port
        decoy_id = DecoyAlertHandler._coerce_int(payload.get("decoy_id"))
        if decoy_id is not None:
            evidence["decoy_id"] = decoy_id
        decoy_name = payload.get("decoy_name")
        if isinstance(decoy_name, str) and decoy_name:
            evidence["decoy_name"] = decoy_name[:128]
        if isinstance(payload, TripPayload) and payload.session and payload.session.reported_client:
            evidence["reported_client"] = payload.session.reported_client
        interaction_type = payload.get("interaction_type")
        if isinstance(interaction_type, str) and interaction_type:
            evidence["interaction_type"] = interaction_type[:64]
        return evidence

    @staticmethod
    def _coerce_int(value: object) -> int | None:
        if isinstance(value, bool) or not isinstance(value, (int, str)):
            return None
        try:
            return int(value)
        except ValueError:
            return None

    @staticmethod
    def _scan_summary(
        *,
        source_ip: str,
        connection_count: int,
        endpoint_count: int,
    ) -> str:
        if endpoint_count >= 2:
            return (
                f"Port scan from {source_ip}: {connection_count} connections "
                f"across {endpoint_count} decoy services"
            )
        return f"{connection_count} decoy connections from {source_ip}"

    async def _persist_event(self, event_type: str, payload: dict[str, Any]) -> None:
        """Record decoy hits in decoy_connections and update trip counters.

        A ``decoy.trip`` records one connection row and increments the decoy's
        connection_count. A ``decoy.credential_trip`` increments the credential
        trip count and marks the matching planted credential as tripped. For
        HTTP decoys both events fire for a single connection; only ``decoy.trip``
        writes the connection row so there is no duplicate.
        """
        decoy_id = payload.get("decoy_id")
        credential_used = payload.get("credential_used")
        timestamp = payload.get("timestamp") or datetime.now(UTC).strftime(
            "%Y-%m-%dT%H:%M:%S.%fZ"
        )

        # The connection row, the counters, and the counter event are one
        # write transaction: a crash or a cancellation keeps all or none.
        if event_type == "decoy.trip":
            if decoy_id is None:
                return
            source_ip = payload.get("source_ip", "unknown")
            async with self._event_bus.transaction(self._db) as events:
                _, source_mac = await self._source_device(payload)
                credential_id = None
                if credential_used:
                    cred = await get_credential_by_value(self._db, credential_used)
                    if cred:
                        credential_id = cred["id"]
                connection_row = await insert_decoy_connection(
                    self._db,
                    decoy_id=decoy_id,
                    source_ip=source_ip,
                    port=int(payload.get("dest_port") or 0),
                    timestamp=timestamp,
                    source_mac=source_mac,
                    protocol=payload.get("protocol"),
                    request_path=payload.get("request_path"),
                    credential_used=credential_used,
                    credential_id=credential_id,
                    intruder_intent=payload.get("intruder_intent"),
                    narrative_stage=payload.get("narrative_stage"),
                    interaction_type=payload.get("interaction_type"),
                )
                await increment_decoy_connection_count(self._db, decoy_id)
                await self._publish_count_changed(events, decoy_id)
            if isinstance(payload, TripPayload) and payload.session is not None:
                await payload.session.save(self._db, connection_row, timestamp)

        elif event_type == "decoy.credential_trip":
            async with self._event_bus.transaction(self._db) as events:
                if decoy_id is not None:
                    await increment_decoy_credential_trip_count(self._db, decoy_id)
                    await self._publish_count_changed(events, decoy_id)
                if credential_used:
                    cred = await get_credential_by_value(self._db, credential_used)
                    if cred:
                        await mark_credential_tripped(
                            self._db, cred["id"], tripped_at=timestamp
                        )

    async def _publish_count_changed(self, events: Any, decoy_id: int) -> None:
        """Announce authoritative per-service counters in the transaction
        that changed them."""
        updated_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        await self._db.execute(
            "UPDATE decoys SET updated_at = ? WHERE id = ?",
            (updated_at, decoy_id),
        )
        cursor = await self._db.execute(
            """SELECT id, host_id, bind_address, port,
                      connection_count, credential_trip_count
               FROM decoys
               WHERE id = ?""",
            (decoy_id,),
        )
        row = await cursor.fetchone()
        if row is None:
            return
        await events.publish(
            "decoy.connection_count_changed",
            {
                "id": int(row["id"]),
                "decoy_id": int(row["id"]),
                "host_id": row["host_id"],
                "bind_address": row["bind_address"],
                "port": int(row["port"]),
                "connection_count": int(row["connection_count"]),
                "credential_trip_count": int(row["credential_trip_count"]),
                "updated_at": updated_at,
            },
        )

    async def _source_device(
        self, payload: dict[str, Any]
    ) -> tuple[aiosqlite.Row | None, str | None]:
        """The inventory device behind a connection, and its hardware address.

        Decoy connections carry only an IP address, so the hardware address
        is the one a recent ARP sweep had seen there when the connection
        arrived, recorded in the event (``source_hardware``). It names the
        device: with one in hand and no device that has it, the source is a
        device the inventory does not know yet, and the device last seen at
        the address must not lend it a name, a hardware address, or a
        trusted-scanner exemption. When no recent sweep had seen the address,
        nothing names the device, so none is named. Only an event from a
        producer with no sweep to consult falls back to the address. The
        honey-name recorder applies the same rule.
        """
        source_ip = payload.get("source_ip")
        if not isinstance(source_ip, str) or not source_ip:
            return None, None
        hardware = observed_hardware(payload)
        if hardware.mac is not None:
            async with self._db.execute(
                "SELECT id, mac_address, hostname, vendor, trusted_scanner FROM devices "
                "WHERE lower(mac_address) = ? ORDER BY last_seen DESC LIMIT 1",
                (hardware.mac.lower(),),
            ) as cur:
                device = await cur.fetchone()
            return device, (device["mac_address"] if device else hardware.mac)
        if hardware.checked:
            return None, None
        async with self._db.execute(
            "SELECT id, mac_address, hostname, vendor, trusted_scanner FROM devices "
            "WHERE ip_address = ? ORDER BY last_seen DESC LIMIT 1",
            (source_ip,),
        ) as cur:
            device = await cur.fetchone()
        return device, (device["mac_address"] if device else None)

    async def _build_alert(
        self,
        alert_type: AlertType,
        payload: dict[str, Any],
    ) -> _AlertDraft:
        """Everything a decoy alert row says, computed without writing it.

        The real path inserts the draft. A tripwire self-test probe stops
        here: reaching a complete draft proves the alert path would have
        raised the alert, without anything the operator could see.
        """
        severity = severity_for_alert_type(alert_type)
        source_ip = payload.get("source_ip", "unknown")
        dest_port = payload.get("dest_port", "?")
        decoy_id = payload.get("decoy_id")
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        # The device behind the connection enriches the alert with its
        # hardware address, hostname, and vendor.
        device, source_mac = await self._source_device(payload)
        device_id = device["id"] if device else None

        intent = _clean_intent(payload.get("intruder_intent"))
        stage = _clean_stage(payload.get("narrative_stage"))
        if alert_type == AlertType.DECOY_CREDENTIAL_TRIP:
            title = f"Credential stolen from {source_ip} on port {dest_port}"
        else:
            severity, title = trip_presentation(
                source_ip=str(source_ip),
                dest_port=dest_port,
                decoy_name=payload.get("decoy_name"),
                strongest_intent=intent,
                max_stage=stage,
                endpoint_count=1,
            )

        detail_obj: dict[str, Any] = {
            "dest_port": dest_port,
            "protocol": payload.get("protocol", "tcp"),
        }
        if intent is not None:
            detail_obj["intruder_intent"] = intent
            detail_obj["strongest_intent"] = intent
        if stage is not None:
            detail_obj["narrative_stage"] = stage
            detail_obj["max_narrative_stage"] = stage
        if alert_type == AlertType.DECOY_TRIP:
            trip_port = self._coerce_int(dest_port)
            observed_at = (
                str(payload["timestamp"])[:64]
                if payload.get("timestamp")
                else now
            )
            detail_obj.update(
                {
                    "connection_count": 1,
                    "ports": [] if trip_port is None else [trip_port],
                    "service_counts": (
                        {} if trip_port is None else {str(trip_port): 1}
                    ),
                    "endpoints": (
                        []
                        if trip_port is None
                        else [f"{decoy_id or 'unknown'}:{trip_port}"]
                    ),
                    "first_seen": observed_at,
                    "last_seen": observed_at,
                    "recent_connections": [
                        self._connection_evidence(payload, observed_at=now)
                    ],
                }
            )
        if isinstance(payload, TripPayload) and payload.session and payload.session.reported_client:
            detail_obj["reported_client"] = payload.session.reported_client
        if payload.get("request_path"):
            detail_obj["request_path"] = payload["request_path"]
        if payload.get("credential_used"):
            detail_obj["credential_used"] = payload["credential_used"]
            if alert_type == AlertType.DECOY_CREDENTIAL_TRIP and decoy_id is not None:
                marker = await get_credential_by_value(self._db, payload["credential_used"])
                origin = marker["decoy_id"] if marker else None
                if origin is not None and origin != decoy_id:
                    detail_obj["credential_origin_decoy_id"] = origin
                    title = f"Credential from decoy {origin} used on decoy {decoy_id}"
        if payload.get("detection_method"):
            detail_obj["detection_method"] = payload["detection_method"]
        if payload.get("decoy_name"):
            detail_obj["decoy_name"] = payload["decoy_name"]
        # Guest logins say who authenticated, how, and whether the peer was
        # resolved exactly. Username and method are attacker-influenced text
        # from the guest's own daemons, so they are bounded here as well.
        for key, limit in (("username", 64), ("auth_method", 32), ("attribution", 16),
                           ("interaction_type", 64)):
            value = payload.get(key)
            if isinstance(value, str) and value:
                detail_obj[key] = value[:limit]
        # Add device info to detail JSON so the app can display it
        if device:
            if device["hostname"]:
                detail_obj["hostname"] = device["hostname"]
            if device["vendor"]:
                detail_obj["vendor"] = device["vendor"]

        return _AlertDraft(
            alert_type=alert_type,
            severity=severity,
            title=title,
            detail=detail_obj,
            source_ip=source_ip,
            source_mac=source_mac,
            device_id=device_id,
            decoy_id=decoy_id,
            dest_port=dest_port,
            created_at=now,
        )

    async def _create_alert(
        self,
        alert_type: AlertType,
        payload: dict[str, Any],
        *,
        source_event_seq: int,
    ) -> int | None:
        """Insert an alert and its event unless the source predates a history clear."""
        async with self._event_bus.transaction(self._db) as transaction:
            return await self._insert_alert(
                transaction, alert_type, payload, source_event_seq=source_event_seq
            )

    async def _insert_alert(
        self,
        transaction: Any,
        alert_type: AlertType,
        payload: dict[str, Any],
        *,
        source_event_seq: int,
    ) -> int | None:
        """Write the alert row and its ``alert.new`` in ``transaction``."""
        draft = await self._build_alert(alert_type, payload)
        severity = draft.severity
        title = draft.title
        detail_obj = draft.detail
        source_ip = draft.source_ip
        source_mac = draft.source_mac
        device_id = draft.device_id
        decoy_id = draft.decoy_id
        dest_port = draft.dest_port
        now = draft.created_at
        detail_json = json.dumps(detail_obj)

        cursor = await self._db.execute(
            """INSERT INTO home_alerts
               (alert_type, severity, title, detail, source_ip, source_mac,
                device_id, decoy_id, created_at)
               SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?
               WHERE NOT EXISTS (
                   SELECT 1
                   FROM events
                   WHERE event_type = 'alerts.history_cleared'
                     AND seq >= ?
               )""",
            (
                alert_type.value,
                severity.value,
                title,
                detail_json,
                source_ip,
                source_mac,
                device_id,
                decoy_id,
                now,
                source_event_seq,
            ),
        )
        if cursor.rowcount != 1:
            return None

        alert_id = cursor.lastrowid
        if alert_id is None:
            raise RuntimeError("Alert insert did not return an ID")

        await transaction.publish(
            "alert.new",
            {
                "id": alert_id,
                "alert_type": alert_type.value,
                "severity": severity.value,
                "title": title,
                "source_ip": source_ip,
                "source_mac": source_mac,
                "created_at": now,
                "incident_id": None,
                "read_at": None,
                "actioned_at": None,
                "alert_count": None,
                "connection_count": detail_obj.get("connection_count"),
                "ports": detail_obj.get("ports"),
                "service_counts": detail_obj.get("service_counts"),
                "intruder_intent": detail_obj.get("intruder_intent"),
                "narrative_stage": detail_obj.get("narrative_stage"),
                "summary": trip_summary(detail_obj) if alert_type == AlertType.DECOY_TRIP else None,
                # Identifiers the response contract carries: who, and which decoy.
                "device_id": device_id,
                "decoy_id": self._coerce_int(decoy_id),
                "decoy_name": (
                    str(payload["decoy_name"])[:128] if payload.get("decoy_name") else None
                ),
                "dest_port": self._coerce_int(dest_port),
                "protocol": detail_obj.get("protocol"),
                "source_event_seq": source_event_seq,
            },
            source_id=source_ip,
        )

        logger.info(
            "Created %s alert (id=%d) for %s on port %s",
            severity.value, alert_id, source_ip, dest_port,
        )
        return alert_id


# -- Intent-driven presentation ------------------------------------------------

# Strongest first. A campaign that was ever destructive stays destructive in
# the title; the latest observation is still recorded separately.
_INTENT_RANK = {
    "ransomware": 5,
    "developer_agent": 4,
    "credential_hunter": 3,
    "human_operator": 2,
    "scanner": 1,
}
_STAGE_NAMES = {
    0: "discovery",
    1: "browsing",
    2: "credential access",
    3: "agent tool use",
    4: "write activity",
}
_WRITE_STAGE = 4
_CREDENTIAL_STAGE = 2


def _clean_intent(value: object) -> str | None:
    return value if isinstance(value, str) and value in _INTENT_RANK else None


def _clean_stage(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= _WRITE_STAGE else None


def _stronger_intent(a: str | None, b: str | None) -> str | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if _INTENT_RANK[a] >= _INTENT_RANK[b] else b


def trip_presentation(
    *,
    source_ip: str,
    dest_port: object,
    decoy_name: object,
    strongest_intent: str | None,
    max_stage: int | None,
    endpoint_count: int,
) -> tuple[Severity, str]:
    """Severity and title for a decoy-trip alert from what the campaign knows.

    Intent outranks the port-scan label on purpose. An AI agent enumerating
    the model and MCP endpoints always touches several ports, so "port scan"
    would be true and useless. Write activity is the one state that escalates
    severity: everything else a decoy sees is reconnaissance of some kind.
    """
    name = decoy_name if isinstance(decoy_name, str) and decoy_name else "decoy"
    stage = max_stage or 0
    if stage >= _WRITE_STAGE or strongest_intent == "ransomware":
        return Severity.CRITICAL, f"Write activity on {name} from {source_ip}"
    if strongest_intent == "developer_agent":
        return Severity.HIGH, f"AI agent probing {name} from {source_ip}"
    if strongest_intent == "credential_hunter" or stage >= _CREDENTIAL_STAGE:
        return Severity.HIGH, f"Credential hunting on {name} from {source_ip}"
    if endpoint_count >= 2:
        return Severity.HIGH, f"Port scan detected from {source_ip}"
    return Severity.HIGH, f"Decoy connection from {source_ip} on port {dest_port}"


def trip_summary(detail: dict[str, Any]) -> str:
    """One line for Slack and push: intent, stage, and volume."""
    parts: list[str] = []
    intent = _clean_intent(detail.get("strongest_intent"))
    if intent:
        parts.append(f"{intent.replace('_', ' ')} intent")
    stage = _clean_stage(detail.get("max_narrative_stage"))
    if stage is not None:
        parts.append(f"{_STAGE_NAMES[stage]} stage")
    count = detail.get("connection_count")
    if isinstance(count, int) and count > 0:
        parts.append(f"{count} connection{'' if count == 1 else 's'}")
    return ", ".join(parts)
