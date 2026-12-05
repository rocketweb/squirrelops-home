"""Alert routes: list, get, incident detail, mark read/actioned, export."""
from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import aiosqlite
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel

from squirrelops_home_sensor.alerts.history import clear_alert_history
from squirrelops_home_sensor.alerts.outbox import alert_delivery_state
from squirrelops_home_sensor.api.deps import (
    get_config,
    get_db,
    get_event_bus,
    verify_client_cert,
)

router = APIRouter(tags=["alerts"])


# ---------- Request/Response models ----------


class AlertSummary(BaseModel):
    id: int
    incident_id: int | None = None
    alert_type: str
    severity: str
    title: str
    source_ip: str | None = None
    read_at: str | None = None
    actioned_at: str | None = None
    created_at: str
    alert_count: int | None = None  # present when this represents an incident
    connection_count: int | None = None  # folded decoy connections
    ports: list[int] | None = None  # advertised ports represented by a decoy alert
    service_counts: dict[str, int] | None = None  # folded count by advertised port
    device_count: int | None = None  # grouped alert: number of affected devices
    issue_key: str | None = None  # grouped alert: grouping key


class PaginatedAlerts(BaseModel):
    items: list[AlertSummary]
    total: int
    limit: int
    offset: int


class AlertDeliveryEntry(BaseModel):
    """One delivery method's latest state for an alert.

    ``last_error`` is an exception class name, never message text, so no
    endpoint URL or token can appear here.
    """

    method: str
    label: str
    state: str
    attempts: int
    last_error: str | None = None
    enqueued_at: str
    delivered_at: str | None = None
    finished_at: str | None = None


class AlertDetail(BaseModel):
    id: int
    incident_id: int | None = None
    alert_type: str
    severity: str
    title: str
    detail: Any  # JSON object
    source_ip: str | None = None
    source_mac: str | None = None
    device_id: int | None = None
    decoy_id: int | None = None
    read_at: str | None = None
    actioned_at: str | None = None
    action_note: str | None = None
    created_at: str
    issue_key: str | None = None
    affected_devices: list | None = None  # grouped alert: list of device dicts
    device_count: int | None = None
    risk_description: str | None = None
    remediation: str | None = None
    # Each delivery method's latest state. Only on GET /alerts/{id}.
    deliveries: list[AlertDeliveryEntry] | None = None


class IncidentDetail(BaseModel):
    id: int
    source_ip: str
    source_mac: str | None = None
    status: str
    severity: str
    alert_count: int
    first_alert_at: str
    last_alert_at: str
    closed_at: str | None = None
    summary: str | None = None
    alerts: list[AlertDetail]


class ActionRequest(BaseModel):
    note: str | None = None


class AlertReadResponse(BaseModel):
    id: int
    read_at: str


class IncidentReadResponse(BaseModel):
    id: int
    read_at: str
    alerts_marked: int


class ExportResponse(BaseModel):
    alerts: list[AlertDetail]
    incidents: list[IncidentDetail] = []
    exported_at: str


class ClearAlertHistoryRequest(BaseModel):
    confirmation: Literal["DELETE ALL ALERTS"]


class ClearAlertHistoryResponse(BaseModel):
    alerts_deleted: int
    incidents_deleted: int
    replay_events_deleted: int
    backup_file: str
    cleared_at: str


# ---------- Helpers ----------


def _parse_alert_row(row: aiosqlite.Row) -> AlertDetail:
    import json as _json

    detail = row["detail"]
    if isinstance(detail, str):
        try:
            detail = _json.loads(detail)
        except (_json.JSONDecodeError, TypeError):
            pass

    keys = row.keys()

    # Parse affected_devices JSON column
    affected_devices = None
    if "affected_devices" in keys and row["affected_devices"]:
        raw = row["affected_devices"]
        if isinstance(raw, str):
            try:
                parsed = _json.loads(raw)
                affected_devices = parsed if isinstance(parsed, list) else None
            except (_json.JSONDecodeError, TypeError):
                pass

    return AlertDetail(
        id=row["id"],
        incident_id=row["incident_id"],
        alert_type=row["alert_type"],
        severity=row["severity"],
        title=row["title"],
        detail=detail,
        source_ip=row["source_ip"],
        source_mac=row["source_mac"],
        device_id=row["device_id"],
        decoy_id=row["decoy_id"],
        read_at=row["read_at"],
        actioned_at=row["actioned_at"],
        action_note=row["action_note"] if "action_note" in keys else None,
        created_at=row["created_at"],
        issue_key=row["issue_key"] if "issue_key" in keys else None,
        affected_devices=affected_devices,
        device_count=row["device_count"] if "device_count" in keys else None,
        risk_description=row["risk_description"] if "risk_description" in keys else None,
        remediation=row["remediation"] if "remediation" in keys else None,
    )


def _decoy_activity_summary(
    row: aiosqlite.Row,
) -> tuple[int | None, list[int] | None, dict[str, int] | None]:
    """Extract validated folded-connection fields from an alert detail."""
    if row["alert_type"] != "decoy.trip":
        return None, None, None

    import json as _json

    detail = row["detail"]
    if isinstance(detail, str):
        try:
            detail = _json.loads(detail)
        except (_json.JSONDecodeError, TypeError):
            return None, None, None
    if not isinstance(detail, dict):
        return None, None, None

    raw_connection_count = detail.get("connection_count")
    connection_count = (
        raw_connection_count
        if isinstance(raw_connection_count, int)
        and not isinstance(raw_connection_count, bool)
        and raw_connection_count > 0
        else None
    )
    raw_ports = detail.get("ports")
    ports = (
        sorted(
            {
                port
                for port in raw_ports
                if isinstance(port, int) and not isinstance(port, bool)
            }
        )
        if isinstance(raw_ports, list)
        else None
    )
    raw_service_counts = detail.get("service_counts")
    service_counts = None
    if isinstance(raw_service_counts, dict):
        service_counts = {
            str(port): count
            for port, count in raw_service_counts.items()
            if str(port).isdigit()
            and isinstance(count, int)
            and not isinstance(count, bool)
            and count > 0
        }
    return connection_count, ports, service_counts


def _alert_summary(row: aiosqlite.Row, alert_count: int | None) -> AlertSummary:
    """One alert as ``GET /alerts`` lists it."""
    keys = row.keys()
    connection_count, ports, service_counts = _decoy_activity_summary(row)
    return AlertSummary(
        id=row["id"],
        incident_id=row["incident_id"],
        alert_type=row["alert_type"],
        severity=row["severity"],
        title=row["title"],
        source_ip=row["source_ip"],
        read_at=row["read_at"],
        actioned_at=row["actioned_at"],
        created_at=row["created_at"],
        alert_count=alert_count,
        connection_count=connection_count,
        ports=ports,
        service_counts=service_counts,
        device_count=row["device_count"] if "device_count" in keys else None,
        issue_key=row["issue_key"] if "issue_key" in keys else None,
    )


async def _announce_lifecycle(transaction: Any, alert_ids: list[int]) -> None:
    """Announce the operator's dismissal or action of each alert.

    Reading, dismissing, or actioning an alert ends its episode. Outbound
    delivery learns that only from the event log, so the change is published
    as ``alert.updated`` in the transaction that makes it; a later
    reconfirmation is then a new episode, sent as ``alert.new``. The payload
    is the alert as ``GET /alerts`` lists it, which is what the app decodes.
    Lifecycle events are never delivered outbound.
    """
    db = transaction.db
    for alert_id in alert_ids:
        cursor = await db.execute("SELECT * FROM home_alerts WHERE id = ?", (alert_id,))
        row = await cursor.fetchone()
        if row is None:
            continue
        alert_count = None
        if row["incident_id"] is not None:
            # The list shows an incident as its latest alert, with the count.
            cursor = await db.execute(
                """SELECT i.alert_count,
                          (SELECT MAX(a.id) FROM home_alerts a WHERE a.incident_id = i.id)
                   FROM incidents i WHERE i.id = ?""",
                (row["incident_id"],),
            )
            incident = await cursor.fetchone()
            if incident is not None and incident[1] == alert_id:
                alert_count = incident[0]
        await transaction.publish(
            "alert.updated", _alert_summary(row, alert_count).model_dump()
        )


# ---------- Alert routes ----------


@router.get("/alerts", response_model=PaginatedAlerts)
async def list_alerts(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    severity: str | None = Query(None),
    alert_type: str | None = Query(None),
    unread: bool | None = Query(None),
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    db: aiosqlite.Connection = Depends(get_db),
    _auth: dict = Depends(verify_client_cert),
):
    """List alerts with pagination and filters.

    Alerts belonging to an incident are collapsed: each incident appears as a
    single item with alert_count > 1. Standalone alerts have alert_count = None.
    """
    where_clauses: list[str] = []
    params: list = []

    if severity:
        where_clauses.append("a.severity = ?")
        params.append(severity)

    if alert_type:
        where_clauses.append("a.alert_type = ?")
        params.append(alert_type)

    if unread is True:
        where_clauses.append("a.read_at IS NULL")
    elif unread is False:
        where_clauses.append("a.read_at IS NOT NULL")

    if date_from:
        where_clauses.append("a.created_at >= ?")
        params.append(date_from)

    if date_to:
        where_clauses.append("a.created_at <= ?")
        params.append(date_to)

    where_sql = ""
    if where_clauses:
        where_sql = "WHERE " + " AND ".join(where_clauses)

    # Count total items (standalone + distinct incidents)
    standalone_where = where_sql + (" AND" if where_clauses else "WHERE") + " a.incident_id IS NULL"
    incident_where = where_sql + (" AND" if where_clauses else "WHERE") + " a.incident_id IS NOT NULL"

    count_sql = f"""
        SELECT (
            SELECT COUNT(*) FROM home_alerts a
            {standalone_where}
        ) + (
            SELECT COUNT(DISTINCT a.incident_id) FROM home_alerts a
            {incident_where}
        )
    """
    cursor = await db.execute(count_sql, params + params)
    total = (await cursor.fetchone())[0]

    # Fetch: standalone alerts
    standalone_sql = f"""
        SELECT a.*, NULL as alert_count FROM home_alerts a
        {standalone_where}
    """

    # Fetch: one representative per incident (latest alert), with incident's alert_count
    incident_sql = f"""
        SELECT a.*, i.alert_count FROM home_alerts a
        INNER JOIN incidents i ON i.id = a.incident_id
        {incident_where}
        AND a.id = (
            SELECT MAX(a2.id) FROM home_alerts a2 WHERE a2.incident_id = a.incident_id
        )
    """

    combined_sql = f"""
        SELECT * FROM (
            {standalone_sql}
            UNION ALL
            {incident_sql}
        ) ORDER BY created_at DESC
        LIMIT ? OFFSET ?
    """
    cursor = await db.execute(combined_sql, params + params + [limit, offset])
    rows = await cursor.fetchall()

    items = [_alert_summary(row, row["alert_count"]) for row in rows]
    return PaginatedAlerts(items=items, total=total, limit=limit, offset=offset)


@router.delete("/alerts", response_model=ClearAlertHistoryResponse)
async def delete_alert_history(
    body: ClearAlertHistoryRequest,
    db: aiosqlite.Connection = Depends(get_db),
    config: dict = Depends(get_config),
    event_bus=Depends(get_event_bus),
    _auth: dict = Depends(verify_client_cert),
):
    """Back up and permanently remove all alert and incident history."""
    data_dir = Path(config.get("sensor", {}).get("data_dir", "./data"))
    # Serialize the clear marker against alert/incident publication. Producers
    # that committed before the clear are then suppressed if their row no
    # longer exists; producers committed after it receive a higher event seq.
    async with event_bus.serialized():
        result = await clear_alert_history(
            db,
            backup_dir=data_dir / "backups",
        )
        await event_bus.broadcast_persisted(
            seq=result.event_seq,
            event_type="alerts.history_cleared",
            payload={
                "alerts_deleted": result.alerts_deleted,
                "incidents_deleted": result.incidents_deleted,
                "replay_events_deleted": result.replay_events_deleted,
                "backup_file": result.backup_file,
                "cleared_at": result.cleared_at,
            },
        )
    return ClearAlertHistoryResponse(
        alerts_deleted=result.alerts_deleted,
        incidents_deleted=result.incidents_deleted,
        replay_events_deleted=result.replay_events_deleted,
        backup_file=result.backup_file,
        cleared_at=result.cleared_at,
    )


@router.get("/alerts/export", response_model=ExportResponse)
async def export_alerts(
    limit: int = Query(10000, ge=1, le=50000),
    offset: int = Query(0, ge=0),
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    db: aiosqlite.Connection = Depends(get_db),
    _auth: dict = Depends(verify_client_cert),
):
    """Export alerts and incidents as JSON with pagination and optional date range."""
    where_clauses: list[str] = []
    params: list = []

    if date_from:
        where_clauses.append("created_at >= ?")
        params.append(date_from)
    if date_to:
        where_clauses.append("created_at <= ?")
        params.append(date_to)

    where_sql = ""
    if where_clauses:
        where_sql = "WHERE " + " AND ".join(where_clauses)

    cursor = await db.execute(
        f"SELECT * FROM home_alerts {where_sql} ORDER BY created_at LIMIT ? OFFSET ?",
        params + [limit, offset],
    )
    rows = await cursor.fetchall()
    alerts = [_parse_alert_row(row) for row in rows]

    # Bulk-fetch all referenced incidents in a single query (eliminates N+1)
    incident_ids = list({a.incident_id for a in alerts if a.incident_id is not None})
    incidents = []
    if incident_ids:
        placeholders = ",".join("?" for _ in incident_ids)
        cursor = await db.execute(
            f"SELECT * FROM incidents WHERE id IN ({placeholders})",
            incident_ids,
        )
        inc_rows = await cursor.fetchall()
        # Build a lookup so we can attach child alerts
        alerts_by_incident: dict[int, list[AlertDetail]] = {}
        for a in alerts:
            if a.incident_id is not None:
                alerts_by_incident.setdefault(a.incident_id, []).append(a)

        for inc_row in inc_rows:
            iid = inc_row["id"]
            incidents.append(
                IncidentDetail(
                    id=iid,
                    source_ip=inc_row["source_ip"],
                    source_mac=inc_row["source_mac"],
                    status=inc_row["status"],
                    severity=inc_row["severity"],
                    alert_count=inc_row["alert_count"],
                    first_alert_at=inc_row["first_alert_at"],
                    last_alert_at=inc_row["last_alert_at"],
                    closed_at=inc_row["closed_at"],
                    summary=inc_row["summary"],
                    alerts=alerts_by_incident.get(iid, []),
                )
            )

    return ExportResponse(
        alerts=alerts,
        incidents=incidents,
        exported_at=datetime.now(UTC).isoformat(),
    )


@router.get("/alerts/{alert_id}", response_model=AlertDetail)
async def get_alert(
    alert_id: int,
    db: aiosqlite.Connection = Depends(get_db),
    _auth: dict = Depends(verify_client_cert),
):
    """Get a single alert by ID."""
    cursor = await db.execute("SELECT * FROM home_alerts WHERE id = ?", (alert_id,))
    row = await cursor.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    alert = _parse_alert_row(row)
    alert.deliveries = [
        AlertDeliveryEntry(**entry) for entry in await alert_delivery_state(db, alert_id)
    ]
    return alert


@router.put("/alerts/{alert_id}/read", response_model=AlertReadResponse)
async def mark_alert_read(
    alert_id: int,
    db: aiosqlite.Connection = Depends(get_db),
    event_bus=Depends(get_event_bus),
    _auth: dict = Depends(verify_client_cert),
):
    """Mark a single alert as read: the app's Dismiss.

    The write and its ``alert.updated`` commit together (see
    ``_announce_lifecycle``). Marking an alert that is already read writes
    nothing and announces nothing.
    """
    read_at = await _read_at(db, alert_id)
    if read_at is not None:
        return AlertReadResponse(id=alert_id, read_at=read_at)
    async with event_bus.transaction(db) as transaction:
        # Judged again under the ordering lock: a producer or a clear may
        # have changed the alert since.
        cursor = await transaction.db.execute(
            "SELECT read_at FROM home_alerts WHERE id = ?", (alert_id,)
        )
        row = await cursor.fetchone()
        if row is not None and row["read_at"] is None:
            read_at = datetime.now(UTC).isoformat()
            await transaction.db.execute(
                "UPDATE home_alerts SET read_at = ? WHERE id = ?", (read_at, alert_id)
            )
            await _announce_lifecycle(transaction, [alert_id])
        elif row is not None:
            read_at = row["read_at"]
    if read_at is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return AlertReadResponse(id=alert_id, read_at=read_at)


async def _read_at(db: aiosqlite.Connection, alert_id: int) -> str | None:
    """The alert's ``read_at``; 404 if there is no such alert."""
    cursor = await db.execute("SELECT read_at FROM home_alerts WHERE id = ?", (alert_id,))
    row = await cursor.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return row["read_at"]


@router.put("/alerts/{alert_id}/action", response_model=AlertDetail)
async def mark_alert_actioned(
    alert_id: int,
    body: ActionRequest,
    db: aiosqlite.Connection = Depends(get_db),
    event_bus=Depends(get_event_bus),
    _auth: dict = Depends(verify_client_cert),
):
    """Mark an alert as actioned with an optional note.

    The write and its ``alert.updated`` commit together (see
    ``_announce_lifecycle``).
    """
    await _read_at(db, alert_id)
    async with event_bus.transaction(db) as transaction:
        cursor = await transaction.db.execute(
            "UPDATE home_alerts SET actioned_at = ?, action_note = ? WHERE id = ?",
            (datetime.now(UTC).isoformat(), body.note, alert_id),
        )
        if cursor.rowcount == 1:
            await _announce_lifecycle(transaction, [alert_id])
        cursor = await transaction.db.execute(
            "SELECT * FROM home_alerts WHERE id = ?", (alert_id,)
        )
        row = await cursor.fetchone()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return _parse_alert_row(row)


# ---------- Incident routes ----------


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
async def get_incident(
    incident_id: int,
    db: aiosqlite.Connection = Depends(get_db),
    _auth: dict = Depends(verify_client_cert),
):
    """Get an incident with all child alerts in chronological order."""
    cursor = await db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,))
    inc_row = await cursor.fetchone()
    if not inc_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")

    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE incident_id = ? ORDER BY created_at ASC",
        (incident_id,),
    )
    alert_rows = await cursor.fetchall()
    alerts = [_parse_alert_row(row) for row in alert_rows]

    return IncidentDetail(
        id=inc_row["id"],
        source_ip=inc_row["source_ip"],
        source_mac=inc_row["source_mac"],
        status=inc_row["status"],
        severity=inc_row["severity"],
        alert_count=inc_row["alert_count"],
        first_alert_at=inc_row["first_alert_at"],
        last_alert_at=inc_row["last_alert_at"],
        closed_at=inc_row["closed_at"],
        summary=inc_row["summary"],
        alerts=alerts,
    )


@router.put("/incidents/{incident_id}/read", response_model=IncidentReadResponse)
async def mark_incident_read(
    incident_id: int,
    db: aiosqlite.Connection = Depends(get_db),
    event_bus=Depends(get_event_bus),
    _auth: dict = Depends(verify_client_cert),
):
    """Mark an incident and all its child alerts as read.

    Each alert it marks is announced with ``alert.updated`` in the same
    transaction (see ``_announce_lifecycle``).
    """
    cursor = await db.execute("SELECT id FROM incidents WHERE id = ?", (incident_id,))
    if not await cursor.fetchone():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    now = datetime.now(UTC).isoformat()
    unread = "SELECT id FROM home_alerts WHERE incident_id = ? AND read_at IS NULL ORDER BY id"
    cursor = await db.execute(unread, (incident_id,))
    if not await cursor.fetchone():
        return IncidentReadResponse(id=incident_id, read_at=now, alerts_marked=0)
    async with event_bus.transaction(db) as transaction:
        # Judged again under the ordering lock.
        cursor = await transaction.db.execute(unread, (incident_id,))
        marked = [int(row["id"]) for row in await cursor.fetchall()]
        await transaction.db.executemany(
            "UPDATE home_alerts SET read_at = ? WHERE id = ?",
            [(now, alert_id) for alert_id in marked],
        )
        await _announce_lifecycle(transaction, marked)
    return IncidentReadResponse(id=incident_id, read_at=now, alerts_marked=len(marked))
