"""Squirrel Scouts API routes: status, profiles, mimic management."""
from __future__ import annotations

import json

import aiosqlite
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from squirrelops_home_sensor.api.deps import get_db, verify_client_cert

router = APIRouter(prefix="/scouts", tags=["scouts"])


# ---------- Response models ----------


class ScoutStatusResponse(BaseModel):
    enabled: bool
    is_running: bool
    lifecycle_busy: bool = False
    last_scout_at: str | None = None
    last_scout_duration_ms: int | None = None
    total_profiles: int
    interval_minutes: int
    active_mimics: int
    max_mimics: int
    fake_host_count: int = 0
    service_decoy_count: int = 0


class ScoutRunResponse(BaseModel):
    profiles_created: int
    mimics_deployed: int
    mimic_deployment_error: str | None = None


class ServiceProfileSummary(BaseModel):
    id: int
    device_id: int
    ip_address: str
    port: int
    protocol: str
    service_name: str | None = None
    http_status: int | None = None
    http_server_header: str | None = None
    tls_cn: str | None = None
    protocol_version: str | None = None
    scouted_at: str


class ServiceProfileDetail(ServiceProfileSummary):
    http_headers: dict | None = None
    http_body_snippet: str | None = None
    favicon_hash: str | None = None
    tls_issuer: str | None = None
    tls_not_after: str | None = None


class MimicDecoySummary(BaseModel):
    id: int
    name: str
    bind_address: str
    port: int
    status: str
    source_device_id: int | None = None
    device_category: str | None = None
    connection_count: int = 0
    created_at: str
    mdns_hostname: str | None = None
    host_id: int | None = None
    hostname: str | None = None
    protocol: str | None = None
    service_name: str | None = None
    depth: int | None = None
    fidelity_tier: str | None = None
    gate_reason: str | None = None
    fidelity_checked: str | None = None


# ---------- Dependency stubs ----------
# These are overridden in __main__.py to point to the real instances


async def get_scout_scheduler():
    """Return the ScoutScheduler instance. Overridden in production."""
    return None


async def get_mimic_orchestrator():
    """Return the MimicOrchestrator instance. Overridden in production."""
    return None


# ---------- Routes ----------


@router.get("/status", response_model=ScoutStatusResponse)
async def get_scout_status(
    scheduler=Depends(get_scout_scheduler),
    orchestrator=Depends(get_mimic_orchestrator),
    db: aiosqlite.Connection = Depends(get_db),
    _auth: dict = Depends(verify_client_cert),
):
    """Get scout engine status: last run, next run, profile count."""
    # Saved profiles remain browsable while scouting is off.
    cursor = await db.execute("SELECT COUNT(*) FROM service_profiles")
    row = await cursor.fetchone()
    total_profiles = int(row[0]) if row else 0
    if scheduler is None:
        return ScoutStatusResponse(
            enabled=False,
            is_running=False,
            lifecycle_busy=False,
            total_profiles=total_profiles,
            interval_minutes=0,
            active_mimics=0,
            max_mimics=0,
            fake_host_count=0,
            service_decoy_count=0,
        )

    enabled = scheduler.interval_minutes > 0
    active_mimics = orchestrator.active_count if orchestrator else 0
    max_mimics = orchestrator.max_mimics if orchestrator else 0
    service_cursor = await db.execute(
        """SELECT COUNT(*)
           FROM decoys
           WHERE decoy_type = 'mimic'
             AND status = 'active' AND coalesce(depth, 1) > 0
             AND retired_at IS NULL"""
    )
    service_row = await service_cursor.fetchone()
    service_decoy_count = int(service_row[0]) if service_row else 0

    return ScoutStatusResponse(
        enabled=enabled,
        is_running=getattr(scheduler, "is_scouting", False),
        lifecycle_busy=bool(
            getattr(orchestrator, "lifecycle_busy", False)
        ),
        last_scout_at=scheduler.last_scout_at.isoformat() if scheduler.last_scout_at else None,
        last_scout_duration_ms=scheduler.last_scout_duration_ms,
        total_profiles=total_profiles,
        interval_minutes=scheduler.interval_minutes,
        active_mimics=active_mimics,
        max_mimics=max_mimics,
        fake_host_count=active_mimics,
        service_decoy_count=service_decoy_count,
    )


@router.post("/run", response_model=ScoutRunResponse)
async def run_scout(
    scheduler=Depends(get_scout_scheduler),
    orchestrator=Depends(get_mimic_orchestrator),
    _auth: dict = Depends(verify_client_cert),
):
    """Run scouts and immediately fill available mimic capacity."""
    if scheduler is None or scheduler.interval_minutes <= 0:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scout engine not enabled",
        )
    if getattr(scheduler, "is_scouting", False):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A scout cycle is already running",
        )
    count = await scheduler.run_now()

    deployed = scheduler.last_mimics_deployed
    deployment_error = scheduler.last_deployment_error
    if orchestrator is not None and not scheduler.handles_mimic_deployment:
        from squirrelops_home_sensor.scouts.orchestrator import (
            HelperUnavailableError,
            MimicDeploymentError,
        )

        try:
            deployed = await orchestrator.evaluate_and_deploy()
        except (HelperUnavailableError, MimicDeploymentError) as exc:
            deployment_error = str(exc)

    return ScoutRunResponse(
        profiles_created=count,
        mimics_deployed=deployed,
        mimic_deployment_error=deployment_error,
    )


@router.get("/profiles", response_model=list[ServiceProfileSummary])
async def list_profiles(
    db: aiosqlite.Connection = Depends(get_db),
    _auth: dict = Depends(verify_client_cert),
):
    """List all service profiles with device info."""
    cursor = await db.execute(
        """SELECT sp.*, d.hostname, d.device_type
           FROM service_profiles sp
           JOIN devices d ON d.id = sp.device_id
           ORDER BY sp.device_id, sp.port"""
    )
    rows = await cursor.fetchall()
    return [
        ServiceProfileSummary(
            id=row["id"],
            device_id=row["device_id"],
            ip_address=row["ip_address"],
            port=row["port"],
            protocol=row["protocol"],
            service_name=row["service_name"],
            http_status=row["http_status"],
            http_server_header=row["http_server_header"],
            tls_cn=row["tls_cn"],
            protocol_version=row["protocol_version"],
            scouted_at=row["scouted_at"],
        )
        for row in rows
    ]


@router.get("/profiles/{profile_id}", response_model=ServiceProfileDetail)
async def get_profile(
    profile_id: int,
    db: aiosqlite.Connection = Depends(get_db),
    _auth: dict = Depends(verify_client_cert),
):
    """Get a single service profile with full detail."""
    cursor = await db.execute(
        "SELECT * FROM service_profiles WHERE id = ?", (profile_id,),
    )
    row = await cursor.fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Profile not found")

    return ServiceProfileDetail(
        id=row["id"],
        device_id=row["device_id"],
        ip_address=row["ip_address"],
        port=row["port"],
        protocol=row["protocol"],
        service_name=row["service_name"],
        http_status=row["http_status"],
        http_server_header=row["http_server_header"],
        http_headers=json.loads(row["http_headers"]) if row["http_headers"] else None,
        http_body_snippet=row["http_body_snippet"],
        favicon_hash=row["favicon_hash"],
        tls_cn=row["tls_cn"],
        tls_issuer=row["tls_issuer"],
        tls_not_after=row["tls_not_after"],
        protocol_version=row["protocol_version"],
        scouted_at=row["scouted_at"],
    )


@router.get("/mimics", response_model=list[MimicDecoySummary])
async def list_mimics(
    db: aiosqlite.Connection = Depends(get_db),
    orchestrator=Depends(get_mimic_orchestrator),
    _auth: dict = Depends(verify_client_cert),
):
    """List all deployed mimic decoys with virtual IPs."""
    cursor = await db.execute(
        """SELECT d.*,
                  COALESCE(dh.source_device_id, mt.source_device_id)
                      AS source_device_id,
                  mt.device_category,
                  json_extract(d.config, '$.mdns_hostname') AS mdns_hostname,
                  dh.hostname AS hostname
           FROM decoys d
           LEFT JOIN decoy_hosts dh ON dh.id = d.host_id
           LEFT JOIN mimic_templates mt ON mt.id = CAST(
               json_extract(d.config, '$.template_id') AS INTEGER
           )
           WHERE d.decoy_type = 'mimic'
             AND d.retired_at IS NULL
           ORDER BY d.created_at DESC"""
    )
    rows = await cursor.fetchall()
    return [
        MimicDecoySummary(
            id=row["id"],
            name=row["name"],
            bind_address=row["bind_address"],
            port=row["port"],
            status=(
                "withheld" if row["depth"] == 0 and row["status"] == "active" else
                orchestrator.effective_mimic_status(
                    row["id"],
                    row["status"],
                )
                if orchestrator is not None
                else row["status"]
            ),
            source_device_id=row["source_device_id"],
            device_category=row["device_category"],
            connection_count=row["connection_count"],
            created_at=row["created_at"],
            mdns_hostname=row["mdns_hostname"],
            host_id=row["host_id"],
            hostname=row["hostname"],
            protocol=row["protocol"],
            service_name=row["service_name"],
            depth=row["depth"],
            fidelity_tier=row["fidelity_tier"],
            gate_reason=row["gate_reason"],
            fidelity_checked=row["fidelity_checked"],
        )
        for row in rows
    ]


@router.post("/mimics/deploy")
async def deploy_mimics(
    orchestrator=Depends(get_mimic_orchestrator),
    _auth: dict = Depends(verify_client_cert),
):
    """Manually trigger evaluate_and_deploy."""
    from squirrelops_home_sensor.scouts.orchestrator import (
        HelperUnavailableError,
        MimicCleanupError,
        MimicDeploymentError,
    )

    if orchestrator is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Mimic orchestrator not enabled",
        )
    try:
        count = await orchestrator.evaluate_and_deploy()
    except HelperUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        )
    except (MimicCleanupError, MimicDeploymentError) as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    return {"deployed": count}


@router.post("/mimics/{decoy_id}/restart")
async def restart_mimic(
    decoy_id: int,
    orchestrator=Depends(get_mimic_orchestrator),
    _auth: dict = Depends(verify_client_cert),
):
    """Restart a stopped mimic decoy."""
    from squirrelops_home_sensor.scouts.orchestrator import (
        HelperUnavailableError,
        MimicLifecycleBusyError,
    )

    if orchestrator is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Mimic orchestrator not enabled",
        )
    try:
        ok = await orchestrator.restart_mimic(decoy_id)
    except HelperUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        )
    except MimicLifecycleBusyError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    if not ok:
        raise HTTPException(status_code=404, detail="Mimic decoy not found or could not restart")
    return {"restarted": True}


@router.delete("/mimics/{decoy_id}")
async def remove_mimic(
    decoy_id: int,
    orchestrator=Depends(get_mimic_orchestrator),
    _auth: dict = Depends(verify_client_cert),
):
    """Stop and remove a mimic decoy, releasing its virtual IP."""
    from squirrelops_home_sensor.scouts.orchestrator import (
        MimicCleanupError,
        MimicLifecycleBusyError,
    )

    if orchestrator is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Mimic orchestrator not enabled",
        )
    try:
        ok = await orchestrator.remove_mimic(decoy_id)
    except MimicCleanupError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    except MimicLifecycleBusyError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        )
    if not ok:
        raise HTTPException(status_code=404, detail="Mimic decoy not found")
    return {"removed": True}
