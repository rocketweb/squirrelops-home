"""Internet exposure audit routes: what the router forwards, and "Expected"."""

from __future__ import annotations

import aiosqlite
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from squirrelops_home_sensor.api.deps import get_db, get_event_bus, verify_client_cert
from squirrelops_home_sensor.security.exposure import (
    ExposureLedger,
    MappingNotFoundError,
    SensorMappingNotAcceptableError,
)

router = APIRouter(prefix="/exposure", tags=["exposure"])


class PortMappingItem(BaseModel):
    mapping_id: int
    # The WAN connection service whose table lists the forward. Two rows
    # that differ only here are the same forward on two internet
    # connections. None for a row recorded before V24 that no read has
    # listed since.
    wan_service: str | None = None
    protocol: str
    external_port: int
    internal_ip: str
    internal_port: int
    device_id: int | None = None
    device_name: str
    trust_status: str | None = None
    service_name: str
    severity: str
    flags: list[str]
    description: str | None = None
    first_seen: str
    last_seen: str
    accepted_at: str | None = None
    state: str
    can_mark_expected: bool


class ExposureStatusResponse(BaseModel):
    established_at: str | None = None
    last_run_at: str | None = None
    last_status: str | None = None
    last_read_complete: bool | None = None
    upnp_enabled: bool | None = None
    natpmp_enabled: bool | None = None
    mappings: list[PortMappingItem]


class ExpectedResponse(BaseModel):
    mapping_id: int
    accepted_at: str
    resolved_alert_ids: list[int]
    updated_alert_ids: list[int]


@router.get("", response_model=ExposureStatusResponse)
async def get_exposure(
    db: aiosqlite.Connection = Depends(get_db),
    event_bus=Depends(get_event_bus),
    _auth: dict = Depends(verify_client_cert),
):
    """Every port the router reports forwarding from the internet now."""
    data = await ExposureLedger(db=db, event_bus=event_bus).status()
    return ExposureStatusResponse(
        **{key: value for key, value in data.items() if key != "mappings"},
        mappings=[PortMappingItem(**mapping) for mapping in data["mappings"]],
    )


@router.post("/mappings/{mapping_id}/expected", response_model=ExpectedResponse)
async def mark_mapping_expected(
    mapping_id: int,
    db: aiosqlite.Connection = Depends(get_db),
    event_bus=Depends(get_event_bus),
    auth: dict = Depends(verify_client_cert),
):
    """Accept a mapping as expected.

    Acceptance covers the mapping's device, protocol, and internal port, so a
    changed external port or a renewed lease does not alert again. Alerts left
    with nothing open are resolved. A forward to the sensor or one of its
    decoys cannot be accepted (409). The accepting client certificate
    fingerprint is recorded with the mapping.
    """
    accepted_by = auth.get("fingerprint") if isinstance(auth, dict) else None
    try:
        result = await ExposureLedger(db=db, event_bus=event_bus).accept(
            mapping_id, accepted_by=accepted_by
        )
    except MappingNotFoundError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Port mapping not found"
        ) from None
    except SensorMappingNotAcceptableError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A port forward to the sensor or a decoy cannot be marked expected",
        ) from None
    return ExpectedResponse(
        mapping_id=result.mapping_id,
        accepted_at=result.accepted_at,
        resolved_alert_ids=result.resolved_alert_ids,
        updated_alert_ids=result.updated_alert_ids,
    )
