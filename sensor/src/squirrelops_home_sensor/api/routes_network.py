"""Router Guard routes: the accepted network identity and "This was me"."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, ConfigDict

from squirrelops_home_sensor.api.deps import verify_client_cert
from squirrelops_home_sensor.security.network_identity import (
    AcceptError,
    NetworkIdentityMonitor,
)

router = APIRouter(tags=["network"])

PinKind = Literal["gateway", "dhcp_server", "dns_resolver", "ipv6_router"]


async def get_network_identity_monitor() -> NetworkIdentityMonitor | None:
    """Return the live monitor. Overridden by the production entry point."""
    return None


class PinDevice(BaseModel):
    device_id: int
    display_name: str | None = None
    vendor: str | None = None
    ip_address: str | None = None
    mac_address: str | None = None


class PinView(BaseModel):
    kind: PinKind
    value: dict[str, Any]
    accepted_at: str
    confirmed: bool
    device: PinDevice | None = None


class PinsResponse(BaseModel):
    pins: list[PinView]


class AcceptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: PinKind
    value: dict[str, Any]


class AcceptResponse(BaseModel):
    pin: PinView
    resolved_alert_id: int | None = None


def _require(monitor: NetworkIdentityMonitor | None) -> NetworkIdentityMonitor:
    if monitor is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Router Guard is not running",
        )
    return monitor


def _pin_view(entry: dict[str, Any]) -> PinView:
    device = entry.get("device")
    return PinView(
        kind=entry["kind"],
        value=entry["value"],
        accepted_at=entry["accepted_at"],
        confirmed=entry["confirmed"],
        device=PinDevice(**{k: device[k] for k in PinDevice.model_fields if k in device})
        if device
        else None,
    )


@router.get("/network/pins", response_model=PinsResponse)
async def list_pins(
    monitor: NetworkIdentityMonitor | None = Depends(get_network_identity_monitor),
    _auth: dict = Depends(verify_client_cert),
) -> PinsResponse:
    """The accepted gateway, DHCP servers, resolvers and IPv6 routers."""
    described = await _require(monitor).describe_pins()
    return PinsResponse(pins=[_pin_view(entry) for entry in described])


@router.post("/network/pins/accept", response_model=AcceptResponse)
async def accept_pin(
    body: AcceptRequest,
    monitor: NetworkIdentityMonitor | None = Depends(get_network_identity_monitor),
    auth: dict = Depends(verify_client_cert),
) -> AcceptResponse:
    """Accept what the sensor currently observes as the network's own.

    Also confirms a first-use pin when ``value`` is the active pin. The
    accepting client certificate fingerprint is recorded with the pin.
    Answers 409 when ``value`` is not what the sensor sees now, including
    when it has no current observation of the kind (the detail says which).
    """
    live = _require(monitor)
    fingerprint = auth.get("fingerprint")
    if not isinstance(fingerprint, str) or not fingerprint:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Acceptance needs an identified client",
        )
    try:
        result = await live.accept(body.kind, body.value, accepted_by=fingerprint)
    except AcceptError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)
        ) from exc

    described = {entry["kind"]: entry for entry in await live.describe_pins()}
    return AcceptResponse(
        pin=_pin_view(described[body.kind]),
        resolved_alert_id=result.resolved_alert_id,
    )
