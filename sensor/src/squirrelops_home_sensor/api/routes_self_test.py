"""Tripwire self-test routes. Control surface: every route needs a client certificate.

- ``POST /system/self-test``: run all four stages now, with a labelled test
  event to each delivery method (or to the methods named).
- ``GET /system/self-test``: per-decoy verification times and delivery health.
- ``POST /system/self-test/ticket``: the paired app, on another machine,
  asks to probe over the LAN from a source port it has bound. The sensor
  picks one fake host with a CSPRNG; the app cannot name one, and a client
  holds one ticket at a time, so a run never sweeps every fake host.
- ``POST /system/self-test/ticket/{nonce}/result``: the four stages for that
  probe. A nonce is good for ten seconds and one redemption, by the
  certificate it was issued to.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel, ConfigDict, Field

from squirrelops_home_sensor.api.deps import verify_client_cert
from squirrelops_home_sensor.api.settings_revision import delivery_guard, delivery_revision
from squirrelops_home_sensor.selftest.registry import TicketError
from squirrelops_home_sensor.selftest.service import (
    SelfTestBusyError,
    is_same_host,
)

router = APIRouter(prefix="/system/self-test", tags=["self-test"])

_NONCE_PATTERN = r"^[A-Za-z0-9_-]{20,64}$"

_TICKET_STATUS = {
    "unknown": 404,
    "unknown_decoy": 404,
    "expired": 410,
    "reused": 409,
    "in_use": 409,
    "in_progress": 409,
    "wrong_client": 403,
    "too_many": 429,
}


async def get_self_test_service() -> Any | None:
    """Return the live SelfTestService. Overridden by the production entry point."""
    return None


def _require(service: Any | None) -> Any:
    if service is None:
        raise HTTPException(status_code=503, detail="The detection self-test is not available")
    return service


def _caller_is_sensor_host(request: Request) -> bool:
    client_host = request.client.host if request.client else None
    server = request.scope.get("server")
    server_host = server[0] if isinstance(server, (tuple, list)) and server else None
    return is_same_host(client_host, server_host)


def _ticket_http_error(exc: TicketError) -> HTTPException:
    return HTTPException(status_code=_TICKET_STATUS.get(exc.code, 400), detail=str(exc))


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # None tests every enabled method. Names are checked against what is
    # enabled when the run sends; an unknown name is reported as failing.
    delivery_methods: list[str] | None = Field(default=None, max_length=16)


class TicketRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # The app binds this port before asking, then connects from it. A
    # privileged port is never an ephemeral client port.
    source_port: int = Field(ge=1024, le=65535, strict=True)


@router.post("", dependencies=[Depends(delivery_revision)])
async def run_self_test(
    request: Request,
    body: RunRequest | None = None,
    service: Any | None = Depends(get_self_test_service),
    _auth: dict = Depends(verify_client_cert),
) -> dict[str, Any]:
    service = _require(service)
    methods = None if body is None else body.delivery_methods
    if methods is not None:
        methods = [name[:32] for name in methods]
    try:
        options: dict[str, Any] = {}
        if "if-match" in request.headers:
            options["delivery_guard"] = delivery_guard(request)
        result = await service.run(mode="on_demand", delivery_methods=methods, **options)
    except SelfTestBusyError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return result.to_dict()


@router.get("")
async def self_test_status(
    request: Request,
    service: Any | None = Depends(get_self_test_service),
    _auth: dict = Depends(verify_client_cert),
) -> dict[str, Any]:
    detail = await _require(service).detailed_status()
    # Authoritative for the app: offer "Test from this Mac" only to a caller
    # whose probe would actually cross the network.
    detail["lan_test_available"] = not _caller_is_sensor_host(request)
    return detail


@router.post("/ticket")
async def issue_ticket(
    body: TicketRequest,
    request: Request,
    service: Any | None = Depends(get_self_test_service),
    auth: dict = Depends(verify_client_cert),
) -> dict[str, Any]:
    service = _require(service)
    client_host = request.client.host if request.client else None
    if client_host is None or _caller_is_sensor_host(request):
        # From the sensor's own host the probe cannot cross proxy ARP or port
        # forwarding; the scheduled run already covers that path.
        raise HTTPException(
            status_code=409,
            detail="Test from this Mac needs the app on a different machine than the sensor",
        )
    try:
        grant = await service.issue_ticket(
            client_host=client_host,
            fingerprint=str(auth.get("fingerprint") or ""),
            source_port=body.source_port,
        )
    except TicketError as exc:
        raise _ticket_http_error(exc) from exc
    return grant.to_dict()


@router.post("/ticket/{nonce}/result")
async def ticket_result(
    nonce: str = Path(pattern=_NONCE_PATTERN),
    service: Any | None = Depends(get_self_test_service),
    auth: dict = Depends(verify_client_cert),
) -> dict[str, Any]:
    service = _require(service)
    try:
        result = await service.complete_ticket(
            nonce, fingerprint=str(auth.get("fingerprint") or "")
        )
    except TicketError as exc:
        raise _ticket_http_error(exc) from exc
    return result.to_dict()
