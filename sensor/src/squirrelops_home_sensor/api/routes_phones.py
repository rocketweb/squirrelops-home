"""Authenticated phone-alert controls. Never accept a bearer identity or APNs token."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Path, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from ..phone.management import ManagedPhones, conflict
from ..tls_client_auth import client_cert_fingerprint_from_scope
from .deps import verify_client_cert

router = APIRouter(prefix="/phones", tags=["phones"])
Identifier = Annotated[str, Path(pattern="^[0-9a-f]{32}$")]
Key = Annotated[str, Header(alias="Idempotency-Key", pattern="^[0-9a-zA-Z-]{16,64}$")]


class New(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    mode: Literal["self", "invite"]
    name: str = Field(min_length=1, max_length=64)
    approver_id: int | None = Field(default=None, gt=0, lt=2**63)
    approver_revision: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")


class Approval(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    claim: str = Field(pattern="^[0-9a-f]{64}$")


class Preferences(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    revision: int = Field(gt=0)
    name: str | None = None
    minimum: Literal["low", "medium", "high", "critical"] | None = None
    silence: Literal[0, 600, 3600] | None = None


# Response allowlists keep private relay material out of client-visible objects.
# The invitation is only returned at creation. Only the assigned approver's
# detail response may carry a comparison and the associated approval ticket.
PhoneID = Annotated[str, Field(pattern="^[0-9a-f]{32}$")]
UnixTime = Annotated[int, Field(description="Unix time in seconds")]


class PhoneRecipient(BaseModel):
    id: PhoneID
    name: str
    platform: str
    transport: str
    is_current: bool
    manager_id: int | None
    minimum: Literal["low", "medium", "high", "critical"]
    silence: Literal[0, 600, 3600]
    state: Literal["active", "cleanup"]
    revision: int
    enrollment_id: PhoneID
    last_accepted: UnixTime | None
    last_relay_contact: UnixTime | None
    last_check: UnixTime | None
    failure: str | None
    test_id: PhoneID | None
    test_state: Literal["pending", "accepted", "refused", "unknown"] | None


class PhoneInvitation(BaseModel):
    id: PhoneID
    expires_at: UnixTime
    invitation: str


class EnrollmentSummary(BaseModel):
    id: PhoneID
    name: str
    mode: Literal["self", "invite"]
    expires_at: UnixTime
    state: Literal["waiting", "claimed"]


class PendingEnrollment(EnrollmentSummary):
    console: bool
    can_approve: bool


class EnrollmentStatus(EnrollmentSummary):
    comparison: str | None = Field(default=None, pattern="^[0-9]{6}$")
    claim: str | None = Field(default=None, pattern="^[0-9a-f]{64}$")


class ActivatedPhone(BaseModel):
    id: PhoneID
    state: Literal["active"]


class PhoneRevision(BaseModel):
    revision: int


class QueuedTest(BaseModel):
    test_id: PhoneID
    state: Literal["pending"]


async def verified(request: Request, response: Response, auth: dict = Depends(verify_client_cert)):
    response.headers["Cache-Control"] = "no-store"
    actor = client_cert_fingerprint_from_scope(request.scope)
    if not actor or actor != auth.get("fingerprint"):
        raise HTTPException(403, "Use a paired device")
    service = getattr(request.app.state, "phones", None)
    if not isinstance(service, ManagedPhones) or not service.ready:
        raise HTTPException(503, "Phone alerts unavailable")
    await service.actor(actor)
    return service, actor


Context = Annotated[tuple, Depends(verified)]


@router.get("", response_model=list[PhoneRecipient])
async def phones(context: Context):
    service, actor = context
    return await service.inventory(actor)


@router.get("/enrollments", response_model=list[PendingEnrollment])
async def enrollments(context: Context):
    service, actor = context
    return service.pending_list(actor)


@router.post("/enrollments", status_code=201, response_model=PhoneInvitation)
async def open_enrollment(body: New, context: Context, key: Key):
    service, actor = context
    async with service.lock:
        if not await service.reserve(actor, key, "POST", "enrollments", body.model_dump()):
            conflict()  # The secret is only ever returned once.
        return await service.create(
            actor, body.mode, body.name, body.approver_id, body.approver_revision
        )


@router.get(
    "/enrollments/{identifier}", response_model=EnrollmentStatus, response_model_exclude_none=True
)
async def status(identifier: Identifier, context: Context):
    service, actor = context
    async with service.lock:
        return await service.inspect(identifier, actor)


@router.post("/enrollments/{identifier}/confirm", response_model=ActivatedPhone)
async def confirm(identifier: Identifier, body: Approval, context: Context, key: Key):
    service, actor = context
    async with service.lock:
        if not await service.reserve(
            actor, key, "POST", "confirm/" + identifier, body.model_dump()
        ):
            conflict()
        return await service.approve(identifier, actor, body.claim)


@router.delete("/enrollments/{identifier}", status_code=204)
async def cancel(identifier: Identifier, context: Context, key: Key):
    service, actor = context
    async with service.lock:
        # Reservation records the request digest, not completion of the relay call.
        await service.reserve(actor, key, "DELETE", "enrollments/" + identifier, None)
        await service.cancel_request(identifier, actor)
    return Response(status_code=204)


@router.patch("/{identifier}", response_model=PhoneRevision)
async def edit(identifier: Identifier, body: Preferences, context: Context, key: Key):
    service, actor = context
    params = body.model_dump(exclude_none=True)
    if len(params) < 2:
        raise HTTPException(422, "Select a preference")
    async with service.lock:
        if not await service.reserve(actor, key, "PATCH", identifier, params):
            conflict()
        return await service.patch(identifier, actor, params)


@router.post("/{identifier}/test", status_code=202, response_model=QueuedTest)
async def test(identifier: Identifier, context: Context, key: Key):
    service, actor = context
    async with service.lock:
        if not await service.reserve(actor, key, "POST", identifier + "/test", None):
            conflict()
        return await service.test(identifier, actor)


@router.delete("/{identifier}", status_code=204)
async def remove(identifier: Identifier, context: Context, key: Key):
    service, actor = context
    async with service.lock:
        # A recorded request can outlive an interrupted delete. Always finish
        # the idempotent operation after checking actor and request digest.
        await service.reserve(actor, key, "DELETE", identifier, None)
        await service.remove(identifier, actor)
    return Response(status_code=204)
