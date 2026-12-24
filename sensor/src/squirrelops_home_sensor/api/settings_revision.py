"""Optimistic concurrency for settings shared by all management clients."""
from __future__ import annotations

import asyncio
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import Depends, HTTPException, Request, Response

from squirrelops_home_sensor.api.deps import verify_client_cert


def _lock(request: Request) -> asyncio.Lock:
    state = request.app.state
    if not hasattr(state, "settings_lock"):
        state.settings_lock = asyncio.Lock()
        state.settings_tags = {}
    return state.settings_lock


async def _recheck(request: Request) -> None:
    # Use the same dependency as the route, this time after the wait.
    if verify_client_cert not in request.app.dependency_overrides:
        await verify_client_cert(request)


@asynccontextmanager
async def delivery_guard(request: Request) -> AsyncIterator[None]:
    """Do not send a confirmed test to a destination changed by another manager."""
    expected = request.headers.getlist("if-match")
    if not expected:
        yield
        return
    async with _lock(request):
        await _recheck(request)
        if expected != [request.app.state.settings_tags.get("/config/alert-methods")]:
            raise HTTPException(status_code=412, detail="Review the current destination")
        yield


async def delivery_revision(
    request: Request, _auth: dict = Depends(verify_client_cert),
) -> None:
    async with delivery_guard(request):
        pass


async def settings_revision(
    request: Request, response: Response, _auth: dict = Depends(verify_client_cert),
) -> AsyncIterator[None]:
    """Compare and mutate under one lock, including legacy unconditional writes.

    The running sensor owns one in-memory config. Its three overlapping views
    use separate strong tags invalidated together. Never hash a credential or
    expose a predictable revision. A restart invalidates every cached edit.
    """
    async with _lock(request):
        await _recheck(request)
        path = request.scope["route"].path
        tags = request.app.state.settings_tags
        tag = tags.setdefault(path, f'"{secrets.token_hex(24)}"')
        if request.method == "PUT":
            expected = request.headers.getlist("if-match")
            if expected and expected != [tag]:
                raise HTTPException(status_code=412, detail="Reload settings and review your edit")
            tag = f'"{secrets.token_hex(24)}"'
        response.headers["Cache-Control"] = "no-store"
        response.headers["ETag"] = tag
        try:
            yield
        except HTTPException as error:
            # Rejected validation and rate limits leave the settings intact.
            if error.status_code not in (400, 422, 429):
                tags.clear()
            raise
        except BaseException:
            tags.clear()  # A cancelled write might have reached persistence.
            raise
        else:
            if request.method == "PUT":
                tags.clear()
                tags[path] = tag
