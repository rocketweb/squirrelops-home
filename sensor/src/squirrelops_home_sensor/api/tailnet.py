"""Optional native Linux management on the local Tailscale interface."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import socket
import ssl
from typing import Any

import psutil
import uvicorn
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict
from uvicorn.server import ServerState

from ..db.coordinator import transaction
from ..tls_client_auth import (
    ClientCertH11Protocol,
    ClientCertWebSocketProtocol,
    client_cert_fingerprint_from_scope,
)
from .deps import verify_client_cert

router = APIRouter(prefix="/system", tags=["remote access"])
log = logging.getLogger(__name__)
NETWORK = ipaddress.ip_network("100.64.0.0/10")
DEVICE = "tailscale0"


def address() -> str | None:
    try:
        if not getattr(psutil.net_if_stats().get(DEVICE), "isup", False):
            return None
        matches = [
            item.address
            for item in psutil.net_if_addrs().get(DEVICE, ())
            if item.family == socket.AF_INET and ipaddress.ip_address(item.address) in NETWORK
        ]
        return matches[0] if len(matches) == 1 else None
    except (OSError, ValueError, RuntimeError):
        return None


class TailnetStatus(BaseModel):
    sensor_id: str
    address: str | None
    port: int
    enabled: bool
    remote: bool


class Preference(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    enabled: bool


class Tailnet:
    """One independent TLS listener. LAN monitoring never depends on it."""

    def __init__(self, app, db, port: int, tls: dict[str, Any]):
        self.app = app
        self.db = db
        self.port = port
        self.tls = tls
        self.bound: str | None = None
        self.server: asyncio.Server | None = None
        self.state = ServerState()
        self.task: asyncio.Task | None = None
        self.lock = asyncio.Lock()
        self.changes = asyncio.Lock()
        self.peers: set[str] = set()

    async def enabled(self, fingerprint: str) -> bool:
        row = await (
            await self.db.execute(
                "SELECT 1 FROM pairing WHERE status='active' AND tailscale_enabled=1 "
                "AND client_cert_fingerprint=?",
                (fingerprint,),
            )
        ).fetchone()
        return row is not None

    async def guarded(self, scope, receive, send):
        # This separate listener has no setup, pairing or anonymous endpoints.
        fp = client_cert_fingerprint_from_scope(scope)
        client = scope.get("client")
        setup = scope["path"].startswith("/pairing/") and scope.get("method") != "DELETE"
        if (
            setup
            or not fp
            or not client
            or ipaddress.ip_address(client[0]) not in NETWORK
            or not self.bound
            or not await self.enabled(fp)
        ):
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            else:
                await Response(status_code=403)(scope, receive, send)
            return
        scope["tailscale"] = True
        await self.app(scope, receive, send)

    async def _listen(self, host: str):
        options = dict(self.tls, ssl_cert_reqs=ssl.CERT_REQUIRED)
        config = uvicorn.Config(
            self.guarded,
            http=ClientCertH11Protocol,
            ws=ClientCertWebSocketProtocol,
            interface="asgi3",
            proxy_headers=False,
            log_config=None,
            access_log=False,
            lifespan="off",
            **options,
        )
        config.load()
        if not config.ssl:
            raise ValueError("TLS required")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, DEVICE.encode() + b"\0")
            sock.bind((host, self.port))
            sock.setblocking(False)
            state = self.state
            self.server = await asyncio.get_running_loop().create_server(
                lambda: ClientCertH11Protocol(config=config, server_state=state, app_state={}),
                sock=sock,
                ssl=config.ssl,
                ssl_handshake_timeout=8,
            )
            self.bound = host
        except BaseException:
            sock.close()
            raise

    async def _close(self):
        self.bound = None
        server, self.server = self.server, None
        if server:
            server.close()
        for connection in tuple(self.state.connections):
            connection.shutdown()
        self.state = ServerState()
        if server:
            # Python 3.12 waits for open streams too. Shut down the protocols
            # first so an idle WebSocket cannot stall revocation or monitoring.
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(server.wait_closed(), timeout=2)

    async def reconcile(self):
        async with self.lock:
            rows = await self.db.execute_fetchall(
                "SELECT client_cert_fingerprint FROM pairing "
                "WHERE status='active' AND tailscale_enabled=1"
            )
            peers = {row[0] for row in rows}
            host = address() if peers else None
            if self.bound != host or self.peers - peers:
                await self._close()
            self.peers = peers
            if host and not self.bound:
                await self._listen(host)

    async def _watch(self):
        failed = False
        while True:
            try:
                await self.reconcile()
                failed = False
            except Exception:
                async with self.lock:
                    await self._close()
                if not failed:
                    log.warning("Tailscale management unavailable. Check interface and port.")
                failed = True
            await asyncio.sleep(3)

    def start(self):
        self.app.state.tailnet = self
        self.task = asyncio.create_task(self._watch(), name="tailnet-management")

    async def stop(self):
        if self.task:
            self.task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.task
        async with self.lock:
            await self._close()


async def status(request, response, caller, change=None):
    service = getattr(request.app.state, "tailnet", None)
    if service is None:
        raise HTTPException(404, "Native Linux sensor required")
    fp = client_cert_fingerprint_from_scope(request.scope)
    if not fp or fp != caller.get("fingerprint"):
        raise HTTPException(403, "Paired certificate required")
    remote = bool(request.scope.get("tailscale"))
    if change is not None:
        async with service.changes:
            await set_access(service, fp, remote, change)
    sensor = request.app.state.config
    response.headers["Cache-Control"] = "no-store"
    return {
        "sensor_id": str(
            sensor.get("sensor", {}).get("id") or sensor.get("sensor_id") or "unknown"
        ),
        "address": address(),
        "port": service.port,
        "enabled": await service.enabled(fp),
        "remote": remote,
    }


async def set_access(service: Tailnet, fp: str, remote: bool, change: bool):
    if remote and change:
        raise HTTPException(403, "Enable from the local network")
    if change and not address():
        raise HTTPException(409, "Tailscale is not connected")
    previous = await service.enabled(fp)
    async with transaction(service.db):
        result = await service.db.execute(
            "UPDATE pairing SET tailscale_enabled=? WHERE status='active' "
            "AND client_cert_fingerprint=?",
            (int(change), fp),
        )
        if result.rowcount != 1:
            raise HTTPException(403, "Pairing changed")
    if change:
        try:
            await service.reconcile()
            if service.bound is None:
                raise OSError("Interface unavailable")
        except (OSError, ValueError) as error:
            if not previous:
                async with transaction(service.db):
                    await service.db.execute(
                        "UPDATE pairing SET tailscale_enabled=0 WHERE client_cert_fingerprint=?",
                        (fp,),
                    )
            raise HTTPException(503, "Tailscale listener unavailable") from error


@router.get("/tailscale", response_model=TailnetStatus)
async def read(request: Request, response: Response, caller=Depends(verify_client_cert)):
    return await status(request, response, caller)


@router.put("/tailscale", response_model=TailnetStatus)
async def update(
    preference: Preference, request: Request, response: Response, caller=Depends(verify_client_cert)
):
    return await status(request, response, caller, preference.enabled)
