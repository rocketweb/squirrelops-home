"""WebSocket endpoint: auth, subscribe, replay from sequence, live events, keepalive."""
from __future__ import annotations

import asyncio
import json
import logging
import time

import aiosqlite
from fastapi import APIRouter
from starlette.websockets import WebSocket, WebSocketDisconnect

from squirrelops_home_sensor.api.deps import is_loopback_client
from squirrelops_home_sensor.tls_client_auth import (
    client_cert_fingerprint_from_scope,
    is_tls_transport,
)

router = APIRouter(tags=["websocket"])

# Keepalive constants
PING_INTERVAL_SECONDS = 30
MAX_MISSED_PONGS = 3
AUTH_TIMEOUT_SECONDS = 10

logger = logging.getLogger(__name__)


class WebSocketClient:
    """Represents a connected, authenticated WebSocket client."""

    def __init__(self, ws: WebSocket, client_name: str, fingerprint: str):
        self.ws = ws
        self.client_name = client_name
        self.fingerprint = fingerprint
        self.last_pong: float = time.time()
        self.missed_pongs: int = 0

    async def send_event(self, seq: int, event_type: str, payload: dict) -> bool:
        """Send an event to the client. Returns False if send fails."""
        try:
            await self.ws.send_json({
                "type": "event",
                "seq": seq,
                "event_type": event_type,
                "payload": payload,
            })
            return True
        except Exception:
            return False


# Module-level set of connected clients
_connected_clients: set[WebSocketClient] = set()


async def broadcast_event(seq: int, event_type: str, payload: dict) -> None:
    """Broadcast an event to all connected WebSocket clients."""
    disconnected = []
    for client in list(_connected_clients):
        success = await client.send_event(seq, event_type, payload)
        if not success:
            disconnected.append(client)
    for client in disconnected:
        _connected_clients.discard(client)


async def _authenticate(
    ws: WebSocket, db: aiosqlite.Connection
) -> tuple[str, str] | None:
    """Wait for auth frame and validate. Returns (client_name, fingerprint) or None."""
    try:
        raw = await asyncio.wait_for(ws.receive_json(), timeout=AUTH_TIMEOUT_SECONDS)
    except (TimeoutError, WebSocketDisconnect):
        return None

    except (json.JSONDecodeError, UnicodeDecodeError, KeyError):
        raw = None

    if not isinstance(raw, dict):
        await ws.send_json({"type": "auth_error", "reason": "Expected a JSON auth object."})
        return None

    msg_type = raw.get("type")

    if msg_type != "auth":
        await ws.send_json({
            "type": "auth_error",
            "reason": "First message must be an auth frame.",
        })
        return None

    tls_fingerprint = client_cert_fingerprint_from_scope(ws.scope)
    if tls_fingerprint:
        cursor = await db.execute(
            """SELECT client_name FROM pairing
               WHERE client_cert_fingerprint = ? AND status = 'active'""",
            (tls_fingerprint,),
        )
        row = await cursor.fetchone()
        if row:
            return row[0], tls_fingerprint

    if is_tls_transport(ws.scope) or ws.scope.get("scheme") == "wss":
        await ws.send_json({
            "type": "auth_error",
            "reason": "Valid TLS client certificate required.",
        })
        return None

    # Non-TLS development fallback is restricted to a literal loopback peer.
    client = ws.scope.get("client")
    client_host = client[0] if isinstance(client, (list, tuple)) and client else None
    if not is_loopback_client(client_host):
        await ws.send_json({
            "type": "auth_error",
            "reason": "Non-TLS authentication is restricted to loopback.",
        })
        return None

    fingerprint = raw.get("cert_fingerprint")
    token = raw.get("token")

    if any(value is not None and not isinstance(value, str) for value in (fingerprint, token)):
        await ws.send_json({"type": "auth_error", "reason": "Invalid credentials."})
        return None

    if fingerprint:
        # A cert fingerprint is an identifier derived from the public client
        # cert, not a secret, so it only authenticates a locally-paired client
        # over the non-TLS dev path. Require is_local=1 to match deps.py and the
        # token path below (previously this path omitted the constraint).
        cursor = await db.execute(
            """SELECT client_name FROM pairing
               WHERE client_cert_fingerprint = ?
                 AND is_local = 1 AND status = 'active'""",
            (fingerprint,),
        )
        row = await cursor.fetchone()
        if row:
            return row[0], fingerprint

    if token:
        cursor = await db.execute(
            """SELECT client_name FROM pairing
               WHERE client_cert_fingerprint = ?
                 AND is_local = 1 AND status = 'active'""",
            (token,),
        )
        row = await cursor.fetchone()
        if row:
            return row[0], token

    await ws.send_json({
        "type": "auth_error",
        "reason": "Invalid credentials.",
    })
    return None


_REPLAY_BATCH_SIZE = 500


async def _replay_events(
    ws: WebSocket, db: aiosqlite.Connection, since_seq: int
) -> None:
    """Replay events with seq > since_seq, then send replay_complete.

    Every read here is a committed read (the shared connection sends reads
    from outside the write transaction to its read pool), so replay never
    sends an event whose transaction could still roll back. The log is read
    in pages of ``_REPLAY_BATCH_SIZE`` up to the highest sequence committed
    when replay began; anything committed later reaches this client live,
    since it registered before asking. One writer commits at a time, in
    sequence order, so no lower sequence can commit after a higher one is
    read.
    """
    cursor = await db.execute("SELECT COALESCE(MAX(seq), 0) FROM events")
    row = await cursor.fetchone()
    through = int(row[0]) if row else 0

    last_seq = since_seq
    total_sent = 0
    while last_seq < through:
        cursor = await db.execute(
            "SELECT seq, event_type, payload FROM events "
            "WHERE seq > ? AND seq <= ? ORDER BY seq LIMIT ?",
            (last_seq, through, _REPLAY_BATCH_SIZE),
        )
        rows = await cursor.fetchall()
        if not rows:
            break
        # Columns: seq(0), event_type(1), payload(2)
        for row in rows:
            payload = row[2]
            if isinstance(payload, str):
                try:
                    payload = json.loads(payload)
                except (json.JSONDecodeError, TypeError):
                    pass

            await ws.send_json({
                "type": "event",
                "seq": row[0],
                "event_type": row[1],
                "payload": payload,
            })
            last_seq = row[0]
            total_sent += 1

    if total_sent == 0 and since_seq == 0:
        last_seq = through

    await ws.send_json({
        "type": "replay_complete",
        "last_seq": last_seq,
    })


async def _keepalive_loop(client: WebSocketClient) -> None:
    """Send pings every PING_INTERVAL_SECONDS. Close after MAX_MISSED_PONGS."""
    while True:
        await asyncio.sleep(PING_INTERVAL_SECONDS)
        try:
            await client.ws.send_json({"type": "ping"})
            client.missed_pongs += 1
            if client.missed_pongs >= MAX_MISSED_PONGS:
                await client.ws.close()
                return
        except Exception:
            return


@router.websocket("/ws/events")
async def ws_events(ws: WebSocket):
    """WebSocket endpoint for real-time event streaming.

    Protocol:
    1. Client connects
    2. Client sends auth frame: {"type":"auth","cert_fingerprint":"sha256:..."}
    3. Server validates -> auth_ok or auth_error+close
    4. Client optionally sends: {"type":"replay","since_seq":N}
    5. Server replays missed events -> replay_complete
    6. Live event streaming begins
    7. Keepalive: server pings every 30s, client pongs, 3 missed = close
    """
    await ws.accept()

    # Get DB from app state dependency -- we need direct access here since
    # WebSocket endpoints don't use standard FastAPI dependency injection the same way.
    # In tests, the app has dependency_overrides; we call the override directly.
    from squirrelops_home_sensor.api.deps import get_db

    db_dep = ws.app.dependency_overrides.get(get_db, get_db)

    # Handle both generator and direct-return overrides
    db = None
    db_gen = None
    result = db_dep()
    if hasattr(result, "__anext__"):
        db_gen = result
        db = await result.__anext__()
    else:
        db = await result

    try:
        # Step 1: Authenticate
        auth_result = await _authenticate(ws, db)
        if auth_result is None:
            try:
                await ws.close()
            except (OSError, RuntimeError, WebSocketDisconnect):
                logger.warning(
                    "Failed to close unauthenticated WebSocket cleanly",
                    exc_info=True,
                )
            return

        client_name, fingerprint = auth_result
        await ws.send_json({"type": "auth_ok"})

        # Create client and register
        client = WebSocketClient(ws, client_name, fingerprint)
        _connected_clients.add(client)

        # Start keepalive task
        keepalive_task = asyncio.create_task(_keepalive_loop(client))

        try:
            # Step 2: Listen for client messages (replay requests, pongs)
            while True:
                try:
                    raw = await ws.receive_json()
                except WebSocketDisconnect:
                    break
                except (json.JSONDecodeError, UnicodeDecodeError, KeyError):
                    await ws.close(code=1007, reason="Invalid JSON message.")
                    break

                if not isinstance(raw, dict):
                    await ws.close(code=1008, reason="Expected a JSON object.")
                    break

                msg_type = raw.get("type")

                if msg_type == "replay":
                    since_seq = raw.get("since_seq", 0)
                    if type(since_seq) is not int or not 0 <= since_seq <= 2**63 - 1:
                        await ws.close(code=1008, reason="Invalid replay sequence.")
                        break
                    await _replay_events(ws, db, since_seq)

                elif msg_type == "pong":
                    client.missed_pongs = 0
                    client.last_pong = time.time()

                # Other message types are silently ignored

        finally:
            keepalive_task.cancel()
            _connected_clients.discard(client)

    finally:
        # Clean up DB generator if applicable
        if db_gen is not None:
            try:
                await db_gen.__anext__()
            except StopAsyncIteration:
                pass
            except Exception:
                logger.warning(
                    "WebSocket database dependency cleanup failed",
                    exc_info=True,
                )
