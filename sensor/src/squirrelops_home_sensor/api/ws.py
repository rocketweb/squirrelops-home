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

# Live events held for one client while it replays. Past this, the held
# events are dropped and the replay reads them from the event log instead.
_MAX_HELD_EVENTS = 1000
# Replay passes over the log before a client whose held events keep
# overflowing is closed, to reconnect and replay from its cursor.
_MAX_REPLAY_PASSES = 3
# How long a new client's live events wait for it to ask for replay. The app
# asks at once; a client that never asks goes live after this, or at its
# first other message.
_REPLAY_REQUEST_GRACE_SECONDS = 5.0
# Close code for a client that could not catch up: 1013, "try again later".
_CLOSE_RESYNC = 1013

logger = logging.getLogger(__name__)


class _ResyncRequiredError(Exception):
    """The client's held live events overflowed and could not be recovered."""


class _ClientGoneError(Exception):
    """A send to the client failed: the connection is gone."""


class WebSocketClient:
    """Represents a connected, authenticated WebSocket client.

    A client never receives a live event before an older event its replay
    still has to send. From registration until its replay completes (or it
    shows it will not replay), live events are held, not sent; afterwards
    only those above what the replay sent are sent, in sequence order.
    Held events are bounded by ``_MAX_HELD_EVENTS``: an overflow drops them,
    and the replay reads them from the event log, where every broadcast
    event was committed before it was broadcast.
    """

    def __init__(self, ws: WebSocket, client_name: str, fingerprint: str):
        self.ws = ws
        self.client_name = client_name
        self.fingerprint = fingerprint
        self.revoked = False
        self.last_pong: float = time.time()
        self.missed_pongs: int = 0
        # Held from registration: the app asks for replay right after
        # ``auth_ok``, and an event committed in between would otherwise
        # arrive before the older events the replay sends.
        self._holding = True
        self._held: list[tuple[int, str, dict]] = []
        self._overflowed = False

    @property
    def holding(self) -> bool:
        return self._holding

    def hold(self) -> None:
        """Hold live events from now on (a replay is starting)."""
        self._holding = True

    def take_overflow(self) -> bool:
        """Whether held events were dropped since the last call."""
        overflowed, self._overflowed = self._overflowed, False
        return overflowed

    async def deliver(self, seq: int, event_type: str, payload: dict) -> bool:
        """Deliver one live event: send it, or hold it while replaying.

        Returns False only if a send failed.
        """
        if self.revoked:
            return False
        if self._holding:
            if len(self._held) >= _MAX_HELD_EVENTS:
                self._held.clear()
                self._overflowed = True
            if not self._overflowed:
                self._held.append((seq, event_type, payload))
            return True
        return await self.send_event(seq, event_type, payload)

    async def release(self, sent_through: int) -> bool:
        """Send the held events above ``sent_through`` in order, then go live.

        Events broadcast while this runs are held and sent by it, so nothing
        overtakes them. Returns False if a send failed. Raises
        ``_ResyncRequiredError`` if the held events overflowed meanwhile.
        """
        while self._held:
            if self._overflowed:
                raise _ResyncRequiredError
            seq, event_type, payload = self._held.pop(0)
            if seq <= sent_through:
                continue
            if not await self.send_event(seq, event_type, payload):
                return False
            sent_through = seq
        if self._overflowed:
            raise _ResyncRequiredError
        self._holding = False
        return True

    async def send_event(self, seq: int, event_type: str, payload: dict) -> bool:
        """Send an event to the client. Returns False if send fails."""
        if self.revoked:
            return False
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


_revocation_epoch = 0


_closing_sessions: set[asyncio.Task[None]] = set()


def disconnect_manager(fingerprint: str) -> list[asyncio.Task[None]]:
    """Mark all matching sessions closed before yielding to the network."""
    global _revocation_epoch
    _revocation_epoch += 1
    removed = [c for c in _connected_clients if c.fingerprint == fingerprint]
    for client in removed:
        _connected_clients.discard(client)
        client.revoked = True

    async def close(client: WebSocketClient) -> None:
        try:
            await asyncio.wait_for(client.ws.close(code=1008), timeout=1)
        except (TimeoutError, OSError, RuntimeError, WebSocketDisconnect):
            logger.debug("Revoked socket already closed")

    tasks = [asyncio.create_task(close(client)) for client in removed]
    _closing_sessions.update(tasks)
    for task in tasks:
        task.add_done_callback(_closing_sessions.discard)
    return tasks


async def broadcast_event(seq: int, event_type: str, payload: dict) -> None:
    """Broadcast an event to all connected WebSocket clients."""
    disconnected = []
    for client in list(_connected_clients):
        success = await client.deliver(seq, event_type, payload)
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
    ws: WebSocket,
    db: aiosqlite.Connection,
    since_seq: int,
    client: WebSocketClient | None = None,
) -> int:
    """Replay events with seq > since_seq, then send replay_complete.

    Every read here is a committed read (the shared connection sends reads
    from outside the write transaction to its read pool), so replay never
    sends an event whose transaction could still roll back. The log is read
    in pages of ``_REPLAY_BATCH_SIZE`` up to the highest sequence committed
    when the pass began. One writer commits at a time, in sequence order, so
    no lower sequence can commit after a higher one is read.

    With ``client`` (a registered client), its live events are held for the
    whole replay, and sent after ``replay_complete`` if above the replay's
    last sequence. If the held events overflow, another pass reads them from
    the log; after ``_MAX_REPLAY_PASSES`` overflowing passes this raises
    ``_ResyncRequiredError``. Returns the last sequence replayed.
    """
    if client is not None:
        client.hold()
    last_seq = await _replay_pass(ws, db, since_seq, client)
    if client is not None:
        passes = 1
        while client.take_overflow():
            if passes >= _MAX_REPLAY_PASSES:
                raise _ResyncRequiredError
            passes += 1
            last_seq = await _replay_pass(ws, db, last_seq, client)

    await ws.send_json({
        "type": "replay_complete",
        "last_seq": last_seq,
    })
    if client is not None and not await client.release(last_seq):
        raise _ClientGoneError
    return last_seq


async def _replay_pass(
    ws: WebSocket, db: aiosqlite.Connection, since_seq: int, client: WebSocketClient | None = None
) -> int:
    """Send the logged events above ``since_seq`` up to the highest committed
    when the pass began. Returns the last sequence sent (or, on an empty
    replay from zero, that highest sequence)."""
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
            if client is not None and client.revoked:
                raise _ClientGoneError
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
    return last_seq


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


async def _close_for_resync(ws: WebSocket) -> None:
    """Close a client that fell too far behind; it reconnects and replays."""
    logger.warning(
        "WebSocket client fell more than %d events behind during replay; "
        "closing it to reconnect and replay from its cursor",
        _MAX_HELD_EVENTS,
    )
    try:
        await ws.close(code=_CLOSE_RESYNC, reason="Event backlog; reconnect and replay.")
    except (OSError, RuntimeError, WebSocketDisconnect):
        logger.warning("Failed to close a lagging WebSocket cleanly", exc_info=True)


@router.websocket("/ws/events")
async def ws_events(ws: WebSocket):
    """WebSocket endpoint for real-time event streaming.

    Protocol:
    1. Client connects
    2. Client sends auth frame: {"type":"auth","cert_fingerprint":"sha256:..."}
    3. Server validates -> auth_ok or auth_error+close
    4. Client optionally sends: {"type":"replay","since_seq":N}
    5. Server replays missed events -> replay_complete
    6. Live event streaming begins. Live events committed from step 3 on
       are held until replay completes and then sent if newer than the
       replay; a client whose first message is not a replay request, or
       that sends none within ``_REPLAY_REQUEST_GRACE_SECONDS``, gets them
       then. A client that falls too far behind is closed with 1013.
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
        epoch = _revocation_epoch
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
        if client_cert_fingerprint_from_scope(ws.scope):
            from squirrelops_home_sensor.db.coordinator import transaction

            # Record one successful connection, never every HTTP request.
            async with transaction(db):
                await db.execute(
                    """UPDATE pairing SET last_connected_at = strftime('%Y-%m-%dT%H:%M:%SZ','now')
                       WHERE client_cert_fingerprint = ? AND status = 'active'""",
                    (fingerprint,),
                )
        await ws.send_json({"type": "auth_ok"})

        # A revoke may have committed during authentication or the reply.
        # Nothing can interleave between the final check and registration.
        while epoch != _revocation_epoch:
            epoch = _revocation_epoch
            cursor = await db.execute(
                "SELECT 1 FROM pairing WHERE client_cert_fingerprint = ? AND status = 'active'",
                (fingerprint,),
            )
            if not await cursor.fetchone():
                await ws.close(code=1008)
                return

        # Create client and register
        client = WebSocketClient(ws, client_name, fingerprint)
        _connected_clients.add(client)

        # Start keepalive task
        keepalive_task = asyncio.create_task(_keepalive_loop(client))

        try:
            # Step 2: Listen for client messages (replay requests, pongs)
            while True:
                try:
                    if client.holding:
                        # Waiting for a first replay request. Without one in
                        # the grace period, release the held events and go
                        # live.
                        try:
                            raw = await asyncio.wait_for(
                                ws.receive_json(), timeout=_REPLAY_REQUEST_GRACE_SECONDS
                            )
                        except TimeoutError:
                            if not await client.release(0):
                                break
                            continue
                    else:
                        raw = await ws.receive_json()
                except WebSocketDisconnect:
                    break
                except _ResyncRequiredError:
                    await _close_for_resync(ws)
                    break
                except (json.JSONDecodeError, UnicodeDecodeError, KeyError):
                    await ws.close(code=1007, reason="Invalid JSON message.")
                    break

                if client.revoked:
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
                    try:
                        await _replay_events(ws, db, since_seq, client)
                    except _ResyncRequiredError:
                        await _close_for_resync(ws)
                        break
                    except _ClientGoneError:
                        break
                    continue

                if client.holding:
                    # Any other first message: this client does not replay.
                    try:
                        if not await client.release(0):
                            break
                    except _ResyncRequiredError:
                        await _close_for_resync(ws)
                        break

                if msg_type == "pong":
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
