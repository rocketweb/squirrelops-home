"""A client never receives a live event before an older replayed one.

The fifth release review of 2.3.0 (High 3) paused a registered client at the
end of replay page one and committed a Critical update for an alert whose
earlier High update was on page two. The live broadcast reached the client at
once, so it received ``Critical`` (live), then ``High`` (replay page two), then
``replay_complete``. The app applies updates for one alert in arrival order,
so its dashboard and notification ended at High while the database held
Critical.

These tests drive the real endpoint (``ws_events``) with a registered client
and the real broadcaster, wired to the event bus as ``__main__`` wires it.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from starlette.websockets import WebSocketDisconnect

from squirrelops_home_sensor.__main__ import open_db, run_migrations
from squirrelops_home_sensor.api import ws as ws_module
from squirrelops_home_sensor.api.deps import get_db
from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog

pytestmark = pytest.mark.asyncio

FINGERPRINT = "sha256:replay-order"


class Socket:
    """The app's end of one WebSocket, driven by the test."""

    def __init__(self, db: Any) -> None:
        async def database() -> Any:
            return db

        self.app = SimpleNamespace(dependency_overrides={get_db: database})
        self.scope = {"type": "websocket", "scheme": "ws", "client": ("127.0.0.1", 50000)}
        self.inbox: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        self.frames: list[dict[str, Any]] = []
        self.closed: tuple[int, str | None] | None = None
        self.on_frame: Callable[[dict[str, Any]], Awaitable[None]] | None = None

    async def accept(self) -> None:
        return None

    async def receive_json(self) -> dict[str, Any]:
        message = await self.inbox.get()
        if message is None:
            raise WebSocketDisconnect(1000)
        return message

    async def send_json(self, frame: dict[str, Any]) -> None:
        if self.closed is not None:
            raise RuntimeError("socket closed")
        self.frames.append(frame)
        if self.on_frame is not None:
            await self.on_frame(frame)

    async def close(self, code: int = 1000, reason: str | None = None) -> None:
        self.closed = (code, reason)
        self.inbox.put_nowait(None)

    def events(self) -> list[int]:
        return [frame["seq"] for frame in self.frames if frame.get("type") == "event"]

    def stream(self) -> list[Any]:
        """Event sequences and ``replay_complete`` markers, in arrival order."""
        return [
            frame["seq"] if frame["type"] == "event" else ("complete", frame["last_seq"])
            for frame in self.frames
            if frame["type"] in ("event", "replay_complete")
        ]


class Sensor:
    """A file database, its event bus, and live broadcast as ``__main__`` wires it."""

    def __init__(self, db: Any) -> None:
        self.db = db
        self.bus = EventBus(EventLog(db))
        self.broadcasts: list[asyncio.Task[None]] = []

        async def broadcast(event: dict[str, Any]) -> None:
            await ws_module.broadcast_event(
                seq=event["seq"], event_type=event["event_type"], payload=event["payload"]
            )

        def subscriber(event: dict[str, Any]) -> asyncio.Task[None]:
            task = asyncio.ensure_future(broadcast(event))
            self.broadcasts.append(task)
            return task

        async def callback(event: dict[str, Any]) -> None:
            await subscriber(event)

        self.bus.subscribe(["*"], callback)

    async def alert(self, alert_id: int, severity: str) -> int:
        """Raise an alert, or update it, as a recorder does."""
        async with self.bus.transaction(self.db) as events:
            cursor = await self.db.execute(
                "SELECT 1 FROM home_alerts WHERE id = ?", (alert_id,)
            )
            exists = await cursor.fetchone() is not None
            if exists:
                await self.db.execute(
                    "UPDATE home_alerts SET severity = ? WHERE id = ?", (severity, alert_id)
                )
            else:
                await self.db.execute(
                    """INSERT INTO home_alerts (id, alert_type, severity, title, detail,
                           created_at)
                       VALUES (?, 'decoy.trip', ?, 'Decoy tripped', '{}',
                               '2026-12-05T10:00:00Z')""",
                    (alert_id, severity),
                )
            seq = await events.publish(
                "alert.updated" if exists else "alert.new",
                {"id": alert_id, "alert_type": "decoy.trip", "severity": severity,
                 "title": "Decoy tripped", "created_at": "2026-12-05T10:00:00Z"},
            )
        await self.broadcasted()
        return seq

    async def note(self, index: int) -> int:
        seq = await self.bus.publish("system.test", {"index": index})
        await self.broadcasted()
        return seq

    async def broadcasted(self) -> None:
        """Let every scheduled broadcast reach the clients (sent or held)."""
        for _ in range(5):
            await asyncio.sleep(0)
        await asyncio.gather(*self.broadcasts)


async def _open(tmp_path: Path) -> Sensor:
    db = await open_db(tmp_path / "squirrelops.db")
    await run_migrations(db)
    async with transaction(db):
        await db.execute(
            """INSERT INTO pairing (client_name, client_cert_fingerprint, is_local, paired_at)
               VALUES ('app', ?, 1, '2026-12-05T09:00:00Z')""",
            (FINGERPRINT,),
        )
    return Sensor(db)


async def _until(condition: Callable[[], bool], timeout: float = 5.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not condition():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.01)


async def _connect(socket: Socket) -> asyncio.Task[None]:
    endpoint = asyncio.create_task(ws_module.ws_events(socket))  # type: ignore[arg-type]
    socket.inbox.put_nowait({"type": "auth", "cert_fingerprint": FINGERPRINT})
    await _until(lambda: any(frame["type"] == "auth_ok" for frame in socket.frames))
    await _until(lambda: any(c.ws is socket for c in ws_module._connected_clients))
    return endpoint


async def _hang_up(socket: Socket, endpoint: asyncio.Task[None]) -> None:
    socket.inbox.put_nowait(None)
    await asyncio.wait_for(endpoint, 5)
    assert not any(c.ws is socket for c in ws_module._connected_clients)


def _complete(socket: Socket) -> bool:
    return any(frame["type"] == "replay_complete" for frame in socket.frames)


async def test_a_live_critical_update_never_arrives_before_an_older_replayed_one(
    tmp_path, monkeypatch
) -> None:
    """The review's interleaving. Replay pages hold two events; alert 1's
    High update (501) is on page two. While the client is paused at the end
    of page one, a Critical update (502) commits and is broadcast. Fails at
    91ae51a with ``[1, 2, 4, 3, ('complete', 3)]``: the live Critical, then
    the replayed High, then ``replay_complete``."""
    monkeypatch.setattr(ws_module, "_REPLAY_BATCH_SIZE", 2)
    sensor = await _open(tmp_path)
    socket = Socket(sensor.db)
    try:
        await sensor.alert(1, "medium")  # 1
        await sensor.alert(2, "low")  # 2
        await sensor.alert(1, "high")  # 3, "501": replay page two

        live: list[int] = []

        async def pause_after_page_one(frame: dict[str, Any]) -> None:
            if frame.get("seq") == 2 and not live:
                live.append(await sensor.alert(1, "critical"))  # 4, "502"

        socket.on_frame = pause_after_page_one
        endpoint = await _connect(socket)
        socket.inbox.put_nowait({"type": "replay", "since_seq": 0})
        await _until(lambda: _complete(socket) and 4 in socket.events())

        assert live == [4]
        assert socket.stream() == [1, 2, 3, ("complete", 3), 4]
        last = [f for f in socket.frames if f.get("type") == "event"][-1]
        assert (last["payload"]["id"], last["payload"]["severity"]) == (1, "critical")
        await _hang_up(socket, endpoint)
    finally:
        await sensor.db.close()


async def test_an_event_broadcast_before_the_replay_request_is_not_sent_first(
    tmp_path,
) -> None:
    """Between ``auth_ok`` and the app's replay request a committed event was
    sent live, and the replay sent it again after older events. It now waits
    for the replay, which carries it once, in order. Fails at 91ae51a with
    ``[3, 1, 2, 3, ('complete', 3)]``."""
    sensor = await _open(tmp_path)
    socket = Socket(sensor.db)
    try:
        await sensor.alert(1, "high")  # 1
        await sensor.note(0)  # 2
        endpoint = await _connect(socket)
        await sensor.alert(1, "critical")  # 3, before the app asks for replay
        socket.inbox.put_nowait({"type": "replay", "since_seq": 0})
        await _until(lambda: _complete(socket))
        await sensor.broadcasted()

        assert socket.stream() == [1, 2, 3, ("complete", 3)]
        await _hang_up(socket, endpoint)
    finally:
        await sensor.db.close()


async def test_live_events_held_during_replay_follow_replay_complete_once(
    tmp_path, monkeypatch
) -> None:
    """Events committed during replay, above where it began, follow
    ``replay_complete`` in order; one also replayed is not sent twice."""
    monkeypatch.setattr(ws_module, "_REPLAY_BATCH_SIZE", 2)
    sensor = await _open(tmp_path)
    socket = Socket(sensor.db)
    try:
        for index in range(3):
            await sensor.note(index)  # 1..3
        fired: list[int] = []

        async def during_replay(frame: dict[str, Any]) -> None:
            if frame.get("seq") == 1 and not fired:
                fired.append(await sensor.note(10))  # 4
                fired.append(await sensor.note(11))  # 5

        socket.on_frame = during_replay
        endpoint = await _connect(socket)
        socket.inbox.put_nowait({"type": "replay", "since_seq": 0})
        await _until(lambda: _complete(socket) and 5 in socket.events())

        assert socket.stream() == [1, 2, 3, ("complete", 3), 4, 5]
        await sensor.note(12)  # 6: live once replay is done
        await _until(lambda: 6 in socket.events())
        assert socket.events() == [1, 2, 3, 4, 5, 6]
        await _hang_up(socket, endpoint)
    finally:
        await sensor.db.close()


async def test_a_held_backlog_past_its_bound_is_resynchronized_from_the_log(
    tmp_path, monkeypatch
) -> None:
    """Past ``_MAX_HELD_EVENTS`` the held events are dropped and the replay
    reads them from the log: every event arrives once, in order, before
    ``replay_complete``."""
    monkeypatch.setattr(ws_module, "_REPLAY_BATCH_SIZE", 2)
    monkeypatch.setattr(ws_module, "_MAX_HELD_EVENTS", 2)
    sensor = await _open(tmp_path)
    socket = Socket(sensor.db)
    try:
        for index in range(3):
            await sensor.note(index)  # 1..3
        fired: list[int] = []

        async def burst(frame: dict[str, Any]) -> None:
            if frame.get("seq") == 2 and not fired:
                for index in range(5):
                    fired.append(await sensor.note(100 + index))  # 4..8

        socket.on_frame = burst
        endpoint = await _connect(socket)
        socket.inbox.put_nowait({"type": "replay", "since_seq": 0})
        await _until(lambda: _complete(socket))
        await sensor.broadcasted()

        assert fired == [4, 5, 6, 7, 8]
        assert socket.stream() == [1, 2, 3, 4, 5, 6, 7, 8, ("complete", 8)]
        assert socket.closed is None
        await _hang_up(socket, endpoint)
    finally:
        await sensor.db.close()


async def test_a_client_that_cannot_catch_up_is_closed_to_reconnect(
    tmp_path, monkeypatch
) -> None:
    """If every replay pass overflows the bound, the connection is closed
    (1013, try again later) without sending anything out of order; the app
    reconnects and replays from its cursor."""
    monkeypatch.setattr(ws_module, "_REPLAY_BATCH_SIZE", 1)
    monkeypatch.setattr(ws_module, "_MAX_HELD_EVENTS", 1)
    monkeypatch.setattr(ws_module, "_MAX_REPLAY_PASSES", 2)
    sensor = await _open(tmp_path)
    socket = Socket(sensor.db)
    try:
        await sensor.note(0)  # 1
        counter = iter(range(1000))

        async def flood(frame: dict[str, Any]) -> None:
            if frame.get("type") == "event":
                for _ in range(3):
                    await sensor.note(next(counter))

        socket.on_frame = flood
        endpoint = await _connect(socket)
        socket.inbox.put_nowait({"type": "replay", "since_seq": 0})
        await asyncio.wait_for(endpoint, 5)

        assert socket.closed is not None and socket.closed[0] == 1013
        assert not _complete(socket)
        events = socket.events()
        assert events == sorted(set(events))
    finally:
        await sensor.db.close()


async def test_a_client_that_never_asks_for_replay_still_goes_live(
    tmp_path, monkeypatch
) -> None:
    """Replay is optional. Live events held since ``auth_ok`` are sent once
    the client's first message is something else, or after a short grace."""
    monkeypatch.setattr(ws_module, "_REPLAY_REQUEST_GRACE_SECONDS", 0.05)
    sensor = await _open(tmp_path)
    try:
        quiet = Socket(sensor.db)
        endpoint = await _connect(quiet)
        await sensor.note(0)  # 1
        await _until(lambda: quiet.events() == [1])
        await sensor.note(1)  # 2
        await _until(lambda: quiet.events() == [1, 2])
        await _hang_up(quiet, endpoint)

        monkeypatch.setattr(ws_module, "_REPLAY_REQUEST_GRACE_SECONDS", 30)
        talker = Socket(sensor.db)
        endpoint = await _connect(talker)
        await sensor.note(2)  # 3
        talker.inbox.put_nowait({"type": "pong"})
        await _until(lambda: talker.events() == [3], timeout=2)
        await _hang_up(talker, endpoint)
    finally:
        await sensor.db.close()
