"""Snapshot: no decoy can tell a registered self-test probe from a stranger.

The spec's decoy-surface constraint: the bytes a decoy returns to a probe
must equal what any other client gets. Each case starts a real listener,
registers a probe for one source port exactly as a self-test run does, then
sends the self-test's own request from that port and from an unregistered
port, through the real event bus and alert handler. The two responses are
compared byte for byte after masking only values the imitated server itself
changes on every response.

Covered: every classic decoy type, a Scouts fake host's HTTP and banner
listeners, and the Studio Build Mac's synthetic API listener. The Studio
case wires campaign grading to the registry as production does, since it is
the one decoy whose state a probe could otherwise change.
"""

from __future__ import annotations

import asyncio
import re
import socket
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock

import pytest

from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
from squirrelops_home_sensor.decoys.deep.ai_workbench import AIWorkbenchDecoy
from squirrelops_home_sensor.decoys.deep.campaign_store import NarrativeStore
from squirrelops_home_sensor.decoys.orchestrator import DecoyOrchestrator
from squirrelops_home_sensor.decoys.profile import compile_profile
from squirrelops_home_sensor.decoys.types.dev_server import DevServerDecoy
from squirrelops_home_sensor.decoys.types.file_share import FileShareDecoy
from squirrelops_home_sensor.decoys.types.home_assistant import HomeAssistantDecoy
from squirrelops_home_sensor.decoys.types.mimic import MimicDecoy
from squirrelops_home_sensor.selftest.registry import ProbeRegistry

SEED = b"tripwire-snapshot-seed-0000000000000000"
HOST = "127.0.0.1"
CLASSIC_TYPES = {
    "dev_server": DevServerDecoy,
    "file_share": FileShareDecoy,
    "home_assistant": HomeAssistantDecoy,
}
MIMIC_PRIMARY_ID = 60
MIMIC_HTTP_ID = 61
MIMIC_FTP_ID = 62
STUDIO_PRIMARY_ID = 41
STUDIO_SERVICE_ID = 42


@dataclass
class Listener:
    decoy_id: int
    port: int
    # How long to wait for more bytes before treating a quiet connection as
    # finished. A banner service never closes after an unknown command.
    idle_timeout: float = 3.0


def _mask_per_response_values(raw: bytes) -> bytes:
    """Drop what the imitated server itself changes on every response.

    - ``Date``: every HTTP server stamps each response with the current time.
    - ``self.__next_r``: the Next.js development server writes a fresh
      request id into each page it renders.

    Both differ between any two clients, so they cannot tell a probe from a
    stranger. Everything else must match byte for byte.
    """
    raw = re.sub(rb"(?im)^date: [^\r\n]*\r\n", b"", raw)
    return re.sub(rb'self\.__next_r="[A-Za-z0-9_-]+"', b'self.__next_r=""', raw)


def _request(port: int, bind_port: int | None, idle_timeout: float) -> bytes:
    """The self-test probe's exchange: a plain GET, then read until done."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(idle_timeout)
        if bind_port is not None:
            sock.bind((HOST, bind_port))
        sock.connect((HOST, port))
        sock.sendall(
            f"GET / HTTP/1.1\r\nHost: {HOST}:{port}\r\nConnection: close\r\n\r\n".encode()
        )
        chunks = []
        while True:
            try:
                chunk = sock.recv(65536)
            except TimeoutError:
                break
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((HOST, 0))
        return int(sock.getsockname()[1])


async def _insert_decoy(db, decoy_id: int, decoy_type: str, port: int) -> None:
    now = datetime.now(UTC).isoformat()
    await db.execute(
        """INSERT INTO decoys
           (id, name, decoy_type, bind_address, port, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, 'active', ?, ?)""",
        (decoy_id, f"decoy {decoy_id}", decoy_type, HOST, port, now, now),
    )
    await db.commit()


def _publisher(event_bus, decoy_id_for: Callable[[Any], int]):
    """Publish a decoy event as the owning orchestrator does."""
    loop = asyncio.get_running_loop()

    def publish(event) -> None:
        loop.create_task(
            event_bus.publish(
                "decoy.trip",
                {
                    "source_ip": event.source_ip,
                    "source_port": event.source_port,
                    "dest_port": event.dest_port,
                    "protocol": event.protocol,
                    "request_path": event.request_path,
                    "credential_used": event.credential_used,
                    "intruder_intent": event.intruder_intent,
                    "narrative_stage": event.narrative_stage,
                    "interaction_type": event.interaction_type,
                    "timestamp": event.timestamp.isoformat(),
                    "decoy_id": decoy_id_for(event),
                    "decoy_name": "decoy",
                },
            )
        )

    return publish


@pytest.fixture
def registry() -> ProbeRegistry:
    return ProbeRegistry()


@pytest.fixture
def handler(db, event_bus, registry):
    instance = DecoyAlertHandler(
        db=db,
        event_bus=event_bus,
        incident_grouper=AsyncMock(),
        probe_registry=registry,
    )
    instance.subscribe_to(event_bus)
    return instance


@pytest.fixture
async def listener(request, db, event_bus, registry) -> AsyncIterator[Listener]:
    kind = request.param
    if kind in CLASSIC_TYPES:
        decoy_id = 70 + sorted(CLASSIC_TYPES).index(kind)
        await _insert_decoy(db, decoy_id, kind, 0)
        orchestrator = DecoyOrchestrator(event_bus=event_bus, db=db, max_decoys=8)
        decoy = CLASSIC_TYPES[kind](
            decoy_id=decoy_id,
            name=f"decoy {decoy_id}",
            port=0,
            bind_address=HOST,
            planted_credentials=[],
            profile=compile_profile(SEED, decoy_type=kind, decoy_id=decoy_id),
        )
        await orchestrator.deploy_decoy(decoy)
        yield Listener(decoy_id=decoy_id, port=decoy.port)
        await orchestrator.stop_all()
        return

    if kind in ("mimic_http", "mimic_ftp"):
        for decoy_id, port in ((MIMIC_PRIMARY_ID, 80), (MIMIC_HTTP_ID, 80), (MIMIC_FTP_ID, 21)):
            await _insert_decoy(db, decoy_id, "mimic", port)
        mimic = MimicDecoy(
            decoy_id=MIMIC_PRIMARY_ID,
            name="camera-a",
            bind_address=HOST,
            port_configs=[
                {
                    "port": 80,
                    "routes": [
                        {
                            "path": "/",
                            "method": "GET",
                            "status": 200,
                            "headers": {"Content-Type": "text/html"},
                            "body": "<html><title>camera-a</title></html>",
                        }
                    ],
                },
                {"port": 21, "routes": [], "protocol_banner": "220 (vsFTPd 3.0.3)\r\n"},
            ],
            server_header="lighttpd/1.4.59",
            port_remaps={80: 0, 21: 0},
        )
        mimic.on_connection = _publisher(
            event_bus, lambda event: {80: MIMIC_HTTP_ID, 21: MIMIC_FTP_ID}[event.dest_port]
        )
        await mimic.start()
        if kind == "mimic_http":
            yield Listener(decoy_id=MIMIC_HTTP_ID, port=mimic.port_remaps[80])
        else:
            yield Listener(decoy_id=MIMIC_FTP_ID, port=mimic.port_remaps[21], idle_timeout=1.0)
        await mimic.stop()
        return

    assert kind == "studio_api"
    await _insert_decoy(db, STUDIO_PRIMARY_ID, "deep", 22)
    await _insert_decoy(db, STUDIO_SERVICE_ID, "deep", 11434)
    workbench = AIWorkbenchDecoy(
        decoy_id=STUDIO_PRIMARY_ID,
        name="studio-mini.local",
        port=0,
        advertised_port=11434,
        surface="ollama",
        bind_address=HOST,
        db=db,
        deployment_secret=b"unit-test-deployment-secret-with-32-bytes",
        persona_created_at=datetime(2026, 8, 31, 14, 0, tzinfo=UTC),
        # As the production composition root wires it.
        campaign_store=NarrativeStore(db, exclude_from_grading=registry.expects),
    )
    workbench.on_connection = _publisher(event_bus, lambda _event: STUDIO_SERVICE_ID)
    await workbench.start()
    yield Listener(decoy_id=STUDIO_SERVICE_ID, port=workbench.port)
    await workbench.stop()


async def _evidence(db, decoy_id: int, timeout: float = 3.0) -> dict[int, int]:
    """Evidence rows for the decoy by self_test flag, once both have landed."""
    deadline = asyncio.get_running_loop().time() + timeout
    counts: dict[int, int] = {}
    while asyncio.get_running_loop().time() < deadline:
        cursor = await db.execute(
            """SELECT self_test, COUNT(*) FROM decoy_connections
               WHERE decoy_id = ? GROUP BY self_test""",
            (decoy_id,),
        )
        counts = {int(row[0]): int(row[1]) for row in await cursor.fetchall()}
        if counts.get(0) and counts.get(1):
            break
        await asyncio.sleep(0.02)
    return counts


@pytest.mark.parametrize(
    "listener",
    [
        "dev_server",
        "file_share",
        "home_assistant",
        "mimic_http",
        "mimic_ftp",
        "studio_api",
    ],
    indirect=True,
)
async def test_registered_probe_gets_the_same_bytes_as_any_client(
    db, registry, handler, listener,
):
    probe_port = _free_port()
    registry.register(source_ip=HOST, source_port=probe_port, decoy_id=listener.decoy_id)

    probed = await asyncio.to_thread(
        _request, listener.port, probe_port, listener.idle_timeout
    )
    stranger = await asyncio.to_thread(_request, listener.port, None, listener.idle_timeout)

    assert probed, "the decoy answered the probe"
    assert _mask_per_response_values(probed) == _mask_per_response_values(stranger)
    # The probe really was recognised as one, after the decoy answered, and
    # the stranger took the normal path.
    assert await _evidence(db, listener.decoy_id) == {0: 1, 1: 1}
