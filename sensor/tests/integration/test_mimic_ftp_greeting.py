"""Byte snapshot of the FTP greeting a mimic replays.

FTP (port 21) is the first port added to the Squirrel Scouts source ports
after the scan list grew. The deception review admitted it because a mimic
can replay a real server's greeting byte for byte, the same parity the SSH
mimic has. These tests pin that: the bytes an FTP client receives from the
mimic must equal what the real server sent.

A multi-line greeting (``220-`` continuation lines, then ``220 ``) cannot be
replayed that way: Scouts keeps the first line only, and a client that gets
``220-...`` and nothing more waits for a final line that never comes. Such a
port gets no listener.

A diff here is not automatically a bug. It means decoy-visible output
changed; confirm that against squirrelops/docs/deception-integrity.md.
"""

from __future__ import annotations

import asyncio

import pytest

from squirrelops_home_sensor.decoys.types.mimic import _MimicEndpoint
from squirrelops_home_sensor.scouts.engine import ScoutEngine, ServiceProfile
from squirrelops_home_sensor.scouts.orchestrator import MimicOrchestrator

SINGLE_LINE_GREETINGS = [
    b"220 (vsFTPd 3.0.3)\r\n",
    b"220 ProFTPD Server (Debian) [::ffff:192.0.2.40]\r\n",
    b"220 NAS FTP server ready.\r\n",
]
MULTI_LINE_GREETING = (
    b"220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------\r\n"
    b"220-You are user number 1 of 50 allowed.\r\n"
    b"220 You will be disconnected after 15 minutes of inactivity.\r\n"
)


async def _serve(greeting: bytes) -> asyncio.Server:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.write(greeting)
        await writer.drain()
        try:
            await asyncio.wait_for(reader.read(512), 1.0)
        except TimeoutError:
            pass
        writer.close()

    return await asyncio.start_server(handle, "127.0.0.1", 0)


async def _greeting_from(port: int) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        return await asyncio.wait_for(reader.read(4096), 1.0)
    finally:
        writer.close()
        await writer.wait_closed()


async def _scout(greeting: bytes) -> ServiceProfile:
    """Capture a real server's greeting the way Scouts does, as port 21."""
    server = await _serve(greeting)
    try:
        real_port = server.sockets[0].getsockname()[1]
        profile = ServiceProfile(device_id=1, ip_address="127.0.0.1", port=21)
        await ScoutEngine(db=None)._probe_protocol(profile, "127.0.0.1", real_port)
        return profile
    finally:
        server.close()
        await server.wait_closed()


@pytest.mark.parametrize("greeting", SINGLE_LINE_GREETINGS)
async def test_mimic_replays_a_single_line_ftp_greeting_byte_for_byte(greeting: bytes) -> None:
    profile = await _scout(greeting)
    (config,) = MimicOrchestrator._port_configs_for_profiles([profile], [])
    assert config["port"] == 21
    assert "routes" not in config and "tls" not in config

    mimic = _MimicEndpoint(
        bind_ip="127.0.0.1",
        port=21,
        routes=[],
        server_header=None,
        protocol_banner=config["protocol_banner"],
        connection_callback=None,
        credential_values=set(),
        bind_port=0,
    )
    await mimic.start()
    try:
        assert await _greeting_from(mimic.bind_port) == greeting
    finally:
        await mimic.stop()


async def test_multi_line_ftp_greeting_gets_no_listener() -> None:
    profile = await _scout(MULTI_LINE_GREETING)
    assert profile.protocol_version is not None
    assert profile.protocol_version.startswith("220-")

    assert MimicOrchestrator._port_configs_for_profiles([profile], []) == []


async def test_multi_line_ftp_greeting_leaves_the_other_ports_alone() -> None:
    ftp = await _scout(MULTI_LINE_GREETING)
    ssh = ServiceProfile(
        device_id=1,
        ip_address="127.0.0.1",
        port=22,
        protocol_version="SSH-2.0-OpenSSH_9.6",
    )
    configs = MimicOrchestrator._port_configs_for_profiles([ftp, ssh], [])
    assert [config["port"] for config in configs] == [22]
    assert configs[0]["protocol_banner"] == "SSH-2.0-OpenSSH_9.6"
