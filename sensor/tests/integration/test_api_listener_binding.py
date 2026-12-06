"""The management API listens only where the sensor is meant to be reached.

These run the real TLS listener (uvicorn, the sensor's certificate chain, the
client-certificate protocol) inside ``run_sensor`` with every other subsystem
mocked, then probe it with real sockets. Addresses are the test host's own:
loopback, plus either ``127.0.0.2`` (Linux gives loopback all of 127/8) or the
host's first non-loopback IPv4 address. No address is written down here.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import socket
import ssl
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import psutil
import pytest
from fastapi import FastAPI

import squirrelops_home_sensor.__main__ as entry
from tests.integration.test_entry_point import (  # noqa: F401 -- pytest fixtures
    mock_subsystems,
    patched,
)

_REAL_SERVER = entry._RuntimeManagedServer
_REAL_BIND = entry.bind_listen_sockets


class _DictSecretStore:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    async def get(self, key: str) -> str | None:
        return self.values.get(key)

    async def set(self, key: str, value: str) -> None:
        self.values[key] = value

    async def delete(self, key: str) -> None:
        self.values.pop(key, None)

    async def list_keys(self) -> list[str]:
        return list(self.values)


def _bindable(address: str, port: int = 0) -> bool:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((address, port))
    except OSError:
        return False
    finally:
        probe.close()
    return True


def _another_local_ipv4(*, loopback_alias: bool) -> str | None:
    """A local IPv4 address that is not 127.0.0.1, or None on this host.

    Other addresses on the loopback interface are skipped: on a Mac running
    SquirrelOps they are its own decoy aliases, and its packet filter drops
    connections to them, so a test using one times out.
    """
    if loopback_alias and _bindable("127.0.0.2"):
        return "127.0.0.2"
    for addresses in psutil.net_if_addrs().values():
        if any(address.address == "127.0.0.1" for address in addresses):
            continue
        for address in addresses:
            if address.family != socket.AF_INET:
                continue
            candidate = address.address
            if candidate.startswith(("127.", "169.254.")):
                continue
            if _bindable(candidate):
                return candidate
    return None


def _port_free_on(*addresses: str) -> int:
    for _ in range(50):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        if all(_bindable(address, port) for address in addresses):
            return port
    raise RuntimeError("no port free on every test address")


def _listening(server: Any) -> set[tuple[str, int]]:
    return {
        tuple(sock.getsockname()[:2])
        for listener in server.servers
        for sock in listener.sockets
    }


async def _health(host: str, port: int) -> bytes:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=context), timeout=5
    )
    writer.write(
        b"GET /system/health HTTP/1.1\r\nHost: sensor\r\nConnection: close\r\n\r\n"
    )
    await writer.drain()
    response = await asyncio.wait_for(reader.read(), timeout=5)
    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()
    return response


@contextlib.asynccontextmanager
async def _running_sensor(
    mock_subsystems: dict[str, Any],  # noqa: F811
    tmp_path: Path,
    port: int,
    *,
    lan_address: str | None,
):
    """Run ``run_sensor`` with the real TLS listener until the block exits."""
    config = {
        "sensor": {
            "port": port,
            "data_dir": str(tmp_path / "data"),
            "tls": {"enabled": True},
        },
        "profile": "standard",
    }
    mock_subsystems["load_config"].return_value = config
    mock_subsystems["create_secret_store"].return_value = _DictSecretStore()
    if lan_address is not None:
        def verified_lan(cfg: dict[str, Any]) -> None:
            cfg["_lan_context"] = {
                "interface": "test0",
                "sensor_ip": lan_address,
                "subnet": f"{lan_address}/32",
                "gateway_ip": lan_address,
            }

        mock_subsystems["resolve_runtime_network"].side_effect = verified_lan

    app = FastAPI()

    @app.get("/system/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    mock_subsystems["create_app"].return_value = app

    servers: list[Any] = []

    class RecordingServer(_REAL_SERVER):  # type: ignore[misc, valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            servers.append(self)

    with contextlib.ExitStack() as stack:
        stack.enter_context(
            patch.object(entry, "_RuntimeManagedServer", RecordingServer)
        )
        stack.enter_context(patch.object(entry, "bind_listen_sockets", _REAL_BIND))
        # The tripwire's own background probe has nothing to do here.
        name_probe = MagicMock()
        name_probe.start = AsyncMock()
        name_probe.stop = AsyncMock()
        stack.enter_context(
            patch.object(entry, "create_name_probe", MagicMock(return_value=name_probe))
        )
        task = asyncio.create_task(entry.run_sensor(port=port))
        try:
            deadline = asyncio.get_running_loop().time() + 20
            while not (servers and servers[0].started):
                if task.done():
                    task.result()
                    raise AssertionError("run_sensor returned before serving")
                assert asyncio.get_running_loop().time() < deadline, "API never started"
                await asyncio.sleep(0.05)
            yield servers[0]
        finally:
            if servers:
                servers[0].should_exit = True
            await asyncio.wait_for(task, timeout=30)


@pytest.mark.asyncio
async def test_listener_starts_on_its_own_addresses_while_another_address_holds_the_port(
    mock_subsystems: dict[str, Any],  # noqa: F811
    patched: None,  # noqa: F811
    tmp_path: Path,
) -> None:
    """Another service on the same port, on a different address, is no obstacle.

    This is Tailscale Serve on the tailnet address. On macOS a wildcard bind
    is refused while another user's socket holds the port on a specific
    address; Linux refuses it for any listening holder. A same-user macOS test
    process cannot reproduce the cross-user refusal, so the observable
    contract is checked directly: the API holds only its own addresses.
    """
    other = _another_local_ipv4(loopback_alias=True)
    if other is None:
        pytest.skip("test host has no second local IPv4 address")
    port = _port_free_on("127.0.0.1", other)
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    holder.bind((other, port))
    holder.listen()
    holder.settimeout(5)
    try:
        async with _running_sensor(
            mock_subsystems, tmp_path, port, lan_address="127.0.0.1"
        ) as server:
            assert _listening(server) == {("127.0.0.1", port)}
            response = await _health("127.0.0.1", port)
            assert response.startswith(b"HTTP/1.1 200")

            # The other service still owns its address.
            client = socket.create_connection((other, port), timeout=5)
            accepted, _ = await asyncio.to_thread(holder.accept)
            accepted.close()
            client.close()
    finally:
        holder.close()


@pytest.mark.asyncio
async def test_api_is_not_reachable_on_an_address_it_did_not_bind(
    mock_subsystems: dict[str, Any],  # noqa: F811
    patched: None,  # noqa: F811
    tmp_path: Path,
) -> None:
    """A wildcard bind exposed the API on every interface, VPNs included."""
    other = _another_local_ipv4(loopback_alias=False)
    if other is None:
        pytest.skip("test host has no non-loopback IPv4 address")
    port = _port_free_on("127.0.0.1", other)
    async with _running_sensor(
        mock_subsystems, tmp_path, port, lan_address="127.0.0.1"
    ):
        response = await _health("127.0.0.1", port)
        assert response.startswith(b"HTTP/1.1 200")
        with pytest.raises(ConnectionRefusedError):
            socket.create_connection((other, port), timeout=5).close()


@pytest.mark.asyncio
async def test_own_address_taken_is_one_clear_error_before_anything_starts(
    mock_subsystems: dict[str, Any],  # noqa: F811
    patched: None,  # noqa: F811
    tmp_path: Path,
) -> None:
    port = _port_free_on("127.0.0.1")
    holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    holder.bind(("127.0.0.1", port))
    holder.listen()
    try:
        with pytest.raises(Exception) as raised:
            async with _running_sensor(
                mock_subsystems, tmp_path, port, lan_address="127.0.0.1"
            ):
                pass
    finally:
        holder.close()

    error = raised.value
    assert getattr(error, "exit_code", None) == 78, repr(error)
    assert getattr(error, "address", None) == "127.0.0.1"
    assert getattr(error, "port", None) == port
    assert getattr(error, "errno", None) == errno.EADDRINUSE
    message = str(error)
    assert f"127.0.0.1:{port}" in message
    assert "lsof" in message
    # Nothing that publishes on the network, or that needs cleanup, started.
    mock_subsystems["open_db"].assert_not_called()
    mock_subsystems["create_scan_loop"].assert_not_called()
    mock_subsystems["create_orchestrator"].assert_not_called()
    mock_subsystems["create_scouts_subsystem"].assert_not_called()
    mock_subsystems["create_mdns_advertiser"].assert_not_called()


@pytest.mark.asyncio
async def test_verified_lan_change_shuts_down_in_order_then_exits_75(
    mock_subsystems: dict[str, Any],  # noqa: F811
    patched: None,  # noqa: F811
) -> None:
    """A moved LAN address restarts the sensor through the normal shutdown."""
    from squirrelops_home_sensor.api.listener import LanAddressChangedError

    def verified_lan(cfg: dict[str, Any]) -> None:
        cfg["_lan_context"] = {
            "interface": "en0",
            "sensor_ip": "192.0.2.10",
            "subnet": "192.0.2.0/24",
            "gateway_ip": "192.0.2.1",
        }

    mock_subsystems["resolve_runtime_network"].side_effect = verified_lan
    # Production runs with TLS; without it the API is loopback only.
    mock_subsystems["load_config"].return_value["sensor"]["tls"]["enabled"] = True
    certificates = AsyncMock(
        return_value=(Path("server.crt"), Path("server.key"), MagicMock(), MagicMock())
    )
    server = mock_subsystems["uvicorn_server"]
    server.should_exit = False

    stopped = asyncio.Event()

    async def serve(sockets: Any = None) -> None:
        await stopped.wait()

    server.serve.side_effect = serve
    watched: list[str] = []

    async def lan_moved(bound: str, runtime: Any, srv: Any) -> None:
        watched.append(bound)
        runtime.exit_reason = LanAddressChangedError(bound, "192.0.2.20")
        srv.should_exit = True
        stopped.set()

    with (
        patch.object(entry, "_watch_verified_lan", lan_moved),
        patch("squirrelops_home_sensor.tls.ensure_tls_certs", certificates),
    ):
        with pytest.raises(LanAddressChangedError) as raised:
            await asyncio.wait_for(entry.run_sensor(port=9443), timeout=10)

    assert raised.value.exit_code == 75
    assert watched == ["192.0.2.10"]
    mock_subsystems["bind_listen_sockets"].assert_called_once_with(
        ("192.0.2.10", "127.0.0.1"), 9443
    )
    mock_subsystems["scan_loop"].stop.assert_awaited_once()
    mock_subsystems["mdns"].stop.assert_awaited_once()
    mock_subsystems["db"].close.assert_awaited_once()
