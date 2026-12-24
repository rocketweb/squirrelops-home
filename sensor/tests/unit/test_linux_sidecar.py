"""Security-contract tests for the constrained Linux network helper."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from squirrelops_home_sensor.decoys.name_listener import NameQueryBatch, watch_digest
from squirrelops_home_sensor.privileged.helper import LinuxPrivilegedOps
from squirrelops_home_sensor.privileged.linux_sidecar import (
    CAPABILITIES,
    LinuxNetworkHelperClient,
    LinuxNetworkHelperServer,
    SidecarProtocolError,
)


def _server(operations: LinuxPrivilegedOps | None = None) -> LinuxNetworkHelperServer:
    server = LinuxNetworkHelperServer(
        socket_path="/tmp/test-squirrelops-helper.sock",
        allowed_uid=10001,
        allowed_subnet="192.168.50.0/24",
        sensor_ip="172.30.0.2",
        interface="eth9",
        operations=operations,
    )
    server._persist_state = MagicMock()  # type: ignore[method-assign]
    return server


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "uid,method,read,dispatch",
    [(10002, "ping", False, False), (0, "ping", True, True),
     (0, "lan_context", True, False), (10001, "lan_context", True, True)],
)
async def test_peer_authorization_before_read(uid, method, read, dispatch):
    server = _server()
    reader = AsyncMock()
    reader.readline.return_value = (
        '{"jsonrpc":"2.0","id":1,"method":"' + method + '"}\n'
    ).encode()
    writer = MagicMock()
    writer.drain = AsyncMock()
    writer.wait_closed = AsyncMock()
    with patch.object(server, "_peer_uid", return_value=uid), patch.object(
        server, "dispatch", new=AsyncMock(return_value={})
    ) as rpc:
        await server._handle(reader, writer)
    assert reader.readline.await_count == int(read)
    assert rpc.await_count == int(dispatch)
    writer.close.assert_called_once()
    writer.wait_closed.assert_awaited_once()
    if not read:
        writer.write.assert_not_called()


@pytest.mark.asyncio
async def test_ping_exposes_only_reviewed_capabilities() -> None:
    result = await _server().dispatch("ping", {})

    assert result == {
        "status": "ok",
        "protocol_version": 1,
        "capabilities": [*CAPABILITIES, "lan_context", "name_probe", "name_listener", "network_identity"],
    }


@pytest.mark.asyncio
async def test_ping_completes_while_network_operations_are_serialized() -> None:
    server = _server()

    async def request(method: str) -> dict:
        reader = asyncio.StreamReader()
        reader.feed_data(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method}).encode() + b"\n")
        writer = MagicMock()
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        await server._handle(reader, writer)
        return json.loads(writer.write.call_args.args[0])

    # Discovery can hold the dispatch lock longer than the ping deadline.
    with patch.object(server, "_peer_uid", return_value=server.allowed_uid):
        async with server._dispatch_lock:
            pending = asyncio.create_task(request("arp_scan"))
            try:
                reply = await asyncio.wait_for(request("ping"), timeout=1)
                assert reply["result"]["status"] == "ok"
                assert not pending.done()
            finally:
                pending.cancel()
                await asyncio.gather(pending, return_exceptions=True)


@pytest.mark.asyncio
async def test_server_rejects_unknown_methods() -> None:
    with pytest.raises(ValueError, match="not allowed"):
        await _server().dispatch("run_command", {"command": "id"})


@pytest.mark.asyncio
async def test_arp_scan_cannot_escape_configured_lan() -> None:
    operations = AsyncMock(spec=LinuxPrivilegedOps)
    server = _server(operations)

    with pytest.raises(ValueError, match="outside"):
        await server.dispatch("arp_scan", {"subnet": "10.0.0.0/24"})
    operations.arp_scan.assert_not_awaited()


@pytest.mark.asyncio
async def test_alias_removal_is_limited_to_helper_owned_addresses() -> None:
    operations = AsyncMock(spec=LinuxPrivilegedOps)
    server = _server(operations)

    with pytest.raises(ValueError, match="not owned"):
        await server.dispatch(
            "remove_ip_alias",
            {"ip": "192.168.50.200", "interface": "eth0"},
        )
    operations.remove_ip_alias.assert_not_awaited()


@pytest.mark.asyncio
async def test_helper_rejects_caller_selected_forward_destination() -> None:
    operations = AsyncMock(spec=LinuxPrivilegedOps)
    server = _server(operations)

    with pytest.raises(ValueError, match="configured sensor"):
        await server.dispatch(
            "setup_port_forwards",
            {
                "interface": "eth0",
                "rules": [
                    {
                        "from_ip": "192.168.50.200",
                        "from_port": 443,
                        "to_ip": "192.168.50.1",
                        "to_port": 24443,
                    }
                ],
                "protected_endpoints": [],
            },
        )
    operations.setup_port_forwards.assert_not_awaited()


@pytest.mark.asyncio
async def test_helper_validates_and_pins_forward_target_and_interface() -> None:
    operations = AsyncMock(spec=LinuxPrivilegedOps)
    operations.setup_port_forwards.return_value = True
    server = _server(operations)

    result = await server.dispatch(
        "setup_port_forwards",
        {
            "interface": "sensor-controlled-interface",
            "rules": [
                {
                    "from_ip": "192.168.50.200",
                    "from_port": 443,
                    "to_ip": "172.30.0.2",
                    "to_port": 24443,
                }
            ],
            "protected_endpoints": [
                {"ip": "192.168.50.200", "direct_ports": []},
            ],
        },
    )

    assert result == {"success": True}
    operations.setup_port_forwards.assert_awaited_once_with(
        [
            {
                "from_ip": "192.168.50.200",
                "from_port": 443,
                "to_ip": "172.30.0.2",
                "to_port": 24443,
            }
        ],
        interface="eth9",
        protected_endpoints=[
            {"ip": "192.168.50.200", "direct_ports": []},
        ],
    )


@pytest.mark.asyncio
async def test_classic_listener_publication_is_pinned_to_host_and_sensor(
) -> None:
    operations = AsyncMock(spec=LinuxPrivilegedOps)
    operations.setup_port_forwards.return_value = True
    server = _server(operations)

    with patch.object(server, "_host_lan_ip", return_value="192.168.50.10"):
        result = await server.dispatch(
            "publish_listener",
            {"listener_id": 7, "port": 18080},
        )

    assert result == {"success": True}
    operations.setup_port_forwards.assert_awaited_once_with(
        [
            {
                "from_ip": "192.168.50.10",
                "from_port": 18080,
                "to_ip": "172.30.0.2",
                "to_port": 18080,
            }
        ],
        interface="eth9",
        protected_endpoints=[],
    )


def test_persisted_state_is_private_and_revalidated(tmp_path: Path) -> None:
    server = LinuxNetworkHelperServer(
        socket_path=str(tmp_path / "network-helper.sock"),
        allowed_uid=10001,
        allowed_subnet="192.168.50.0/24",
        sensor_ip="172.30.0.2",
        interface="eth9",
    )
    server._owned_aliases = {"192.168.50.200"}
    server._mimic_rules = [
        {
            "from_ip": "192.168.50.200",
            "from_port": 443,
            "to_ip": "172.30.0.2",
            "to_port": 24443,
        }
    ]
    server._protected_endpoints = [
        {"ip": "192.168.50.200", "direct_ports": []},
    ]
    server._classic_listeners = {7: 18080}
    server._mdns_registrations = {
        "mimic:7": {
            "virtual_ip": "192.168.50.200",
            "port": 18080,
            "service_type": "_http._tcp.local.",
            "hostname": "friendly-printer",
            "instance_name": "Friendly Printer",
            "properties": {"path": "/"},
        }
    }

    server._persist_state()
    assert server.state_path.stat().st_mode & 0o777 == 0o600

    restored = LinuxNetworkHelperServer(
        socket_path=str(tmp_path / "network-helper.sock"),
        allowed_uid=10001,
        allowed_subnet="192.168.50.0/24",
        sensor_ip="172.30.0.2",
        interface="eth9",
    )
    # Tests run as the desktop user rather than root; emulate the container's
    # root-owned journal while preserving all schema/parameter validation.
    with patch.object(Path, "lstat") as metadata:
        real = server.state_path.stat()
        metadata.return_value = MagicMock(
            st_mode=real.st_mode,
            st_uid=0,
        )
        restored._load_state()

    assert restored._owned_aliases == {"192.168.50.200"}
    assert restored._mimic_rules == server._mimic_rules
    assert restored._protected_endpoints == server._protected_endpoints
    assert restored._classic_listeners == {7: 18080}
    assert restored._mdns_registrations == server._mdns_registrations


@pytest.mark.asyncio
async def test_client_rewrites_every_forward_target_to_fixed_sensor_ip() -> None:
    client = LinuxNetworkHelperClient(
        "/tmp/unused.sock",
        sensor_ip="172.30.0.2",
    )
    client._call = AsyncMock(return_value={"success": True})  # type: ignore[method-assign]

    assert await client.setup_port_forwards(
        [
            {
                "from_ip": "192.168.50.200",
                "from_port": 80,
                "to_ip": "203.0.113.7",
                "to_port": 18080,
            }
        ],
        protected_endpoints=[
            {"ip": "192.168.50.200", "direct_ports": []},
        ],
    )

    client._call.assert_awaited_once_with(  # type: ignore[attr-defined]
        "setup_port_forwards",
        {
            "rules": [
                {
                    "from_ip": "192.168.50.200",
                    "from_port": 80,
                    "to_ip": "172.30.0.2",
                    "to_port": 18080,
                }
            ],
            "interface": "eth0",
            "protected_endpoints": [
                {"ip": "192.168.50.200", "direct_ports": []},
            ],
        },
    )


@pytest.mark.asyncio
async def test_client_listener_refuses_privileged_ports() -> None:
    client = LinuxNetworkHelperClient("/tmp/unused.sock")

    with pytest.raises(PermissionError, match="unprivileged"):
        await client.bind_listener("0.0.0.0", 443)


@pytest.mark.asyncio
async def test_client_availability_fails_closed_on_protocol_mismatch() -> None:
    client = LinuxNetworkHelperClient("/tmp/unused.sock")
    client._call = AsyncMock(  # type: ignore[method-assign]
        return_value={
            "status": "ok",
            "protocol_version": 999,
            "capabilities": list(CAPABILITIES),
        }
    )

    assert not await client.is_available()


@pytest.mark.asyncio
async def test_client_surfaces_helper_errors_without_fallback_to_direct_ops() -> None:
    client = LinuxNetworkHelperClient("/tmp/unused.sock")
    client._call = AsyncMock(  # type: ignore[method-assign]
        side_effect=SidecarProtocolError("rejected")
    )

    with pytest.raises(SidecarProtocolError, match="rejected"):
        await client.add_ip_alias("192.168.50.200")


def test_factory_uses_sidecar_client_on_linux() -> None:
    from squirrelops_home_sensor.privileged.helper import create_privileged_ops

    with (
        patch("squirrelops_home_sensor.privileged.helper.sys.platform", "linux"),
        patch.dict(
            "os.environ",
            {"SQUIRRELOPS_NETWORK_HELPER_SOCKET": "/tmp/custom-helper.sock"},
        ),
    ):
        result = create_privileged_ops()

    assert isinstance(result, LinuxNetworkHelperClient)
    assert result._socket_path == "/tmp/custom-helper.sock"


# -- Name-probe ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_name_probe_rejects_invalid_names_and_protocols_the_host_does_not_use() -> None:
    server = _server()
    with patch(
        "squirrelops_home_sensor.privileged.linux_sidecar.linux_probe_protocols",
        return_value=frozenset({"llmnr"}),
    ):
        for bad in ("", "a.b", "-x", "x" * 25, 7):
            with pytest.raises(ValueError):
                await server.dispatch("name_probe", {"name": bad, "protocols": ["llmnr"]})
        with pytest.raises(ValueError, match="not used"):
            await server.dispatch("name_probe", {"name": "files", "protocols": ["nbns"]})
        assert await server.dispatch("name_probe_protocols", {}) == ["llmnr"]


@pytest.mark.asyncio
async def test_name_probe_returns_only_lan_answers_from_other_hosts() -> None:
    from squirrelops_home_sensor.security.name_wire import NameAnswer

    server = _server()
    server._owned_aliases.add("192.168.50.200")
    answers = [
        NameAnswer("llmnr", "192.168.50.66", "192.168.50.66"),
        NameAnswer("llmnr", "192.168.50.10", "192.168.50.10"),  # this host
        NameAnswer("llmnr", "192.168.50.200", "192.168.50.200"),  # helper alias
        NameAnswer("llmnr", "198.51.100.9", "198.51.100.9"),  # off-LAN
    ]
    with (
        patch(
            "squirrelops_home_sensor.privileged.linux_sidecar.linux_probe_protocols",
            return_value=frozenset({"llmnr"}),
        ),
        patch.object(server, "_host_lan_ip", return_value="192.168.50.10"),
        patch(
            "squirrelops_home_sensor.security.name_wire.LocalNameProbeTransport.probe",
            AsyncMock(return_value=answers),
        ),
    ):
        result = await server.dispatch("name_probe", {"name": "files", "protocols": ["llmnr"]})

    assert result == [
        {"protocol": "llmnr", "source_ip": "192.168.50.66", "address": "192.168.50.66"}
    ]


@pytest.mark.asyncio
async def test_name_probe_does_not_read_the_containers_etc_as_the_hosts() -> None:
    from squirrelops_home_sensor.security.name_wire import LocalNameProbeTransport

    server = _server()
    transport = AsyncMock(spec=LocalNameProbeTransport)
    transport.probe.return_value = []
    build = AsyncMock(return_value=transport)
    with (
        patch(
            "squirrelops_home_sensor.privileged.linux_sidecar.linux_probe_protocols",
            return_value=frozenset({"llmnr"}),
        ),
        patch.object(server, "_host_lan_ip", return_value="192.168.50.10"),
        patch("squirrelops_home_sensor.privileged.linux_sidecar.linux_local_transport", build),
    ):
        await server.dispatch("name_probe", {"name": "files", "protocols": ["llmnr"]})

    assert build.await_args.kwargs["host_root"] is None


@pytest.mark.asyncio
async def test_client_rejects_malformed_name_probe_answers() -> None:
    client = LinuxNetworkHelperClient("/tmp/test.sock")
    client._call = AsyncMock(return_value=[{"protocol": "llmnr", "source_ip": "nope", "address": "x"}])  # type: ignore[method-assign]
    with pytest.raises(ValueError):
        await client.name_probe("files", ["llmnr"])
    client._call = AsyncMock(return_value={"not": "a list"})  # type: ignore[method-assign]
    with pytest.raises(SidecarProtocolError):
        await client.name_probe("files", ["llmnr"])


def _plan_params(**change):
    from squirrelops_home_sensor.security.name_connect import ConnectPlan

    plan = ConnectPlan(
        kind="http",
        host="files.local",
        delay=0.1,
        hold=0.2,
        salt=bytes(32),
        client_guid=bytes(16),
        own=frozenset({"192.168.50.30"}),
    )
    return {**plan.to_params(), **change}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        {"kind": "smb"},  # Linux has no SMB client
        {"host": "other.local"},  # not the name being looked up
        {"host": "files.example"},
        {"salt": "00"},
        {"own": ["192.168.50.30"] * 65},
        {"unexpected": True},
    ],
)
async def test_name_probe_rejects_a_connect_plan_out_of_shape(change) -> None:
    server = _server()
    probe = AsyncMock(return_value=[])
    with (
        patch(
            "squirrelops_home_sensor.privileged.linux_sidecar.linux_probe_protocols",
            return_value=frozenset({"mdns"}),
        ),
        patch.object(server, "_host_lan_ip", return_value="192.168.50.10"),
        patch(
            "squirrelops_home_sensor.security.name_wire.LocalNameProbeTransport.probe", probe
        ),
    ):
        with pytest.raises(ValueError):
            await server.dispatch(
                "name_probe",
                {"name": "files", "protocols": ["mdns"], "connect": _plan_params(**change)},
            )
    probe.assert_not_awaited()


@pytest.mark.asyncio
async def test_name_probe_connects_only_inside_the_lan_and_never_to_this_host() -> None:
    from squirrelops_home_sensor.security.name_wire import LocalNameProbeTransport

    server = _server()
    server._owned_aliases.add("192.168.50.200")
    transport = AsyncMock(spec=LocalNameProbeTransport)
    transport.probe.return_value = []
    build = AsyncMock(return_value=transport)
    with (
        patch(
            "squirrelops_home_sensor.privileged.linux_sidecar.linux_probe_protocols",
            return_value=frozenset({"mdns"}),
        ),
        patch.object(server, "_host_lan_ip", return_value="192.168.50.10"),
        patch("squirrelops_home_sensor.privileged.linux_sidecar.linux_local_transport", build),
    ):
        await server.dispatch(
            "name_probe", {"name": "files", "protocols": ["mdns"], "connect": _plan_params()}
        )
        await server.dispatch("name_probe", {"name": "files", "protocols": ["mdns"]})

    assert build.await_args_list[0].kwargs["lan"] == "192.168.50.0/24"
    plan = transport.probe.await_args_list[0].args[2]
    assert plan.own == {"192.168.50.30", "192.168.50.10", "192.168.50.200"}
    assert plan.kind == "http" and plan.host == "files.local"
    # Without a plan, no connection.
    assert transport.probe.await_args_list[1].args[2] is None


@pytest.mark.asyncio
async def test_client_sends_a_connect_plan_only_when_there_is_one() -> None:
    from squirrelops_home_sensor.security.name_connect import ConnectPlan

    client = LinuxNetworkHelperClient("/tmp/test.sock")
    client._call = AsyncMock(return_value=[])  # type: ignore[method-assign]
    await client.name_probe("files", ["mdns"])
    assert "connect" not in client._call.await_args.args[1]
    plan = ConnectPlan.from_params(_plan_params())
    await client.name_probe("files", ["mdns"], connect=plan)
    assert client._call.await_args.args[1]["connect"] == plan.to_params()


# -- Name listener ---------------------------------------------------------------


def _mdns_query(name: str) -> bytes:
    import struct

    from squirrelops_home_sensor.security.name_wire import encode_dns_name

    return (
        struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
        + encode_dns_name(name.split("."))
        + struct.pack("!HH", 1, 1)
    )


class _FakeReceiver:
    instances: list[_FakeReceiver] = []

    def __init__(self, collector: object, *, interface_ip: str) -> None:
        self.collector = collector
        self.interface_ip = interface_ip
        self.started = 0
        self.stopped = 0
        _FakeReceiver.instances.append(self)

    async def start(self) -> None:
        self.started += 1

    async def stop(self) -> None:
        self.stopped += 1


@pytest.mark.asyncio
async def test_name_listener_accepts_only_a_bounded_list_of_honey_names() -> None:
    server = _server()
    with (
        patch("squirrelops_home_sensor.privileged.linux_sidecar.MdnsReceiver", _FakeReceiver),
        patch.object(server, "_host_lan_ip", return_value="192.168.50.10"),
    ):
        for params in (
            {},
            {"names": "pg-01.local"},
            {"names": ["pg-01.local"], "extra": 1},
            {"names": ["pg-01.internal"]},
            {"names": ["0123456789abcdef0123456789abcdef.local"]},
            {"names": [7]},
            {"names": [f"pg-{index:03d}.local" for index in range(257)]},
        ):
            with pytest.raises(ValueError):
                await server.dispatch("start_name_listener", params)
        for params in ({}, {"cursor": -1}, {"cursor": True}, {"cursor": 0, "x": 1}):
            with pytest.raises(ValueError):
                await server.dispatch("get_name_queries", params)
        with pytest.raises(ValueError):
            await server.dispatch("stop_name_listener", {"now": True})
    assert server._name_receiver is None


@pytest.mark.asyncio
async def test_name_listener_reports_only_lan_lookups_from_other_hosts() -> None:
    _FakeReceiver.instances.clear()
    server = _server()
    server._owned_aliases.add("192.168.50.200")
    with (
        patch("squirrelops_home_sensor.privileged.linux_sidecar.MdnsReceiver", _FakeReceiver),
        patch.object(server, "_host_lan_ip", return_value="192.168.50.10"),
    ):
        started = await server.dispatch("start_name_listener", {"names": ["pg-01.local"]})
        again = await server.dispatch(
            "start_name_listener", {"names": ["pg-01.local", "coredb-old.local"]}
        )
    assert len(_FakeReceiver.instances) == 1
    receiver = _FakeReceiver.instances[0]
    assert receiver.interface_ip == "192.168.50.10"
    assert receiver.started == 1
    assert started["cursor"] == 0
    assert started["watch"] == watch_digest(["pg-01.local"])
    assert again == {**started, "watch": watch_digest(["coredb-old.local", "pg-01.local"])}

    collector = server._name_collector
    assert collector is not None
    for source in ("192.168.50.10", "192.168.50.200", "198.51.100.9"):
        collector.receive(_mdns_query("pg-01.local"), source)
    collector.receive(_mdns_query("printer.local"), "192.168.50.66")
    collector.receive(_mdns_query("CoreDB-Old.local"), "192.168.50.66")

    collector_clock = [500.0]
    collector._clock = lambda: collector_clock[0]  # type: ignore[method-assign]
    collector.receive(_mdns_query("pg-01.local"), "192.168.50.67")
    collector_clock[0] = 503.25
    result = await server.dispatch("get_name_queries", {"cursor": 0})
    assert [(q["name"], q["source_ip"], q["protocol"]) for q in result["queries"]] == [
        ("coredb-old.local", "192.168.50.66", "mdns"),
        ("pg-01.local", "192.168.50.67", "mdns"),
    ]
    # Each lookup's age on the helper's clock, so the sensor need not trust it.
    assert result["queries"][1]["age"] == 3.25
    assert result["listener"] == started["listener"]
    assert result["watch"] == again["watch"]
    assert result["dropped"] == 0
    later = await server.dispatch("get_name_queries", {"cursor": result["cursor"]})
    assert later == {
        "queries": [],
        "cursor": result["cursor"],
        "listener": started["listener"],
        "watch": again["watch"],
        "dropped": 0,
    }

    await server.dispatch("stop_name_listener", {})
    assert receiver.stopped == 1
    assert server._name_collector is None
    assert await server.dispatch("get_name_queries", {"cursor": 0}) == {
        "queries": [],
        "cursor": 0,
        "listener": None,
        "watch": None,
        "dropped": 0,
    }
    with (
        patch("squirrelops_home_sensor.privileged.linux_sidecar.MdnsReceiver", _FakeReceiver),
        patch.object(server, "_host_lan_ip", return_value="192.168.50.10"),
    ):
        restarted = await server.dispatch("start_name_listener", {"names": ["pg-01.local"]})
    assert restarted["listener"] != started["listener"]


@pytest.mark.asyncio
async def test_client_name_listener_refuses_bad_lists_and_malformed_results() -> None:
    client = LinuxNetworkHelperClient("/tmp/test.sock")
    listener = "0123456789abcdef" * 2
    watch = watch_digest(["pg-01.local"])
    client._call = AsyncMock(  # type: ignore[method-assign]
        return_value={"listener": listener, "cursor": 2, "watch": watch}
    )
    with pytest.raises(ValueError):
        await client.start_name_listener(["db.example.com"])
    client._call.assert_not_awaited()
    assert await client.start_name_listener(["pg-01.local"]) == (listener, 2, watch)
    for bad_start in (
        {"cursor": 0, "watch": watch},
        {"listener": None, "cursor": 0, "watch": watch},
        {"listener": "x", "cursor": 0, "watch": watch},
        {"listener": 7, "cursor": 0, "watch": watch},
        {"listener": listener, "watch": watch},
        {"listener": listener, "cursor": -1, "watch": watch},
        {"listener": listener, "cursor": True, "watch": watch},
        {"listener": listener, "cursor": 0},
        {"listener": listener, "cursor": 0, "watch": None},
        {"listener": listener, "cursor": 0, "watch": "abc"},
        {"listener": listener, "cursor": 0, "watch": watch.upper()},
        [],
    ):
        client._call = AsyncMock(return_value=bad_start)  # type: ignore[method-assign]
        with pytest.raises(SidecarProtocolError):
            await client.start_name_listener(["pg-01.local"])

    good = {"name": "pg-01.local", "source_ip": "192.168.50.66", "protocol": "mdns",
            "observed_at": "2026-12-03T10:00:00Z", "age": 2.5}
    ok = {"queries": [good], "cursor": 4, "listener": listener, "watch": watch, "dropped": 1}
    client._call = AsyncMock(return_value=ok)  # type: ignore[method-assign]
    client._clock = lambda: 1000.0  # type: ignore[method-assign]
    batch = await client.get_name_queries(3)
    assert (batch.cursor, batch.listener, batch.watch, batch.dropped) == (4, listener, watch, 1)
    assert [(q.name, q.source_ip) for q in batch.queries] == [("pg-01.local", "192.168.50.66")]
    # Received 2.5 seconds before the request, placed on the sensor's clock.
    assert batch.queries[0].received_at == 997.5
    # A new listener numbers from the start, so its cursor can be below the one asked for.
    client._call = AsyncMock(  # type: ignore[method-assign]
        return_value={"queries": [], "cursor": 0, "listener": None, "watch": None, "dropped": 0}
    )
    assert await client.get_name_queries(3) == NameQueryBatch([], 0, None, None, 0)

    for bad in (
        {**ok, "cursor": -1},
        {**ok, "listener": None},
        {**ok, "listener": None, "watch": None},
        {**ok, "queries": [], "listener": None, "watch": None},
        {**ok, "listener": "x"},
        {key: value for key, value in ok.items() if key != "listener"},
        {key: value for key, value in ok.items() if key != "watch"},
        {key: value for key, value in ok.items() if key != "dropped"},
        {**ok, "watch": None},
        {**ok, "watch": "abc"},
        {**ok, "dropped": -1},
        {**ok, "dropped": True},
        {**ok, "dropped": 5},
        {**ok, "dropped": "1"},
        {**ok, "queries": [{**good, "name": "printer.local.example"}]},
        {**ok, "queries": [{**good, "protocol": "llmnr"}]},
        {**ok, "queries": [{**good, "source_ip": 5}]},
        {**ok, "queries": [{key: value for key, value in good.items() if key != "age"}]},
        {**ok, "queries": [{**good, "age": -0.1}]},
        {**ok, "queries": [{**good, "age": True}]},
        {**ok, "queries": [{**good, "age": "2"}]},
        {**ok, "queries": [{**good, "age": float("inf")}]},
        {**ok, "queries": [{**good, "age": None}]},
        {**ok, "queries": "nope"},
        [],
    ):
        client._call = AsyncMock(return_value=bad)  # type: ignore[method-assign]
        with pytest.raises(SidecarProtocolError):
            await client.get_name_queries(3)


@pytest.mark.asyncio
async def test_a_helper_restart_does_not_silently_end_honey_name_detection() -> None:
    """A helper restarted on its own comes back with no watch list; the sensor reinstalls it."""
    import asyncio

    from squirrelops_home_sensor.decoys.name_listener import NameQuery, SidecarNameQueryListener

    helper = {"server": _server()}

    async def call(
        method: str, params: dict[str, object] | None = None, *, timeout: float | None = None
    ) -> object:
        return await helper["server"].dispatch(method, params or {})

    client = LinuxNetworkHelperClient("/tmp/test.sock")
    client._call = call  # type: ignore[method-assign]
    seen: list[NameQuery] = []

    async def lookups(count: int) -> None:
        for _ in range(200):
            if len(seen) >= count:
                return
            await asyncio.sleep(0.005)

    def look_up(name: str, source: str) -> None:
        collector = helper["server"]._name_collector
        if collector is not None:
            collector.receive(_mdns_query(name), source)

    with (
        patch("squirrelops_home_sensor.privileged.linux_sidecar.MdnsReceiver", _FakeReceiver),
        patch.object(LinuxNetworkHelperServer, "_host_lan_ip", return_value="192.168.50.10"),
    ):
        listener = SidecarNameQueryListener(client, poll_seconds=0.005)
        await listener.start(["pg-01.local"], seen.append)
        for _ in range(3):
            look_up("pg-01.local", "192.168.50.66")
        await lookups(3)
        assert len(seen) == 3

        helper["server"] = _server()  # the helper container restarts; the sensor does not
        await asyncio.sleep(0.05)
        look_up("pg-01.local", "192.168.50.67")
        await lookups(4)
        await listener.stop()
    assert [query.source_ip for query in seen] == ["192.168.50.66"] * 3 + ["192.168.50.67"]


@pytest.mark.asyncio
async def test_a_sensor_restart_does_not_replay_lookups_it_already_read() -> None:
    import asyncio

    from squirrelops_home_sensor.decoys.name_listener import NameQuery, SidecarNameQueryListener

    server = _server()

    async def call(
        method: str, params: dict[str, object] | None = None, *, timeout: float | None = None
    ) -> object:
        return await server.dispatch(method, params or {})

    client = LinuxNetworkHelperClient("/tmp/test.sock")
    client._call = call  # type: ignore[method-assign]
    seen: list[NameQuery] = []

    async def lookups(count: int) -> None:
        for _ in range(200):
            if len(seen) >= count:
                return
            await asyncio.sleep(0.005)

    with (
        patch("squirrelops_home_sensor.privileged.linux_sidecar.MdnsReceiver", _FakeReceiver),
        patch.object(LinuxNetworkHelperServer, "_host_lan_ip", return_value="192.168.50.10"),
    ):
        first = SidecarNameQueryListener(client, poll_seconds=0.005)
        await first.start(["pg-01.local"], seen.append)
        assert server._name_collector is not None
        server._name_collector.receive(_mdns_query("pg-01.local"), "192.168.50.66")
        await lookups(1)
        assert first._task is not None
        first._task.cancel()  # the sensor process ends; the helper keeps running

        second = SidecarNameQueryListener(client, poll_seconds=0.005)
        await second.start(["pg-01.local"], seen.append)
        server._name_collector.receive(_mdns_query("pg-01.local"), "192.168.50.67")
        await lookups(2)
        await asyncio.sleep(0.05)
        await second.stop()
    assert [query.source_ip for query in seen] == ["192.168.50.66", "192.168.50.67"]


def _helper_shim(server: LinuxNetworkHelperServer) -> tuple[LinuxNetworkHelperClient, dict[str, int]]:
    """A client whose calls reach ``server`` directly; ``fail`` makes calls fail before they arrive."""
    client = LinuxNetworkHelperClient("/tmp/test.sock")
    fail = {"start_name_listener": 0}

    async def call(
        method: str, params: dict[str, object] | None = None, *, timeout: float | None = None
    ) -> object:
        if fail.get(method):
            fail[method] -= 1
            raise SidecarProtocolError("helper unavailable")
        return await server.dispatch(method, params or {})

    client._call = call  # type: ignore[method-assign]
    return client, fail


async def _until(condition: object) -> None:
    import asyncio

    for _ in range(200):
        if condition():  # type: ignore[operator]
            return
        await asyncio.sleep(0.005)


@pytest.mark.asyncio
async def test_a_watch_list_the_helper_did_not_take_is_reinstalled_by_polling() -> None:
    from squirrelops_home_sensor.decoys.name_listener import SidecarNameQueryListener

    server = _server()
    client, fail = _helper_shim(server)
    with (
        patch("squirrelops_home_sensor.privileged.linux_sidecar.MdnsReceiver", _FakeReceiver),
        patch.object(LinuxNetworkHelperServer, "_host_lan_ip", return_value="192.168.50.10"),
    ):
        listener = SidecarNameQueryListener(client, poll_seconds=0.005)
        await listener.start(["pg-01.local"], lambda _query: None)
        fail["start_name_listener"] = 1
        with pytest.raises(SidecarProtocolError):
            await listener.set_names(["coredb-old.local", "pg-01.local"])
        assert server._name_collector is not None
        assert server._name_collector.names == {"pg-01.local"}
        collector = server._name_collector
        await _until(lambda: collector.names == {"coredb-old.local", "pg-01.local"})
        await listener.stop()
    assert collector.names == {"coredb-old.local", "pg-01.local"}


@pytest.mark.asyncio
async def test_a_helper_watching_another_list_under_the_same_listener_is_corrected() -> None:
    """An older install applied after a newer one (its reply lost) leaves the helper on the old list."""
    from squirrelops_home_sensor.decoys.name_listener import SidecarNameQueryListener

    server = _server()
    client, _fail = _helper_shim(server)
    with (
        patch("squirrelops_home_sensor.privileged.linux_sidecar.MdnsReceiver", _FakeReceiver),
        patch.object(LinuxNetworkHelperServer, "_host_lan_ip", return_value="192.168.50.10"),
    ):
        listener = SidecarNameQueryListener(client, poll_seconds=0.005)
        await listener.start(["pg-01.local"], lambda _query: None)
        collector = server._name_collector
        assert collector is not None
        await server.dispatch("start_name_listener", {"names": ["coredb-old.local"]})
        assert server._name_collector is collector
        await _until(lambda: collector.names == {"pg-01.local"})
        await listener.stop()
    assert collector.names == {"pg-01.local"}


@pytest.mark.asyncio
async def test_the_helper_reports_lookups_it_overwrote_before_they_were_read() -> None:
    server = _server()
    with (
        patch("squirrelops_home_sensor.privileged.linux_sidecar.MdnsReceiver", _FakeReceiver),
        patch.object(server, "_host_lan_ip", return_value="192.168.50.10"),
    ):
        await server.dispatch("start_name_listener", {"names": ["pg-01.local"]})
    collector = server._name_collector
    assert collector is not None
    for _ in range(300):
        collector.receive(_mdns_query("pg-01.local"), "192.168.50.66")
    result = await server.dispatch("get_name_queries", {"cursor": 0})
    assert len(result["queries"]) == 256
    assert result["cursor"] == 300
    assert result.get("dropped") == 44
    assert (await server.dispatch("get_name_queries", {"cursor": 10})).get("dropped") == 34
    assert (await server.dispatch("get_name_queries", {"cursor": 44})).get("dropped") == 0
    assert (await server.dispatch("get_name_queries", {"cursor": 300})).get("dropped") == 0


@pytest.mark.asyncio
async def test_the_sensor_counts_and_logs_lookups_the_helper_overwrote(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from squirrelops_home_sensor.decoys.name_listener import NameQuery, SidecarNameQueryListener

    server = _server()
    client, _fail = _helper_shim(server)
    seen: list[NameQuery] = []
    with (
        patch("squirrelops_home_sensor.privileged.linux_sidecar.MdnsReceiver", _FakeReceiver),
        patch.object(LinuxNetworkHelperServer, "_host_lan_ip", return_value="192.168.50.10"),
        caplog.at_level("WARNING"),
    ):
        listener = SidecarNameQueryListener(client, poll_seconds=0.005)
        await listener.start(["pg-01.local"], seen.append)
        collector = server._name_collector
        assert collector is not None
        for _ in range(300):  # all between two polls
            collector.receive(_mdns_query("pg-01.local"), "192.168.50.66")
        await _until(lambda: len(seen) >= 256)
        await listener.stop()
    assert len(seen) == 256
    assert getattr(listener, "dropped", 0) == 44
    messages = [r.getMessage() for r in caplog.records]
    assert any("44" in message and "honey-name lookups" in message for message in messages)


@pytest.mark.asyncio
@pytest.mark.parametrize("saved", [True, False])
async def test_native_cleanup_releases_aliases_before_backend_discovery(tmp_path, saved):
    from squirrelops_home_sensor.privileged import linux_sidecar as sidecar

    def make_server():
        return LinuxNetworkHelperServer(
            native=True,
            socket_path=str(tmp_path / "helper"),
            allowed_subnet="192.168.50.0/24",
            interface="eth9",
        )

    original = make_server()
    original._owned_aliases = {"192.168.50.200"}
    if saved:
        original.operations.iptables = "iptables-nft"
    original._persist_state()
    server = make_server()
    if saved:
        server.interface = "eth10"
    server.operations.remove_ip_alias = AsyncMock(return_value=True)
    server.operations.clear_port_forwards = AsyncMock(return_value=True)
    with (
        patch.object(Path, "lstat", return_value=MagicMock(st_mode=0o100600, st_uid=0)),
        patch.object(sidecar, "alias_present", return_value=True),
        patch.object(sidecar, "address_absent", side_effect=[False, True]),
        patch.object(
            sidecar, "firewall_backend", side_effect=RuntimeError("split backend")
        ) as probe,
    ):
        if saved:
            await server.cleanup()
            probe.assert_not_called()
            assert server.operations.iptables == "iptables-nft"
            server.operations.clear_port_forwards.assert_awaited_once()
            assert not server.state_path.exists()
        else:
            with pytest.raises(RuntimeError, match="split backend"):
                await server.cleanup()
            assert server.state_path.exists()
            server.operations.clear_port_forwards.assert_not_awaited()
    server.operations.remove_ip_alias.assert_awaited_once_with("192.168.50.200", "eth9")


@pytest.mark.asyncio
@pytest.mark.parametrize("version", [3, 4])
@pytest.mark.parametrize("on_original", [False, True])
async def test_cleanup_retains_protection_until_alias_absent(tmp_path, version, on_original):
    from squirrelops_home_sensor.privileged import linux_sidecar as sidecar

    server = LinuxNetworkHelperServer(
        native=True, socket_path=str(tmp_path / "helper"), interface="eth0",
        allowed_subnet="192.0.2.0/24",
    )
    server.operations.iptables = "iptables-nft"
    server.operations.remove_ip_alias = AsyncMock(return_value=True)
    server.operations.clear_port_forwards = AsyncMock(return_value=True)
    server._owned_aliases = {"192.0.2.200"}
    payload = server._state_payload()
    payload.pop("subnet")
    payload["schema_version"] = version
    if version == 3:
        payload.pop("interface")
        payload["schema_version"] = 3
    server.state_path.write_text(json.dumps(payload))
    server.interface = "eth1"
    with (
        patch.object(Path, "lstat", return_value=MagicMock(st_mode=0o100600, st_uid=0)),
        patch.object(sidecar, "alias_present", return_value=on_original),
        patch.object(sidecar, "address_absent", return_value=False) as absent,
    ):
        if version == 4:
            with pytest.raises(RuntimeError, match="previous LAN interface"):
                server._load_state()
        with pytest.raises(RuntimeError, match="Could not withdraw alias"):
            await server.cleanup()
        assert server.state_path.exists()
        assert server.operations.remove_ip_alias.await_count == int(on_original)
        server.operations.clear_port_forwards.assert_not_awaited()
        absent.return_value = True
        await server.cleanup()
        server.operations.clear_port_forwards.assert_awaited_once()
        assert not server.state_path.exists()


def _journal_server(tmp_path, subnet="192.0.2.0/24"):
    server = LinuxNetworkHelperServer(
        native=True, socket_path=str(tmp_path / "helper"), interface="eth0",
        allowed_subnet=subnet, operations=AsyncMock(spec=LinuxPrivilegedOps),
    )
    server.operations.iptables = "iptables-nft"
    server._sync_forwards = AsyncMock(return_value=True)
    return server


@pytest.mark.parametrize("present", [False, True])
async def test_native_alias_requires_free_address_and_journal(tmp_path, present):
    from squirrelops_home_sensor.privileged import linux_sidecar as sidecar

    server = _journal_server(tmp_path)
    with (
        patch.object(sidecar, "address_absent", return_value=not present),
        patch.object(server, "_persist_state", side_effect=OSError("storage unavailable")),
        pytest.raises(ValueError if present else OSError),
    ):
        await server.dispatch("add_ip_alias", {"ip": "192.0.2.200"})
    server._sync_forwards.assert_not_awaited()
    server.operations.add_ip_alias.assert_not_awaited()
    assert not server._owned_aliases


async def test_interrupted_alias_cleanup_uses_journal_after_lan_change(tmp_path):
    from squirrelops_home_sensor.privileged import linux_sidecar as sidecar

    server = _journal_server(tmp_path)
    ip = "192.0.2.200"

    async def interrupt(*args):
        state = json.loads(server.state_path.read_bytes())
        assert state["owned_aliases"] == [ip] and state["subnet"] == "192.0.2.0/24"
        raise asyncio.CancelledError

    server.operations.add_ip_alias.side_effect = interrupt
    with patch.object(sidecar, "address_absent", return_value=True), pytest.raises(asyncio.CancelledError):
        await server.dispatch("add_ip_alias", {"ip": ip})
    restored = _journal_server(tmp_path, "198.51.100.0/24")
    restored.operations.remove_ip_alias.return_value = True
    restored.operations.clear_port_forwards.return_value = True
    with (
        patch.object(Path, "lstat", return_value=MagicMock(st_mode=0o100600, st_uid=0)),
        patch.object(sidecar, "alias_present", return_value=True),
        patch.object(sidecar, "address_absent", side_effect=[False, True]),
    ):
        with pytest.raises(RuntimeError, match="previous LAN subnet"):
            restored._load_state()
        await restored.cleanup()
    restored.operations.remove_ip_alias.assert_awaited_once_with(ip, "eth0")
    restored.operations.clear_port_forwards.assert_awaited_once()
    assert not restored.state_path.exists()
    with patch.object(sidecar, "firewall_backend", side_effect=AssertionError):
        await restored.cleanup()
    restored.operations.clear_port_forwards.assert_awaited_once()


@pytest.mark.parametrize("overflow", ["count", "bytes"])
async def test_mdns_checks_journal_bound_before_publication(tmp_path, overflow):
    from squirrelops_home_sensor.privileged import linux_sidecar as sidecar

    server = _journal_server(tmp_path)
    if overflow == "count":
        server._mdns_registrations = {str(i): {} for i in range(sidecar.MAX_PROTECTED_ENDPOINTS)}
    extra = ("new", {"name": "x" * sidecar.MAX_REQUEST_BYTES})
    with (
        patch.object(server, "_validated_mdns_registration", return_value=extra),
        patch.object(server, "_publish_mdns", new_callable=AsyncMock) as publish,
        pytest.raises(ValueError if overflow == "count" else RuntimeError),
    ):
        await server._register_mdns({})
    publish.assert_not_awaited()
    assert "new" not in server._mdns_registrations


async def test_alias_retry_after_firewall_snapshot_failure(tmp_path):
    from squirrelops_home_sensor.privileged import linux_sidecar as sidecar

    server = _journal_server(tmp_path)
    del server._sync_forwards  # Use the real firewall bookkeeping.
    server._verified = {"sensor_ip": "192.0.2.2", "gateway_ip": "192.0.2.1"}
    ops = server.operations
    ops.setup_port_forwards.return_value = True
    ops.owned_snapshot.side_effect = [OSError("snapshot failed"), ("owned",)]
    ops.add_ip_alias.return_value = True
    alias = "192.0.2.200"
    with (
        patch.object(sidecar, "address_absent", side_effect=[True, False, True]),
        patch.object(sidecar, "alias_present", side_effect=[False, False, True]),
    ):
        with pytest.raises(OSError, match="snapshot failed"):
            await server.dispatch("add_ip_alias", {"ip": alias})
        assert json.loads(server.state_path.read_bytes())["owned_aliases"] == [alias]
        ops.add_ip_alias.assert_not_awaited()
        with pytest.raises(ValueError, match="already present"):
            await server.dispatch("add_ip_alias", {"ip": alias})
        ops.add_ip_alias.assert_not_awaited()
        for _ in range(2):
            assert await server.dispatch("add_ip_alias", {"ip": alias}) == {"success": True}
    assert ops.setup_port_forwards.await_count == 2
    assert ops.owned_snapshot.await_count == 2
    ops.add_ip_alias.assert_awaited_once_with(alias, "eth0", "255.255.255.255")


async def test_compose_alias_requires_free_host_address():
    from squirrelops_home_sensor.privileged import linux_sidecar as sidecar

    ops = AsyncMock(spec=LinuxPrivilegedOps)
    ops.add_ip_alias.return_value = True
    server = _server(ops)
    alias = "192.168.50.200"
    with patch.object(sidecar, "address_absent", side_effect=[False, OSError, True]):
        assert await server.dispatch("add_ip_alias", {"ip": alias}) == {"success": False}
        with pytest.raises(OSError):
            await server.dispatch("add_ip_alias", {"ip": alias})
        ops.add_ip_alias.assert_not_awaited()
        assert not server._owned_aliases
        assert await server.dispatch("add_ip_alias", {"ip": alias}) == {"success": True}
    ops.add_ip_alias.assert_awaited_once_with(alias, "eth9", "255.255.255.255")
