"""Native host boundaries, coverage accounting, and lifecycle commands."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest

import squirrelops_home_sensor.__main__ as entry
from squirrelops_home_sensor import cli, host
from squirrelops_home_sensor.api.listener import plan_listen_addresses
from squirrelops_home_sensor.db.coordinator import connect_database
from squirrelops_home_sensor.db.migrations import apply_migrations
from squirrelops_home_sensor.privileged import linux_host
from squirrelops_home_sensor.privileged.helper import LinuxPrivilegedOps
from squirrelops_home_sensor.privileged.linux_sidecar import (
    LinuxNetworkHelperClient,
    LinuxNetworkHelperServer,
)

LAN = dict(
    interface="eth0", subnet="192.168.2.0/24", sensor_ip="192.168.2.3", gateway_ip="192.168.2.1"
)


def test_routing_filters_aliases_and_rejects_ambiguous_lan(monkeypatch):
    routes = [dict(dev="eth0", gateway="192.168.2.1")]
    addresses = [
        dict(
            ifname="eth0",
            flags=["UP", "BROADCAST"],
            addr_info=[
                dict(scope="global", local="192.168.2.3", prefixlen=24),
                dict(scope="global", local="192.168.2.200", prefixlen=32),
            ],
        )
    ]
    monkeypatch.setattr(
        linux_host, "output", lambda *args: json.dumps(routes if "route" in args else addresses)
    )
    assert linux_host.discover_lan() == LAN
    # iproute2 on Ubuntu 24.04 emits an empty object for a down interface
    # in the output of "ip -j -4 addr show up".
    addresses.insert(0, {})
    assert linux_host.discover_lan() == LAN
    assert linux_host.discover_lan("eth0") == LAN
    routes.append(dict(dev="eth0", gateway="192.168.2.2"))
    with pytest.raises(ValueError):
        linux_host.discover_lan()
    with pytest.raises(ValueError):
        linux_host.discover_lan("eth1")


@pytest.mark.parametrize(
    "bad",
    [
        dict(sensor_ip="192.168.2.0"),
        dict(gateway_ip="192.168.3.1"),
        dict(interface="../eth0"),
        dict(subnet="192.168.0.0/16"),
    ],
)
def test_lan_context_rejects_bad_pins(bad):
    with pytest.raises(ValueError):
        linux_host.validate_lan({**LAN, **bad})


@pytest.mark.parametrize("native", [True, False])
async def test_verified_bind_and_mismatch(monkeypatch, native):
    monkeypatch.setattr(entry.sys, "platform", "linux")
    monkeypatch.setenv("SQUIRRELOPS_NETWORK_HELPER_SOCKET", "/run/test")
    monkeypatch.setenv("SQUIRRELOPS_NATIVE", str(int(native)))
    config = {"sensor": {"bind_addresses": ["0.0.0.0"]}}
    with patch.object(
        LinuxNetworkHelperClient, "host_status", AsyncMock(return_value={"lan": LAN})
    ):
        await entry.resolve_runtime_network(config)
        addresses = plan_listen_addresses(config, no_tls=False).addresses
        assert addresses == (LAN["sensor_ip"] if native else "172.30.0.2", "127.0.0.1")
        with pytest.raises(RuntimeError):
            await entry.resolve_runtime_network({"network": {"subnet": "10.0.0.0/24"}})
        monkeypatch.setenv("SQUIRRELOPS_LAN_IP", "192.168.2.5")
        with pytest.raises(RuntimeError):
            await entry.resolve_runtime_network({})


async def test_native_targets_and_drift(tmp_path, monkeypatch):
    monkeypatch.setattr("squirrelops_home_sensor.privileged.linux_sidecar.address_absent", lambda _: True)
    monkeypatch.setenv("SQUIRRELOPS_NATIVE", "1")
    alias = "192.168.2.200"
    assert LinuxNetworkHelperClient().listener_bind_address(alias) == alias
    ops = AsyncMock(spec=LinuxPrivilegedOps, iptables="iptables-nft")
    ops.setup_port_forwards.return_value = True
    ops.owned_snapshot.return_value = ("owned",)
    server = LinuxNetworkHelperServer(
        native=True,
        socket_path=str(tmp_path / "helper"),
        interface="eth0",
        allowed_subnet=LAN["subnet"],
        operations=ops,
    )
    server._verified = LAN
    with pytest.raises(ValueError):
        await server.dispatch("lan_context", {"interface": "vpn"})
    with pytest.raises(ValueError):
        await server.dispatch("add_ip_alias", {"ip": LAN["sensor_ip"]})
    with pytest.raises(ValueError):
        await server.dispatch(
            "setup_port_forwards",
            {"rules": [dict(from_ip=alias, from_port=80, to_ip=LAN["sensor_ip"], to_port=8443)]},
        )
    await server.dispatch("publish_listener", {"listener_id": 1, "port": 9000})
    ops.setup_port_forwards.assert_not_awaited()
    await server.dispatch("add_ip_alias", {"ip": alias})
    assert ops.setup_port_forwards.await_args.kwargs["protected_endpoints"] == [
        {"ip": alias, "direct_ports": []}
    ]
    await server.reconcile()
    assert ops.setup_port_forwards.await_count == 1
    ops.owned_snapshot.side_effect = [(), ("owned",)]
    await server.reconcile()
    assert server._drift_count == 1
    assert ops.setup_port_forwards.await_count == 2


def test_backend_rejects_ambiguous_and_unsupported(monkeypatch):
    def tool(name, *args):
        if name == "iptables":
            return "v1.8.11 (nf_tables)"
        return "-A INPUT -j ACCEPT" if name.endswith("save") else ""

    monkeypatch.setattr(linux_host, "output", tool)
    with pytest.raises(RuntimeError, match="Both"):
        linux_host.firewall_backend()
    monkeypatch.setattr(
        linux_host, "output", lambda name, *args: "" if "nft" in name else tool(name, *args)
    )
    assert linux_host.firewall_backend() == "iptables-legacy"

    def missing(name, *args):
        if name.endswith("legacy"):
            raise subprocess.CalledProcessError(1, name)
        return "" if "nft" in name else tool(name, *args)

    monkeypatch.setattr(linux_host, "output", missing)
    with pytest.raises(RuntimeError, match="kernel"):
        linux_host.firewall_backend()


async def test_coverage_ignores_normal_scan_time_and_clips_week(monkeypatch):
    clock = Mock()
    monkeypatch.setattr(host, "time", clock)
    async with connect_database(":memory:") as db:
        await apply_migrations(db)
        coverage = host.Coverage(db)
        for wall, mono in [(100, 1), (450, 351), (520, 361)]:
            clock.time.return_value, clock.monotonic.return_value = wall, mono
            await coverage.tick(30)
        assert (await host.coverage_report(db))["gap_count"] == 0
        clock.time.return_value, clock.monotonic.return_value = 650, 391
        await coverage.tick(30, clean=True)
        assert (await host.coverage_report(db))["sleep_seconds"] == 100
        clock.time.return_value = 750
        await host.Coverage(db).tick(30)
        report = await host.coverage_report(db, details=True)
        assert report["gap_seconds"] == 200
        assert [gap["cause"] for gap in report["gaps"]] == ["restart", "sleep"]
        clock.time.return_value = 600 + host.WEEK
        assert (await host.coverage_report(db))["sleep_seconds"] == 50


def test_key_rejects_shared_or_expired_file(tmp_path, monkeypatch):
    key = tmp_path / "pairing-key"
    key.write_text("test")
    key.chmod(0o644)
    with pytest.raises(ValueError, match="Unsafe"):
        cli.setup_key(key)
    key.chmod(0o600)
    monkeypatch.setattr(cli, "time", Mock(time=lambda: key.stat().st_mtime + 601))
    with pytest.raises(ValueError, match="expired"):
        cli.setup_key(key)


def test_systemd_caps_and_private_paths():
    package = Path(__file__).resolve().parents[2] / "packaging" / "linux"
    sensor = (package / "squirrelops-sensor.service").read_text()
    helper = (package / "squirrelops-helper.service").read_text()
    for unit in (sensor, helper):
        assert "ProtectSystem=strict" in unit and "NoNewPrivileges=yes" in unit
    assert "CapabilityBoundingSet=\n" in sensor and "User=squirrelops" in sensor
    assert "AF_PACKET" not in sensor and "StateDirectoryMode=0700" in sensor
    assert "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN\n" in helper
    assert "--cleanup" in helper


def test_native_listener_ownership(tmp_path):
    table = tmp_path / "tcp"
    table.write_text(
        "sl local_address rem_address st tx_queue tr tm->when uid\n"
        "0: C802A8C0:C001 0 0A 0 0 0 1234\n"
        "1: C802A8C0:C002 0 0A 0 0 0 0\n"
        "2: C802A8C0:C003 0 01 0 0 0 1234\n"
    )
    assert linux_host.sensor_listeners(1234, table) == {("192.168.2.200", 49153)}


async def test_native_rejects_unowned_backend(tmp_path, monkeypatch):
    server = LinuxNetworkHelperServer(
        native=True,
        socket_path=str(tmp_path / "helper"),
        interface="eth0",
        allowed_subnet=LAN["subnet"],
        operations=AsyncMock(spec=LinuxPrivilegedOps, iptables="iptables-nft"),
    )
    alias = "192.168.2.200"
    server._owned_aliases.add(alias)
    params = {
        "rules": [dict(from_ip=alias, from_port=80, to_ip=alias, to_port=49153)],
        "protected_endpoints": [{"ip": alias, "direct_ports": []}],
    }
    monkeypatch.setattr(linux_host, "sensor_listeners", lambda uid: set())
    with pytest.raises(ValueError, match="sensor-owned"):
        await server.dispatch("setup_port_forwards", params)
    monkeypatch.setattr(linux_host, "sensor_listeners", lambda uid: {(alias, 49153)})
    server.operations.setup_port_forwards.return_value = True
    assert await server.dispatch("setup_port_forwards", params) == {"success": True}


async def test_linux_router_change_with_same_address_restarts_sensor(monkeypatch):
    from types import SimpleNamespace

    monkeypatch.setattr(cli, "write_status", Mock())
    server = SimpleNamespace(should_exit=False)
    runtime = SimpleNamespace(exit_reason=None)
    host_status = AsyncMock(return_value={"lan": {**LAN, "gateway_ip": "192.168.2.254"}})
    config = {"_host": {"lan": LAN}, "_lan_context": LAN, "_bridge": False}
    with (
        patch(
            "squirrelops_home_sensor.privileged.helper.create_privileged_ops",
            return_value=SimpleNamespace(host_status=host_status),
        ),
        patch("squirrelops_home_sensor.api.routes_pairing._maybe_regenerate_code"),
    ):
        await entry._monitor_linux_host(config, runtime, server, {})
    assert server.should_exit
    assert runtime.exit_reason.exit_code == 75


def test_doctor_needs_explicit_apply(monkeypatch):
    monkeypatch.setattr(cli.sys, "platform", "darwin")
    monkeypatch.setattr(cli, "readiness", lambda interface: {"verdict": "sleeps"})
    monkeypatch.setattr(cli.sys, "argv", ["squirrelops", "doctor"])
    with patch.object(cli.subprocess, "run") as run:
        assert cli.main() == 0
        run.assert_not_called()
        cli.sys.argv.append("--apply")
        assert cli.main() == 0
        run.assert_called_once_with(
            ["/usr/bin/pmset", "-c", "sleep", "0", "autorestart", "1"], check=True
        )


def test_mac_readiness_on_battery(monkeypatch):
    monkeypatch.setattr(host.sys, "platform", "darwin")
    monkeypatch.setattr(
        host,
        "_read",
        Mock(
            side_effect=[
                " sleep 0\n autorestart 1",
                "Now drawing from 'Battery Power'",
                '"AppleClamshellState" = Yes',
                "Hardware Port: Wi-Fi\nDevice: en0",
            ]
        ),
    )
    result = host.readiness("en0")
    assert result["verdict"] == "laptop on battery"
    assert result["connection"] == "Wi-Fi" and result["lid_closed"]
    assert result["autorestart"] == 1 and result["sleep"] == 0


async def test_helper_browses_mdns_only_on_verified_lan(tmp_path, monkeypatch):
    from squirrelops_home_sensor.scanner import mdns_browser

    server = LinuxNetworkHelperServer(
        socket_path=str(tmp_path / "helper"), allowed_subnet=LAN["subnet"], native=True
    )
    server._verified = LAN
    create = Mock(return_value=AsyncMock())
    monkeypatch.setattr(mdns_browser, "AsyncZeroconf", create)
    monkeypatch.setattr(mdns_browser, "AsyncServiceBrowser", Mock(return_value=AsyncMock()))

    result = await server.dispatch("mdns_browse", {
        "service_types": ["_http._tcp.local."], "timeout": 0.1,
    })

    assert result == []
    create.assert_called_once_with(
        ip_version=mdns_browser.IPVersion.V4Only, interfaces=[LAN["sensor_ip"]]
    )


async def test_native_default_sensor_advertises_on_pinned_lan_with_host_label(tmp_path, monkeypatch):
    server = LinuxNetworkHelperServer(
        socket_path=str(tmp_path / "helper"), allowed_subnet=LAN["subnet"], native=True
    )
    server._verified = LAN
    zc = AsyncMock()
    def create(*, interfaces):
        assert interfaces == [LAN["sensor_ip"]]
        return zc

    monkeypatch.setattr(
        "squirrelops_home_sensor.privileged.linux_sidecar.AsyncZeroconf", create
    )
    spec = dict(
        service_type="_squirrelops._tcp.local.", instance_name="SquirrelOps Home Sensor",
        virtual_ip=LAN["sensor_ip"], hostname="office", port=8443, properties={},
    )
    await server._publish_mdns("sensor", spec)
    info = zc.async_register_service.await_args.args[0]
    assert info.name == "SquirrelOps Home Sensor - office._squirrelops._tcp.local."
    assert info.parsed_addresses() == [LAN["sensor_ip"]]
    assert spec["instance_name"] == "SquirrelOps Home Sensor"
    await server._publish_mdns("sensor", dict(spec, instance_name="Custom"))
    assert zc.async_register_service.await_args.args[0].name == "Custom._squirrelops._tcp.local."


@pytest.mark.parametrize("registration_id,allow_change", [("sensor", True), ("mimic:1:22", False)])
async def test_mdns_conflict_resolution_for_sensor_only(tmp_path, registration_id, allow_change):
    server = LinuxNetworkHelperServer(
        socket_path=str(tmp_path / "helper"), allowed_subnet=LAN["subnet"]
    )
    server._zeroconf = AsyncMock()
    spec = dict(
        service_type="_squirrelops._tcp.local." if allow_change else "_ssh._tcp.local.",
        instance_name="Test Sensor",
        virtual_ip=LAN["sensor_ip"],
        hostname="test",
        port=8443,
        properties={},
    )
    await server._publish_mdns(registration_id, spec)
    assert (
        server._zeroconf.async_register_service.await_args.kwargs["allow_name_change"]
        is allow_change
    )


async def test_full_ssdp_batch_round_trips_without_truncated_json(tmp_path, monkeypatch):
    from squirrelops_home_sensor.privileged.linux_sidecar import (
        MAX_REQUEST_BYTES,
        SidecarProtocolError,
    )
    from squirrelops_home_sensor.scanner.ssdp_scanner import MAX_SSDP_DATAGRAM, MAX_SSDP_RESPONSES

    monkeypatch.chdir(tmp_path)  # Keep the Unix socket path below the macOS limit.
    path = "helper.sock"
    server = LinuxNetworkHelperServer(socket_path=path, allowed_subnet=LAN["subnet"])
    monkeypatch.setattr(server, "_peer_uid", lambda writer: server.allowed_uid)
    batch = [
        {"raw": "\x00" * MAX_SSDP_DATAGRAM, "source_ip": LAN["sensor_ip"]}
    ] * MAX_SSDP_RESPONSES
    monkeypatch.setattr(server, "_ssdp_msearch", AsyncMock(return_value=batch))
    monkeypatch.setattr(server, "_mdns_browse", AsyncMock(return_value=["x" * MAX_REQUEST_BYTES]))
    client = LinuxNetworkHelperClient(path)
    await server.start()
    try:
        results = await client.ssdp_msearch(2)
        assert len(results) == MAX_SSDP_RESPONSES
        assert results[-1][0] == batch[-1]["raw"]
        with pytest.raises(SidecarProtocolError, match="reply too large"):
            await client._call("mdns_browse")
        with pytest.raises(ValueError, match="request is too large"):
            await client._call("ssdp_msearch", {"invalid": "x" * MAX_REQUEST_BYTES})
    finally:
        await server.stop()


async def test_clean_restart_confirms_absence_but_preserves_foreign_addresses(
    tmp_path, monkeypatch
):
    ops = AsyncMock(spec=LinuxPrivilegedOps, iptables="iptables-nft")
    server = LinuxNetworkHelperServer(
        native=True,
        socket_path=str(tmp_path / "helper"),
        interface="eth0",
        allowed_subnet=LAN["subnet"],
        operations=ops,
    )
    server._verified = LAN
    local = [{"local": LAN["sensor_ip"], "prefixlen": 24}]
    other = []
    monkeypatch.setattr(
        linux_host,
        "output",
        lambda *args: json.dumps(
            [{"ifname": "eth0", "addr_info": local}, {"ifname": "eth1", "addr_info": other}]
        ),
    )
    request = {"ip": "192.168.2.203"}
    assert await server.dispatch("remove_ip_alias", request) == {"success": True}
    other.append({"local": request["ip"], "prefixlen": 24})
    with pytest.raises(ValueError, match="not owned"):
        await server.dispatch("remove_ip_alias", request)
    monkeypatch.setattr(linux_host, "output", lambda *args: "[]")
    with pytest.raises(RuntimeError, match="verify"):
        await server.dispatch("remove_ip_alias", request)
    ops.remove_ip_alias.assert_not_awaited()


async def test_bonjour_names_without_inventory_are_reserved_locally():
    from types import SimpleNamespace

    from squirrelops_home_sensor.scanner.loop import ScanLoop

    loop = ScanLoop.__new__(ScanLoop)
    record = SimpleNamespace(ip="192.0.2.50", hostname="office.local.")
    loop._mdns_browser = AsyncMock()
    loop._mdns_browser.browse.return_value = [record, record]
    loop._ssdp_scanner = AsyncMock()
    loop._ssdp_scanner.scan.return_value = []
    await loop._run_mdns_ssdp_enrichment({})
    assert loop.bonjour_names == ("office.local.",)
    loop._mdns_browser.browse.side_effect = OSError()
    await loop._run_mdns_ssdp_enrichment({})
    assert loop.bonjour_names == ("office.local.",)


def test_seeded_placement_is_stable_only_among_eligible_addresses():
    from squirrelops_home_sensor.network.virtual_ip import IPAllocator

    def allocate(seed):
        allocator = IPAllocator(
            "192.0.2.0/24", "192.0.2.201", "192.0.2.202", 200, 211, installation_id=seed
        )
        allocator.set_active_ips([("192.0.2.203", "")])
        allocator.mark_allocated("192.0.2.204")
        return allocator.allocate(2) + allocator.allocate(20)

    expected = {f"192.0.2.{i}" for i in [200, *range(205, 212)]}
    assert set(allocate("alpha")) == set(allocate("beta")) == expected
    assert allocate("alpha") == allocate("alpha")
    assert allocate("alpha") != allocate("beta")


@pytest.mark.parametrize("event", ["restart", "missing", "unreadable", "failed-update"])
async def test_native_rechecks_listener_ownership_without_ruleset_drift(
    tmp_path, monkeypatch, event
):
    ops = AsyncMock(spec=LinuxPrivilegedOps, iptables="iptables-nft")
    ops.setup_port_forwards.return_value = True
    ops.owned_snapshot.return_value = ("owned",)

    def helper():
        server = LinuxNetworkHelperServer(
            native=True, socket_path=str(tmp_path / "helper"), interface=LAN["interface"],
            allowed_subnet=LAN["subnet"], operations=ops,
        )
        server._verified = LAN
        return server

    server = helper()
    alias = "192.168.2.200"
    server._owned_aliases.add(alias)
    rules = [
        dict(from_ip=alias, from_port=port, to_ip=alias, to_port=backend)
        for port, backend in [(80, 49153), (443, 49154)]
    ]
    endpoints = [{"ip": alias, "direct_ports": []}]
    listeners = Mock(return_value={(alias, 49153), (alias, 49154)})
    monkeypatch.setattr(linux_host, "sensor_listeners", listeners)
    await server.dispatch("setup_port_forwards", {"rules": rules, "protected_endpoints": endpoints})
    listeners.return_value = {(alias, 49154)}
    if event == "restart":
        server = helper()
        with (
            patch.object(Path, "lstat", return_value=Mock(st_mode=0o100600, st_uid=0)),
            patch("asyncio.start_unix_server", new=AsyncMock(return_value=Mock())),
            patch("os.chmod"),
        ):
            await server.start()
            server._server.wait_closed = AsyncMock()
            await server.stop()
    else:
        if event == "unreadable":
            listeners.side_effect = PermissionError
        if event == "failed-update":
            ops.setup_port_forwards.side_effect = [False, True]
            with pytest.raises(RuntimeError, match="restore owned firewall"):
                await server.reconcile()
            assert not server._firewall_ok
            assert json.loads(server.state_path.read_text())["mimic_rules"] == rules
        await server.reconcile()
    expected = [] if event == "unreadable" else rules[1:]
    ops.setup_port_forwards.assert_awaited_with(
        expected, interface=LAN["interface"], protected_endpoints=endpoints
    )
    assert json.loads(server.state_path.read_text())["mimic_rules"] == expected
    assert server._firewall_ok
    ops.clear_port_forwards.assert_not_awaited()


def test_status_never_prints_unexpected_health_text(tmp_path, monkeypatch, capsys):
    path = tmp_path / "status.json"
    path.write_text(json.dumps({"port": 8443, "firewall_ok": True}))
    monkeypatch.setattr(cli, "status_path", lambda: path)
    with patch.object(cli.httpx, "Client") as client:
        response = client.return_value.__enter__.return_value.get.return_value
        response.json.return_value = {"status": "untrusted\x1b[2J"}
        with pytest.raises(ValueError, match="Unexpected sensor health response"):
            cli.status()
        assert not capsys.readouterr().out
        response.json.return_value = {"status": "ok"}
        assert cli.status() == 0
        assert capsys.readouterr().out.startswith("Health ok\n")
