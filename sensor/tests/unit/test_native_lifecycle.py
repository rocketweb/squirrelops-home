"""Native helper lifecycle and package boundaries on an isolated test fixture."""

import asyncio
import json
import signal
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import pytest

from squirrelops_home_sensor.phone import console
from squirrelops_home_sensor.privileged import linux_sidecar as sidecar
from squirrelops_home_sensor.privileged.helper import HelperOutcomeUnknownError, LinuxPrivilegedOps
from squirrelops_home_sensor.privileged.network_identity_probe import read_resolvers
from squirrelops_home_sensor.scanner import mdns_browser, ssdp_scanner

LAN = dict(
    interface="eth0", subnet="192.168.73.0/24", sensor_ip="192.168.73.3", gateway_ip="192.168.73.1"
)
ALIAS = "192.168.73.81"


@pytest.fixture
def server(request):
    # Darwin limits the full socket path to 104 bytes.
    scratch = TemporaryDirectory(dir="/tmp")
    request.addfinalizer(scratch.cleanup)
    tmp_path = Path(scratch.name)
    ops = AsyncMock(spec=LinuxPrivilegedOps, iptables="iptables-nft")
    ops.clear_port_forwards.return_value = ops.setup_port_forwards.return_value = True
    ops.owned_snapshot.return_value = ("owned",)
    service = sidecar.LinuxNetworkHelperServer(
        socket_path=str(tmp_path / "helper"),
        native=True,
        operations=ops,
        interface="eth0",
        allowed_subnet=LAN["subnet"],
    )
    service._verified = LAN
    return service


async def test_plain_endpoint_requires_ownership_in_rpc_and_saved_state(server):
    endpoint = {"ip": ALIAS, "direct_ports": []}
    with pytest.raises(ValueError, match="isolation"):
        await server.dispatch(
            "setup_port_forwards", {"rules": [], "protected_endpoints": [endpoint]}
        )
    assert not server.state_path.exists()
    server.operations.setup_port_forwards.assert_not_called()
    payload = server._state_payload()
    payload["protected_endpoints"] = [endpoint]
    server.state_path.write_bytes(server._encode_state(payload))
    server.state_path.chmod(0o600)
    metadata = SimpleNamespace(st_uid=0, st_mode=server.state_path.stat().st_mode)
    with patch.object(Path, "lstat", return_value=metadata):
        with pytest.raises(ValueError, match="isolation"):
            server._load_state()
    assert not server._protected_endpoints


async def test_quarantine_before_allocation_never_filters_foreign_address(server, monkeypatch):
    client = sidecar.LinuxNetworkHelperClient()
    client.native = True
    monkeypatch.setattr(client, "_call", server.dispatch)
    free = Mock(return_value=False)
    monkeypatch.setattr(sidecar, "address_absent", free)
    endpoints = [{"ip": ALIAS, "direct_ports": []}]
    with pytest.raises(ValueError, match="owned by the host"):
        await client.setup_port_forwards([], protected_endpoints=endpoints)
    assert not server.state_path.exists()
    free.return_value = True
    assert await client.setup_port_forwards([], protected_endpoints=endpoints)
    server.operations.setup_port_forwards.assert_not_called()
    assert not server._protected_endpoints
    await server.dispatch("add_ip_alias", {"ip": ALIAS})
    assert (
        server.operations.setup_port_forwards.await_args.kwargs["protected_endpoints"] == endpoints
    )
    assert await client.setup_port_forwards([], protected_endpoints=endpoints)
    assert server._protected_endpoints == endpoints
    await server.dispatch("remove_ip_alias", {"ip": ALIAS})
    assert not server._owned_aliases and not server._protected_endpoints
    assert not json.loads(server.state_path.read_bytes())["protected_endpoints"]


def test_resolved_upstreams_only_when_stub_is_configured(tmp_path):
    stub, upstream = tmp_path / "stub", tmp_path / "upstream"
    stub.write_text("nameserver 127.0.0.53\n")
    assert read_resolvers(stub, upstream=upstream) is None
    upstream.write_text("nameserver 127.0.0.53\n")
    assert read_resolvers(stub, upstream=upstream) is None
    upstream.write_text("nameserver 192.0.2.1\n")
    assert read_resolvers(stub) is None
    assert read_resolvers(stub, upstream=upstream) == ["192.0.2.1"]
    stub.write_text("nameserver 192.0.2.2\nnameserver 127.0.0.53\n")
    assert read_resolvers(stub, upstream=upstream) == ["192.0.2.2"]
    stub.write_text("nameserver 127.0.0.1\n")
    assert read_resolvers(stub, upstream=upstream) is None


async def test_address_change_releases_old_bindings_and_preserves_firewall(server, monkeypatch):
    target = dict(LAN, sensor_ip="192.168.73.4")
    zc, new, receiver = AsyncMock(), AsyncMock(), AsyncMock()
    create = Mock(side_effect=[zc, new])
    monkeypatch.setattr(sidecar, "AsyncZeroconf", create)
    monkeypatch.setattr(sidecar, "discover_lan", lambda _: target)
    monkeypatch.setattr("squirrelops_home_sensor.host.readiness", lambda _: {})
    server._owned_aliases.add(ALIAS)
    from tests.unit.test_network_identity_probe import Rig

    capture = Rig(link_local=None)
    server.network_identity = capture.probe
    receive = Mock(side_effect=[receiver, AsyncMock()])
    monkeypatch.setattr(sidecar, "MdnsReceiver", receive)
    await server.dispatch("start_name_listener", {"names": []})
    await server.dispatch("observe_network_identity", {})
    assert receive.call_args.kwargs["interface_ip"] == LAN["sensor_ip"]
    assert "dst host " + LAN["sensor_ip"] in capture.sniffers[0].kwargs["filter"]
    spec = dict(
        registration_id="sensor",
        service_type="_squirrelops._tcp.local.",
        hostname="office",
        instance_name="Office",
        port=8443,
        properties={},
    )
    await server.dispatch("register_mdns", spec)
    old_id = server._instance_id
    await server.dispatch("lan_context", {})
    assert server._instance_id != old_id
    zc.async_unregister_service.assert_awaited_once()
    zc.async_close.assert_awaited_once()
    receiver.stop.assert_awaited_once()
    assert capture.sniffers[0].stopped
    await server.dispatch("start_name_listener", {"names": []})
    await server.dispatch("observe_network_identity", {})
    assert receive.call_args.kwargs["interface_ip"] == target["sensor_ip"]
    assert len(capture.sniffers) == 2
    assert "dst host " + target["sensor_ip"] in capture.sniffers[1].kwargs["filter"]
    assert server._owned_aliases == {ALIAS}
    server.operations.clear_port_forwards.assert_not_called()
    assert not server._mdns_registrations
    await server.dispatch("register_mdns", spec)
    assert create.call_args.kwargs["interfaces"] == [target["sensor_ip"]]
    assert new.async_register_service.await_args.args[0].parsed_addresses() == [target["sensor_ip"]]
    await server.dispatch("lan_context", {})
    new.async_close.assert_not_called()


async def test_helper_locked_mutation_timeout_and_explicit_refusal(server, monkeypatch):
    monkeypatch.setattr(server, "_peer_uid", lambda _: server.allowed_uid)
    client = sidecar.LinuxNetworkHelperClient(str(server.socket_path), rpc_timeout=0.1)
    listener = await asyncio.start_unix_server(server._handle, path=server.socket_path)
    async with listener:
        async with server._dispatch_lock:
            with pytest.raises(HelperOutcomeUnknownError):
                await client.clear_port_forwards()
        # The first request can still apply. Wait behind it for an explicit rejection.
        client._rpc_timeout = 2
        assert not await client.setup_port_forwards(
            [], protected_endpoints=[{"ip": LAN["sensor_ip"], "direct_ports": []}]
        )
        server.operations.clear_port_forwards.assert_awaited_once()


async def test_service_sigterm_withdraws_mdns(server, monkeypatch):
    loop = asyncio.get_running_loop()
    zc = server._zeroconf = AsyncMock()
    server._mdns_services["sensor"] = Mock()
    listener = await asyncio.start_unix_server(server._handle, path=server.socket_path)
    server._server = listener
    monkeypatch.setattr(server, "start", AsyncMock())

    def install(sig, callback):
        assert sig == signal.SIGTERM
        loop.call_soon(callback)

    monkeypatch.setattr(loop, "add_signal_handler", install)
    monkeypatch.setattr(loop, "remove_signal_handler", Mock())
    await asyncio.wait_for(server.serve_forever(handle_sigterm=True), timeout=3)
    zc.async_unregister_service.assert_awaited_once()
    zc.async_close.assert_awaited_once()
    assert not server.socket_path.exists()


async def test_ssdp_idle_and_send_failure_close_socket(monkeypatch):
    scanner = ssdp_scanner.SSDPScanner(collect_timeout=0.05)
    sock = Mock()
    monkeypatch.setattr(scanner, "_open_msearch_socket", lambda: sock)
    recv = AsyncMock(side_effect=TimeoutError)
    monkeypatch.setattr(asyncio.get_running_loop(), "sock_recvfrom", recv)
    assert await scanner._send_msearch_local() == []
    recv.assert_awaited_once()
    sock.close.assert_called_once()
    sock.sendto.side_effect = OSError
    assert await scanner._send_msearch_local() == []
    assert sock.close.call_count == 2


async def test_large_mdns_scan_keeps_valid_base_records(server, monkeypatch):
    services = [
        SimpleNamespace(
            ip=f"192.168.73.{i}",
            hostname="x" * 240,
            service_types=["_http._tcp.local."],
            records=[],
        )
        for i in range(1, 255)
    ]
    monkeypatch.setattr(mdns_browser.MDNSBrowser, "browse", AsyncMock(return_value=services))
    data = await server.dispatch(
        "mdns_browse", {"service_types": ["_http._tcp.local."], "timeout": 1}
    )
    assert 0 < len(data) < len(services)
    assert len(json.dumps(data)) < sidecar.MAX_REQUEST_BYTES - 512


def test_phone_removal_does_not_require_a_printable_display_name(monkeypatch, capsys):
    state = {"phones": [dict(id="abc", state="active", name="office\n\x1b" + "x" * 100)]}
    call = Mock(side_effect=[state, {"ok": True}])
    monkeypatch.setattr(console, "call", call)
    monkeypatch.setattr(sys, "argv", ["phones", "remove", "abc"])
    monkeypatch.setattr(console.os, "geteuid", lambda: 0)
    with (
        patch.object(sys.stdin, "isatty", return_value=True),
        patch.object(sys.stdout, "isatty", return_value=True),
        patch("builtins.input", return_value="REMOVE"),
    ):
        assert console.main() == 0
    call.assert_called_with("remove", id="abc")
    text = capsys.readouterr().out
    assert "office\\n\\x1b" in text and "\x1b" not in text and "x" * 81 not in text


def test_status_snapshot_rejects_nonregular_linked_or_oversize_files(tmp_path):
    import os

    from squirrelops_home_sensor.secure_io import read_status_file

    status = tmp_path / "status.json"
    status.write_text('{"port":8443}')
    assert read_status_file(status) == ({"port": 8443}, status.stat().st_mtime)
    link = tmp_path / "other"
    link.symlink_to(status)
    with pytest.raises(OSError):
        read_status_file(link)
    hard = tmp_path / "hard"
    hard.hardlink_to(status)
    with pytest.raises(ValueError):
        read_status_file(status)
    hard.unlink()
    status.write_bytes(b" " * 65536 + b"{}")
    with pytest.raises(ValueError):
        read_status_file(status)
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError):
        read_status_file(fifo)


def test_purge_without_systemd_keeps_data_and_remove_reports_reload_failure(tmp_path):
    import shutil
    import subprocess

    root = Path(__file__).resolve().parents[2]
    script = (root / "packaging/linux/postrm").read_text()
    script = script.replace("/run/squirrelops-package", "./intent")
    script = script.replace("/etc/squirrelops", "./config")
    script = script.replace("/run/systemd/system", "./running")
    for tool in ("rm", "rmdir"):
        (tmp_path / tool).symlink_to(shutil.which(tool))
    config = tmp_path / "config"
    config.mkdir()
    pin = config / "lan.conf"
    pin.touch()
    (tmp_path / "running").mkdir()

    def run(action):
        return subprocess.run(
            ["/bin/sh", "-s", action],
            input=script,
            text=True,
            cwd=tmp_path,
            env={"PATH": str(tmp_path)},
            capture_output=True,
        )

    assert run("purge").returncode == 0
    assert not pin.exists()
    assert run("remove").returncode != 0
    ctl = tmp_path / "systemctl"
    ctl.write_text("#!/bin/sh\nexit 1\n")
    ctl.chmod(0o700)
    assert run("purge").returncode != 0
    (tmp_path / "running").rmdir()
    assert run("purge").returncode == 0


@pytest.mark.parametrize("still_absent", [True, False])
async def test_failed_alias_retry_preserves_only_required_isolation(server, monkeypatch, still_absent):
    other = "192.168.73.82"
    addresses = [ALIAS, other]
    endpoints = [{"ip": ip, "direct_ports": []} for ip in addresses]
    rules = [
        {"from_ip": ip, "from_port": 443, "to_ip": ip, "to_port": 10443} for ip in addresses
    ]
    monkeypatch.setattr(
        "squirrelops_home_sensor.privileged.linux_host.sensor_listeners",
        lambda uid: {(ip, 10443) for ip in addresses},
    )
    server._owned_aliases.update(addresses)
    assert await server.dispatch(
        "setup_port_forwards", {"rules": rules, "protected_endpoints": endpoints}
    ) == {"success": True}

    monkeypatch.setattr(sidecar, "alias_present", lambda *_: False)
    absent = Mock(side_effect=[True, still_absent])
    monkeypatch.setattr(sidecar, "address_absent", absent)
    server.operations.add_ip_alias.return_value = False
    assert await server.dispatch("add_ip_alias", {"ip": ALIAS}) == {"success": False}
    # A failed add with an ambiguous result must keep the original isolation.
    start = int(still_absent)
    state = json.loads(server.state_path.read_bytes())
    assert state == server._state_payload()
    assert state["owned_aliases"] == addresses[start:]
    assert state["mimic_rules"] == rules[start:]
    assert state["protected_endpoints"] == endpoints[start:]

    server.operations.owned_snapshot.return_value = ("drift",)
    await server.reconcile()
    applied = server.operations.setup_port_forwards.await_args
    assert applied.args[0] == rules[start:]
    assert applied.kwargs["protected_endpoints"] == endpoints[start:]
    assert server._firewall_ok and server._drift_count == 1
    monkeypatch.setattr(sidecar, "address_absent", lambda ip: True)
    server.operations.add_ip_alias.return_value = True
    assert await server.dispatch("add_ip_alias", {"ip": ALIAS}) == {"success": True}
    assert await server.dispatch("remove_ip_alias", {"ip": other}) == {"success": True}
    assert json.loads(server.state_path.read_bytes())["owned_aliases"] == [ALIAS]


@pytest.mark.parametrize("method", ["setup_port_forwards", "clear_port_forwards"])
@pytest.mark.parametrize("failure", ["snapshot", "journal"])
async def test_forward_commit_failure_has_unknown_outcome(server, monkeypatch, method, failure):
    monkeypatch.setattr(server, "_peer_uid", lambda _: server.allowed_uid)
    server._owned_aliases.add(ALIAS)
    client = sidecar.LinuxNetworkHelperClient(str(server.socket_path), rpc_timeout=2)
    client.native = True
    listener = await asyncio.start_unix_server(server._handle, path=server.socket_path)
    async with listener:
        async def apply():
            if method == "clear_port_forwards":
                return await client.clear_port_forwards()
            return await client.setup_port_forwards(
                [], protected_endpoints=[{"ip": ALIAS, "direct_ports": []}]
            )

        # Even clear must keep the owned alias isolated.
        with patch.object(
            server.operations if failure == "snapshot" else server,
            "owned_snapshot" if failure == "snapshot" else "_persist_state",
            side_effect=OSError("unavailable"),
        ):
            with pytest.raises(HelperOutcomeUnknownError, match="outcome unknown"):
                await apply()
        server.operations.setup_port_forwards.assert_awaited_once()
        assert await apply()
        assert json.loads(server.state_path.read_bytes()) == server._state_payload()


def test_status_snapshot_survives_replacement_after_open(tmp_path, monkeypatch):
    import os

    from squirrelops_home_sensor.secure_io import read_status_file

    status, new = tmp_path / "status.json", tmp_path / "next"
    status.write_text('{"port":8443}')
    original_time = status.stat().st_mtime
    new.write_text('{"port":9443}')
    os.utime(new, (original_time + 10, original_time + 10))
    fstat = os.fstat

    def replace_then_stat(fd):
        new.replace(status)
        return fstat(fd)

    with monkeypatch.context() as m:
        m.setattr(os, "fstat", replace_then_stat)
        assert read_status_file(status) == ({"port": 8443}, original_time)
    assert read_status_file(status) == ({"port": 9443}, status.stat().st_mtime)


@pytest.mark.parametrize("last_alias", [False, True])
@pytest.mark.parametrize("interrupted", [False, True])
async def test_failed_alias_withdrawal_retries_despite_unchanged_snapshot(
    server, monkeypatch, last_alias, interrupted
):
    addresses = [ALIAS] if last_alias else [ALIAS, "192.168.73.82"]
    endpoints = [{"ip": ip, "direct_ports": []} for ip in addresses]
    rules = [
        {"from_ip": ip, "from_port": 443, "to_ip": ip, "to_port": 10443} for ip in addresses
    ]
    monkeypatch.setattr(
        "squirrelops_home_sensor.privileged.linux_host.sensor_listeners",
        lambda uid: {(ip, 10443) for ip in addresses},
    )
    monkeypatch.setattr(sidecar, "address_absent", lambda ip: True)
    server._owned_aliases.update(addresses)
    assert await server.dispatch(
        "setup_port_forwards", {"rules": rules, "protected_endpoints": endpoints}
    ) == {"success": True}
    sync = (
        server.operations.clear_port_forwards if last_alias
        else server.operations.setup_port_forwards
    )
    sync.reset_mock()
    sync.side_effect = [OSError("interrupted") if interrupted else False, False, True]
    if interrupted:
        with pytest.raises(OSError, match="interrupted"):
            await server.dispatch("remove_ip_alias", {"ip": ALIAS})
    else:
        assert await server.dispatch("remove_ip_alias", {"ip": ALIAS}) == {"success": True}
    assert not server._firewall_ok
    assert server._owned_aliases == set(addresses[1:])
    # A refused update leaves the kernel matching its old, now obsolete snapshot.
    with pytest.raises(RuntimeError, match="restore owned firewall rules"):
        await server.reconcile()
    assert not server._firewall_ok
    await server.reconcile()
    assert server._firewall_ok
    assert sync.await_count == 3
    if not last_alias:
        assert sync.await_args.args[0] == rules[1:]
        assert sync.await_args.kwargs["protected_endpoints"] == endpoints[1:]
    assert json.loads(server.state_path.read_bytes()) == server._state_payload()
    await server.reconcile()
    assert sync.await_count == 3


@pytest.mark.parametrize("survivor", [False, True])
async def test_withdrawal_retries_journal_without_reapplying_rules(server, monkeypatch, survivor):
    monkeypatch.setattr(sidecar, "address_absent", lambda ip: True)
    server._owned_aliases.add(ALIAS)
    if survivor:
        server._owned_aliases.add("192.168.73.82")
    server._persist_state()
    before = server.state_path.read_bytes()
    with patch.object(sidecar.os, "replace", side_effect=OSError("journal unavailable")):
        with pytest.raises(OSError, match="journal unavailable"):
            await server.dispatch("remove_ip_alias", {"ip": ALIAS})
        assert not server._firewall_ok
        assert server.state_path.read_bytes() == before
        with pytest.raises(OSError, match="journal unavailable"):
            await server.reconcile()
        assert not server._firewall_ok
    await server.reconcile()
    assert server._firewall_ok
    assert json.loads(server.state_path.read_bytes()) == server._state_payload()
    assert ALIAS not in server._owned_aliases
    assert server._owned_aliases == ({"192.168.73.82"} if survivor else set())
    with patch.object(server, "_persist_state") as persist:
        await server.reconcile()
        persist.assert_not_called()
    assert server.operations.clear_port_forwards.await_count == int(not survivor)
    assert server.operations.setup_port_forwards.await_count == int(survivor)


@pytest.mark.parametrize("refused", [False, True])
async def test_native_restart_reconciles_empty_journal_before_serving(server, refused):
    server._persist_state()
    server.operations.clear_port_forwards.return_value = not refused
    with patch.object(Path, "lstat", return_value=Mock(st_mode=0o100600, st_uid=0)):
        try:
            if refused:
                with pytest.raises(RuntimeError, match="restore persisted"):
                    await server.start()
                assert not server.socket_path.exists()
            else:
                await server.start()
                assert server.socket_path.is_socket()
                assert server._firewall_ok
                await server.reconcile()
            server.operations.clear_port_forwards.assert_awaited_once()
            server.operations.setup_port_forwards.assert_not_awaited()
        finally:
            await server.stop()


async def test_withdrawal_snapshot_failure_retries_with_survivor(server, monkeypatch):
    monkeypatch.setattr(sidecar, "address_absent", lambda ip: True)
    server._owned_aliases.update({ALIAS, "192.168.73.82"})
    server.operations.owned_snapshot.side_effect = [OSError("snapshot failed"), ("owned",), ("owned",)]
    with pytest.raises(OSError, match="snapshot failed"):
        await server.dispatch("remove_ip_alias", {"ip": ALIAS})
    assert not server._firewall_ok
    await server.reconcile()
    assert server._firewall_ok
    await server.reconcile()
    assert server.operations.setup_port_forwards.await_count == 2
    assert json.loads(server.state_path.read_bytes())["owned_aliases"] == ["192.168.73.82"]


async def test_failed_add_retries_refused_withdrawal(server, monkeypatch):
    monkeypatch.setattr(sidecar, "address_absent", lambda ip: True)
    server.operations.add_ip_alias.return_value = False
    server.operations.clear_port_forwards.side_effect = [False, True]
    assert await server.dispatch("add_ip_alias", {"ip": ALIAS}) == {"success": False}
    assert not server._firewall_ok
    await server.reconcile()
    assert server._firewall_ok
    assert server.operations.clear_port_forwards.await_count == 2
    assert json.loads(server.state_path.read_bytes())["owned_aliases"] == []


async def test_full_update_after_refused_withdrawal_preserves_pending_until_success(
    server, monkeypatch
):
    monkeypatch.setattr(sidecar, "address_absent", lambda ip: True)
    server._owned_aliases.add(ALIAS)
    server.operations.clear_port_forwards.side_effect = [False, False, True]
    assert await server.dispatch("remove_ip_alias", {"ip": ALIAS}) == {"success": True}
    params = {"rules": [], "protected_endpoints": []}
    assert await server.dispatch("setup_port_forwards", params) == {"success": False}
    assert server._withdrawal_pending and not server._firewall_ok
    assert await server.dispatch("setup_port_forwards", params) == {"success": True}
    assert not server._withdrawal_pending and server._firewall_ok
    await server.reconcile()
    assert server.operations.clear_port_forwards.await_count == 3


async def _monitor_once(server):
    with patch.object(sidecar.asyncio, "sleep", side_effect=[None, asyncio.CancelledError]):
        with pytest.raises(asyncio.CancelledError):
            await server._monitor_firewall()


@pytest.mark.parametrize("last_alias", [False, True])
async def test_monitor_recovers_when_mdns_finishes_pending_journal(server, monkeypatch, last_alias):
    monkeypatch.setattr(sidecar, "address_absent", lambda ip: True)
    monkeypatch.setattr(server, "_publish_mdns", AsyncMock())
    registration = dict(
        registration_id="sensor", service_type="_squirrelops._tcp.local.",
        hostname="office", instance_name="Office", port=8443, properties={},
    )
    if last_alias:
        server._owned_aliases.add(ALIAS)
        await server.dispatch("register_mdns", registration)
    with patch.object(sidecar.os, "replace", side_effect=OSError("journal unavailable")) as replace:
        with pytest.raises(OSError, match="journal unavailable"):
            if last_alias:
                await server.dispatch("remove_ip_alias", {"ip": ALIAS})
            else:
                await server.dispatch("register_mdns", registration)
        await _monitor_once(server)
        assert replace.call_count == 2
        assert not server._firewall_ok
    await server.dispatch("unregister_mdns", {"registration_prefix": "sensor"})
    await server.reconcile()
    assert server._firewall_ok
    assert json.loads(server.state_path.read_bytes()) == server._state_payload()
    assert not server._owned_aliases and not server._mdns_registrations
    assert server.operations.clear_port_forwards.await_count == int(last_alias)
    server.operations.setup_port_forwards.assert_not_awaited()


@pytest.mark.parametrize("journal_pending", [False, True])
async def test_monitor_retries_refused_empty_clear_before_reporting_healthy(server, journal_pending):
    server._persist_state()
    if journal_pending:
        with patch.object(sidecar.os, "replace", side_effect=OSError):
            with pytest.raises(OSError):
                server._persist_state()
    clear = server.operations.clear_port_forwards
    clear.side_effect = [False, False, True]
    assert await server.dispatch("clear_port_forwards", {}) == {"success": False}
    await _monitor_once(server)
    assert not server._firewall_ok
    assert clear.await_count == 2
    await _monitor_once(server)
    assert server._firewall_ok
    assert json.loads(server.state_path.read_bytes()) == server._state_payload()
    await _monitor_once(server)
    assert clear.await_count == 3


async def test_monitor_snapshot_error_stays_unhealthy_until_verified(server):
    server._owned_aliases.add(ALIAS)
    assert await server._sync_forwards()
    server.operations.owned_snapshot.side_effect = [OSError("snapshot failed"), ("owned",)]
    await _monitor_once(server)
    server._persist_state()
    assert not server._firewall_ok
    await _monitor_once(server)
    assert server._firewall_ok
    server.operations.setup_port_forwards.assert_awaited_once()


@pytest.mark.parametrize("native", [False, True])
async def test_start_without_owned_rules_skips_clear_for_compose_or_fresh_install(server, native):
    server.native = native
    if not native:
        server._persist_state()
    try:
        if native:
            await server.start()
        else:
            with patch.object(Path, "lstat", return_value=Mock(st_mode=0o100600, st_uid=0)):
                await server.start()
        assert server.socket_path.is_socket()
        assert json.loads(server.state_path.read_bytes()) == server._state_payload()
        server.operations.clear_port_forwards.assert_not_awaited()
        server.operations.setup_port_forwards.assert_not_awaited()
    finally:
        await server.stop()


async def test_restart_retries_refused_empty_clear_before_opening_socket(server):
    server._persist_state()
    server.operations.clear_port_forwards.side_effect = [False, True]
    try:
        with patch.object(Path, "lstat", return_value=Mock(st_mode=0o100600, st_uid=0)):
            with pytest.raises(RuntimeError, match="restore persisted"):
                await server.start()
            assert not server.socket_path.exists()
            await server.start()
        assert server.socket_path.is_socket()
        assert server._firewall_ok
        assert server.operations.clear_port_forwards.await_count == 2
    finally:
        await server.stop()
