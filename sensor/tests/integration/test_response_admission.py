"""Native publication checks using synthetic observations and local sockets."""

from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest

from squirrelops_home_sensor.network.host_policy import HostPolicy, policy_for
from squirrelops_home_sensor.privileged.helper import LinuxPrivilegedOps
from squirrelops_home_sensor.privileged.linux_sidecar import LinuxNetworkHelperServer
from squirrelops_home_sensor.scouts import captures as cap
from squirrelops_home_sensor.scouts.engine import ScoutEngine
from squirrelops_home_sensor.scouts.orchestrator import MimicDeploymentError
from tests.integration.test_mimic_orchestrator import mimic_setup as mimic_setup


def enable(lab):
    lab.orchestrator._native_host = True
    lab.orchestrator._deployment_secret = b"x" * 32
    lab.port_forward.policy_changed = lambda *_: False
    lab.port_forward.republish = AsyncMock(return_value=True)
    return lab.orchestrator


async def test_pending_needs_independent_samples_before_claiming_an_address(mimic_setup, db):
    lab = mimic_setup
    orch = enable(lab)
    assert await orch.evaluate_and_deploy() == 0
    lab.ip_manager.allocate_verified.assert_not_called()
    pending = lab.engine.pending_targets
    (target,) = pending
    assert await cap.due_targets(db, pending=pending) == pending
    raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest"
    await cap.observe(db, target, cap.ROOT, raw)
    assert not await cap.due_targets(db, pending=pending)
    assert await orch.evaluate_and_deploy() == 0
    await cap.observe(db, target, cap.ROOT, raw)
    assert await orch.evaluate_and_deploy() == 1
    lab.port_forward.republish.assert_awaited_once()
    lab.ip_manager.add_alias.assert_awaited_once()
    assert (await db.execute_fetchall("SELECT depth FROM decoys"))[0][0] == 2


async def test_existing_host_filters_unsupported_services_and_connection_only_groups(
    mimic_setup, db
):
    lab = mimic_setup
    orch = lab.orchestrator
    assert await orch.evaluate_and_deploy() == 1
    enable(lab)
    (key,) = orch._active_mimics
    configs = [dict(port=8080, routes=[{"path": "/"}]), dict(port=445), dict(port=5900)]
    await orch._verified_resources(key, "example", configs, None, "")
    assert [c["port"] for c in configs] == [8080, 445]
    configs = [dict(port=445), dict(port=5900)]
    await orch._verified_resources(key, "example", configs, None, "")
    assert configs == []


async def test_switch_failure_preserves_old_listener(mimic_setup):
    lab = mimic_setup
    orch = lab.orchestrator
    assert await orch.evaluate_and_deploy() == 1
    (key,) = orch._active_mimics
    old = orch._active_mimics[key]
    new = AsyncMock()
    new.port_remaps = {80: 32123}
    lab.port_forward.add_forwards.return_value = False
    with pytest.raises(MimicDeploymentError):
        await orch._replace_live(key, old, new, HostPolicy())
    new.stop.assert_awaited_once()
    assert orch._active_mimics[key] is old and old.started
    lab.ip_manager.remove_alias.assert_not_called()


async def test_policy_follows_current_source_only(mimic_setup, db):
    orch = mimic_setup.orchestrator
    assert await orch.evaluate_and_deploy() == 1
    (key,) = orch._active_mimics
    assert await policy_for(db, key) == HostPolicy()
    now = datetime.now(UTC)
    await db.execute(
        """INSERT INTO host_observations
       (device_id,observed_at,policy_ip,policy_checked,closed_tcp,closed_udp,answers_echo)
       SELECT id,?,ip_address,?,'reset','unreachable',0 FROM devices WHERE id=1""",
        (now.isoformat(), now.isoformat()),
    )
    assert await policy_for(db, key) == HostPolicy("reset", "unreachable", False)
    await db.execute(
        "UPDATE host_observations SET policy_checked=?", ((now - timedelta(days=3)).isoformat(),)
    )
    assert await policy_for(db, key) == HostPolicy()
    await db.execute(
        "UPDATE host_observations SET policy_checked=?, policy_ip='192.0.2.55'", (now.isoformat(),)
    )
    assert await policy_for(db, key) == HostPolicy()


async def test_policy_cannot_open_alias_or_replace_quarantine(tmp_path):
    server = LinuxNetworkHelperServer(
        native=True,
        socket_path=str(tmp_path / "helper"),
        interface="eth0",
        allowed_subnet="192.0.2.0/24",
        operations=AsyncMock(spec=LinuxPrivilegedOps),
    )
    alias = "192.0.2.44"
    endpoint = dict(ip=alias, direct_ports=[], **HostPolicy("reset", "unreachable", False).fields())
    params = dict(rules=[], protected_endpoints=[endpoint])
    with pytest.raises(ValueError, match="owned"):
        await server._setup_port_forwards(params)
    server._owned_aliases.add(alias)
    endpoint["direct_ports"] = [80]
    with pytest.raises(ValueError, match="isolation"):
        await server._setup_port_forwards(params)
    endpoint["direct_ports"] = []
    rule = dict(from_ip=alias, from_port=80, to_ip=alias, to_port=32123)
    _, lines = LinuxPrivilegedOps._build_mimic_rules([rule], [endpoint])
    assert "DNAT" in lines[0] and "ACCEPT" in lines[0]
    assert "tcp-reset" in lines[1] and "icmp-port-unreachable" in lines[2]
    assert len(lines) == 4 and lines[-1].endswith("DROP")
    for extra in [dict(tcp="ACCEPT"), dict(echo=1), dict(udp=None), dict(extra=True)]:
        with pytest.raises(ValueError):
            HostPolicy.parse(endpoint["policy"] | extra)


async def test_nonstandard_http_selection_reuses_inventory_task(mimic_setup, db, monkeypatch):
    engine = ScoutEngine(db)
    profile = mimic_setup.engine.get_mimic_candidates.return_value[0]
    target = cap.Target(1, profile.ip_address, 49152)
    engine.pending_targets = frozenset([target])
    await db.execute("""INSERT INTO device_open_ports(device_id,port,protocol,first_seen,last_seen,banner)
        VALUES (1,49152,'tcp','a','a','HTTP/1.1 401 Unauthorized')""")
    http = AsyncMock()
    banner = AsyncMock()
    monkeypatch.setattr(engine, "_probe_http", http)
    monkeypatch.setattr(engine, "_probe_protocol", banner)
    await engine.scout_all({(1, target.ip): [target.port]})
    http.assert_awaited_once()
    banner.assert_not_called()


async def test_changed_services_switch_without_alias_churn_and_survive_restart(mimic_setup, db):
    from dataclasses import replace

    lab = mimic_setup
    orch = lab.orchestrator
    assert await orch.evaluate_and_deploy() == 1
    enable(lab)
    (owner,) = orch._active_mimics
    initial = orch._active_mimics[owner]
    base = lab.engine.get_profiles_for_device.return_value[0]
    profiles = [base] + [
        replace(base, port=p, http_status=None, http_headers=None) for p in (445, 5900)
    ]
    lab.engine.get_profiles_for_device.return_value = profiles
    for _ in range(2):
        assert await orch.evaluate_and_deploy() == 0
        assert initial.started
    for p in profiles:
        p.scouted_at = "2026-01-02T00:00:00Z"
    await orch.evaluate_and_deploy()
    assert not initial.started
    assert set(orch._active_mimics[owner].port_remaps) == {8080, 445}
    assert {t["advertised_port"] for t in await orch.self_test_targets()} == {8080, 445}
    lab.ip_manager.add_alias.assert_awaited_once()
    lab.ip_manager.remove_alias.assert_not_called()
    assert {tuple(r) for r in await db.execute_fetchall("SELECT port,depth FROM decoys")} == {
        (445, 1),
        (5900, 0),
        (8080, 1),
    }
    assert await orch.restart_mimic(owner)
    assert set(orch._active_mimics[owner].port_remaps) == {8080, 445}
    await orch.stop_all()
    assert await orch.resume_active() == 1
    lab.port_forward.republish.assert_awaited_once()
    assert set(orch._active_mimics[owner].port_remaps) == {8080, 445}


async def test_batch_reload_excludes_conflicts_and_surfaces_failed_restore(mimic_setup):
    lab = mimic_setup
    orch = lab.orchestrator
    assert await orch.evaluate_and_deploy() == 1
    enable(lab)
    (owner,) = orch._active_mimics
    ip = orch._active_mimics[owner].bind_address
    lab.ip_manager.verify_batch_ownership.return_value = {ip: "conflict"}
    assert await orch._verify_publication({ip}) == {ip: "conflict"}
    lab.port_forward.quarantine_endpoints.assert_awaited_with({owner: ip})
    lab.port_forward.republish.assert_not_called()
    lab.ip_manager.verify_batch_ownership.return_value = {}
    lab.port_forward.republish.return_value = False
    with pytest.raises(MimicDeploymentError, match="restore verified"):
        await orch._verify_publication({ip})


async def test_profile_file_routes_only_on_approved_http(mimic_setup, db):
    from dataclasses import replace

    from squirrelops_home_sensor.scouts.templates import MimicTemplateGenerator

    lab = mimic_setup
    orch = enable(lab)
    await db.execute("UPDATE devices SET device_type='nas' WHERE id=1")
    orch._template_gen = MimicTemplateGenerator()
    base = lab.engine.get_profiles_for_device.return_value[0]
    profiles = [replace(base, port=80), base]
    lab.engine.get_profiles_for_device.return_value = profiles
    lab.engine.get_mimic_candidates.return_value = profiles
    target = cap.Target(1, base.ip_address, base.port)
    raw = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest"
    for _ in range(2):
        await cap.observe(db, target, cap.ROOT, raw)
    assert await orch.evaluate_and_deploy() == 1
    (owner,) = orch._active_mimics
    active = orch._active_mimics[owner]
    assert set(active.port_remaps) == {8080}
    assert set(active.credentials_by_port) == {8080}
    routes = {r["path"]: r for r in active.port_configs[0]["routes"]}
    assert routes["/.ssh/id_rsa"]["headers"]["Content-Type"] == "application/octet-stream"
    for cycle in (2, 3):
        for p in profiles:
            p.scouted_at = f"2026-01-0{cycle}T00:00:00Z"
        await orch.evaluate_and_deploy()
    rows = await db.execute_fetchall("""SELECT DISTINCT d.port FROM planted_credentials p
        JOIN decoys d ON p.decoy_id=d.id""")
    assert [r[0] for r in rows] == [8080]


async def test_inventory_requires_two_distinct_refusals_for_selected_source(mimic_setup, db):
    from squirrelops_home_sensor.devices.manager import DeviceManager

    devices = DeviceManager(db=db, event_bus=AsyncMock(), classifier=AsyncMock())
    await devices.load_known_devices()
    ip = mimic_setup.engine.get_profiles_for_device.return_value[0].ip_address
    await devices.enrich_device_ports(ip, [], refused_ports=[21, 22])
    assert not await db.execute_fetchall("SELECT policy_checked FROM host_observations")
    orch = mimic_setup.orchestrator
    assert await orch.evaluate_and_deploy() == 1
    (key,) = orch._active_mimics
    await devices.enrich_device_ports(ip, [], refused_ports=[21, 21, 22], inconclusive_ports=[22])
    assert await policy_for(db, key) == HostPolicy()
    await devices.enrich_device_ports(ip, [], refused_ports=[21, 22])
    assert await policy_for(db, key) == HostPolicy(tcp="reset")


async def test_every_response_failing_removes_alias_but_retains_record(
    mimic_setup, db, monkeypatch
):
    from squirrelops_home_sensor.scouts import orchestrator as module
    from squirrelops_home_sensor.scouts.fidelity import Assessment

    lab = mimic_setup
    orch = lab.orchestrator
    assert await orch.evaluate_and_deploy() == 1
    enable(lab)
    (key,) = orch._active_mimics
    initial = orch._active_mimics[key]
    monkeypatch.setattr(
        module, "check", AsyncMock(return_value=Assessment(1, None, "Comparison failed"))
    )
    assert await orch._reconcile_existing_mimic_services() == 1
    lab.ip_manager.remove_alias.assert_awaited_once()
    assert not initial.started
    assert orch.active_count == 0 and not await orch.self_test_targets()
    status = (
        await db.execute_fetchall(
            "SELECT status,depth,gate_reason,retired_at FROM decoys WHERE id=?", (key,)
        )
    )[0]
    assert tuple(status) == ("stopped", 0, "Comparison failed", None)
