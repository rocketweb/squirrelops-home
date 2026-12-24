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
    await db.execute("UPDATE devices SET mac_address='00:00:5e:00:53:08' WHERE id=1")
    now = datetime.now(UTC)
    await db.execute(
        """INSERT INTO host_observations
       (device_id,observed_at,policy_ip,policy_checked,closed_tcp,closed_udp,answers_echo,reply_ip,reply_mac,udp_checked,echo_checked)
       SELECT id,?,ip_address,?,'reset','unreachable',0,ip_address,mac_address,?,? FROM devices WHERE id=1""",
        (now.isoformat(),) * 4,
    )
    assert await policy_for(db, key) == HostPolicy("reset", "unreachable", False)
    await db.execute(
        "UPDATE host_observations SET policy_checked=?,udp_checked=?,echo_checked=?",
        ((now - timedelta(days=3)).isoformat(),) * 3,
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


async def test_reply_evidence_is_bound_to_source_and_expires_separately(mimic_setup, db):
    from squirrelops_home_sensor.network.host_policy import record_replies

    lab = mimic_setup
    assert await lab.orchestrator.evaluate_and_deploy() == 1
    (key,) = lab.orchestrator._active_mimics
    source = lab.engine.get_profiles_for_device.return_value[0].ip_address
    mac = "00:00:5e:00:53:08"
    await db.execute("UPDATE devices SET mac_address=? WHERE id=1", (mac,))
    udp = {"ip": source, "mac": mac, "kind": "udp"}
    echo = udp | {"kind": "echo"}
    await record_replies(db, [udp], {source: "00:00:5e:00:53:09"})
    assert await policy_for(db, key) == HostPolicy()
    from squirrelops_home_sensor.security.network_identity import (
        NetworkIdentityMonitor,
        SidecarHostObserver,
    )

    ops = AsyncMock()
    ops.observe_network_identity.return_value = {"host_replies": [udp, echo]}
    monitor = NetworkIdentityMonitor(db, None, SidecarHostObserver(ops))
    await monitor.observe_cycle(inventory=[(source, mac.upper())], conflicts=[], arp_trusted=True)
    assert await policy_for(db, key) == HostPolicy(udp="unreachable")
    assert tuple(
        (await db.execute_fetchall("SELECT closed_udp,answers_echo FROM host_observations"))[0]
    ) == ("unreachable", 1)
    await db.execute("UPDATE host_observations SET udp_checked='2001-01-01'")
    await record_replies(db, [echo], {source: mac})
    assert await policy_for(db, key) == HostPolicy()
    await record_replies(db, [udp], {source: mac})
    await db.execute("UPDATE devices SET mac_address='00:00:5e:00:53:09'")
    assert await policy_for(db, key) == HostPolicy()


def test_only_local_icmp_answers_and_no_payload():
    import ipaddress

    from scapy.all import ICMP, IP, UDP, Ether

    from squirrelops_home_sensor.privileged.network_identity_probe import PassiveIdentityListener

    now = [0]
    listener = PassiveIdentityListener(clock=lambda: now[0])
    addr = "192.0.2.50"
    peer = "192.0.2.11"
    mac = "00:00:5e:00:53:08"
    net = ipaddress.ip_network("192.0.2.0/24")
    listener.local_ipv4 = addr
    reply = Ether(src=mac, dst="00:00:5e:00:53:02") / IP(src=peer, dst=addr)
    echo = reply / ICMP(type=0) / b"ignored"
    failure = reply / ICMP(type=3, code=3)
    for packet in [
        Ether(src=mac, dst="00:00:5e:00:53:02") / IP(src=peer, dst="192.0.2.51") / ICMP(type=0),
        failure / IP(src=addr, dst="192.0.2.52") / UDP(),
        failure / IP(src=peer, dst=addr) / UDP(),
        reply / ICMP(type=8),
    ]:
        listener.record(packet)
    assert listener.take_answers(net) == []
    listener.record(echo)
    listener.record(echo)
    listener.record(failure / IP(src=addr, dst=peer) / UDP() / b"ignored")
    assert listener.take_answers(net) == [dict(ip=peer, mac=mac, kind=k) for k in ("echo", "udp")]
    assert listener.take_answers(net) == []
    listener.record(echo)
    now[0] = 601
    assert listener.take_answers(net) == []


async def test_primary_removal_keeps_address_and_rekeys_existing_sibling(mimic_setup, db):
    from dataclasses import replace

    from squirrelops_home_sensor.network.port_forward import PortForwardManager
    from squirrelops_home_sensor.scouts.templates import MimicTemplateGenerator

    lab = mimic_setup
    orch = lab.orchestrator
    ops = AsyncMock()
    ops.setup_port_forwards.return_value = True
    orch._port_fwd = PortForwardManager(ops)
    orch._template_gen = MimicTemplateGenerator()
    base = lab.engine.get_profiles_for_device.return_value[0]
    other = replace(base, port=8000)
    lab.engine.get_mimic_candidates.return_value = [base, other]
    assert await orch.evaluate_and_deploy() == 1
    enable(lab)
    (owner,) = orch._active_mimics
    before = orch._active_mimics[owner]
    rows = await db.execute_fetchall("SELECT id,port FROM decoys WHERE id<>?", (owner,))
    new, port = rows[0]
    from squirrelops_home_sensor.decoys.deep.campaign_store import NarrativeStore
    from squirrelops_home_sensor.decoys.deep.narrative import InteractionEvidence

    store = NarrativeStore(db, exclude_from_grading=lambda _, port: port == 1234)
    evidence = InteractionEvidence(method="GET", path="/")

    async def visit(decoy_id, peer_port):
        return await store.observe_mimic(
            decoy_id=decoy_id, source_ip="192.0.2.246", source_port=peer_port, evidence=evidence
        )

    await visit(owner, 4321)
    survivor = replace(base, port=port, scouted_at="2026-01-02T00:00:00Z")
    lab.engine.get_profiles_for_device.return_value = [survivor]
    await orch.evaluate_and_deploy()
    assert orch._active_mimics[owner] is before
    survivor.scouted_at = "2026-01-03T00:00:00Z"
    await orch.evaluate_and_deploy()
    assert set(orch._active_mimics) == {new}
    assert await store.get(owner, "192.0.2.246") is None
    await visit(new, 1234)
    assert (await visit(new, 4322)).observation_count == 2
    assert orch._active_mimics[new].bind_address == before.bind_address
    assert set(orch._active_mimics[new].port_remaps) == {port}
    assert not before.started
    assert {t["decoy_id"] for t in await orch.self_test_targets()} == {new}
    lab.ip_manager.remove_alias.assert_not_called()
    lab.ip_manager.add_alias.assert_awaited_once()
    assert set(orch._port_fwd._rules) == {new}
    assert set(orch._port_fwd._protected_endpoints) == {new}
    assert [r["from_port"] for r in ops.setup_port_forwards.call_args.kwargs["rules"]] == [port]
    retired = await db.execute_fetchall("SELECT id FROM decoys WHERE retired_at IS NOT NULL")
    assert [r[0] for r in retired] == [owner]


async def test_duplicate_inventory_and_overlapping_passes_cannot_approve_one_reply(
    mimic_setup, db, monkeypatch
):
    import asyncio

    engine = ScoutEngine(db)
    profile = mimic_setup.engine.get_mimic_candidates.return_value[0]
    target = cap.Target(1, profile.ip_address, profile.port)
    engine.pending_targets = frozenset([target])
    attempts = []

    async def http(p, *args, **kwargs):
        if p._samples is not None:
            attempts.append(p.port)
            p._samples[cap.ROOT] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        await asyncio.sleep(0)

    monkeypatch.setattr(engine, "_probe_http", http)
    ports = {(1, target.ip): [target.port, target.port]}
    await asyncio.gather(engine.scout_all(ports), engine.scout_all(ports))
    assert attempts == [target.port]
    assert not await cap.approved(db, 1, target.ip)


async def announce(db, ip, port, *kinds, stale=False):
    import json

    records = [{"kind": kind, "port": port, "properties": {}} for kind in kinds]
    await db.execute(
        """INSERT INTO host_observations(device_id,observed_at,mdns_records_json)
        VALUES(1,datetime('now',?),?) ON CONFLICT(device_id) DO UPDATE SET
        mdns_records_json=excluded.mdns_records_json, observed_at=excluded.observed_at""",
        ("-3 days" if stale else "-1 minute", json.dumps({"ip": ip, "records": records})),
    )


async def test_broker_requires_qualified_host_and_current_announcement(mimic_setup, db):
    lab = mimic_setup
    orch = enable(lab)
    ip = lab.engine.get_profiles_for_device.return_value[0].ip_address
    assert not await orch._broker_observed(1, ip)
    for wrong, kinds, stale in [
        ("192.0.2.172", ["_mqtt._tcp"], False),
        (ip, ["_mqtt._tcp", "_http._tcp"], False),
        (ip, ["_mqtt._tcp"], True),
    ]:
        await announce(db, wrong, 1883, *kinds, stale=stale)
        assert not await orch._broker_observed(1, ip)
    await announce(db, ip, 1883, "_mqtt._tcp")
    assert await orch._broker_observed(1, ip)
    assert await orch.evaluate_and_deploy() == 0
    lab.ip_manager.allocate_verified.assert_not_called()
    target = cap.Target(1, ip, 8080)
    for _ in range(2):
        await cap.observe(db, target, cap.ROOT, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntest")
    assert await orch.evaluate_and_deploy() == 1
    (owner,) = orch._active_mimics
    assert set(orch._active_mimics[owner].port_remaps) == {8080, 1883}
    await orch.stop_all()
    await announce(db, ip, 1883, "_mqtt._tcp", stale=True)
    assert await orch.resume_active() == 1
    assert set(orch._active_mimics[owner].port_remaps) == {8080}
    assert {t["advertised_port"] for t in await orch.self_test_targets()} == {8080}


@pytest.mark.parametrize(
    "kind,stale,https",
    [("_https._tcp", False, True), ("_http._tcp", False, False), ("_http._tcp", True, None)],
)
async def test_announced_web_service_reuses_one_inventory_connection(
    mimic_setup, db, monkeypatch, kind, stale, https
):
    engine = ScoutEngine(db)
    ip = mimic_setup.engine.get_profiles_for_device.return_value[0].ip_address
    engine.pending_targets = frozenset([cap.Target(1, ip, 631)])
    await announce(db, ip, 631, kind, stale=stale)
    http, tls, banner = AsyncMock(), AsyncMock(), AsyncMock()
    monkeypatch.setattr(engine, "_probe_http", http)
    monkeypatch.setattr(engine, "_probe_tls", tls)
    monkeypatch.setattr(engine, "_probe_protocol", banner)
    await engine.scout_all({(1, ip): [631]})
    tls.assert_not_called()
    if https is None:
        http.assert_not_called()
    else:
        http.assert_awaited_once()
        assert http.await_args.kwargs["use_tls"] is https
        banner.assert_not_called()


async def test_silent_refresh_keeps_last_success_only_on_same_address(mimic_setup, db):
    from dataclasses import replace

    engine = ScoutEngine(db, deployment_secret=b"x" * 32)
    base = replace(mimic_setup.engine.get_profiles_for_device.return_value[0], port=631)
    await engine._persist_profile(base)
    silent = replace(base, http_status=None, http_headers=None, scouted_at="2026-01-02T00:00:00Z")
    await engine._persist_profile(silent)
    (current,) = await engine.get_profiles_for_device(1)
    assert current.http_status == base.http_status and current.scouted_at == base.scouted_at
    await engine._persist_profile(replace(silent, ip_address="192.0.2.164"))
    (current,) = await engine.get_profiles_for_device(1)
    assert current.http_status is None


async def test_current_service_records_follow_live_ports_and_expire(mimic_setup, db):
    import json

    lab = mimic_setup
    orch = lab.orchestrator
    assert await orch.evaluate_and_deploy() == 1
    enable(lab)
    (owner,) = orch._active_mimics
    ip = lab.engine.get_profiles_for_device.return_value[0].ip_address

    async def current():
        return await orch._registrations_for(
            decoy_id=owner,
            virtual_ip="192.0.2.47",
            port_configs=[{"port": 8080}],
            configured_type=None,
            hostname="fixture",
        )

    await announce(db, ip, 8080, "_http._tcp", "_hap._tcp")
    assert {r[3] for r in await current()} == {"_http._tcp", "_hap._tcp"}
    records = [
        {"kind": "_http._tcp", "port": 8080, "properties": {"path": path}} for path in ["/a", "/b"]
    ]
    records.extend(
        [
            {"kind": "_hap._tcp", "port": 8080, "properties": {}},
            {"kind": "_other._tcp", "port": 8081, "properties": {}},
        ]
    )
    await db.execute(
        "UPDATE host_observations SET mdns_records_json=? WHERE device_id=1",
        (json.dumps({"ip": ip, "records": records}),),
    )
    assert [r[3] for r in await current()] == ["_hap._tcp"]
    await announce(db, ip, 8080, "_http._tcp", stale=True)
    assert not await current()
    await announce(db, "192.0.2.172", 8080, "_http._tcp")
    assert not await current()


async def test_local_metadata_is_scoped_to_connection_and_excludes_self_test(mimic_setup, db):
    from squirrelops_home_sensor.decoys.session import Session

    orch = mimic_setup.orchestrator
    assert await orch.evaluate_and_deploy() == 1
    (owner,) = orch._active_mimics
    session = Session()
    session.identification(b"SSH-2.0-OpenSSH_9.8p1 private\r\n")
    assert "private" not in repr(session)
    session.finish()
    stamp = "2026-01-01T00:00:00Z"
    for internal in (False, True):
        row = await db.execute(
            """INSERT INTO decoy_connections
        (decoy_id,source_ip,port,timestamp,self_test) VALUES (?,'192.0.2.45',8080,?,?)""",
            (owner, stamp, internal),
        )
        await session.save(db, row.lastrowid, stamp)
    rows = await db.execute_fetchall(
        "SELECT ssh_client_ident,tool_guess FROM decoy_connections WHERE self_test=0"
    )
    assert [tuple(r) for r in rows] == [("SSH-2.0-OpenSSH_9.8p1", "OpenSSH")]
    assert not await db.execute_fetchall(
        "SELECT 1 FROM decoy_connections WHERE self_test=1 AND tool_guess IS NOT NULL"
    )


async def test_cancelled_pass_cannot_be_repeated_after_engine_restart(mimic_setup, db, monkeypatch):
    import asyncio

    profile = mimic_setup.engine.get_mimic_candidates.return_value[0]
    target = cap.Target(1, profile.ip_address, profile.port)
    ports = {(1, target.ip): [target.port]}
    started = asyncio.Event()
    calls = []

    async def suspended(self, *args, **kwargs):
        calls.append(kwargs.get("capture", False))
        started.set()
        if len(calls) == 1:
            await asyncio.Event().wait()
        return None

    monkeypatch.setattr(ScoutEngine, "_scout_port", suspended)
    engine = ScoutEngine(db)
    engine.pending_targets = frozenset({target})
    task = asyncio.create_task(engine.scout_all(ports))
    await asyncio.wait_for(started.wait(), timeout=2)
    assert not await cap.due_targets(db, pending=engine.pending_targets)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    replacement = ScoutEngine(db)
    replacement.pending_targets = engine.pending_targets
    await replacement.scout_all(ports)
    assert calls == [True, False]
    assert not await cap.samples_for(db, target)
