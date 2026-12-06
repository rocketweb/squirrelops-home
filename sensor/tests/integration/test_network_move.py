"""Fake hosts saved on a network the sensor has since left.

The fifth release review of 2.3.0 (High 4): after the Mac moved to another
subnet, one saved, stopped mimic from the old subnet stopped the sensor from
starting, with or without its OS alias. Startup put the saved address into
the mandatory packet-filter quarantine; the helper accepts an address it does
not own only inside the current gateway subnet, so it refused the whole
quarantine, startup raised before serving the API, and the saved mimic made
every later launch fail the same way.

These tests run the production orchestrator, virtual IP manager and
port-forward manager against a stand-in for the helper that applies its
rules: an address it owns is always accepted in a quarantine, an address it
does not own only inside the current subnet, and a quarantine must name
every address it owns. The helper stays strict; the sensor no longer asks.
"""

from __future__ import annotations

import ipaddress
import logging
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock

import pytest

from squirrelops_home_sensor.network.port_forward import PortForwardManager
from squirrelops_home_sensor.network.virtual_ip import IPAllocator, VirtualIPManager
from squirrelops_home_sensor.scouts.orchestrator import MimicOrchestrator
from tests.integration.test_mimic_orchestrator import (  # noqa: F401 (fixture)
    _insert_persisted_mimic,
    mimic_setup,
)

CURRENT_SUBNET = "192.168.1.0/24"
OLD_ADDRESS = "10.0.0.200"
SAME_ADDRESS = "192.168.1.210"


class Helper:
    """The helper's alias ledger and quarantine rules, nothing else."""

    def __init__(self, subnet: str, owned: set[str] | None = None) -> None:
        self.network = ipaddress.IPv4Network(subnet)
        self.owned = set(owned or ())
        self.anchor: list[str] | None = None
        self.calls: list[tuple[str, Any]] = []

    async def add_ip_alias(
        self, ip: str, interface: str = "en0", mask: str = "255.255.255.255"
    ) -> bool:
        self.calls.append(("add", ip))
        if ipaddress.IPv4Address(ip) not in self.network:
            return False
        self.owned.add(ip)
        return True

    async def remove_ip_alias(self, ip: str, interface: str = "en0") -> bool:
        # Owned: withdrawn. Not owned and absent: already absent, success.
        self.calls.append(("remove", ip))
        self.owned.discard(ip)
        return True

    async def setup_port_forwards(
        self,
        rules: list[dict],
        interface: str = "en0",
        protected_endpoints: list[dict] | None = None,
    ) -> bool:
        ips = {endpoint["ip"] for endpoint in protected_endpoints or []}
        self.calls.append(("quarantine", sorted(ips)))
        if not self.owned <= ips:
            return False  # "PF replacement omits a helper-owned virtual IP"
        for ip in ips - self.owned:
            if ipaddress.IPv4Address(ip) not in self.network:
                return False  # "Virtual IP is outside the helper-owned candidate pool"
        self.anchor = sorted(ips)
        return True

    async def clear_port_forwards(self) -> bool:
        self.calls.append(("clear", None))
        self.anchor = []
        return True

    async def port_forward_generation(self) -> dict[str, Any] | None:
        return None


def _orchestrator(db: Any, helper: Helper) -> MimicOrchestrator:
    allocator = IPAllocator(
        subnet=CURRENT_SUBNET, gateway_ip="192.168.1.1", sensor_ip="192.168.1.5"
    )
    ip_manager = VirtualIPManager(
        privileged_ops=helper,  # type: ignore[arg-type]
        allocator=allocator,
        db=db,
        interface="en0",
    )
    return MimicOrchestrator(
        scout_engine=SimpleNamespace(
            get_mimic_candidates=AsyncMock(return_value=[]),
            get_profiles_for_device=AsyncMock(return_value=[]),
        ),
        template_generator=SimpleNamespace(generate=lambda *_: None),
        ip_manager=ip_manager,
        event_bus=SimpleNamespace(publish=AsyncMock(return_value=1)),
        db=db,
        max_mimics=1,
        mdns_advertiser=SimpleNamespace(
            register=AsyncMock(return_value=True), unregister=AsyncMock()
        ),
        port_forward_manager=PortForwardManager(
            privileged_ops=helper,  # type: ignore[arg-type]
            interface="en0",
        ),
        sensor_hostnames={"sensor-box.local."},
    )


async def _source_device(db: Any) -> None:
    await db.execute(
        """INSERT INTO devices
           (id, ip_address, hostname, device_type, first_seen, last_seen, is_online)
           VALUES (1, '192.168.1.10', 'source', 'camera',
                   '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)"""
    )
    await db.commit()


async def _launch(db: Any, helper: Helper) -> int:
    """One sensor launch's startup reconciliation, as ``__main__`` runs it."""
    orchestrator = _orchestrator(db, helper)
    await orchestrator._ip_manager.load_from_db(restore_aliases=False)
    await orchestrator.prepare_persisted_network()
    return await orchestrator.resume_active()


async def _retirement(db: Any, decoy_id: int) -> tuple[Any, Any]:
    row = await (
        await db.execute(
            "SELECT retired_at, retirement_reason FROM decoys WHERE id = ?", (decoy_id,)
        )
    ).fetchone()
    return row["retired_at"], row["retirement_reason"]


@pytest.mark.asyncio
@pytest.mark.parametrize("with_alias", [False, True], ids=["alias-removed", "alias-present"])
async def test_a_saved_mimic_from_an_old_subnet_no_longer_stops_startup(
    db, caplog, with_alias
) -> None:
    """Fails at 91ae51a on the first launch: ``RuntimeError: Could not install
    startup quarantine for persisted virtual IPs``, and the same on the next."""
    await _source_device(db)
    decoy_id, template_id, credential_id = await _insert_persisted_mimic(
        db, bind_address=OLD_ADDRESS, status="stopped", with_virtual_ip=with_alias
    )
    helper = Helper(CURRENT_SUBNET, owned={OLD_ADDRESS} if with_alias else set())

    with caplog.at_level(logging.WARNING):
        assert await _launch(db, helper) == 0
        assert await _launch(db, helper) == 0  # and every later launch

    retired_at, reason = await _retirement(db, decoy_id)
    assert retired_at is not None and reason == "network_changed"
    # Its alias is withdrawn first, and the address is never quarantined.
    assert ("remove", OLD_ADDRESS) in helper.calls
    assert not any(
        kind == "quarantine" and OLD_ADDRESS in ips for kind, ips in helper.calls
    )
    assert OLD_ADDRESS not in helper.owned
    assert await (
        await db.execute("SELECT 1 FROM virtual_ips WHERE ip_address = ?", (OLD_ADDRESS,))
    ).fetchone() is None
    # The records stay for history.
    assert await (
        await db.execute("SELECT 1 FROM mimic_templates WHERE id = ?", (template_id,))
    ).fetchone() is not None
    assert await (
        await db.execute("SELECT 1 FROM planted_credentials WHERE id = ?", (credential_id,))
    ).fetchone() is not None
    warnings = [
        record.getMessage() for record in caplog.records
        if record.levelno == logging.WARNING and OLD_ADDRESS in record.getMessage()
    ]
    assert len(warnings) == 1, warnings
    assert "outside the current network" in warnings[0]


@pytest.mark.asyncio
async def test_a_same_subnet_saved_mimic_is_still_quarantined_beside_a_retired_one(
    db,
) -> None:
    await _source_device(db)
    old_id, _, _ = await _insert_persisted_mimic(
        db, bind_address=OLD_ADDRESS, status="stopped", with_virtual_ip=False
    )
    same_id, _, _ = await _insert_persisted_mimic(
        db, bind_address=SAME_ADDRESS, status="stopped", with_virtual_ip=True
    )
    helper = Helper(CURRENT_SUBNET, owned={SAME_ADDRESS})

    assert await _launch(db, helper) == 0

    quarantines = [ips for kind, ips in helper.calls if kind == "quarantine"]
    assert quarantines[0] == [SAME_ADDRESS]
    assert (await _retirement(db, same_id))[1] == "stopped_after_network_cleanup"
    assert (await _retirement(db, old_id))[1] == "network_changed"


@pytest.mark.asyncio
async def test_an_active_same_subnet_mimic_is_quarantined_and_resumed_as_before(
    mimic_setup,  # noqa: F811
    db,
) -> None:
    """The restore path is unchanged for a mimic on the current subnet: only
    its address is quarantined, and it resumes."""
    assert await mimic_setup.orchestrator.evaluate_and_deploy() == 1
    await mimic_setup.orchestrator.stop_all()
    old_id, _, _ = await _insert_persisted_mimic(
        db, bind_address=OLD_ADDRESS, status="stopped", with_virtual_ip=False
    )
    mimic_setup.port_forward.quarantine_endpoints.reset_mock()

    await mimic_setup.orchestrator.prepare_persisted_network()

    mimic_setup.port_forward.quarantine_endpoints.assert_awaited_once_with(
        {1: "192.168.1.200"}
    )
    assert await mimic_setup.orchestrator.resume_active() == 1
    assert (await _retirement(db, old_id))[1] == "network_changed"
