"""Routes for the internet exposure audit: status and the "Expected" action."""

from __future__ import annotations

import asyncio
import json

from squirrelops_home_sensor.network.upnp_igd import PortMappingEntry, PortMappingTable
from squirrelops_home_sensor.security.exposure import ExposureLedger, RouterReport
from tests.integration.conftest import seed_devices

SENSOR = "192.0.2.10"
WAN_SERVICE = "urn:schemas-upnp-org:service:WANIPConnection /ctl/IPConn"


def _run(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


def _entry(client: str, internal_port: int, external_port: int) -> PortMappingEntry:
    return PortMappingEntry(
        protocol="tcp",
        external_port=external_port,
        internal_client=client,
        internal_port=internal_port,
        description="router text",
        enabled=True,
        lease_duration=0,
        wan_service=WAN_SERVICE,
    )


async def _seed(db, event_bus) -> tuple[str, int]:
    (device_id,) = await seed_devices(db, count=1)
    await db.execute(
        "UPDATE device_trust SET status = 'approved' WHERE device_id = ?", (device_id,)
    )
    cursor = await db.execute("SELECT ip_address FROM devices WHERE id = ?", (device_id,))
    device_ip = (await cursor.fetchone())["ip_address"]
    await db.commit()
    ledger = ExposureLedger(db=db, event_bus=event_bus, sensor_ip=SENSOR)
    await ledger.record(RouterReport(
        igd_found=True,
        table=PortMappingTable((), complete=True, answered=True),
        natpmp=False,
    ))
    await ledger.record(RouterReport(
        igd_found=True,
        table=PortMappingTable(
            (_entry(device_ip, 22, 2222), _entry(SENSOR, 8080, 8080)),
            complete=True,
            answered=True,
        ),
        natpmp=False,
    ))
    return device_ip, device_id


async def _mapping_id(db, internal_port: int) -> int:
    cursor = await db.execute(
        "SELECT id FROM port_mappings WHERE internal_port = ?", (internal_port,)
    )
    return (await cursor.fetchone())["id"]


class TestStatus:
    def test_lists_active_mappings_and_router_findings(self, client, db, event_bus) -> None:
        device_ip, device_id = _run(_seed(db, event_bus))

        response = client.get("/exposure")

        assert response.status_code == 200
        data = response.json()
        assert data["upnp_enabled"] is True
        assert data["natpmp_enabled"] is False
        assert data["last_read_complete"] is True
        by_port = {m["internal_port"]: m for m in data["mappings"]}
        assert set(by_port) == {22, 8080}
        assert by_port[22]["device_id"] == device_id
        assert by_port[22]["internal_ip"] == device_ip
        assert by_port[22]["description"] == "router text"
        assert by_port[22]["wan_service"] == WAN_SERVICE
        assert by_port[22]["can_mark_expected"] is True
        assert by_port[8080]["can_mark_expected"] is False
        assert "sensor_or_decoy" in by_port[8080]["flags"]


class TestExpected:
    def test_marks_a_mapping_expected_and_records_the_client(
        self, client, db, event_bus
    ) -> None:
        _run(_seed(db, event_bus))
        mapping_id = _run(_mapping_id(db, 22))

        response = client.post(f"/exposure/mappings/{mapping_id}/expected")

        assert response.status_code == 200
        data = response.json()
        assert data["mapping_id"] == mapping_id
        assert len(data["resolved_alert_ids"]) == 1
        row = _run((_run(db.execute(
            "SELECT accepted_by FROM port_mappings WHERE id = ?", (mapping_id,)
        ))).fetchone())
        assert row["accepted_by"] == "sha256:testfp"
        alert = _run((_run(db.execute(
            "SELECT detail FROM home_alerts WHERE id = ?", (data["resolved_alert_ids"][0],)
        ))).fetchone())
        assert json.loads(alert["detail"])["resolved_at"]

    def test_the_sensor_or_a_decoy_cannot_be_marked_expected(
        self, client, db, event_bus
    ) -> None:
        _run(_seed(db, event_bus))
        mapping_id = _run(_mapping_id(db, 8080))
        response = client.post(f"/exposure/mappings/{mapping_id}/expected")
        assert response.status_code == 409

    def test_an_unknown_mapping_is_404(self, client) -> None:
        assert client.post("/exposure/mappings/9999/expected").status_code == 404
