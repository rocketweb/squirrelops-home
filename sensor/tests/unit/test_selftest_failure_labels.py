"""Self-test failures name the decoy's port.

A fake host publishes several services under one name, so a failure list that
names only the host repeats it once per service and says nothing about which
service failed.
"""

from __future__ import annotations

from squirrelops_home_sensor.selftest.alerting import _explanation, _failing_summary
from squirrelops_home_sensor.selftest.model import DecoyResult, DeliveryCheck, RunResult


def _failed(port: int) -> DecoyResult:
    return DecoyResult(
        decoy_id=port,
        name="docs.local",
        decoy_type="mimic",
        address="192.0.2.20",
        port=port,
        status="failed",
        last_stage_passed=0,
        failed_stage=1,
        reason="connection timed out",
    )


def _run() -> RunResult:
    return RunResult(
        mode="on_demand",
        result="failed",
        started_at="2026-12-06T00:00:00.000000Z",
        finished_at="2026-12-06T00:00:01.000000Z",
        decoys=[_failed(445), _failed(548)],
        delivery=[DeliveryCheck(method="slack", ok=False, source="test", error="HTTP 500")],
    )


def test_each_failing_decoy_carries_its_port():
    failing = _run().failing

    assert [item.get("port") for item in failing] == [445, 548, None]


def test_the_summary_and_explanation_name_each_service():
    failing = _run().failing

    assert _failing_summary(failing) == (
        "docs.local port 445 (listener), docs.local port 548 (listener), slack (delivery)"
    )
    assert _explanation("failed", failing) == (
        "docs.local port 445 failed at listener: connection timed out; "
        "docs.local port 548 failed at listener: connection timed out; "
        "slack failed at delivery: HTTP 500"
    )
