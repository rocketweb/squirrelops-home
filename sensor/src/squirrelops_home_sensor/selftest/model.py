"""Result types for tripwire self-test runs."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

RunMode = Literal["scheduled", "on_demand", "from_app"]
RunResultValue = Literal["passed", "failed", "partial", "skipped"]

STAGE_NAMES = {
    1: "listener",
    2: "evidence",
    3: "alert path",
    4: "delivery",
}

# A decoy skipped as restarting in two consecutive local runs fails the
# second at stage 1 with this reason. Without it, a decoy stuck restarting
# would be skipped on every run and never raise the run-level alert.
SKIPPED_TWICE_REASON = "skipped twice: decoy restarting"


@dataclass
class DecoyResult:
    """How far one decoy got. ``last_stage_passed`` is 0 when stage 1 failed."""

    decoy_id: int
    name: str
    decoy_type: str
    address: str
    port: int
    status: Literal["passed", "failed", "skipped"]
    last_stage_passed: int
    failed_stage: int | None = None
    reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def skipped_as_restarting(self) -> bool:
        """Skipped this run, or failed only because it was skipped again."""
        return self.status == "skipped" or (
            self.status == "failed" and self.reason == SKIPPED_TWICE_REASON
        )

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> DecoyResult:
        return cls(
            decoy_id=int(raw["decoy_id"]),
            name=str(raw.get("name") or ""),
            decoy_type=str(raw.get("decoy_type") or "unknown"),
            address=str(raw.get("address") or ""),
            port=int(raw.get("port") or 0),
            status=raw.get("status", "failed"),
            last_stage_passed=int(raw.get("last_stage_passed") or 0),
            failed_stage=raw.get("failed_stage"),
            reason=raw.get("reason"),
        )


@dataclass
class DeliveryCheck:
    """Stage 4 for one method.

    ``source`` is ``test`` when a labelled test event was sent (on demand) and
    ``health`` when the last real delivery outcome was read (scheduled).
    """

    method: str
    ok: bool
    source: Literal["test", "health"]
    error: str | None = None
    last_success_at: str | None = None
    last_failure_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RunResult:
    mode: RunMode
    result: RunResultValue
    started_at: str
    finished_at: str
    decoys: list[DecoyResult] = field(default_factory=list)
    delivery: list[DeliveryCheck] = field(default_factory=list)
    reason: str | None = None
    run_id: int | None = None

    @property
    def failing(self) -> list[dict[str, Any]]:
        """Everything that failed, decoys first, in the shape the API reports."""
        items: list[dict[str, Any]] = [
            {
                "decoy_id": decoy.decoy_id,
                "name": decoy.name,
                "port": decoy.port or None,
                "stage": decoy.failed_stage,
                "stage_name": STAGE_NAMES.get(decoy.failed_stage or 0),
                "reason": decoy.reason,
            }
            for decoy in self.decoys
            if decoy.status == "failed"
        ]
        items.extend(
            {
                "method": check.method,
                "stage": 4,
                "stage_name": STAGE_NAMES[4],
                "reason": check.error or "delivery failing",
            }
            for check in self.delivery
            if not check.ok and check.source == "test"
        )
        return items

    def detail(self) -> dict[str, Any]:
        return {
            "decoys": [decoy.to_dict() for decoy in self.decoys],
            "delivery": [check.to_dict() for check in self.delivery],
            "reason": self.reason,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "mode": self.mode,
            "result": self.result,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "reason": self.reason,
            "decoys": [decoy.to_dict() for decoy in self.decoys],
            "delivery": [check.to_dict() for check in self.delivery],
            "failing": self.failing,
        }


def overall_result(
    decoys: list[DecoyResult],
    delivery: list[DeliveryCheck],
) -> RunResultValue:
    """Fold per-decoy and per-method outcomes into one run result.

    ``failed``: any decoy failed stages 1 to 3 (a decoy skipped in two
    consecutive runs counts as failed at stage 1), or a test event was refused.
    ``skipped``: nothing was proven (no decoys, or every decoy was restarting).
    ``partial``: something was proven and nothing failed, but a decoy was
    skipped or a delivery method is currently failing real deliveries.
    """
    if any(decoy.status == "failed" for decoy in decoys) or any(
        not check.ok and check.source == "test" for check in delivery
    ):
        return "failed"
    if not any(decoy.status == "passed" for decoy in decoys):
        return "skipped"
    if any(decoy.status == "skipped" for decoy in decoys) or any(
        not check.ok for check in delivery
    ):
        return "partial"
    return "passed"


@dataclass
class TicketGrant:
    nonce: str
    decoy_id: int
    name: str
    address: str
    port: int
    expires_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
