"""Which decoy listeners a self-test run probes, and where they are."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal, Protocol

TargetState = Literal["ready", "restarting", "unavailable"]


@dataclass(frozen=True)
class ProbeTarget:
    """One decoy service as the self-test sees it.

    ``connect_*`` is where a local probe connects: the listener itself, which
    for a fake host is behind proxy ARP and port forwarding. ``advertised_*``
    is what a LAN device connects to, and what an app ticket hands out.
    """

    decoy_id: int
    name: str
    decoy_type: str
    connect_host: str
    connect_port: int
    advertised_host: str
    advertised_port: int
    state: TargetState = "ready"
    reason: str | None = None
    # The runtime owner whose per-source campaign a probe would advance
    # (Studio Build Mac). The self-test restores it after the probe.
    campaign_decoy_id: int | None = None

    @classmethod
    def from_mapping(cls, raw: dict[str, Any]) -> ProbeTarget:
        state = str(raw.get("state") or "ready")
        if state not in ("ready", "restarting", "unavailable"):
            state = "unavailable"
        campaign = raw.get("campaign_decoy_id")
        return cls(
            decoy_id=int(raw["decoy_id"]),
            name=str(raw.get("name") or f"Decoy {raw['decoy_id']}"),
            decoy_type=str(raw.get("decoy_type") or "unknown"),
            connect_host=str(raw["connect_host"]),
            connect_port=int(raw["connect_port"]),
            advertised_host=str(raw.get("advertised_host") or raw["connect_host"]),
            advertised_port=int(raw.get("advertised_port") or raw["connect_port"]),
            state=state,  # type: ignore[arg-type]
            reason=raw.get("reason"),
            campaign_decoy_id=None if campaign is None else int(campaign),
        )


class TargetSource(Protocol):
    async def targets(self) -> list[ProbeTarget]: ...


class StaticTargetSource:
    """A fixed list of targets, for tests and tooling."""

    def __init__(self, targets: Iterable[ProbeTarget]) -> None:
        self._targets = list(targets)

    async def targets(self) -> list[ProbeTarget]:
        return list(self._targets)


class OrchestratorTargetSource:
    """Targets read live from the classic, fake-host, and Studio managers.

    Each manager reports its own listeners through a read-only
    ``self_test_targets()``; a manager that is absent contributes nothing.
    """

    def __init__(
        self,
        *,
        classic: Any | None = None,
        mimic: Any | None = None,
        deep: Any | None = None,
    ) -> None:
        self._sources = [source for source in (classic, mimic, deep) if source is not None]

    async def targets(self) -> list[ProbeTarget]:
        targets: list[ProbeTarget] = []
        seen: set[int] = set()
        for source in self._sources:
            for raw in await source.self_test_targets():
                target = ProbeTarget.from_mapping(raw)
                if target.decoy_id in seen:
                    continue
                seen.add(target.decoy_id)
                targets.append(target)
        return targets
