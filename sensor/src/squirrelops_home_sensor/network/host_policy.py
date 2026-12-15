"""Validated host isolation settings. Never accept rule text from a caller."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta


@dataclass(frozen=True)
class HostPolicy:
    tcp: str = "drop"
    udp: str = "drop"
    echo: bool = True

    def __post_init__(self):
        if (
            self.tcp not in ("drop", "reset")
            or self.udp not in ("drop", "unreachable")
            or type(self.echo) is not bool
        ):
            raise ValueError("Invalid endpoint policy")

    @classmethod
    def parse(cls, raw: object) -> HostPolicy:
        if not isinstance(raw, dict) or set(raw) != {"tcp", "udp", "echo"}:
            raise ValueError("Expected a complete endpoint policy")
        return cls(**raw)

    def fields(self) -> dict:
        return {"policy": asdict(self)} if self != HostPolicy() else {}


async def policy_for(db, decoy_id: int) -> HostPolicy:
    cutoff = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    rows = await db.execute_fetchall(
        """SELECT o.closed_tcp,o.closed_udp,o.answers_echo FROM decoys s
           JOIN decoy_hosts h ON h.id=s.host_id
           JOIN devices d ON d.id=h.source_device_id
           JOIN host_observations o ON o.device_id=d.id
           WHERE s.id=? AND h.retired_at IS NULL
           AND o.policy_ip=d.ip_address AND o.policy_checked>=?""",
        (decoy_id, cutoff),
    )
    if not rows:
        return HostPolicy()
    tcp, udp, echo = rows[0]
    return HostPolicy(
        tcp="reset" if tcp == "reset" else "drop",
        udp="unreachable" if udp == "unreachable" else "drop",
        echo=echo != 0,
    )
