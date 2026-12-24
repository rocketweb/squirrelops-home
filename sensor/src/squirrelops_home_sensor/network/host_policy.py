"""Validated host isolation settings. Never accept rule text from a caller."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta

from squirrelops_home_sensor.db.coordinator import transaction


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


async def record_replies(db, replies: list, neighbors: dict[str, str]) -> None:
    """Bind observations to unambiguous current inventory and active sources only."""
    if not isinstance(replies, list) or not 1 <= len(replies) <= 128:
        return
    now = datetime.now(UTC).isoformat()
    values = []
    for item in replies:
        if not isinstance(item, dict):
            continue
        ip, mac, kind = item.get("ip"), item.get("mac"), item.get("kind")
        if not isinstance(ip, str) or not isinstance(mac, str):
            continue
        # ARP inventory is canonical uppercase, while Linux capture and SQL use lowercase.
        neighbor = neighbors.get(ip)
        mac = mac.lower()
        if not isinstance(neighbor, str) or neighbor.lower() != mac:
            continue
        if kind not in ("udp", "echo"):
            continue
        values.append(
            (now, now if kind == "udp" else None, now if kind == "echo" else None, ip, mac)
        )
    if not values:
        return
    async with transaction(db):
        await db.executemany(
            """
            INSERT INTO host_observations
              (device_id,observed_at,reply_ip,reply_mac,udp_checked,echo_checked,closed_udp,answers_echo)
            SELECT d.id,?,d.ip_address,lower(d.mac_address),u,e,
                   CASE WHEN u IS NOT NULL THEN 'unreachable' END,
                   CASE WHEN e IS NOT NULL THEN 1 END
            FROM devices d CROSS JOIN (SELECT ? AS u, ? AS e)
            WHERE d.ip_address=? AND lower(d.mac_address)=? AND d.is_online=1
              AND EXISTS (SELECT 1 FROM decoy_hosts h WHERE h.source_device_id=d.id
                          AND h.retired_at IS NULL AND EXISTS (
                            SELECT 1 FROM decoys s WHERE s.host_id=h.id AND s.status='active'
                            AND s.retired_at IS NULL))
            ON CONFLICT(device_id) DO UPDATE SET
              reply_ip=excluded.reply_ip,reply_mac=excluded.reply_mac,
              udp_checked=coalesce(excluded.udp_checked,
                   CASE WHEN reply_ip=excluded.reply_ip AND reply_mac=excluded.reply_mac THEN udp_checked END),
              echo_checked=coalesce(excluded.echo_checked,
                   CASE WHEN reply_ip=excluded.reply_ip AND reply_mac=excluded.reply_mac THEN echo_checked END),
              closed_udp=coalesce(excluded.closed_udp,closed_udp),
              answers_echo=coalesce(excluded.answers_echo,answers_echo)
        """,
            values,
        )


async def policy_for(db, decoy_id: int) -> HostPolicy:
    cutoff = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    rows = await db.execute_fetchall(
        """SELECT
             CASE WHEN o.policy_ip=d.ip_address AND o.policy_checked>=? THEN o.closed_tcp END,
             CASE WHEN o.reply_ip=d.ip_address AND o.reply_mac=lower(d.mac_address)
                    AND o.udp_checked>=? THEN o.closed_udp END,
             CASE WHEN o.reply_ip=d.ip_address AND o.reply_mac=lower(d.mac_address)
                    AND o.echo_checked>=? THEN o.answers_echo END
           FROM decoys s JOIN decoy_hosts h ON h.id=s.host_id
           JOIN devices d ON d.id=h.source_device_id
           JOIN host_observations o ON o.device_id=d.id
           WHERE s.id=? AND h.retired_at IS NULL""",
        (cutoff, cutoff, cutoff, decoy_id),
    )
    if not rows:
        return HostPolicy()
    tcp, udp, echo = rows[0]
    return HostPolicy(
        tcp="reset" if tcp == "reset" else "drop",
        udp="unreachable" if udp == "unreachable" else "drop",
        echo=echo != 0,
    )
