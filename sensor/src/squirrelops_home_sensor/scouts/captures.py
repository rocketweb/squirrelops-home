"""Private, bounded samples of service responses, separate from inventory."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

import aiosqlite

from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.decoys.profile import derive_key

if TYPE_CHECKING:
    from squirrelops_home_sensor.scouts.replay import Resource

MAX_RESOURCE_BYTES = 256 * 1024
MAX_HOST_BYTES = 4 * 1024 * 1024
MAX_HOST_RESOURCES = 40
MAX_INSTALL_BYTES = 64 * 1024 * 1024
ROOT = "http:GET /"
ICON = "http:GET /favicon.ico"
GREETING = "banner"
NOT_FOUND = "http:404"


@dataclass(frozen=True)
class Target:
    device_id: int
    ip: str
    port: int
    transport: str = "tcp"


async def due_targets(
    db: aiosqlite.Connection, *, seed: bytes | None = None, now: datetime | None = None,
    pending: frozenset[Target] = frozenset(),
) -> set[Target]:
    """Select active TCP services. The daily allowance belongs to the whole source."""
    if not await db.execute_fetchall(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='service_captures'"
    ):
        return set()
    now = now or datetime.now(UTC)
    before = (now - timedelta(days=1)).isoformat()
    rows = await db.execute_fetchall(
        """WITH selected(device_id, ip, port) AS (
             SELECT h.source_device_id, d.ip_address, s.port
             FROM decoy_hosts h JOIN devices d ON d.id=h.source_device_id
             JOIN decoys s ON s.host_id=h.id
             WHERE h.retired_at IS NULL AND s.retired_at IS NULL AND s.status='active'
               AND s.decoy_type='mimic' AND d.is_online=1
             UNION
             SELECT d.id,d.ip_address,json_extract(t.value,'$[2]')
             FROM json_each(?) t JOIN devices d ON d.id=json_extract(t.value,'$[0]')
             WHERE d.is_online=1 AND d.ip_address=json_extract(t.value,'$[1]')
           )
           SELECT s.device_id,s.ip,s.port,max(c.attempted_at)
           FROM selected s LEFT JOIN service_captures c ON c.device_id=s.device_id
             AND c.source_ip=s.ip AND c.transport='tcp'
           GROUP BY s.device_id,s.ip,s.port
           HAVING max(c.attempted_at) IS NULL OR max(c.attempted_at)<=?""",
        (json.dumps([(t.device_id,t.ip,t.port) for t in pending if t.transport=="tcp"]), before),
    )
    targets = set()
    for device, ip, port, last in rows:
        if seed and last:
            # Initial observation is immediate. Later passes use the first
            # ordinary scout after the per-source UTC slot, at most once a day.
            slot = int.from_bytes(derive_key(seed, "daily", str(device), length=4), "big") % 1440
            today = now.replace(hour=slot // 60, minute=slot % 60, second=0, microsecond=0)
            if now < today and last >= (today - timedelta(days=2)).isoformat():
                continue
        targets.add(Target(device, ip, port))
    return targets


async def record_sample(
    db: aiosqlite.Connection,
    target: Target,
    probe: str,
    response: bytes | None,
    *,
    sample: int = 1,
    spans: str | None = None,
    captured_at: str | None = None,
) -> bool:
    """A failed or oversized observation cannot displace a complete sample."""
    if sample not in (1, 2) or not 1 <= len(probe) <= 2048:
        raise ValueError("Invalid service sample key")
    key = (target.device_id, target.port, target.transport, probe, sample)
    now = datetime.now(UTC).isoformat()
    async with transaction(db, label="record service sample"):
        if not await db.execute_fetchall(
            "SELECT 1 FROM devices WHERE id=? AND ip_address=?", (target.device_id, target.ip)
        ):
            return False
        await db.execute(
            """DELETE FROM service_captures WHERE device_id=? AND port=? AND transport=?
               AND source_ip<>?""",
            (*key[:3], target.ip),
        )
        existing = await db.execute_fetchall(
            """SELECT sample, length(response_bytes) AS size FROM service_captures
               WHERE device_id=? AND port=? AND transport=? AND probe=?""",
            key[:4],
        )
        prior = {row[0]: row[1] or 0 for row in existing}
        if not prior:
            rows = await db.execute_fetchall(
                """SELECT count(*) FROM (SELECT 1 FROM service_captures WHERE device_id=?
                   GROUP BY port, transport, probe)""",
                (target.device_id,),
            )
            if rows[0][0] >= MAX_HOST_RESOURCES:
                return False
        # Never persist request headers, cookies, or visitor-supplied payloads.
        request = None
        if probe.startswith(("http:GET /", "http:HEAD /")) and probe.isascii():
            request = probe[5:].encode("ascii")
        ok = False
        if response and len(response) <= MAX_RESOURCE_BYTES:
            size = len(response) - prior.get(sample, 0)
            totals = await db.execute_fetchall(
                """SELECT COALESCE(sum(length(response_bytes)),0),
                          COALESCE(sum(CASE WHEN device_id=? THEN length(response_bytes) END),0)
                   FROM service_captures""",
                (target.device_id,),
            )
            total, host = totals[0]
            ok = total + size <= MAX_INSTALL_BYTES and host + size <= MAX_HOST_BYTES
        if not ok or response is None:
            await db.execute(
                """INSERT INTO service_captures
                   (device_id, port, transport, probe, sample, source_ip, ok, attempted_at)
                   VALUES (?,?,?,?,?,?,0,?)
                   ON CONFLICT(device_id,port,transport,probe,sample)
                   DO UPDATE SET ok=0, attempted_at=excluded.attempted_at""",
                (*key, target.ip, now),
            )
            return False

        await db.execute(
            """INSERT INTO service_captures
               (device_id,port,transport,probe,sample,source_ip,ok,attempted_at,captured_at,
                request_bytes,response_bytes,response_sha256,volatile_spans)
               VALUES (?,?,?,?,?,?,1,?,?,?,?,?,?)
               ON CONFLICT(device_id,port,transport,probe,sample)
               DO UPDATE SET ok=1, attempted_at=excluded.attempted_at,
                 captured_at=excluded.captured_at, request_bytes=excluded.request_bytes,
                 response_bytes=excluded.response_bytes, response_sha256=excluded.response_sha256,
                 volatile_spans=excluded.volatile_spans""",
            (
                *key,
                target.ip,
                captured_at or now,
                captured_at or now,
                request,
                response,
                hashlib.sha256(response).hexdigest(),
                spans,
            ),
        )
        return True


async def samples_for(db: aiosqlite.Connection, target: Target) -> dict[str, dict[int, bytes]]:
    rows = await db.execute_fetchall(
        """SELECT c.probe, c.sample, c.response_bytes, c.response_sha256
             FROM service_captures c JOIN devices d ON d.id=c.device_id
            WHERE c.device_id=? AND c.source_ip=? AND d.ip_address=c.source_ip
              AND c.port=? AND c.transport=? AND c.response_bytes IS NOT NULL""",
        (target.device_id, target.ip, target.port, target.transport),
    )
    result: dict[str, dict[int, bytes]] = {}
    for probe, sample, blob, digest in rows:
        if hashlib.sha256(blob).hexdigest() == digest:
            result.setdefault(probe, {})[sample] = blob
    return result


async def observe(db: aiosqlite.Connection, target: Target, probe: str, raw: bytes | None) -> None:
    """Compare consecutive observations. Keep the approved copy during churn."""
    from squirrelops_home_sensor.scouts.replay import compare

    async with transaction(db, label="compare service samples"):
        if not raw or len(raw) > MAX_RESOURCE_BYTES:
            await record_sample(db, target, probe, None, sample=2)
            return
        # Preserve when the reference was actually observed. Promotion
        # must not turn the older sample into a new observation.
        rows = await db.execute_fetchall(
            """SELECT response_bytes,response_sha256,captured_at FROM service_captures
               WHERE device_id=? AND source_ip=? AND port=? AND transport=?
                 AND probe=? AND sample=2 AND response_bytes IS NOT NULL""",
            (target.device_id,target.ip,target.port,target.transport,probe),
        )
        spans = None
        if rows:
            reference, digest, observed_at = rows[0]
            if observed_at and hashlib.sha256(reference).hexdigest() == digest:
                spans = compare(probe, reference, raw)
        if not await record_sample(db, target, probe, raw, sample=2):
            return
        if spans is not None:
            # Retain the distinct inputs. Span offsets are identical in both
            # observations, and sample 1 remains the verified replay base.
            await record_sample(
                db, target, probe, reference, spans=json.dumps(spans), captured_at=observed_at,
            )


async def approved(
    db: aiosqlite.Connection,
    device_id: int | None,
    source_ip: str,
) -> dict[int, dict[str, Resource]]:
    """Build an in-memory response table. Never duplicate payloads in decoy JSON."""
    from squirrelops_home_sensor.scouts.replay import Resource

    if device_id is None or not await db.execute_fetchall(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='service_captures'"
    ):
        return {}
    rows = await db.execute_fetchall(
        """SELECT c.port,c.probe,c.response_bytes,c.response_sha256,c.volatile_spans
             FROM service_captures c JOIN devices d ON c.device_id=d.id
            WHERE c.device_id=? AND c.source_ip=? AND c.source_ip=d.ip_address
              AND c.transport='tcp' AND c.sample=1 AND c.volatile_spans IS NOT NULL""",
        (device_id, source_ip),
    )
    result: dict[int, dict[str, Resource]] = {}
    for port, probe, data, digest, spans in rows:
        if not data or hashlib.sha256(data).hexdigest() != digest:
            continue
        resource = Resource.restore(probe, data, spans)
        if resource:
            result.setdefault(port, {})[probe] = resource
    return result
