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
           ), attempts AS (
             SELECT device_id,started_at AS stamp FROM capture_schedule
             UNION ALL
             SELECT device_id,attempted_at FROM service_captures WHERE transport='tcp'
           )
           SELECT s.device_id,s.ip,s.port,max(a.stamp)
           FROM selected s LEFT JOIN attempts a ON a.device_id=s.device_id
           GROUP BY s.device_id,s.ip,s.port
           HAVING max(a.stamp) IS NULL OR max(a.stamp)<=?""",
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


async def reserve_pass(
    db: aiosqlite.Connection,
    inventory: dict[tuple[int, str], list[int]],
    *,
    seed: bytes | None,
    pending: frozenset[Target],
    now: datetime | None = None,
) -> set[Target]:
    """Charge one daily pass per source before I/O, even on cancellation or a full store."""
    if not inventory:
        return set()
    async with transaction(db, label="reserve depth capture"):
        now = now or datetime.now(UTC)
        due = await due_targets(db, seed=seed, pending=pending, now=now)
        selected = {t for t in due if t.port in inventory.get((t.device_id, t.ip), ())}
        for device in {t.device_id for t in selected}:
            await db.execute(
                """INSERT INTO capture_schedule(device_id, started_at) VALUES (?,?)
                   ON CONFLICT(device_id) DO UPDATE SET started_at=excluded.started_at""",
                (device, now.isoformat()),
            )
        return selected


async def record_sample(
    db: aiosqlite.Connection,
    target: Target,
    probe: str,
    response: bytes | None,
    *,
    sample: int = 1,
    spans: str | None = None,
    captured_at: str | None = None,
    pair_matches: bool | None = None,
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
            (count_row,) = rows
            if count_row[0] >= MAX_HOST_RESOURCES:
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
            ((total, host),) = totals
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
                request_bytes,response_bytes,response_sha256,volatile_spans,pair_matches)
               VALUES (?,?,?,?,?,?,1,?,?,?,?,?,?,?)
               ON CONFLICT(device_id,port,transport,probe,sample)
               DO UPDATE SET ok=1, attempted_at=excluded.attempted_at,
                 captured_at=excluded.captured_at, request_bytes=excluded.request_bytes,
                 response_bytes=excluded.response_bytes, response_sha256=excluded.response_sha256,
                 volatile_spans=excluded.volatile_spans, pair_matches=excluded.pair_matches""",
            (
                *key,
                target.ip,
                captured_at or now,
                captured_at or now,
                request,
                response,
                hashlib.sha256(response).hexdigest(),
                spans,
                pair_matches,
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


async def observe(db: aiosqlite.Connection, target: Target, probe: str, raw: bytes | None) -> bool:
    """Return whether this pass promoted a pair. Keep the approved copy during churn."""
    from squirrelops_home_sensor.scouts.replay import compare
    from squirrelops_home_sensor.scouts.responders import greeting_frame

    async with transaction(db, label="compare service samples"):
        if probe == GREETING and raw and len(raw) <= MAX_RESOURCE_BYTES:
            raw = greeting_frame(raw)
        if not raw or len(raw) > MAX_RESOURCE_BYTES:
            await record_sample(db, target, probe, None, sample=2)
            return False
        # Preserve when the reference was actually observed. Promotion
        # must not turn the older sample into a new observation.
        rows = await db.execute_fetchall(
            """SELECT response_bytes,response_sha256,captured_at FROM service_captures
               WHERE device_id=? AND source_ip=? AND port=? AND transport=?
                 AND probe=? AND sample=2 AND response_bytes IS NOT NULL""",
            (target.device_id,target.ip,target.port,target.transport,probe),
        )
        stamp = datetime.now(UTC).isoformat()
        promotion = None
        matched = None
        row = next(iter(rows), None)
        if row is not None:
            reference, digest, observed_at = row
            if observed_at and hashlib.sha256(reference).hexdigest() == digest:
                # Earlier versions kept bytes following the SSH line. Verify
                # the entire original first, then compare only its first frame.
                if probe == GREETING:
                    reference = greeting_frame(reference)
                spans = compare(probe, reference, raw, times=(observed_at, stamp))
                matched = spans is not None
                if spans is not None:
                    promotion = (reference, spans, observed_at)
        if not await record_sample(
            db, target, probe, raw, sample=2, captured_at=stamp, pair_matches=matched,
        ):
            return False
        if promotion is not None:
            reference, spans, observed_at = promotion
            # Retain the distinct inputs. Span offsets are identical in both
            # observations, and sample 1 remains the verified replay base.
            return await record_sample(
                db, target, probe, reference, spans=json.dumps(spans), captured_at=observed_at,
            )
        return False


async def waiting_reasons(
    db: aiosqlite.Connection, device_id: int | None, source_ip: str,
) -> dict[tuple[int, str], str]:
    """Explain missing pairs without exposing paths, samples or source addresses."""
    if device_id is None:
        return {}
    rows = await db.execute_fetchall(
        """SELECT c.port,c.probe,c.ok,c.captured_at,c.pair_matches
             FROM service_captures c JOIN devices d ON c.device_id=d.id
            WHERE c.device_id=? AND c.source_ip=? AND c.source_ip=d.ip_address
              AND c.transport='tcp' AND c.sample=2 AND c.probe IN (?,?)""",
        (device_id, source_ip, ROOT, GREETING),
    )
    reasons = {}
    for port, probe, ok, captured, matched in rows:
        if not captured:
            reason = "No complete reply yet"
        elif not ok:
            reason = "Last check failed. Earlier reply retained"
        elif matched == 0:
            reason = "Replies differed. Waiting for a match"
        elif matched == 1:
            reason = "Matching replies could not be verified for replay"
        else:
            reason = "One reply saved. Waiting for a second"
        reasons[port, probe] = reason
    return reasons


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
        """SELECT c.port,c.probe,c.response_bytes,c.response_sha256,c.volatile_spans,c.captured_at
             FROM service_captures c JOIN devices d ON c.device_id=d.id
            WHERE c.device_id=? AND c.source_ip=? AND c.source_ip=d.ip_address
              AND c.transport='tcp' AND c.sample=1 AND c.volatile_spans IS NOT NULL""",
        (device_id, source_ip),
    )
    result: dict[int, dict[str, Resource]] = {}
    for port, probe, data, digest, spans, stamp in rows:
        if not data or hashlib.sha256(data).hexdigest() != digest:
            continue
        resource = Resource.restore(probe, data, spans, captured_at=stamp)
        if resource:
            result.setdefault(port, {})[probe] = resource
    return result
