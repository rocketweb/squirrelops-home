"""Run the tripwire self-test: on a schedule, on demand, and from the app.

A run walks each active decoy through four stages and records the first one
that fails:

1. Listener: the decoy accepts a connection on its address and port.
2. Evidence: the connection produced a ``decoy.trip`` event in the event log.
3. Alert path: the decoy alert handler matched the probe, wrote its
   self-test evidence row, and built the alert it would have raised.
4. Delivery: on demand, each enabled method accepts a labelled test event.
   On the schedule this is a read of delivery health instead, because a
   daily test message trains people to ignore the channel.

Stage 2 is read from the event log, which the event bus writes before any
subscriber runs. The ``decoy_connections`` row is written by the alert
handler, so it belongs to stage 3: a handler whose subscription was lost
leaves the event behind and nothing else, and the run fails at stage 3.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import logging
import socket
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from squirrelops_home_sensor.selftest.alerting import TripwireAlert
from squirrelops_home_sensor.selftest.model import (
    SKIPPED_TWICE_REASON,
    DecoyResult,
    DeliveryCheck,
    RunMode,
    RunResult,
    TicketGrant,
    overall_result,
)
from squirrelops_home_sensor.selftest.registry import (
    ProbeRegistry,
    ProbeTicket,
    TicketError,
    normalize_ip,
)
from squirrelops_home_sensor.selftest.targets import ProbeTarget, TargetSource

logger = logging.getLogger(__name__)

STALE_AFTER = timedelta(hours=48)
WARN_AFTER = timedelta(hours=36)
# Long enough for decoys resumed at startup to settle before the first run.
STARTUP_DELAY_SECONDS = 300.0
STALENESS_CHECK_SECONDS = 900.0
_HISTORY_DAYS = 14
_HISTORY_LIMIT = 500
_MAX_READ_BYTES = 65536


class SelfTestBusyError(RuntimeError):
    """Another self-test run is in progress."""


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _route_source_address(host: str, port: int) -> str:
    """The local address the kernel would use to reach ``host``.

    A UDP ``connect`` selects a route and source address without sending a
    packet. The probe socket then binds that address explicitly, so the
    registry entry exists before the decoy can see the connection.
    """
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.connect((host, port))
        return str(udp.getsockname()[0])


def daily_minute_for(sensor_id: str) -> int:
    """A stable per-install minute of the UTC day, so installs do not align."""
    digest = hashlib.sha256(f"tripwire-self-test:{sensor_id}".encode()).digest()
    return int.from_bytes(digest[:4], "big") % (24 * 60)


class SelfTestService:
    def __init__(
        self,
        *,
        db: Any,
        event_bus: Any,
        registry: ProbeRegistry,
        targets: TargetSource,
        dispatcher: Any | None,
        sensor_id: str,
        now: Callable[[], datetime] | None = None,
        connect_timeout: float = 3.0,
        read_timeout: float = 2.0,
        settle_timeout: float = 4.0,
        startup_delay: float = STARTUP_DELAY_SECONDS,
        staleness_interval: float = STALENESS_CHECK_SECONDS,
    ) -> None:
        self._db = db
        self._bus = event_bus
        self._registry = registry
        self._targets = targets
        self._dispatcher = dispatcher
        self._sensor_id = sensor_id
        self._now = now or (lambda: datetime.now(UTC))
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout
        self._settle_timeout = settle_timeout
        self._startup_delay = startup_delay
        self._staleness_interval = staleness_interval
        self._alert = TripwireAlert(db=db, event_bus=event_bus)
        self._run_lock = asyncio.Lock()
        self._record_lock = asyncio.Lock()
        self._started_at = self._now()
        # nonce -> (target, event baseline, issued at, campaign guard, certificate)
        self._tickets: dict[str, tuple[ProbeTarget, int, datetime, Any, str]] = {}
        self._task: asyncio.Task[None] | None = None

    # -- Runs ------------------------------------------------------------

    async def run(
        self,
        *,
        mode: RunMode,
        delivery_methods: list[str] | None = None,
    ) -> RunResult:
        """Probe every active decoy now. Raises ``SelfTestBusyError`` if one is running."""
        if mode not in ("scheduled", "on_demand"):
            raise ValueError("Local runs are scheduled or on_demand")
        if self._run_lock.locked():
            raise SelfTestBusyError("A self-test is already running")
        async with self._run_lock:
            started = self._now()
            targets = await self._targets.targets()
            decoys: list[DecoyResult] = []
            for target in targets:
                decoys.append(await self._probe_local(target))
            await self._fail_repeated_skips(decoys)
            delivery = await self._delivery(mode, delivery_methods)
            result = RunResult(
                mode=mode,
                result=overall_result(decoys, delivery),
                started_at=_iso(started),
                finished_at=_iso(self._now()),
                decoys=decoys,
                delivery=delivery,
                reason=None if targets else "no active decoys",
            )
            await self._record(result)
            return result

    async def _fail_repeated_skips(self, decoys: list[DecoyResult]) -> None:
        """Fail a decoy at stage 1 when the previous local run also skipped it.

        A restart in progress is a skip, not a failure, but a decoy that is
        restarting on every run would otherwise never be proven and never
        raise the run-level alert. App probes cover one decoy and are not
        local runs, so they neither break nor extend a run of skips.
        """
        if not any(decoy.status == "skipped" for decoy in decoys):
            return
        cursor = await self._db.execute(
            """SELECT id, started_at, finished_at, mode, result, detail
               FROM self_test_runs WHERE mode != 'from_app'
               ORDER BY id DESC LIMIT 1"""
        )
        row = await cursor.fetchone()
        if row is None:
            return
        skipped_before = {
            decoy.decoy_id
            for decoy in _run_from_row(row).decoys
            if decoy.skipped_as_restarting
        }
        for decoy in decoys:
            if decoy.status == "skipped" and decoy.decoy_id in skipped_before:
                decoy.status = "failed"
                decoy.last_stage_passed = 0
                decoy.failed_stage = 1
                decoy.reason = SKIPPED_TWICE_REASON

    async def _delivery(
        self, mode: RunMode, methods: list[str] | None
    ) -> list[DeliveryCheck]:
        dispatcher = self._dispatcher
        if dispatcher is None:
            return []
        if mode == "on_demand":
            names = dispatcher.method_names() if methods is None else list(methods)
            checks = []
            for name in names:
                ok, error = await dispatcher.send_test_event(name)
                health = {
                    item["method"]: item for item in await dispatcher.delivery_health()
                }.get(name, {})
                checks.append(
                    DeliveryCheck(
                        method=name,
                        ok=ok,
                        source="test",
                        error=error,
                        last_success_at=health.get("last_success_at"),
                        last_failure_at=health.get("last_failure_at"),
                    )
                )
            return checks
        return [
            DeliveryCheck(
                method=item["method"],
                ok=not item["failing"],
                source="health",
                error=item.get("last_error"),
                last_success_at=item.get("last_success_at"),
                last_failure_at=item.get("last_failure_at"),
            )
            for item in await dispatcher.delivery_health()
        ]

    async def _probe_local(self, target: ProbeTarget) -> DecoyResult:
        def result(
            status: str,
            passed: int,
            failed: int | None = None,
            reason: str | None = None,
        ) -> DecoyResult:
            return DecoyResult(
                decoy_id=target.decoy_id,
                name=target.name,
                decoy_type=target.decoy_type,
                address=target.connect_host,
                port=target.connect_port,
                status=status,  # type: ignore[arg-type]
                last_stage_passed=passed,
                failed_stage=failed,
                reason=reason,
            )

        if target.state == "restarting":
            return result("skipped", 0, reason=target.reason or "decoy restarting")
        if target.state != "ready":
            return result("failed", 0, 1, target.reason or "decoy is not running")

        loop = asyncio.get_running_loop()
        try:
            source_ip = await asyncio.to_thread(
                _route_source_address, target.connect_host, target.connect_port
            )
        except OSError as exc:
            return result("failed", 0, 1, f"no route to the decoy ({type(exc).__name__})")

        family = socket.AF_INET6 if ":" in source_ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setblocking(False)
        ticket: ProbeTicket | None = None
        campaign = None
        try:
            sock.bind((source_ip, 0))
            source_port = int(sock.getsockname()[1])
            baseline = await self._latest_seq()
            if target.campaign_decoy_id is not None:
                campaign = await _CampaignGuard.snapshot(
                    self._db, target.campaign_decoy_id, normalize_ip(source_ip)
                )
            ticket = self._registry.register(
                source_ip=source_ip,
                source_port=source_port,
                decoy_id=target.decoy_id,
            )
            try:
                await asyncio.wait_for(
                    loop.sock_connect(sock, (target.connect_host, target.connect_port)),
                    self._connect_timeout,
                )
            except (TimeoutError, OSError) as exc:
                reason = (
                    "connection timed out"
                    if isinstance(exc, TimeoutError)
                    else f"connection failed ({type(exc).__name__})"
                )
                return await self._recheck(target, result("failed", 0, 1, reason))
            await self._exchange(sock, target)
            sock.close()
            stage = await self._await_evidence(ticket, target.decoy_id, source_port, baseline)
            if stage is None:
                return result("passed", 3)
            failed_stage, reason = stage
            return await self._recheck(
                target, result("failed", failed_stage - 1, failed_stage, reason)
            )
        except TicketError as exc:
            return result("failed", 0, 1, f"could not register the probe ({exc.code})")
        finally:
            sock.close()
            if ticket is not None:
                self._registry.release(ticket)
            if campaign is not None:
                await campaign.restore(self._db)

    async def _exchange(self, sock: socket.socket, target: ProbeTarget) -> None:
        """Send what any client might, and read until the decoy is done.

        The request is a plain ``GET /``. Banner and TLS listeners record it as
        client bytes; HTTP listeners answer it. The probe reads the response
        so the decoy finishes its normal path, and ignores its content.
        """
        loop = asyncio.get_running_loop()
        request = (
            f"GET / HTTP/1.1\r\nHost: {target.connect_host}:{target.connect_port}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        with contextlib.suppress(OSError):
            await loop.sock_sendall(sock, request)
        received = 0
        deadline = loop.time() + self._read_timeout
        while received < _MAX_READ_BYTES:
            remaining = deadline - loop.time()
            if remaining <= 0:
                break
            try:
                chunk = await asyncio.wait_for(loop.sock_recv(sock, 4096), remaining)
            except (TimeoutError, OSError):
                break
            if not chunk:
                break
            received += len(chunk)

    async def _latest_seq(self) -> int:
        cursor = await self._db.execute("SELECT COALESCE(MAX(seq), 0) FROM events")
        row = await cursor.fetchone()
        return int(row[0] or 0)

    async def _trip_event(self, decoy_id: int, source_port: int, baseline: int) -> int | None:
        cursor = await self._db.execute(
            """SELECT seq FROM events
               WHERE seq > ?
                 AND event_type = 'decoy.trip'
                 AND json_extract(payload, '$.source_port') = ?
                 AND json_extract(payload, '$.decoy_id') = ?
               ORDER BY seq LIMIT 1""",
            (baseline, source_port, decoy_id),
        )
        row = await cursor.fetchone()
        return None if row is None else int(row[0])

    async def _await_evidence(
        self,
        ticket: ProbeTicket,
        decoy_id: int,
        source_port: int,
        baseline: int,
        *,
        wait_seconds: float | None = None,
        stage_one_on_no_event: bool = False,
    ) -> tuple[int, str] | None:
        """Return ``None`` when stages 2 and 3 passed, else the failed stage."""
        wait = self._settle_timeout if wait_seconds is None else wait_seconds
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(ticket.done.wait(), wait)
        seq = await self._trip_event(decoy_id, source_port, baseline)
        if seq is None:
            if stage_one_on_no_event:
                return 1, "no connection from the app reached the decoy"
            return 2, "the decoy accepted the connection but no decoy.trip event was recorded"
        outcome = ticket.outcome
        if not ticket.done.is_set() or outcome is None:
            return 3, "the decoy.trip event was recorded but the alert handler did not process it"
        if not outcome.alert_path_reached:
            return 3, outcome.reason or "the alert handler did not reach alert creation"
        if outcome.evidence_row_id is None:
            return 3, "the alert handler wrote no evidence row"
        cursor = await self._db.execute(
            "SELECT self_test, decoy_id FROM decoy_connections WHERE id = ?",
            (outcome.evidence_row_id,),
        )
        row = await cursor.fetchone()
        if row is None or int(row["self_test"]) != 1 or int(row["decoy_id"]) != decoy_id:
            return 3, "the self-test evidence row is missing"
        return None

    async def _recheck(self, target: ProbeTarget, failed: DecoyResult) -> DecoyResult:
        """A decoy that started restarting mid-probe is skipped, not failed."""
        for current in await self._targets.targets():
            if current.decoy_id == target.decoy_id and current.state == "restarting":
                failed.status = "skipped"
                failed.failed_stage = None
                failed.reason = current.reason or "decoy restarting"
        return failed

    # -- From the app ----------------------------------------------------

    async def issue_ticket(
        self,
        *,
        client_host: str,
        fingerprint: str,
        source_port: int,
        decoy_id: int | None = None,
    ) -> TicketGrant:
        """Expect one connection from the app's address and chosen source port."""
        targets = [t for t in await self._targets.targets() if t.state == "ready"]
        if decoy_id is not None:
            targets = [t for t in targets if t.decoy_id == int(decoy_id)]
        if not targets:
            raise TicketError("unknown_decoy", "No active decoy matches that request")
        # The LAN path through proxy ARP and port forwarding is the point of
        # this mode, so a fake host is preferred when the app does not choose.
        target = sorted(
            targets, key=lambda t: (t.decoy_type not in ("mimic", "deep"), t.decoy_id)
        )[0]
        source_ip = normalize_ip(client_host)
        baseline = await self._latest_seq()
        campaign = None
        if target.campaign_decoy_id is not None:
            campaign = await _CampaignGuard.snapshot(
                self._db, target.campaign_decoy_id, source_ip
            )
        ticket = self._registry.register(
            source_ip=source_ip,
            source_port=int(source_port),
            decoy_id=target.decoy_id,
            issued_to=fingerprint,
        )
        issued = self._now()
        self._forget_stale_tickets()
        self._tickets[ticket.nonce] = (target, baseline, issued, campaign, fingerprint)
        return TicketGrant(
            nonce=ticket.nonce,
            decoy_id=target.decoy_id,
            name=target.name,
            address=target.advertised_host,
            port=target.advertised_port,
            expires_at=_iso(issued + timedelta(seconds=self._registry.ttl_seconds)),
        )

    def _forget_stale_tickets(self) -> None:
        """Drop app tickets nobody redeemed within a minute of issue."""
        cutoff = self._now() - timedelta(minutes=1)
        for nonce, context in list(self._tickets.items()):
            if context[2] < cutoff:
                self._tickets.pop(nonce, None)

    async def complete_ticket(
        self,
        nonce: str,
        *,
        fingerprint: str,
        wait_seconds: float | None = None,
    ) -> RunResult:
        """Report the four stages for an app probe and spend the nonce."""
        ticket = self._registry.get(nonce)
        if ticket is not None and ticket.issued_to != fingerprint:
            raise TicketError("wrong_client", "The ticket was issued to another client")
        if ticket is not None:
            remaining = self._registry.seconds_left(ticket)
            wait = self._settle_timeout if wait_seconds is None else wait_seconds
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(ticket.done.wait(), min(wait, remaining))
        context = self._tickets.get(nonce)
        try:
            redeemed: ProbeTicket | None = self._registry.consume(
                nonce, issued_to=fingerprint
            )
        except TicketError as exc:
            # A ticket that expired before its probe arrived still has an
            # answer for the client it was issued to, given once.
            if exc.code != "expired" or context is None or context[4] != fingerprint:
                raise
            redeemed = None
        context = self._tickets.pop(nonce, None)
        if context is None:
            raise TicketError("unknown", "Unknown self-test ticket")
        target, baseline, issued, campaign, _issued_to = context
        try:
            if redeemed is None:
                stage = await self._expired_ticket_stage(target.decoy_id, baseline)
            else:
                stage = await self._await_evidence(
                    redeemed,
                    target.decoy_id,
                    redeemed.source_port,
                    baseline,
                    wait_seconds=0.0,
                    stage_one_on_no_event=True,
                )
        finally:
            if campaign is not None:
                await campaign.restore(self._db)
        decoy = DecoyResult(
            decoy_id=target.decoy_id,
            name=target.name,
            decoy_type=target.decoy_type,
            address=target.advertised_host,
            port=target.advertised_port,
            status="passed" if stage is None else "failed",
            last_stage_passed=3 if stage is None else stage[0] - 1,
            failed_stage=None if stage is None else stage[0],
            reason=None if stage is None else stage[1],
        )
        result = RunResult(
            mode="from_app",
            result="passed" if stage is None else "failed",
            started_at=_iso(issued),
            finished_at=_iso(self._now()),
            decoys=[decoy],
        )
        await self._record(result)
        return result

    async def _expired_ticket_stage(
        self, decoy_id: int, baseline: int
    ) -> tuple[int, str]:
        cursor = await self._db.execute(
            """SELECT 1 FROM events
               WHERE seq > ? AND event_type = 'decoy.trip'
                 AND json_extract(payload, '$.decoy_id') = ?
               LIMIT 1""",
            (baseline, decoy_id),
        )
        if await cursor.fetchone() is None:
            return 1, "no connection from the app reached the decoy before the ticket expired"
        return 3, (
            "the ticket expired before the connection was matched; "
            "it was handled as a real connection"
        )

    # -- Results, alert, and staleness -------------------------------------

    async def _record(self, result: RunResult) -> None:
        async with self._record_lock:
            cursor = await self._db.execute(
                """INSERT INTO self_test_runs
                   (started_at, finished_at, mode, result, detail)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    result.started_at,
                    result.finished_at,
                    result.mode,
                    result.result,
                    json.dumps(result.detail(), sort_keys=True),
                ),
            )
            await self._db.commit()
            result.run_id = cursor.lastrowid
            logger.log(
                logging.WARNING if result.result == "failed" else logging.INFO,
                "Tripwire self-test (%s): %s%s",
                result.mode,
                result.result,
                "" if not result.failing else f" ({len(result.failing)} failing)",
            )
            # An app probe covers one decoy and its user sees the outcome at
            # once, so only full local runs open or resolve the alert.
            if result.mode == "from_app":
                return
            if result.result == "failed":
                await self._alert.raise_failure(
                    reason="failed",
                    failing=result.failing,
                    now=result.finished_at,
                    run_id=result.run_id,
                    last_passed_at=await self._last_passed_at(),
                )
            elif result.result in ("passed", "partial"):
                await self._alert.resolve(now=result.finished_at, run_id=result.run_id)

    async def _last_passed_at(self) -> str | None:
        cursor = await self._db.execute(
            """SELECT finished_at FROM self_test_runs
               WHERE result IN ('passed', 'partial') AND mode != 'from_app'
               ORDER BY id DESC LIMIT 1"""
        )
        row = await cursor.fetchone()
        return None if row is None else row[0]

    async def check_staleness(self) -> None:
        """Raise "not verified" when no full run has passed for 48 hours."""
        last_passed = _parse_iso(await self._last_passed_at())
        since = last_passed or self._started_at
        now = self._now()
        if now - since <= STALE_AFTER:
            return
        await self._alert.raise_failure(
            reason="not verified",
            failing=[],
            now=_iso(now),
            last_passed_at=None if last_passed is None else _iso(last_passed),
        )

    async def tripwire_status(self) -> dict[str, Any]:
        """The ``tripwire`` block of ``GET /system/status``."""
        cursor = await self._db.execute(
            """SELECT id, started_at, finished_at, mode, result, detail
               FROM self_test_runs WHERE mode != 'from_app'
               ORDER BY id DESC LIMIT 1"""
        )
        last = await cursor.fetchone()
        last_passed_at = await self._last_passed_at()
        failing: list[dict[str, Any]] = []
        if last is not None:
            failing = _run_from_row(last).failing
        passed_dt = _parse_iso(last_passed_at)
        since = passed_dt or self._started_at
        return {
            "last_passed_at": last_passed_at,
            "last_run_at": None if last is None else last["started_at"],
            "result": None if last is None else last["result"],
            "failing": failing,
            "stale": self._now() - since > STALE_AFTER,
        }

    async def detailed_status(self) -> dict[str, Any]:
        """Per-decoy verification times, delivery health, and the last runs."""
        summary = await self.tripwire_status()
        cutoff = _iso(self._now() - timedelta(days=_HISTORY_DAYS))
        cursor = await self._db.execute(
            """SELECT id, started_at, finished_at, mode, result, detail
               FROM self_test_runs WHERE started_at >= ?
               ORDER BY id DESC LIMIT ?""",
            (cutoff, _HISTORY_LIMIT),
        )
        runs = [_run_from_row(row) for row in await cursor.fetchall()]
        decoys: dict[int, dict[str, Any]] = {}
        for target in await self._targets.targets():
            decoys[target.decoy_id] = {
                "decoy_id": target.decoy_id,
                "name": target.name,
                "decoy_type": target.decoy_type,
                "address": target.advertised_host,
                "port": target.advertised_port,
                "last_verified_at": None,
                "lan_verified_at": None,
                "last_result": None,
                "failed_stage": None,
                "reason": None,
            }
        for run in runs:
            for decoy in run.decoys:
                entry = decoys.get(decoy.decoy_id)
                if entry is None:
                    continue
                if run.mode == "from_app":
                    if decoy.status == "passed" and entry["lan_verified_at"] is None:
                        entry["lan_verified_at"] = run.finished_at
                    continue
                if entry["last_result"] is None:
                    entry["last_result"] = decoy.status
                    entry["failed_stage"] = decoy.failed_stage
                    entry["reason"] = decoy.reason
                if decoy.status == "passed" and entry["last_verified_at"] is None:
                    entry["last_verified_at"] = run.finished_at
        last_run = next((run for run in runs if run.mode != "from_app"), None)
        return {
            **summary,
            "stale_after_hours": int(STALE_AFTER.total_seconds() // 3600),
            "warn_after_hours": int(WARN_AFTER.total_seconds() // 3600),
            "decoys": list(decoys.values()),
            "delivery": (
                [] if self._dispatcher is None else await self._dispatcher.delivery_health()
            ),
            "last_run": None if last_run is None else last_run.to_dict(),
            "next_scheduled_at": _iso(self.next_scheduled_after(self._now())),
        }

    # -- Schedule --------------------------------------------------------

    def next_scheduled_after(self, moment: datetime) -> datetime:
        minute = daily_minute_for(self._sensor_id)
        day = moment.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        candidate = day + timedelta(minutes=minute)
        if candidate <= moment:
            candidate += timedelta(days=1)
        return candidate

    async def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._loop(), name="tripwire-self-test")

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is None:
            return
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def _scheduled_run(self) -> None:
        try:
            await self.run(mode="scheduled")
        except SelfTestBusyError:
            logger.info("Scheduled tripwire self-test skipped: a run is in progress")
        except Exception:
            logger.exception("Scheduled tripwire self-test failed to run")

    async def _loop(self) -> None:
        await asyncio.sleep(self._startup_delay)
        await self._scheduled_run()
        next_run = self.next_scheduled_after(self._now())
        while True:
            now = self._now()
            if now >= next_run:
                await self._scheduled_run()
                next_run = self.next_scheduled_after(self._now())
            try:
                await self.check_staleness()
            except Exception:
                logger.exception("Tripwire self-test staleness check failed")
            wait = min(
                self._staleness_interval,
                max(1.0, (next_run - self._now()).total_seconds()),
            )
            await asyncio.sleep(wait)


def _run_from_row(row: Any) -> RunResult:
    try:
        detail = json.loads(row["detail"])
    except (json.JSONDecodeError, TypeError, ValueError):
        detail = {}
    if not isinstance(detail, dict):
        detail = {}
    decoys = [
        DecoyResult.from_dict(item)
        for item in detail.get("decoys", [])
        if isinstance(item, dict) and "decoy_id" in item
    ]
    delivery = [
        DeliveryCheck(
            method=str(item.get("method")),
            ok=bool(item.get("ok")),
            source=item.get("source", "health"),
            error=item.get("error"),
            last_success_at=item.get("last_success_at"),
            last_failure_at=item.get("last_failure_at"),
        )
        for item in detail.get("delivery", [])
        if isinstance(item, dict)
    ]
    return RunResult(
        mode=row["mode"],
        result=row["result"],
        started_at=row["started_at"],
        finished_at=row["finished_at"] or row["started_at"],
        decoys=decoys,
        delivery=delivery,
        reason=detail.get("reason"),
        run_id=int(row["id"]),
    )


class _CampaignGuard:
    """Put back the campaign row a probe advanced, from the control surface.

    The Studio Build Mac grades each request into a per-source campaign before
    the alert handler sees it, and the decoy must not branch on the probe
    registry. The guard snapshots the probe source's row before the probe and,
    afterwards, restores it only if exactly the probe's observation happened.
    Anything more means the same source also did something real in that
    window, and the evidence is left alone.
    """

    _COLUMNS = (
        "intent", "stage", "scores_json", "observation_count", "last_seen_at",
    )

    def __init__(self, decoy_id: int, source_ip: str, before: dict[str, Any] | None) -> None:
        self._decoy_id = decoy_id
        self._source_ip = source_ip
        self._before = before

    @classmethod
    async def snapshot(cls, db: Any, decoy_id: int, source_ip: str) -> _CampaignGuard:
        return cls(decoy_id, source_ip, await cls._row(db, decoy_id, source_ip))

    @classmethod
    async def _row(cls, db: Any, decoy_id: int, source_ip: str) -> dict[str, Any] | None:
        cursor = await db.execute(
            """SELECT intent, stage, scores_json, observation_count, last_seen_at
               FROM deception_campaigns WHERE decoy_id = ? AND source_ip = ?""",
            (decoy_id, source_ip),
        )
        row = await cursor.fetchone()
        return None if row is None else {column: row[column] for column in cls._COLUMNS}

    async def restore(self, db: Any) -> None:
        try:
            if self._before is None:
                await db.execute(
                    """DELETE FROM deception_campaigns
                       WHERE decoy_id = ? AND source_ip = ? AND observation_count = 1""",
                    (self._decoy_id, self._source_ip),
                )
            else:
                before = self._before
                cursor = await db.execute(
                    """UPDATE deception_campaigns
                       SET intent = ?, stage = ?, scores_json = ?,
                           observation_count = ?, last_seen_at = ?
                       WHERE decoy_id = ? AND source_ip = ?
                         AND observation_count = ?""",
                    (
                        before["intent"],
                        before["stage"],
                        before["scores_json"],
                        before["observation_count"],
                        before["last_seen_at"],
                        self._decoy_id,
                        self._source_ip,
                        int(before["observation_count"]) + 1,
                    ),
                )
                if cursor.rowcount == 0:
                    after = await self._row(db, self._decoy_id, self._source_ip)
                    if after != before:
                        logger.warning(
                            "Kept a campaign the self-test probe shared with other "
                            "activity from the same source"
                        )
            await db.commit()
        except Exception:
            logger.exception("Could not restore a campaign after a self-test probe")


def is_same_host(client_host: str | None, server_host: str | None = None) -> bool:
    """Whether an API caller is on the sensor host itself.

    Loopback is the sensor host. So is a caller whose address equals the
    address it reached the sensor on: a Mac connecting to its own LAN address
    is its own source. Either way, its probe would not cross the LAN path.
    """
    if not client_host:
        return True
    try:
        address = ipaddress.ip_address(normalize_ip(client_host))
    except ValueError:
        return True
    if address.is_loopback or address.is_unspecified:
        return True
    return server_host is not None and normalize_ip(server_host) == str(address)
