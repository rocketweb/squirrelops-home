"""Scout scheduler — runs deep service fingerprinting on a background timer.

Scouting is heavier than port scanning (probes HTTP, TLS, and protocol
banners on every open port), so it runs on its own timer rather than
in the scan loop. Subscribes to ``system.scan_complete`` events to
pick up fresh port data, then scouts after a configurable delay.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import aiosqlite

from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.types import EventType
from squirrelops_home_sensor.scouts.engine import ScoutEngine

logger = logging.getLogger("squirrelops_home_sensor.scouts")
SCHEDULER_STOP_TIMEOUT_SECONDS = 10.0

# The open ports scouts may turn into mimic templates. Scouts mirrors what a
# real device offers onto a decoy, so this set decides which services a mimic
# can present to an attacker. It is the scan list as it stood before the scan
# grew to cover every risk rule and drift class (issue #120), plus FTP (21),
# which a deception review admitted: a mimic replays a single-line FTP greeting
# byte for byte, at the same parity as SSH. The scan also probes Telnet, MySQL,
# PostgreSQL and Android Debug Bridge for alerting. A mimic cannot answer those
# convincingly yet, so they stay out until each has a protocol responder and
# its own review (squirrelops/docs/deception-integrity.md).
SCOUT_SOURCE_PORTS: frozenset[int] = frozenset({
    21, 22, 53, 80, 443, 445, 548, 554, 631, 993, 995,
    3000, 3001, 3389, 5000, 5173, 5353, 5900,
    8000, 8080, 8123, 8443, 8888, 9090, 49152,
})


class ScoutScheduler:
    """Manages periodic scouting of all discovered devices.

    Parameters
    ----------
    engine:
        The ScoutEngine that performs the actual probing.
    db:
        Database connection for querying device/port data.
    event_bus:
        Event bus for subscribing to scan-complete events.
    interval_minutes:
        Minutes between scout cycles. Set to 0 to disable automatic scouting.
    initial_delay_seconds:
        Seconds to wait after first scan-complete before scouting.
    """

    def __init__(
        self,
        engine: ScoutEngine,
        db: aiosqlite.Connection,
        event_bus: EventBus,
        interval_minutes: int = 30,
        initial_delay_seconds: float = 30.0,
        post_scout_hook: Callable[[], Awaitable[int]] | None = None,
    ) -> None:
        self._engine = engine
        self._db = db
        self._event_bus = event_bus
        self._interval_minutes = interval_minutes
        self._initial_delay = initial_delay_seconds
        self._task: asyncio.Task[None] | None = None
        self._shutdown = asyncio.Event()
        self._run_now_event = asyncio.Event()
        self._first_scan_received = asyncio.Event()
        self._subscription = None
        self._last_scout_at: datetime | None = None
        self._last_scout_duration_ms: int | None = None
        self._total_profiles: int = 0
        self._cycle_lock = asyncio.Lock()
        self._is_scouting = False
        self._post_scout_hook = post_scout_hook
        self._last_mimics_deployed = 0
        self._last_deployment_error: str | None = None
        self._cycle_hooks: list[tuple[str, Callable[[], Awaitable[object]]]] = []

    @property
    def last_scout_at(self) -> datetime | None:
        """When the last scout cycle completed."""
        return self._last_scout_at

    @property
    def last_scout_duration_ms(self) -> int | None:
        """Duration of the last scout cycle in milliseconds."""
        return self._last_scout_duration_ms

    @property
    def total_profiles(self) -> int:
        """Total profiles created in the last scout run."""
        return self._total_profiles

    @property
    def interval_minutes(self) -> int:
        """Configured interval between scout cycles."""
        return self._interval_minutes

    @property
    def is_running(self) -> bool:
        """Whether the scheduler is currently running."""
        return self._task is not None and not self._task.done()

    @property
    def is_scouting(self) -> bool:
        """Whether a scout cycle is actively probing or deploying."""
        return self._is_scouting

    @property
    def handles_mimic_deployment(self) -> bool:
        """Whether scout cycles also reconcile/deploy mimics."""
        return self._post_scout_hook is not None

    @property
    def last_mimics_deployed(self) -> int:
        return self._last_mimics_deployed

    @property
    def last_deployment_error(self) -> str | None:
        return self._last_deployment_error

    def set_post_scout_hook(
        self,
        hook: Callable[[], Awaitable[int]] | None,
    ) -> None:
        """Set the post-scout conflict reconciliation/deployment callback."""
        self._post_scout_hook = hook

    def add_cycle_hook(self, name: str, hook: Callable[[], Awaitable[object]]) -> None:
        """Run ``hook`` after every scheduled scout cycle, on the same interval.

        Hooks run outside the cycle lock, in order, after mimic
        reconciliation. A hook that raises is logged and does not stop the
        loop. A manual ``run_now`` does not run them, so the API call that
        triggers it never waits on a hook. Hooks see nothing scouting
        produces and change nothing an attacker can observe; the internet
        exposure audit is the one user.
        """
        self._cycle_hooks.append((name, hook))

    async def start(self) -> None:
        """Start the scout scheduler as a background asyncio task."""
        if self.is_running:
            return
        if self._interval_minutes <= 0:
            logger.info("Scout scheduler disabled (interval=0)")
            return

        self._shutdown.clear()
        self._subscription = self._event_bus.subscribe(
            [EventType.SYSTEM_SCAN_COMPLETE],
            self._on_scan_complete,
        )
        self._task = asyncio.create_task(self._run_loop())
        logger.info(
            "Scout scheduler started (interval=%dm, initial_delay=%.0fs)",
            self._interval_minutes,
            self._initial_delay,
        )

    async def reconfigure(self, interval_minutes: int) -> None:
        """Apply a new profile interval to the live scheduler.

        The background loop snapshots its timeout on each iteration, so merely
        mutating ``_interval_minutes`` can leave the old profile active for up
        to an hour. Restarting the loop makes the new interval (including
        ``0`` for Lite) effective immediately.
        """
        if interval_minutes < 0:
            raise ValueError("Scout interval cannot be negative")
        if interval_minutes == self._interval_minutes:
            return

        was_running = self.is_running
        if was_running:
            await self.stop()

        self._interval_minutes = interval_minutes
        if interval_minutes > 0:
            await self.start()

    async def stop(self) -> None:
        """Stop the scheduler."""
        self._shutdown.set()
        if self._subscription is not None:
            self._event_bus.unsubscribe(self._subscription)
            self._subscription = None
        task = self._task
        self._task = None
        if task is not None:
            try:
                await asyncio.wait_for(
                    asyncio.shield(task),
                    timeout=SCHEDULER_STOP_TIMEOUT_SECONDS,
                )
            except TimeoutError:
                logger.warning(
                    "Scout scheduler did not stop in %.0fs; cancelling it",
                    SCHEDULER_STOP_TIMEOUT_SECONDS,
                )
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            except asyncio.CancelledError:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                raise
        logger.info("Scout scheduler stopped")

    async def run_now(self) -> int:
        """Trigger an immediate scout cycle. Returns profile count."""
        return await self._run_scout_cycle()

    async def _on_scan_complete(self, event: dict) -> None:
        """Handle scan-complete events to know when port data is fresh."""
        if not self._first_scan_received.is_set():
            self._first_scan_received.set()
            logger.debug("First scan-complete received, scout will start after delay")

    async def _run_loop(self) -> None:
        """Main scheduler loop."""
        # Wait for the first scan to complete so we have port data
        while not self._shutdown.is_set():
            try:
                await asyncio.wait_for(
                    self._first_scan_received.wait(),
                    timeout=5.0,
                )
                break
            except TimeoutError:
                if self._shutdown.is_set():
                    return

        # Initial delay after first scan
        try:
            await asyncio.wait_for(
                self._shutdown.wait(),
                timeout=self._initial_delay,
            )
            return  # Shutdown during initial delay
        except TimeoutError:
            pass

        # Run scout cycles
        while not self._shutdown.is_set():
            try:
                await self._run_scout_cycle()
            except Exception:
                logger.exception("Scout cycle failed")
            await self._run_cycle_hooks()

            # Wait for interval or manual trigger
            interval_seconds = self._interval_minutes * 60
            try:
                # Use asyncio.wait to handle either shutdown or manual trigger
                done, _ = await asyncio.wait(
                    [
                        asyncio.create_task(self._shutdown.wait()),
                        asyncio.create_task(self._run_now_event.wait()),
                    ],
                    timeout=interval_seconds,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                # Cancel remaining tasks
                for task in _:
                    task.cancel()

                if self._shutdown.is_set():
                    return
                if self._run_now_event.is_set():
                    self._run_now_event.clear()
            except TimeoutError:
                pass

        logger.info("Scout scheduler loop ended")

    async def _run_cycle_hooks(self) -> None:
        for name, hook in list(self._cycle_hooks):
            if self._shutdown.is_set():
                return
            try:
                await hook()
            except Exception:
                logger.exception("Scout cycle hook %s failed", name)

    async def _run_scout_cycle(self) -> int:
        """Execute a single scout cycle across all devices with open ports."""
        async with self._cycle_lock:
            self._is_scouting = True
            try:
                return await self._execute_scout_cycle()
            finally:
                self._is_scouting = False

    async def _execute_scout_cycle(self) -> int:
        """Run one serialized scout cycle."""
        start = time.monotonic()
        logger.info("Starting scout cycle")

        # Query all devices with open ports
        device_ports = await self._get_device_ports()
        if not device_ports:
            logger.info("No devices with open ports to scout")
        else:
            total_ports = sum(len(ports) for ports in device_ports.values())
            logger.info(
                "Scouting %d devices with %d total ports",
                len(device_ports),
                total_ports,
            )

        # Even an empty result is authoritative when the inventory query
        # succeeded: it must remove historical profiles for closed ports and
        # offline devices. If the inventory query raises, this call is skipped
        # and the last known-good scout state remains untouched.
        count = await self._engine.scout_all(device_ports)

        elapsed_ms = int((time.monotonic() - start) * 1000)
        self._last_scout_at = datetime.now(UTC)
        self._last_scout_duration_ms = elapsed_ms
        self._total_profiles = count
        await self._run_post_scout_hook()

        logger.info(
            "Scout cycle complete: %d profiles in %dms",
            count,
            elapsed_ms,
        )
        return count

    async def _run_post_scout_hook(self) -> None:
        """Run mimic reconciliation after both automatic and manual scouts."""
        self._last_mimics_deployed = 0
        self._last_deployment_error = None
        if self._post_scout_hook is None:
            return
        try:
            self._last_mimics_deployed = await self._post_scout_hook()
        except Exception as exc:
            self._last_deployment_error = str(exc)
            logger.exception("Post-scout mimic reconciliation failed")

    async def _get_device_ports(self) -> dict[tuple[int, str], list[int]]:
        """Query database for all devices with open ports.

        Returns a mapping of (device_id, ip_address) -> [port_numbers].
        Only ports in ``SCOUT_SOURCE_PORTS`` are returned.
        """
        allowed = sorted(SCOUT_SOURCE_PORTS)
        placeholders = ",".join("?" for _ in allowed)
        cursor = await self._db.execute(
            f"""SELECT d.id, d.ip_address, p.port
               FROM devices d
               JOIN device_open_ports p ON p.device_id = d.id
               WHERE d.is_online = 1
                 AND p.port IN ({placeholders})
               ORDER BY d.id, p.port""",
            allowed,
        )
        rows = await cursor.fetchall()

        result: dict[tuple[int, str], list[int]] = {}
        for row in rows:
            key = (row["id"], row["ip_address"])
            result.setdefault(key, []).append(row["port"])

        return result
