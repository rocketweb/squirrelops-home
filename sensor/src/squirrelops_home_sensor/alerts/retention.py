"""Alert retention -- 90-day rolling purge of aged-out records.

Runs as a daily background task. Purges:
  - ``home_alerts`` older than retention period (preserves alerts in active incidents)
  - ``events`` older than retention period
  - ``decoy_connections`` older than retention period
  - ``canary_observations`` older than retention period
  - ``incidents`` that are closed and older than retention period
  - tripwire self-test evidence (``decoy_connections.self_test = 1``) after
    seven days, and ``self_test_runs`` older than the retention period

Active incidents and their linked alerts are always preserved regardless
of age. Sequence numbers (events.seq) and alert, incident, and delivery
ids are never reused: those tables use AUTOINCREMENT (migration V26).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import aiosqlite

from squirrelops_home_sensor.db.coordinator import transaction

logger = logging.getLogger(__name__)
_DAILY_INTERVAL_SECONDS = 24 * 60 * 60
# Self-test evidence proves the alert path worked. It is not forensic
# evidence of anyone, so it is kept only long enough to explain a recent run.
SELF_TEST_EVIDENCE_DAYS = 7


@dataclass
class PurgeResult:
    """Summary of a single purge run."""

    alerts_purged: int = 0
    events_purged: int = 0
    decoy_connections_purged: int = 0
    canary_observations_purged: int = 0
    name_probe_observations_purged: int = 0
    device_port_events_purged: int = 0
    incidents_purged: int = 0
    self_test_connections_purged: int = 0
    self_test_runs_purged: int = 0
    source_samples_purged: int = 0

    @property
    def total_purged(self) -> int:
        return (
            self.alerts_purged
            + self.events_purged
            + self.decoy_connections_purged
            + self.canary_observations_purged
            + self.name_probe_observations_purged
            + self.device_port_events_purged
            + self.incidents_purged
            + self.self_test_connections_purged
            + self.self_test_runs_purged
            + self.source_samples_purged
        )


class AlertRetentionService:
    """Purges aged-out records from the database.

    Parameters
    ----------
    db:
        An open aiosqlite connection.
    retention_days:
        Number of days to retain records (default 90).
    clock:
        Returns the current UTC time. Injected by tests.
    """

    def __init__(
        self,
        *,
        db: aiosqlite.Connection,
        retention_days: int = 90,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not 1 <= retention_days <= 3650:
            raise ValueError("retention_days must be between 1 and 3650")
        self._db = db
        self._retention_days = retention_days
        self._clock: Callable[[], datetime] = clock or (lambda: datetime.now(UTC))

    async def purge(self) -> PurgeResult:
        """Execute the retention purge. Returns a summary of purged counts.

        Order of operations matters -- alerts are purged before incidents
        to respect foreign key relationships.
        """
        now = self._clock()
        cutoff = now - timedelta(days=self._retention_days)
        cutoff_str = _format_iso(cutoff)
        self_test_cutoff_str = _format_iso(
            now - timedelta(days=SELF_TEST_EVIDENCE_DAYS)
        )

        result = PurgeResult()
        # One write transaction: a purge applies whole or not at all, and no
        # other writer's work is committed or rolled back with it.
        async with transaction(self._db, label="retention purge"):
            result.alerts_purged = await self._purge_alerts(cutoff_str)
            result.incidents_purged = await self._purge_incidents(cutoff_str)
            result.self_test_connections_purged = (
                await self._purge_self_test_connections(self_test_cutoff_str)
            )
            result.self_test_runs_purged = await self._purge_self_test_runs(
                cutoff_str
            )
            result.decoy_connections_purged = await self._purge_decoy_connections(
                cutoff_str
            )
            result.canary_observations_purged = (
                await self._purge_canary_observations(cutoff_str)
            )
            result.name_probe_observations_purged = (
                await self._purge_name_probe_observations(cutoff_str)
            )
            result.device_port_events_purged = (
                await self._purge_device_port_events(cutoff_str)
            )
            # An unsuccessful refresh never extends the life of old content.
            removed = await self._db.execute(
                "DELETE FROM service_captures WHERE COALESCE(captured_at, attempted_at) < ?",
                (cutoff.isoformat(),),
            )
            observations = await self._db.execute(
                "DELETE FROM host_observations WHERE observed_at < ?", (cutoff.isoformat(),),
            )
            result.source_samples_purged = removed.rowcount + observations.rowcount
            await self._detach_old_event_references(cutoff_str)
            result.events_purged = await self._purge_events(cutoff_str)

        if result.total_purged > 0:
            logger.info(
                "Retention purge complete: %d total records purged "
                "(alerts=%d, events=%d, connections=%d, observations=%d, "
                "name_probe_observations=%d, port_events=%d, incidents=%d, "
                "self-test evidence=%d, self-test runs=%d, source samples=%d)",
                result.total_purged,
                result.alerts_purged,
                result.events_purged,
                result.decoy_connections_purged,
                result.canary_observations_purged,
                result.name_probe_observations_purged,
                result.device_port_events_purged,
                result.incidents_purged,
                result.self_test_connections_purged,
                result.self_test_runs_purged,
                result.source_samples_purged,
            )

        return result

    async def _purge_alerts(self, cutoff_str: str) -> int:
        """Purge alerts older than cutoff, preserving those linked to
        active incidents and those with a notice still owed to a delivery
        method (queued, being sent, held, or in an alert event the outbox has
        not read yet): deleting one would cancel the notice without telling
        anyone. A notice is delivered, or reported and finished,
        within 24 hours, and the next purge removes the alert."""
        await self._db.execute(
            """UPDATE security_insight_state
               SET alert_id = NULL
               WHERE alert_id IN (
                   SELECT id
                   FROM home_alerts
                   WHERE created_at < ?
                     AND (
                         incident_id IS NULL
                         OR incident_id NOT IN (
                             SELECT id FROM incidents WHERE status = 'active'
                         )
                     )
                     AND id NOT IN (SELECT alert_id FROM alert_deliveries
                                    WHERE state IN ('pending', 'sending'))
                     AND id NOT IN (SELECT alert_id FROM alert_delivery_held)
                     AND id NOT IN (SELECT json_extract(payload, '$.id') FROM events
                                    WHERE event_type IN ('alert.new', 'alert.updated')
                                      AND seq > (SELECT COALESCE(MAX(last_seq), 0)
                                                 FROM alert_delivery_watermark)
                                      AND json_valid(payload))
               )""",
            (cutoff_str,),
        )
        cursor = await self._db.execute(
            """DELETE FROM home_alerts
               WHERE created_at < ?
                 AND (
                     incident_id IS NULL
                     OR incident_id NOT IN (
                         SELECT id FROM incidents WHERE status = 'active'
                     )
                 )
                 AND id NOT IN (SELECT alert_id FROM alert_deliveries
                                WHERE state IN ('pending', 'sending'))
                 AND id NOT IN (SELECT alert_id FROM alert_delivery_held)
                 AND id NOT IN (SELECT json_extract(payload, '$.id') FROM events
                                WHERE event_type IN ('alert.new', 'alert.updated')
                                  AND seq > (SELECT COALESCE(MAX(last_seq), 0)
                                             FROM alert_delivery_watermark)
                                  AND json_valid(payload))""",
            (cutoff_str,),
        )
        return cursor.rowcount

    async def _purge_incidents(self, cutoff_str: str) -> int:
        """Purge closed incidents older than cutoff.

        Active incidents are never purged regardless of age.
        Child alerts must be purged first (handled by _purge_alerts).
        """
        cursor = await self._db.execute(
            """DELETE FROM incidents
               WHERE status = 'closed'
                 AND closed_at < ?""",
            (cutoff_str,),
        )
        return cursor.rowcount

    async def _purge_events(self, cutoff_str: str) -> int:
        """Purge events older than cutoff.

        Referencing child history is purged or detached first. Sequence
        numbers are never reused (AUTOINCREMENT). The delivery outbox reads
        alert events from this log: one it has not read yet (after its
        watermark), one a queued delivery still has to render, or a held one
        still to be queued is kept until the outbox is done with it.
        """
        cursor = await self._db.execute(
            """DELETE FROM events WHERE created_at < ?
                 AND (event_type NOT IN ('alert.new', 'alert.updated')
                      OR seq <= (SELECT COALESCE(MAX(last_seq), 0)
                                 FROM alert_delivery_watermark))
                 AND seq NOT IN (SELECT event_seq FROM alert_deliveries
                                 WHERE state IN ('pending', 'sending'))
                 AND seq NOT IN (SELECT seq FROM alert_delivery_held)""",
            (cutoff_str,),
        )
        return cursor.rowcount

    async def _detach_old_event_references(self, cutoff_str: str) -> None:
        """Detach retained records from events that are about to age out.

        These references are optional provenance. A recent record or an alert
        preserved by an active incident may outlive the event it references.
        Clearing the nullable foreign keys preserves that retained record
        while allowing the event retention boundary to be enforced.
        """
        for table in (
            "home_alerts",
            "decoy_connections",
            "canary_observations",
        ):
            await self._db.execute(
                f"""UPDATE {table}
                    SET event_seq = NULL
                    WHERE event_seq IN (
                        SELECT seq FROM events WHERE created_at < ?
                    )""",
                (cutoff_str,),
            )

    async def _purge_decoy_connections(self, cutoff_str: str) -> int:
        """Purge decoy connection records older than cutoff."""
        cursor = await self._db.execute(
            "DELETE FROM decoy_connections WHERE timestamp < ?",
            (cutoff_str,),
        )
        return cursor.rowcount

    async def _purge_self_test_connections(self, cutoff_str: str) -> int:
        """Purge tripwire self-test evidence older than seven days."""
        cursor = await self._db.execute(
            "DELETE FROM decoy_connections WHERE self_test = 1 AND timestamp < ?",
            (cutoff_str,),
        )
        return cursor.rowcount

    async def _purge_self_test_runs(self, cutoff_str: str) -> int:
        """Purge self-test run records older than the retention period."""
        cursor = await self._db.execute(
            "DELETE FROM self_test_runs WHERE started_at < ?",
            (cutoff_str,),
        )
        return cursor.rowcount

    async def _purge_canary_observations(self, cutoff_str: str) -> int:
        """Purge canary observation records older than cutoff."""
        cursor = await self._db.execute(
            "DELETE FROM canary_observations WHERE observed_at < ?",
            (cutoff_str,),
        )
        return cursor.rowcount

    async def _purge_name_probe_observations(self, cutoff_str: str) -> int:
        """Purge name-probe observations, and the names they hold, older than cutoff."""
        cursor = await self._db.execute(
            "DELETE FROM name_probe_observations WHERE probed_at < ?",
            (cutoff_str,),
        )
        return cursor.rowcount

    async def _purge_device_port_events(self, cutoff_str: str) -> int:
        """Purge recorded port changes older than cutoff.

        A flapping port records a change every scan, so the history needs the
        same bound as the alerts it is evidence for.
        """
        cursor = await self._db.execute(
            "DELETE FROM device_port_events WHERE observed_at < ?",
            (cutoff_str,),
        )
        return cursor.rowcount


class AlertRetentionScheduler:
    """Run retention immediately at startup and once per day thereafter.

    Each purge is one write transaction on the sensor's shared connection
    (see ``db/coordinator.py``): no other writer can commit part of it or
    roll it back.
    """

    def __init__(
        self,
        *,
        db: aiosqlite.Connection,
        retention_days: int = 90,
        interval_seconds: float = _DAILY_INTERVAL_SECONDS,
    ) -> None:
        if interval_seconds <= 0:
            raise ValueError("interval_seconds must be positive")
        if not 1 <= retention_days <= 3650:
            raise ValueError("retention_days must be between 1 and 3650")
        self._db = db
        self._retention_days = retention_days
        self._interval_seconds = interval_seconds
        self._shutdown = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    @property
    def is_running(self) -> bool:
        """Whether the scheduler currently owns a live task."""
        return self._task is not None and not self._task.done()

    async def start(self) -> None:
        """Start the scheduler once; repeated calls are harmless."""
        if self.is_running:
            return
        self._shutdown.clear()
        self._task = asyncio.create_task(
            self._run(),
            name="alert-retention",
        )

    async def stop(self) -> None:
        """Wake and join the scheduler before its database can be removed."""
        task = self._task
        if task is None:
            return
        self._shutdown.set()
        try:
            await task
        finally:
            self._task = None

    async def _run(self) -> None:
        while not self._shutdown.is_set():
            try:
                await self._purge_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception(
                    "Alert retention purge failed; retrying at the next interval"
                )

            try:
                await asyncio.wait_for(
                    self._shutdown.wait(),
                    timeout=self._interval_seconds,
                )
            except TimeoutError:
                continue

    async def _purge_once(self) -> PurgeResult:
        service = AlertRetentionService(
            db=self._db,
            retention_days=self._retention_days,
        )
        return await service.purge()


def _format_iso(dt: datetime) -> str:
    """Format a datetime as ISO 8601 with millisecond precision and Z suffix."""
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
