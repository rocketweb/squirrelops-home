"""The one ``system.tripwire_failed`` alert, opened and resolved by self-test runs.

One open alert at a time through ``issue_key = 'tripwire:self-test'``. It is
open while ``device_count > 0`` (the number of failing items) and resolved by
setting ``device_count = 0`` and marking it read and actioned, the same shape
as the grouped ARP-identity alert. A later failure opens a new row.
"""

from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from typing import Any

from squirrelops_home_sensor.alerts.types import AlertType, severity_for_alert_type

logger = logging.getLogger(__name__)

ISSUE_KEY = "tripwire:self-test"

_RISK = (
    "A decoy that cannot raise an alert gives a false sense of coverage. "
    "Until this is fixed, an intruder touching the decoys listed here may "
    "not be reported."
)
_REMEDIATION = (
    "Open Detection in the app and run the self-test again. Restart the "
    "failing decoy, or restart the sensor if the alert path itself failed. "
    "If it keeps failing, collect a diagnostics bundle."
)


def _failing_summary(failing: list[dict[str, Any]]) -> str:
    parts: list[str] = []
    for item in failing:
        label = item.get("name") or item.get("method") or "decoy"
        stage = item.get("stage_name") or f"stage {item.get('stage')}"
        parts.append(f"{label} ({stage})")
    return ", ".join(parts)


def _explanation(reason: str, failing: list[dict[str, Any]]) -> str:
    if reason == "not verified":
        return (
            "No detection self-test has passed in 48 hours, so nothing has "
            "proven that a decoy connection still becomes an alert."
        )
    lines = []
    for item in failing:
        label = item.get("name") or item.get("method") or "decoy"
        stage = item.get("stage_name") or f"stage {item.get('stage')}"
        why = item.get("reason") or "failed"
        lines.append(f"{label} failed at {stage}: {why}")
    return "; ".join(lines)


class TripwireAlert:
    def __init__(self, *, db: Any, event_bus: Any) -> None:
        self._db = db
        self._bus = event_bus

    @asynccontextmanager
    async def _serialized(self):
        serialized = getattr(self._bus, "serialized", None)
        if serialized is None:
            yield
            return
        async with serialized():
            yield

    async def _open_row(self) -> Any | None:
        cursor = await self._db.execute(
            """SELECT * FROM home_alerts
               WHERE alert_type = ? AND issue_key = ? AND device_count > 0
               ORDER BY id DESC LIMIT 1""",
            (AlertType.SYSTEM_TRIPWIRE_FAILED.value, ISSUE_KEY),
        )
        return await cursor.fetchone()

    async def has_open(self) -> bool:
        return await self._open_row() is not None

    async def raise_failure(
        self,
        *,
        reason: str,
        failing: list[dict[str, Any]],
        now: str,
        run_id: int | None = None,
        last_passed_at: str | None = None,
    ) -> None:
        """Open the alert, or update the open one when what is failing changed."""
        severity = severity_for_alert_type(AlertType.SYSTEM_TRIPWIRE_FAILED).value
        if reason == "not verified":
            title = "Detection not verified for 48 hours"
        elif len(failing) == 1:
            title = f"Detection self-test failed: {_failing_summary(failing)}"
        else:
            title = f"Detection self-test failed for {len(failing)} items"
        detail = {
            "issue_key": ISSUE_KEY,
            "reason": reason,
            "failing": failing,
            "summary": _failing_summary(failing) if failing else None,
            "explanation": _explanation(reason, failing),
            "run_id": run_id,
            "last_passed_at": last_passed_at,
        }
        count = max(1, len(failing))
        pending: tuple[str, dict[str, Any]] | None = None

        async with self._serialized():
            existing = await self._open_row()
            try:
                if existing is None:
                    cursor = await self._db.execute(
                        """INSERT INTO home_alerts
                           (alert_type, severity, title, detail, issue_key,
                            device_count, risk_description, remediation, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            AlertType.SYSTEM_TRIPWIRE_FAILED.value,
                            severity,
                            title,
                            json.dumps(detail, sort_keys=True),
                            ISSUE_KEY,
                            count,
                            _RISK,
                            _REMEDIATION,
                            now,
                        ),
                    )
                    alert_id = cursor.lastrowid
                    if alert_id is None:
                        raise RuntimeError("Tripwire alert insert did not return an id")
                    pending = ("alert.new", self._event(alert_id, severity, title, now, detail, count, None, None))
                else:
                    previous = _decode(existing["detail"])
                    if (
                        previous.get("reason") == reason
                        and _identity(previous.get("failing")) == _identity(failing)
                    ):
                        # Same failure on a later run: refresh evidence quietly.
                        await self._db.execute(
                            "UPDATE home_alerts SET detail = ? WHERE id = ?",
                            (json.dumps(detail, sort_keys=True), existing["id"]),
                        )
                    elif reason == "not verified" and previous.get("reason") != "not verified":
                        # A concrete failure already explains the silence.
                        return
                    else:
                        await self._db.execute(
                            """UPDATE home_alerts
                               SET title = ?, detail = ?, device_count = ?, read_at = NULL
                               WHERE id = ?""",
                            (
                                title,
                                json.dumps(detail, sort_keys=True),
                                count,
                                existing["id"],
                            ),
                        )
                        pending = (
                            "alert.updated",
                            self._event(
                                existing["id"], existing["severity"], title,
                                existing["created_at"], detail, count, None,
                                existing["actioned_at"],
                            ),
                        )
                await self._db.commit()
            except Exception:
                await self._db.rollback()
                raise

        if pending is not None:
            await self._bus.publish(pending[0], pending[1], source_id=f"issue:{ISSUE_KEY}")
            logger.warning("Tripwire self-test alert: %s", title)

    async def resolve(self, *, now: str, run_id: int | None = None) -> None:
        pending: dict[str, Any] | None = None
        async with self._serialized():
            existing = await self._open_row()
            if existing is None:
                return
            detail = _decode(existing["detail"])
            if detail.get("failing"):
                detail["resolved_failing"] = detail["failing"]
            detail["failing"] = []
            detail["resolved_at"] = now
            detail["resolved_by_run_id"] = run_id
            title = "Resolved: detection self-test passed"
            try:
                await self._db.execute(
                    """UPDATE home_alerts
                       SET title = ?, detail = ?, device_count = 0,
                           read_at = COALESCE(read_at, ?),
                           actioned_at = COALESCE(actioned_at, ?),
                           action_note = COALESCE(
                               action_note,
                               'Automatically resolved by a passing self-test'
                           )
                       WHERE id = ?""",
                    (title, json.dumps(detail, sort_keys=True), now, now, existing["id"]),
                )
                await self._db.commit()
            except Exception:
                await self._db.rollback()
                raise
            pending = self._event(
                existing["id"], existing["severity"], title, existing["created_at"],
                detail, 0, existing["read_at"] or now, existing["actioned_at"] or now,
            )
        await self._bus.publish("alert.updated", pending, source_id=f"issue:{ISSUE_KEY}")
        logger.info("Tripwire self-test alert resolved")

    @staticmethod
    def _event(
        alert_id: int,
        severity: str,
        title: str,
        created_at: str,
        detail: dict[str, Any],
        count: int,
        read_at: str | None,
        actioned_at: str | None,
    ) -> dict[str, Any]:
        return {
            "id": int(alert_id),
            "alert_type": AlertType.SYSTEM_TRIPWIRE_FAILED.value,
            "severity": severity,
            "title": title,
            "source_ip": None,
            "created_at": created_at,
            "incident_id": None,
            "read_at": read_at,
            "actioned_at": actioned_at,
            "detail": detail,
            "summary": detail.get("summary"),
            "affected_devices": None,
            "alert_count": None,
            "device_count": count,
            "issue_key": ISSUE_KEY,
        }


def _decode(raw: object) -> dict[str, Any]:
    if not isinstance(raw, str):
        return {}
    try:
        value = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _identity(failing: object) -> list[tuple[Any, Any, Any]]:
    if not isinstance(failing, list):
        return []
    return sorted(
        (
            item.get("decoy_id"),
            item.get("method"),
            item.get("stage"),
        )
        for item in failing
        if isinstance(item, dict)
    )
