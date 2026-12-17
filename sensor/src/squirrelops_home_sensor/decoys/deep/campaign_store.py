"""SQLite persistence for one coherent narrative per decoy and source."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.decoys.deep.narrative import (
    CampaignState,
    InteractionEvidence,
    IntruderIntent,
    NarrativeStage,
    advance_campaign,
    new_campaign,
)

logger = logging.getLogger(__name__)

# Answers whether a connection from (source address, source port) is one the
# sensor's own tooling made. Injected by the composition root; this package
# never imports what backs it.
GradingExclusion = Callable[[str, int], bool]


class NarrativeStore:
    """Serialize and persist campaign changes on the sensor event loop.

    ``exclude_from_grading`` lets the control surface keep its own
    connections (the tripwire self-test probe) out of a campaign. An excluded
    observation is advanced exactly like any other, and the advanced state is
    returned so the response built from it is the same; only the write is
    skipped, so the campaign is never changed and never has to be put back.
    """

    def __init__(
        self,
        db: Any,
        *,
        exclude_from_grading: GradingExclusion | None = None,
    ) -> None:
        self._db = db
        self._lock = asyncio.Lock()
        self._exclude = exclude_from_grading

    @staticmethod
    def _decode_scores(raw: object) -> dict[IntruderIntent, int]:
        if not isinstance(raw, str) or len(raw) > 8192:
            return {}
        try:
            decoded = json.loads(raw)
        except json.JSONDecodeError:
            return {}
        if not isinstance(decoded, dict):
            return {}
        scores: dict[IntruderIntent, int] = {}
        for raw_intent, raw_score in decoded.items():
            try:
                intent = IntruderIntent(raw_intent)
            except ValueError:
                continue
            if (
                isinstance(raw_score, int)
                and not isinstance(raw_score, bool)
                and 0 <= raw_score <= 1_000_000
            ):
                scores[intent] = raw_score
        return scores

    @classmethod
    def _state_from_row(cls, row: Any) -> CampaignState:
        return CampaignState(
            decoy_id=int(row["decoy_id"]),
            source_ip=str(row["source_ip"]),
            intent=IntruderIntent(str(row["intent"])),
            stage=NarrativeStage(int(row["stage"])),
            scores=cls._decode_scores(row["scores_json"]),
            observation_count=int(row["observation_count"]),
        )

    async def _row(self, decoy_id: int, source_ip: str) -> Any | None:
        cursor = await self._db.execute(
            """SELECT decoy_id, source_ip, persona_id, intent, stage,
                      scores_json, observation_count
               FROM deception_campaigns
               WHERE decoy_id = ? AND source_ip = ?""",
            (decoy_id, source_ip),
        )
        return await cursor.fetchone()

    async def get(self, decoy_id: int, source_ip: str) -> CampaignState | None:
        """Return the current campaign, or ``None`` before first contact."""
        new_campaign(decoy_id, source_ip)
        row = await self._row(decoy_id, source_ip)
        return None if row is None else self._state_from_row(row)

    async def observe(
        self,
        *,
        decoy_id: int,
        source_ip: str,
        persona_id: str,
        evidence: InteractionEvidence,
        source_port: int | None = None,
    ) -> CampaignState:
        """Advance and atomically upsert a source's campaign state.

        With ``source_port``, an observation the grading exclusion claims is
        advanced in memory and returned but not persisted.
        """
        if persona_id != "studio-mini-v1":
            raise ValueError("Campaign persona must be the reviewed studio-mini identity")
        return await self._observe(
            decoy_id, source_ip, persona_id, evidence, source_port,
        )

    async def observe_mimic(
        self, *, decoy_id: int, source_ip: str, source_port: int,
        evidence: InteractionEvidence,
    ) -> CampaignState:
        """Use the primary service owner to carry history across sibling ports."""
        return await self._observe(
            decoy_id, source_ip, "mimic", evidence, source_port,
        )

    async def _observe(
        self, decoy_id: int, source_ip: str, persona_id: str,
        evidence: InteractionEvidence, source_port: int | None,
    ) -> CampaignState:
        # The read that decides the state and the upsert are one write
        # transaction: no other writer can change the row in between.
        async with self._lock, transaction(self._db):
            if persona_id == "mimic":
                cursor = await self._db.execute(
                    """SELECT 1 FROM decoys WHERE id=? AND decoy_type='mimic'
                       AND is_primary=1 AND retired_at IS NULL""", (decoy_id,),
                )
                if not await cursor.fetchone():
                    raise ValueError("Expected a current primary mimic service")
            row = await self._row(decoy_id, source_ip)
            if row is None:
                current = new_campaign(decoy_id, source_ip)
                first_seen_at = datetime.now(UTC).isoformat()
            else:
                if row["persona_id"] != persona_id:
                    raise ValueError("Campaign persona cannot change after first contact")
                current = self._state_from_row(row)
                timestamp_cursor = await self._db.execute(
                    """SELECT first_seen_at FROM deception_campaigns
                       WHERE decoy_id = ? AND source_ip = ?""",
                    (decoy_id, source_ip),
                )
                first_seen_at = (await timestamp_cursor.fetchone())[0]

            advanced = advance_campaign(current, evidence)
            if self._excluded(source_ip, source_port):
                return advanced
            now = datetime.now(UTC).isoformat()
            serialized_scores = json.dumps(
                {
                    intent.value: score
                    for intent, score in sorted(
                        advanced.scores.items(),
                        key=lambda item: item[0].value,
                    )
                },
                separators=(",", ":"),
            )
            await self._db.execute(
                """INSERT INTO deception_campaigns
                       (decoy_id, source_ip, persona_id, intent, stage,
                        scores_json, observation_count, first_seen_at, last_seen_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(decoy_id, source_ip) DO UPDATE SET
                       intent = excluded.intent,
                       stage = excluded.stage,
                       scores_json = excluded.scores_json,
                       observation_count = excluded.observation_count,
                       last_seen_at = excluded.last_seen_at""",
                (
                    decoy_id,
                    source_ip,
                    persona_id,
                    advanced.intent.value,
                    int(advanced.stage),
                    serialized_scores,
                    advanced.observation_count,
                    first_seen_at,
                    now,
                ),
            )
            return advanced

    def _excluded(self, source_ip: str, source_port: int | None) -> bool:
        if self._exclude is None or source_port is None:
            return False
        try:
            return bool(self._exclude(source_ip, int(source_port)))
        except Exception:
            # An exclusion that cannot answer grades the observation: losing
            # a real one is worse than keeping a probe.
            logger.debug("Campaign grading exclusion failed", exc_info=True)
            return False
