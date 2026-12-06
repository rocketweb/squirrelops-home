"""Async event bus with persistent storage.

The event bus is the central nervous system of the sensor. Components
publish events (device discoveries, decoy trips, alerts), and subscribers
(WebSocket, incident grouper, alert dispatcher) receive them.

Every event is written to the EventLog (SQLite) inside a write transaction
of the shared connection's ``WriteCoordinator`` and delivered to matching
subscribers only after that transaction commits, in sequence order.

A producer that changes a row and announces the change (an alert and its
``alert.new``) uses ``transaction()``: the event is written in the same
database transaction as the row and fanned out only after the commit. A
crash can then lose neither half alone, and outbound delivery, which replays
the event log after a restart, sees every stored alert. ``publish()`` is the
same for an event on its own; inside an open transaction it joins it.

The bus has no lock of its own. Its ordering is the coordinator's: one
transaction at a time writes events, and its events are announced after it
commits and before the next one begins. See ``db/coordinator.py`` for the
lock order.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from functools import partial
from typing import Any
from uuid import uuid4

import aiosqlite

from squirrelops_home_sensor.db.coordinator import Transaction, transaction
from squirrelops_home_sensor.events.log import EventLog

logger = logging.getLogger(__name__)

# Type alias for subscriber callbacks
EventCallback = Callable[[dict[str, Any]], Awaitable[None]]


class EventTransaction:
    """Events written inside one write transaction, announced after it commits.

    ``db`` is the connection holding the transaction; do every read and write
    of the transaction on it. ``transaction`` is the coordinator's
    transaction, for ``after_commit``.
    """

    def __init__(self, bus: EventBus, transaction: Transaction, db: Any) -> None:
        self._bus = bus
        self.transaction = transaction
        self.db = db

    async def publish(
        self,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None = None,
    ) -> int:
        """Write the event in this transaction and return its sequence number.

        Subscribers hear of it only once the transaction commits. Returns 0,
        and writes nothing, for an event about an alert or incident whose row
        does not exist or that a history clear has overtaken.
        """
        log = self._bus._log
        if not await log.entity_exists_for_event(event_type, payload, db=self.db):
            logger.info(
                "Suppressed orphaned %s event for cleared entity %r",
                event_type,
                payload.get("id"),
            )
            return 0
        seq = await log.insert(event_type, payload, source_id, db=self.db)
        self.announce(seq, event_type, payload, source_id)
        return seq

    def announce(
        self,
        seq: int,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None = None,
    ) -> None:
        """Announce an event this transaction wrote itself, after it commits."""
        self.transaction.after_commit(
            partial(self._bus._broadcast, seq, event_type, payload, source_id)
        )


@dataclass
class Subscription:
    """Represents an active event subscription."""

    id: str = field(default_factory=lambda: uuid4().hex)
    event_types: list[str] = field(default_factory=list)
    callback: EventCallback | None = None


class EventBus:
    """Async pub/sub event bus backed by a persistent EventLog.

    Parameters
    ----------
    event_log:
        The persistent event log for storage and replay.
    """

    def __init__(self, event_log: EventLog) -> None:
        self._log = event_log
        self._subscriptions: list[Subscription] = []

    @property
    def db(self) -> aiosqlite.Connection:
        """The shared connection events are written on."""
        return self._log.db

    async def publish(
        self,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None = None,
    ) -> int:
        """Persist an event and notify subscribers once it is committed.

        Opens a write transaction for the event, or joins the caller's.
        Returns the sequence number, or 0 if the event was suppressed.
        """
        async with self.transaction() as events:
            return await events.publish(event_type, payload, source_id=source_id)

    @asynccontextmanager
    async def transaction(
        self, db: aiosqlite.Connection | None = None
    ) -> AsyncIterator[EventTransaction]:
        """One write transaction whose events commit with it.

        ``db`` is the connection (by default the event log's). On a clean
        exit the transaction commits and its events are fanned out in
        sequence order; on any exception, cancellation included, it rolls
        back and announces nothing. Opened inside another write transaction
        of the same connection, it is a nested block of that one, and its
        events are announced when the outer transaction commits.
        """
        connection = db if db is not None else self._log.db
        async with transaction(connection) as tx:
            yield EventTransaction(self, tx, connection)

    def _broadcast(
        self,
        seq: int,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None,
    ) -> None:
        """Schedule delivery of one committed event."""
        event = {
            "seq": seq,
            "event_type": event_type,
            "payload": payload,
            "source_id": source_id,
        }

        for sub in list(self._subscriptions):
            if "*" in sub.event_types or event_type in sub.event_types:
                if sub.callback is not None:
                    try:
                        asyncio.ensure_future(sub.callback(event))
                    except Exception:
                        logger.exception(
                            "Error scheduling callback for subscription %s", sub.id
                        )

    def subscribe(
        self,
        event_types: list[str],
        callback: EventCallback,
    ) -> Subscription:
        """Register a callback for the given event types.

        Use ``["*"]`` to subscribe to all events.

        Returns a ``Subscription`` that can be passed to ``unsubscribe()``.
        """
        sub = Subscription(event_types=event_types, callback=callback)
        self._subscriptions.append(sub)
        return sub

    def unsubscribe(self, subscription: Subscription) -> None:
        """Remove a subscription."""
        self._subscriptions = [
            s for s in self._subscriptions if s.id != subscription.id
        ]

    async def replay(self, since_seq: int) -> list[dict[str, Any]]:
        """Replay events from the persistent log since the given sequence number."""
        return await self._log.replay(since_seq)

