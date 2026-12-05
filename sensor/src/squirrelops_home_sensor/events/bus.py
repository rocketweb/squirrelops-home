"""Async event bus with persistent storage.

The event bus is the central nervous system of the sensor. Components
publish events (device discoveries, decoy trips, alerts), and subscribers
(WebSocket, incident grouper, alert dispatcher) receive them.

Every published event is first persisted to the EventLog (SQLite), then
delivered to matching subscribers asynchronously.

A producer that changes a row and announces the change (an alert and its
``alert.new``) uses ``transaction()``: the event is written in the same
database transaction as the row and fanned out only after the commit. A
crash can then lose neither half alone, and outbound delivery, which replays
the event log after a restart, sees every stored alert.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from uuid import uuid4

import aiosqlite

from squirrelops_home_sensor.events.log import EventLog

logger = logging.getLogger(__name__)

# How long an isolated transaction waits for another connection's write to
# finish before giving up. It holds the event-ordering lock while it waits.
ISOLATED_BUSY_TIMEOUT_MS = 5000

# Type alias for subscriber callbacks
EventCallback = Callable[[dict[str, Any]], Awaitable[None]]


class EventTransaction:
    """Events written inside one database transaction, announced after it commits.

    ``db`` is the connection holding the transaction. Do every read and write
    of the transaction on it, never commit or roll it back, and never call
    ``EventBus.publish`` while the transaction is open: the bus's ordering
    lock is held.
    """

    def __init__(self, log: EventLog, db: aiosqlite.Connection) -> None:
        self._log = log
        self.db = db
        self._staged: list[tuple[int, str, dict[str, Any], str | None]] = []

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
        if not await self._log.entity_exists_for_event(event_type, payload, db=self.db):
            logger.info(
                "Suppressed orphaned %s event for cleared entity %r",
                event_type,
                payload.get("id"),
            )
            return 0
        seq = await self._log.insert(event_type, payload, source_id, db=self.db)
        self._staged.append((seq, event_type, payload, source_id))
        return seq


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
        self._lock = asyncio.Lock()

    async def publish(
        self,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None = None,
    ) -> int:
        """Persist an event and notify subscribers. Returns the sequence number."""
        async with self._lock:
            return await self._publish_serialized(
                event_type,
                payload,
                source_id=source_id,
            )

    async def _publish_serialized(
        self,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None = None,
    ) -> int:
        """Publish while the caller owns the event-ordering lock."""
        if not await self._log.entity_exists_for_event(event_type, payload):
            logger.info(
                "Suppressed orphaned %s event for cleared entity %r",
                event_type,
                payload.get("id"),
            )
            return 0

        seq = await self._log.append(event_type, payload, source_id=source_id)
        self._broadcast(seq, event_type, payload, source_id)
        return seq

    def _broadcast(
        self,
        seq: int,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None,
    ) -> None:
        """Schedule delivery of one already-persisted event."""
        event = {
            "seq": seq,
            "event_type": event_type,
            "payload": payload,
            "source_id": source_id,
        }

        # Notify matching subscribers
        for sub in list(self._subscriptions):
            if "*" in sub.event_types or event_type in sub.event_types:
                if sub.callback is not None:
                    try:
                        asyncio.ensure_future(sub.callback(event))
                    except Exception:
                        logger.exception(
                            "Error scheduling callback for subscription %s", sub.id
                        )

    async def publish_serialized(
        self,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None = None,
    ) -> int:
        """Publish while the caller holds ``serialized()``.

        The append commits the caller's open transaction with the event, so a
        row and the event announcing it are persisted together or not at all.
        """
        if not self._lock.locked():
            raise RuntimeError("publish_serialized requires serialized()")
        return await self._publish_serialized(event_type, payload, source_id=source_id)

    @asynccontextmanager
    async def serialized(self):
        """Hold event ordering across a related database transaction."""
        async with self._lock:
            yield

    @asynccontextmanager
    async def transaction(
        self, db: aiosqlite.Connection | None = None
    ) -> AsyncIterator[EventTransaction]:
        """One database transaction whose events commit with it.

        Holds the ordering lock, so no other publisher and no Clear History
        runs inside it. On a clean exit commits ``db`` (by default the event
        log's connection), then fans the staged events out in sequence
        order. On any exception, cancellation included, rolls back and
        announces nothing.

        Statements another coroutine runs on the same connection meanwhile
        share the transaction. Where that matters, use
        ``isolated_transaction``.
        """
        connection = db if db is not None else self._log.db
        async with self._lock:
            transaction = EventTransaction(self._log, connection)
            try:
                yield transaction
                await connection.commit()
            except BaseException:
                with contextlib.suppress(Exception):
                    await connection.rollback()
                raise
            self._broadcast_staged(transaction)

    @asynccontextmanager
    async def isolated_transaction(
        self, db: aiosqlite.Connection | None = None
    ) -> AsyncIterator[EventTransaction]:
        """A transaction no other writer can commit into, with its events.

        The sensor shares one connection between its coroutines, and any of
        them can commit it, carrying half of another's transaction with it.
        This one runs on a dedicated connection to the same database file
        that takes SQLite's write lock up front (``BEGIN IMMEDIATE``), as
        Clear History does: other writers wait for it, and only its own
        commit or rollback ends it. ``db`` names the database by its shared
        connection, by default the event log's.

        An in-memory database cannot be opened twice, so there the shared
        connection is used, as ``transaction`` does.
        """
        shared = db if db is not None else self._log.db
        path = await _database_file(shared)
        if path is None:
            async with self.transaction(shared) as transaction:
                yield transaction
            return

        writer = await aiosqlite.connect(str(path))
        try:
            writer.row_factory = aiosqlite.Row
            await writer.execute("PRAGMA foreign_keys = ON")
            await writer.execute(f"PRAGMA busy_timeout = {ISOLATED_BUSY_TIMEOUT_MS}")
            async with self._lock:
                transaction = EventTransaction(self._log, writer)
                await writer.execute("BEGIN IMMEDIATE")
                try:
                    yield transaction
                    await writer.commit()
                except BaseException:
                    with contextlib.suppress(Exception):
                        await writer.rollback()
                    raise
                self._broadcast_staged(transaction)
        finally:
            await writer.close()

    def _broadcast_staged(self, transaction: EventTransaction) -> None:
        for seq, event_type, payload, source_id in transaction._staged:
            self._broadcast(seq, event_type, payload, source_id)

    async def broadcast_persisted(
        self,
        *,
        seq: int,
        event_type: str,
        payload: dict[str, Any],
        source_id: str | None = None,
    ) -> None:
        """Broadcast an event inserted by a serialized database transaction."""
        if not self._lock.locked():
            raise RuntimeError("broadcast_persisted requires serialized()")
        self._broadcast(seq, event_type, payload, source_id)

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


async def _database_file(db: aiosqlite.Connection) -> Path | None:
    """The main database file behind ``db``, or None for an in-memory one."""
    cursor = await db.execute("PRAGMA database_list")
    for row in await cursor.fetchall():
        if row[1] == "main" and row[2]:
            return Path(row[2])
    return None
