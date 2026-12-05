"""The event bus transaction API, for tests whose bus only records publications.

Recorders write an alert row and its event in one transaction
(``EventBus.transaction``). A recording fake has no event log, so here the
event is recorded through the fake's own ``publish`` as it is staged, and the
transaction commits or rolls back the recorder's connection as the real bus
does.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any


class FakeTransaction:
    def __init__(self, bus: Any, db: Any) -> None:
        self._bus = bus
        self.db = db

    async def publish(
        self, event_type: str, payload: dict[str, Any], source_id: str | None = None
    ) -> int:
        return await self._bus.publish(event_type, payload, source_id=source_id)


@asynccontextmanager
async def fake_transaction(bus: Any, db: Any) -> AsyncIterator[FakeTransaction]:
    transaction = FakeTransaction(bus, db)
    try:
        yield transaction
        await db.commit()
    except BaseException:
        await db.rollback()
        raise


class TransactionalFake:
    """Mix into a recording fake bus that has ``publish``."""

    def transaction(self, db: Any) -> Any:
        return fake_transaction(self, db)

    def isolated_transaction(self, db: Any) -> Any:
        return fake_transaction(self, db)


def add_transactions(bus: Any) -> Any:
    """Give a mock bus the transaction API, recording through its ``publish``."""
    bus.transaction = lambda db: fake_transaction(bus, db)
    bus.isolated_transaction = lambda db: fake_transaction(bus, db)
    return bus
