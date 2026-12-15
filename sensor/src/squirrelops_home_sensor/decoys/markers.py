"""Read-only membership for locally generated markers shared by listeners."""

from __future__ import annotations

import asyncio
import base64
import hmac
from collections.abc import Iterable

from squirrelops_home_sensor.decoys.profile import derive_key


class MarkerIndex:
    def __init__(self, seed: bytes):
        self._key = derive_key(seed, "markers", "membership")
        self._digests: frozenset[bytes] = frozenset()
        self._lock = asyncio.Lock()

    def _digest(self, value: str) -> bytes:
        return hmac.digest(self._key, value.encode("utf-8", "surrogatepass"), "sha256")

    async def refresh(self, db) -> None:
        async with self._lock:
            rows = await db.execute_fetchall(
                "SELECT credential_value FROM planted_credentials WHERE credential_value <> ''"
            )
            # One assignment publishes an immutable snapshot to worker threads.
            self._digests = frozenset(self._digest(value) for (value,) in rows if value)

    def __contains__(self, value: str) -> bool:
        return bool(value and len(value) <= 8192 and self._digest(value) in self._digests)

    def match(self, auth: Iterable[str], body: str | None) -> str | None:
        if body and body in self:
            return body
        for field in auth:
            if len(field) > 8192:
                continue
            if field in self:
                return field
            parts = field.split(None, 1)
            if len(parts) != 2:
                continue
            scheme, token = parts
            if scheme.lower() == "basic":
                try:
                    token = base64.b64decode(token, validate=True).decode("utf-8")
                except ValueError:
                    continue
            elif scheme.lower() != "bearer":
                continue
            if token in self:
                return token
        return None
