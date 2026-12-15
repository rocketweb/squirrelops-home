"""Local application-byte accounting. No request or credential buffers are retained."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from dataclasses import dataclass, field

from squirrelops_home_sensor.db.coordinator import transaction

logger = logging.getLogger(__name__)


@dataclass
class Session:
    start: float = field(default_factory=time.monotonic)
    duration_ms: int | None = None
    bytes_in: int = 0
    bytes_out: int = 0
    method: str | None = None
    auth_present: bool | None = None
    agent: str | None = None
    host: str | None = None
    _row: tuple | None = field(default=None, repr=False)

    def http(self, method: str, headers: dict[str, str], address: str, hostname: str | None):
        if method in {
            "HEAD",
            "GET",
            "PUT",
            "POST",
            "DELETE",
            "OPTIONS",
            "PATCH",
            "CONNECT",
            "TRACE",
        }:
            self.method = method
        self.auth_present = bool(headers.get("authorization", "").strip())
        # Retain only a recognized product family and numeric version.
        agent = re.match(
            r"(?i)(?:mozilla|wget|curl|python-requests|httpx|go-http-client|okhttp)/[0-9.]{1,24}(?=\s|$)",
            headers.get("user-agent", ""),
        )
        if agent:
            self.agent = agent[0]
        host = headers.get("host", "")
        name = host.partition(":")[0].lower().rstrip(".")
        allowed = {address}
        if hostname:
            label = hostname.lower().rstrip(".").removesuffix(".local")
            allowed.update((label, label + ".local"))
        if name in allowed and re.fullmatch(r"[a-zA-Z0-9.-]{1,253}(?::[0-9]{1,5})?", host):
            self.host = host

    def finish(self):
        self.duration_ms = int((time.monotonic() - self.start) * 1000)
        if self._row:
            db, row, timestamp = self._row
            self._row = None
            task = asyncio.create_task(self.save(db, row, timestamp))
            _pending.add(task)
            task.add_done_callback(_pending.discard)

    async def save(self, db, row: int, timestamp: str):
        # The initial trip can be delivered before the final drain. Never
        # wait for client I/O in the alert transaction or block trip delivery.
        if self.duration_ms is None:
            self._row = (db, row, timestamp)
            return
        try:
            async with transaction(db):
                await db.execute(
                    """UPDATE decoy_connections SET http_method=?,http_auth_present=?,user_agent=?,host_header=?,
                       duration_ms=?,bytes_in=?,bytes_out=? WHERE id=? AND timestamp=? AND self_test=0""",
                    (
                        self.method,
                        self.auth_present,
                        self.agent,
                        self.host,
                        self.duration_ms,
                        self.bytes_in,
                        self.bytes_out,
                        row,
                        timestamp,
                    ),
                )
        except Exception:
            logger.exception("Failed to update connection measurements")


_pending: set[asyncio.Task] = set()


class TripPayload(dict):
    """Only dictionary entries are serialized into events."""

    def __init__(self, data, session: Session | None):
        super().__init__(data)
        self.session = session


class Meter:
    def __init__(self, stream, session: Session):
        self.stream = stream
        self.session = session

    def __getattr__(self, name):
        return getattr(self.stream, name)

    async def read(self, n=-1):
        data = await self.stream.read(n)
        self.session.bytes_in += len(data)
        return data

    async def readline(self):
        data = await self.stream.readline()
        self.session.bytes_in += len(data)
        return data

    def write(self, data):
        self.stream.write(data)
        self.session.bytes_out += len(data)
