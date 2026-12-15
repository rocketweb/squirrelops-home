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
    reported_client: str | None = None
    operation: str | None = None
    _row: tuple | None = field(default=None, repr=False)

    def identification(self, data: bytes) -> None:
        """Only keep a recognized family from a complete SSH identification line."""
        line, end, _ = data[:255].partition(b"\n")
        if end and re.fullmatch(rb"SSH-(?:2\.0|1\.99)-[!-~]+(?: [ -~]*)?\r?", line):
            self.operation = "ssh.identification"
            family = re.split(rb"[_/ -]", line.split(b"-", 2)[2], maxsplit=1)[0]
            self.reported_client = {
                b"openssh": "OpenSSH",
                b"paramiko": "Paramiko",
                b"libssh": "libssh",
                b"libssh2": "libssh2",
                b"putty": "PuTTY",
                b"asyncssh": "AsyncSSH",
            }.get(family.lower())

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
        # Client claims are untrusted. Only fixed labels may reach an alert.
        self.agent = self.reported_client = None
        value = headers.get("user-agent", "")
        if "\n" in value or "\r" in value:
            value = ""
        # Retain only a recognized product family and numeric version.
        agent = re.match(
            r"(?i)(?:mozilla|wget|curl|python-requests|httpx|go-http-client|okhttp)/[0-9.]{1,24}(?=\s|$)",
            value,
        )
        if agent:
            self.agent = agent[0]
            self.reported_client = {
                "mozilla": "Browser-like",
                "curl": "curl",
                "wget": "Wget",
                "python-requests": "Requests",
                "httpx": "HTTPX",
                "go-http-client": "Go HTTP client",
                "okhttp": "OkHttp",
            }.get(agent[0].partition("/")[0].lower())
        for product in ("Nmap", "masscan", "ZGrab"):
            if re.search(r"(?i)(?:^|[ (])" + product + r"(?=[ /);]|$)", value[:256]):
                self.agent = self.reported_client = product
                break
        self.host = None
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
