"""Per-recipient transport for the durable alert dispatcher. No token or APNs key here."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import logging
import os
import struct
import sys
import time
from collections import deque
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser

from . import wire

LOG = logging.getLogger(__name__)


@dataclass(frozen=True)
class Recipient:
    identifier: str
    route: bytes
    device: bytes
    after_seq: int
    minimum: str = "high"
    silence: int = 600
    message_key: bytes = field(default_factory=lambda: os.urandom(32), repr=False)

    def __post_init__(self):
        wire.exact(bytes.fromhex(self.identifier), 16)
        wire.exact(self.route, 16)
        wire.exact(self.message_key, 32)
        wire.exact(self.device, 32)
        if self.minimum not in ("low", "medium", "high", "critical") or self.silence not in (
            0,
            600,
            3600,
        ):
            raise ValueError("Invalid delivery preferences")
        if self.after_seq < 0 or len(self.identifier) != 32:
            raise ValueError("Invalid recipient")


def _text(value, bound):
    if not isinstance(value, str):
        return ""
    return value[:bound].encode("utf8", "replace")[:bound].decode("utf8", "ignore")


def notification(key, recipient, seq, alerts, *, kind="alert", duration=0):
    stamp = datetime.now(UTC)
    now = int(stamp.timestamp())
    expiry = now + (10800 if kind == "silence" else 3600)
    source = alerts[0] if alerts else {}
    alert_id = source.get("id")
    title, body = _text(source.get("title"), 200), _text(source.get("summary"), 650)
    address = _text(source.get("source_ip"), 64)
    if address and address not in body and address not in title:
        body = f"{address} · {body}" if body else address
    severity = source.get("severity", "high")
    event = source.get("event_type", "alert.new")
    if event == "alert.test":
        kind = "test"
    elif len(alerts) > 1:
        kind = "digest"
        title = f"{len(alerts)} alerts from your sensor"
        body = "Open the sensor’s alert history to review them."
        severity = max(
            (a["severity"] for a in alerts), key=("low", "medium", "high", "critical").index
        )
        alert_id = None
    elif kind == "silence":
        title = "Sensor stopped reporting"
        body = (
            "The relay missed check-ins. The host may be asleep, offline or unable to reach "
            "the relay. Monitoring may still be running."
        )
    elif kind == "recovery":
        title = "Sensor reconnected"
        body = f"Check-ins resumed after {duration // 60} minutes."
    if kind in ("alert", "digest"):
        # Opaque on the wire. Re-sealing a retry preserves only its logical identity.
        revisions = wire.compact({"kind": kind, "rows": [a["_revision"] for a in alerts]})
        # A private, random per-recipient key keeps row numbers opaque even
        # to a relay that knows the route and sees the collapse identifier.
        identity = hmac.digest(recipient.message_key, revisions, "sha256")[:16]
    else:
        identity = os.urandom(16)
    raised = source.get("_raised", stamp.isoformat())
    delayed = max(0, now - int(datetime.fromisoformat(raised.replace("Z", "+00:00")).timestamp()))
    data = dict(
        v=1,
        msg_id=identity.hex(),
        alert_id=alert_id,
        event=event if alerts else kind,
        severity=severity,
        alert_type=_text(source.get("alert_type", kind), 96),
        title=title or "Sensor alert",
        body=body,
        created_at=raised,
        sent_at=stamp.isoformat(),
        sensor="SquirrelOps",
        delayed_seconds=delayed,
        kind=kind,
        valid_until=expiry,
    )
    try:
        wire.padded(data)
    except ValueError:
        data.update(
            title="Sensor alert",
            body="Open alert history to review this alert.",
            alert_type="alert",
        )
    cipher, signature = wire.seal(key, recipient.device, recipient.route, data)
    urgent = severity in ("high", "critical")
    payload = (
        recipient.route
        + bytes([urgent])
        + identity
        + struct.pack(">I", expiry)
        + cipher
        + signature
    )
    if kind == "silence":
        return wire.frame(2, seq, payload + struct.pack(">I", recipient.silence))
    return wire.frame(1, seq, payload)


@dataclass
class Work:
    phone: Recipient
    kind: str
    alerts: list
    result: asyncio.Future | None = None
    duration: int = 0

    def resolve(self, accepted):
        if self.result and not self.result.done():
            self.result.set_result(accepted)


class Beat:
    """One connection. Only a later positive provider result completes a delivery."""

    def __init__(self, key, phones, gone, *, environment="sandbox"):
        if environment not in ("sandbox", "production"):
            raise ValueError("Invalid delivery environment")
        self.environment = environment
        self.key = key
        self.public = key.public_key().public_bytes(
            ser.Encoding.X962, ser.PublicFormat.CompressedPoint
        )
        self.phones = phones
        self.gone = gone
        self.report: Callable[[Recipient, str, int], Awaitable[None]] | None = None
        self.last_contact: int | None = None
        self.waiting = deque()
        self.sent = {}
        self.paused = {}
        self.due = {}
        self.worker = None

    def methods(self):
        def method(phone):
            async def send(payload):
                await self.submit(phone, payload if isinstance(payload, list) else [payload])

            return dict(
                name="phone:" + phone.identifier,
                handler=send,
                digest_handler=send,
                min_severity=phone.minimum,
                after_seq=phone.after_seq,
            )

        return [method(p) for p in self.phones.values()]

    def current(self, phone):
        return self.phones.get(phone.identifier) == phone

    async def submit(self, phone, alerts):
        if not self.current(phone) or self.paused.get(phone.identifier, 0) > time.monotonic():
            raise ConnectionError("Phone unavailable")
        future = asyncio.get_running_loop().create_future()
        work = Work(phone, "alert", alerts, future)
        self.waiting.append(work)
        try:
            if not await asyncio.wait_for(future, timeout=240):
                raise ConnectionError("Delivery was not accepted")
        finally:
            with contextlib.suppress(ValueError):
                self.waiting.remove(work)

    def hello(self, challenge):
        message = b"squirrelops-beat/1" + wire.exact(challenge, 64)[:32]
        return wire.frame(16, 1, self.public + wire.sign(self.key, message))

    def frame(self, seq):
        now = time.monotonic()
        for phone in self.phones.values():
            for kind, interval in (("silence", 3600), ("check", 604800)):
                slot = (phone.identifier, kind)
                if slot not in self.due and kind == "check":
                    self.due[slot] = now + interval
                if self.due.get(slot, 0) <= now:
                    self.waiting.append(Work(phone, kind, []))
                    self.due[slot] = now + interval
        while self.waiting:
            job = self.waiting.popleft()
            phone = job.phone
            if not self.current(phone) or (job.result and job.result.done()):
                job.resolve(False)
                continue
            if self.paused.get(phone.identifier, 0) > now:
                self.failed(job)
                continue
            try:
                if job.kind == "check":
                    frame = wire.frame(3, seq, phone.route)
                else:
                    frame = notification(
                        self.key, phone, seq, job.alerts, kind=job.kind, duration=job.duration
                    )
            except (ValueError, TypeError, KeyError, OverflowError):
                self.failed(job)
                continue
            self.sent[seq] = job
            return frame
        return wire.frame(0, seq, b"")

    def failed(self, job):
        if job.kind in ("silence", "check"):
            self.due[job.phone.identifier, job.kind] = time.monotonic() + 60
        job.resolve(False)

    async def receive(self, seq, raw):
        flag, current, prior, result, retry, duration = wire.ack(raw)
        if current != seq:
            raise ValueError("Unexpected acknowledgment")
        # Keep this separate from direct management traffic, detector checks
        # and per-recipient provider acceptance. No database write per slot.
        self.last_contact = int(time.time())
        if seq == 1:
            for p in self.phones.values():
                self.due[p.identifier, "silence"] = 0
                # The reconnect flag covers the entire sender. A recipient
                # with a longer threshold or notices disabled did not opt in
                # to a recovery message for this interruption.
                if flag and p.silence and duration >= p.silence:
                    self.waiting.append(Work(p, "recovery", [], duration=duration))
        job = self.sent.get(prior)
        if job is not None:
            if self.report and job.kind in ("check", "alert") and self.current(job.phone):
                try:
                    await self.report(job.phone, job.kind, result)
                except Exception as exc:
                    # Reporting is diagnostic. Preserve the provider's actual
                    # response, including acceptance and revocation.
                    LOG.warning("Phone delivery status write failed (%s)", type(exc).__name__)
            if result == 2 and self.current(job.phone):
                await self.gone(job.phone)
            if result == 3:
                self.paused[job.phone.identifier] = time.monotonic() + max(1, retry)
            if result == 1:
                job.resolve(True)
            else:
                self.failed(job)
            del self.sent[prior]
        for number in list(self.sent):
            if seq - number >= 3:
                self.failed(self.sent.pop(number))

    def start(self):
        if self.phones and (not self.worker or self.worker.done()):
            self.worker = asyncio.create_task(self._run(), name="phone-delivery")

    async def stop(self):
        if self.worker:
            self.worker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.worker
            self.worker = None
        while self.waiting:
            self.waiting.popleft().resolve(False)

    async def _run(self):
        delay = 2
        while self.phones:
            try:
                await self._session()
            except (OSError, EOFError, ValueError, TimeoutError):
                pass
            except Exception as exc:
                LOG.warning("Phone delivery session interrupted (%s)", type(exc).__name__)
            finally:
                for job in self.sent.values():
                    self.failed(job)
                self.sent.clear()
            if self.phones:
                await asyncio.sleep(delay)
                delay = min(delay * 2, 60)

    async def _session(self):
        child = await asyncio.create_subprocess_exec(
            sys.executable,
            "-IB",
            str(Path(__file__).with_name("transport.py")),
            self.environment,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            env={},
        )
        try:
            if child.stdin is None or child.stdout is None:
                raise OSError("Phone transport pipes unavailable")
            challenge = await asyncio.wait_for(child.stdout.readexactly(64), 20)
            seq = 1
            while self.phones:
                if await asyncio.wait_for(child.stdout.readexactly(1), 15) != b"+":
                    raise ValueError("Invalid slot")
                if not self.phones:
                    return
                child.stdin.write(self.hello(challenge) if seq == 1 else self.frame(seq))
                await child.stdin.drain()
                await self.receive(seq, await asyncio.wait_for(child.stdout.readexactly(64), 10))
                seq += 1
        finally:
            if child.stdin is not None:
                child.stdin.close()
            with contextlib.suppress(ProcessLookupError):
                child.terminate()
            await child.wait()
