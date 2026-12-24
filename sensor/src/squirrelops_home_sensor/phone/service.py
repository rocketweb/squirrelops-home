"""Linux sandbox phone alerts. Enrollment runs only on the host, never over the LAN."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import os
import time
from datetime import UTC, datetime

import httpx
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec

from ..alerts.types import AlertType, severity_for_alert_type
from .delivery import Beat, Recipient
from .enrollment import RELAY_HOSTS, Invitation

LOG = logging.getLogger(__name__)
STORE = "phone.sandbox.v1"


class PhoneService:
    def __init__(self, store, db, bus=None):
        self.bus = bus
        self.environment = "sandbox"
        self.store, self.db = store, db
        self.phones = {}
        self.cleanup = set()
        self.lock = asyncio.Lock()
        self.beat = self.pending = self.timer = self.maintenance = None

    @property
    def host(self):
        return RELAY_HOSTS[self.environment]

    async def restore(self):
        raw = await self.store.get(STORE)
        if not isinstance(raw, str) or not raw:
            return
        data = json.loads(raw)
        key = ser.load_pem_private_key(data["key"].encode(), None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise ValueError("Invalid sandbox key")
        for row in data["phones"]:
            phone = Recipient(
                **(
                    row
                    | dict(
                        route=bytes.fromhex(row["route"]),
                        device=bytes.fromhex(row["device"]),
                        message_key=bytes.fromhex(row["message_key"]),
                    )
                )
            )
            self.phones[phone.identifier] = phone
        self.cleanup = set(data["cleanup"])
        self.beat = Beat(key, self.phones, self.gone)
        self.start()

    def _require_beat(self) -> Beat:
        if self.beat is None:
            raise ValueError("Phone notifications have not been configured")
        return self.beat

    def start(self):
        if self.phones:
            self._require_beat().start()
        if (self.phones or self.cleanup) and (not self.maintenance or self.maintenance.done()):
            self.maintenance = asyncio.create_task(self._reconcile(), name="phone-reconciliation")

    async def stop(self):
        self._forget()
        if self.maintenance:
            self.maintenance.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self.maintenance
        if self.beat:
            await self.beat.stop()

    async def save(self):
        key = self._require_beat().key.private_bytes(
            ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()
        )
        rows = [
            dict(
                vars(p), route=p.route.hex(), device=p.device.hex(), message_key=p.message_key.hex()
            )
            for p in self.phones.values()
        ]
        await self.store.set(
            STORE, json.dumps(dict(key=key.decode(), phones=rows, cleanup=sorted(self.cleanup)))
        )

    def methods(self):
        return self.beat.methods() if self.beat else []

    def _forget(self):
        if self.timer:
            self.timer.cancel()
        self.timer = self.pending = None

    async def _call(self, operation, *args):
        if operation == "request":
            beat = self._require_beat()
            invitation = Invitation(beat.key, beat.public, None, self.host)
        elif self.pending is not None:
            invitation = self.pending
        else:
            raise ValueError("No pending invitation")

        def run():
            with httpx.Client(base_url="https://" + self.host, trust_env=False, timeout=8) as client:
                invitation.client = client
                return getattr(invitation, operation)(*args)

        return await asyncio.to_thread(run)

    async def invite(self):
        async with self.lock:
            if self.pending or len(self.phones) + len(self.cleanup) >= 8:
                raise ValueError("Finish pending enrollment or cleanup first")
            if not self.beat:
                self.beat = Beat(ec.generate_private_key(ec.SECP256R1()), self.phones, self.gone)
                await self.save()
            self.pending = Invitation(self.beat.key, self.beat.public, None, self.host)
            try:
                code = await self._call("open")
                ttl = min(600, self.pending.expiry - time.time())
                if ttl <= 0:
                    raise ValueError("Invitation expired")
                self.timer = asyncio.get_running_loop().call_later(ttl, self._forget)
                return code
            except BaseException:
                self._forget()
                raise

    async def cancel(self):
        async with self.lock:
            if self.pending:
                try:
                    await self._call("pending")
                    if self.pending:
                        await self._call("finish", False)
                finally:
                    self._forget()

    async def confirm(self, code):
        async with self.lock:
            invitation = self.pending
            if not invitation or not code.isascii() or not code.isdigit() or len(code) != 6:
                raise ValueError("Invalid confirmation")
            expected = await self._call("pending")
            if not expected or invitation is not self.pending or time.time() >= invitation.expiry:
                raise ValueError("No pending device")
            self._forget()
            if not hmac.compare_digest(expected, code):
                await self._finish(invitation, False)
                raise ValueError("Confirmation failed")
            # Write ahead. A lost /finish response can only leave a route for
            # cleanup, never an unconfirmed recipient receiving alerts.
            if invitation.route is None or invitation.device is None:
                raise ValueError("Missing phone proof")
            rid = invitation.route.hex()
            self.cleanup.add(rid)
            await self.save()
            await self._finish(invitation, True)
            cursor = await self.db.execute("SELECT seq FROM sqlite_sequence WHERE name='events'")
            row = await cursor.fetchone()
            phone = Recipient(
                os.urandom(16).hex(), invitation.route, invitation.device, row[0] if row else 0
            )
            self.phones[phone.identifier] = phone
            self.cleanup.remove(rid)
            try:
                await self.save()
            except BaseException:
                self.phones.pop(phone.identifier)
                self.cleanup.add(rid)
                raise
            self.start()
            await self._membership(phone, added=True)
            return phone

    async def _finish(self, invitation, approved):
        def run():
            with httpx.Client(base_url="https://" + self.host, trust_env=False, timeout=8) as client:
                invitation.client = client
                invitation.finish(approved)

        await asyncio.to_thread(run)

    async def _membership(self, phone, *, added):
        if self.bus is None:
            return
        kind = AlertType.SYSTEM_PHONE_ADDED if added else AlertType.SYSTEM_PHONE_REMOVED
        severity = severity_for_alert_type(kind).value
        title = "Phone alerts enabled for a new phone" if added else "Phone alerts removed"
        summary = f"Phone {phone.identifier[:6]} " + (
            "can now receive encrypted alerts." if added else "no longer receives alerts."
        )
        stamp = datetime.now(UTC).isoformat()
        async with self.bus.transaction(self.db) as events:
            cursor = await self.db.execute(
                """INSERT INTO home_alerts(alert_type, severity, title, detail, device_count, created_at)
                   VALUES (?, ?, ?, ?, 0, ?)""",
                (kind.value, severity, title, json.dumps({"summary": summary}), stamp),
            )
            await events.publish(
                "alert.new",
                dict(
                    id=cursor.lastrowid,
                    alert_type=kind.value,
                    severity=severity,
                    title=title,
                    summary=summary,
                    created_at=stamp,
                    source_ip=None,
                    read_at=None,
                    actioned_at=None,
                    incident_id=None,
                    alert_count=None,
                    device_count=0,
                    delivery_method="phone:" + phone.identifier,
                ),
            )

    async def gone(self, phone):
        async with self.lock:
            if self.phones.pop(phone.identifier, None):
                await self.save()
                await self._membership(phone, added=False)

    async def remove(self, identifier):
        async with self.lock:
            phone = self.phones.pop(identifier)
            rid = phone.route.hex()
            self.cleanup.add(rid)
            await self.save()
            if not self.phones and self.beat:
                await self.beat.stop()
            try:
                await self._delete(rid)
            finally:
                await self._membership(phone, added=False)

    async def _delete(self, rid):
        path = "/v1/sender/routes/" + bytes.fromhex(rid).hex()
        await self._call("request", "DELETE", path)
        self.cleanup.remove(rid)
        await self.save()

    async def retry_cleanup(self):
        async with self.lock:
            failure = None
            for rid in list(self.cleanup):
                try:
                    await self._delete(rid)
                except Exception as exc:
                    # Give every removed phone a chance even if one route fails.
                    failure = exc
            if failure is not None:
                raise failure

    async def _reconcile(self):
        # The last phone may delete its route while the beat is disconnected.
        # Only a positive signed-request response can retire a local route.
        delay = 30
        while self.phones or self.cleanup:
            try:
                await self.retry_cleanup()
            except Exception as exc:
                LOG.warning("Phone cleanup deferred (%s)", type(exc).__name__)
            try:
                for phone in list(self.phones.values()):
                    async with self.lock:
                        if phone.identifier not in self.phones:
                            continue
                        response = await self._call(
                            "request", "GET", "/v1/sender/routes/" + phone.route.hex()
                        )
                    if response == {"active": False}:
                        await self.gone(phone)
            except Exception as exc:
                LOG.warning("Phone reconciliation deferred (%s)", type(exc).__name__)
            if not self.phones and not self.cleanup:
                return
            await asyncio.sleep(delay if self.cleanup else 300)
            delay = min(300, delay * 2) if self.cleanup else 30
