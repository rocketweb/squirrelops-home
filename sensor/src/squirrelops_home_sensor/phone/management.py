"""Phone recipients for one explicitly provisioned notification environment. No APNs credential enters the sensor."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
import time
from dataclasses import dataclass
from typing import Never

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from fastapi import HTTPException

from ..db.coordinator import transaction
from .delivery import Beat, Recipient
from .enrollment import RELAY_HOSTS, EnrollmentLimitedError, Invitation
from .service import PhoneService

KEY = "phone.managed.sandbox.v1"
SIGNERS = {"sandbox": KEY, "production": "phone.managed.production.v1"}
LOG = logging.getLogger(__name__)


def opaque():
    return os.urandom(16).hex()


def conflict() -> Never:
    raise HTTPException(409, "Review the current phone request")


def absent() -> Never:
    raise HTTPException(404, "Phone request unavailable")


def label(value):
    if (
        not isinstance(value, str)
        or not value.strip()
        or not value.isprintable()
        or len(value.encode()) > 64
    ):
        raise HTTPException(422, "Use a short printable phone name")
    return value.strip()


@dataclass
class Pending:
    invitation: Invitation
    creator: str
    approver: str | None
    mode: str
    name: str
    ticket: str | None = None
    cancelling: bool = False


class ManagedPhones(PhoneService):
    """The signing key stays in the vault. SQLite owns activation and revocation."""

    def __init__(self, store, db, bus=None):
        super().__init__(store, db, bus)
        self.requests = {}
        self.abandoning: dict[str, str] = {}
        self.tasks = set()
        self.ready = False
        self.can_provision = False

    def background(self, coro):
        task = asyncio.create_task(coro)
        self.tasks.add(task)

        def done(t):
            self.tasks.discard(t)
            if not t.cancelled() and (error := t.exception()):
                LOG.warning("Phone operation failed (%s)", type(error).__name__)

        task.add_done_callback(done)
        return task

    async def stop(self):
        for key in list(self.requests):
            self.expire(key)
        for task in self.tasks:
            task.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        await super().stop()

    async def provision(self, key=None, *, environment=None):
        # Only the host recovery socket may select a relay. A running signer
        # cannot be relabelled or copied into another environment.
        target = self.environment if environment is None else environment
        if target not in RELAY_HOSTS or (self.beat and target != self.environment):
            raise ValueError("Notification environment mismatch")
        if self.beat is None:
            for name in SIGNERS.values():
                if await self.store.get(name):
                    raise ValueError("Restore the existing phone identity first")
            if await self.db.execute_fetchall("SELECT 1 FROM phone_recipients LIMIT 1"):
                raise ValueError("Restore the matching phone identity first")
            if target == "production" and key is not None:
                raise ValueError("Production requires a new local identity")
            key = key or ec.generate_private_key(ec.SECP256R1())
            pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption())
            self.seed = os.urandom(32)
            await self.store.set(SIGNERS[target] + ".seed", self.seed.hex())
            await self.store.set(SIGNERS[target], pem.decode())
            self.environment = target
            self.bind(key)
        return self.beat.public.hex()

    def bind(self, key):
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
            key.curve, ec.SECP256R1
        ):
            raise ValueError("Invalid phone signer")
        self.can_provision = False
        self.beat = Beat(key, self.phones, self.gone, environment=self.environment)
        self.beat.report = self.report
        self.ready = True

    def recipient(self, row):
        return Recipient(
            row["id"],
            row["route"],
            row["device"],
            row["after_seq"],
            row["minimum"],
            row["silence"],
            self.message_key(row["id"]),
        )

    def message_key(self, identifier):
        # Independent, random per-recipient seed retained across restarts.
        return hmac.digest(self.seed, identifier.encode(), "sha256")

    async def restore(self):
        identities = [(env, await self.store.get(name)) for env, name in SIGNERS.items()]
        configured = [(env, value) for env, value in identities if value]
        self.can_provision = False
        if not configured:
            # Offer host setup only after checking for an orphaned registry.
            self.can_provision = not await self.db.execute_fetchall(
                "SELECT 1 FROM phone_recipients LIMIT 1"
            )
            return
        if len(configured) != 1:
            LOG.error("Conflicting phone identities. Phone delivery is disabled.")
            return
        self.environment, raw = configured[0]
        self.bind(ser.load_pem_private_key(raw.encode(), None))
        self.ready = False
        self.seed = bytes.fromhex(await self.store.get(SIGNERS[self.environment] + ".seed"))
        if len(self.seed) != 32:
            raise ValueError("Invalid phone key material")
        async with transaction(self.db):
            await self.db.execute("""UPDATE phone_recipients SET state='cleanup'
                WHERE state='activating' OR (owner IS NOT NULL AND NOT EXISTS (
                    SELECT 1 FROM pairing p WHERE p.id=phone_recipients.owner_id
                    AND p.client_cert_fingerprint=phone_recipients.owner AND p.status='active'))""")
            await self.db.execute(
                "UPDATE phone_recipients SET test_state='unknown' WHERE test_state='pending'"
            )
            await self.db.execute("""UPDATE alert_deliveries
                SET state='cancelled', finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE state IN ('pending','sending') AND method IN
                (SELECT 'phone:' || id FROM phone_recipients WHERE state='cleanup')""")
            for row in await self.db.execute_fetchall("SELECT * FROM phone_recipients"):
                if row["state"] == "active":
                    self.phones[row["id"]] = self.recipient(row)
                else:
                    self.cleanup.add(row["route"].hex())
        self.ready = True
        self.start()

    async def actor(self, fingerprint):
        row = await (
            await self.db.execute(
                "SELECT id FROM pairing WHERE status='active' AND client_cert_fingerprint=?",
                (fingerprint,),
            )
        ).fetchone()
        if row is None:
            raise HTTPException(403, "Management access revoked")
        return row[0]

    async def reserve(self, actor, key, method, path, body):
        digest = hashlib.sha256(
            json.dumps([method, path, body], sort_keys=True).encode()
        ).hexdigest()
        now = int(time.time())
        async with transaction(self.db):
            await self.actor(actor)
            await self.db.execute("DELETE FROM phone_requests WHERE created<?", (now - 86400,))
            row = await (
                await self.db.execute(
                    "SELECT digest FROM phone_requests WHERE actor=? AND request_id=?", (actor, key)
                )
            ).fetchone()
            if row:
                if not hmac.compare_digest(row[0], digest):
                    conflict()
                return False
            count = await (
                await self.db.execute(
                    "SELECT count(*) FROM phone_requests WHERE actor=? AND created>=?",
                    (actor, now - 60),
                )
            ).fetchone()
            if count[0] >= 30:
                raise HTTPException(429, "Try again shortly", headers={"Retry-After": "60"})
            await self.db.execute(
                "INSERT INTO phone_requests VALUES(?,?,?,?)", (actor, key, digest, now)
            )
        return True

    async def emit(self, topic, key, state, revision=1):
        if self.bus:
            await self.bus.publish(topic, dict(id=key, state=state, revision=revision))

    async def relay(self, invitation, op, *args):
        if invitation.host != self.host:
            raise ValueError("Unexpected relay host")

        def run():
            with httpx.Client(base_url="https://" + self.host, trust_env=False, timeout=8) as client:
                invitation.client = client
                return getattr(invitation, op)(*args)

        try:
            return await asyncio.to_thread(run)
        except EnrollmentLimitedError:
            raise HTTPException(429, "Notification enrollment limit reached") from None
        except (httpx.HTTPError, InvalidTag, ValueError, TypeError, KeyError, OSError):
            raise HTTPException(503, "Cannot verify notification relay") from None

    async def create(self, actor, mode, name, approver_id=None, approver_revision=None):
        if (approver_id is None) != (approver_revision is None):
            conflict()
        await self.actor(actor)
        if not self.ready:
            raise HTTPException(503, "Phone alerts unavailable")
        if len(self.requests) + len(self.phones) >= 8 or len(self.cleanup) >= 8:
            conflict()
        if mode == "self":
            if any(p.creator == actor and p.mode == "self" for p in self.requests.values()):
                conflict()
            if await (
                await self.db.execute(
                    "SELECT 1 FROM phone_recipients WHERE owner=? AND state!='cleanup'", (actor,)
                )
            ).fetchone():
                conflict()
            approver = None
            if approver_id is not None:
                row = await (
                    await self.db.execute(
                        "SELECT client_cert_fingerprint FROM pairing WHERE id=? AND status='active'",
                        (approver_id,),
                    )
                ).fetchone()
                from ..api.routes_pairing import _revision

                if not row or row[0] == actor or _revision(row[0]) != approver_revision:
                    conflict()
                approver = row[0]
        elif mode == "invite" and approver_id is None:
            approver = actor
        else:
            conflict()
        invitation = Invitation(self.beat.key, self.beat.public, None, self.host)
        item = Pending(invitation, actor, approver, mode, label(name))
        code = await self.relay(invitation, "open")
        await self.actor(actor)
        if approver:
            await self.actor(approver)
        key = invitation.enrollment.hex()
        ttl = min(600, invitation.expiry - time.time())
        if ttl <= 0:
            conflict()
        self.requests[key] = item
        asyncio.get_running_loop().call_later(ttl, self.expire, key)
        await self.emit("phone.enrollment.updated", key, "pending")
        return dict(id=key, invitation=code, expires_at=invitation.expiry)

    def expire(self, key):
        self.requests.pop(key, None)

    def summary(self, key, p):
        return dict(
            id=key,
            name=p.name,
            mode=p.mode,
            expires_at=p.invitation.expiry,
            state="claimed" if p.ticket else "waiting",
        )

    def pending_list(self, actor):
        return [
            self.summary(k, p)
            | {"console": p.approver is None, "can_approve": not p.cancelling and actor is not None and actor == p.approver}
            for k, p in self.requests.items()
            if actor in (p.creator, p.approver) and time.time() < p.invitation.expiry
        ]

    async def inspect(self, key, actor):
        item = self.requests.get(key)
        if (
            not item
            or item.cancelling
            or actor not in (item.creator, item.approver)
            or time.time() >= item.invitation.expiry
        ):
            absent()
        result = self.summary(key, item)
        if actor != item.approver:
            return result
        inv = item.invitation
        code = await self.relay(inv, "pending")
        if actor:
            await self.actor(actor)
        if self.requests.get(key) is not item or time.time() >= inv.expiry:
            absent()
        if code:
            # The approver must see exactly this immutable claim before accepting.
            item.ticket = hashlib.sha256(inv.enrollment + inv.route + inv.blob).hexdigest()
            result.update(state="claimed", comparison=code, claim=item.ticket)
        return result

    async def cancel_request(self, key, actor):
        item = self.requests.get(key)
        if not item:
            return
        if actor not in (item.creator, item.approver):
            absent()
        # Block approval immediately, but retain the invitation for a retry until TTL.
        item.cancelling = True
        item.ticket = None
        inv = item.invitation
        await self.relay(inv, "cancel")
        self.expire(key)
        await self.emit("phone.enrollment.updated", key, "cancelled")

    async def approve(self, key, actor, ticket):
        item = self.requests.get(key)
        if not item or item.cancelling or actor != item.approver:
            absent()
        if not item.ticket or not hmac.compare_digest(item.ticket, ticket):
            conflict()
        info = await self.inspect(key, actor)
        if info.get("claim") != ticket:
            conflict()
        inv = item.invitation
        # Reject unusable public keys before accepting the phone.
        try:
            x25519.X25519PrivateKey.generate().exchange(
                x25519.X25519PublicKey.from_public_bytes(inv.device)
            )
        except ValueError:
            conflict()
        identifier = opaque()
        owner = item.creator if item.mode == "self" else None
        async with transaction(self.db):
            manager = await self.actor(item.creator)
            if actor:
                await self.actor(actor)
            if self.requests.get(key) is not item or inv.expiry <= time.time():
                conflict()
            await self.db.execute(
                """INSERT INTO phone_recipients
                (id,route,device,owner_id,owner,actor,enrollment,label,state,created)
                VALUES(?,?,?,?,?,?,?,?,'activating',?)""",
                (
                    identifier,
                    inv.route,
                    inv.device,
                    manager if owner else None,
                    owner,
                    item.creator,
                    key,
                    item.name,
                    int(time.time()),
                ),
            )
        self.expire(key)
        membership = None
        try:
            await self.relay(inv, "finish", True)
            async with transaction(self.db) as tx:
                await self.actor(item.creator)
                if actor:
                    await self.actor(actor)
                if inv.expiry <= time.time():
                    conflict()
                await self.db.execute(
                    """UPDATE phone_recipients SET state='active',
                    after_seq=COALESCE((SELECT seq FROM sqlite_sequence WHERE name='events'),0)
                    WHERE id=? AND state='activating'""",
                    (identifier,),
                )
                row = await self.row(identifier)
                phone = self.recipient(row)
                def activated():
                    # A caller cancelled during COMMIT still owns an active
                    # phone. Start delivery and record membership exactly once.
                    nonlocal membership
                    self.phones[identifier] = phone
                    self.start()
                    membership = self.background(self._membership(phone, added=True))

                tx.after_commit(activated)
        except BaseException:
            if identifier not in self.phones:
                self.background(self.abandon(identifier, inv.route))
            raise
        if membership is None:
            raise RuntimeError("Phone activation callback did not complete")
        await asyncio.shield(membership)
        await self.emit("phone.enrollment.updated", key, "active")
        await self.emit("phone.updated", identifier, "active")
        await self.test(identifier)
        return {"id": identifier, "state": "active"}

    async def abandon(self, identifier, route):
        # Queue before the first write so reconciliation can retry a failed transition.
        rid = route.hex()
        self.abandoning[rid] = identifier
        self.cleanup.add(rid)
        await self.cleanup_removed()

    async def row(self, identifier):
        row = await (
            await self.db.execute(
                "SELECT * FROM phone_recipients WHERE state='active' AND id=?", (identifier,)
            )
        ).fetchone()
        if not row:
            absent()
        return row

    async def inventory(self, actor):
        rows = await self.db.execute_fetchall(
            "SELECT * FROM phone_recipients WHERE state!='activating' ORDER BY created,id"
        )
        return [
            dict(
                id=r["id"],
                name=r["label"],
                platform=r["platform"],
                transport=r["transport"],
                is_current=r["owner"] == actor and actor is not None,
                manager_id=r["owner_id"],
                minimum=r["minimum"],
                silence=r["silence"],
                state=r["state"],
                revision=r["revision"],
                enrollment_id=r["enrollment"],
                last_accepted=r["accepted"],
                last_relay_contact=self.beat.last_contact if self.beat else None,
                last_check=r["checked"],
                failure=r["error"],
                test_id=r["test_id"],
                test_state=r["test_state"],
            )
            for r in rows
        ]

    async def patch(self, identifier, actor, params):
        async with transaction(self.db) as tx:
            await self.actor(actor)
            row = await self.row(identifier)
            if row["revision"] != params["revision"]:
                raise HTTPException(412, "Phone settings changed")
            name = label(params.get("name", row["label"]))
            await self.db.execute(
                """UPDATE phone_recipients SET label=?,minimum=?,silence=?,
                revision=revision+1 WHERE id=?""",
                (
                    name,
                    params.get("minimum", row["minimum"]),
                    params.get("silence", row["silence"]),
                    identifier,
                ),
            )
            phone = self.recipient(await self.row(identifier))
            tx.after_commit(lambda: self.phones.update({identifier: phone}))
        if row["silence"] != phone.silence:
            self.beat.due[identifier, "silence"] = 0
        await self.emit("phone.updated", identifier, "active", row["revision"] + 1)
        return {"revision": row["revision"] + 1}

    async def report(self, phone, kind, result):
        async with transaction(self.db):
            await self.db.execute(
                """UPDATE phone_recipients SET error=?,
                checked=CASE WHEN ?='check' THEN unixepoch() ELSE checked END,
                accepted=CASE WHEN ?='alert' AND ?=1 THEN unixepoch() ELSE accepted END WHERE id=?""",
                (
                    {1: None, 2: "gone", 3: "rate_limited", 4: "refused"}[result],
                    kind,
                    kind,
                    result,
                    phone.identifier,
                ),
            )

    async def test(self, identifier, actor=None):
        token = opaque()
        async with transaction(self.db):
            if actor:
                await self.actor(actor)
            row = await self.row(identifier)
            if row["test_state"] == "pending":
                conflict()
            await self.db.execute(
                "UPDATE phone_recipients SET test_state='pending',test_id=? WHERE id=?",
                (token, identifier),
            )
        self.background(self.send_test(identifier, token))
        return {"test_id": token, "state": "pending"}

    async def send_test(self, identifier, token):
        try:
            await self.beat.submit(
                self.phones[identifier],
                [
                    dict(
                        event_type="alert.test",
                        severity="low",
                        alert_type="test.delivery",
                        title="Phone alerts are working",
                        summary="This encrypted test came from your sensor. No action is needed.",
                    )
                ],
            )
            state = "accepted"
        except (KeyError, OSError):
            state = "refused"
        async with transaction(self.db):
            await self.db.execute(
                "UPDATE phone_recipients SET test_state=? WHERE id=? AND test_id=?",
                (state, identifier, token),
            )

    async def revoke(self, tx, actor):
        rows = await self.db.execute_fetchall(
            "SELECT id FROM phone_recipients WHERE owner=? AND state='active'", (actor,)
        )
        for row in rows:
            await self.detach(tx, row[0])

        def invalidate():
            for key, p in list(self.requests.items()):
                if actor in (p.creator, p.approver):
                    self.expire(key)
                    self.background(self.cancel_orphan(p.invitation))

        tx.after_commit(invalidate)

    async def cancel_orphan(self, invitation):
        # Wait out any in-flight inspection. The local request is already gone.
        async with self.lock:
            try:
                await self.relay(invitation, "cancel")
            except HTTPException:
                LOG.info("Inactive phone request will expire at the relay")

    async def detach(self, tx, identifier):
        row = await self.row(identifier)
        await self.db.execute(
            "UPDATE phone_recipients SET state='cleanup',revision=revision+1 WHERE id=?",
            (identifier,),
        )
        await self.db.execute(
            """UPDATE alert_deliveries SET state='cancelled',finished_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
            WHERE method=? AND state IN ('pending','sending')""",
            ("phone:" + identifier,),
        )

        def invalidate():
            self.cleanup.add(row["route"].hex())
            phone = self.phones.pop(identifier, None)
            if phone:
                self.background(self.removed(phone, row["revision"] + 1))

        tx.after_commit(invalidate)

    async def removed(self, phone, revision):
        try:
            await self.emit("phone.removed", phone.identifier, "removed", revision)
            await self._membership(phone, added=False)
        finally:
            await self.cleanup_removed()

    async def cleanup_removed(self):
        try:
            await self.retry_cleanup()
        finally:
            if self.cleanup:
                self.start()

    async def remove(self, identifier, actor=None):
        async with transaction(self.db) as tx:
            if actor:
                await self.actor(actor)
            if identifier in self.phones:
                await self.detach(tx, identifier)

    async def gone(self, phone):
        await self.remove(phone.identifier)

    async def _delete(self, rid):
        if rid in self.abandoning:
            # Cancellation can race the activation commit. Never delete an active route.
            async with transaction(self.db):
                cursor = await self.db.execute(
                    """UPDATE phone_recipients SET state='cleanup'
                    WHERE id=? AND route=? AND state IN ('activating', 'cleanup')""",
                    (self.abandoning[rid], bytes.fromhex(rid)),
                )
            del self.abandoning[rid]
            if not cursor.rowcount:
                self.cleanup.discard(rid)
                return
        await self._call("request", "DELETE", "/v1/sender/routes/" + bytes.fromhex(rid).hex())
        async with transaction(self.db):
            await self.db.execute(
                "DELETE FROM phone_recipients WHERE route=? AND state='cleanup'",
                (bytes.fromhex(rid),),
            )
        self.cleanup.discard(rid)
