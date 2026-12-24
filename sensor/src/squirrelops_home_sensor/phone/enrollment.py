"""Host-side authenticated phone enrollment. Never receives an APNs token."""

import hashlib
import os
import time

import httpx

from . import wire

HOST = "push-sandbox.squirrelops.io"
RELAY_HOSTS = {"sandbox": HOST, "production": "push.squirrelops.io"}


class EnrollmentLimitedError(ValueError):
    """No new notification slots or requests available at present."""


class _EnrollmentMissingError(ValueError):
    """The relay has no pending invitation for this sender."""


class Invitation:
    def __init__(self, key, public, client, host=HOST):
        self.key, self.public, self.host = key, public, host
        self.client: httpx.Client | None = client
        self.route = self.blob = self.device = None
        self.enrollment, self.secret = os.urandom(16), os.urandom(32)
        self.path = "/v1/enrollments/" + self.enrollment.hex()

    def request(self, method, path, data=None):
        raw = wire.compact(data) if data is not None else b""
        nonce, stamp = os.urandom(16), int(time.time())
        message = wire.request_bytes(self.host, method, path, stamp, nonce, raw)
        if self.client is None:
            raise ValueError("No relay connection")
        response = self.client.request(
            method,
            path,
            content=raw,
            headers={
                "Content-Type": "application/json",
                "X-SO-Key": self.public.hex(),
                "X-SO-Time": str(stamp),
                "X-SO-Nonce": nonce.hex(),
                "X-SO-Signature": wire.sign(self.key, message).hex(),
            },
        )
        if path == "/v1/enrollments" and response.status_code == 429:
            raise EnrollmentLimitedError("Notification enrollment limit reached")
        if response.status_code == 404 and path in (self.path, self.path + "/finish"):
            raise _EnrollmentMissingError("Invitation unavailable")
        if not response.is_success:
            raise ValueError("Relay refused the request")
        return response.json() if response.content else None

    def open(self):
        scope = {"v": 1, "platform": "ios", "transport": "apns_relay"}
        reply = self.request("POST", "/v1/enrollments", scope | {"id": self.enrollment.hex()})
        if not isinstance(reply, dict) or type(reply.get("expires_at")) is not int:
            raise ValueError("Invalid enrollment expiry")
        self.expiry = reply["expires_at"]
        return wire.invitation(self.enrollment, self.secret, self.public)

    def _read_claim(self) -> tuple[bytes, bytes] | None:
        state = self.request("GET", self.path)
        if not isinstance(state, dict) or "route_id" not in state:
            raise ValueError("Invalid enrollment response")
        if state["route_id"] is None:
            if state.get("blob") is not None or self.route is not None:
                raise ValueError("Inconsistent enrollment response")
            return None
        if not isinstance(state["route_id"], str) or not isinstance(state.get("blob"), str):
            raise ValueError("Invalid enrollment claim")
        route = wire.exact(bytes.fromhex(state["route_id"]), 16)
        blob = bytes.fromhex(state["blob"])
        if not blob:
            raise ValueError("Empty enrollment claim")
        return route, blob

    def cancel(self):
        # Reject the exact relay claim even when its encrypted contents are
        # unreadable. A committed rejection deletes the invitation, so a lost
        # response may leave only a 404 on the next authenticated request.
        try:
            claim = self._read_claim()
            if claim is not None:
                self.route, self.blob = claim
                self.device = None
            self.finish(False)
        except _EnrollmentMissingError:
            return

    def pending(self):
        claim = self._read_claim()
        if claim is None:
            return None
        route, blob = claim
        payload = wire.open_blob(self.secret, self.enrollment, self.public, blob)
        if (payload["v"], payload["platform"], payload["transport"]) != (
            1,
            "ios",
            "apns_relay",
        ):
            raise ValueError("Scope mismatch")
        self.device = wire.exact(bytes.fromhex(payload["device_key"]), 32)
        self.route, self.blob = claim
        self.label = payload.get("name")
        return wire.comparison(self.secret, self.enrollment, blob, route)

    def finish(self, approved):
        if approved and (not self.route or not self.device):
            raise ValueError("Missing phone proof")
        self.request(
            "POST",
            self.path + "/finish",
            {
                "approved": approved,
                "route_id": self.route.hex() if self.route else None,
                "blob_sha256": hashlib.sha256(self.blob).hexdigest() if self.blob else None,
            },
        )
