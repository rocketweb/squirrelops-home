"""Private sandbox acceptance sender. Requires an interactive terminal and a lab signer."""

from __future__ import annotations

import os
import struct
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import httpx
import segno
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from squirrelops_home_sensor.phone import wire
from squirrelops_home_sensor.phone.enrollment import HOST, Invitation
from websockets.exceptions import WebSocketException
from websockets.sync.client import connect

HELPER = Path(__file__).resolve().parents[2] / "build/iphone/SandboxKey"


class LabKey:
    curve = ec.SECP256R1()

    def __init__(self):
        self.public = wire.exact(subprocess.check_output([HELPER, "public"]), 33)

    def public_key(self):
        return ec.EllipticCurvePublicKey.from_encoded_point(self.curve, self.public)

    def sign(self, data, algorithm):
        return subprocess.check_output([HELPER, "sign"], input=data)


class Sender(Invitation):
    def notification(self, sequence, urgent=False, silence=0):
        stamp = datetime.now(UTC).isoformat()
        expiry = int(time.time()) + (3600 if silence else 300)
        payload = {
            "v": 1,
            "msg_id": os.urandom(16).hex(),
            "alert_id": None,
            "event": "test",
            "severity": "high",
            "alert_type": "test.delivery",
            "title": "Sandbox sender offline" if silence else "Encrypted test received",
            "body": "Test sender stopped checking in."
            if silence
            else "SquirrelOps decrypted this test on your iPhone. No incident was created.",
            "created_at": stamp,
            "sent_at": stamp,
            "sensor": "Sandbox",
            "delayed_seconds": 0,
            "kind": "silence" if silence else "test",
            "valid_until": expiry,
        }
        cipher, sig = wire.seal(self.key, self.device, self.route, payload)
        data = (
            self.route
            + bytes([int(urgent)])
            + os.urandom(16)
            + struct.pack(">I", expiry)
            + cipher
            + sig
        )
        if silence:
            return wire.frame(2, sequence, data + struct.pack(">I", silence))
        return wire.frame(1, sequence, data)

    def hello(self, challenge):
        message = b"squirrelops-beat/1" + wire.exact(challenge, 64)[:32]
        return wire.frame(16, 1, self.public + wire.sign(self.key, message))


def send_test(sender):
    with connect(
        "wss://" + HOST + "/v1/beat",
        compression=None,
        ping_interval=None,
        proxy=None,
        open_timeout=10,
        max_size=64,
    ) as ws:
        challenge = ws.recv(timeout=10)
        start = time.monotonic()
        for n in range(1, 7):
            if n == 1:
                frame = sender.hello(challenge)
            elif n in (2, 3):
                frame = sender.notification(n, urgent=n == 3)
            else:
                frame = wire.frame(0, n, b"")
            time.sleep(max(0, start + (n - 1) * 10 - time.monotonic()))
            ws.send(frame)
            _, seq, prior, result, _, _ = wire.ack(ws.recv(timeout=8))
            if seq != n:
                raise ValueError("Sequence mismatch")
            if prior in (2, 3):
                outcome = [
                    "pending",
                    "accepted by Apple",
                    "gone",
                    "rate limited",
                    "refused",
                ][result]
                print("Standard" if prior == 2 else "Urgent", outcome)
    print("Unlock the app and check for two decrypted test alerts.")


def main():
    if not sys.stdout.isatty() or not sys.stdin.isatty():
        raise SystemExit("Use a private interactive terminal.")
    key = LabKey()
    with httpx.Client(
        base_url="https://" + HOST, trust_env=False, timeout=15
    ) as client:
        sender = Sender(key, key.public, client)
        qr = segno.make_qr(sender.open(), error="m")
        try:
            print(
                "\033[?1049h\033[2J\033[HScan in iPhone notifications. Private for ten minutes."
            )
            qr.terminal(compact=True, border=4)
            print("Waiting for proof from the iPhone…", flush=True)
            while time.time() < sender.expiry:
                code = sender.pending()
                if code:
                    break
                time.sleep(3)
            else:
                raise SystemExit("Invitation expired.")
        finally:
            print("\033[0m\033[2J\033[?1049l", end="", flush=True)
        approved = (
            input("Check " + code + " on the iPhone. Type MATCH only if identical: ")
            == "MATCH"
        )
        sender.finish(approved)
        if approved:
            print("Lock the phone now. Two test pushes start in ten seconds.")
            send_test(sender)


if __name__ == "__main__":
    try:
        main()
    except (
        ValueError,
        TypeError,
        KeyError,
        OSError,
        InvalidTag,
        WebSocketException,
        httpx.HTTPError,
        subprocess.SubprocessError,
        KeyboardInterrupt,
        EOFError,
    ):
        raise SystemExit(
            "Test interrupted. Check sandbox health and use a fresh invitation."
        ) from None
