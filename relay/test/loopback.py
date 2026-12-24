"""Loopback acceptance with throwaway device keys and a fake Apple endpoint."""

import asyncio
import base64
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import httpx
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from sandbox_sender import LabKey, Sender, wire
from squirrelops_home_sensor.phone.enrollment import RELAY_HOSTS
from websockets.sync.client import connect


def check():
    environment = "production" if "--production-fixture" in sys.argv else "sandbox"
    if environment == "production" and "--keychain" in sys.argv:
        raise SystemExit("The production fixture uses ephemeral test keys only.")
    host = RELAY_HOSTS[environment]
    key = (
        LabKey()
        if "--keychain" in sys.argv
        else ec.generate_private_key(ec.SECP256R1())
    )
    public = (
        key.public
        if isinstance(key, LabKey)
        else key.public_key().public_bytes(
            ser.Encoding.X962, ser.PublicFormat.CompressedPoint
        )
    )
    phone = x25519.X25519PrivateKey.generate()
    with subprocess.Popen(
        ["node", str(Path(__file__).with_name("loopback.ts")), environment],
        stdout=subprocess.PIPE,
        stdin=subprocess.PIPE,
        text=True,
    ) as process:
        try:
            process.stdin.write(public.hex() + "\n")
            process.stdin.flush()
            port = int(process.stdout.readline())
            with httpx.Client(
                base_url="http://127.0.0.1:" + str(port),
                headers={"Host": host},
                trust_env=False,
                timeout=5,
            ) as client:
                sender = Sender(key, public, client, host)
                assert len(sender.open()) == 110
                target = {
                    "v": 1,
                    "platform": "ios",
                    "transport": "apns_relay",
                    "registration": {"token": os.urandom(32).hex()},
                }
                assert (
                    client.post(sender.path + "/claim", json=target).status_code == 202
                )
                challenge = json.loads(process.stdout.readline())["so_challenge"]
                assert challenge["id"] == sender.enrollment.hex()
                plaintext = wire.compact(
                    {
                        "v": 1,
                        "platform": "ios",
                        "transport": "apns_relay",
                        "device_key": phone.public_key().public_bytes_raw().hex(),
                        "name": "Test iPhone",
                        "model": "iPhone",
                    }
                )
                iv = os.urandom(12)
                blob = iv + wire.blob_cipher(sender.secret, sender.enrollment).encrypt(
                    iv, plaintext, sender.enrollment + public
                )
                data = client.post(
                    sender.path + "/complete",
                    json={"nonce": challenge["nonce"], "blob": blob.hex()},
                ).json()
                assert sender.pending() == wire.comparison(
                    sender.secret,
                    sender.enrollment,
                    blob,
                    bytes.fromhex(data["route_id"]),
                )
                sender.finish(True)
                # A cancelled registration must be safe to retry after losing
                # the signed request's response, without decrypting the claim.
                cancelled = Sender(key, public, client, host)
                cancelled.open()
                assert client.post(cancelled.path + "/claim", json=target).status_code == 202
                nonce = json.loads(process.stdout.readline())["so_challenge"]["nonce"]
                invalid = os.urandom(len(blob))
                result = client.post(
                    cancelled.path + "/complete",
                    json={"nonce": nonce, "blob": invalid.hex()},
                )
                assert result.status_code == 201
                cancelled.cancel()
                cancelled.cancel()
                try:
                    cancelled.pending()
                except ValueError as exc:
                    assert str(exc) == "Invitation unavailable"
                else:
                    raise AssertionError("Cancelled enrollment remained available")
                sock = socket.create_connection(("127.0.0.1", port))
                with connect(
                    "ws://" + host + "/v1/beat",
                    sock=sock,
                    proxy=None,
                    compression=None,
                    ping_interval=None,
                    max_size=64,
                ) as ws:
                    ws.send(sender.hello(ws.recv(timeout=4)))
                    assert wire.ack(ws.recv(timeout=4))[1] == 1
                    ws.send(sender.notification(2))
                    assert wire.ack(ws.recv(timeout=4))[1] == 2
                    packet = json.loads(process.stdout.readline())
                    assert "Encrypted test" not in str(packet)
                    so = packet["so"]
                    alert = wire.unseal(
                        phone,
                        public,
                        base64.b64decode(so["r"]),
                        base64.b64decode(so["c"]),
                        base64.b64decode(so["s"]),
                    )
                    assert alert["title"] == "Encrypted test received"
                    ws.send(wire.frame(0, 3, b""))
                    assert wire.ack(ws.recv(timeout=4))[1:4] == (3, 2, 1)
                    from linux_sensor import through_relay

                    asyncio.run(through_relay(ws, process, sender, phone))
                response = client.delete(
                    "/v1/routes/" + data["route_id"],
                    headers={"Authorization": "Bearer " + data["deletion_token"]},
                )
                assert response.status_code == 204, response.status_code
                print(
                    f"{environment} loopback enrollment, proof, confirmation, encrypted alert, acknowledgment and removal passed"
                )
        finally:
            process.terminate()


if __name__ == "__main__":
    check()
