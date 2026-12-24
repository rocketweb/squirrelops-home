"""Pure notification protocol. See wire/FORMAT.md for the byte contract."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SUITE = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305)
FIELDS = ("v", "msg_id", "alert_id", "event", "severity", "alert_type", "title", "body",
          "created_at", "sent_at", "sensor", "delayed_seconds", "kind")
SIZES = {0: 0, 1: 1173, 2: 1177, 3: 16, 4: 16, 16: 97}


def exact(data: bytes, size: int) -> bytes:
    if len(data) != size:
        raise ValueError("Incorrect field size")
    return data


def compact(obj: dict) -> bytes:
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def padded(alert: dict) -> bytes:
    obj = {k: alert[k] for k in FIELDS}
    if "valid_until" in alert:
        obj["valid_until"] = alert["valid_until"]
    if obj != alert or obj["v"] != 1 or not isinstance(obj["body"], str):
        raise ValueError("Invalid alert")
    raw = compact(obj)
    if len(raw) > 1022:
        text = obj["body"]
        lo, hi = 0, min(1022, len(text))
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if len(compact({**obj, "body": text[:mid] + "…"})) <= 1022:
                lo = mid
            else:
                hi = mid - 1
        raw = compact({**obj, "body": text[:lo] + "…"})
    if len(raw) > 1022:
        raise ValueError("Alert metadata too large")
    return (struct.pack(">H", len(raw)) + raw).ljust(1024, b"\0")


def sign(key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    if not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("P-256 required")
    pair = utils.decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    return b"".join(n.to_bytes(32) for n in pair)


def verify(sender: bytes, message: bytes, signature: bytes) -> None:
    key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), exact(sender, 33))
    exact(signature, 64)
    der = utils.encode_dss_signature(int.from_bytes(signature[:32]), int.from_bytes(signature[32:]))
    key.verify(der, message, ec.ECDSA(hashes.SHA256()))


def seal(key: ec.EllipticCurvePrivateKey, device: bytes, route: bytes, alert: dict):
    recipient = x25519.X25519PublicKey.from_public_bytes(device)
    cipher = SUITE.encrypt(padded(alert), recipient, b"squirrelops-push/1" + exact(route, 16))
    return cipher, sign(key, b"squirrelops-push-msg/1" + route + cipher)


def unseal(device, sender: bytes, route: bytes, cipher: bytes, signature: bytes) -> dict:
    verify(sender, b"squirrelops-push-msg/1" + exact(route, 16) + exact(cipher, 1072), signature)
    raw = SUITE.decrypt(cipher, device, b"squirrelops-push/1" + route)
    end = 2 + int.from_bytes(raw[:2])
    if end > 1024 or any(raw[end:]):
        raise ValueError("Invalid padding")
    return json.loads(raw[2:end])


def derive(secret: bytes, enrollment: bytes, info: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, exact(enrollment, 16), info).derive(exact(secret, 32))


def blob_cipher(secret: bytes, enrollment: bytes) -> ChaCha20Poly1305:
    return ChaCha20Poly1305(derive(secret, enrollment, b"squirrelops-enroll-blob/1"))


def open_blob(secret: bytes, enrollment: bytes, sender: bytes, blob: bytes) -> dict:
    raw = blob_cipher(secret, enrollment).decrypt(blob[:12], blob[12:], enrollment + sender)
    return json.loads(raw)


def comparison(secret: bytes, enrollment: bytes, blob: bytes, route: bytes) -> str:
    info = b"squirrelops-enroll-sas/1" + hashlib.sha256(blob).digest() + exact(route, 16)
    return f"{int.from_bytes(derive(secret, enrollment, info)[:4]) % 1000000:06d}"


def invitation(enrollment: bytes, secret: bytes, sender: bytes) -> str:
    raw = b"\x01" + exact(enrollment, 16) + exact(secret, 32) + exact(sender, 33)
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def request_bytes(host: str, method: str, path: str, stamp: int, nonce: bytes, body: bytes):
    return "\n".join(("squirrelops-relay-req/1", host, method, path, str(stamp),
                      exact(nonce, 16).hex(), hashlib.sha256(body).hexdigest())).encode()


def frame(kind: int, seq: int, body: bytes, random=os.urandom) -> bytes:
    if kind not in SIZES or not 1 <= seq < 2**64 or (kind == 16) != (seq == 1):
        raise ValueError("Invalid frame")
    exact(body, SIZES[kind])
    if kind in (1, 2) and body[16] > 1:
        raise ValueError("Invalid urgency")
    return struct.pack(">BQ", kind, seq) + body + random(1271 - len(body))


def decode(data: bytes):
    kind, seq = struct.unpack_from(">BQ", exact(data, 1280))
    body = data[9:9 + SIZES.get(kind, 0)]
    frame(kind, seq, body, bytes)
    return kind, seq, body


def ack(data: bytes):
    flag, seq, previous, result, retry, silent = struct.unpack_from(">BQQBII", exact(data, 64))
    if (flag > 1 or not seq or previous >= seq or result > 4 or bool(previous) != bool(result)
            or (result != 3 and retry) or (not flag and silent)):
        raise ValueError("Invalid acknowledgment")
    return flag, seq, previous, result, retry, silent
