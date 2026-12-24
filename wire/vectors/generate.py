"""Generate once using public, fixed test keys. Both signing and HPKE use fresh randomness."""
import json
import struct
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from squirrelops_home_sensor.phone import wire as w

key = ec.derive_private_key(42, ec.SECP256R1())
sender = key.public_key().public_bytes(ser.Encoding.X962, ser.PublicFormat.CompressedPoint)
device = x25519.X25519PrivateKey.from_private_bytes(bytes(range(32)))
secret = bytes(range(32, 64))
route, enrollment = bytes(range(16)), bytes(range(16, 32))
alert = dict(zip(w.FIELDS, [1, "ab" * 16, 26, "alert.new", "high", "decoy.trip", "File server",
                            "A test device connected 🐿", "2026-12-17T10:00:00Z",
                            "2026-12-17T10:00:01Z", "Example", 0, "alert"], strict=True))
public = device.public_key().public_bytes_raw()
cipher, sig = w.seal(key, public, route, alert)
plain = w.compact(dict(v=1, platform="ios", transport="apns_relay", name="Test",
                       model="iPhone", device_key=public.hex()))
blob = bytes(12) + w.blob_cipher(secret, enrollment).encrypt(bytes(12), plain, enrollment + sender)
push = route + b"\x01" + bytes(16) + struct.pack(">I", 1900000000) + cipher + sig
body = w.compact({"id": enrollment.hex(), "platform":"ios", "transport":"apns_relay", "v":1})
signed = w.request_bytes("relay.example", "POST", "/v1/enrollments", 1800000000, route, body)
fixtures = dict(sender=sender, route=route, secret=secret, enrollment=enrollment,
                device=device.private_bytes_raw(), public=public, alert=alert,
                padded=w.padded(alert), shortened=w.padded({**alert, "body":"🐿"*500}),
                cipher=cipher, signature=sig, blob=blob, plain=plain,
                comparison=w.comparison(secret, enrollment, blob, route),
                invitation=w.invitation(enrollment, secret, sender),
                frame=w.frame(1, 2, push, bytes),
                ack=struct.pack(">BQQBII", 0, 3, 2, 1, 0, 0) + bytes(38),
                body=body, signed=signed, request_signature=w.sign(key, signed))
Path(__file__).with_name("v1.json").write_text(json.dumps(fixtures, indent=2, default=bytes.hex)+"\n")
