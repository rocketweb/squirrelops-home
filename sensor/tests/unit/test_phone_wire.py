import json
import os
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric import x25519

from squirrelops_home_sensor.phone import wire as w
from squirrelops_home_sensor.phone.enrollment import Invitation

V = json.loads((Path(__file__).resolve().parents[3] / "wire/vectors/v1.json").read_bytes())


def field(name):
    return bytes.fromhex(V[name])


def test_wire():
    device = x25519.X25519PrivateKey.from_private_bytes(field("device"))
    sender, route, enrollment, secret = map(field, ("sender", "route", "enrollment", "secret"))
    assert w.padded(V["alert"]) == field("padded")
    assert w.padded({**V["alert"], "body": "🐿"*500}) == field("shortened")
    assert w.unseal(device, sender, route, field("cipher"), field("signature")) == V["alert"]
    with pytest.raises(InvalidSignature):
        w.unseal(device, sender, bytes(16), field("cipher"), field("signature"))
    with pytest.raises(InvalidSignature):
        w.verify(sender, field("signed") + b"!", field("request_signature"))
    with pytest.raises(InvalidTag):
        w.SUITE.decrypt(field("cipher"), device, b"squirrelops-push/1" + bytes(16))
    assert w.invitation(enrollment, secret, sender) == V["invitation"]
    assert w.comparison(secret, enrollment, field("blob"), route) == V["comparison"]
    assert w.open_blob(secret, enrollment, sender, field("blob")) == json.loads(field("plain"))
    assert w.decode(field("frame")) == (1, 2, field("frame")[9:1182])
    assert w.ack(field("ack")) == (0, 3, 2, 1, 0, 0)
    signed = w.request_bytes("relay.example", "POST", "/v1/enrollments", 1800000000,
                             route, field("body"))
    assert signed == field("signed")
    w.verify(sender, signed, field("request_signature"))


def test_invalid_sizes():
    for n in range(1350):
        for size, parse in ((1280, w.decode), (64, w.ack)):
            if n != size:
                with pytest.raises(ValueError):
                    parse(os.urandom(n))
    for kind in (0, 1, 2, 3, 4, 16):
        body = bytes(w.SIZES[kind])
        sequence = 1 if kind == 16 else 2
        assert w.decode(w.frame(kind, sequence, body)) == (kind, sequence, body)


@pytest.mark.parametrize("reply", [None, [], {}, {"expires_at": True}, {"expires_at": "600"}])
def test_invitation_rejects_malformed_expiry(monkeypatch, reply):
    invite = Invitation(None, None, None)
    monkeypatch.setattr(invite, "request", lambda *args: reply)
    with pytest.raises(ValueError, match="Invalid enrollment expiry"):
        invite.open()


@pytest.mark.parametrize("reply", [None, [], {}, {"route_id": None, "blob": "00"}, {"route_id": ""}])
def test_invitation_rejects_malformed_claim(monkeypatch, reply):
    invite = Invitation(None, None, None)
    monkeypatch.setattr(invite, "request", lambda *args: reply)
    with pytest.raises(ValueError):
        invite.pending()
    assert invite.route is None and invite.device is None


def test_missing_invitation_is_success_only_for_rejection(monkeypatch):
    from unittest.mock import Mock

    from cryptography.hazmat.primitives.asymmetric import ec

    client = Mock()
    client.request.return_value.status_code = 404
    client.request.return_value.is_success = False
    invitation = Invitation(ec.generate_private_key(ec.SECP256R1()), os.urandom(65), client)
    invitation.cancel()
    with pytest.raises(ValueError, match="unavailable"):
        invitation.pending()
    invitation.route, invitation.device = os.urandom(16), os.urandom(32)
    invitation.blob = os.urandom(64)
    with pytest.raises(ValueError, match="unavailable"):
        invitation.finish(True)
    monkeypatch.setattr(invitation, "_read_claim", lambda: (os.urandom(16), os.urandom(64)))
    invitation.cancel()
    assert invitation.device is None
    with pytest.raises(ValueError, match="Missing phone proof"):
        invitation.finish(True)
