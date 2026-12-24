"""Pairing routes: challenge-response protocol, cert exchange, unpair."""
from __future__ import annotations

import asyncio
import hashlib
import hmac as hmac_mod
import logging
import os
import secrets
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

logger = logging.getLogger(__name__)

import aiosqlite
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ec import (
    SECP256R1,
    EllipticCurvePrivateKey,
    generate_private_key,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, field_validator

from squirrelops_home_sensor.api.deps import get_config, get_db, get_event_bus, verify_client_cert
from squirrelops_home_sensor.api.pairing_authority import (
    cert_fingerprint,
    sign_client_cert,
)
from squirrelops_home_sensor.api.pairing_validation import validated_client_name
from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.secure_io import atomic_write_private_text
from squirrelops_home_sensor.tls_client_auth import client_cert_fingerprint_from_scope

router = APIRouter(prefix="/pairing", tags=["pairing"])

# Setup-key and session lifecycle constants
PAIRING_PROTOCOL_VERSION = 2
CODE_EXPIRY_SECONDS = 600  # 10 minutes
MAX_FAILED_ATTEMPTS = 5
MAX_ACTIVE_SESSIONS = 32
MAX_CHALLENGES_PER_MINUTE = 10
SESSION_EXPIRY_SECONDS = 300
_SETUP_KEY_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_SETUP_KEY_CHARACTERS = 20


# ---------- Request/Response models ----------


class ChallengeResponse(BaseModel):
    protocol_version: int
    challenge_id: str
    challenge: str  # hex-encoded 32 random bytes
    sensor_id: str
    sensor_name: str


class VerifyRequest(BaseModel):
    challenge_id: str
    response: str  # hex-encoded HMAC-SHA256 over the v2 transcript
    client_nonce: str  # hex-encoded 32 random bytes
    client_name: str

    @field_validator("client_name")
    @classmethod
    def validate_client_name(cls, value: str) -> str:
        return validated_client_name(value)


class VerifyResponse(BaseModel):
    encrypted_ca_cert: str  # hex-encoded nonce + AES-GCM ciphertext
    server_nonce: str  # hex-encoded 32 random bytes


class CompleteRequest(BaseModel):
    challenge_id: str
    encrypted_csr: str  # hex-encoded nonce + AES-GCM ciphertext


class CompleteResponse(BaseModel):
    encrypted_client_cert: str  # hex-encoded nonce + AES-GCM ciphertext
    pairing_id: int


class UnpairResponse(BaseModel):
    id: int
    status: str


class LocalEnrollmentConfirmRequest(BaseModel):
    request_id: str


class LocalEnrollmentConfirmResponse(BaseModel):
    pairing_id: int
    status: str


async def _require_local_enrollment_client_cert(request: Request) -> str:
    fingerprint = client_cert_fingerprint_from_scope(request.scope)
    if fingerprint is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local enrollment confirmation requires a client certificate.",
        )
    return fingerprint


# ---------- Helpers ----------


def _generate_code() -> str:
    """Generate a 100-bit, human-readable setup key."""
    raw = "".join(secrets.choice(_SETUP_KEY_ALPHABET) for _ in range(_SETUP_KEY_CHARACTERS))
    return "-".join(raw[index : index + 4] for index in range(0, len(raw), 4))


def _update_code_file(ps: dict) -> None:
    """Atomically store the current setup key in the private data directory."""
    code_file = ps.get("code_file")
    if code_file is None:
        return
    try:
        atomic_write_private_text(Path(code_file), ps["code"] + "\n")
    except OSError as exc:
        logger.error("Failed to store pairing setup key: %s", exc)


def _sensor_value(config: dict, key: str, legacy_key: str, default: str) -> str:
    sensor = config.get("sensor", {})
    return str(sensor.get(key) or config.get(legacy_key) or default)


def _proof_message(challenge: bytes, client_nonce: bytes, sensor_id: str) -> bytes:
    """Build the domain-separated transcript authenticated by the setup key."""
    return (
        b"squirrelops-pairing-v2\0"
        + challenge
        + client_nonce
        + sensor_id.encode("utf-8")
    )


def _decode_hex(value: str, *, expected_length: int, field_name: str) -> bytes:
    try:
        decoded = bytes.fromhex(value)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{field_name} must be valid hexadecimal.",
        ) from exc
    if len(decoded) != expected_length:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{field_name} has an invalid length.",
        )
    return decoded


def _prune_pairing_state(ps: dict) -> None:
    now = time.time()
    ps["sessions"] = {
        key: value
        for key, value in ps["sessions"].items()
        if now - value["created_at"] <= SESSION_EXPIRY_SECONDS
    }
    for source, timestamps in list(ps["challenge_requests"].items()):
        recent = [timestamp for timestamp in timestamps if now - timestamp <= 60]
        if recent:
            ps["challenge_requests"][source] = recent
        else:
            del ps["challenge_requests"][source]


def _regenerate_code(ps: dict) -> None:
    ps["code"] = _generate_code()
    ps["code_created_at"] = time.time()
    ps["code_invalidated"] = False
    ps["sessions"].clear()
    _update_code_file(ps)
    logger.info("Pairing setup key regenerated")


def _generate_ca(sensor_name: str) -> tuple[EllipticCurvePrivateKey, x509.Certificate]:
    """Generate a self-signed ECDSA P-256 CA certificate."""
    ca_key = generate_private_key(SECP256R1())
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, f"SquirrelOps Sensor CA ({sensor_name})"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    return ca_key, ca_cert


def _init_pairing_state(app_state, config: dict) -> dict:
    """Initialize or return existing pairing state on app.state."""
    if not hasattr(app_state, "pairing_state") or app_state.pairing_state is None:
        # Use CA from startup if available, otherwise generate (for --no-tls / tests)
        ca_key = getattr(app_state, "ca_key", None)
        ca_cert = getattr(app_state, "ca_cert", None)
        if ca_key is None or ca_cert is None:
            sensor_name = _sensor_value(config, "name", "sensor_name", "SquirrelOps")
            ca_key, ca_cert = _generate_ca(sensor_name)

        code = _generate_code()
        data_dir = config.get("sensor", {}).get("data_dir")
        app_state.pairing_state = {
            "code": code,
            "code_created_at": time.time(),
            "code_invalidated": False,
            "code_file": Path(data_dir) / "pairing-key" if data_dir else None,
            "sessions": {},
            "lifecycle_lock": asyncio.Lock(),
            "challenge_requests": {},
            "ca_key": ca_key,
            "ca_cert": ca_cert,
        }
        # Store code for display
        app_state.pairing_code = code
        logger.info("Pairing setup key generated")
    return app_state.pairing_state


def _maybe_regenerate_code(ps: dict) -> None:
    """Regenerate a setup key once it expires or has been consumed."""
    elapsed = time.time() - ps["code_created_at"]
    if elapsed > CODE_EXPIRY_SECONDS or ps["code_invalidated"]:
        _regenerate_code(ps)
    _prune_pairing_state(ps)


# ---------- Routes (no auth except DELETE) ----------


class LocalCodeResponse(BaseModel):
    code: str


@router.post(
    "/local/confirm",
    response_model=LocalEnrollmentConfirmResponse,
)
async def confirm_local_enrollment(
    body: LocalEnrollmentConfirmRequest,
    request: Request,
    fingerprint: str = Depends(_require_local_enrollment_client_cert),
):
    """Activate a pending local pairing after its Keychain key proves mTLS possession."""
    authority = getattr(request.app.state, "local_enrollment_authority", None)
    if authority is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Local enrollment is unavailable.",
        )
    pairing_id = await authority.confirm(
        request_id=body.request_id,
        cert_fingerprint=fingerprint,
    )
    if pairing_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Pending local enrollment was not found or has expired.",
        )
    return LocalEnrollmentConfirmResponse(pairing_id=pairing_id, status="active")


@router.get("/local/code", response_model=LocalCodeResponse)
async def get_local_code(
    request: Request,
    config: dict = Depends(get_config),
):
    """Deprecated and disabled.

    This used to disclose the pairing code to any loopback TCP client, which let
    any local process self-pair. Loopback TCP cannot carry peer credentials, so
    local auto-pairing now happens over a peer-verified Unix socket (see
    api/local_pairing.py). Always returns 403.
    """
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Local pairing has moved to the verified pairing socket.",
    )


@router.get("/code/challenge", response_model=ChallengeResponse)
async def get_challenge(
    request: Request,
    config: dict = Depends(get_config),
):
    """Issue a random challenge for the pairing protocol. No auth required."""
    ps = _init_pairing_state(request.app.state, config)
    async with ps["lifecycle_lock"]:
        return _get_challenge(request, config, ps)


def _get_challenge(request: Request, config: dict, ps: dict) -> ChallengeResponse:
    _maybe_regenerate_code(ps)

    source = request.client.host if request.client else "unknown"
    requests = ps["challenge_requests"].setdefault(source, [])
    if len(requests) >= MAX_CHALLENGES_PER_MINUTE:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many pairing attempts. Try again shortly.",
        )
    if len(ps["sessions"]) >= MAX_ACTIVE_SESSIONS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many active pairing sessions. Try again shortly.",
        )
    requests.append(time.time())

    challenge = os.urandom(32)
    challenge_id = secrets.token_hex(16)
    ps["sessions"][challenge_id] = {
        "challenge": challenge,
        "created_at": time.time(),
        "failed_attempts": 0,
        "shared_key": None,
        "client_name": None,
        "verified": False,
    }

    return ChallengeResponse(
        protocol_version=PAIRING_PROTOCOL_VERSION,
        challenge_id=challenge_id,
        challenge=challenge.hex(),
        sensor_id=_sensor_value(config, "id", "sensor_id", "unknown"),
        sensor_name=_sensor_value(config, "name", "sensor_name", "SquirrelOps"),
    )


@router.post("/verify", response_model=VerifyResponse)
async def verify_pairing(
    body: VerifyRequest,
    request: Request,
    config: dict = Depends(get_config),
):
    """Verify HMAC response, derive shared key, return encrypted CA cert. No auth required."""
    ps = _init_pairing_state(request.app.state, config)
    async with ps["lifecycle_lock"]:
        return _verify_pairing(body, config, ps)


def _verify_pairing(body: VerifyRequest, config: dict, ps: dict) -> VerifyResponse:
    _maybe_regenerate_code(ps)

    session = ps["sessions"].get(body.challenge_id)
    if session is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pairing challenge is missing or expired.",
        )

    client_nonce = _decode_hex(
        body.client_nonce, expected_length=32, field_name="client_nonce"
    )
    sensor_id = _sensor_value(config, "id", "sensor_id", "unknown")
    expected = hmac_mod.new(
        ps["code"].encode("utf-8"),
        _proof_message(session["challenge"], client_nonce, sensor_id),
        hashlib.sha256,
    ).hexdigest()

    # compare_digest(str, str) rejects non-ASCII text with TypeError. Treat a
    # malformed proof as the same counted authentication failure as a wrong
    # proof, and compare only the bounded canonical hex representation.
    if (
        len(body.response) != 64
        or any(character not in "0123456789abcdef" for character in body.response)
        or not hmac_mod.compare_digest(body.response, expected)
    ):
        session["failed_attempts"] += 1
        if session["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
            del ps["sessions"][body.challenge_id]
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid pairing setup key.",
        )

    # The high-entropy setup key authenticates the provisional TLS channel;
    # HKDF then creates a session-specific key for certificate exchange.
    ikm = ps["code"].encode("utf-8") + session["challenge"] + client_nonce
    shared_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=sensor_id.encode("utf-8"),
        info=b"squirrelops-pairing-v2",
    ).derive(ikm)

    session["shared_key"] = shared_key
    session["client_name"] = body.client_name
    session["verified"] = True

    # Encrypt CA cert with shared key
    ca_cert_pem = ps["ca_cert"].public_bytes(serialization.Encoding.PEM)
    aesgcm = AESGCM(shared_key)
    nonce = os.urandom(12)
    encrypted_ca_cert = aesgcm.encrypt(nonce, ca_cert_pem, None)

    server_nonce = os.urandom(32)

    return VerifyResponse(
        encrypted_ca_cert=(nonce + encrypted_ca_cert).hex(),
        server_nonce=server_nonce.hex(),
    )


@router.post("/complete", response_model=CompleteResponse)
async def complete_pairing(
    body: CompleteRequest,
    request: Request,
    db: aiosqlite.Connection = Depends(get_db),
    config: dict = Depends(get_config),
):
    """Decrypt CSR, sign client cert, store pairing, return encrypted cert. No auth required."""
    ps = _init_pairing_state(request.app.state, config)
    # One setup key covers all outstanding challenges, not just this request.
    # Keep lookup, certificate persistence, and key consumption in the same
    # critical section. Verify/challenge cannot mutate the session while DB
    # operations yield, and a queued completion revalidates after acquiring it.
    async with ps["lifecycle_lock"]:
        return await _complete_pairing(body, request, db, ps)


async def _complete_pairing(
    body: CompleteRequest, request: Request, db: aiosqlite.Connection, ps: dict,
) -> CompleteResponse:
    _maybe_regenerate_code(ps)

    session = ps["sessions"].get(body.challenge_id)
    if session is None or not session.get("verified") or session.get("shared_key") is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pairing not verified. Complete challenge/verify first.",
        )

    shared_key = session["shared_key"]

    # Decrypt CSR
    try:
        encrypted_csr_bytes = bytes.fromhex(body.encrypted_csr)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="encrypted_csr must be valid hexadecimal.",
        ) from exc
    if len(encrypted_csr_bytes) < 29:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="encrypted_csr has an invalid length.",
        )
    csr_nonce = encrypted_csr_bytes[:12]
    csr_ciphertext = encrypted_csr_bytes[12:]

    try:
        aesgcm = AESGCM(shared_key)
        csr_pem = aesgcm.decrypt(csr_nonce, csr_ciphertext, None)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to decrypt CSR.",
        )

    try:
        csr = x509.load_pem_x509_csr(csr_pem)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid CSR.",
        )
    if not csr.is_signature_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid CSR signature.",
        )

    # Sign client cert
    client_cert = sign_client_cert(csr, ps["ca_key"], ps["ca_cert"])
    fingerprint = cert_fingerprint(client_cert)

    # Consume before the first database await. Cancellation or a lost commit
    # acknowledgement must not make an already-issued certificate's setup key
    # reusable. Invalid proofs/CSRs return above without consuming the key.
    ps["code_invalidated"] = True
    ps["sessions"].clear()
    code_file = ps.get("code_file")
    if code_file is not None:
        try:
            Path(code_file).unlink(missing_ok=True)
        except OSError:
            logger.warning("Failed to remove consumed pairing setup key")

    # Store pairing record — mark as local if the request came from localhost
    now = datetime.now(UTC).isoformat()
    client_host = request.client.host if request.client else None
    is_local = 1 if client_host in ("127.0.0.1", "::1", "localhost") else 0
    async with transaction(db):
        cursor = await db.execute(
            """INSERT INTO pairing (client_name, client_cert_fingerprint, is_local, paired_at)
               VALUES (?, ?, ?, ?)""",
            (session["client_name"], fingerprint, is_local, now),
        )
    pairing_id = cursor.lastrowid
    if pairing_id is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to store pairing.",
        )

    # Encrypt client cert with shared key
    client_cert_pem = client_cert.public_bytes(serialization.Encoding.PEM)
    cert_nonce = os.urandom(12)
    encrypted_client_cert = aesgcm.encrypt(cert_nonce, client_cert_pem, None)

    return CompleteResponse(
        encrypted_client_cert=(cert_nonce + encrypted_client_cert).hex(),
        pairing_id=pairing_id,
    )


# ---------- Unpair (requires auth) ----------


async def local_device_invitation(ps: dict, config: dict, host: str | None, port: int) -> dict:
    """Only the root-peer enrollment socket can invoke this operation."""
    from squirrelops_home_sensor.api.local_enrollment import LocalEnrollmentError

    async with ps["lifecycle_lock"]:
        _maybe_regenerate_code(ps)
        expires = int(ps["code_created_at"] + CODE_EXPIRY_SECONDS)
        if not host or expires - time.time() < 30:
            raise LocalEnrollmentError("No current LAN invitation")
        return {
            "sensor_id": _sensor_value(config, "id", "sensor_id", "unknown"),
            "host": str(host),
            "port": port,
            "ca_sha256": ps["ca_cert"].fingerprint(hashes.SHA256()).hex(),
            "setup_key": ps["code"],
            "expires_at": expires,
        }


class Manager(BaseModel):
    id: int
    client_name: str
    paired_at: str
    fingerprint: str
    revision: str
    is_current: bool


def _revision(fingerprint: str) -> str:
    return hashlib.sha256(fingerprint.encode()).hexdigest()


async def managers(db, current: str | None = None) -> list[Manager]:
    cursor = await db.execute(
        """SELECT id, client_name, paired_at, client_cert_fingerprint
           FROM pairing WHERE status = 'active' ORDER BY id"""
    )
    return [
        Manager(
            id=row[0], client_name=row[1], paired_at=row[2],
            fingerprint=row[3].removeprefix("sha256:")[:16],
            revision=_revision(row[3]), is_current=row[3] == current,
        )
        for row in await cursor.fetchall()
    ]


@router.get("", response_model=list[Manager])
async def list_managers(
    db: aiosqlite.Connection = Depends(get_db),
    auth: dict = Depends(verify_client_cert),
):
    return await managers(db, auth["fingerprint"])


async def revoke_manager(
    db, ps: dict, pairing_id: int, expected: str | None, *,
    actor: str | None = None, event_bus: EventBus | None = None,
) -> None:
    """Host recovery and mTLS removal share one atomic compare-and-delete."""
    from squirrelops_home_sensor.api.ws import disconnect_manager

    closing: list[asyncio.Task[None]] = []
    async with ps["lifecycle_lock"]:
        async with transaction(db) as tx:
            cursor = await db.execute(
                "SELECT client_cert_fingerprint, status FROM pairing WHERE id = ?",
                (pairing_id,),
            )
            row = await cursor.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="Pairing not found")
            fingerprint = row[0]
            if actor is not None:
                caller = await db.execute(
                    "SELECT 1 FROM pairing WHERE client_cert_fingerprint = ? AND status = 'active'",
                    (actor,),
                )
                if not await caller.fetchone():
                    raise HTTPException(status_code=403, detail="Access revoked")
                if expected is None and actor != fingerprint:
                    raise HTTPException(status_code=428, detail="Review the current pairing")
            if expected is not None and (
                row[1] != "active" or expected != _revision(fingerprint)
            ):
                raise HTTPException(status_code=412, detail="Pairing changed")
            if ps.get("phones"):
                await ps["phones"].revoke(tx, fingerprint)
            await db.execute("DELETE FROM pairing WHERE id = ?", (pairing_id,))

            def invalidate() -> None:
                # Runs even when the caller was cancelled during commit.
                closing.extend(disconnect_manager(fingerprint))
                ps["code_invalidated"] = True
                ps["sessions"].clear()
                _regenerate_code(ps)

            tx.after_commit(invalidate)
            if event_bus is not None:
                # Queue fan-out after disconnecting the revoked sockets. A
                # pairing ID can be reused, so identify the removed revision.
                async with event_bus.transaction(db) as events:
                    await events.publish("pairing.revoked", {
                        "id": pairing_id, "state": "revoked", "revision": _revision(fingerprint),
                    })
    if closing:
        await asyncio.shield(asyncio.gather(*closing))


@router.delete("/{pairing_id}", response_model=UnpairResponse)
async def unpair(
    pairing_id: int,
    request: Request,
    event_bus: EventBus = Depends(get_event_bus),
    db: aiosqlite.Connection = Depends(get_db),
    config: dict = Depends(get_config),
    _auth: dict = Depends(verify_client_cert),
):
    """Legacy clients may remove themselves. Other removals require a revision."""
    tag = request.headers.get("if-match")
    if tag is not None and (len(tag) != 66 or not (tag.startswith('"') and tag.endswith('"'))):
        raise HTTPException(status_code=400, detail="Invalid pairing revision")
    await revoke_manager(
        db, _init_pairing_state(request.app.state, config), pairing_id,
        tag[1:-1] if tag is not None else None, actor=_auth["fingerprint"], event_bus=event_bus,
    )
    return UnpairResponse(id=pairing_id, status="unpaired")
