"""Nonidentifying TLS observations used only for native virtual hosts."""

from __future__ import annotations

import ipaddress
import json
import ssl
from dataclasses import asdict, dataclass

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

TLS_SHAPE = "tls:shape"


@dataclass(frozen=True)
class Shape:
    key: str
    digest: str
    seconds: int
    serial_bytes: int
    names: str
    version: str
    cipher: str

    @classmethod
    def read(cls, data: bytes) -> Shape | None:
        if not isinstance(data, bytes) or len(data) > 512:
            return None
        try:
            shape = cls(**json.loads(data))
        except (TypeError, ValueError, RecursionError):
            return None
        if (
            shape.key not in ("p256", "p384", "rsa2048")
            or shape.digest not in ("sha256", "sha384")
            or type(shape.seconds) is not int
            or not 3600 <= shape.seconds <= 3660 * 86400
            or type(shape.serial_bytes) is not int
            or not 1 <= shape.serial_bytes <= 20
            or not isinstance(shape.names, str)
            or shape.names.count("D") > 2
            or shape.names.count("I") > 1
            or set(shape.names) - set("ID")
            or shape.version not in ("TLSv1.2", "TLSv1.3")
            or not isinstance(shape.cipher, str)
            or not 1 <= len(shape.cipher) <= 96
            or not all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in shape.cipher)
        ):
            return None
        return shape

    def encode(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("ascii")

    def make_key(self):
        if self.key == "rsa2048":
            return rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return ec.generate_private_key(ec.SECP256R1() if self.key == "p256" else ec.SECP384R1())

    def configure(self, context: ssl.SSLContext) -> None:
        # A single observed cipher is a preference, not an exhaustive list.
        # TLS 1.3 suites cannot be ordered with SSLContext.set_ciphers.
        if self.version != "TLSv1.2":
            return
        suites = [item["name"] for item in context.get_ciphers() if item["protocol"] != "TLSv1.3"]
        if self.cipher not in suites:
            return
        if ("-RSA-" if self.key == "rsa2048" else "-ECDSA-") not in self.cipher:
            return
        suites.remove(self.cipher)
        context.set_ciphers(":".join([self.cipher, *suites]))
        context.maximum_version = ssl.TLSVersion.TLSv1_2


def describe(cert: x509.Certificate, version: str, cipher: str) -> bytes | None:
    """Recognize simple self-issued leaves. Discard every original name and key."""
    if (
        cert.issuer != cert.subject
        or len(cert.subject) != 1
        or not cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    ):
        return None
    key = cert.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        kind = {"secp256r1": "p256", "secp384r1": "p384"}.get(key.curve.name)
    elif isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048:
        kind = "rsa2048"
    else:
        return None
    if not kind or cert.signature_hash_algorithm is None:
        return None
    names = ""
    try:
        extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        pass
    else:
        if extension.critical or len(extension.value) > 3:
            return None
        for name in extension.value:
            if isinstance(name, x509.DNSName):
                names += "D"
            elif isinstance(name, x509.IPAddress) and isinstance(name.value, ipaddress.IPv4Address):
                names += "I"
            else:
                return None
    data = Shape(
        kind,
        cert.signature_hash_algorithm.name,
        int((cert.not_valid_after_utc - cert.not_valid_before_utc).total_seconds()),
        (cert.serial_number.bit_length() + 8) // 8,
        names,
        version,
        cipher,
    ).encode()
    return data if Shape.read(data) else None
