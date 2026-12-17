"""Self-signed TLS identity generation for virtual mimic hosts."""

from __future__ import annotations

import ipaddress
import os
import secrets
import ssl
import tempfile
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from squirrelops_home_sensor.decoys.identity import (
    canonicalize_decoy_hostname,
    mdns_label,
)
from squirrelops_home_sensor.decoys.tls_shape import Shape


def generate_host_tls_identity(
    hostname: str,
    bind_address: str,
    *,
    shape: Shape | None = None,
    prepared_key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey | None = None,
) -> tuple[str, str]:
    """Generate a stable-persistable certificate/key pair for one fake host."""
    canonical = canonicalize_decoy_hostname(hostname)
    label = mdns_label(canonical)
    mdns_hostname = f"{label}.local"
    dns_names = [canonical]
    if mdns_hostname != canonical:
        dns_names.append(mdns_hostname)
    # X.509 Common Name values are limited to 64 characters. A valid
    # 63-character DNS label plus either supported suffix can exceed that
    # legacy field, while remaining valid in Subject Alternative Name.
    common_name = canonical if len(canonical) <= 64 else label
    key = prepared_key or (shape.make_key() if shape else ec.generate_private_key(ec.SECP256R1()))
    names = [x509.DNSName(name) for name in dns_names]
    ip = x509.IPAddress(ipaddress.ip_address(bind_address))
    serial = x509.random_serial_number()
    lifetime = timedelta(days=825, minutes=5)
    if shape:
        bits = shape.serial_bytes * 8 - 1
        serial = (1 << (bits - 1)) | secrets.randbits(bits - 1)
        lifetime = timedelta(seconds=shape.seconds)
        dns = iter([*names, x509.DNSName(label)])
        names = [ip if kind == "I" else next(dns) for kind in shape.names]
    else:
        names.append(ip)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now - timedelta(minutes=5) + lifetime)
    )
    if names:
        cert = cert.add_extension(x509.SubjectAlternativeName(names), critical=False)
    cert = cert.add_extension(
        x509.BasicConstraints(ca=False, path_length=None),
        critical=True,
    ).sign(key, hashes.SHA384() if shape and shape.digest == "sha384" else hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return cert_pem, key_pem


def server_ssl_context(cert_pem: str, key_pem: str) -> ssl.SSLContext:
    """Load an in-memory persisted identity into a server SSL context."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    cert_path = ""
    key_path = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="ascii",
            prefix="squirrelops-mimic-cert-",
            suffix=".pem",
            delete=False,
        ) as cert_file:
            cert_file.write(cert_pem)
            cert_path = cert_file.name
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="ascii",
            prefix="squirrelops-mimic-key-",
            suffix=".pem",
            delete=False,
        ) as key_file:
            key_file.write(key_pem)
            key_path = key_file.name
        os.chmod(cert_path, 0o600)
        os.chmod(key_path, 0o600)
        context.load_cert_chain(certfile=cert_path, keyfile=key_path)
        # Store only the matching name from our own certificate. Never retain
        # an arbitrary name supplied by a client or share it across handshakes.
        leaf = x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
        try:
            names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        except x509.ExtensionNotFound:
            return context
        known = {
            name.lower(): name
            for name in names.value.get_values_for_type(x509.DNSName)
            if name.isascii() and 0 < len(name) <= 253
        }

        def match_name(connection, name, _context):
            if name and (match := known.get(name.lower().rstrip("."))):
                connection._mimic_server_name = match

        context.sni_callback = match_name
        return context
    finally:
        for path in (cert_path, key_path):
            if path:
                try:
                    os.unlink(path)
                except FileNotFoundError:
                    pass
