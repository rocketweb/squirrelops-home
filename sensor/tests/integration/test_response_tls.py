"""Only synthetic, local certificates and loopback clients."""

import asyncio
import ssl

from cryptography import x509

from squirrelops_home_sensor.decoys.tls_identity import generate_host_tls_identity
from squirrelops_home_sensor.decoys.tls_shape import TLS_SHAPE, Shape, describe
from squirrelops_home_sensor.decoys.types.mimic import MimicDecoy
from squirrelops_home_sensor.scouts.replay import Resource, compare


def test_structural_copy():
    for kind in ("p256", "p384", "rsa2048"):
        shape = Shape(kind, "sha384", 86400, 16, "ID", "TLSv1.3", "TLS_AES_128_GCM_SHA256")
        leaf, key = generate_host_tls_identity("fixture", "192.0.2.66", shape=shape)
        raw = describe(x509.load_pem_x509_certificate(leaf.encode()), shape.version, shape.cipher)
        assert raw is not None
        assert raw == shape.encode() and b"fixture" not in raw and b"192.0.2." not in raw
        assert compare(TLS_SHAPE, raw, raw) == []
        assert compare(TLS_SHAPE, raw, b"{}") is None
        second, second_key = generate_host_tls_identity(
            "replica", "192.0.2.67", shape=Shape.read(raw)
        )
        assert key != second_key and leaf != second
        assert (
            describe(x509.load_pem_x509_certificate(second.encode()), shape.version, shape.cipher)
            == raw
        )
    for bad in [
        None,
        b"",
        b"{}",
        b"0",
        b"[" * 512,
        raw.replace(b"86400", b"-1"),
        raw.replace(b"ID", b"DDDD"),
    ]:
        assert Shape.read(bad) is None


async def test_observed_tls_preferences_on_loopback():
    shape = Shape("p256", "sha256", 86400, 8, "D", "TLSv1.2", "ECDHE-ECDSA-AES128-GCM-SHA256")
    leaf, key = generate_host_tls_identity("fixture", "127.0.0.1", shape=shape)
    mimic = MimicDecoy(
        decoy_id=1,
        name="fixture",
        bind_address="127.0.0.1",
        port_configs=[
            {"port": 8443, "tls": True, "routes": [{"path": "/", "status": 200, "body": "ok"}]}
        ],
        port_remaps={8443: 0},
        tls_cert_pem=leaf,
        tls_key_pem=key,
    )
    mimic.replace_resources({8443: {TLS_SHAPE: Resource(shape.encode(), ())}})
    await mimic.start()
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        async with asyncio.timeout(5):
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", mimic.port_remaps[8443], ssl=ctx
            )
            tls = writer.get_extra_info("ssl_object")
            assert (tls.version(), tls.cipher()[0]) == (shape.version, shape.cipher)
            assert tls.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(leaf)
            writer.write(b"GET / HTTP/1.1\r\nHost: fixture\r\n\r\n")
            await writer.drain()
            assert (await reader.read()).endswith(b"ok")
            writer.close()
            await writer.wait_closed()
    finally:
        await mimic.stop()
