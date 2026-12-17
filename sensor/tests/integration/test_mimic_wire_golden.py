"""Byte snapshots of what a Squirrel Scouts fake host puts on the wire.

Each case starts from stored scout profiles, builds the listener
configuration with the production template and port-config code, serves it
on loopback, and sends one fixed probe. Everything the listener sends back is
pinned by a golden file under ``tests/golden/mimic/``.

Per the deception integrity rule, a failure here is not automatically a bug.
It means decoy-visible output changed and needs a deliberate review. To
accept a reviewed change, rerun with ``SQUIRRELOPS_UPDATE_GOLDEN=1`` and
commit the new golden files.

The ``Date`` header is masked because it carries the current time. Addresses
and names are documentation values. The TLS snapshot pins the certificate's
shape and the negotiated parameters, not its bytes, because the key is new on
every run. A Python or OpenSSL upgrade can change the negotiated parameters;
that is decoy-visible too, so it is pinned on purpose.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import ssl
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec

from squirrelops_home_sensor.decoys.credentials import GeneratedCredential
from squirrelops_home_sensor.decoys.tls_identity import (
    generate_host_tls_identity,
    server_ssl_context,
)
from squirrelops_home_sensor.decoys.types.mimic import _MimicEndpoint
from squirrelops_home_sensor.scouts.engine import ServiceProfile
from squirrelops_home_sensor.scouts.mdns import (
    MimicMDNSAdvertiser,
    mdns_service_type_for,
)
from squirrelops_home_sensor.scouts.orchestrator import MimicOrchestrator
from squirrelops_home_sensor.scouts.templates import MimicTemplateGenerator

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "mimic"
UPDATE = os.environ.get("SQUIRRELOPS_UPDATE_GOLDEN") == "1"

SOURCE_IP = "192.0.2.40"
SOURCE_HOSTNAME = "storage.example"
FAKE_HOSTNAME = "files.local"
_DATE = re.compile(rb"(?im)^(date: )[^\r\n]*")
_READ_TIMEOUT = 3.0

_PAGE = (
    "<!DOCTYPE html><html><head><title>Storage</title>"
    '<link rel="stylesheet" href="/static/site.css">'
    '<script src="/static/app.js"></script></head>'
    f"<body><h1>{SOURCE_HOSTNAME}</h1>"
    f'<p>Reach this device at <a href="http://{SOURCE_IP}/">{SOURCE_IP}</a>.</p>'
    "</body></html>\n"
)
_FAVICON = bytes.fromhex("00000100010001010000010018003000000016000000")


def _check(name: str, actual: bytes) -> None:
    path = GOLDEN / name
    if UPDATE:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(actual)
        return
    expected = path.read_bytes() if path.exists() else None
    assert actual == expected, (
        f"decoy-visible output changed ({name}); confirm this is intentional, then "
        "rerun with SQUIRRELOPS_UPDATE_GOLDEN=1 and commit the new golden file"
    )


def _http_profile(
    *,
    port: int = 80,
    status: int = 200,
    headers: dict[str, str] | None = None,
    body: str = _PAGE,
    favicon: bytes | None = None,
) -> ServiceProfile:
    """A profile shaped the way the scout engine stores an HTTP sample."""
    stored = {
        "server": "nginx/1.18.0",
        "date": "Mon, 01 Jan 2024 00:00:00 GMT",
        "content-type": "text/html; charset=utf-8",
        "content-length": str(len(body.encode())),
        "connection": "keep-alive",
        "etag": '"65920080-1f4"',
    }
    if headers is not None:
        stored = headers
    return ServiceProfile(
        device_id=1,
        ip_address=SOURCE_IP,
        port=port,
        service_name="http",
        http_status=status,
        http_headers=stored,
        http_body_snippet=body,
        http_server_header=stored.get("server"),
        favicon_body=favicon,
    )


def _banner_profile(port: int, banner: str | None) -> ServiceProfile:
    return ServiceProfile(
        device_id=1,
        ip_address=SOURCE_IP,
        port=port,
        protocol_version=banner,
    )


def _port_config(
    profile: ServiceProfile,
    *,
    credentials: list[GeneratedCredential] | None = None,
) -> dict:
    """Build one listener configuration with the production code path."""
    template = MimicTemplateGenerator().generate([profile], "nas", SOURCE_HOSTNAME)
    (config,) = MimicOrchestrator._port_configs_for_profiles([profile], template.routes)
    if credentials:
        MimicOrchestrator._plant_http_credentials(credentials, [config])
    return config


async def _exchange(
    config: dict,
    request: bytes,
    *,
    ssl_context: ssl.SSLContext | None = None,
) -> bytes:
    """Serve one configuration, send one probe, and return every byte sent back."""
    endpoint = _MimicEndpoint(
        bind_ip="127.0.0.1",
        port=int(config["port"]),
        routes=config.get("routes", []),
        server_header=config.get("server_header"),
        protocol_banner=config.get("protocol_banner"),
        connection_callback=None,
        credential_values=set(),
        bind_port=0,
        ssl_context=ssl_context,
        advertised_hostname=FAKE_HOSTNAME,
    )
    await endpoint.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", endpoint.bind_port)
        try:
            if request:
                writer.write(request)
                await writer.drain()
            received = bytearray()
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), _READ_TIMEOUT)
                if not chunk:
                    break
                received.extend(chunk)
            return bytes(received)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
    finally:
        await endpoint.stop()


def _masked(reply: bytes) -> bytes:
    return _DATE.sub(rb"\1<masked>", reply)


_HOST = b"Host: files.local\r\n"
HTTP_PROBES = {
    "get_root": b"GET / HTTP/1.1\r\n" + _HOST + b"\r\n",
    "get_root_http10": b"GET / HTTP/1.0\r\n\r\n",
    "get_root_query": b"GET /?page=2 HTTP/1.1\r\n" + _HOST + b"\r\n",
    "get_missing": b"GET /static/site.css HTTP/1.1\r\n" + _HOST + b"\r\n",
    "head_root": b"HEAD / HTTP/1.1\r\n" + _HOST + b"\r\n",
    "options_root": b"OPTIONS / HTTP/1.1\r\n" + _HOST + b"\r\n",
    "post_root": (
        b"POST / HTTP/1.1\r\n"
        + _HOST
        + b"Content-Type: application/x-www-form-urlencoded\r\n"
        + b"Content-Length: 7\r\n\r\nq=hello"
    ),
    "get_favicon": b"GET /favicon.ico HTTP/1.1\r\n" + _HOST + b"\r\n",
    "malformed": b"NOT-HTTP\r\n\r\n",
}


@pytest.mark.parametrize("name", sorted(HTTP_PROBES))
async def test_http_reply_matches_golden(name: str) -> None:
    config = _port_config(_http_profile(favicon=_FAVICON))
    reply = await _exchange(config, HTTP_PROBES[name])
    _check(f"http_{name}.http", _masked(reply))


HTTP_SOURCES = {
    "redirect": _http_profile(
        status=307,
        headers={
            "server": "lighttpd/1.4.59",
            "location": f"http://{SOURCE_IP}/login",
            "content-length": "0",
        },
        body="",
    ),
    "unauthorized": _http_profile(
        status=401,
        headers={
            "www-authenticate": 'Basic realm="Storage"',
            "content-type": "text/html",
            "content-length": "12",
        },
        body="Unauthorized",
    ),
    "no_content": _http_profile(
        status=204,
        headers={"server": "nginx/1.18.0", "date": "Mon, 01 Jan 2024 00:00:00 GMT"},
        body="",
    ),
    "joined_cookies": _http_profile(
        headers={
            "server": "Apache/2.4.57 (Debian)",
            "set-cookie": "session=abc123; Path=/; HttpOnly, theme=light; Path=/",
            "content-type": "text/html",
        },
    ),
    "long_page": _http_profile(body=("<p>" + "0123456789" * 20 + "</p>\n") * 10),
}


@pytest.mark.parametrize("name", sorted(HTTP_SOURCES))
async def test_http_source_shape_matches_golden(name: str) -> None:
    config = _port_config(HTTP_SOURCES[name])
    reply = await _exchange(config, HTTP_PROBES["get_root"])
    _check(f"http_source_{name}.http", _masked(reply))


async def test_planted_file_reply_matches_golden() -> None:
    credentials = [
        GeneratedCredential(
            credential_type="password",
            credential_value="placeholder-password-one",
            planted_location="passwords.txt",
        ),
        GeneratedCredential(
            credential_type="password",
            credential_value="placeholder-password-two",
            planted_location="passwords.txt",
        ),
    ]
    config = _port_config(_http_profile(), credentials=credentials)
    reply = await _exchange(
        config,
        b"GET /passwords.txt HTTP/1.1\r\n" + _HOST + b"\r\n",
    )
    _check("http_planted_file.http", _masked(reply))


BANNERS = {
    "ssh": (22, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", b"SSH-2.0-OpenSSH_9.9\r\n"),
    "ftp": (21, "220 (vsFTPd 3.0.3)", b"USER anonymous\r\n"),
    "vnc": (5900, "RFB 003.008", b"RFB 003.008\n"),
    "smb": (445, None, b"\x00\x00\x00\x2f\xffSMBr"),
    "rtsp": (554, None, b"OPTIONS rtsp://files.local/ RTSP/1.0\r\nCSeq: 1\r\n\r\n"),
}


@pytest.mark.parametrize("name", sorted(BANNERS))
async def test_banner_port_reply_matches_golden(name: str) -> None:
    port, banner, client_bytes = BANNERS[name]
    config = _port_config(_banner_profile(port, banner))
    reply = await _exchange(config, client_bytes)
    _check(f"banner_{name}.bin", reply)


async def test_banner_port_sends_its_greeting_before_the_client_speaks() -> None:
    port, banner, _ = BANNERS["ssh"]
    config = _port_config(_banner_profile(port, banner))
    endpoint = _MimicEndpoint(
        bind_ip="127.0.0.1",
        port=port,
        routes=[],
        server_header=None,
        protocol_banner=config["protocol_banner"],
        connection_callback=None,
        credential_values=set(),
        bind_port=0,
    )
    await endpoint.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", endpoint.bind_port)
        try:
            greeting = await asyncio.wait_for(reader.read(4096), _READ_TIMEOUT)
        finally:
            writer.close()
            await writer.wait_closed()
    finally:
        await endpoint.stop()
    _check("banner_ssh_greeting.bin", greeting)


def _certificate_shape(der: bytes) -> dict:
    certificate = x509.load_der_x509_certificate(der)
    key = certificate.public_key()
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    constraints = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
    lifetime = certificate.not_valid_after_utc - certificate.not_valid_before_utc
    return {
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "key": (
            f"ec:{key.curve.name}"
            if isinstance(key, ec.EllipticCurvePublicKey)
            else type(key).__name__
        ),
        "signature_hash": certificate.signature_hash_algorithm.name,
        "subject_alternative_names": [
            *(f"dns:{value}" for value in names.get_values_for_type(x509.DNSName)),
            *(f"ip:{value}" for value in names.get_values_for_type(x509.IPAddress)),
        ],
        "ca": constraints.ca,
        "lifetime_days": lifetime.days,
        "extensions": sorted(extension.oid.dotted_string for extension in certificate.extensions),
    }


async def test_tls_presentation_matches_golden() -> None:
    cert_pem, key_pem = generate_host_tls_identity(FAKE_HOSTNAME, "192.0.2.200")
    config = _port_config(_http_profile(port=443))
    assert config.get("tls") is True

    endpoint = _MimicEndpoint(
        bind_ip="127.0.0.1",
        port=443,
        routes=config.get("routes", []),
        server_header=config.get("server_header"),
        protocol_banner=config.get("protocol_banner"),
        connection_callback=None,
        credential_values=set(),
        bind_port=0,
        ssl_context=server_ssl_context(cert_pem, key_pem),
        advertised_hostname=FAKE_HOSTNAME,
    )
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname = False
    client.verify_mode = ssl.CERT_NONE
    client.set_alpn_protocols(["h2", "http/1.1"])

    await endpoint.start()
    try:
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            endpoint.bind_port,
            ssl=client,
            server_hostname=FAKE_HOSTNAME,
        )
        try:
            tls = writer.get_extra_info("ssl_object")
            shape = {
                "certificate": _certificate_shape(tls.getpeercert(binary_form=True)),
                "negotiated": {
                    "version": tls.version(),
                    "cipher": tls.cipher()[0],
                    "alpn": tls.selected_alpn_protocol(),
                },
            }
            writer.write(HTTP_PROBES["get_root"])
            await writer.drain()
            reply = bytearray()
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), _READ_TIMEOUT)
                if not chunk:
                    break
                reply.extend(chunk)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError, ssl.SSLError):
                pass
    finally:
        await endpoint.stop()

    _check("tls_presentation.json", (json.dumps(shape, indent=2) + "\n").encode())
    _check("tls_get_root.http", _masked(bytes(reply)))


async def test_plaintext_on_a_tls_port_matches_golden() -> None:
    cert_pem, key_pem = generate_host_tls_identity(FAKE_HOSTNAME, "192.0.2.200")
    config = _port_config(_http_profile(port=443))
    reply = await _exchange(
        config,
        HTTP_PROBES["get_root"],
        ssl_context=server_ssl_context(cert_pem, key_pem),
    )
    _check("tls_plaintext_probe.bin", reply)


MDNS_SERVICES = [
    (21, "ftp", None),
    (22, "ssh", None),
    (80, "http", None),
    (443, "https", None),
    (445, "smb", None),
    (548, "afp", None),
    (554, "rtsp", None),
    (631, "ipp", None),
    (631, "ipp", "_ipp._tcp"),
    (5900, "vnc", None),
    (8080, "http-alt", None),
    (8123, "home-assistant", None),
    (9100, "jetdirect", None),
    (32400, "plex", None),
]


async def test_bonjour_records_match_golden() -> None:
    from unittest.mock import AsyncMock

    records = []
    advertiser = MimicMDNSAdvertiser()
    advertiser._helper = AsyncMock()
    for port, service_name, configured_type in MDNS_SERVICES:
        service_type = mdns_service_type_for(
            port=port,
            service_name=service_name,
            configured_type=configured_type,
        )
        txt = None
        if service_type:
            await advertiser.register(1, "192.0.2.1", port, service_type, "files")
            txt = advertiser._helper.register_mdns.await_args.kwargs["properties"]
        records.append(
            {
                "port": port,
                "service_name": service_name,
                "configured_type": configured_type,
                "service_type": service_type,
                "txt": txt,
            }
        )
    _check("bonjour_records.json", (json.dumps(records, indent=2) + "\n").encode())


@pytest.mark.parametrize("path", [b"/", b"/favicon.ico?rev=1"])
async def test_http_head_matches_get_metadata_without_payload(path):
    config = _port_config(_http_profile(favicon=_FAVICON))
    target = path + b" HTTP/1.1\r\n" + _HOST + b"\r\n"
    get = _masked(await _exchange(config, b"GET " + target))
    head = _masked(await _exchange(config, b"HEAD " + target))
    headers, body = get.split(b"\r\n\r\n", 1)
    assert head == headers + b"\r\n\r\n"
    assert b"Content-Length: " + str(len(body)).encode() in headers
    if path.startswith(b"/favicon"):
        assert body == _FAVICON


@pytest.mark.parametrize("method", [b"GET", b"HEAD"])
async def test_http_revalidation_tracks_the_replayed_representation(method):
    config = _port_config(_http_profile())
    prefix = method + b" / HTTP/1.1\r\n" + _HOST + b"If-None-Match: "
    tag = b'"65920080-1f4"'
    reply = await _exchange(config, prefix + b'"other", W/' + tag + b"\r\n\r\n")
    assert reply.startswith(b"HTTP/1.1 304 Not Modified\r\n")
    assert b"etag: " + tag in reply
    assert b"content-length:" not in reply.lower()
    assert reply.endswith(b"\r\n\r\n")
    changed = await _exchange(config, prefix + b'"stale"\r\n\r\n')
    assert changed.startswith(b"HTTP/1.1 200 OK\r\n")
    ordinary = await _exchange(config, HTTP_PROBES["get_root"])
    assert _masked(ordinary) == (GOLDEN / "http_get_root.http").read_bytes()


@pytest.mark.parametrize(
    "tag_list, expect_match",
    [
        ('W/"one,two"', True),
        ('"unrelated", "one,two"', True),
        ('"wrong"\nW/"one,two"', True),
        ('"one,two"suffix', False),
        ("*", True),
        ("W/", False),
        ('"' + "a" * 8000, False),
    ],
)
def test_bounded_entity_tag_matching(tag_list, expect_match):
    from squirrelops_home_sensor.decoys.types.mimic import _matches_validator

    assert _matches_validator(tag_list, 'W/"one,two"') is expect_match


async def test_condition_never_overrides_an_auth_challenge():
    config = _port_config(HTTP_SOURCES["unauthorized"])
    reply = await _exchange(
        config, b"GET / HTTP/1.1\r\n" + _HOST + b"If-None-Match: *\r\n\r\n",
    )
    assert reply.startswith(b"HTTP/1.1 401 Unauthorized\r\n")
