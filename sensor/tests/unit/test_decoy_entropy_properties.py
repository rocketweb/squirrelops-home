"""Two properties that keep the classic decoys unpredictable from the source.

1. Shared-constant detector: across many seeds, no attacker-visible observable
   a classic decoy presents is constant, except the ones the imitated software
   itself holds constant (allow-listed by name).
2. Wire-literal lint: the decoy type modules carry no version-shaped or
   server-identifying string literals; every such value must come from the
   compiled profile.

Neither test enumerates a tell. They assert the shape of the property.
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import random
import re
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

import pytest

from clownpeanuts.services.http.nextjs import released_at
from squirrelops_home_sensor.decoys import types as decoy_types
from squirrelops_home_sensor.decoys.credentials import GeneratedCredential
from squirrelops_home_sensor.decoys.file_times import first_file_time
from squirrelops_home_sensor.decoys.orchestrator import _create_decoy_instance
from squirrelops_home_sensor.decoys.profile import compile_profile

# The moment every seed's bait is "first served", so only the draw varies.
_FIRST_SERVED = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)

SEEDS = [hashlib.sha256(f"entropy-seed-{index}".encode()).digest() for index in range(16)]

# Observables the imitated software holds constant. Everything else must vary.
CONSTANT_OBSERVABLES = {
    "header:Content-Type",
    "header:X-Powered-By",
    "status",
    # Next.js sends these on every page, and send on every static file.
    "header:Accept-Ranges",
    "header:Cache-Control",
    "header:Vary",
}

# Whole responses that are fixed strings in the imitated product itself (its
# own error messages). Whether they match the real product is the realism
# differential's job, not this test's.
PRODUCT_CONSTANT_RESPONSES = {
    "home_assistant": {"GET /api/ body", "POST /auth/token body"},
}

_CREDENTIALS = [
    GeneratedCredential("password", "fixture:example-only", "passwords.txt"),
    GeneratedCredential("ssh_key", "fixture-key-bytes\n", ".ssh/id_rsa"),
    GeneratedCredential("env_file", "DB_PASSWORD=example-only\n", ".env"),
    GeneratedCredential("ha_token", "fixture-token", "config"),
]


def _observables(decoy_type: str, seed: bytes) -> dict[str, str]:
    profile = compile_profile(seed, decoy_type=decoy_type, decoy_id=7)
    credentials = _CREDENTIALS
    if profile.framework_version is not None:
        # The orchestrator draws the .env's time with the CSPRNG when it plants
        # the file; a seeded stand-in gives each seed its own draw.
        written = first_file_time(
            released_at(profile.framework_version),
            _FIRST_SERVED,
            randbelow=random.Random(seed).randrange,
        )
        credentials = [
            dataclasses.replace(cred, modified_at=written)
            if cred.credential_type == "env_file"
            else cred
            for cred in _CREDENTIALS
        ]
    decoy = _create_decoy_instance(
        decoy_type, 7, "QA", 0, "127.0.0.1", credentials, {}, profile=profile
    )
    seen: dict[str, str] = {}
    for route in decoy._build_routes():
        prefix = f"{route['method']} {route['path']}"
        seen[f"{prefix} status"] = str(route["status"])
        for name, value in route.get("headers", {}).items():
            seen[f"{prefix} header:{name}"] = value
        body = route.get("body", "")
        body_bytes = body.encode("utf-8") if isinstance(body, str) else body
        seen[f"{prefix} body"] = hashlib.sha256(body_bytes).hexdigest()
    return seen


@pytest.mark.parametrize("decoy_type", ["file_share", "dev_server", "home_assistant"])
def test_no_attacker_visible_observable_is_constant_across_seeds(decoy_type: str) -> None:
    values: dict[str, set[str]] = defaultdict(set)
    for seed in SEEDS:
        for key, value in _observables(decoy_type, seed).items():
            values[key].add(value)

    constant = sorted(
        key
        for key, seen in values.items()
        if len(seen) == 1 and key.split(" ", 2)[-1] not in CONSTANT_OBSERVABLES
    )
    # Bait routes whose body is the planted credential itself are the
    # credentials' entropy, not the profile's; they are fixed here on purpose,
    # and so are the length and ETag computed from that body.
    constant = [
        key
        for key in constant
        if not _is_bait_derived(decoy_type, key)
        and key not in PRODUCT_CONSTANT_RESPONSES.get(decoy_type, set())
    ]
    assert constant == [], (
        f"{decoy_type}: these observables are identical across {len(SEEDS)} seeds, "
        f"so they are literals an attacker can learn from the source: {constant}"
    )


_BAIT_DERIVED = ("body", "header:Content-Length", "header:ETag")


def _is_bait_derived(decoy_type: str, key: str) -> bool:
    bait_routes = {
        "file_share": {"GET /passwords.txt", "GET /.ssh/id_rsa"},
        "dev_server": {"GET /.env"},
        "home_assistant": set(),
    }
    method, path, observable = key.split(" ", 2)
    return f"{method} {path}" in bait_routes[decoy_type] and observable in _BAIT_DERIVED


def test_two_decoys_on_one_install_do_not_share_their_listing() -> None:
    a = _observables("file_share", SEEDS[0])
    profile_b = compile_profile(SEEDS[0], decoy_type="file_share", decoy_id=8)
    decoy_b = _create_decoy_instance(
        "file_share", 8, "QA", 0, "127.0.0.1", _CREDENTIALS, {}, profile=profile_b
    )
    body_b = next(r["body"] for r in decoy_b._build_routes() if r["path"] == "/")
    assert a["GET / body"] != hashlib.sha256(body_b.encode()).hexdigest()


_VERSION_SHAPED = re.compile(r"(?<![\d.])\d+\.\d+\.\d+(?![\d.])")  # not an IPv4 address
_SERVER_SHAPED = re.compile(r"(?i)\b(nginx|apache|express|home assistant)\s*/?\s*\d")
_DATE_SHAPED = re.compile(r"\b\d{2}-[A-Z][a-z]{2}-\d{4}\b")


def _string_literals(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
            found.append((node.lineno, node.value.decode("latin1")))
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.append((node.lineno, node.value))
    return found


@pytest.mark.parametrize("module", [
    "file_share.py", "dev_server.py", "home_assistant.py", "mimic.py",
    *[str(Path(decoy_types.__file__).parents[1] / module)
      for module in ("tls_shape.py", "tls_identity.py", "profile.py")],
    *[str(path) for path in sorted((Path(decoy_types.__file__).parents[2] / "scouts").rglob("*.py"))],
], ids=lambda module: Path(module).name)
def test_decoy_modules_carry_no_wire_identity_literals(module: str) -> None:
    path = Path(decoy_types.__file__).parent / module
    offenders = [
        (line, text[:60])
        for line, text in _string_literals(path)
        if _VERSION_SHAPED.search(text) or _SERVER_SHAPED.search(text) or _DATE_SHAPED.search(text)
    ]
    assert offenders == [], (
        f"{module}: version, server, or date-shaped literals must come from the "
        f"compiled profile, not the source: {offenders}"
    )


def _dev_server_env(seed: bytes) -> str:
    from squirrelops_home_sensor.decoys.honey_names import draw_honey_name
    from squirrelops_home_sensor.decoys.orchestrator import _generate_credentials
    from squirrelops_home_sensor.decoys.profile import compile_env_template

    name = draw_honey_name(seed, decoy_type="dev_server", decoy_id=7, reserved=set())
    template = compile_env_template(seed, decoy_type="dev_server", decoy_id=7)
    return next(
        cred.credential_value
        for cred in _generate_credentials("dev_server", honey_name=name, env_template=template)
        if cred.planted_location == ".env"
    )


def test_dev_server_env_database_host_is_not_shared_across_installs() -> None:
    from squirrelops_home_sensor.decoys.honey_names import database_host

    hosts = {database_host(_dev_server_env(seed)) for seed in SEEDS}
    assert None not in hosts
    assert len(hosts) >= len(SEEDS) * 3 // 4


def test_dev_server_env_template_values_are_not_shared_across_installs() -> None:
    from squirrelops_home_sensor.decoys.credentials import has_legacy_env_template
    from squirrelops_home_sensor.decoys.profile import compile_env_template

    templates = [compile_env_template(seed, decoy_type="dev_server", decoy_id=7) for seed in SEEDS]
    assert len({template.sentry_path for template in templates}) == len(SEEDS)
    assert len({(t.header, t.db_user, t.db_name, t.redis_url) for t in templates}) >= len(SEEDS) // 2
    for seed in SEEDS:
        env = _dev_server_env(seed)
        assert not has_legacy_env_template(env)
        assert "sentry.io/123456" not in env


async def test_mimic_identity_varies_across_seeds_and_agrees_across_services():
    """Hold protocol bytes fixed. Compare just the source identifiers on each wire."""
    from squirrelops_home_sensor.decoys.profile import derive_key
    from squirrelops_home_sensor.scanner.bonjour import ServiceRecord
    from squirrelops_home_sensor.scouts import responders as r
    from squirrelops_home_sensor.scouts.captures import ROOT
    from squirrelops_home_sensor.scouts.fidelity import _round_trip
    from squirrelops_home_sensor.scouts.identity import HostIdentity
    from squirrelops_home_sensor.scouts.replay import Resource
    from tests.integration.test_response_exchange import FTP, RTSP, make_endpoint

    mac = "00:00:5e:00:53:0a"
    uuid = "296367dd-f7c0-413b-855c-773b67f0bdd1"
    record = ServiceRecord.parse("_http._tcp", 80, {"uuid": uuid, "deviceid": mac})
    tokens = f"serial:ABC12345 uuid:{uuid} {mac}"
    ftp = FTP | {r.FTP_SYST: f"215 {tokens}\r\n".encode()}
    rtsp = RTSP | {r.DESCRIBE: RTSP[r.DESCRIBE].replace(b"test", tokens.encode())}
    root = {ROOT: b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + tokens.encode()}
    distinct = defaultdict(set)
    for seed in SEEDS:
        identity = HostIdentity(derive_key(seed, "host", "1"), mac)
        props = record.publish(identity)
        for surface, material, request in (
            ("http", root, b"GET / HTTP/1.1\r\n\r\n"),
            ("ftp", ftp, b"SYST\r\nQUIT\r\n"),
            ("rtsp", rtsp, b"DESCRIBE * RTSP/1.0\r\nCSeq: 2\r\n\r\n"),
        ):
            endpoint = make_endpoint([])
            endpoint.identity = identity
            if surface == "http":
                endpoint.routes = {"/": {"path": "/"}}
            endpoint.resources = {k: Resource(v, ()) for k, v in material.items()}
            await endpoint.start()
            try:
                reply = await _round_trip(endpoint.bind_port, request)
            finally:
                await endpoint.stop()
            assert identity.rewrite(tokens).encode() in reply
            assert props["uuid"].encode() in reply and props["deviceid"].encode() in reply
            assert all(value.encode() not in reply for value in ("ABC12345", uuid, mac))
            for field in identity.rewrite(tokens).split():
                distinct[(surface, field.split(":")[0])].add(field)
    assert len(distinct) == 9
    assert all(len(values) == len(SEEDS) for values in distinct.values())
