"""Byte-exact snapshots of what the dev server decoy shows for ``/.env``.

Per the deception integrity rule, decoy-visible output is pinned by golden
files. A failure here is not automatically a bug: it means decoy-visible
output changed and needs a deliberate review. To accept a reviewed change,
rerun with ``SQUIRRELOPS_UPDATE_GOLDEN=1`` and commit the new golden files.

The generator draws from a CSPRNG, so these tests swap in a seeded stand-in
that keeps every call's output length and alphabet. Each generated secret is
then masked to a placeholder naming its alphabet and length, so the goldens
pin the file's format, line choice, value lengths, and the database host
without committing anything credential-shaped to a public repository.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import random
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from clownpeanuts.services.http.nextjs import released_at
from squirrelops_home_sensor.decoys import credentials as credentials_module
from squirrelops_home_sensor.decoys.credentials import (
    CredentialGenerator,
    GeneratedCredential,
    apply_env_template,
)
from squirrelops_home_sensor.decoys.file_times import first_file_time
from squirrelops_home_sensor.decoys.honey_names import swap_database_host
from squirrelops_home_sensor.decoys.profile import (
    EnvTemplate,
    compile_env_template,
    compile_profile,
)
from squirrelops_home_sensor.decoys.types.dev_server import DevServerDecoy

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "dev_server"
UPDATE = os.environ.get("SQUIRRELOPS_UPDATE_GOLDEN") == "1"
SEEDS = range(6)
HONEY = "pg-01.local"


def _template(seed: int) -> EnvTemplate:
    return compile_env_template(
        hashlib.sha256(f"golden-env-{seed}".encode()).digest(), decoy_type="dev_server", decoy_id=7
    )


def _check(name: str, actual: str) -> None:
    path = GOLDEN / name
    if UPDATE:
        path.write_text(actual, encoding="utf-8", newline="")
        return
    expected = path.read_bytes().decode("utf-8") if path.exists() else None
    assert actual == expected, (
        f"decoy-visible output changed ({name}); confirm this is intentional, then "
        "rerun with SQUIRRELOPS_UPDATE_GOLDEN=1 and commit the new golden file"
    )


class _SeededSecrets:
    """``secrets`` stand-in: same lengths and alphabets, reproducible values."""

    def __init__(self, rng: random.Random) -> None:
        self._rng = rng

    def token_hex(self, nbytes: int) -> str:
        return self._rng.randbytes(nbytes).hex()

    def token_urlsafe(self, nbytes: int) -> str:
        return base64.urlsafe_b64encode(self._rng.randbytes(nbytes)).rstrip(b"=").decode("ascii")

    def choice(self, seq: Any) -> Any:
        return self._rng.choice(seq)


@pytest.fixture
def seeded(monkeypatch: pytest.MonkeyPatch) -> Any:
    def apply(seed: int) -> None:
        rng = random.Random(seed)
        monkeypatch.setattr(credentials_module, "secrets", _SeededSecrets(rng))
        monkeypatch.setattr(credentials_module, "_RNG", rng)

    return apply


_URLSAFE = "A-Za-z0-9_-"
_SECRET_SHAPES = [
    (re.compile(r"ghp_[A-Za-z0-9]{36}"), "ghp_<36 alnum>"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA<16 upper-digit>"),
    (re.compile(r"sk-[0-9a-f]{48}"), "sk-<48 hex>"),
    (re.compile(r"(?<=https://)[0-9a-f]{32}(?=@)"), "<32 hex>"),
    (re.compile(rf"(?<=:)[{_URLSAFE}]+(?=@)"), None),
    (re.compile(rf"(?<==)[{_URLSAFE}]{{20,}}$", re.MULTILINE), None),
]
# Anything this long and token-like left after masking is a value no shape
# above knows, so a new secret field cannot slip into a golden unmasked. The
# Sentry ingest host and project are template values, not secrets, and stay.
_UNMASKED = re.compile(rf"[{_URLSAFE}]{{16,}}")
_SENTRY_PATH = re.compile(r"@[a-z0-9.]*sentry\.io/\d+$")


def _mask(text: str) -> str:
    for pattern, placeholder in _SECRET_SHAPES:
        text = pattern.sub(
            lambda match, label=placeholder: label or f"<{len(match.group(0))} urlsafe>", text
        )
    values = [_SENTRY_PATH.sub("", line.partition("=")[2]) for line in text.splitlines()]
    leftover = [run for value in values for run in _UNMASKED.findall(value)]
    assert not leftover, f"unmasked token-like values: {leftover}"
    return text


def _generated(seeded: Any, *, honey: bool) -> str:
    blocks = []
    for seed in SEEDS:
        seeded(seed)
        generator = CredentialGenerator()
        if honey:
            value = generator.generate_env_file(db_host=HONEY, template=_template(seed))
        else:
            value = generator.generate_env_file()
        blocks.append(f"=== seed {seed} ===\n{_mask(value.credential_value)}\n")
    return "".join(blocks)


def test_legacy_env_output_is_pinned(seeded: Any) -> None:
    # Produced by the pre-honey-name generator under the same seeding, so this
    # also shows the path mimic decoys use is byte-for-byte unchanged.
    _check("env_legacy.txt", _generated(seeded, honey=False))


def test_honey_env_output_is_pinned(seeded: Any) -> None:
    # Each seed has its own template, so the golden shows the drawn values vary.
    _check("env_honey.txt", _generated(seeded, honey=True))


_SHARED_LINES = ("DATABASE_URL=", "REDIS_URL=", "SENTRY_DSN=")


def _legacy_with_every_shared_line(seeded: Any) -> str:
    """The first seeded legacy file that carries every shared line."""
    for seed in range(1000):
        seeded(seed)
        legacy = CredentialGenerator().generate_env_file().credential_value
        if all(f"\n{prefix}" in legacy for prefix in _SHARED_LINES):
            return legacy
    raise AssertionError("no seed gave a legacy file with every shared line")


def test_upgrade_changes_only_the_host_and_shared_values(seeded: Any) -> None:
    legacy = _legacy_with_every_shared_line(seeded)
    template = _template(0)
    swapped = swap_database_host(legacy, HONEY)
    assert swapped is not None
    upgraded = apply_env_template(swapped, template)
    _check(
        "env_upgrade.txt",
        f"=== before ===\n{_mask(legacy)}\n=== after ===\n{_mask(upgraded)}\n",
    )
    before = legacy.splitlines()[2:]
    after = upgraded.splitlines()[2:] if template.header else upgraded.splitlines()
    assert legacy.startswith("# Application environment configuration\n\n")
    if template.header:
        assert upgraded.startswith(f"{template.header}\n\n")
    for old, new in zip(before, after, strict=True):
        name, _, old_value = old.partition("=")
        new_value = new.partition("=")[2]
        if name == "DATABASE_URL":
            password = old_value.split(":")[2].split("@")[0]
            assert new_value == (
                f"postgresql://{template.db_user}:{password}@{HONEY}:5432/{template.db_name}"
            )
        elif name == "REDIS_URL":
            assert new_value == template.redis_url
        elif name == "SENTRY_DSN":
            key = old_value.removeprefix("https://").partition("@")[0]
            assert new_value == f"https://{key}@{template.sentry_path}"
        else:
            assert new == old


def test_upgrading_a_legacy_file_gives_what_the_generator_writes_today(seeded: Any) -> None:
    checked = 0
    for seed in range(64):
        seeded(seed)
        legacy = CredentialGenerator().generate_env_file().credential_value
        if "DATABASE_URL=" not in legacy:
            # The honey generator adds the line this file lacks, so the two differ by design.
            continue
        seeded(seed)
        today = CredentialGenerator().generate_env_file(db_host=HONEY, template=_template(seed))
        swapped = swap_database_host(legacy, HONEY)
        assert swapped is not None
        assert apply_env_template(swapped, _template(seed)) == today.credential_value
        checked += 1
    assert checked >= 24


_DATE = re.compile(rb"(?m)^(Date: ).*\r$")
# Next writes a fresh random id into every page it serves.
_REQUEST_ID = re.compile(rb'(self\.__next_r=")[^"]{21}(")')


async def _ask(content: str, request: bytes) -> bytes:
    # Pinned to a macOS sensor so the goldens hold on a Linux test runner.
    profile = compile_profile(
        hashlib.sha256(b"golden-dev-server").digest(),
        decoy_type="dev_server",
        decoy_id=7,
        host_platform="darwin",
    )
    # The .env's time as the orchestrator draws it when the file is planted,
    # from a seeded stand-in for the CSPRNG and a fixed first serve.
    assert profile.framework_version is not None
    written = first_file_time(
        released_at(profile.framework_version),
        datetime(2026, 12, 1, 9, 0, tzinfo=UTC),
        randbelow=random.Random("golden-env-time").randrange,
    )
    decoy = DevServerDecoy(
        decoy_id=7,
        name="Dev Server",
        port=0,
        planted_credentials=[
            GeneratedCredential("env_file", content, ".env", HONEY, modified_at=written)
        ],
        profile=profile,
    )
    # /api/health reports process.uptime(), which grows with real time. Pin
    # it to a value at the nanosecond resolution Node reports, so the golden
    # also pins how the float is written.
    decoy._uptime = lambda: 4.218733125  # type: ignore[method-assign]
    await decoy.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", decoy.port)
        writer.write(request)
        await writer.drain()
        raw = b""
        # Read until the decoy closes, or until it has gone quiet on a
        # connection it keeps open.
        while True:
            try:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=1)
            except TimeoutError:
                break
            if not chunk:
                break
            raw += chunk
        writer.close()
    finally:
        await decoy.stop()
    return _REQUEST_ID.sub(rb"\1<masked>\2", _DATE.sub(rb"\1<masked>\r", raw))


def _get(path: str, *extra: bytes) -> bytes:
    return (
        f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n".encode()
        + b"".join(extra)
        + b"Connection: close\r\n\r\n"
    )


BODY = (
    "API_KEY=sk-example-only\n"
    f"DATABASE_URL=postgresql://postgres:example-only@{HONEY}:5432/app_production\n"
    "REDIS_URL=redis://localhost:6379"
)


async def test_get_env_response_is_pinned() -> None:
    # The transport and header order match Express 4 and 5 on Node 24 and 26
    # (see test_http_emulator_node_transport.py).
    response = await _ask(BODY, _get("/.env"))
    _check("get_env.http", response.decode("utf-8"))
    head, _, served = response.partition(b"\r\n\r\n")
    assert served == BODY.encode()
    other = BODY.replace(HONEY, "db.local")
    other_head, _, other_served = (await _ask(other, _get("/.env"))).partition(b"\r\n\r\n")
    assert other_served == other.encode()
    varying = re.compile(rb"(Content-Length|ETag): [^\r]+")
    assert varying.sub(b"", head) == varying.sub(b"", other_head)


async def test_conditional_get_env_response_is_pinned() -> None:
    first = await _ask(BODY, _get("/.env"))
    etag = re.search(rb"ETag: ([^\r]+)", first).group(1)
    _check(
        "get_env_304.http",
        (await _ask(BODY, _get("/.env", b"If-None-Match: " + etag + b"\r\n"))).decode("utf-8"),
    )
    # send's 412, with finalhandler's development page naming the project's send.
    _check(
        "get_env_412.http",
        (await _ask(BODY, _get("/.env", b'If-Match: "other"\r\n'))).decode("utf-8"),
    )


async def test_get_health_response_is_pinned() -> None:
    _check("get_health.http", (await _ask(BODY, _get("/api/health"))).decode("utf-8"))


@pytest.mark.parametrize(
    ("name", "request_bytes"),
    [
        ("get_missing.http", _get("/wp-login.php")),
        ("post_env.http", b"POST /.env HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n"
         b"Connection: close\r\n\r\n"),
        ("options_env.http", b"OPTIONS /.env HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        ("malformed.http", b"GET / HTTP/1.1\r\nMalformed-Header\r\n\r\n"),
        ("no_host.http", b"GET /.env HTTP/1.1\r\n\r\n"),
        ("get_root.http", _get("/")),
        ("head_root.http", b"HEAD / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
        ("get_root_http10.http", b"GET / HTTP/1.0\r\n\r\n"),
        ("get_env_range.http", _get("/.env", b"Range: bytes=0-9\r\n")),
        ("get_trailing_slash.http", _get("/admin/?next=1")),
        ("options_root.http", b"OPTIONS / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    ],
)
async def test_other_probe_responses_are_pinned(name: str, request_bytes: bytes) -> None:
    # What the captured Express custom server running Next.js 16 answers
    # (Express 4.22.1 and 5.2.1 on Node 26): Express's health route and
    # static .env, Next's 500, 404, redirect and status pages, and Node's own
    # 400s. The decoy's profile picks the versions and the project directory.
    _check(name, (await _ask(BODY, request_bytes)).decode("utf-8"))
