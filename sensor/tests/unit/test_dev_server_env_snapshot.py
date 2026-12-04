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
from pathlib import Path
from typing import Any

import pytest

from squirrelops_home_sensor.decoys import credentials as credentials_module
from squirrelops_home_sensor.decoys.credentials import CredentialGenerator, GeneratedCredential
from squirrelops_home_sensor.decoys.honey_names import swap_database_host
from squirrelops_home_sensor.decoys.profile import compile_profile
from squirrelops_home_sensor.decoys.types.dev_server import DevServerDecoy

GOLDEN = Path(__file__).resolve().parents[1] / "golden" / "dev_server"
UPDATE = os.environ.get("SQUIRRELOPS_UPDATE_GOLDEN") == "1"
SEEDS = range(6)
HONEY = "pg-01.local"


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
    (re.compile(rf"(?<=postgresql://app:)[{_URLSAFE}]+(?=@)"), None),
    (re.compile(rf"(?<==)[{_URLSAFE}]{{20,}}$", re.MULTILINE), None),
]
# Anything this long and token-like left after masking is a value no shape
# above knows, so a new secret field cannot slip into a golden unmasked.
_UNMASKED = re.compile(rf"[{_URLSAFE}]{{16,}}")


def _mask(text: str) -> str:
    for pattern, placeholder in _SECRET_SHAPES:
        text = pattern.sub(
            lambda match, label=placeholder: label or f"<{len(match.group(0))} urlsafe>", text
        )
    values = [line.partition("=")[2] for line in text.splitlines()]
    leftover = [run for value in values for run in _UNMASKED.findall(value)]
    assert not leftover, f"unmasked token-like values: {leftover}"
    return text


def _generated(seeded: Any, *, db_host: str | None) -> str:
    blocks = []
    for seed in SEEDS:
        seeded(seed)
        value = CredentialGenerator().generate_env_file(db_host=db_host).credential_value
        blocks.append(f"=== seed {seed} ===\n{_mask(value)}\n")
    return "".join(blocks)


def test_legacy_env_output_is_pinned(seeded: Any) -> None:
    # Produced by the pre-honey-name generator under the same seeding, so this
    # also shows the path without a honey name is byte-for-byte unchanged.
    _check("env_legacy.txt", _generated(seeded, db_host=None))


def test_honey_env_output_is_pinned(seeded: Any) -> None:
    _check("env_honey.txt", _generated(seeded, db_host=HONEY))


def test_upgrade_swap_changes_only_the_host(seeded: Any) -> None:
    seeded(0)
    legacy = CredentialGenerator().generate_env_file().credential_value
    while "DATABASE_URL=" not in legacy:
        legacy = CredentialGenerator().generate_env_file().credential_value
    swapped = swap_database_host(legacy, HONEY)
    assert swapped is not None
    _check(
        "env_upgrade.txt",
        f"=== before ===\n{_mask(legacy)}\n=== after ===\n{_mask(swapped)}\n",
    )
    before, after = legacy.splitlines(), swapped.splitlines()
    changed = [(b, a) for b, a in zip(before, after, strict=True) if b != a]
    assert len(changed) == 1
    assert changed[0][1] == changed[0][0].replace("@db.local:", f"@{HONEY}:")


_DATE = re.compile(rb"(?m)^(Date: ).*\r$")


async def _get_env(content: str) -> bytes:
    profile = compile_profile(
        hashlib.sha256(b"golden-dev-server").digest(), decoy_type="dev_server", decoy_id=7
    )
    decoy = DevServerDecoy(
        decoy_id=7,
        name="Dev Server",
        port=0,
        planted_credentials=[GeneratedCredential("env_file", content, ".env", HONEY)],
        profile=profile,
    )
    await decoy.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", decoy.port)
        writer.write(b"GET /.env HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(), timeout=5)
        writer.close()
    finally:
        await decoy.stop()
    return _DATE.sub(rb"\1<masked>\r", raw)


async def test_get_env_response_is_pinned() -> None:
    body = (
        "# Application environment configuration\n\n"
        "API_KEY=sk-example-only\n"
        f"DATABASE_URL=postgresql://app:example-only@{HONEY}:5432/prod\n"
        "REDIS_URL=redis://localhost:6379/0"
    )
    response = await _get_env(body)
    _check("get_env.http", response.decode("utf-8"))
    legacy = await _get_env(body.replace(HONEY, "db.local"))
    head, _, served = response.partition(b"\r\n\r\n")
    legacy_head, _, legacy_served = legacy.partition(b"\r\n\r\n")
    assert served == body.encode()
    assert legacy_served == body.replace(HONEY, "db.local").encode()
    length = re.compile(rb"Content-Length: \d+")
    assert length.sub(b"", head) == length.sub(b"", legacy_head)


