"""Honey names: hosts that exist only inside one planted bait file.

A honey name is drawn per install and per decoy by the profile compiler and
stored in ``planted_credentials.canary_hostname`` on the bait row that carries
it. Nothing answers it. A device that looks it up has read that file.

This module holds the rules that sit between the compiler and the database:
which stored names are honey names, which names the LAN already uses, and how
an existing ``.env`` takes a honey name without changing anything else.
"""

from __future__ import annotations

import json
import re
import socket
from collections.abc import Iterable
from typing import Any

from squirrelops_home_sensor.decoys.profile import (
    HONEY_LABEL_MAX,
    HONEY_LABEL_MIN,
    HONEY_NAME_DOMAIN,
    compile_honey_name,
)

# Attempts before giving up on a collision-free draw. Every attempt is a fresh
# HKDF draw, so running out means the LAN already uses almost every form.
MAX_HONEY_ATTEMPTS = 64

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
# The retired DNS-canary form: 32 hex characters under any domain. It named
# its own purpose and is never planted or matched again.
_RETIRED_LABEL = re.compile(r"^[0-9a-f]{32}$")
# DATABASE_URL=<scheme>://<userinfo>@<host><rest>, as the .env generator
# writes it. Only the host changes.
_DATABASE_URL = re.compile(
    r"^(?P<head>DATABASE_URL=[a-z][a-z0-9+.-]*://[^@\s/]*@)(?P<host>[^:/\s]+)(?P<tail>.*)$",
    re.MULTILINE,
)


class HoneyNameUnavailableError(RuntimeError):
    """No draw avoided every name the LAN already uses."""


def normalise(name: str) -> str:
    """The form names are matched in: lower case, no trailing dot."""
    return name.strip().rstrip(".").lower()


def first_label(name: str) -> str:
    return normalise(name).split(".", 1)[0]


def is_retired_canary_name(name: str) -> bool:
    return bool(_RETIRED_LABEL.fullmatch(first_label(name)))


def is_honey_name(name: object) -> bool:
    """Whether a stored ``canary_hostname`` is a honey name the listener watches."""
    if not isinstance(name, str):
        return False
    text = normalise(name)
    label, _, domain = text.partition(".")
    if domain != HONEY_NAME_DOMAIN:
        return False
    if not HONEY_LABEL_MIN <= len(label) <= HONEY_LABEL_MAX:
        return False
    return bool(_LABEL.fullmatch(label)) and not is_retired_canary_name(text)


def swap_database_host(content: str, host: str) -> str | None:
    """Replace only the host of the ``DATABASE_URL`` line, or ``None`` if there is none.

    User, password, port, and database name stay exactly as they were, so a
    copy saved before the swap still carries the same secret.
    """
    match = _DATABASE_URL.search(content)
    if match is None:
        return None
    return (
        content[: match.start()]
        + match.group("head")
        + host
        + match.group("tail")
        + content[match.end() :]
    )


def database_host(content: str) -> str | None:
    match = _DATABASE_URL.search(content)
    return match.group("host") if match else None


async def reserved_labels(db: Any) -> set[str]:
    """First labels of every name this LAN, its decoys, or its bait already uses.

    A honey name must not be one of them: a real device's lookup would then
    read as bait being followed, and the sensor's own lookups would trip it.
    """
    raw: list[str] = []

    async def column(sql: str) -> list[str]:
        async with db.execute(sql) as cursor:
            return [row[0] for row in await cursor.fetchall() if isinstance(row[0], str)]

    raw += await column("SELECT hostname FROM devices WHERE hostname IS NOT NULL")
    raw += await column("SELECT custom_name FROM devices WHERE custom_name IS NOT NULL")
    raw += await column(
        "SELECT mdns_hostname FROM device_fingerprints WHERE mdns_hostname IS NOT NULL"
    )
    raw += await column("SELECT hostname FROM decoy_hosts")
    raw += await column("SELECT mdns_name FROM mimic_templates WHERE mdns_name IS NOT NULL")
    raw += await column(
        "SELECT canary_hostname FROM planted_credentials WHERE canary_hostname IS NOT NULL"
    )
    for config in await column("SELECT config FROM decoys WHERE config IS NOT NULL"):
        raw += _config_hostnames(config)
    raw.append(socket.gethostname())
    return {label for label in (_label_forms(name) for name in raw) if label}


async def vouched_labels(db: Any) -> set[str]:
    """First labels of names the operator or the sensor vouches for.

    A honey name drawn before one of these names existed has to move: the
    real host would answer it, so bait would lead to a real machine, and
    every ordinary lookup of that host would read as bait followed. Only
    devices the operator approved count. A device that is merely seen with a
    honey name may be the one that read the bait, and must not be able to
    switch the watch off by announcing it.
    """
    raw: list[str] = []
    async with db.execute(
        """SELECT device.hostname, device.custom_name, fingerprint.mdns_hostname
           FROM devices device
           JOIN device_trust trust ON trust.device_id = device.id
           LEFT JOIN device_fingerprints fingerprint ON fingerprint.device_id = device.id
           WHERE trust.status = 'approved'"""
    ) as cursor:
        for row in await cursor.fetchall():
            raw += [value for value in row if isinstance(value, str)]
    raw.append(socket.gethostname())
    return {label for label in (_label_forms(name) for name in raw) if label}


async def honey_name_rows(db: Any) -> list[dict[str, Any]]:
    """Every planted honey name with its credential and decoy.

    Rows whose decoy was since deleted stay: a file read before the decoy went
    away can still be used afterwards.
    """
    async with db.execute(
        """SELECT credential.id AS credential_id, credential.canary_hostname,
                  credential.planted_location, credential.decoy_id,
                  decoy.name AS decoy_name
           FROM planted_credentials credential
           LEFT JOIN decoys decoy ON decoy.id = credential.decoy_id
           WHERE credential.canary_hostname IS NOT NULL
           ORDER BY credential.id"""
    ) as cursor:
        rows = await cursor.fetchall()
    return [
        {
            "credential_id": int(row["credential_id"]),
            "name": normalise(str(row["canary_hostname"])),
            "planted_location": row["planted_location"],
            "decoy_id": row["decoy_id"],
            "decoy_name": row["decoy_name"],
        }
        for row in rows
        if is_honey_name(row["canary_hostname"])
    ]


def draw_honey_name(
    seed: bytes, *, decoy_type: str, decoy_id: int, reserved: Iterable[str]
) -> str:
    """The first draw for this decoy whose label the LAN does not already use."""
    taken = set(reserved)
    for attempt in range(MAX_HONEY_ATTEMPTS):
        name = compile_honey_name(seed, decoy_type=decoy_type, decoy_id=decoy_id, attempt=attempt)
        if first_label(name) not in taken:
            return name
    raise HoneyNameUnavailableError(
        f"no honey name for {decoy_type} decoy {decoy_id} avoided the LAN's names"
    )


def _label_forms(raw: str) -> str | None:
    text = normalise(raw)
    if not text:
        return None
    return text.split(".", 1)[0].replace(" ", "-")


def _config_hostnames(raw: str) -> list[str]:
    try:
        decoded = json.loads(raw)
    except (TypeError, ValueError):
        return []
    found: list[str] = []

    def walk(value: object) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                if isinstance(item, str) and "host" in str(key).lower():
                    found.append(item)
                else:
                    walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(decoded)
    return found
