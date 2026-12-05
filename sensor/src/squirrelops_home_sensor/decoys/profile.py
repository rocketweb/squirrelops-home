"""Decoy profile compiler: every attacker-visible value is a seeded draw.

The decoy engine and the corpora it draws from are public. What an install
presents is a function of a 32-byte secret (the deployment secret already used
for the Studio persona) that never leaves the encrypted secret store. Reading
the source tells an attacker the space of possibilities; it does not tell them
where this install landed.

Draws are derived directly from HKDF output per field, never from a shared
PRNG stream, so observing one value says nothing about another and there is
no generator state to recover. Every draw stays inside its corpus, because a
random-looking value is itself a tell.
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from functools import cache
from importlib import resources
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from squirrelops_home_sensor.decoys import corpora

PROFILE_SCHEMA = "squirrelops.decoy-profile/2"

_MIN_SEED_BYTES = 32
_DOMAIN = b"squirrelops.decoy.v1"
_CLASSIC_TYPES = ("file_share", "dev_server", "home_assistant")

# Listing timestamps are drawn inside this window so a fresh install does not
# present files all dated the day it was deployed.
_LISTING_EPOCH = datetime(2024, 1, 1, tzinfo=UTC)
_LISTING_WINDOW_DAYS = 600


def derive_key(seed: bytes, *parts: str, length: int = 32) -> bytes:
    """HKDF-SHA256 over the seed with a length-prefixed, domain-separated info.

    Length prefixes keep ``("ab", "c")`` and ``("a", "bc")`` apart.
    """
    if len(seed) < _MIN_SEED_BYTES:
        raise ValueError(f"Decoy seed must contain at least {_MIN_SEED_BYTES} bytes")
    info = bytearray(_DOMAIN)
    for part in parts:
        encoded = part.encode("utf-8")
        info += len(encoded).to_bytes(2, "big") + encoded
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=None,
        info=bytes(info),
    ).derive(seed)


def _uniform(key: bytes, n: int) -> int:
    """Map a key to ``[0, n)``. 64 bits over a small ``n`` is uniform enough."""
    if n <= 0:
        raise ValueError("draw space must be positive")
    return int.from_bytes(key[:8], "big") % n


def _weighted_entry(key: bytes, entries: list[dict[str, Any]]) -> dict[str, Any]:
    total = sum(int(entry["weight"]) for entry in entries)
    point = _uniform(key, total)
    for entry in entries:
        point -= int(entry["weight"])
        if point < 0:
            return entry
    return entries[-1]


def _weighted(key: bytes, entries: list[dict[str, Any]]) -> str:
    return str(_weighted_entry(key, entries)["version"])


@cache
def _corpus(name: str) -> dict[str, Any]:
    return json.loads(resources.files(corpora).joinpath(f"{name}.json").read_text("utf-8"))


@dataclass(frozen=True)
class ListingEntry:
    name: str
    is_dir: bool
    modified: datetime
    size: int | None


@dataclass(frozen=True)
class DecoyProfile:
    """Everything a classic decoy presents, computed once from the seed."""

    decoy_type: str
    server_software: str
    server_version: str
    server_header: str | None
    framework_software: str | None
    framework_version: str | None
    hostname: str
    app_version: str
    uptime_seconds: int
    listing: tuple[ListingEntry, ...] = ()
    project_root: str | None = None
    """The dev server's project directory, which its error pages name."""
    env_modified: datetime | None = None
    """When the dev server's ``public/.env`` was last written."""
    schema: str = field(default=PROFILE_SCHEMA)

    def to_json(self) -> str:
        data = asdict(self)
        for entry in data["listing"]:
            entry["modified"] = entry["modified"].isoformat()
        if self.env_modified is not None:
            data["env_modified"] = self.env_modified.isoformat()
        return json.dumps(data, sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_json(cls, raw: str) -> DecoyProfile:
        data = json.loads(raw)
        if data.get("schema") != PROFILE_SCHEMA:
            raise ValueError("unsupported decoy profile schema")
        listing = tuple(
            ListingEntry(
                name=str(entry["name"]),
                is_dir=bool(entry["is_dir"]),
                modified=datetime.fromisoformat(entry["modified"]),
                size=entry["size"],
            )
            for entry in data.pop("listing", [])
        )
        env_modified = data.pop("env_modified", None)
        return cls(
            listing=listing,
            env_modified=None if env_modified is None else datetime.fromisoformat(env_modified),
            **data,
        )


def compile_profile(
    seed: bytes,
    *,
    decoy_type: str,
    decoy_id: int,
    password_filename: str = "passwords.txt",
    host_platform: str | None = None,
) -> DecoyProfile:
    """Compile the profile for one decoy on one install.

    ``decoy_id`` is part of every derivation so two decoys of the same type on
    one install do not present the same values. ``host_platform`` is the
    ``sys.platform`` of the machine the decoy answers from (this one when not
    given): the dev server's project directory is a home directory of that
    operating system.
    """
    if decoy_type not in _CLASSIC_TYPES:
        raise ValueError(f"no profile compiler for decoy type {decoy_type!r}")
    scope = (decoy_type, str(int(decoy_id)))

    def key(*parts: str) -> bytes:
        return derive_key(seed, *scope, *parts)

    versions = _corpus("versions")
    app_version = ".".join(
        str(1 + _uniform(key("app_version", "major"), 3))
        if index == 0
        else str(_uniform(key("app_version", str(index)), 20))
        for index in range(3)
    )
    uptime_seconds = 60 + _uniform(key("uptime"), 90 * 86400 - 60)

    if decoy_type == "file_share":
        version = _weighted(key("server_version"), versions["nginx"])
        return DecoyProfile(
            decoy_type=decoy_type,
            server_software="nginx",
            server_version=version,
            server_header=f"nginx/{version}",
            framework_software=None,
            framework_version=None,
            hostname="",
            app_version=app_version,
            uptime_seconds=uptime_seconds,
            listing=_compile_listing(key, password_filename),
        )

    if decoy_type == "dev_server":
        return DecoyProfile(
            decoy_type=decoy_type,
            server_software="express",
            server_version=_weighted(key("server_version"), versions["express"]),
            server_header=None,
            framework_software="next",
            framework_version=_weighted(key("framework_version"), versions["next"]),
            hostname="",
            app_version=app_version,
            uptime_seconds=uptime_seconds,
            project_root=_compile_project_root(key, host_platform or sys.platform),
            env_modified=_drawn_time(key, "env_modified", with_millis=True),
        )

    hostnames = _corpus("hostnames")["home_assistant"]
    return DecoyProfile(
        decoy_type=decoy_type,
        server_software="home_assistant",
        server_version=_weighted(key("server_version"), versions["home_assistant"]),
        server_header=None,
        framework_software=None,
        framework_version=None,
        hostname=hostnames[_uniform(key("hostname"), len(hostnames))],
        app_version=app_version,
        uptime_seconds=uptime_seconds,
    )


def _drawn_time(key, *parts: str, with_millis: bool = False) -> datetime:
    """A time inside the listing window, so nothing is dated the day of install."""
    day = _uniform(key(*parts, "day"), _LISTING_WINDOW_DAYS)
    second = _uniform(key(*parts, "second"), 86400)
    millis = _uniform(key(*parts, "millis"), 1000) if with_millis else 0
    return _LISTING_EPOCH + timedelta(days=day, seconds=second, milliseconds=millis)


def _compile_project_root(key, host_platform: str) -> str:
    """A project directory in a home directory of the sensor's operating system.

    ``/home/<user>/<parent>/<app>`` on Linux, ``/Users/<user>/<parent>/<app>``
    elsewhere. A Linux host whose error pages name a macOS home is a tell.
    The draws are the same on both, so only the home and the parent differ.
    """
    paths = _corpus("dev_paths")
    linux = host_platform.startswith("linux")
    home = "/home" if linux else "/Users"
    parents = paths["parents"]["linux" if linux else "macos"]
    user = paths["users"][_uniform(key("project_root", "user"), len(paths["users"]))]
    parent = str(_weighted_entry(key("project_root", "parent"), parents)["value"])
    app = paths["apps"][_uniform(key("project_root", "app"), len(paths["apps"]))]
    return f"{home}/{user}/{parent}/{app}"


def _compile_listing(key, password_filename: str) -> tuple[ListingEntry, ...]:
    """Draw a directory listing: the bait is always present, the rest varies."""
    listing = _corpus("listing")
    files = [name for name in listing["files"] if name != password_filename]
    directories = [name for name in listing["directories"]]

    names: list[str] = [password_filename, ".ssh/"]
    extra = 1 + _uniform(key("listing", "count"), 5)  # 3 to 7 entries in total
    pool = files + directories
    for index in range(extra):
        if not pool:
            break
        pick = pool.pop(_uniform(key("listing", "pick", str(index)), len(pool)))
        names.append(pick)

    entries: list[ListingEntry] = []
    for index, name in enumerate(names):
        is_dir = name.endswith("/")
        day = _uniform(key("listing", "day", str(index)), _LISTING_WINDOW_DAYS)
        second = _uniform(key("listing", "second", str(index)), 86400)
        modified = _LISTING_EPOCH + timedelta(days=day, seconds=second)
        size: int | None = None
        if not is_dir:
            # Log-uniform between 200 bytes and about 5 MB.
            magnitude = 200 * (2 ** _uniform(key("listing", "size", str(index)), 15))
            size = magnitude + _uniform(key("listing", "size-jitter", str(index)), magnitude)
        entries.append(ListingEntry(name=name, is_dir=is_dir, modified=modified, size=size))

    stamps = sorted(entry.modified for entry in entries)
    if (stamps[-1] - stamps[0]).days < 7:
        # Spread a tight cluster so the listing does not look generated on one day.
        entries = [
            ListingEntry(
                name=entry.name,
                is_dir=entry.is_dir,
                modified=entry.modified + timedelta(days=10 * index),
                size=entry.size,
            )
            for index, entry in enumerate(entries)
        ]
    return tuple(entries)


# -- Name-probe profile ---------------------------------------------------------

# Shapes a stray lookup takes on a real network: a mistyped hostname, a stale
# name built from words this LAN already uses, an old appliance or share name.
NAME_PROBE_SHAPES = ("typo", "stale", "legacy")
_SEPARATORS = ("-", "", "_")
_SEPARATOR_WEIGHTS = (14, 5, 1)


@dataclass(frozen=True)
class NameProbeProfile:
    """Per-install distribution the name-probe draws from.

    The profile fixes the shape of this install's lookups and their rhythm.
    Each probe then draws inside it with the CSPRNG, so the profile says what
    an install's stray lookups tend to look like without making any one of
    them predictable.
    """

    shape_weights: tuple[tuple[str, int], ...]
    separator: str
    suffix_percent: int
    devices: tuple[str, ...]
    places: tuple[str, ...]
    legacy: tuple[str, ...]
    qualifiers: tuple[str, ...]
    mean_interval_seconds: int
    min_interval_seconds: int
    confirm_delay_seconds: tuple[int, int]
    # How often a second lookup follows the first within the confirm delay.
    # Drawn before the first is sent, so an answer never changes it.
    follow_up_percent: int
    # How many earlier names this install keeps asking for, the way a host
    # keeps looking for a retired printer or an old share, how long on
    # average before each comes back, and how long each keeps coming back.
    recurring_slots: int
    recurring_mean_gap_seconds: int
    recurring_life_seconds: tuple[int, int]
    # The install's own night, used until the sensor has learned when this
    # LAN is busy: a quiet window in local time, and the share of the busy
    # rate that rounds keep inside it.
    quiet_start_minutes: int
    quiet_minutes: int
    quiet_percent: int


def compile_name_probe_profile(seed: bytes) -> NameProbeProfile:
    """Compile the name-probe distribution for one install."""

    def key(*parts: str) -> bytes:
        return derive_key(seed, "name_probe", *parts)

    corpus = _corpus("lookup_names")

    def subset(field_name: str, keep_percent: int) -> tuple[str, ...]:
        entries = list(corpus[field_name])
        kept = tuple(
            entry
            for index, entry in enumerate(entries)
            if _uniform(key("subset", field_name, str(index)), 100) < keep_percent
        )
        # Never empty: an install with no stems would fall back to one shape.
        return kept or (entries[_uniform(key("subset", field_name, "floor"), len(entries))],)

    separator_point = _uniform(key("separator"), sum(_SEPARATOR_WEIGHTS))
    separator = _SEPARATORS[-1]
    for candidate, weight in zip(_SEPARATORS, _SEPARATOR_WEIGHTS, strict=True):
        separator_point -= weight
        if separator_point < 0:
            separator = candidate
            break

    low = 15 + _uniform(key("confirm", "low"), 61)
    high = 150 + _uniform(key("confirm", "high"), 451)
    return NameProbeProfile(
        shape_weights=tuple(
            (shape, 1 + _uniform(key("shape", shape), 10)) for shape in NAME_PROBE_SHAPES
        ),
        separator=separator,
        suffix_percent=10 + _uniform(key("suffix"), 36),
        devices=subset("devices", 55 + _uniform(key("keep", "devices"), 31)),
        places=subset("places", 55 + _uniform(key("keep", "places"), 31)),
        legacy=subset("legacy", 40 + _uniform(key("keep", "legacy"), 41)),
        qualifiers=subset("qualifiers", 50 + _uniform(key("keep", "qualifiers"), 41)),
        # A handful of lookups a day: the mean gap is three to eight hours,
        # averaged over the day; the daily rhythm decides when they fall.
        mean_interval_seconds=3 * 3600 + _uniform(key("interval", "mean"), 5 * 3600 + 1),
        min_interval_seconds=15 * 60 + _uniform(key("interval", "min"), 30 * 60 + 1),
        confirm_delay_seconds=(low, high),
        follow_up_percent=30 + _uniform(key("follow_up"), 41),
        # At least two, so an attacker who answers only names it has heard
        # before still answers two unrelated ones.
        recurring_slots=2 + _uniform(key("recurring", "slots"), 3),
        recurring_mean_gap_seconds=12 * 3600 + _uniform(key("recurring", "gap"), 36 * 3600 + 1),
        recurring_life_seconds=(
            (3 + _uniform(key("recurring", "life", "low"), 5)) * 86400,
            (10 + _uniform(key("recurring", "life", "high"), 21)) * 86400,
        ),
        # Starts between 22:00 and 01:30 and lasts six to nine hours.
        quiet_start_minutes=22 * 60 + _uniform(key("quiet", "start"), 211),
        quiet_minutes=6 * 60 + _uniform(key("quiet", "length"), 181),
        quiet_percent=5 + _uniform(key("quiet", "share"), 16),
    )


# -- Honey names ------------------------------------------------------------------

# A honey name is a host that exists only inside one planted bait file. It
# resolves by multicast (mDNS for ``.local``), so a lookup reaches every host
# on the segment, the sensor included, and only something that read the file
# would make one. Names are always two words: a bare ``postgres`` or ``db`` is
# a name a household device might look up for its own reasons.
HONEY_NAME_DOMAIN = "local"
HONEY_NAME_SHAPES = ("stem_qualifier", "prefix_stem")
_HONEY_SHAPE_WEIGHTS = (3, 2)
_HONEY_SEPARATORS = ("-", "")
_HONEY_SEPARATOR_WEIGHTS = (4, 1)
HONEY_LABEL_MIN = 4
HONEY_LABEL_MAX = 20


def compile_honey_name(
    seed: bytes, *, decoy_type: str, decoy_id: int, attempt: int = 0
) -> str:
    """Draw one decoy's honey name, ``<label>.local``.

    The same seed, decoy and attempt always give the same name. The caller
    raises ``attempt`` to step past a name that collides with something on the
    LAN; the result is then persisted, so a restart serves the stored name.
    """
    if attempt < 0:
        raise ValueError("attempt must not be negative")

    def key(*parts: str) -> bytes:
        return derive_key(
            seed, "honey_name", decoy_type, str(int(decoy_id)), str(int(attempt)), *parts
        )

    corpus = _corpus("honey_names")
    stems: list[str] = corpus["stems"]
    shape_point = _uniform(key("shape"), sum(_HONEY_SHAPE_WEIGHTS))
    shape = HONEY_NAME_SHAPES[0] if shape_point < _HONEY_SHAPE_WEIGHTS[0] else HONEY_NAME_SHAPES[1]
    separator_point = _uniform(key("separator"), sum(_HONEY_SEPARATOR_WEIGHTS))
    separator = (
        _HONEY_SEPARATORS[0]
        if separator_point < _HONEY_SEPARATOR_WEIGHTS[0]
        else _HONEY_SEPARATORS[1]
    )
    stem = stems[_uniform(key("stem"), len(stems))]
    if shape == "stem_qualifier":
        qualifiers: list[str] = corpus["qualifiers"]
        other = qualifiers[_uniform(key("qualifier"), len(qualifiers))]
        first, second = stem, other
    else:
        prefixes: list[str] = corpus["prefixes"]
        other = prefixes[_uniform(key("prefix"), len(prefixes))]
        first, second = other, stem
    # Words run together only before a number ("pg01"); two words with no
    # separator ("appdbdev") stop reading as a host name.
    if not separator and not second.isdigit():
        separator = "-"
    label = f"{first}{separator}{second}"
    if not HONEY_LABEL_MIN <= len(label) <= HONEY_LABEL_MAX:
        label = f"{first}-{second}"[:HONEY_LABEL_MAX].rstrip("-")
    return f"{label}.{HONEY_NAME_DOMAIN}"


# -- .env template ------------------------------------------------------------------

# Earlier releases wrote the same header, database user and name, Redis URL and
# Sentry project into every dev server's .env, so any copy of the file named
# the product. These are the non-secret values a real project picks once and
# keeps; each decoy draws its own.


@dataclass(frozen=True)
class EnvTemplate:
    """The non-secret values of one dev server's ``.env``."""

    header: str | None
    db_user: str
    db_name: str
    redis_url: str
    sentry_path: str
    """What follows ``@`` in ``SENTRY_DSN``: ingest host and project ID."""


def compile_env_template(seed: bytes, *, decoy_type: str, decoy_id: int) -> EnvTemplate:
    """Draw one decoy's ``.env`` template values. Same seed and decoy, same values."""

    def key(*parts: str) -> bytes:
        return derive_key(seed, "env_template", decoy_type, str(int(decoy_id)), *parts)

    def number(field_name: str, bounds: list[int]) -> int:
        low, high = int(bounds[0]), int(bounds[1])
        return low + _uniform(key("sentry", field_name), high - low + 1)

    corpus = _corpus("env_template")

    def pick(field_name: str) -> str:
        return str(_weighted_entry(key(field_name), corpus[field_name])["value"])

    sentry = _weighted_entry(key("sentry"), corpus["sentry"])
    org = number("org", sentry["org"]) if "org" in sentry else None
    if "project_after_org" in sentry:
        # Projects in the newer ID space are created after their organisation.
        project = (org or 0) + number("project", sentry["project_after_org"])
    else:
        project = number("project", sentry["project"])
    header = pick("header")
    return EnvTemplate(
        header=header or None,
        db_user=pick("db_user"),
        db_name=pick("db_name"),
        redis_url=pick("redis_url"),
        sentry_path=str(sentry["value"]).format(org=org, project=project),
    )
