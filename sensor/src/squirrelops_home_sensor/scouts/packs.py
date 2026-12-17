"""Read local response packs once, as data. Never fetch a pack or interpolate a request."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import stat
from dataclasses import dataclass, replace
from pathlib import Path

from squirrelops_home_sensor.scouts.captures import NOT_FOUND, ROOT
from squirrelops_home_sensor.scouts.replay import Resource, compare

logger = logging.getLogger(__name__)
OPTIONS = "http:OPTIONS /"
PACK_ROOT = Path("/etc/squirrelops/packs")
_MAX_DOCUMENT = 4096
_MAX_PACKS = 32
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_SHA = re.compile(r"[0-9a-f]{64}")


def _unique(items: list[tuple]) -> dict:
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate pack property")
    return obj


def _read(path: Path, owner: int, digest: str | None = None) -> dict:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise ValueError("untrusted pack file")
        raw = os.read(fd, _MAX_DOCUMENT + 1)
    finally:
        os.close(fd)
    if len(raw) > _MAX_DOCUMENT or (digest and hashlib.sha256(raw).hexdigest() != digest):
        raise ValueError("invalid pack size or digest")
    result = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(result, dict):
        raise ValueError("expected an object")
    return result


def _directory(path: Path, owner: int) -> bool:
    info = path.lstat()
    return stat.S_ISDIR(info.st_mode) and info.st_uid == owner and not info.st_mode & 0o022


def signature(raw: bytes) -> str:
    """Keep status, ordered headers and body. Ignore only time and connection policy."""
    fields, _, body = raw.partition(b"\r\n\r\n")
    headers = [
        line
        for line in fields.split(b"\r\n")
        if line.partition(b":")[0].lower() not in (b"date", b"connection")
    ]
    return hashlib.sha256(b"\r\n".join(headers) + b"\r\n\r\n" + body).hexdigest()


@dataclass(frozen=True)
class HTTPPack:
    server: bytes
    missing_hash: str
    options_hash: str
    options_status: bytes
    allow: bytes | None
    cache_content_type: bool
    persistence: str | None = None

    @classmethod
    def read(cls, path: Path, owner: int) -> HTTPPack:
        if not _NAME.fullmatch(path.name) or not _directory(path, owner):
            raise ValueError("untrusted pack directory")
        manifest = _read(path / "pack.json", owner)
        if (
            set(manifest) != {"name", "version", "schema", "description", "sha256"}
            or manifest["name"] != path.name
            or type(manifest["schema"]) is not int
            or manifest["schema"] != 1
            or type(manifest["version"]) is not int
            or manifest["version"] < 1
            or not isinstance(manifest["description"], str)
            or not isinstance(manifest["sha256"], dict)
            or set(manifest["sha256"]) != {"http.json"}
        ):
            raise ValueError("unknown pack format")
        digest = manifest["sha256"]["http.json"]
        if not isinstance(digest, str) or not _SHA.fullmatch(digest):
            raise ValueError("invalid pack digest")
        profile = _read(path / "http.json", owner, digest)
        allow = profile.pop("allow", None)
        cache_type = profile.pop("cache_content_type", False)
        persistence = profile.pop("persistence", None)
        if (
            set(profile) != {"server", "missing_sha256", "options_sha256", "options_status"}
            or type(cache_type) is not bool
            or persistence not in (None, "explicit", "implicit")
            or not all(isinstance(v, str) for v in profile.values())
            or not re.fullmatch(r"[!-~][ -~]{0,126}", profile["server"])
            or not _SHA.fullmatch(profile["missing_sha256"])
            or not _SHA.fullmatch(profile["options_sha256"])
            or (
                allow is None
                and not re.fullmatch(r"405 [A-Za-z][A-Za-z ]{0,47}", profile["options_status"])
            )
            or (
                allow is not None
                and (
                    not isinstance(allow, str)
                    or profile["options_status"] != "200 OK"
                    or not re.fullmatch(
                        r"(?:OPTIONS|GET|HEAD|POST)(?:, (?:OPTIONS|GET|HEAD|POST)){0,3}", allow
                    )
                    or len(set(allow.split(", "))) != len(allow.split(", "))
                )
            )
        ):
            raise ValueError("unsupported HTTP profile")
        return cls(
            profile["server"].encode(),
            profile["missing_sha256"],
            profile["options_sha256"],
            profile["options_status"].encode(),
            allow.encode() if allow else None,
            cache_type,
            persistence,
        )

    def options(self, missing: Resource) -> Resource | None:
        # Derive an error page or an empty method listing from the observed
        # header layout. No pack-supplied HTML or arbitrary headers.
        head, _, body = missing.data.partition(b"\r\n\r\n")
        status, _, fields = head.partition(b"\r\n")
        if not status.startswith(b"HTTP/1.1 404 ") or missing.head_only:
            return None
        old = status[9:]
        if fields.lower().count(b"content-length: ") != 1:
            return None
        if self.allow:
            fields, count = re.subn(
                rb"(?im)^content-type: [^\r\n]+", b"Allow: " + self.allow, fields
            )
            if count != 1:
                return None
            body = b""
        elif old and old in body:
            body = body.replace(old, self.options_status)
        else:
            return None
        fields = re.sub(
            rb"(?im)^(content-length: )\d+(?=\r?$)",
            lambda m: m[1] + str(len(body)).encode(),
            fields,
        )
        raw = status[:9] + self.options_status + b"\r\n" + fields + b"\r\n\r\n" + body
        if signature(raw) != self.options_hash:
            return None
        spans = compare(OPTIONS, raw, raw)
        return Resource(raw, tuple(spans)) if spans is not None else None


def load_packs(directory: Path = PACK_ROOT, *, owner: int = 0) -> tuple[HTTPPack, ...]:
    """Ignore missing or untrusted inputs without disabling ordinary captured services."""
    try:
        if not _directory(directory, owner):
            return ()
        entries = []
        with os.scandir(directory) as files:
            for index, entry in enumerate(files):
                if index >= _MAX_PACKS * 2:
                    return ()
                if entry.is_dir(follow_symlinks=False):
                    if len(entries) >= _MAX_PACKS:
                        return ()
                    entries.append(Path(entry.path))
    except FileNotFoundError:
        return ()
    except OSError:
        logger.warning("Cannot read local response packs")
        return ()
    packs = []
    for path in entries:
        try:
            packs.append(HTTPPack.read(path, owner))
        except (ValueError, OSError, RecursionError):
            logger.warning("Skipped invalid local response pack")
    return tuple(packs)


def supplement(table: dict[str, Resource], packs: tuple[HTTPPack, ...]) -> dict[str, Resource]:
    """Only an unambiguous match on two independently admitted resources can add a reply."""
    if not packs or ROOT not in table or NOT_FOUND not in table or OPTIONS in table:
        return table
    root = table[ROOT].data.partition(b"\r\n\r\n")[0]
    if not root.startswith(b"HTTP/1.1 200 "):
        return table
    servers = [
        line.partition(b": ")[2]
        for line in root.split(b"\r\n")[1:]
        if line.lower().startswith(b"server: ")
    ]
    missing = table[NOT_FOUND]
    if any(kind != "date" for _, _, kind in missing.spans):
        return table
    fingerprint = signature(missing.data)
    matches = [
        pack for pack in packs if servers == [pack.server] and pack.missing_hash == fingerprint
    ]
    if len(matches) != 1 or not (response := matches[0].options(missing)):
        return table
    result = {**table, OPTIONS: response}
    if matches[0].cache_content_type:
        for key in (ROOT, "http:HEAD /"):
            if key in table:
                result[key] = replace(table[key], cache_content_type=True)
    if mode := matches[0].persistence:
        for key, resource in result.items():
            if key.startswith("http:"):
                result[key] = replace(resource, persistence=mode)
    return result
