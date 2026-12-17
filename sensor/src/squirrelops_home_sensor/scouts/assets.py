"""One-level, same-origin assets for a selected source's public landing page."""

from __future__ import annotations

import json
import re
from collections import deque
from collections.abc import Mapping
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import aiosqlite
import httpx

from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.scouts import captures as cap
from squirrelops_home_sensor.scouts.replay import Resource, decoded_entity, http_sample

# Only automatic browser loads. Links, forms, base URLs and redirects never
# authorize a fetch. Keep query strings limited to cache version syntax.
_ASSET = re.compile(
    r"/[A-Za-z0-9_./~-]+\.(?:css|js|mjs|ico|png|jpe?g|gif|webp|avif|svg|woff2?|ttf|otf|mp[34]|webm)"
    r"(?:\?(?:(?:v|ver|version)=)?[0-9a-f._-]{1,32})?",
    re.I,
)
_URL = re.compile(r"""url\(\s*["']?([^"'\s()]{1,512})["']?\s*\)""", re.I)
_COMMENTS = re.compile(r"/\*.*?(?:\*/|$)", re.S)


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.references: list[str] = []
        self.in_style = False
        self.has_base = False

    def handle_starttag(self, tag, attrs):
        if tag == "base":
            self.has_base = True
        self.in_style = tag == "style"
        if len(self.references) >= cap.MAX_HOST_RESOURCES * 4:
            return
        fields = dict(attrs)
        if tag in ("script", "img", "source", "video", "audio"):
            self.references.append(fields.get("src") or "")
        if tag == "link" and set((fields.get("rel") or "").lower().split()) & {
            "stylesheet",
            "icon",
            "apple-touch-icon",
        }:
            self.references.append(fields.get("href") or "")

    def handle_endtag(self, tag):
        if tag == "style":
            self.in_style = False

    def handle_data(self, data):
        if self.in_style:
            self.references.extend(_URL.findall(_COMMENTS.sub("", data))[: cap.MAX_HOST_RESOURCES])


def references(origin: str, page: str, body: bytes, *, css: bool = False) -> list[str]:
    """Return constrained relative paths. Never pass a source-provided URL to the client."""
    text = body.decode("utf-8", "replace")
    if css:
        candidates = _URL.findall(_COMMENTS.sub("", text))
    else:
        parser = _Page()
        try:
            parser.feed(text)
            parser.close()
        except (ValueError, AssertionError):
            return []
        if parser.has_base:
            return []
        candidates = parser.references

    base = urlsplit(origin)
    paths: dict[str, None] = {}
    for value in candidates:
        if not value or len(value) > 512 or any(c in value for c in "\\%\r\n\t"):
            continue
        try:
            item = urlsplit(urljoin(origin + page, value))
            if (
                item.scheme != base.scheme
                or item.hostname != base.hostname
                or item.username is not None
                or item.password is not None
                or item.port != base.port
                and (item.port is not None or base.port != (443 if item.scheme == "https" else 80))
            ):
                continue
        except ValueError:
            continue
        path = item.path + ("?" + item.query if item.query else "")
        if "//" in path or not _ASSET.fullmatch(path):
            continue
        paths[path] = None
        if len(paths) >= cap.MAX_HOST_RESOURCES:
            break
    return list(paths)


def dependencies(origin: str, path: str, raw: bytes) -> list[str]:
    """Use the same bounded reference rules for acquisition and admission."""
    fields, _, body = raw.partition(b"\r\n\r\n")
    if path == "/":
        if not raw.startswith((b"HTTP/1.0 200 ", b"HTTP/1.1 200 ")):
            return []
        if re.search(rb"(?im)^content-type: text/html(?:[;\s]|$)", fields):
            return references(origin, path, decoded_entity(fields, body))
    elif path.split("?")[0].lower().endswith(".css") and re.search(
        rb"(?im)^content-type: text/css(?:[;\s]|$)", fields
    ):
        return [
            item
            for item in references(origin, path, decoded_entity(fields, body), css=True)
            if not item.split("?")[0].lower().endswith(".css")
        ]
    return []


def _page_paths(origin: str, resources: Mapping[str, Resource]) -> set[str]:
    linked = dependencies(origin, "/", resources[cap.ROOT].data)
    paths = set(linked)
    for path in linked:
        resource = resources.get("http:GET " + path)
        if resource is not None:
            paths.update(dependencies(origin, path, resource.data))
    return paths


def complete_page(origin: str, resources: Mapping[str, Resource]) -> bool:
    """Every supported automatic load needs an approved reply, including CSS assets."""
    return all("http:GET " + path in resources for path in _page_paths(origin, resources))


async def observe_bundle(
    db: aiosqlite.Connection, target: cap.Target, samples: dict[str, bytes | None], origin: str,
) -> None:
    """Retire old asset pairs only when their referring page has been confirmed."""
    async with transaction(db, label="reconcile captured page"):
        promoted = await cap.observe(db, target, cap.ROOT, samples[cap.ROOT])
        # Reconcile the referring stylesheets first so a confirmed CSS
        # change retires its old children on the same pass as the change.
        styles = {
            key for key in samples
            if key.startswith("http:GET /") and key.partition("?")[0].lower().endswith(".css")
        }
        for key in sorted(styles):
            await cap.observe(db, target, key, samples[key])
        if promoted and origin:
            resources = (await cap.approved(db, target.device_id, target.ip)).get(target.port, {})
            if cap.ROOT in resources:
                # Protect both the approved CSS graph and this pass's candidates.
                # Make room for a new asset even at the host resource limit.
                paths = _page_paths(origin, resources) | {"/", "/favicon.ico"}
                keep = set(samples)
                keep.update("http:" + verb + " " + path for path in paths for verb in ("GET", "HEAD"))
                await db.execute(
                    """DELETE FROM service_captures
                       WHERE device_id=? AND source_ip=? AND port=? AND transport=?
                         AND (probe GLOB 'http:GET /*' OR probe GLOB 'http:HEAD /*')
                         AND probe NOT IN (SELECT value FROM json_each(?))""",
                    (target.device_id, target.ip, target.port, target.transport, json.dumps(sorted(keep))),
                )
        for probe, raw in samples.items():
            if probe != cap.ROOT and probe not in styles:
                await cap.observe(db, target, probe, raw)


async def reuse_connection(event: str, _info: dict) -> None:
    if event.endswith("connect_tcp.started"):
        raise httpx.ConnectError("Source closed the original connection")


async def page_bundle(
    client: httpx.AsyncClient,
    origin: str,
    samples: dict[str, bytes | None],
    missing_path: str,
) -> None:
    """Complete one eligible page within the caller's existing port deadline."""
    root = samples.get(cap.ROOT)
    if not root or not root.startswith((b"HTTP/1.0 200 ", b"HTTP/1.1 200 ")):
        return
    fields, _, body = root.partition(b"\r\n\r\n")
    if not re.search(rb"(?im)^content-type: text/html(?:[;\s]|$)", fields):
        return
    if not re.fullmatch(r"/[a-f0-9]{24}", missing_path):
        raise ValueError("invalid missing resource path")
    pending = deque(dependencies(origin, "/", root))
    seen = {"/", "/favicon.ico"}
    remaining = cap.MAX_HOST_BYTES - sum(len(v) for v in samples.values() if v)
    requests = cap.MAX_HOST_RESOURCES - len(samples)

    async def load(method: str, path: str, key: str) -> bytes | None:
        nonlocal remaining, requests
        if requests <= 0 or remaining <= 0:
            return None
        requests -= 1
        samples[key] = None
        client.cookies.clear()
        try:
            async with client.stream(
                method,
                origin + path,
                follow_redirects=False,
                extensions={"trace": reuse_connection},
            ) as response:
                # Consume the complete bounded exchange, including HEAD's
                # empty stream, before reusing the same connection.
                data = bytearray()
                async for chunk in response.aiter_raw(chunk_size=8192):
                    if len(data) + len(chunk) > min(remaining, cap.MAX_RESOURCE_BYTES):
                        return None
                    data.extend(chunk)
                expected = 404 if key == cap.NOT_FOUND else 200
                if response.status_code != expected and method != "HEAD":
                    return None
                if response.status_code >= 500 or response.is_redirect:
                    return None
                raw = http_sample(response, bytes(data), head=method == "HEAD")
                if raw is None or len(raw) > remaining:
                    return None
                remaining -= len(raw)
                samples[key] = raw
                return raw
        except (httpx.HTTPError, TimeoutError):
            return None
        finally:
            client.cookies.clear()

    await load("HEAD", "/", "http:HEAD /")
    await load("GET", missing_path, cap.NOT_FOUND)
    if samples.get(cap.ICON):
        await load("HEAD", "/favicon.ico", "http:HEAD /favicon.ico")
    while pending and requests >= 2 and remaining > 0:
        path = pending.popleft()
        if path in seen:
            continue
        seen.add(path)
        raw = await load("GET", path, "http:GET " + path)
        if raw is None:
            continue
        await load("HEAD", path, "http:HEAD " + path)
        pending.extend(dependencies(origin, path, raw))
