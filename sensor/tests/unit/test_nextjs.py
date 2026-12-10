"""What the emulator's Next.js 16 dev server answers, checked against captured bytes.

Reference values come from Next.js 16.2.1, 16.2.11, 16.3.0, 16.3.4 and 16.3.8
under an Express 4.22.1 or 5.2.1 custom server on Node 26, captured locally on
2026-12-04. ``tests/golden/nextjs/vectors.json`` holds one entry per captured
request: a hash of the exact response bytes with only the Date header masked,
the random page id Next drew for it, and the request where it differs by
server (validators that name the server's own file). Responses that name the
capture machine's project directory (the 500 page and send's error pages) are
left out of the vectors and covered by the digest tests here and the dev
server goldens.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import zlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from clownpeanuts.services.http import node_transport
from clownpeanuts.services.http.express import ExpressApp, Route, StaticFile, send_headers
from clownpeanuts.services.http.nextjs import (
    NEXT_VERSIONS,
    NextApp,
    compress_writes,
    content_coding,
    load_template,
    string_hash,
)

VECTORS = Path(__file__).resolve().parents[1] / "golden" / "nextjs" / "vectors.json"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("", 5381),
        ("a", 177604),
        ("hello world", 2616892229),
        ("café ☕ 𝄞", 508066807),
        ("Cannot read properties of undefined (reading 'map')", 3589357875),
    ],
)
def test_string_hash_matches_the_package_next_bundles(text: str, expected: int) -> None:
    # Values from next/dist/compiled/string-hash under Node 26.
    assert string_hash(text) == expected


@pytest.mark.parametrize("version", NEXT_VERSIONS)
def test_the_digest_follows_from_the_project_directory(version: str) -> None:
    template = load_template(version)
    a = NextApp(version=version, root="/Users/sam/code/web")
    b = NextApp(version=version, root="/Users/sam/code/web2")
    assert a.digest == str(string_hash(template.digest_input.replace("⟦ROOT⟧", a.root)))
    assert a.digest != b.digest
    page = b"".join(a.respond("GET", "/", {}).stream or ())
    assert f'\\"digest\\":\\"{a.digest}\\"'.encode() in page
    assert f"{a.root}/.next/dev/server/chunks/ssr/".encode() in page


@pytest.mark.parametrize("version", NEXT_VERSIONS)
def test_the_hashed_stack_is_the_thrown_errors(version: str) -> None:
    template = load_template(version)
    message, _, stack = template.digest_input.partition("TypeError: ")
    assert stack.startswith(message)
    assert "    at Home (⟦ROOT⟧/.next/dev/server/chunks/ssr/" in stack


# Next flushes after every write, and Node's zlib flush() is a full flush.
NODE_WRITES = [
    b"<!DOCTYPE html><html><head><script>self.__next_f=[]</script></head><body>" * 3,
    b'<script>self.__next_f.push([1,"0:{}\\n"])</script>' * 4,
    b'<script>self.__next_f.push([1,"1:[]\\n"])</script></body></html>',
]
NODE_GZIP = [
    "1f8b0800000000000013",
    "b25174f1770e890c7055c828c9cdb1b38192a989297636c5c94599052576c5a939697af1f179a91525f169b6d1"
    "b136fa50091b7d88baa4fc944a3b9b416710000000ffff",
    "b2294e2eca2c28b12b4ecd49d38b8fcf4bad28894fd32b282dced08836d45132b0aaae8dc9538ad5b4d1872ab4"
    "197c1a00000000ffff",
    "b3294e2eca2c28b12b4ecd49d38b8fcf4bad28894fd32b282dced08836d45132b48a8e8dc9538ad5b4d1872ab4"
    "d14fca4fa904521925b93976003e1277a4de010000",
]
NODE_DEFLATE = [
    "789c",
    NODE_GZIP[1],
    NODE_GZIP[2],
    "b3294e2eca2c28b12b4ecd49d38b8fcf4bad28894fd32b282dced08836d45132b48a8e8dc9538ad5b4d1872ab4"
    "d14fca4fa904521925b939760066e0a6d4",
]


@pytest.mark.parametrize(("coding", "expected"), [("gzip", NODE_GZIP), ("deflate", NODE_DEFLATE)])
def test_compression_matches_node_zlib_chunk_for_chunk(coding: str, expected: list[str]) -> None:
    chunks = compress_writes(NODE_WRITES, coding)
    assert [chunk.hex() for chunk in chunks] == expected
    joined = b"".join(chunks)
    plain = gzip.decompress(joined) if coding == "gzip" else zlib.decompress(joined)
    assert plain == b"".join(NODE_WRITES)


@pytest.mark.parametrize(
    ("accept", "coding"),
    [
        (None, "identity"),
        ("gzip, deflate, br", "gzip"),
        ("deflate", "deflate"),
        ("br", "identity"),
        ("zstd", "identity"),
        ("*", "gzip"),
        ("gzip;q=0, deflate", "deflate"),
        ("deflate;q=0.5, gzip;q=0.4", "gzip"),
        ("identity", "identity"),
    ],
)
def test_content_coding_negotiation(accept: str | None, coding: str) -> None:
    assert content_coding(accept) == coding


# -- captured responses ----------------------------------------------------------


def _vectors() -> dict:
    return json.loads(VECTORS.read_text("utf-8"))


def _request(raw: str) -> tuple[str, str, tuple[int, int], dict[str, str]]:
    head = raw.split("\r\n\r\n", 1)[0]
    request_line, *lines = head.split("\r\n")
    method, target, protocol = request_line.split(" ")
    headers: dict[str, str] = {}
    for line in lines:
        name, _, value = line.partition(":")
        key = name.strip().lower()
        headers[key] = f"{headers[key]}, {value.strip()}" if key in headers else value.strip()
    major, minor = protocol.removeprefix("HTTP/").split(".")
    return method, target, (int(major), int(minor)), headers


def _cases() -> list[tuple[str, str]]:
    vectors = _vectors()
    return [
        (server, name) for server in vectors["servers"] for name in vectors["responses"][server]
    ]


@pytest.mark.parametrize(("server", "probe"), _cases())
def test_captured_response(server: str, probe: str) -> None:
    vectors = _vectors()
    setup = vectors["servers"][server]
    expected_hash, next_r, *own_request = vectors["responses"][server][probe]
    method, target, version, headers = _request(
        own_request[0] if own_request else vectors["requests"][probe]
    )
    health = setup["health"].encode()
    app = ExpressApp(
        routes=[Route("/api/health", "GET", 200, send_headers("application/json", health), health)],
        version=setup["express"],
        static=StaticFile(
            ".env",
            setup["env"].encode(),
            datetime(1970, 1, 1, tzinfo=UTC) + timedelta(milliseconds=setup["env_mtime_ms"]),
            "/unused",
        ),
        fallback=NextApp(
            version=setup["next"],
            root="/unused",
            hostname=setup["hostname"],
            public_files=(".env",),
            request_id=lambda: next_r,
        ).respond,
    )
    response = app.respond(method, target, headers)
    keep_alive = node_transport._Request(
        headers=list(headers.items()), version=version
    ).keep_alive()
    data, _ = node_transport.frame_response(
        response, version=version, te=headers.get("te"), keep_alive=keep_alive, date="<date>"
    )
    assert hashlib.sha256(data).hexdigest() == expected_hash, data[:600]
