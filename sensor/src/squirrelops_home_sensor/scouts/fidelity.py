"""Check local service replies without publishing a trip or contacting a source."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, replace

from squirrelops_home_sensor.decoys.types.mimic import _MimicEndpoint
from squirrelops_home_sensor.scouts import responders
from squirrelops_home_sensor.scouts.assets import complete_page
from squirrelops_home_sensor.scouts.captures import GREETING, NOT_FOUND, ROOT
from squirrelops_home_sensor.scouts.identity import HostIdentity
from squirrelops_home_sensor.scouts.packs import OPTIONS
from squirrelops_home_sensor.scouts.replay import Resource, rewritten_entity


@dataclass(frozen=True)
class Assessment:
    depth: int
    tier: str | None
    reason: str | None
    waiting: bool = False


async def _round_trip(port: int, request: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        if request:
            writer.write(request)
            await writer.drain()
        writer.write_eof()
        return await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()


def _matches_http(
    saved: Resource, reply: bytes, rewrite, paired: Resource | None, *, persistent: bool = False,
) -> bool:
    """Derive expectations from the observation, independently of the renderer."""
    source, _, body = saved.data.partition(b"\r\n\r\n")
    actual, separator, returned = reply.partition(b"\r\n\r\n")
    if not separator:
        return False
    lines = source.split(b"\r\n")
    observed = actual.split(b"\r\n")
    if lines[0] != observed[0]:
        return False

    def entity(fields, raw):
        if re.search(rb"(?im)^content-type: (text/|application/(?:json|xml|javascript))", fields):
            return rewritten_entity(fields, raw, rewrite)
        return raw

    body = entity(source, body)
    if saved.head_only and returned:
        return False
    expected = [lines[0]]
    if saved.persistence == "implicit" and not persistent and not any(
        line.lower().startswith(b"connection:") for line in lines[1:]
    ):
        for i, field in enumerate(lines):
            if field.lower().startswith(b"date:"):
                lines.insert(i, b"Connection: close")
                break
    for line in lines[1:]:
        name, _, value = line.partition(b": ")
        key = name.lower()
        if key == b"connection":
            if persistent and saved.persistence == "implicit":
                continue
            if not persistent:
                value = b"close"
        elif key == b"content-length":
            if not saved.head_only:
                value = str(len(body)).encode()
            elif paired:
                fields, _, data = paired.data.partition(b"\r\n\r\n")
                if fields.split(b"\r\n", 1)[0] == lines[0] and value == str(len(data)).encode():
                    value = str(len(entity(fields, data))).encode()
        elif (
            key == b"transfer-encoding"
            and not saved.head_only
            and lines[0][9:12] not in (b"204", b"304")
        ):
            # HTTPX stores the complete entity after transfer decoding.
            if returned == b"0\r\n\r\n":
                returned = b""
            else:
                size, _, data = returned.partition(b"\r\n")
                if (
                    not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size)
                    or not data.endswith(b"\r\n0\r\n\r\n")
                    or int(size, 16) != len(data) - 7
                ):
                    return False
                returned = data[:-7]
        elif key in (b"location", b"content-location", b"refresh", b"link", b"www-authenticate"):
            value = rewrite(value)
        expected.append(name + b": " + value)
    baseline = b"\r\n".join(expected) + b"\r\n\r\n" + body
    actual = actual + b"\r\n\r\n" + returned
    return actual == baseline


def _matches_cached(root: Resource, reply: bytes) -> bool:
    """Check a conditional hit independently of the endpoint's header filter."""
    head, _, _ = root.data.partition(b"\r\n\r\n")
    expected = [b"HTTP/1.1 304 Not Modified"]
    retain = {
        b"server",
        b"date",
        b"last-modified",
        b"etag",
        b"expires",
        b"vary",
        b"cache-control",
        b"content-location",
    }
    if root.cache_content_type:
        retain.add(b"content-type")
    for line in head.split(b"\r\n")[1:]:
        name = line.partition(b":")[0]
        if (
            root.persistence == "implicit" and name.lower() == b"date"
            and b"\r\nconnection:" not in head.lower()
        ):
            expected.append(b"Connection: close")
        if name.lower() == b"connection":
            expected.append(name + b": close")
        elif name.lower() in retain:
            expected.append(line)
    return reply == b"\r\n".join(expected) + b"\r\n\r\n"


async def check(
    config: dict,
    resources: dict[str, Resource],
    identity: HostIdentity | None,
    hostname: str,
    *,
    source_ip: str | None = None,
) -> Assessment:
    """Exercise a fresh, unadvertised instance of the same endpoint implementation."""
    http = bool(config.get("routes"))
    key = ROOT if http else GREETING
    conversation = (
        responders.select({k: v.data for k, v in resources.items()}) if not http else None
    )
    mqtt = config.get("mqtt") is True and config["port"] == 1883
    if mqtt:
        conversation = responders.MQTT()
        if http or not conversation.gate(resources).accepted:
            return Assessment(0, None, "Conflicting broker service evidence")
    if config.get("requires_continuation") and (
        key not in resources
        or not resources[key].data.startswith(b"220-")
        or not responders.complete_greeting(resources[key].data)
    ):
        return Assessment(0, None, "Waiting for a complete multi-line greeting")
    if key not in resources and not conversation:
        return Assessment(1, None, "Waiting for matching observations", waiting=True)
    if http and source_ip:
        scheme = "https" if config.get("tls") else "http"
        try:
            if not complete_page(f"{scheme}://{source_ip}:{config['port']}", resources):
                return Assessment(0, None, "Missing a matching page resource")
        except ValueError:
            return Assessment(0, None, "Could not verify page resources")
    endpoint = _MimicEndpoint(
        bind_ip="127.0.0.1",
        port=config["port"],
        bind_port=0,
        routes=config.get("routes", []),
        server_header=None,
        protocol_banner=None,
        connection_callback=None,
        credential_values=set(),
        advertised_hostname=hostname,
    )
    endpoint.mqtt = mqtt
    endpoint.identity = identity
    failed = Assessment(1, None, "The saved response did not match in a local check")
    try:
        async with asyncio.timeout(3):
            # Materialize only the ranges learned from the source pair. Use the
            # same draw for the local listener and the independent expectation.
            # A renderer error in a static field must never teach us a new mask.
            originals = resources
            if http:
                resources = {
                    k: replace(r, data=r.render(), spans=()) if r.spans else r
                    for k, r in resources.items()
                }
            endpoint.resources = resources
            await endpoint.start()

            async def request(data: bytes) -> bytes:
                return await _round_trip(endpoint.bind_port, data)

            if mqtt:
                # Local clean sessions with empty client IDs. No packet
                # from this check ever goes to a source broker.
                for example, expected in (
                    (b"\x10\x0c\x00\x04MQTT\x04\x02\x00\x00\x00\x00", b"\x20\x02\x00\x05"),
                    (b"\x10\x0d\x00\x04MQTT\x05\x02\x00\x00\x00\x00\x00", b"\x20\x03\x00\x87\x00"),
                ):
                    if await request(example) != expected:
                        return failed
                return Assessment(3, "client", "Broker refusals verified locally")
            if http:
                closed_root = b""
                for probe, resource in resources.items():
                    if probe == NOT_FOUND:
                        method, path = "GET", "/__missing__"
                    elif probe == OPTIONS:
                        method, path = "OPTIONS", "/"
                    elif probe.startswith(("http:GET ", "http:HEAD ")):
                        method, path = probe[5:].split(" ", 1)
                    else:
                        continue
                    if (
                        not path.startswith("/")
                        or not path.isascii()
                        or not all(33 <= ord(c) <= 126 for c in path)
                    ):
                        return failed
                    reply = await request(
                        f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode("ascii")
                    )
                    if probe == ROOT:
                        closed_root = reply
                    if not _matches_http(
                        resource,
                        reply,
                        lambda b: endpoint._rewrite_resource(b, endpoint.routes.get("/", {})),
                        resources.get("http:GET " + path),
                    ):
                        return failed
                if OPTIONS in resources:
                    root = resources[ROOT]
                    if root.persistence:
                        # A second request must work on this exact socket. Use
                        # the already verified close reply as the trailing frame.
                        both = await request(
                            b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
                            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                        )
                        if not closed_root or not both.endswith(closed_root) or not _matches_http(
                            root, both[:-len(closed_root)],
                            lambda b: endpoint._rewrite_resource(b, endpoint.routes.get("/", {})),
                            None, persistent=True,
                        ):
                            return failed
                    cached = await request(
                        b"GET / HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: *\r\nConnection: close\r\n\r\n"
                    )
                    if not _matches_cached(root, cached):
                        return failed
                if originals[ROOT].supported_challenge:
                    # Exercise a fresh response on the retry. Never copy an
                    # observed client request into either side of this check.
                    root = originals[ROOT]
                    resources[ROOT] = Resource(root.render(), ())
                    # An opaque, deliberately invalid field exercises denial on
                    # loopback only. The comparison includes the exact challenge.
                    reply = await request(
                        b"GET / HTTP/1.1\r\nHost: localhost\r\nAuthorization: invalid\r\n\r\n"
                    )
                    if not _matches_http(
                        resources[ROOT],
                        reply,
                        lambda b: endpoint._rewrite_resource(b, endpoint.routes.get("/", {})),
                        None,
                    ):
                        return failed
                    return Assessment(3, "client", None)
            elif key in resources:
                if await request(b"") != endpoint._rewrite_resource(resources[key].data, {}):
                    return failed
            if conversation:
                if conversation.protocol == "ftp":
                    script = b"FEAT\r\nSYST\r\nQUIT\r\n"
                else:
                    script = b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\nDESCRIBE * RTSP/1.0\r\nCSeq: 2\r\n\r\n"
                expected = b"".join(
                    endpoint._rewrite_resource(resources[k].data, {})
                    for k in conversation.required_probes
                )
                if await request(script) != expected:
                    return failed
                if conversation.protocol == "rtsp":
                    return Assessment(3, "client", None)
                return Assessment(2, "client", "Pre-login commands verified")
            return Assessment(2, "scanner", None)
    except (ValueError, OSError, RuntimeError):
        return failed
    finally:
        await endpoint.stop()
