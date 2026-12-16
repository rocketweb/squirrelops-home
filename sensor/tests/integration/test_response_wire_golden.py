"""Pin the bytes of approved synthetic conversations. No source device is contacted."""

import asyncio
import random

import pytest

from squirrelops_home_sensor.scouts.captures import ROOT
from squirrelops_home_sensor.scouts.fidelity import _round_trip
from squirrelops_home_sensor.scouts.replay import Resource
from tests.integration.test_mimic_wire_golden import _check
from tests.integration.test_response_exchange import FTP, RTSP, make_endpoint
from tests.integration.test_response_protocols import CONNECT4, CONNECT5

PAGE = b'HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\nETag: "v1"\r\n\r\npage'
REQUEST = b"GET / HTTP/1.1\r\nHost: fixture\r\n\r\n"


@pytest.mark.parametrize(
    ("name", "samples", "message"),
    [
        ("ftp", FTP, b"FEAT\r\nSYST\r\nQUIT\r\n"),
        (
            "rtsp",
            RTSP,
            b"OPTIONS * RTSP/1.0\r\nCSeq: 11\r\n\r\nDESCRIBE * RTSP/1.0\r\nCSeq: 12\r\n\r\n",
        ),
        ("mqtt4", {}, CONNECT4),
        ("mqtt5", {}, CONNECT5),
    ],
)
async def test_approved_protocol_transcript(name, samples, message):
    events = []
    endpoint = make_endpoint(events)
    endpoint.mqtt = name.startswith("mqtt")
    endpoint.resources = {k: Resource.restore(k, v, "[]") for k, v in samples.items()}
    assert all(endpoint.resources.values())
    await endpoint.start()
    try:
        async with asyncio.timeout(3):
            result = await _round_trip(endpoint.bind_port, message)
        assert result and len(events) == 1
        _check(f"conversation_{name}.bin", result)
    finally:
        await endpoint.stop()


@pytest.mark.parametrize("mode", ["implicit", "explicit"])
async def test_page_conversation(mode):
    events = []
    endpoint = make_endpoint(events)
    endpoint.routes = {"/": {"path": "/"}}
    endpoint.resources = {ROOT: Resource(PAGE, (), persistence=mode)}
    await endpoint.start()
    try:
        message = (
            REQUEST
            + REQUEST.replace(b"GET ", b"HEAD ")
            + REQUEST[:-2]
            + b"If-None-Match: *\r\nConnection: close\r\n\r\n"
        )
        async with asyncio.timeout(3):
            result = await _round_trip(endpoint.bind_port, message)
        assert result.count(b"HTTP/1.1 ") == 3 and len(events) == 1
        _check(f"conversation_{mode}.http", result)
    finally:
        await endpoint.stop()


async def test_generated_http_followups_are_bounded_and_count_once():
    events = []
    endpoint = make_endpoint(events)
    endpoint.routes = {"/": {"path": "/"}}
    endpoint.resources = {ROOT: Resource(PAGE, (), persistence="explicit")}
    rng = random.Random(25)
    await endpoint.start()
    try:
        async with asyncio.timeout(15):
            assert await _round_trip(endpoint.bind_port, REQUEST + b"\r\n") == PAGE
            assert await _round_trip(endpoint.bind_port, REQUEST + b"\r\n" + REQUEST) == PAGE * 2
            assert len(events) == 2
            for i in range(128):
                raw = rng.randbytes(rng.randrange(256))
                followup = (
                    b"GET /?q="
                    + raw.hex().encode()
                    + b" HTTP/1.1\r\nHost: fixture\r\n"
                    + raw
                    + b"\r\n\r\n"
                )
                result = await _round_trip(endpoint.bind_port, REQUEST + followup)
                assert result.startswith(PAGE)
                assert len(result) <= len(PAGE) * 2
                assert len(events) == i + 3
                assert events[-1].request_path == "/"
                assert not events[-1].credential_used
    finally:
        await endpoint.stop()
