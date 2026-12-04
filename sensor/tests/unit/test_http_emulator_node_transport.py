"""The emulator's Node transport: kept-alive connections, header order, and 304s.

Expected bytes come from Express 4.22.1 and 5.2.1 on Node 24 and 26, captured
locally against the same bodies on 2026-12-04; both versions answered alike.
"""

from __future__ import annotations

import re
import socket
import threading
import time
from typing import Any

import pytest

from clownpeanuts.services.http.emulator import Emulator
from squirrelops_home_sensor.decoys.types.dev_server import express_etag

BODY = "# x\n\nAPI_KEY=sk-example-only\nJWT_SECRET=example-only"
ETAG = 'W/"34-VovgjPJACyJiQdkPstEm75xdIns"'
ROUTE = {
    "path": "/.env",
    "method": "GET",
    "status": 200,
    "headers": {
        "X-Powered-By": "Express",
        "Content-Type": "text/plain; charset=utf-8",
        "Content-Length": "52",
        "ETag": ETAG,
    },
    "body": BODY,
}
DATE = re.compile(rb"(?m)^Date: [A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT\r$")


class Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self._changed = threading.Condition()

    def __call__(self, *args: object) -> None:
        with self._changed:
            self.calls.append(args)
            self._changed.notify_all()

    def wait_for(self, count: int, timeout: float = 2) -> None:
        with self._changed:
            assert self._changed.wait_for(lambda: len(self.calls) >= count, timeout), self.calls

    def paths(self) -> list[str]:
        return [call[2] for call in self.calls]


@pytest.fixture
def served() -> Any:
    emulators: list[Emulator] = []

    def start(routes: list[dict] | None = None, **kwargs: Any) -> tuple[Emulator, Recorder]:
        recorder = Recorder()
        emulator = Emulator(
            routes=routes or [ROUTE], on_request=recorder, node_transport=True, **kwargs
        )
        emulator.start()
        emulators.append(emulator)
        return emulator, recorder

    yield start
    for emulator in emulators:
        emulator.stop()


def _read_response(connection: socket.socket, *, head: bool = False) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(65536)
        assert chunk, data
        data += chunk
    header, _, rest = data.partition(b"\r\n\r\n")
    match = re.search(rb"(?mi)^Content-Length: (\d+)\r?$", header)
    length = 0 if head or match is None else int(match.group(1))
    while len(rest) < length:
        chunk = connection.recv(65536)
        assert chunk
        rest += chunk
    return header + b"\r\n\r\n" + rest


def _closed(connection: socket.socket, within: float) -> bool:
    connection.settimeout(within)
    try:
        return connection.recv(1) == b""
    except TimeoutError:
        return False
    except ConnectionError:
        return True


def _masked(response: bytes) -> bytes:
    return DATE.sub(b"Date: <date>\r", response)


def test_express_etag_matches_express() -> None:
    assert express_etag(BODY.encode()) == ETAG
    assert express_etag(
        b'{"status":"ok","uptime":5,"version":"1.2.3","environment":"development"}'
    ) == 'W/"48-wdw6E3UeZFW9qnp4NfkkevL0cJQ"'
    assert express_etag(b"") == 'W/"0-2jmj7l5rSw0yVb/vlWAYkK/YBwk"'


def test_http11_response_matches_express_and_stays_open(served: Any) -> None:
    emulator, _ = served()
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        response = _read_response(connection)
        assert not _closed(connection, 0.2)
    assert _masked(response) == (
        b"HTTP/1.1 200 OK\r\n"
        b"X-Powered-By: Express\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Length: 52\r\n"
        b'ETag: W/"34-VovgjPJACyJiQdkPstEm75xdIns"\r\n'
        b"Date: <date>\r\n"
        b"Connection: keep-alive\r\n"
        b"Keep-Alive: timeout=5\r\n\r\n" + BODY.encode()
    )


@pytest.mark.parametrize(
    "request_head",
    [b"GET /.env HTTP/1.0\r\n", b"GET /.env HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"],
    ids=["http10", "close"],
)
def test_close_requests_get_connection_close(served: Any, request_head: bytes) -> None:
    emulator, recorder = served()
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(request_head + b"\r\n")
        response = _read_response(connection)
        assert _closed(connection, 2)
    assert response.startswith(b"HTTP/1.1 200 OK\r\n")
    assert _masked(response).endswith(b"Date: <date>\r\nConnection: close\r\n\r\n" + BODY.encode())
    recorder.wait_for(1)
    assert recorder.paths() == ["/.env"]


def test_http10_keep_alive_is_honoured(served: Any) -> None:
    emulator, _ = served()
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(b"GET /.env HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
        response = _read_response(connection)
        assert not _closed(connection, 0.2)
    assert b"\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n" in response


def test_every_request_on_a_kept_alive_connection_is_recorded(served: Any) -> None:
    routes = [ROUTE, {"path": "/login", "method": "POST", "status": 200, "body": "ok"}]
    emulator, recorder = served(routes)
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        _read_response(connection)
        connection.sendall(
            b"POST /login HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer planted-secret\r\n"
            b"Content-Length: 20\r\n\r\nadmin:planted-secret"
        )
        _read_response(connection)
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        _read_response(connection)
        assert _closed(connection, 2)
    recorder.wait_for(3)
    time.sleep(0.2)
    assert recorder.paths() == ["/.env", "/login", "/.env"]
    login = recorder.calls[1]
    assert login[1] == "POST"
    assert login[3]["Authorization"] == "Bearer planted-secret"
    assert login[4] == "admin:planted-secret"
    assert recorder.calls[2][4] is None


def test_pipelined_requests_are_each_answered_and_recorded(served: Any) -> None:
    emulator, recorder = served()
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(
            b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n"
            b"GET /.env HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        )
        data = b""
        while chunk := connection.recv(65536):
            data += chunk
    assert data.count(b"HTTP/1.1 200 OK\r\n") == 2
    recorder.wait_for(2)
    assert recorder.paths() == ["/.env", "/.env"]


def test_a_client_closing_after_a_response_adds_no_event(served: Any) -> None:
    emulator, recorder = served()
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        _read_response(connection)
    recorder.wait_for(1)
    time.sleep(0.3)
    assert len(recorder.calls) == 1


def test_an_idle_kept_alive_connection_closes_without_an_event(
    served: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "clownpeanuts.services.http.emulator.NODE_KEEP_ALIVE_IDLE_SECONDS", 0.3
    )
    emulator, recorder = served()
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        _read_response(connection)
        started = time.monotonic()
        assert _closed(connection, 3)
        assert time.monotonic() - started >= 0.2
    time.sleep(0.2)
    assert recorder.paths() == ["/.env"]


def test_a_stalled_later_request_is_recorded_with_what_arrived(
    served: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "clownpeanuts.services.http.emulator.NODE_KEEP_ALIVE_IDLE_SECONDS", 0.3
    )
    routes = [ROUTE, {"path": "/login", "method": "POST", "status": 200, "body": "ok"}]
    emulator, recorder = served(routes)
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        _read_response(connection)
        connection.sendall(
            b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 1024\r\n\r\nadmin:planted-secret"
        )
        recorder.wait_for(2, timeout=3)
    assert recorder.paths() == ["/.env", "/login"]
    assert recorder.calls[1][4] == "admin:planted-secret"


def test_the_first_request_keeps_its_deadline(
    served: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("clownpeanuts.services.http.emulator.REQUEST_TIMEOUT_SECONDS", 0.1)
    emulator, recorder = served()
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        recorder.wait_for(1)
        assert _closed(connection, 2)
    assert recorder.calls[0][1:3] == ("UNKNOWN", "")


@pytest.mark.parametrize(
    "if_none_match",
    [ETAG, "*", ETAG.removeprefix("W/"), f'"zz", {ETAG}'],
    ids=["exact", "star", "strong-form", "list"],
)
def test_matching_if_none_match_gets_expresss_304(served: Any, if_none_match: str) -> None:
    emulator, recorder = served()
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(
            b"GET /.env HTTP/1.1\r\nHost: x\r\nIf-None-Match: "
            + if_none_match.encode()
            + b"\r\nConnection: close\r\n\r\n"
        )
        data = b""
        while chunk := connection.recv(65536):
            data += chunk
    assert _masked(data) == (
        b"HTTP/1.1 304 Not Modified\r\n"
        b"X-Powered-By: Express\r\n"
        b'ETag: W/"34-VovgjPJACyJiQdkPstEm75xdIns"\r\n'
        b"Date: <date>\r\n"
        b"Connection: close\r\n\r\n"
    )
    recorder.wait_for(1)
    assert recorder.paths() == ["/.env"]


@pytest.mark.parametrize(
    ("method", "extra"),
    [
        (b"GET", b'If-None-Match: W/"1-x"\r\n'),
        (b"GET", b"If-None-Match: " + ETAG.encode() + b"\r\nCache-Control: no-cache\r\n"),
        (b"POST", b"If-None-Match: " + ETAG.encode() + b"\r\nContent-Length: 0\r\n"),
    ],
    ids=["other-etag", "no-cache", "post"],
)
def test_other_conditional_requests_get_the_body(
    served: Any, method: bytes, extra: bytes
) -> None:
    emulator, _ = served()
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(method + b" /.env HTTP/1.1\r\nHost: x\r\n" + extra + b"Connection: close\r\n\r\n")
        response = _read_response(connection)
    assert response.startswith(b"HTTP/1.1 200 OK\r\n")
    assert response.endswith(BODY.encode())


def test_a_route_without_an_etag_never_answers_304(served: Any) -> None:
    route = {"path": "/", "method": "GET", "status": 200, "body": "ok"}
    emulator, _ = served([route])
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nIf-None-Match: *\r\nConnection: close\r\n\r\n")
        response = _read_response(connection)
    assert response.startswith(b"HTTP/1.1 200 OK\r\n")


def test_head_sends_the_headers_without_the_body(served: Any) -> None:
    emulator, _ = served()
    with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
        connection.sendall(b"HEAD /.env HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        data = b""
        while chunk := connection.recv(65536):
            data += chunk
    assert data.endswith(b"Connection: close\r\n\r\n")
    assert b"Content-Length: 52\r\n" in data


def test_the_default_transport_is_unchanged() -> None:
    emulator = Emulator(routes=[ROUTE])
    emulator.start()
    try:
        with socket.create_connection(("127.0.0.1", emulator.port), timeout=5) as connection:
            connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\nIf-None-Match: *\r\n\r\n")
            data = b""
            while chunk := connection.recv(65536):
                data += chunk
    finally:
        emulator.stop()
    head = _masked(data).partition(b"\r\n\r\n")[0]
    assert head == (
        b"HTTP/1.0 200 OK\r\n"
        b"Date: <date>\r\n"
        b"X-Powered-By: Express\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"Content-Length: 52\r\n"
        b'ETag: W/"34-VovgjPJACyJiQdkPstEm75xdIns"'
    )
