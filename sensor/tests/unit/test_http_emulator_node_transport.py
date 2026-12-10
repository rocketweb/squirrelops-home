"""The emulator's Node transport: parsing, kept-alive connections, timeouts, and events.

Expected bytes come from Express 4.22.1 and 5.2.1 on Node 24 and 26, captured
locally against the same routes on 2026-12-04; both versions answered alike
except for ``OPTIONS``, which ``test_express_app`` covers.
"""

from __future__ import annotations

import re
import socket
import threading
import time
from datetime import UTC, datetime
from typing import Any

import pytest

from clownpeanuts.services.http import node_transport
from clownpeanuts.services.http.emulator import Emulator
from clownpeanuts.services.http.express import (
    ExpressApp,
    Response,
    Route,
    StaticFile,
    send_headers,
)

BODY = b"# x\n\nAPI_KEY=sk-example-only\nJWT_SECRET=example-only"
DATE = re.compile(rb"(?m)^Date: [A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT\r$")
ENV_RESPONSE = (
    b"HTTP/1.1 200 OK\r\n"
    b"X-Powered-By: Express\r\n"
    b"Content-Type: text/plain; charset=utf-8\r\n"
    b"Content-Length: 52\r\n"
    b'ETag: W/"34-VovgjPJACyJiQdkPstEm75xdIns"\r\n'
    b"Date: <date>\r\n"
)
BAD_REQUEST = b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n"


def _app() -> ExpressApp:
    return ExpressApp(
        routes=[
            Route("/.env", "GET", 200, send_headers("text/plain", BODY), BODY),
            Route("/login", "POST", 200, send_headers("text/html", b"ok"), b"ok"),
        ]
    )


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

    def start() -> tuple[Emulator, Recorder]:
        recorder = Recorder()
        emulator = Emulator(on_request=recorder, app=_app())
        emulator.start()
        emulators.append(emulator)
        return emulator, recorder

    yield start
    for emulator in emulators:
        emulator.stop()


def _connect(emulator: Emulator) -> socket.socket:
    return socket.create_connection(("127.0.0.1", emulator.port), timeout=5)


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


def _read_all(connection: socket.socket) -> bytes:
    data = b""
    try:
        while chunk := connection.recv(65536):
            data += chunk
    except ConnectionError:
        pass
    return data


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


# -- responses and connection reuse ------------------------------------------


def test_http11_response_matches_express_and_stays_open(served: Any) -> None:
    emulator, _ = served()
    with _connect(emulator) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        response = _read_response(connection)
        assert not _closed(connection, 0.2)
    assert _masked(response) == (
        ENV_RESPONSE + b"Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n" + BODY
    )


@pytest.mark.parametrize(
    "request_head",
    [
        b"GET /.env HTTP/1.0\r\n",
        b"GET /.env HTTP/1.1\r\nHost: x\r\nConnection: close\r\n",
        b"GET /.env HTTP/1.1\r\nHost: x\r\nConnection: foo, CLOSE\r\n",
        b"GET /.env HTTP/2.0\r\nHost: x\r\n",
        b"GET /.env\r\n",
    ],
    ids=["http10", "close", "close-token", "http20", "http09"],
)
def test_close_requests_get_connection_close(served: Any, request_head: bytes) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(request_head + b"\r\n")
        data = _read_all(connection)
    assert _masked(data) == ENV_RESPONSE + b"Connection: close\r\n\r\n" + BODY
    recorder.wait_for(1)
    assert recorder.paths() == ["/.env"]


def test_http10_keep_alive_is_honoured(served: Any) -> None:
    emulator, _ = served()
    with _connect(emulator) as connection:
        connection.sendall(b"GET /.env HTTP/1.0\r\nConnection: keep-alive\r\n\r\n")
        response = _read_response(connection)
        assert not _closed(connection, 0.2)
    assert response.endswith(b"\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\n" + BODY)


def test_every_request_on_a_kept_alive_connection_is_recorded(served: Any) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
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
    with _connect(emulator) as connection:
        connection.sendall(
            b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n"
            b"GET /nope HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        )
        data = _read_all(connection)
    assert data.count(b"HTTP/1.1 200 OK\r\n") == 1
    assert data.count(b"HTTP/1.1 404 Not Found\r\n") == 1
    recorder.wait_for(2)
    assert recorder.paths() == ["/.env", "/nope"]


def test_a_client_closing_after_a_response_adds_no_event(served: Any) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        _read_response(connection)
    recorder.wait_for(1)
    time.sleep(0.3)
    assert len(recorder.calls) == 1


def test_chunked_bodies_are_decoded_for_the_event(served: Any) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(
            b"POST /login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n"
            b"Connection: close\r\n\r\n5;ext=1\r\nadmin\r\n3\r\n:pw\r\n0\r\nX-T: 1\r\n\r\n"
        )
        assert _read_all(connection).startswith(b"HTTP/1.1 200 OK\r\n")
    recorder.wait_for(1)
    assert recorder.calls[0][4] == "admin:pw"


def test_a_large_body_is_reported_once_with_its_prefix(served: Any) -> None:
    emulator, recorder = served()
    size = 100_000
    with _connect(emulator) as connection:
        connection.sendall(
            b"POST /nope HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
            % size
            + b"a" * size
        )
        assert _read_all(connection).startswith(b"HTTP/1.1 404 Not Found\r\n")
    recorder.wait_for(1)
    time.sleep(0.2)
    assert len(recorder.calls) == 1
    assert recorder.calls[0][4] == "a" * 64 * 1024


# -- Node's own answers ---------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        b"GET /.env HTTP/3.0\r\nHost: x\r\n\r\n",
        b"GET /.env HTTP/1.1 \r\nHost: x\r\n\r\n",
        b"GET\t/.env HTTP/1.1\r\nHost: x\r\n\r\n",
        b"get /.env HTTP/1.1\r\nHost: x\r\n\r\n",
        b"BREW /.env HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /a\x01b HTTP/1.1\r\nHost: x\r\n\r\n",
        "GET /café HTTP/1.1\r\nHost: x\r\n\r\n".encode(),
        b"GET /.env HTTP/1.1\r\nHost: x\r\nX-A: a\x7fb\r\n\r\n",
        b"GET /.env HTTP/1.1\r\nHost: x\r\n: v\r\n\r\n",
        b"GET /.env HTTP/1.1\r\nHost: x\r\nX-A: a\r\n b\r\n\r\n",
        b"POST /nope HTTP/1.1\r\nHost: x\r\nContent-Length: +3\r\n\r\nabc",
        b"POST /nope HTTP/1.1\r\nHost: x\r\nContent-Length: 3, 3\r\n\r\nabc",
        b"POST /nope HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
        b"POST /nope HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: identity\r\n\r\n",
        b"POST /nope HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nContent-Length: 3\r\n\r\n",

        b"GET x/.env HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET http://x#y HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET a:b HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET http:/.env HTTP/1.1\r\nHost: x\r\n\r\n",
    ],
    ids=[
        "version", "trailing-space", "tab", "lowercase-method", "unknown-method", "ctl-target",
        "utf8-target", "del-value", "empty-name", "obs-fold", "cl-plus", "cl-list", "cl-twice",
        "te-identity", "te-and-cl", "relative-target", "fragment-after-host", "opaque-target",
        "one-slash-scheme",
    ],
)
def test_requests_llhttp_rejects_get_a_bare_400(served: Any, raw: bytes) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(raw)
        assert _read_all(connection) == BAD_REQUEST
    recorder.wait_for(1)
    assert len(recorder.calls) == 1


# llhttp holds a Content-Length or chunk size in an unsigned 64-bit field and
# rejects a value that overflows it, however many leading zeros come first.
# Captured from Node 26.12.0 on 2026-12-05.
_U64_OVERFLOW = b"18446744073709551616"


@pytest.mark.parametrize(
    "raw",
    [
        b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: " + b"9" * 5000 + b"\r\n\r\nabc",
        b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: " + _U64_OVERFLOW + b"\r\n\r\nabc",
        b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: " + b"0" * 5000 + _U64_OVERFLOW
        + b"\r\n\r\nabc",
        b"POST /login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"10000000000000000\r\nabc",
    ],
    ids=["cl-past-int-digits", "cl-u64-overflow", "cl-zero-padded-overflow", "chunk-u64-overflow"],
)
def test_a_length_past_64_bits_gets_a_bare_400_and_is_recorded(served: Any, raw: bytes) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(raw)
        assert _read_all(connection) == BAD_REQUEST
    recorder.wait_for(1)
    time.sleep(0.2)
    assert [call[1:3] for call in recorder.calls] == [("POST", "/login")]


@pytest.mark.parametrize(
    "raw",
    [
        b"POST /login HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: "
        + b"0" * 5000 + b"2\r\n\r\nok",
        b"POST /login HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n"
        b"\r\n" + b"0" * 40 + b"2\r\nok\r\n0\r\n\r\n",
    ],
    ids=["content-length", "chunk-size"],
)
def test_leading_zeros_do_not_make_a_length_too_long(served: Any, raw: bytes) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(raw)
        assert _read_all(connection).startswith(b"HTTP/1.1 200 OK\r\n")
    recorder.wait_for(1)
    assert recorder.calls[0][4] == "ok"


def test_the_largest_64_bit_length_is_accepted(served: Any) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(
            b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 18446744073709551615\r\n\r\nab"
        )
        assert not _closed(connection, 0.3)


def test_a_range_too_long_for_int_is_answered_and_recorded() -> None:
    recorder = Recorder()
    app = ExpressApp(
        routes=[],
        version="4.22.1",
        static=StaticFile(".env", BODY, datetime(2026, 12, 4, tzinfo=UTC), "/srv/web"),
    )
    emulator = Emulator(on_request=recorder, app=app)
    emulator.start()
    try:
        with _connect(emulator) as connection:
            connection.sendall(
                b"GET /.env HTTP/1.1\r\nHost: x\r\nConnection: close\r\nRange: bytes=0-"
                + b"9" * 5000
                + b"\r\n\r\n"
            )
            response = _read_all(connection)
    finally:
        emulator.stop()
    assert response.startswith(b"HTTP/1.1 206 Partial Content\r\n")
    assert b"\r\nContent-Range: bytes 0-51/52\r\n" in response
    assert response.endswith(b"\r\n\r\n" + BODY)
    assert recorder.paths() == ["/.env"]


def test_an_unexpected_failure_still_records_the_request(
    served: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(_request: object) -> tuple[str, int]:
        raise RuntimeError("unexpected")

    monkeypatch.setattr(node_transport.NodeHandler, "_framing", staticmethod(broken))
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nok")
        connection.settimeout(2)
        assert _read_all(connection) == b""
    recorder.wait_for(1)
    assert [call[1:3] for call in recorder.calls] == [("POST", "/login")]


def test_a_tls_hello_is_rejected_without_waiting_for_a_line(served: Any) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(b"\x16\x03\x01\x00\xa5\x01\x00\x00\xa1\x03\x03" + b"\x00" * 40)
        connection.settimeout(1)
        assert _read_all(connection) == BAD_REQUEST
    recorder.wait_for(1)
    assert recorder.calls[0][1:3] == ("UNKNOWN", "")


@pytest.mark.parametrize(
    "raw",
    [
        b"GET /.env HTTP/1.1\r\nHost: x\r\nX-Big: " + b"a" * 17000 + b"\r\n\r\n",
        b"GET /" + b"a" * 17000 + b" HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET /.env HTTP/1.1\r\nHost: x\r\n"
        + b"".join(b"X-H%d: v\r\n" % index for index in range(1001))
        + b"\r\n",
    ],
    ids=["header", "uri", "count"],
)
def test_oversized_heads_get_431(served: Any, raw: bytes) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(raw)
        assert _read_all(connection) == (
            b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n"
        )
    recorder.wait_for(1)


def test_the_header_limit_is_nodes_byte_sum(served: Any) -> None:
    def request(size: int) -> bytes:
        return (
            b"GET /.env HTTP/1.1\r\nHost: x\r\nX-B: " + b"a" * size + b"\r\nConnection: close\r\n\r\n"
        )

    emulator, _ = served()
    for size, status in ((16355, b"200"), (16356, b"431")):
        with _connect(emulator) as connection:
            connection.sendall(request(size))
            assert _read_all(connection).startswith(b"HTTP/1.1 " + status)


# -- chunked framing -----------------------------------------------------------
#
# llhttp reads a chunk-size line byte by byte with no length limit: any number
# of leading zeros, then extensions whose names and values Node caps at 16 KiB
# per chunk (413 past it), and trailers that get a fresh 16 KiB header budget
# and 1000 fields (431 past either). Captured from Node 26.12.0 (llhttp 9.4.3)
# on 2026-12-05.

TOO_LARGE_EXTENSIONS = b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\n\r\n"
TOO_LARGE_HEAD = b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n"
CHUNKED_HEAD = (
    b"POST /login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
)


@pytest.fixture(scope="module")
def shared() -> Any:
    """One emulator for tests that only look at the bytes sent back."""
    emulator = Emulator(on_request=Recorder(), app=_app())
    emulator.start()
    yield emulator
    emulator.stop()


def _answer(emulator: Emulator, raw: bytes) -> bytes:
    with _connect(emulator) as connection:
        connection.sendall(raw)
        return _read_all(connection)


def _chunked_answer(served: Any, body: bytes) -> tuple[bytes, Recorder]:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(CHUNKED_HEAD + body)
        data = _read_all(connection)
    recorder.wait_for(1)
    return data, recorder


@pytest.mark.parametrize(
    "size_line",
    [
        b"0" * 2000 + b"2",
        b"0" * 1_000_000 + b"2",
        b"2;" + b"e" * 2000,
        b"2;" + b"e" * 16384,
        b"2;e=" + b"v" * 16383,
        b'2;e="' + b"v" * 16381 + b'"',
        b'2;e="' + b"\\v" * 8190 + b'v"',
        b"2;=" + b"v" * 16384,
        b"2" + b";ab" * 8192,
    ],
    ids=["zeros-2000", "zeros-1m", "name-2000", "name-16384", "value-16383", "quoted-16381",
         "escaped-16384", "empty-name", "many-16384"],
)
def test_a_long_chunk_size_line_is_read_like_node(served: Any, size_line: bytes) -> None:
    data, recorder = _chunked_answer(served, size_line + b"\r\nok\r\n0\r\n\r\n")
    assert data.startswith(b"HTTP/1.1 200 OK\r\n")
    assert recorder.calls[0][4] == "ok"


@pytest.mark.parametrize(
    "body",
    [
        b"2;" + b"e" * 16385 + b"\r\nok\r\n0\r\n\r\n",
        b"2;e=" + b"v" * 16384 + b"\r\nok\r\n0\r\n\r\n",
        b'2;e="' + b"v" * 16382 + b'"\r\nok\r\n0\r\n\r\n',
        b"2" + b";ab" * 8193 + b"\r\nok\r\n0\r\n\r\n",
        b"2;" + b"e" * 16385 + b"@\r\nok\r\n0\r\n\r\n",
        b'2;e="' + b"v" * 20000 + b"\r\nok\r\n0\r\n\r\n",
        b"2\r\nok\r\n0;" + b"e" * 16385 + b"\r\n\r\n",
        b"2;" + b"e" * 16385,
    ],
    ids=["name", "value", "quoted", "many", "then-bad-byte", "unterminated", "last-chunk",
         "unfinished"],
)
def test_chunk_extensions_past_16k_get_nodes_413(served: Any, body: bytes) -> None:
    data, recorder = _chunked_answer(served, body)
    assert data == TOO_LARGE_EXTENSIONS
    time.sleep(0.2)
    assert [call[1:3] for call in recorder.calls] == [("POST", "/login")]


def test_the_extension_budget_is_per_chunk(served: Any) -> None:
    body = b"1;" + b"e" * 10000 + b"\r\no\r\n1;" + b"e" * 10000 + b"\r\nk\r\n0\r\n\r\n"
    data, recorder = _chunked_answer(served, body)
    assert data.startswith(b"HTTP/1.1 200 OK\r\n")
    assert recorder.calls[0][4] == "ok"


def test_a_byte_past_the_extension_limit_only_counts_if_valid(served: Any) -> None:
    data, _ = _chunked_answer(served, b"2;" + b"e" * 16384 + b"@\r\nok\r\n0\r\n\r\n")
    assert data == BAD_REQUEST


@pytest.mark.parametrize(
    ("size_line", "accepted"),
    [
        (b"2", True),
        (b"02", True),
        (b"02;x", True),
        (b"2;x=", True),
        (b"2;x=y", True),
        (b"2;x=y;z", True),
        (b"2;x;y", True),
        (b"2;;x", True),
        (b"2;=y", True),
        (b"2;=", True),
        (b"2;=;x", True),
        (b"2;x=;y", True),
        (b'2;x="a b"', True),
        (b'2;x="a\\"b"', True),
        (b'2;x=""', True),
        (b'2;x="a";y', True),
        (b'2;x="a\tb"', True),
        (b'2;x="a\x80b"', True),
        (b'2;x="\xff"', True),
        (b'2;x="a\\\x80"', True),
        (b'2;x="a\\\t"', True),
        (b'2;x="a\\ b"', True),
        (b'2;x="a\\\\"', True),
        (b'2;x=ab"cd"', True),
        (b"2;!#$%&'*+-.^_`|~09azAZ", True),
        (b"2;x=!#$%&'*+-.^_`|~", True),
        (b"2 ", False),
        (b"2\t", False),
        (b"2 ;x", False),
        (b"2\t;x", False),
        (b"2;", False),
        (b"2;;", False),
        (b"2;x;", False),
        (b"2;x=y;", False),
        (b"2;x=;", False),
        (b'2;x="a";', False),
        (b"2; x", False),
        (b"2;\tx", False),
        (b"2;x ", False),
        (b"2;x\t", False),
        (b"2;x = y", False),
        (b"2;x= y", False),
        (b"2;x =y", False),
        (b"2;x=y ", False),
        (b"2;x=y\t", False),
        (b"2;x=\t", False),
        (b'2;x="a"b', False),
        (b'2;x="a" ', False),
        (b'2;x="a"\t', False),
        (b'2;x="a"="b"', False),
        (b'2;x="a""b"', False),
        (b'2;x=ab"cd"ef', False),
        (b'2;x=a"b', False),
        (b'2;x="a\x7fb"', False),
        (b'2;x="a\x00b"', False),
        (b'2;x="a\x1fb"', False),
        (b'2;x="a\\\x7f"', False),
        (b'2;x="a\\\x1f"', False),
        (b'2;x="a\\"', False),
        (b'2;x="', False),
        (b"2;x=a\x80", False),
        (b"2;x\x80", False),
        (b"2;\x80", False),
        (b"2;x@", False),
        (b"2;x=@", False),
        (b"2;x=y=z", False),
        (b"2;x/y", False),
        (b"2;x=y/z", False),
        (b'2;"x"', False),
        (b"0x2", False),
        (b"+2", False),
        (b"-2", False),
        (b" 2", False),
        (b"", False),
        (b"g", False),
        (b"2\x00", False),
    ],
)
def test_chunk_size_lines_follow_llhttps_grammar(
    shared: Emulator, size_line: bytes, accepted: bool
) -> None:
    data = _answer(shared, CHUNKED_HEAD + size_line + b"\r\nok\r\n0\r\n\r\n")
    if accepted:
        assert data.startswith(b"HTTP/1.1 200 OK\r\n")
    else:
        assert data == BAD_REQUEST


@pytest.mark.parametrize(
    "body",
    [
        b"2\nok\r\n0\r\n\r\n",
        b"2\rok\r\n0\r\n\r\n",
        b"2;x\nok\r\n0\r\n\r\n",
        b"2;x=y\nok\r\n0\r\n\r\n",
        b"2;x=y\r\r\nok\r\n0\r\n\r\n",
        b"2\r\nok\n0\r\n\r\n",
        b"2\r\noko\r\n0\r\n\r\n",
    ],
    ids=["lf-after-size", "cr-after-size", "lf-after-name", "lf-after-value", "cr-cr",
         "lf-after-data", "data-too-long"],
)
def test_chunk_line_ends_need_crlf(shared: Emulator, body: bytes) -> None:
    assert _answer(shared, CHUNKED_HEAD + body) == BAD_REQUEST


@pytest.mark.parametrize(
    ("partial", "answer"),
    [
        (b"2 ", BAD_REQUEST),
        (b"10000000000000000", BAD_REQUEST),
        (b"2;x@", BAD_REQUEST),
        (b"2\r\nokX", BAD_REQUEST),
        (b"2;" + b"e" * 16385, TOO_LARGE_EXTENSIONS),
    ],
    ids=["space", "overflow", "bad-name-byte", "after-data", "extensions"],
)
def test_node_answers_a_bad_chunk_line_without_waiting_for_its_end(
    shared: Emulator, partial: bytes, answer: bytes
) -> None:
    with _connect(shared) as connection:
        connection.sendall(CHUNKED_HEAD + partial)
        connection.settimeout(2)
        assert _read_all(connection) == answer


def test_an_endless_run_of_zeros_waits_for_more(served: Any) -> None:
    emulator, _ = served()
    with _connect(emulator) as connection:
        connection.sendall(CHUNKED_HEAD + b"0" * 1_000_000)
        assert not _closed(connection, 0.5)


@pytest.mark.parametrize(
    ("trailers", "answer"),
    [
        (b"X-T: " + b"t" * 16380 + b"\r\n", b"200"),
        (b"X-T: " + b"t" * 16381 + b"\r\n", TOO_LARGE_HEAD),
        (b"X-T: " + b"t" * 8189 + b"\r\nX-U: " + b"u" * 8188 + b"\r\n", b"200"),
        (b"X-T: " + b"t" * 8189 + b"\r\nX-U: " + b"u" * 8189 + b"\r\n", TOO_LARGE_HEAD),
        (b"X-T: " + b"t" * 16379 + b" \r\n", b"200"),
        (b"X-T: " + b"t" * 16380 + b" \r\n", TOO_LARGE_HEAD),
        (b"X-T:" + b" " * 30000 + b"v\r\n", b"200"),
        (b"X-T: v" + b" " * 30000 + b"\r\n", TOO_LARGE_HEAD),
        (b"X" * 16383 + b":\r\n", b"200"),
        (b"X" * 16384 + b":\r\n", TOO_LARGE_HEAD),
        (b"X-T: " + b"t" * 16381 + b"\x01\r\n", TOO_LARGE_HEAD),
        (b"X-T: " + b"t" * 16380 + b"\x01\r\n", BAD_REQUEST),
        (b"".join(b"X-T%d: v\r\n" % index for index in range(1000)), b"200"),
        (b"".join(b"X-T%d: v\r\n" % index for index in range(1001)), TOO_LARGE_HEAD),
        (b"X-T:\r\n", b"200"),
        (b"X-T:   \r\n", b"200"),
        (b"X-T: a\tb\r\n", b"200"),
        (b"X-T: \x80\xff\r\n", b"200"),
        (b"X-T: a\x7fb\r\n", BAD_REQUEST),
        (b"X T: v\r\n", BAD_REQUEST),
        (b": v\r\n", BAD_REQUEST),
        (b"X\x80: v\r\n", BAD_REQUEST),
        (b"X-T: v\r\n u\r\n", BAD_REQUEST),
        (b"X-T: v\n", BAD_REQUEST),
        (b"X-T: v\rx\r\n", BAD_REQUEST),
        (b"X-T:\n", BAD_REQUEST),
    ],
    ids=["value-16380", "value-16381", "two-16383", "two-16384", "trailing-ows-in",
         "trailing-ows-over", "leading-ows-free", "long-trailing-ows", "name-16383",
         "name-16384", "over-then-bad-byte", "under-then-bad-byte", "fields-1000",
         "fields-1001", "empty", "ows-only", "tab", "obs-text", "del", "space-in-name",
         "empty-name", "name-obs-text", "obs-fold", "lf-only", "cr-then-x", "empty-lf"],
)
def test_trailers_get_their_own_header_budget(
    shared: Emulator, trailers: bytes, answer: bytes
) -> None:
    head = (
        b"POST /login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
        b"X-A: " + b"a" * 16000 + b"\r\n\r\n"
    )
    data = _answer(shared, head + b"2\r\nok\r\n0\r\n" + trailers + b"\r\n")
    if answer == b"200":
        assert data.startswith(b"HTTP/1.1 200 OK\r\n")
    else:
        assert data == answer


@pytest.mark.parametrize(
    "end", [b"\n", b"\rx"], ids=["bare-lf", "cr-then-x"]
)
def test_the_trailer_section_ends_with_crlf(shared: Emulator, end: bytes) -> None:
    assert _answer(shared, CHUNKED_HEAD + b"2\r\nok\r\n0\r\n" + end) == BAD_REQUEST


@pytest.mark.parametrize("extra", [b"", b"Connection: keep-alive\r\n"])
def test_http11_without_host_gets_nodes_400(served: Any, extra: bytes) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\n" + extra + b"\r\n")
        assert _masked(_read_all(connection)) == (
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nDate: <date>\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
    recorder.wait_for(1)


def test_an_empty_host_is_enough(served: Any) -> None:
    emulator, _ = served()
    with _connect(emulator) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n")
        assert _read_all(connection).startswith(b"HTTP/1.1 200 OK\r\n")


def test_an_unknown_expectation_gets_417_and_the_connection_stays(served: Any) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(
            b"POST /nope HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nExpect: whatever\r\n\r\nabc"
        )
        connection.settimeout(1)
        data = connection.recv(65536)
        assert _masked(data) == (
            b"HTTP/1.1 417 Expectation Failed\r\nDate: <date>\r\n"
            b"Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        assert _read_all(connection).startswith(b"HTTP/1.1 200 OK\r\n")
    recorder.wait_for(2)
    assert recorder.paths() == ["/nope", "/.env"]


def test_100_continue_is_sent_before_the_answer(served: Any) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(
            b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n"
            b"Expect: 100-continue\r\nConnection: close\r\n\r\n"
        )
        assert connection.recv(65536) == b"HTTP/1.1 100 Continue\r\n\r\n"
        connection.sendall(b"pw")
        assert _read_all(connection).startswith(b"HTTP/1.1 200 OK\r\n")
    recorder.wait_for(1)
    assert recorder.calls[0][4] == "pw"


def test_connect_is_dropped_without_an_answer(served: Any) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(b"CONNECT x:443 HTTP/1.1\r\nHost: x:443\r\n\r\n")
        assert _read_all(connection) == b""
    recorder.wait_for(1)
    assert recorder.calls[0][1] == "CONNECT"


# -- timeouts ---------------------------------------------------------------


@pytest.fixture
def fast_timeouts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("clownpeanuts.services.http.emulator.REQUEST_TIMEOUT_SECONDS", 0.1)
    monkeypatch.setattr(node_transport, "NODE_KEEP_ALIVE_IDLE_SECONDS", 0.4)
    monkeypatch.setattr(node_transport, "NODE_HEADERS_TIMEOUT_SECONDS", 0.6)
    monkeypatch.setattr(node_transport, "NODE_REQUEST_TIMEOUT_SECONDS", 0.9)
    monkeypatch.setattr(node_transport, "NODE_CHECK_INTERVAL_SECONDS", 0.5)


def test_a_silent_connection_is_reported_early_then_gets_408(
    served: Any, fast_timeouts: None
) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        recorder.wait_for(1, timeout=0.5)
        assert recorder.calls[0][1:3] == ("UNKNOWN", "")
        started = time.monotonic()
        connection.settimeout(3)
        assert _read_all(connection) == b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n"
        assert time.monotonic() - started >= 0.2
    time.sleep(0.1)
    assert len(recorder.calls) == 1


def test_partial_headers_are_reported_with_what_arrived(served: Any, fast_timeouts: None) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\nX-A: ")
        connection.settimeout(3)
        assert _read_all(connection).startswith(b"HTTP/1.1 408 Request Timeout\r\n")
    recorder.wait_for(1)
    assert len(recorder.calls) == 1


def test_a_stalled_body_is_reported_with_its_prefix_then_gets_408(
    served: Any, fast_timeouts: None
) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(
            b"POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 1024\r\n\r\nadmin:planted-secret"
        )
        recorder.wait_for(1, timeout=0.5)
        assert recorder.calls[0][4] == "admin:planted-secret"
        connection.settimeout(3)
        assert _read_all(connection).startswith(b"HTTP/1.1 408 Request Timeout\r\n")
    assert len(recorder.calls) == 1


def test_an_idle_kept_alive_connection_closes_without_an_event(
    served: Any, fast_timeouts: None
) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        _read_response(connection)
        started = time.monotonic()
        assert _closed(connection, 3)
        assert time.monotonic() - started >= 0.3
    time.sleep(0.2)
    assert recorder.paths() == ["/.env"]


def test_a_partial_later_request_closes_silently_and_is_recorded(
    served: Any, fast_timeouts: None
) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        _read_response(connection)
        connection.sendall(b"GET /api/keys HTTP/1.1\r\nHost: x\r\nX-A: ")
        connection.settimeout(3)
        assert _read_all(connection) == b""
    recorder.wait_for(2)
    assert recorder.paths() == ["/.env", "/api/keys"]


def test_408s_land_on_nodes_check_grid() -> None:
    handler = object.__new__(node_transport.NodeHandler)
    handler._listening_since = 100.0
    assert handler._checked_after(100.0 + 1 + 60) == 190.0
    assert handler._checked_after(100.0 + 30 + 60) == 190.0
    assert handler._checked_after(100.0 + 31 + 60) == 220.0
    assert handler._checked_after(100.0 + 2.4 + 300) == 430.0


def test_stopping_closes_open_connections_without_events(served: Any) -> None:
    emulator, recorder = served()
    with _connect(emulator) as connection:
        connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
        _read_response(connection)
        emulator.stop()
        assert _closed(connection, 2)
    time.sleep(0.1)
    assert recorder.paths() == ["/.env"]


def test_the_default_transport_is_unchanged() -> None:
    route = {
        "path": "/.env",
        "method": "GET",
        "status": 200,
        "headers": dict(send_headers("text/plain", BODY)),
        "body": BODY.decode(),
    }
    emulator = Emulator(routes=[route])
    emulator.start()
    try:
        with _connect(emulator) as connection:
            connection.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\nIf-None-Match: *\r\n\r\n")
            data = _read_all(connection)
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


# -- framing a body written without a length -----------------------------------
#
# Node's ServerResponse, as captured behind Next.js on Node 26 (2026-12-04).

STREAMED = Response(500, [("X-Powered-By", "Next.js")], stream=(b"<html>", b"", b"</html>"))


def test_a_streamed_body_goes_out_chunked_one_chunk_per_write() -> None:
    data, keep_alive = node_transport.frame_response(
        STREAMED, version=(1, 1), te=None, keep_alive=True, date="D"
    )
    assert keep_alive
    assert data == (
        b"HTTP/1.1 500 Internal Server Error\r\nX-Powered-By: Next.js\r\nDate: D\r\n"
        b"Connection: keep-alive\r\nKeep-Alive: timeout=5\r\nTransfer-Encoding: chunked\r\n\r\n"
        b"6\r\n<html>\r\n7\r\n</html>\r\n0\r\n\r\n"
    )


def test_an_http10_client_gets_the_bytes_and_a_close() -> None:
    data, keep_alive = node_transport.frame_response(
        STREAMED, version=(1, 0), te=None, keep_alive=True, date="D"
    )
    assert not keep_alive
    assert data == (
        b"HTTP/1.1 500 Internal Server Error\r\nX-Powered-By: Next.js\r\nDate: D\r\n"
        b"Connection: close\r\n\r\n<html></html>"
    )


def test_an_http10_client_asking_for_chunks_gets_them() -> None:
    data, keep_alive = node_transport.frame_response(
        STREAMED, version=(1, 0), te="trailers, chunked", keep_alive=True, date="D"
    )
    assert keep_alive and b"Transfer-Encoding: chunked\r\n" in data


def test_an_empty_stream_is_a_lone_last_chunk() -> None:
    data, _ = node_transport.frame_response(
        Response(404, [], stream=()), version=(1, 1), te=None, keep_alive=False, date="D"
    )
    assert data.endswith(b"Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")


def test_a_head_answer_without_a_length_has_no_framing() -> None:
    data, keep_alive = node_transport.frame_response(
        Response(500, [("X-Powered-By", "Next.js")]), version=(1, 1), te=None, keep_alive=True,
        date="D",
    )
    assert keep_alive
    assert data.endswith(b"Keep-Alive: timeout=5\r\n\r\n")
    assert b"Transfer-Encoding" not in data


@pytest.mark.parametrize(
    ("status", "line"),
    [
        (413, b"HTTP/1.1 413 Payload Too Large"),
        (414, b"HTTP/1.1 414 URI Too Long"),
        (416, b"HTTP/1.1 416 Range Not Satisfiable"),
        (418, b"HTTP/1.1 418 I'm a Teapot"),
        (422, b"HTTP/1.1 422 Unprocessable Entity"),
        (599, b"HTTP/1.1 599 unknown"),
    ],
)
def test_reason_phrases_are_nodes(status: int, line: bytes) -> None:
    data, _ = node_transport.frame_response(
        Response(status, []), version=(1, 1), te=None, keep_alive=False, date="D"
    )
    assert data.startswith(line + b"\r\n")
