"""What the emulator's Express app answers, checked against captured Express bytes.

Expected values come from Express 4.22.1 and 5.2.1 on Node 24 and 26, captured
locally on 2026-12-04 against an app with the same routes.
"""

from __future__ import annotations

import pytest

from clownpeanuts.services.http.express import (
    ExpressApp,
    Route,
    encode_url,
    express_etag,
    pathname,
    send_headers,
)

BODY = b"# x\n\nAPI_KEY=sk-example-only\nJWT_SECRET=example-only"
ETAG = 'W/"34-VovgjPJACyJiQdkPstEm75xdIns"'
HEALTH = b'{"status":"ok","uptime":5,"version":"1.2.3","environment":"development"}'


def _app(version: str = "4.21.2") -> ExpressApp:
    return ExpressApp(
        routes=[
            Route("/.env", "GET", 200, send_headers("text/plain", BODY), BODY),
            Route("/api/health", "GET", 200, send_headers("application/json", HEALTH), HEALTH),
        ],
        version=version,
    )


def _not_found_message(response_body: bytes) -> str:
    return response_body.decode().split("<pre>", 1)[1].split("</pre>", 1)[0]


def test_express_etag_matches_express() -> None:
    assert express_etag(BODY) == ETAG
    assert express_etag(HEALTH) == 'W/"48-wdw6E3UeZFW9qnp4NfkkevL0cJQ"'
    assert express_etag(b"") == 'W/"0-2jmj7l5rSw0yVb/vlWAYkK/YBwk"'
    assert express_etag(b"GET,HEAD") == 'W/"8-ZRAf8oNBS3Bjb/SU2GYZCmbtmXg"'


def test_send_headers_follow_express_order() -> None:
    assert send_headers("text/plain", BODY) == [
        ("X-Powered-By", "Express"),
        ("Content-Type", "text/plain; charset=utf-8"),
        ("Content-Length", "52"),
        ("ETag", ETAG),
    ]


@pytest.mark.parametrize(
    ("target", "path"),
    [
        ("/.env?x=1", "/.env"),
        ("/.env#x", "/.env"),
        ("http://x/nope?q", "/nope"),
        ("http://x", "/"),
        ("*", "*"),
        ("//double", "//double"),
    ],
)
def test_pathname_matches_parseurl(target: str, path: str) -> None:
    assert pathname(target) == path


@pytest.mark.parametrize(
    "target",
    ["/.env", "/.ENV", "/.env/", "/.env?x=1", "/.env#x", "http://x/.env", "/.Env/"],
)
def test_routing_is_case_insensitive_with_one_optional_slash(target: str) -> None:
    response = _app().respond("GET", target, {})
    assert (response.status, response.body) == (200, BODY)


@pytest.mark.parametrize("target", ["/.env//", "/%2Eenv", "/.env.bak", "/x/.env"])
def test_near_misses_are_not_found(target: str) -> None:
    assert _app().respond("GET", target, {}).status == 404


@pytest.mark.parametrize(
    ("method", "target", "message"),
    [
        ("GET", "/nope?x=1&y=<b>%20z", "Cannot GET /nope"),
        ("GET", "/a%20b/<script>\"'&", "Cannot GET /a%20b/%3Cscript%3E%22&#39;&amp;"),
        ("GET", "/%2e%2Eenv/%zz", "Cannot GET /%2e%2Eenv/%25zz"),
        ("GET", "/a\"b{c}`d|e\\f^", "Cannot GET /a%22b%7Bc%7D%60d|e\\f^"),
        ("GET", "/a%2", "Cannot GET /a%2"),
        ("GET", "//double", "Cannot GET //double"),
        ("GET", "*", "Cannot GET *"),
        ("OPTIONS", "*", "Cannot OPTIONS *"),
        ("POST", "/.env", "Cannot POST /.env"),
        ("PROPFIND", "/.env", "Cannot PROPFIND /.env"),
        ("OPTIONS", "/nope", "Cannot OPTIONS /nope"),
    ],
)
def test_not_found_page_matches_finalhandler(method: str, target: str, message: str) -> None:
    response = _app().respond(method, target, {})
    assert response.status == 404
    assert _not_found_message(response.body) == message
    assert response.headers == [
        ("X-Powered-By", "Express"),
        ("Content-Security-Policy", "default-src 'none'"),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Type", "text/html; charset=utf-8"),
        ("Content-Length", str(len(response.body))),
    ]


@pytest.mark.parametrize(
    ("target", "message"),
    [
        ("http://[::1/x", "Cannot GET resource"),
        ("http://x:99999/a", "Cannot GET /a"),
        ("http://x?y", "Cannot GET /"),
        ("//x/.env", "Cannot GET //x/.env"),
    ],
)
def test_absolute_targets_404_as_express_does(target: str, message: str) -> None:
    response = _app().respond("GET", target, {})
    assert response.status == 404
    assert _not_found_message(response.body) == message


@pytest.mark.parametrize("target", ["HTTP://X/.env", "https://x/.env?q#f", "ftp://x/.env"])
def test_absolute_targets_route_by_their_path(target: str) -> None:
    assert _app().respond("GET", target, {}).status == 200


def test_not_found_page_is_finalhandlers_document() -> None:
    assert _app().respond("GET", "/nope", {}).body == (
        b'<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        b"<title>Error</title>\n</head>\n<body>\n<pre>Cannot GET /nope</pre>\n</body>\n</html>\n"
    )


def test_head_not_found_keeps_the_length_and_drops_the_body() -> None:
    response = _app().respond("HEAD", "/nope", {})
    assert response.body == b""
    assert ("Content-Length", "144") in response.headers


def test_encode_url_leaves_valid_escapes_and_encodes_the_rest() -> None:
    assert encode_url("/a%20b/%zz/%") == "/a%20b/%25zz/%25"
    assert encode_url("/café") == "/caf%C3%A9"


def test_express_4_options_answer() -> None:
    response = _app("4.21.2").respond("OPTIONS", "/.env", {})
    assert (response.status, response.body) == (200, b"GET,HEAD")
    assert response.headers == [
        ("X-Powered-By", "Express"),
        ("Allow", "GET,HEAD"),
        ("Content-Type", "text/html; charset=utf-8"),
        ("Content-Length", "8"),
        ("ETag", 'W/"8-ZRAf8oNBS3Bjb/SU2GYZCmbtmXg"'),
    ]


def test_express_5_options_answer() -> None:
    response = _app("5.1.0").respond("OPTIONS", "/api/health", {})
    assert (response.status, response.body) == (200, b"GET, HEAD")
    assert response.headers == [
        ("X-Powered-By", "Express"),
        ("Allow", "GET, HEAD"),
        ("Content-Length", "9"),
        ("Content-Type", "text/plain"),
        ("X-Content-Type-Options", "nosniff"),
    ]


@pytest.mark.parametrize(
    "if_none_match",
    [ETAG, "*", ETAG.removeprefix("W/"), f'"zz", {ETAG}'],
    ids=["exact", "star", "strong-form", "list"],
)
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_fresh_requests_get_a_304_without_content_headers(method: str, if_none_match: str) -> None:
    response = _app().respond(method, "/.env", {"if-none-match": if_none_match})
    assert response == type(response)(304, [("X-Powered-By", "Express"), ("ETag", ETAG)], b"")


@pytest.mark.parametrize(
    "headers",
    [
        {"if-none-match": 'W/"1-x"'},
        {"if-none-match": ETAG, "cache-control": "no-cache"},
        {"if-modified-since": "Thu, 01 Jan 2099 00:00:00 GMT"},
        {"range": "bytes=0-3"},
    ],
    ids=["other-etag", "no-cache", "ims", "range"],
)
def test_other_conditional_requests_get_the_body(headers: dict[str, str]) -> None:
    response = _app().respond("GET", "/.env", headers)
    assert (response.status, response.body) == (200, BODY)


def test_a_route_written_directly_never_answers_304() -> None:
    page = b"<html></html>"
    app = ExpressApp(
        routes=[
            Route(
                "/",
                "GET",
                500,
                [("X-Powered-By", "Next.js"), ("Content-Length", str(len(page)))],
                page,
                conditional=False,
            )
        ]
    )
    response = app.respond("GET", "/", {"if-none-match": "*"})
    assert (response.status, response.body) == (500, page)


def test_root_route_does_not_take_a_trailing_slash_variant() -> None:
    app = ExpressApp(routes=[Route("/", "GET", 200, [], b"ok")])
    assert app.respond("GET", "/", {}).status == 200
    assert app.respond("GET", "//", {}).status == 404
