"""What the emulator's Express app answers, checked against captured Express bytes.

Expected values come from Express 4.22.1 and 5.2.1 on Node 24 and 26, captured
locally on 2026-12-04 against an app with the same routes.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

import pytest

from clownpeanuts.services.http.express import (
    ExpressApp,
    Response,
    Route,
    StaticFile,
    encode_url,
    express_etag,
    parse_range,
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


# -- express.static (send) serving public/.env ----------------------------------
#
# Expected values come from Express 4.22.1 (send 0.19.2) and 5.2.1 (send 1.2.1)
# serving ``public/`` with ``express.static(dir, {dotfiles: 'allow'})`` on
# Node 26, captured locally on 2026-12-04.

ENV = b"API_KEY=example-only\nDATABASE_URL=postgres://app:example@localhost:5432/app\n"
# A file modified at ...369.091126796 s: Node rounds to the millisecond.
ENV_MODIFIED = datetime(2026, 12, 4, 19, 26, 9, 91127, tzinfo=UTC)
ENV_ETAG = 'W/"4c-1a2428568c3"'
ENV_HEADERS = [
    ("X-Powered-By", "Express"),
    ("Accept-Ranges", "bytes"),
    ("Cache-Control", "public, max-age=0"),
    ("Last-Modified", "Fri, 04 Dec 2026 19:26:09 GMT"),
    ("ETag", ENV_ETAG),
]
ROOT = "/Users/sam/code/web"


def _static(version: str = "4.22.1") -> ExpressApp:
    return ExpressApp(
        routes=[Route("/api/health", "GET", 200, send_headers("application/json", HEALTH), HEALTH)],
        version=version,
        static=StaticFile(".env", ENV, ENV_MODIFIED, ROOT),
        fallback=lambda method, target, headers: Response(299, [("X-Fallback", target)]),
    )


def test_static_file_headers_follow_send() -> None:
    response = _static().respond("GET", "/.env", {})
    assert response.status == 200
    assert response.headers == [
        *ENV_HEADERS,
        ("Content-Type", "application/octet-stream"),
        ("Content-Length", "76"),
    ]
    assert response.body == ENV


def test_static_etag_rounds_the_modification_time_like_node() -> None:
    # ...319.068592323 s gives ...319069 ms, not ...319068.
    modified = datetime(2026, 12, 4, 19, 25, 19, 68592, tzinfo=UTC)
    assert StaticFile(".env", ENV, modified, ROOT).etag == 'W/"4c-1a24284a55d"'


def test_static_head_keeps_the_length() -> None:
    response = _static().respond("HEAD", "/.env", {})
    assert (response.status, response.body) == (200, b"")
    assert ("Content-Length", "76") in response.headers


@pytest.mark.parametrize(
    "target", ["/.env", "/.ENV", "/%2eenv", "/.env?x=1", "/x/../.env", "/./.env", "/.env?x=%zz"]
)
def test_static_serves_every_spelling_send_resolves(target: str) -> None:
    assert _static().respond("GET", target, {}).status == 200


@pytest.mark.parametrize("target", ["/.env%00", "/.env%zz", "/.env/", "/%2e%2e/.env", "/.env.bak"])
def test_static_passes_what_send_refuses_to_the_next_handler(target: str) -> None:
    response = _static().respond("GET", target, {})
    assert response.status == 299


@pytest.mark.parametrize("method", ["POST", "PUT", "OPTIONS", "DELETE"])
def test_static_only_answers_reads(method: str) -> None:
    assert _static().respond(method, "/.env", {}).status == 299


@pytest.mark.parametrize(
    ("headers", "status", "content_range", "body"),
    [
        ({"range": "bytes=0-3"}, 206, "bytes 0-3/76", ENV[:4]),
        ({"range": "bytes=-5"}, 206, "bytes 71-75/76", ENV[-5:]),
        ({"range": "bytes=0-1,3-4"}, 200, None, ENV),
        ({"range": "items=0-3"}, 200, None, ENV),
        ({"range": "bytes=0-3", "if-range": ENV_ETAG}, 206, "bytes 0-3/76", ENV[:4]),
        ({"range": "bytes=0-3", "if-range": '"nope"'}, 200, None, ENV),
        ({"if-modified-since": "Mon, 01 Jan 2001 00:00:00 GMT"}, 200, None, ENV),
        ({"if-none-match": ENV_ETAG, "cache-control": "no-cache"}, 200, None, ENV),
    ],
)
def test_static_ranges_and_validators(
    headers: dict[str, str], status: int, content_range: str | None, body: bytes
) -> None:
    response = _static().respond("GET", "/.env", headers)
    assert (response.status, response.body) == (status, body)
    assert dict(response.headers).get("Content-Range") == content_range
    assert ("Content-Length", str(len(body))) in response.headers


@pytest.mark.parametrize(
    "headers",
    [
        {"if-none-match": ENV_ETAG},
        {"if-none-match": "*"},
        {"if-modified-since": "Fri, 04 Dec 2026 19:26:09 GMT"},
    ],
)
def test_static_fresh_requests_get_a_304(headers: dict[str, str]) -> None:
    response = _static().respond("GET", "/.env", headers)
    assert response == Response(304, ENV_HEADERS)


_SEND_FRAMES = {
    "4.22.1": ("978:12", "270:31", "627:12", "724:10", "983:7", "665:19"),
    "5.2.1": ("861:12", "168:31", "516:12", "615:10", "866:7", "554:19"),
}


@pytest.mark.parametrize("version", ["4.22.1", "5.2.1"])
@pytest.mark.parametrize(
    "headers", [{"if-match": '"x"'}, {"if-unmodified-since": "Mon, 01 Jan 2001 00:00:00 GMT"}]
)
def test_static_precondition_failures_get_finalhandlers_page(
    version: str, headers: dict[str, str]
) -> None:
    create, error, send, onstat, _, _ = _SEND_FRAMES[version]
    index = f"{ROOT}/node_modules/send/index.js"
    response = _static(version).respond("GET", "/.env", headers)
    assert response.status == 412
    assert response.body.decode() == (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        "<title>Error</title>\n</head>\n<body>\n<pre>PreconditionFailedError: Precondition Failed"
        f"<br> &nbsp; &nbsp;at createHttpError ({index}:{create})"
        f"<br> &nbsp; &nbsp;at SendStream.error ({index}:{error})"
        f"<br> &nbsp; &nbsp;at SendStream.send ({index}:{send})"
        f"<br> &nbsp; &nbsp;at onstat ({index}:{onstat})"
        "<br> &nbsp; &nbsp;at FSReqCallback.oncomplete (node:fs:197:5)"
        "<br> &nbsp; &nbsp;at FSReqCallback.callbackTrampoline (node:internal/async_hooks:132:14)"
        "</pre>\n</body>\n</html>\n"
    )
    assert response.headers == [
        *ENV_HEADERS,
        ("Content-Type", "text/html; charset=utf-8"),
        ("Content-Security-Policy", "default-src 'none'"),
        ("X-Content-Type-Options", "nosniff"),
        ("Content-Length", str(len(response.body))),
    ]


@pytest.mark.parametrize("version", ["4.22.1", "5.2.1"])
def test_static_unsatisfiable_range_gets_a_416(version: str) -> None:
    _, _, _, _, create, send = _SEND_FRAMES[version]
    response = _static(version).respond("GET", "/.env", {"range": "bytes=999999-"})
    assert response.status == 416
    assert response.body.decode().startswith(
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n<title>Error</title>\n'
        "</head>\n<body>\n<pre>RangeNotSatisfiableError: Range Not Satisfiable<br> &nbsp; &nbsp;"
        f"at createHttpError ({ROOT}/node_modules/send/index.js:{create})"
    )
    assert f"at SendStream.send ({ROOT}/node_modules/send/index.js:{send})" in response.body.decode()
    assert ("Content-Range", "bytes */76") in response.headers
    assert dict(response.headers)["Content-Type"] == "text/html; charset=utf-8"


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("bytes=0-3", [(0, 3)]),
        ("bytes=-5", [(71, 75)]),
        ("bytes=70-", [(70, 75)]),
        ("bytes=0-999", [(0, 75)]),
        ("bytes=999-", -1),
        ("bytes=5-2", -1),
        ("bytes", -2),
        ("bytes=0-1,3-4", [(0, 1), (3, 4)]),
        ("bytes=0-3,2-6", [(0, 6)]),
        ("bytes=10-12,0-3", [(10, 12), (0, 3)]),
    ],
)
@pytest.mark.parametrize("major", [4, 5])
def test_parse_range_matches_range_parser(header: str, expected: object, major: int) -> None:
    assert parse_range(76, header, major=major) == expected


@pytest.mark.parametrize(
    ("header", "express_4", "express_5"),
    [
        # parseInt("x") is NaN, so 1.2.1 reads a suffix range; 1.3.0 refuses it.
        ("bytes=x-3", [(73, 75)], -2),
        ("bytes=", -1, -2),
        ("bytes=-", -1, -2),
        ("bytes=5", [(5, 75)], -2),
        ("bytes=0-1,x", [(0, 1)], -2),
        ("bytes=-" + "9" * 5000 + "-1", -1, -2),
        ("bytes= 0 - 3 ", [(0, 3)], [(0, 3)]),
        ("bytes=\x850-3", [(73, 75)], -2),
    ],
)
def test_parse_range_follows_the_express_majors_range_parser(
    header: str, express_4: object, express_5: object
) -> None:
    assert parse_range(76, header, major=4) == express_4
    assert parse_range(76, header, major=5) == express_5


def test_combine_keeps_the_index_of_a_range_only_when_it_grows() -> None:
    # combineRanges sorts by start; 5-6 merges into 0-10 without growing it,
    # so the merged range keeps 0-10's index and sorts after 50-60.
    assert parse_range(76, "bytes=5-6,50-60,0-10", major=4) == [(50, 60), (0, 10)]
    assert parse_range(76, "bytes=0-10,50-60,5-6", major=5) == [(0, 10), (50, 60)]


# JavaScript reads any number of digits: a value past 2**53 only loses
# precision, and past about 1.8e308 it is Infinity, which still compares as a
# number. Express 4.22.1 and 5.2.1 both answered these alike on Node 26.12.0,
# captured 2026-12-05.
@pytest.mark.parametrize(
    ("header", "expected"),
    [
        ("bytes=0-" + "9" * 5000, [(0, 75)]),
        ("bytes=0-" + "9" * 400, [(0, 75)]),
        ("bytes=0-" + "9" * 20, [(0, 75)]),
        ("bytes=" + "9" * 5000 + "-", -1),
        ("bytes=-" + "9" * 5000, -1),
        ("bytes=" + "0" * 5000 + "2-3", [(2, 3)]),
        ("bytes=0-" + "0" * 5000 + "3", [(0, 3)]),
    ],
    ids=["end", "end-past-double", "end-past-u64", "start", "suffix", "zero-padded-start",
         "zero-padded-end"],
)
@pytest.mark.parametrize("major", [4, 5])
def test_parse_range_reads_numbers_of_any_length(header: str, expected: object, major: int) -> None:
    assert parse_range(76, header, major=major) == expected


# -- Range parsing, by Express major ---------------------------------------------
#
# Express 4.22.1 serves files through send 0.19.2 and range-parser 1.2.1, which
# reads each bound with parseInt; Express 5.2.1 uses send 1.2.1 and
# range-parser 1.3.0, which trims each bound, accepts only digits, and refuses
# the whole header when any range is malformed. Each row is what both served
# for a 76-byte public/.env on Node 26.12.0, captured 2026-12-05: a byte range
# for a 206, or the status (416 carries "bytes */76"; 200 is the whole file).
def _range_id(header: str) -> str:
    return re.sub(r"(.)\1{9,}", lambda run: f"{run.group(1)}*{len(run.group(0))}", ascii(header))


_RANGE_MATRIX = [
    ("bytes=0-3", "0-3", "0-3"),
    ("bytes=-5", "71-75", "71-75"),
    ("bytes=70-", "70-75", "70-75"),
    ("bytes=0-999", "0-75", "0-75"),
    ("bytes=999-", 416, 416),
    ("bytes=5-2", 416, 416),
    ("bytes", 200, 200),
    ("bytes=", 416, 200),
    ("bytes=-", 416, 200),
    ("bytes=--5", 416, 200),
    ("bytes=0-1,3-4", 200, 200),
    ("bytes=0-3,2-6", "0-6", "0-6"),
    ("bytes=10-12,0-3", 200, 200),
    ("bytes=0-3,4-6", "0-6", "0-6"),
    ("bytes=5-6,50-60,0-10", 200, 200),
    ("bytes=0-10,5-6", "0-10", "0-10"),
    ("bytes=1-2,1-2,1-2", "1-2", "1-2"),
    ("bytes=5-2,0-1", "0-1", "0-1"),
    ("bytes=0-0,-1", 200, 200),
    ("bytes=-1,0-0", 200, 200),
    ("bytes=-0,0-1", "0-1", "0-1"),
    ("bytes=0-1,-0", "0-1", "0-1"),
    ("bytes=x-3", "73-75", 200),
    ("bytes=3-x", "3-75", 200),
    ("bytes=x-", 416, 200),
    ("bytes=x-y", 416, 200),
    ("bytes=5", "5-75", 200),
    ("bytes=5-6-7", "5-6", 200),
    ("bytes=0-5,", "0-5", 200),
    ("bytes=,0-5", "0-5", 200),
    ("bytes=0-5,,", "0-5", 200),
    ("bytes=0-1,x", "0-1", 200),
    ("bytes=0-1,x-", "0-1", 200),
    ("bytes=abc-def,0-1", "0-1", 200),
    ("bytes=-,0-1", "0-1", 200),
    ("bytes=0-1,-", "0-1", 200),
    ("bytes=+1-5", "1-5", 200),
    ("bytes=1-+5", "1-5", 200),
    ("bytes=-+5", "71-75", 200),
    ("bytes=1.5-3", "1-3", 200),
    ("bytes=0x10-20", "0-20", 200),
    ("bytes=1e1-20", "1-20", 200),
    ("bytes=0-3;x", "0-3", 200),
    ("bytes==0-5", "71-75", 200),
    ("bytes=0=5", "0-75", 200),
    ("bytes= 0-3", "0-3", "0-3"),
    ("bytes=0 -3", "0-3", "0-3"),
    ("bytes=0- 3", "0-3", "0-3"),
    ("bytes=\t0-3", "0-3", "0-3"),
    ("bytes=0\t-\t3", "0-3", "0-3"),
    ("bytes=0-3 ,5-6", 200, 200),
    ("bytes=0-3, 5-6", 200, 200),
    ("bytes=0-3\t,\t5-6", 200, 200),
    # Header bytes are latin-1: U+00A0 is JavaScript whitespace, U+0085 and
    # U+00FF are not.
    ("bytes=\xa00-3", "0-3", "0-3"),
    ("bytes=0-3\xa0", "0-3", "0-3"),
    ("bytes=0\xa0-3", "0-3", "0-3"),
    ("bytes=\x850-3", "73-75", 200),
    ("bytes=\xff0-3", "73-75", 200),
    ("bytes=0-3\x85,5-6", 200, 200),
    ("bytes=-0", 416, 416),
    ("bytes=0-0", "0-0", "0-0"),
    ("bytes=75-", "75-75", "75-75"),
    ("bytes=76-", 416, 416),
    ("bytes=-76", "0-75", "0-75"),
    ("bytes=-77", 416, 416),
    ("bytes=0-75", "0-75", "0-75"),
    ("bytes=0-76", "0-75", "0-75"),
    ("bytes=75-75", "75-75", "75-75"),
    ("bytes=0-" + "9" * 20, "0-75", "0-75"),
    ("bytes=0-" + "9" * 400, "0-75", "0-75"),
    ("bytes=0-" + "9" * 5000, "0-75", "0-75"),
    ("bytes=" + "9" * 5000 + "-", 416, 416),
    ("bytes=-" + "9" * 5000, 416, 416),
    ("bytes=" + "0" * 5000 + "2-3", "2-3", "2-3"),
    ("bytes=0-" + "0" * 5000 + "3", "0-3", "0-3"),
    ("bytes=-" + "9" * 5000 + "-1", 416, 200),
    ("bytes=-" + "9" * 20 + "-1", 416, 200),
    ("bytes=-5-1", "71-75", 200),
    ("bytes=-5-", "71-75", 200),
    ("bytes=9007199254740993-", 416, 416),
    ("bytes=0-9007199254740993", "0-75", "0-75"),
    ("bytes=-9007199254740993", 416, 416),
    ("Bytes=0-3", 200, 200),
    ("items=0-3", 200, 200),
    ("bytesx=0-3", 200, 200),
    ("bytes =0-3", 200, 200),
]


@pytest.mark.parametrize(("version", "column"), [("4.22.1", 1), ("5.2.1", 2)])
@pytest.mark.parametrize("row", _RANGE_MATRIX, ids=lambda row: _range_id(row[0]))
def test_static_range_matrix_matches_each_express_major(
    row: tuple[str, str | int, str | int], version: str, column: int
) -> None:
    header, expected = row[0], row[column]
    for method in ("GET", "HEAD"):
        response = _static(version).respond(method, "/.env", {"range": header})
        content_range = dict(response.headers).get("Content-Range")
        if isinstance(expected, str):
            start, end = (int(bound) for bound in expected.split("-"))
            assert (response.status, content_range) == (206, f"bytes {expected}/76")
            assert ("Content-Length", str(end - start + 1)) in response.headers
            assert response.body == (b"" if method == "HEAD" else ENV[start : end + 1])
        elif expected == 416:
            assert (response.status, content_range) == (416, "bytes */76")
        else:
            assert (response.status, content_range) == (200, None)
            assert ("Content-Length", "76") in response.headers
            assert response.body == (b"" if method == "HEAD" else ENV)


@pytest.mark.parametrize("version", ["4.22.1", "5.2.1"])
def test_stale_if_range_ignores_even_an_unsatisfiable_range(version: str) -> None:
    # send sets the parse result to "malformed" when If-Range does not match.
    for header in ("bytes=999-", "bytes=0-3", "bytes=x-3"):
        response = _static(version).respond(
            "GET", "/.env", {"range": header, "if-range": 'W/"4c-0"'}
        )
        assert (response.status, response.body) == (200, ENV)
