"""Banner identity and deferred probes in the port scanner.

A raw banner often changes on every connection even when the service has not:
HTTP sends the current ``Date``, MySQL and MariaDB send a random scramble.
``banner_identity`` keeps only what names the service, so drift compares
like with like. ``deferred`` lets the scan loop skip a port it must not probe
yet, reported as inconclusive rather than closed.
"""

from __future__ import annotations

import pytest

from squirrelops_home_sensor.scanner.port_scanner import (
    PROBE_COOLDOWNS,
    PortResult,
    PortScanner,
    banner_identity,
)


def _http(date: str, server: str | None = "nginx/1.24.0") -> bytes:
    lines = ["HTTP/1.1 200 OK", f"Date: {date}"]
    if server is not None:
        lines.append(f"Server: {server}")
    lines.append("Set-Cookie: session=" + date.replace(" ", ""))
    return ("\r\n".join(lines) + "\r\n\r\n").encode()


def _mysql_greeting(version: bytes, scramble: bytes, thread_id: int) -> bytes:
    body = (
        b"\x0a" + version + b"\x00" + thread_id.to_bytes(4, "little")
        + scramble[:8] + b"\x00" + b"\xff\xf7\x08\x02\x00\xff\x81\x15"
        + b"\x00" * 10 + scramble[8:] + b"\x00" + b"mysql_native_password\x00"
    )
    return len(body).to_bytes(3, "little") + b"\x00" + body


class TestBannerIdentity:
    def test_http_ignores_date_and_cookies(self) -> None:
        first = banner_identity(_http("Fri, 04 Dec 2026 16:21:33 GMT"))
        second = banner_identity(_http("Fri, 04 Dec 2026 16:21:35 GMT"))
        assert first == second == "HTTP/1.1 200 OK | Server: nginx/1.24.0"

    def test_http_server_change_changes_identity(self) -> None:
        assert banner_identity(_http("d", "nginx/1.24.0")) != banner_identity(
            _http("d", "nginx/1.27.3")
        )

    def test_http_status_change_changes_identity(self) -> None:
        moved = _http("d").replace(b"200 OK", b"302 Found")
        assert banner_identity(moved) != banner_identity(_http("d"))

    def test_http_without_server_header_is_status_line(self) -> None:
        assert banner_identity(_http("d", server=None)) == "HTTP/1.1 200 OK"

    def test_http_server_header_cut_off_mid_line_is_left_out(self) -> None:
        raw = b"HTTP/1.1 200 OK\r\nServer: nginx/1.2"
        assert banner_identity(raw) == "HTTP/1.1 200 OK"

    def test_mysql_keeps_version_and_ignores_scramble(self) -> None:
        first = banner_identity(_mysql_greeting(b"8.4.11", b"A" * 20, 7))
        second = banner_identity(_mysql_greeting(b"8.4.11", b"\x0a\xff" * 10, 8))
        assert first == second == "mysql 8.4.11"

    def test_mariadb_version(self) -> None:
        raw = _mysql_greeting(b"5.5.5-10.11.19-MariaDB-ubu2204", b"Z" * 20, 3)
        assert banner_identity(raw) == "mysql 5.5.5-10.11.19-MariaDB-ubu2204"

    def test_mysql_error_packet_has_no_identity(self) -> None:
        message = b"Host 'test host A' is blocked because of many connection errors"
        body = b"\xff" + (1129).to_bytes(2, "little") + message
        raw = len(body).to_bytes(3, "little") + b"\x00" + body
        assert banner_identity(raw) is None

    def test_text_banner_is_first_line(self) -> None:
        raw = b"220---------- Welcome to Pure-FTPd ----------\r\n220-You are user number 3 of 50.\r\n"
        assert banner_identity(raw) == "220---------- Welcome to Pure-FTPd ----------"

    def test_text_banner_drops_dates_and_times(self) -> None:
        first = banner_identity(b"220 mail.example ESMTP Sendmail 8.17.1; Thu, 4 Dec 2026 10:22:01 -0500\r\n")
        second = banner_identity(b"220 mail.example ESMTP Sendmail 8.17.1; Fri, 5 Dec 2026 11:03:59 -0500\r\n")
        assert first == second == "220 mail.example ESMTP Sendmail 8.17.1;"

    def test_ssh_banner_is_unchanged(self) -> None:
        assert banner_identity(b"SSH-2.0-OpenSSH_9.6\r\n") == "SSH-2.0-OpenSSH_9.6"

    @pytest.mark.parametrize("raw", [None, b"", b"\r\n"])
    def test_empty_response_has_no_identity(self, raw: bytes | None) -> None:
        assert banner_identity(raw) is None


class TestDeferredProbes:
    async def test_deferred_ports_are_not_probed_and_are_inconclusive(self) -> None:
        scanner = PortScanner()
        probed: list[tuple[str, int]] = []

        async def fake_check(ip: str, port: int, timeout: float):
            probed.append((ip, port))
            return (ip, port, PortResult(port=port), True)

        scanner._check_port_with_banner = fake_check  # type: ignore[method-assign]

        results = await scanner.scan_with_banners(
            ["192.0.2.10", "192.0.2.11"],
            [22, 3306],
            deferred={"192.0.2.10": frozenset({3306})},
        )

        assert sorted(probed) == [
            ("192.0.2.10", 22),
            ("192.0.2.11", 22),
            ("192.0.2.11", 3306),
        ]
        assert [r.port for r in results["192.0.2.10"]] == [22]
        assert results.inconclusive_ports == {"192.0.2.10": frozenset({3306})}

    async def test_identity_is_attached_to_scan_results(self) -> None:
        scanner = PortScanner()
        greeting = _mysql_greeting(b"8.4.11", b"Q" * 20, 9)

        async def fake_read(reader, writer, port, timeout):
            return greeting

        scanner._read_banner_bytes = fake_read  # type: ignore[method-assign]

        import asyncio

        async def handler(reader, writer):
            await asyncio.sleep(0.05)
            writer.close()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        try:
            _, _, result, conclusive = await scanner._check_port_with_banner(
                "127.0.0.1", port, 1.0
            )
        finally:
            server.close()
            await server.wait_closed()

        assert conclusive
        assert result is not None
        assert result.banner_identity == "mysql 8.4.11"
        assert result.banner is not None

    def test_mysql_has_a_weekly_cooldown(self) -> None:
        # MariaDB resets its failed-connection count only on a successful
        # login, a restart, or FLUSH HOSTS. A daily probe still reaches the
        # default limit of 100 in about 100 days; weekly takes about two years.
        assert PROBE_COOLDOWNS[3306].total_seconds() == 7 * 24 * 3600
