"""Async TCP connect port scanner with optional banner grabbing.

Replaces nmap for port detection in the scan loop. Uses asyncio TCP
connections with per-port timeouts and a semaphore to limit concurrency.
No root privileges required — this is a standard TCP connect scan.
"""
from __future__ import annotations

import asyncio
import logging
import re
from collections import defaultdict
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import timedelta

from squirrelops_home_sensor.scanner.service_names import get_service_name

logger = logging.getLogger(__name__)

# Ports where we send a minimal HTTP probe instead of passive read
_HTTP_PROBE_PORTS = frozenset({80, 443, 8000, 8008, 8080, 8081, 8083, 8086, 8088, 8123, 8443, 8444, 8888, 9090})
_HTTP_PROBE = b"HEAD / HTTP/1.0\r\nHost: probe\r\n\r\n"

_MAX_BANNER_LEN = 256

# Ports a device must not be probed on more often than this once the port is
# known open. MariaDB blocks a client host after ``max_connect_errors``
# (default 100) connections in a row that never log in, and a connect-only
# probe counts, with or without reading the greeting. At a 60-second scan
# interval that locks the sensor host out of a real database in under two
# hours. The count resets only on a successful login from that host, a server
# restart, or FLUSH HOSTS, none of which the sensor causes, so a daily probe
# still reaches the limit in about 100 days. Weekly takes about two years,
# longer than most database servers run without a restart. MySQL 8 counts
# these only as aborted connects, but the scan cannot tell the two apart
# before connecting. A port not yet known open is probed every scan: a
# refused connection never reaches the database.
PROBE_COOLDOWNS: dict[int, timedelta] = {
    3306: timedelta(days=7),
}


@dataclass(frozen=True)
class PortResult:
    """Result of scanning a single port with optional service metadata.

    ``banner`` is the cleaned text the service sent. ``banner_identity`` is
    the part of it that names the service and its version, with values that
    change on every connection (HTTP ``Date``, a MySQL scramble, clock times)
    left out, so two scans of an unchanged service compare equal. It is
    ``None`` when the response says nothing stable about the service.
    """

    port: int
    service_name: str | None = None
    banner: str | None = None
    banner_identity: str | None = None


_MYSQL_PROTOCOL_V10 = 0x0A
_HTTP_STATUS_RE = re.compile(rb"^HTTP/\d(?:\.\d)? \d{3}\b")
_VOLATILE_BANNER_TOKENS = (
    # RFC 822/1123 dates, as in SMTP greetings: "Thu, 4 Dec 2026 10:22:01"
    re.compile(
        r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),?\s+\d{1,2}\s+"
        r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{2,4}\b",
        re.IGNORECASE,
    ),
    # ISO dates: "2026-12-04"
    re.compile(r"\b\d{4}-\d{2}-\d{2}\b"),
    # Clock times with optional seconds, fraction and zone: "10:22:01.5 -0500"
    re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:\s*[+-]\d{4}\b|\s*(?:GMT|UTC)\b)?"),
)


def banner_identity(raw: bytes | None) -> str | None:
    """Return the stable, service-naming part of a raw port response.

    - HTTP: the status line plus the ``Server`` header, when that header
      arrived whole. ``Date``, cookies, and the rest change between requests.
    - MySQL and MariaDB: the server version from the protocol-10 greeting.
      The greeting also carries a random scramble and a connection counter.
      An error packet (host blocked, too many connections) is a passing
      server state, not a service change, so it has no identity.
    - Anything else: the first line, with dates and clock times removed.
    """
    if not raw:
        return None

    if _HTTP_STATUS_RE.match(raw):
        lines = raw.replace(b"\r\n", b"\n").split(b"\n")
        complete = lines[:-1]  # the last piece may be cut off mid-header
        status = _sanitize_banner(lines[0]) if complete else _sanitize_banner(raw)
        parts = [status]
        for line in complete[1:]:
            if not line:
                break
            name, sep, value = line.partition(b":")
            if sep and name.strip().lower() == b"server":
                server = _sanitize_banner(value)
                if server:
                    parts.append(f"Server: {server}")
                break
        return " | ".join(parts)

    if len(raw) >= 5 and raw[3] == 0 and raw[4] in (_MYSQL_PROTOCOL_V10, 0xFF):
        if raw[4] == 0xFF:
            return None
        version, terminator, _ = raw[5:].partition(b"\x00")
        if terminator and version:
            cleaned = _sanitize_banner(version)
            if cleaned:
                return f"mysql {cleaned}"
        return None

    first_line = raw.replace(b"\r\n", b"\n").split(b"\n", 1)[0]
    text = _sanitize_banner(first_line)
    for pattern in _VOLATILE_BANNER_TOKENS:
        text = pattern.sub("", text)
    text = " ".join(text.split())
    return text or None


class PortScanResults(dict[str, list[PortResult]]):
    """Open ports plus probes whose result was not authoritative.

    A refusal proves a port is closed. Timeouts and network errors do not, so
    callers must preserve any last-verified state for those exact ports.
    """

    def __init__(
        self,
        *args,
        inconclusive_ports: dict[str, frozenset[int]] | None = None,
        **kwargs,
    ) -> None:
        super().__init__(*args, **kwargs)
        self.inconclusive_ports = inconclusive_ports or {}


class PortScanner:
    """Async TCP connect scanner with optional banner grabbing.

    Parameters
    ----------
    timeout_per_port:
        Seconds to wait for each TCP connection attempt.
    max_concurrent:
        Maximum simultaneous connection attempts across all hosts/ports.
    """

    def __init__(
        self,
        timeout_per_port: float = 2.0,
        max_concurrent: int = 100,
    ) -> None:
        self._timeout = timeout_per_port
        self._semaphore = asyncio.Semaphore(max_concurrent)

    async def scan(
        self,
        targets: list[str],
        ports: list[int],
    ) -> dict[str, list[int]]:
        """Scan targets for open TCP ports (no banner grabbing).

        Parameters
        ----------
        targets:
            IP addresses to scan.
        ports:
            Port numbers to check on each target.

        Returns
        -------
        dict[str, list[int]]:
            Mapping of IP address to sorted list of open ports.
            IPs with no open ports are omitted.
        """
        if not targets or not ports:
            return {}

        tasks = []
        for ip in targets:
            for port in ports:
                tasks.append(self._check_port(ip, port))

        results_list = await asyncio.gather(*tasks)

        open_ports: dict[str, list[int]] = defaultdict(list)
        for ip, port, is_open in results_list:
            if is_open:
                open_ports[ip].append(port)

        # Sort ports for deterministic output
        return {ip: sorted(port_list) for ip, port_list in open_ports.items()}

    async def scan_with_banners(
        self,
        targets: list[str],
        ports: list[int],
        banner_timeout: float = 3.0,
        *,
        deferred: Mapping[str, Collection[int]] | None = None,
    ) -> PortScanResults:
        """Scan targets for open TCP ports with service name lookup and banner grabbing.

        After TCP connect succeeds, attempts to read a banner (first bytes
        sent by the service). For HTTP-family ports, sends a minimal HEAD probe.
        Banner grabbing is best-effort — timeout just means banner=None.

        Parameters
        ----------
        targets:
            IP addresses to scan.
        ports:
            Port numbers to check on each target.
        banner_timeout:
            Seconds to wait for banner data after connection.
        deferred:
            Per-target ports to leave unprobed this time. They are reported
            as inconclusive, so callers keep the last verified state.

        Returns
        -------
        dict[str, list[PortResult]]:
            Mapping of IP address to list of PortResult (sorted by port).
            IPs with no open ports are omitted.
        """
        if not targets or not ports:
            return PortScanResults()

        deferred = deferred or {}
        tasks = []
        inconclusive_ports: dict[str, set[int]] = defaultdict(set)
        for ip in targets:
            skip = deferred.get(ip, ())
            for port in ports:
                if port in skip:
                    inconclusive_ports[ip].add(port)
                    continue
                tasks.append(self._check_port_with_banner(ip, port, banner_timeout))

        results_list = await asyncio.gather(*tasks)

        open_ports: dict[str, list[PortResult]] = defaultdict(list)
        for ip, port, result, conclusive in results_list:
            if result is not None:
                open_ports[ip].append(result)
            elif not conclusive:
                inconclusive_ports[ip].add(port)

        return PortScanResults(
            {
                ip: sorted(results, key=lambda r: r.port)
                for ip, results in open_ports.items()
            },
            inconclusive_ports={
                ip: frozenset(port_list)
                for ip, port_list in inconclusive_ports.items()
            },
        )

    async def _check_port(
        self, ip: str, port: int
    ) -> tuple[str, int, bool]:
        """Check if a single port is open on the given IP.

        Returns (ip, port, is_open).
        """
        async with self._semaphore:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=self._timeout,
                )
                writer.close()
                await writer.wait_closed()
                return (ip, port, True)
            except (TimeoutError, OSError):
                return (ip, port, False)

    async def _check_port_with_banner(
        self, ip: str, port: int, banner_timeout: float,
    ) -> tuple[str, int, PortResult | None, bool]:
        """Check if a port is open and attempt to grab a banner.

        The final boolean reports whether a negative result is authoritative.
        """
        async with self._semaphore:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port),
                    timeout=self._timeout,
                )
            except ConnectionRefusedError:
                return (ip, port, None, True)
            except (TimeoutError, OSError):
                return (ip, port, None, False)

            # Port is open — try banner grab
            raw = None
            try:
                raw = await self._read_banner_bytes(reader, writer, port, banner_timeout)
            except Exception:
                logger.debug("Unexpected banner-grab failure", exc_info=True)
            banner = (_sanitize_banner(raw) or None) if raw else None

            try:
                writer.close()
                await writer.wait_closed()
            except (ConnectionError, OSError, RuntimeError):
                logger.debug("Port-scan connection cleanup failed", exc_info=True)

            service_name = get_service_name(port)
            return (
                ip,
                port,
                PortResult(
                    port=port,
                    service_name=service_name,
                    banner=banner,
                    banner_identity=banner_identity(raw),
                ),
                True,
            )

    async def _grab_banner(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        port: int,
        timeout: float,
    ) -> str | None:
        """Attempt to read a service banner from an open connection."""
        raw = await self._read_banner_bytes(reader, writer, port, timeout)
        if not raw:
            return None
        banner = _sanitize_banner(raw)
        return banner if banner else None

    async def _read_banner_bytes(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        port: int,
        timeout: float,
    ) -> bytes | None:
        """Read the first bytes a service sends, probing HTTP ports first."""
        try:
            if port in _HTTP_PROBE_PORTS:
                writer.write(_HTTP_PROBE)
                await writer.drain()

            raw = await asyncio.wait_for(
                reader.read(_MAX_BANNER_LEN),
                timeout=timeout,
            )
            return raw or None

        except (TimeoutError, ConnectionResetError, BrokenPipeError, OSError):
            return None


def _sanitize_banner(raw: bytes) -> str:
    """Decode and clean up raw banner bytes."""
    text = raw.decode("utf-8", errors="replace")

    # Strip control chars except space/tab/newline, collapse whitespace
    cleaned = []
    for ch in text:
        if ch in ("\n", "\r", "\t"):
            cleaned.append(" ")
        elif ch.isprintable() or ch == " ":
            cleaned.append(ch)

    result = " ".join("".join(cleaned).split())  # collapse whitespace
    return result[:_MAX_BANNER_LEN]
