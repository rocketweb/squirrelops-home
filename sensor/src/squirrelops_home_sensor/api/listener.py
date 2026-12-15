"""Where the management API listens, and what the sensor does when it cannot.

The paired-client API serves the LAN the sensor protects and the Mac it runs
on. It binds that LAN's address and loopback, never the wildcard address: a
wildcard bind also exposes the API on VPN and tailnet interfaces, and on macOS
it is refused outright while another user's socket holds the same port on any
one address (Tailscale Serve on the tailnet address, for example).

Addresses, in order of precedence:

1. ``--no-tls`` (development): ``127.0.0.1`` only.
2. ``sensor.bind_addresses`` (operator opt-in): exactly the listed addresses.
3. The helper-verified physical LAN (macOS): that address and ``127.0.0.1``.
4. The constrained Linux deployment (network helper present): the sensor's
   private bridge address, where Docker publishes the port, and ``127.0.0.1``.
5. Otherwise ``127.0.0.1`` only, with a warning naming the setting.

Every address is bound before any decoy, virtual address, packet-filter rule
or database work starts, so a taken port costs nothing to report. A bind
failure is one critical log line and exit code 78; a later change of the
verified LAN address is exit code 75 so launchd restarts the sensor onto the
new address.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import logging
import os
import socket
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("squirrelops_home_sensor")

# sysexits.h EX_CONFIG: the port or address needs the operator's attention.
EXIT_API_LISTENER_UNAVAILABLE = 78
# sysexits.h EX_TEMPFAIL: the verified LAN address changed; start again on it.
EXIT_LAN_ADDRESS_CHANGED = 75

LOOPBACK_V4 = "127.0.0.1"
DEFAULT_BRIDGE_ADDRESS = "172.30.0.2"
LISTEN_BACKLOG = 2048  # uvicorn's default

# A failed bind waits this long before exiting, doubling per consecutive
# failure. launchd's KeepAlive restarts on every exit code alike and its
# ThrottleInterval also governs genuine crashes, so the back-off lives here.
FAILURE_HOLD_BASE_SECONDS = 30
FAILURE_HOLD_MAX_SECONDS = 300
FAILURE_STREAK_FILE = "api-listener-failures"

LAN_WATCH_INTERVAL_SECONDS = 30.0
LAN_WATCH_CONFIRMATIONS = 2


def _format_endpoint(address: str, port: int) -> str:
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _is_unspecified(address: str) -> bool:
    return ipaddress.ip_address(address).is_unspecified


@dataclass(frozen=True)
class ListenPlan:
    """The API's listen addresses and how they were chosen."""

    addresses: tuple[str, ...]
    source: str
    # The LAN address the API listens on, which mDNS advertises. None when
    # the API listens on loopback only or on an operator's wildcard address.
    lan_address: str | None

    @property
    def wildcard(self) -> bool:
        return any(_is_unspecified(address) for address in self.addresses)

    @property
    def follows_verified_lan(self) -> bool:
        return self.source == "verified-lan"


def _unique(addresses: Iterable[str]) -> tuple[str, ...]:
    seen: list[str] = []
    for address in addresses:
        normalized = str(ipaddress.ip_address(address))
        if normalized not in seen:
            seen.append(normalized)
    return tuple(seen)


def _first_lan_address(addresses: Iterable[str]) -> str | None:
    for address in addresses:
        parsed = ipaddress.ip_address(address)
        if not (parsed.is_loopback or parsed.is_unspecified):
            return str(parsed)
    return None


def plan_listen_addresses(
    config: Mapping[str, Any],
    *,
    no_tls: bool,
    environ: Mapping[str, str] | None = None,
) -> ListenPlan:
    """Choose the API's listen addresses. See the module docstring."""
    env = os.environ if environ is None else environ
    sensor = config.get("sensor", {}) or {}
    configured = tuple(sensor.get("bind_addresses") or ())

    if no_tls:
        if configured:
            logger.warning(
                "TLS is disabled for development; ignoring sensor.bind_addresses "
                "and listening on %s only",
                LOOPBACK_V4,
            )
        return ListenPlan((LOOPBACK_V4,), "development", None)

    if "_bridge" in config:
        # Both Linux installations use the helper pin. A persisted wildcard
        # cannot override it. Only the bridge address exists in Compose.
        configured = ()
    if configured:
        addresses = _unique(configured)
        plan = ListenPlan(addresses, "operator", _first_lan_address(addresses))
        if plan.wildcard:
            logger.warning(
                "sensor.bind_addresses includes a wildcard address; the API is "
                "reachable on every interface of this host, VPN and tailnet "
                "interfaces included"
            )
            return ListenPlan(addresses, "operator", None)
        return plan

    context = config.get("_lan_context") or {}
    if context.get("sensor_ip") and not config.get("_bridge"):
        lan = str(ipaddress.ip_address(context["sensor_ip"]))
        return ListenPlan(_unique((lan, LOOPBACK_V4)), "verified-lan", lan)

    if env.get("SQUIRRELOPS_NETWORK_HELPER_SOCKET", "").strip():
        bridge = env.get("SQUIRRELOPS_SENSOR_BRIDGE_IP", "").strip() or DEFAULT_BRIDGE_ADDRESS
        bridge = str(ipaddress.IPv4Address(bridge))
        return ListenPlan(_unique((bridge, LOOPBACK_V4)), "linux-bridge", bridge)

    logger.warning(
        "No verified LAN address; the API listens on %s only. Set "
        "sensor.bind_addresses to reach it from other devices.",
        LOOPBACK_V4,
    )
    return ListenPlan((LOOPBACK_V4,), "loopback-only", None)


# ---------------------------------------------------------------------------
# Errors that end the process with a documented exit code
# ---------------------------------------------------------------------------


class ApiListenerExitError(Exception):
    """A listener condition that ends the sensor with a documented exit code."""

    exit_code: int = 1
    log_level: int = logging.CRITICAL
    retry_after: float = 0.0

    def operator_message(self) -> str:
        return f"{self}. Exiting with code {self.exit_code}."


class ApiListenerUnavailableError(ApiListenerExitError):
    """The API port could not be bound on an address the sensor needs."""

    exit_code = EXIT_API_LISTENER_UNAVAILABLE

    def __init__(self, address: str, port: int, error: OSError) -> None:
        self.address = address
        self.port = port
        self.errno = error.errno
        self.retry_after = 0.0
        super().__init__(self._describe(error))

    def _describe(self, error: OSError) -> str:
        endpoint = _format_endpoint(self.address, self.port)
        if self.errno == errno.EADDRINUSE:
            return (
                f"API port {self.port} is already in use on {endpoint}. Another "
                "program is listening there, or on every address of this host. "
                f"Find it with: sudo lsof -nP -iTCP:{self.port} -sTCP:LISTEN "
                "(often a second copy of the sensor or a local web server)."
            )
        if self.errno == errno.EADDRNOTAVAIL:
            return (
                f"Cannot listen on {endpoint}: the address is not assigned to "
                "this host. Check sensor.bind_addresses and the network "
                "connection."
            )
        if self.errno == errno.EACCES:
            return (
                f"Cannot listen on {endpoint}: permission denied. Ports below "
                "1024 need privileges the sensor does not have; use the "
                "default port 8443."
            )
        return f"Cannot listen on {endpoint}: {error.strerror or error}"

    def operator_message(self) -> str:
        hold = (
            f" Exiting with code {self.exit_code} in {self.retry_after:.0f}s."
            if self.retry_after
            else f" Exiting with code {self.exit_code}."
        )
        return str(self) + hold


class LanAddressChangedError(ApiListenerExitError):
    """The helper-verified LAN address moved; restart to listen on the new one."""

    exit_code = EXIT_LAN_ADDRESS_CHANGED
    log_level = logging.WARNING

    def __init__(self, old: str, new: str) -> None:
        self.old = old
        self.new = new
        super().__init__(
            f"The verified LAN address changed from {old} to {new}; restarting "
            "the sensor to listen and advertise on the new address"
        )


# ---------------------------------------------------------------------------
# Binding
# ---------------------------------------------------------------------------


def bind_listen_sockets(addresses: Iterable[str], port: int) -> list[socket.socket]:
    """Bind, but do not listen on, a TCP socket per address.

    The addresses are claimed, but no connection is accepted before the API
    is ready to answer it. Raises ``ApiListenerUnavailableError`` for the
    first address that cannot be bound, after closing every socket already
    bound.
    """
    bound: list[socket.socket] = []
    try:
        for address in addresses:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                sock.bind((address, port))
            except OSError as error:
                sock.close()
                raise ApiListenerUnavailableError(address, port, error) from error
            sock.set_inheritable(False)
            bound.append(sock)
    except BaseException:
        close_sockets(bound)
        raise
    return bound


def listen_on(sockets: Iterable[socket.socket], port: int) -> None:
    """Start listening, naming the address if the kernel refuses now."""
    for sock in sockets:
        try:
            sock.listen(LISTEN_BACKLOG)
        except OSError as error:
            raise ApiListenerUnavailableError(sock.getsockname()[0], port, error) from error


def close_sockets(sockets: Iterable[socket.socket]) -> None:
    for sock in sockets:
        try:
            sock.close()
        except OSError:
            logger.debug("Closing an API listen socket failed", exc_info=True)


# ---------------------------------------------------------------------------
# Back-off across launchd restarts
# ---------------------------------------------------------------------------


def _streak_path(data_dir: str | os.PathLike[str]) -> Path:
    return Path(data_dir) / FAILURE_STREAK_FILE


def failure_hold_seconds(consecutive_failures: int) -> int:
    exponent = max(consecutive_failures, 1) - 1
    return min(FAILURE_HOLD_BASE_SECONDS * (2 ** min(exponent, 16)), FAILURE_HOLD_MAX_SECONDS)


def record_listener_failure(data_dir: str | os.PathLike[str]) -> int:
    """Count one more consecutive bind failure and return the hold before exit."""
    from squirrelops_home_sensor.secure_io import atomic_write_private_text

    path = _streak_path(data_dir)
    try:
        previous = int(path.read_text(encoding="utf-8").strip() or 0)
    except (OSError, ValueError):
        previous = 0
    failures = max(previous, 0) + 1
    try:
        atomic_write_private_text(path, f"{failures}\n")
    except OSError:
        logger.debug("Could not record the API bind failure streak", exc_info=True)
    return failure_hold_seconds(failures)


def clear_listener_failures(data_dir: str | os.PathLike[str]) -> None:
    try:
        _streak_path(data_dir).unlink(missing_ok=True)
    except OSError:
        logger.debug("Could not clear the API bind failure streak", exc_info=True)


# ---------------------------------------------------------------------------
# Following the verified LAN
# ---------------------------------------------------------------------------


def address_is_local(address: str) -> bool:
    """Whether any interface of this host currently holds ``address``."""
    import psutil

    try:
        interfaces = psutil.net_if_addrs()
    except OSError:
        return True  # Unknown is not evidence of a change.
    for entries in interfaces.values():
        for entry in entries:
            if entry.address.split("%", 1)[0] == address:
                return True
    return False


class LanAddressWatcher:
    """Notice when the verified LAN moved off the address the API listens on.

    The sensor resolves its LAN once at startup and every subsystem (the
    listener, mDNS, decoys, Router Guard, the exposure audit) uses that one
    answer, so following a new address means starting again. While the bound
    address is still assigned to an interface nothing is asked. Once it is
    gone, the helper is asked for the verified LAN; the same new address on
    ``confirmations`` consecutive checks triggers ``on_change``. An address
    that disappears and returns (Wi-Fi roaming, a DHCP renewal) needs no
    action: the listen socket keeps working when it is back.
    """

    def __init__(
        self,
        bound_address: str,
        *,
        verify: Callable[[], Awaitable[Mapping[str, Any]]],
        on_change: Callable[[str], None],
        is_local: Callable[[str], bool] = address_is_local,
        interval: float = LAN_WATCH_INTERVAL_SECONDS,
        confirmations: int = LAN_WATCH_CONFIRMATIONS,
    ) -> None:
        self.bound_address = bound_address
        self._verify = verify
        self._on_change = on_change
        self._is_local = is_local
        self._interval = interval
        self._confirmations = max(confirmations, 1)

    async def run(self) -> None:
        candidate: str | None = None
        seen = 0
        while True:
            await asyncio.sleep(self._interval)
            if self._is_local(self.bound_address):
                candidate, seen = None, 0
                continue
            try:
                context = await self._verify()
            except Exception:
                logger.info(
                    "API address %s is not assigned and the LAN cannot be "
                    "verified yet; waiting",
                    self.bound_address,
                    exc_info=logger.isEnabledFor(logging.DEBUG),
                )
                candidate, seen = None, 0
                continue
            new = str(context.get("sensor_ip") or "")
            if not new or new == self.bound_address:
                candidate, seen = None, 0
                continue
            if new == candidate:
                seen += 1
            else:
                candidate, seen = new, 1
            if seen >= self._confirmations:
                self._on_change(new)
                return
