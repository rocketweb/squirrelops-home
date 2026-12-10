"""mDNS service advertisement for sensor discovery.

Advertises the sensor as a ``_squirrelops._tcp.local.`` service so the
macOS SwiftUI control-plane app can discover it via Bonjour / NWBrowser.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import socket
import subprocess
import sys

from zeroconf import ServiceInfo
from zeroconf.asyncio import AsyncZeroconf

from squirrelops_home_sensor.subprocess_security import (
    UntrustedExecutableError,
    trusted_executable,
)

logger = logging.getLogger("squirrelops_home_sensor")

# Standard private LAN ranges (RFC 1918).
_LAN_NETWORKS = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)

# CGNAT range (RFC 6598) — used by Tailscale, carrier NAT, etc.
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")


def _is_lan_ip(addr: str) -> bool:
    """Return True if *addr* is a standard private LAN address.

    Excludes CGNAT/Tailscale (``100.64.0.0/10``), link-local, and loopback
    so that VPN interfaces are not preferred over real LAN interfaces.
    """
    try:
        ip = ipaddress.IPv4Address(addr)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local:
        return False
    if ip in _CGNAT_NETWORK:
        return False
    return any(ip in net for net in _LAN_NETWORKS)


def _collect_interface_ips() -> list[str]:
    """Collect all IPv4 addresses from network interfaces using OS tools.

    Uses ``ifconfig`` on macOS and ``ip -4 addr`` on Linux. Returns physical
    interface addresses only. Host-route virtual IPs owned by ``lo0`` must
    never become the advertised sensor API address.
    """
    import re

    ips: list[str] = []
    try:
        if sys.platform == "darwin":
            result = subprocess.run(
                [trusted_executable("ifconfig")],
                capture_output=True,
                text=True,
                timeout=5,
            )
            current_interface: str | None = None
            for line in result.stdout.splitlines():
                if line and not line[0].isspace() and ":" in line:
                    current_interface = line.split(":", 1)[0]
                if current_interface == "lo0":
                    continue
                match = re.search(r"\binet (\d+\.\d+\.\d+\.\d+)", line)
                if match and not match.group(1).startswith("127."):
                    ips.append(match.group(1))
        else:
            result = subprocess.run(
                [trusted_executable("ip"), "-4", "-o", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            for line in result.stdout.splitlines():
                match = re.search(
                    r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)",
                    line,
                )
                if not match:
                    continue
                interface = match.group(1).split("@", 1)[0]
                address = match.group(2)
                if interface != "lo" and not address.startswith("127."):
                    ips.append(address)
    except UntrustedExecutableError:
        # Degrade, but never at debug level. An interface probe is best effort;
        # a host whose ifconfig cannot be trusted is not a debug detail.
        logger.error(
            "Could not enumerate interfaces for mDNS: no trusted interface "
            "tool on this host",
            exc_info=True,
        )
    except (OSError, subprocess.SubprocessError):
        logger.debug("Could not enumerate interfaces for mDNS", exc_info=True)

    return ips


def _get_local_ip(preferred_ip: str | None = None) -> str:
    """Pick the best local IP for mDNS advertisement.

    A route-selected RFC 1918 address supplied by the sensor runtime wins.
    This is the address the API actually uses to reach the LAN and cannot be a
    loopback-owned mimic address. Interface enumeration remains as a fallback.

    Enumerates all network interfaces and prefers standard private LAN
    addresses (``10.x``, ``172.16-31.x``, ``192.168.x``) over VPN/CGNAT
    addresses (Tailscale ``100.x``).  Falls back to the UDP-to-8.8.8.8
    trick, then ``127.0.0.1``.
    """
    if preferred_ip and _is_lan_ip(preferred_ip):
        return preferred_ip

    lan_ips: list[str] = []
    other_private_ips: list[str] = []

    for addr in _collect_interface_ips():
        if _is_lan_ip(addr):
            lan_ips.append(addr)
        else:
            try:
                ip = ipaddress.IPv4Address(addr)
                if ip.is_private and not ip.is_loopback:
                    other_private_ips.append(addr)
            except ValueError:
                pass

    if lan_ips:
        chosen = lan_ips[0]
        logger.debug("mDNS: selected LAN IP %s (candidates: %s)", chosen, lan_ips)
        return chosen

    if other_private_ips:
        chosen = other_private_ips[0]
        logger.debug("mDNS: no LAN IP found, using private IP %s", chosen)
        return chosen

    # Fallback: UDP socket trick (may return CGNAT/VPN IP, but better than nothing)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        logger.debug("mDNS: using UDP-detected IP %s", ip)
        return ip
    except Exception:
        return "127.0.0.1"


def _get_mdns_hostname() -> str:
    """Return the machine's mDNS hostname (e.g. ``office-mac.local.``).

    On macOS, uses ``scutil --get LocalHostName`` which returns the Bonjour
    name.  On Linux, falls back to the short hostname.  The result always
    ends with ``.local.`` so it can be used as the SRV target in DNS-SD.
    """
    if sys.platform == "darwin":
        try:
            result = subprocess.run(
                [trusted_executable("scutil"), "--get", "LocalHostName"],
                capture_output=True, text=True, timeout=5,
            )
            name = result.stdout.strip()
            if name:
                return f"{name}.local."
        except UntrustedExecutableError:
            logger.error(
                "Could not read the macOS Bonjour hostname: no trusted scutil "
                "on this host",
                exc_info=True,
            )
        except (OSError, subprocess.SubprocessError):
            logger.debug("Could not read the macOS Bonjour hostname", exc_info=True)

    # Fallback: short hostname
    name = socket.gethostname().split(".")[0]
    return f"{name}.local."


class ServiceAdvertiser:
    """Advertise the sensor over mDNS/DNS-SD.

    Parameters
    ----------
    name:
        Human-readable sensor name (e.g. ``"SquirrelOps Sensor"``).
    port:
        TCP port the sensor API is listening on.
    address:
        The LAN address the API listens on. When given, exactly this address
        is advertised; the interface heuristics below are only for an API
        that listens on every address.
    """

    service_type = "_squirrelops._tcp.local."

    def __init__(
        self,
        name: str,
        port: int,
        *,
        preferred_ip: str | None = None,
        address: str | None = None,
    ) -> None:
        self.name = name
        self.port = port
        self.preferred_ip = preferred_ip
        self.address = address
        self._zeroconf: AsyncZeroconf | None = None
        self._info: ServiceInfo | None = None
        self._helper = None

    async def start(self) -> None:
        """Register the service on the local network."""
        ip = self.address or _get_local_ip(self.preferred_ip)
        server = _get_mdns_hostname()
        helper_socket = os.environ.get("SQUIRRELOPS_NETWORK_HELPER_SOCKET", "")
        if helper_socket:
            from squirrelops_home_sensor.privileged.linux_sidecar import (
                LinuxNetworkHelperClient,
            )

            helper = LinuxNetworkHelperClient(helper_socket)
            try:
                if await helper.register_mdns(
                    registration_id="sensor",
                    virtual_ip=ip,
                    port=self.port,
                    service_type=self.service_type,
                    hostname=server.rstrip(".").removesuffix(".local"),
                    instance_name=self.name,
                    properties={"name": self.name},
                ):
                    self._helper = helper
                    logger.info("mDNS: delegated sensor advertisement to Linux helper")
                    return
                logger.warning("mDNS: Linux helper rejected sensor advertisement")
            except Exception:
                logger.warning(
                    "mDNS: Linux helper advertisement failed; continuing without it",
                    exc_info=True,
                )
            return
        self._info = ServiceInfo(
            type_=self.service_type,
            name=f"{self.name}.{self.service_type}",
            server=server,
            addresses=[
                socket.inet_pton(
                    socket.AF_INET6 if ":" in ip else socket.AF_INET, ip
                )
            ],
            port=self.port,
            properties={"name": self.name},
        )
        try:
            self._zeroconf = AsyncZeroconf()
            await self._zeroconf.async_register_service(self._info)
            logger.info(
                "mDNS: advertising %s on %s:%d (server=%s)",
                self.name,
                ip,
                self.port,
                server,
            )
        except Exception as exc:
            logger.warning(
                "mDNS: failed to register service (%s); sensor will run without mDNS discovery",
                exc,
            )
            if self._zeroconf is not None:
                await self._zeroconf.async_close()
            self._zeroconf = None

    async def stop(self) -> None:
        """Unregister the service and close the responder."""
        if self._helper is not None:
            await self._helper.unregister_mdns("sensor")
            self._helper = None
            return
        if self._zeroconf is None:
            return

        await self._zeroconf.async_unregister_service(self._info)
        await self._zeroconf.async_close()
        logger.info("mDNS: stopped advertising")


class NoAdvertisement:
    """Stands in for the advertiser when the API has no LAN address to offer.

    Advertising an address the API does not listen on would send every
    discovering app to a refused connection.
    """

    def __init__(self, reason: str) -> None:
        self.reason = reason

    async def start(self) -> None:
        logger.info("mDNS: not advertising the sensor: %s", self.reason)

    async def stop(self) -> None:
        return None
