"""SSDP/UPnP device discovery scanner.

Sends M-SEARCH multicast to discover UPnP devices on the local network,
then fetches device description XML from LOCATION URLs to extract
friendly names, manufacturers, and model information.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
from dataclasses import dataclass
from urllib.parse import urlparse

import defusedxml.ElementTree as ElementTree
import httpx
from defusedxml.common import DefusedXmlException

from squirrelops_home_sensor.network.upnp_igd import (
    IDENTITY_ENCODING_HEADERS,
    BodyRefusedError,
    GatewayDiscovery,
    WanConnectionService,
    parse_igd_description,
    read_bounded_body,
)

logger = logging.getLogger(__name__)

SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900
UPNP_NS = "urn:schemas-upnp-org:device-1-0"
MAX_SSDP_RESPONSES = 256
MAX_SSDP_DATAGRAM = 4096
MAX_LOCATION_URLS = 64
MAX_XML_BYTES = 1024 * 1024
# A gateway usually announces one or two description documents (root and
# per-service). The exposure audit fetches at most this many from it.
MAX_GATEWAY_LOCATIONS = 8

M_SEARCH_REQUEST = (
    "M-SEARCH * HTTP/1.1\r\n"
    f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
    "MAN: \"ssdp:discover\"\r\n"
    "MX: 2\r\n"
    "ST: ssdp:all\r\n"
    "\r\n"
)


@dataclass(frozen=True)
class SSDPResult:
    """Result from SSDP/UPnP discovery for a single device."""

    ip: str
    friendly_name: str | None = None
    manufacturer: str | None = None
    model_name: str | None = None
    server_header: str | None = None


def parse_ssdp_response(raw: str, source_ip: str) -> dict | None:
    """Parse an SSDP M-SEARCH response into a dict of header values.

    Returns None if the response is missing a LOCATION header (required).
    """
    if not raw.strip():
        return None

    headers: dict[str, str] = {}
    for line in raw.split("\r\n"):
        if ":" in line and not line.startswith("HTTP/"):
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()

    location = headers.get("location")
    if not location:
        return None

    return {
        "location": location,
        "server": headers.get("server"),
        "usn": headers.get("usn"),
        "st": headers.get("st"),
        "source_ip": source_ip,
    }


def parse_upnp_xml(xml_text: str) -> dict | None:
    """Parse a UPnP device description XML and extract device metadata.

    Returns None if the XML is malformed or has no <device> element.
    """
    if not xml_text.strip():
        return None

    try:
        root = ElementTree.fromstring(xml_text)
    except (ElementTree.ParseError, DefusedXmlException):
        return None

    # Try with UPnP namespace first, then without
    device = root.find(f"{{{UPNP_NS}}}device")
    if device is None:
        device = root.find("device")
    if device is None:
        return None

    def _text(tag: str) -> str | None:
        # Try namespaced, then bare
        el = device.find(f"{{{UPNP_NS}}}{tag}")
        if el is None:
            el = device.find(tag)
        return el.text if el is not None and el.text else None

    return {
        "friendly_name": _text("friendlyName"),
        "manufacturer": _text("manufacturer"),
        "model_name": _text("modelName"),
        "model_number": _text("modelNumber"),
    }


class SSDPScanner:
    """SSDP/UPnP device discovery scanner.

    Sends M-SEARCH multicast, collects responses, fetches device
    description XMLs, and returns rich device metadata.

    Parameters
    ----------
    collect_timeout:
        Seconds to collect SSDP responses.
    xml_fetch_timeout:
        Seconds to wait for each XML fetch.
    multicast_interface_ip:
        The sensor's verified LAN address. The M-SEARCH leaves from it
        (``IP_MULTICAST_IF``) rather than following the multicast route, which
        points into the tunnel while a VPN is up. Applies to the local path;
        the Linux sidecar sends from the host's own namespace.
    """

    def __init__(
        self,
        collect_timeout: float = 3.0,
        xml_fetch_timeout: float = 2.0,
        *,
        http_transport: httpx.AsyncBaseTransport | None = None,
        multicast_interface_ip: str | None = None,
    ) -> None:
        self._collect_timeout = collect_timeout
        self._xml_fetch_timeout = xml_fetch_timeout
        self._http_transport = http_transport
        self._multicast_interface_ip = multicast_interface_ip

    async def scan(self) -> list[SSDPResult]:
        """Send M-SEARCH and return discovered device results."""
        # Send M-SEARCH and collect raw responses
        responses = await self._send_msearch()

        # Parse responses and deduplicate LOCATION URLs
        parsed: list[dict] = []
        seen_locations: set[str] = set()
        for raw, source_ip in responses:
            result = parse_ssdp_response(raw, source_ip)
            if (
                result
                and result["location"] not in seen_locations
                and self._is_safe_location_url(result["location"], result["source_ip"])
            ):
                seen_locations.add(result["location"])
                parsed.append(result)
                if len(parsed) >= MAX_LOCATION_URLS:
                    break

        # Fetch and parse XML descriptions
        results: list[SSDPResult] = []
        xml_cache: dict[str, dict | None] = {}

        async with self._http_client() as client:
            for resp in parsed:
                location = resp["location"]
                if location not in xml_cache:
                    xml_cache[location] = await self._fetch_xml(
                        client, location, resp["source_ip"]
                    )

                xml_data = xml_cache[location]
                source_ip = resp["source_ip"]

                if xml_data:
                    results.append(SSDPResult(
                        ip=source_ip,
                        friendly_name=xml_data.get("friendly_name"),
                        manufacturer=xml_data.get("manufacturer"),
                        model_name=xml_data.get("model_name"),
                        server_header=resp.get("server"),
                    ))
                else:
                    # No XML but we still have server header
                    results.append(SSDPResult(
                        ip=source_ip,
                        server_header=resp.get("server"),
                    ))

        # Deduplicate by IP (keep the richest result)
        by_ip: dict[str, SSDPResult] = {}
        for r in results:
            existing = by_ip.get(r.ip)
            if existing is None or (r.friendly_name and not existing.friendly_name):
                by_ip[r.ip] = r
        return list(by_ip.values())

    async def gateway_services(self, gateway_ip: str) -> GatewayDiscovery:
        """The UPnP WAN connection services the gateway itself announces.

        Used by the internet exposure audit. Only SSDP answers sent from the
        gateway address count, and only description documents on that same
        address are fetched (``_is_safe_location_url`` pins each LOCATION to
        its responder). Other devices that claim to be an Internet Gateway
        Device are ignored without a request, but they are counted: a LAN that
        answers while the gateway stays silent is a gateway without UPnP, and
        a LAN where nobody answers is one the sensor could not hear.

        A description the gateway offered but the sensor could not read in
        full is counted in ``descriptions_unread``: a LOCATION it will not
        fetch or that is past ``MAX_GATEWAY_LOCATIONS``, a failed or refused
        fetch, XML that does not parse, a document that is not a UPnP device
        description (a maintenance or login page), or a declared WAN
        connection service it cannot use, such as one without a control URL.
        That is "could not look", never "no UPnP". Usable services from a
        partly readable description are still returned. Only a well-formed
        UPnP device description that declares no WAN connection service says
        the gateway offers none (``parse_igd_description``).
        """
        responses = await self._send_msearch()
        responders = {source_ip for _, source_ip in responses}
        locations: list[str] = []
        unread: set[str] = set()
        answered_without_location = False
        for raw, source_ip in responses:
            if source_ip != gateway_ip:
                continue
            parsed = parse_ssdp_response(raw, source_ip)
            if parsed is None:
                # No LOCATION: the answer offers no description to read.
                answered_without_location = True
                continue
            location = parsed["location"]
            if location in locations or location in unread:
                continue
            if not self._is_safe_location_url(location, gateway_ip):
                logger.info("Gateway offered a UPnP description the sensor will not fetch")
                unread.add(location)
                continue
            if len(locations) >= MAX_GATEWAY_LOCATIONS:
                unread.add(location)
                continue
            locations.append(location)

        services: list[WanConnectionService] = []
        async with self._http_client() as client:
            for location in locations:
                text = await self._fetch_text(client, location, gateway_ip)
                found = parse_igd_description(text, location) if text is not None else None
                if found is None or not found.complete:
                    unread.add(location)
                if found is None:
                    continue
                for service in found.services:
                    if service not in services:
                        services.append(service)
        if answered_without_location and not locations and not unread:
            # The gateway answered the search but offered nothing to read:
            # that says the sensor could not look, not that UPnP is off.
            unread.add("<no LOCATION>")
        if unread:
            logger.warning(
                "Could not read %d UPnP description(s) the gateway offered", len(unread)
            )
        return GatewayDiscovery(
            services=tuple(services),
            responders=len(responders),
            gateway_answered=gateway_ip in responders,
            descriptions_unread=len(unread),
        )

    def _http_client(self) -> httpx.AsyncClient:
        # UPnP devices commonly use self-signed certificates. The request sends
        # no secrets, is pinned to the UDP responder's private IP, and cannot
        # follow redirects, so PKI identity is not the trust boundary here.
        # Identity encoding: a compressed answer is refused unread
        # (``read_bounded_body``), so MAX_XML_BYTES bounds what is kept.
        return httpx.AsyncClient(  # nosec B501
            timeout=self._xml_fetch_timeout,
            verify=False,
            follow_redirects=False,
            trust_env=False,
            headers=IDENTITY_ENCODING_HEADERS,
            transport=self._http_transport,
        )

    async def _send_msearch(self) -> list[tuple[str, str]]:
        """Send M-SEARCH multicast and collect responses.

        Returns list of (raw_response, source_ip) tuples.
        """
        helper_socket = os.environ.get("SQUIRRELOPS_NETWORK_HELPER_SOCKET", "")
        if helper_socket:
            from squirrelops_home_sensor.privileged.linux_sidecar import (
                LinuxNetworkHelperClient,
            )

            return await LinuxNetworkHelperClient(helper_socket).ssdp_msearch(
                self._collect_timeout
            )
        return await self._send_msearch_local()

    async def _send_msearch_local(self) -> list[tuple[str, str]]:
        """Run the bounded multicast exchange in the current namespace."""
        responses: list[tuple[str, str]] = []

        try:
            sock = self._open_msearch_socket()
        except OSError:
            # Never fall back to the default route: with a VPN up it carries
            # the search into the tunnel, where no LAN device can answer.
            logger.warning(
                "Cannot send multicast from the LAN address; not sending M-SEARCH",
                exc_info=True,
            )
            return responses

        try:
            sock.settimeout(0)

            sock.sendto(M_SEARCH_REQUEST.encode(), (SSDP_ADDR, SSDP_PORT))

            loop = asyncio.get_running_loop()
            deadline = loop.time() + self._collect_timeout

            while loop.time() < deadline:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    break
                try:
                    data, addr = await asyncio.wait_for(
                        loop.run_in_executor(None, lambda: sock.recvfrom(MAX_SSDP_DATAGRAM)),
                        timeout=min(remaining, 0.5),
                    )
                    responses.append((data.decode("utf-8", errors="replace"), addr[0]))
                    if len(responses) >= MAX_SSDP_RESPONSES:
                        break
                except (TimeoutError, OSError):
                    continue

            sock.close()
        except OSError:
            logger.warning("Failed to send SSDP M-SEARCH", exc_info=True)

        logger.info("SSDP collected %d responses", len(responses))
        return responses

    def _open_msearch_socket(self) -> socket.socket:
        """A UDP socket for the M-SEARCH, pinned to the LAN address if known."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if self._multicast_interface_ip:
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    socket.IP_MULTICAST_IF,
                    socket.inet_aton(self._multicast_interface_ip),
                )
        except OSError:
            sock.close()
            raise
        return sock

    @staticmethod
    def _is_safe_location_url(url: str, source_ip: str) -> bool:
        """Validate that an SSDP LOCATION URL is safe to fetch.

        The URL must point directly to the private IPv4 address that sent the
        UDP response. Disallowing DNS and redirects prevents re-resolution,
        rebinding, and pivots from an untrusted SSDP datagram to another host.
        """
        try:
            parsed = urlparse(url)
        except Exception:
            return False

        if parsed.scheme not in ("http", "https"):
            return False
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            return False

        hostname = parsed.hostname
        if not hostname:
            return False

        try:
            target = ipaddress.ip_address(hostname)
            source = ipaddress.ip_address(source_ip)
            _ = parsed.port
        except (ValueError, TypeError):
            return False
        return (
            target.version == 4
            and target == source
            and target.is_private
            and not target.is_loopback
            and not target.is_link_local
            and not target.is_multicast
            and not target.is_unspecified
        )

    async def _fetch_xml(
        self, client: httpx.AsyncClient, url: str, source_ip: str
    ) -> dict | None:
        """Fetch and parse a UPnP device description XML.

        Validates the URL against SSRF before fetching.
        """
        text = await self._fetch_text(client, url, source_ip)
        return parse_upnp_xml(text) if text is not None else None

    async def _fetch_text(
        self, client: httpx.AsyncClient, url: str, source_ip: str
    ) -> str | None:
        """Fetch a bounded description document from a validated LOCATION."""
        if not self._is_safe_location_url(url, source_ip):
            logger.warning("Blocked SSDP LOCATION fetch to non-local URL: %s", url)
            return None

        try:
            async with client.stream(
                "GET", url, headers=IDENTITY_ENCODING_HEADERS, follow_redirects=False
            ) as resp:
                resp.raise_for_status()
                body = await read_bounded_body(resp, MAX_XML_BYTES)
            return body.decode("utf-8", errors="replace")
        except BodyRefusedError as exc:
            logger.debug("Refused UPnP XML from %s: %s", url, exc)
            return None
        except Exception:
            logger.debug("Failed to fetch UPnP XML from %s", url, exc_info=True)
            return None
