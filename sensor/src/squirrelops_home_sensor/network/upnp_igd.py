"""Read a router's UPnP port mapping table, and nothing else.

The internet exposure audit asks the gateway which ports it forwards from the
internet. A UPnP Internet Gateway Device (IGD) lists its mappings through the
``GetGenericPortMappingEntry`` action of its ``WANIPConnection`` or
``WANPPPConnection`` service, one index at a time, until it answers with the
"array index invalid" fault.

This module is control surface (docs/specs/2026-12-02-internet-exposure-audit.md):

- It only reads. ``GetGenericPortMappingEntry`` is the one SOAP action it can
  build. It never sends ``AddPortMapping`` or ``DeletePortMapping``, and it
  never asks for ``GetExternalIPAddress``: the household's public address is
  not needed and is not collected.
- It talks only to the gateway. A control URL whose host is not the gateway's
  IPv4 literal is refused before any request is made, and redirects are not
  followed.
- Every response is bounded (``MAX_SOAP_BYTES``) and parsed with
  ``defusedxml``. The table read stops at ``MAX_MAPPING_ENTRIES``.
- Text a device chose (the mapping description) is untrusted. It is cut to
  ``MAX_DESCRIPTION_CHARS`` and stripped of control characters here.
"""

from __future__ import annotations

import ipaddress
import logging
import unicodedata
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse

import defusedxml.ElementTree as ElementTree
import httpx
from defusedxml.common import DefusedXmlException

logger = logging.getLogger(__name__)

GET_ENTRY_ACTION = "GetGenericPortMappingEntry"

IGD_DEVICE_TYPES: frozenset[str] = frozenset({
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
})
WAN_CONNECTION_SERVICES: tuple[str, ...] = (
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
)

MAX_MAPPING_ENTRIES = 256
MAX_SOAP_BYTES = 64 * 1024
MAX_DESCRIPTION_CHARS = 128
REQUEST_TIMEOUT_SECONDS = 2.0

# UPnP IGD faults that mean "there is no entry at this index": the normal end
# of the table. 713 is SpecifiedArrayIndexInvalid; some routers answer 714
# NoSuchEntryInArray instead.
_END_OF_TABLE_FAULTS = frozenset({713, 714})

_SOAP_ENVELOPE = (
    '<?xml version="1.0"?>\r\n'
    '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
    's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
    "<s:Body>"
    '<u:{action} xmlns:u="{service_type}">'
    "<NewPortMappingIndex>{index}</NewPortMappingIndex>"
    "</u:{action}>"
    "</s:Body>"
    "</s:Envelope>"
)


@dataclass(frozen=True)
class WanConnectionService:
    """A gateway's WAN connection service and its absolute control URL."""

    service_type: str
    control_url: str


@dataclass(frozen=True)
class GatewayDiscovery:
    """What one SSDP search learned about the gateway.

    ``responders`` counts the distinct LAN hosts that answered at all. Zero
    means the sensor heard nobody, which says nothing about the gateway: a
    VPN that captures multicast, a host privacy setting, or a filtering
    switch all look the same. Only when other hosts answer does a gateway
    without WAN connection services mean UPnP is off.
    """

    services: tuple[WanConnectionService, ...]
    responders: int
    gateway_answered: bool

    @property
    def lan_audible(self) -> bool:
        return self.responders > 0


@dataclass(frozen=True)
class PortMappingEntry:
    """One row of the router's port mapping table, validated."""

    protocol: str  # "tcp" or "udp"
    external_port: int
    internal_client: str  # IPv4 literal
    internal_port: int
    description: str | None
    enabled: bool
    lease_duration: int  # seconds; 0 means permanent


@dataclass(frozen=True)
class PortMappingTable:
    """The result of reading one service's table.

    ``complete`` is true only when the read ended on the router's own
    end-of-table fault and every entry parsed. Only a complete read may be
    used to conclude that a mapping went away.

    ``answered`` is true when the router gave any UPnP answer (an entry or a
    fault), which shows the gateway's IGD service is live.

    ``refused`` is true when the audit would not send the request at all,
    because the control URL or service type failed validation.
    """

    entries: tuple[PortMappingEntry, ...]
    complete: bool
    answered: bool
    refused: bool = False


# -- Device description --------------------------------------------------------


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(element, name: str) -> str | None:
    for child in element:
        if _local(child.tag) == name:
            return (child.text or "").strip() or None
    return None


def parse_igd_description(xml_text: str, location_url: str) -> list[WanConnectionService]:
    """Return the WAN connection services an IGD description declares.

    Returns an empty list unless the root device is an InternetGatewayDevice
    (v1 or v2). Control URLs are resolved against ``URLBase`` when present,
    otherwise against the description's own LOCATION URL. They are not
    validated here: the reader checks each one against the gateway address
    before it sends anything.
    """
    if not xml_text.strip():
        return []
    try:
        root = ElementTree.fromstring(xml_text)
    except (ElementTree.ParseError, DefusedXmlException, ValueError):
        return []

    root_device = next((child for child in root if _local(child.tag) == "device"), None)
    if root_device is None or _child_text(root_device, "deviceType") not in IGD_DEVICE_TYPES:
        return []

    base = _child_text(root, "URLBase") or location_url
    services: list[WanConnectionService] = []
    seen: set[tuple[str, str]] = set()
    for element in root_device.iter():
        if _local(element.tag) != "service":
            continue
        service_type = _child_text(element, "serviceType")
        control = _child_text(element, "controlURL")
        if service_type not in WAN_CONNECTION_SERVICES or not control:
            continue
        try:
            absolute = urljoin(base, control)
        except ValueError:
            continue
        key = (service_type, absolute)
        if key not in seen:
            seen.add(key)
            services.append(WanConnectionService(service_type, absolute))
    return services


def is_gateway_url(url: str, gateway_ip: str) -> bool:
    """True when ``url`` is plain HTTP(S) to the gateway's IPv4 literal.

    No host names (no DNS, no rebinding), no credentials, no fragment, and a
    valid port. Anything else is refused before a request is built.
    """
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            return False
        if not parsed.hostname:
            return False
        _ = parsed.port  # raises ValueError when out of range
        target = ipaddress.ip_address(parsed.hostname)
        gateway = ipaddress.IPv4Address(gateway_ip)
    except (ValueError, TypeError):
        return False
    return target.version == 4 and target == gateway


# -- Reading the table ---------------------------------------------------------


class _OversizedError(Exception):
    """The router's answer exceeded ``MAX_SOAP_BYTES``."""


class IGDClient:
    """Reads a gateway's UPnP port mapping table.

    Parameters
    ----------
    gateway_ip:
        The verified gateway address (``lan_context``). Every request must go
        to this address.
    timeout:
        Per-request timeout in seconds.
    transport:
        An httpx transport, injected by tests.
    """

    def __init__(
        self,
        gateway_ip: str,
        *,
        timeout: float = REQUEST_TIMEOUT_SECONDS,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._gateway_ip = gateway_ip
        self._timeout = timeout
        self._transport = transport

    async def read_port_mappings(self, service: WanConnectionService) -> PortMappingTable:
        """Read every entry with ``GetGenericPortMappingEntry``, index 0 upward."""
        if service.service_type not in WAN_CONNECTION_SERVICES:
            logger.warning("Refused to read an unexpected UPnP service type")
            return PortMappingTable((), complete=False, answered=False, refused=True)
        if not is_gateway_url(service.control_url, self._gateway_ip):
            logger.warning("Refused a UPnP control URL that is not on the gateway")
            return PortMappingTable((), complete=False, answered=False, refused=True)

        entries: list[PortMappingEntry] = []
        answered = False
        all_parsed = True

        # Routers commonly serve IGD over HTTP; the few that use HTTPS present
        # self-signed certificates. The request is pinned to the verified
        # gateway literal, carries no secret, and cannot follow a redirect, so
        # PKI identity is not the trust boundary here (as for SSDP LOCATION).
        async with httpx.AsyncClient(  # nosec B501
            timeout=self._timeout,
            verify=False,
            follow_redirects=False,
            trust_env=False,
            transport=self._transport,
        ) as client:
            for index in range(MAX_MAPPING_ENTRIES):
                try:
                    status, body = await self._post(client, service, index)
                except _OversizedError:
                    logger.warning("UPnP answer exceeded %d bytes; stopping the read", MAX_SOAP_BYTES)
                    return PortMappingTable(tuple(entries), False, answered)
                except httpx.HTTPError as exc:
                    logger.info("UPnP mapping read stopped: %s", type(exc).__name__)
                    return PortMappingTable(tuple(entries), False, answered)

                if 300 <= status < 400:
                    logger.warning("UPnP control URL answered with a redirect; not followed")
                    return PortMappingTable(tuple(entries), False, answered)

                fault = _fault_code(body)
                if fault is not None:
                    answered = True
                    if fault in _END_OF_TABLE_FAULTS:
                        return PortMappingTable(tuple(entries), all_parsed, True)
                    logger.info("UPnP mapping read stopped on fault %d", fault)
                    return PortMappingTable(tuple(entries), False, True)

                if status != 200:
                    logger.info("UPnP mapping read stopped on HTTP %d", status)
                    return PortMappingTable(tuple(entries), False, answered)

                entry = _parse_entry(body)
                if entry is None:
                    all_parsed = False
                    logger.info("Skipped a malformed UPnP mapping entry at index %d", index)
                    continue
                answered = True
                entries.append(entry)

        logger.warning("UPnP mapping table has more than %d entries", MAX_MAPPING_ENTRIES)
        return PortMappingTable(tuple(entries), False, answered)

    async def _post(
        self,
        client: httpx.AsyncClient,
        service: WanConnectionService,
        index: int,
    ) -> tuple[int, str]:
        body = _SOAP_ENVELOPE.format(
            action=GET_ENTRY_ACTION, service_type=service.service_type, index=index
        )
        headers = {
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": f'"{service.service_type}#{GET_ENTRY_ACTION}"',
        }
        async with client.stream(
            "POST",
            service.control_url,
            content=body.encode("utf-8"),
            headers=headers,
            follow_redirects=False,
        ) as response:
            declared = response.headers.get("content-length")
            if declared is not None:
                try:
                    if int(declared) > MAX_SOAP_BYTES:
                        raise _OversizedError
                except ValueError:
                    pass
            received = bytearray()
            async for chunk in response.aiter_bytes():
                received.extend(chunk)
                if len(received) > MAX_SOAP_BYTES:
                    raise _OversizedError
            return response.status_code, received.decode("utf-8", errors="replace")


def _parse_xml(body: str):
    if not body.strip():
        return None
    try:
        return ElementTree.fromstring(body)
    except (ElementTree.ParseError, DefusedXmlException, ValueError):
        return None


def _fault_code(body: str) -> int | None:
    """The UPnP ``errorCode`` of a SOAP fault, or None when it is not one."""
    root = _parse_xml(body)
    if root is None:
        return None
    for element in root.iter():
        if _local(element.tag) == "UPnPError":
            code = _child_text(element, "errorCode")
            try:
                return int(code) if code is not None else -1
            except ValueError:
                return -1
    return None


def _parse_entry(body: str) -> PortMappingEntry | None:
    root = _parse_xml(body)
    if root is None:
        return None
    response = next(
        (
            element for element in root.iter()
            if _local(element.tag) == f"{GET_ENTRY_ACTION}Response"
        ),
        None,
    )
    if response is None:
        return None
    fields = {_local(child.tag): (child.text or "").strip() for child in response}

    protocol = fields.get("NewProtocol", "").lower()
    if protocol not in ("tcp", "udp"):
        return None
    external_port = _port(fields.get("NewExternalPort"))
    internal_port = _port(fields.get("NewInternalPort"))
    if external_port is None or internal_port is None:
        return None
    try:
        client = ipaddress.IPv4Address(fields.get("NewInternalClient", ""))
    except ValueError:
        return None
    lease = _non_negative(fields.get("NewLeaseDuration")) or 0
    enabled = fields.get("NewEnabled", "1").strip().lower() not in ("0", "false", "no")
    return PortMappingEntry(
        protocol=protocol,
        external_port=external_port,
        internal_client=client.compressed,
        internal_port=internal_port,
        description=clean_description(fields.get("NewPortMappingDescription")),
        enabled=enabled,
        lease_duration=lease,
    )


def _port(raw: str | None) -> int | None:
    value = _non_negative(raw)
    return value if value is not None and 0 < value < 65536 else None


def _non_negative(raw: str | None) -> int | None:
    if raw is None or not raw.isdigit():
        return None
    try:
        return int(raw)
    except ValueError:
        return None


def clean_description(raw: str | None) -> str | None:
    """Bound and sanitise device-chosen text: no control characters, short."""
    if not raw:
        return None
    # Whitespace controls (newline, tab) become spaces; every other control
    # or format character, bidi overrides included, is dropped.
    text = "".join(
        " " if char.isspace() else char
        for char in raw
        if char.isspace() or unicodedata.category(char)[0] != "C"
    )
    # The rest of an escape sequence ("[31m") stays as inert text once ESC is
    # gone; the app renders the description as plain text only.
    text = " ".join(text.split())[:MAX_DESCRIPTION_CHARS]
    return text or None
