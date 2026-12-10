"""Read a router's UPnP port mapping table, and nothing else.

The internet exposure audit asks the gateway which ports it forwards from the
internet. A UPnP Internet Gateway Device (IGD) lists its mappings through the
``GetGenericPortMappingEntry`` action of its ``WANIPConnection`` or
``WANPPPConnection`` service, one index at a time, until it answers with the
"array index invalid" fault.

This module is control surface (squirrelops/docs/home-specs/2026-12-02-internet-exposure-audit.md):

- It only reads. ``GetGenericPortMappingEntry`` is the one SOAP action it can
  build. It never sends ``AddPortMapping`` or ``DeletePortMapping``, and it
  never asks for ``GetExternalIPAddress``: the household's public address is
  not needed and is not collected.
- It talks only to the gateway. A control URL whose host is not the gateway's
  IPv4 literal is refused before any request is made, and redirects are not
  followed.
- Every response is bounded (``MAX_SOAP_BYTES``) and parsed with
  ``defusedxml``. Requests ask for identity encoding and a compressed answer
  is refused unread, so the bound holds for the bytes kept, not only the
  bytes on the wire (``read_bounded_body``). The table read stops at
  ``MAX_MAPPING_ENTRIES``.
- Text a device chose (the mapping description) is untrusted. It is cut to
  ``MAX_DESCRIPTION_CHARS`` and stripped of control characters here.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass, replace
from urllib.parse import urljoin, urlparse, urlsplit

import defusedxml.ElementTree as ElementTree
import httpx
from defusedxml.common import DefusedXmlException

logger = logging.getLogger(__name__)

GET_ENTRY_ACTION = "GetGenericPortMappingEntry"

UPNP_DEVICE_NAMESPACE = "urn:schemas-upnp-org:device-1-0"
IGD_DEVICE_TYPES: frozenset[str] = frozenset({
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
})
WAN_CONNECTION_SERVICES: tuple[str, ...] = (
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
)
# Any version of these is a WAN connection service: one the reader does not
# know still means the gateway may be forwarding ports through it.
WAN_CONNECTION_FAMILIES: tuple[str, ...] = (
    "urn:schemas-upnp-org:service:WANIPConnection",
    "urn:schemas-upnp-org:service:WANPPPConnection",
)
# A UPnP service type names its domain, type, and version:
# urn:<domain>:service:<type>:<version>. One that does not is not recognized.
_SERVICE_TYPE_RE = re.compile(r"urn:[A-Za-z0-9.-]+:service:([A-Za-z0-9_.-]{1,64}):[0-9]+")
# A service of either type, under any domain or capitalisation, is a WAN
# connection service the reader may not be able to use.
_WAN_CONNECTION_TYPE_NAMES = frozenset({"wanipconnection", "wanpppconnection"})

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
    """A gateway's WAN connection service and its absolute control URL.

    ``identity`` names the service in the exposure ledger, so the forwards
    each WAN connection lists are kept apart (``wan_service_identity``). It
    defaults to the service family and the control URL's path;
    ``distinct_identities`` widens it when two services would share one.
    """

    service_type: str
    control_url: str
    identity: str = ""

    def __post_init__(self) -> None:
        if not self.identity:
            object.__setattr__(
                self, "identity", wan_service_identity(self.service_type, self.control_url)
            )


def _service_family(service_type: str) -> str:
    """``urn:...:WANIPConnection:2`` -> ``urn:...:WANIPConnection``."""
    head, _, version = service_type.rpartition(":")
    return head if head and version.isdigit() else service_type


def wan_service_identity(service_type: str, control_url: str) -> str:
    """How the exposure ledger names a WAN connection service.

    The service family (WANIPConnection or WANPPPConnection, any version) and
    the control URL's path and query. Distinct WAN connections on one UPnP
    server must differ in one of those, or a request could not reach them
    separately, and both are fixed by the router's firmware. The host is
    always the gateway, and the port is left out because many routers' UPnP
    servers pick a new one each time they start: keying on it would make
    every forward look new after a router restart. A version is left out
    because a router that declares v1 and v2 of a service at one control URL
    serves one table through both.
    """
    family = _service_family(service_type)
    try:
        parts = urlsplit(control_url)
    except ValueError:
        return f"{family} {control_url}"
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return f"{family} {path}"


def distinct_identities(
    services: Iterable[WanConnectionService],
) -> tuple[WanConnectionService, ...]:
    """The services, with identities that tell every distinct one apart.

    Two services share a default identity only when they are reached at the
    same path on different ports or schemes, for example two UPnP servers on
    one gateway. Those, and only those, are named by their full control URL
    instead. Services at one control URL in the same family keep one identity
    because they are one table.
    """
    services = tuple(services)
    urls: dict[str, set[str]] = {}
    for service in services:
        urls.setdefault(service.identity, set()).add(service.control_url)
    return tuple(
        replace(service, identity=f"{_service_family(service.service_type)} {service.control_url}")
        if len(urls[service.identity]) > 1
        else service
        for service in services
    )


@dataclass(frozen=True)
class IgdDescription:
    """What one description document says about WAN connection services.

    ``complete`` is true only when the document is a well-formed UPnP device
    description and every WAN connection service it declares was usable.
    Only a complete description that lists no service says "this document
    offers no port mapping service". An incomplete one may hold a service the
    sensor could not use: a declared service without a control URL, a
    version the reader does not know, or one under a root device that is not
    an Internet Gateway Device.
    """

    services: tuple[WanConnectionService, ...]
    complete: bool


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
    # Description documents the gateway offered that the sensor could not
    # read in full: a LOCATION it would not fetch, a fetch that failed or was
    # refused, a document that is not a UPnP device description, or one that
    # declares a WAN connection service the sensor could not use. Any of them
    # may hold a WAN connection service, so the discovery did not see
    # everything the gateway offers.
    descriptions_unread: int = 0

    @property
    def lan_audible(self) -> bool:
        return self.responders > 0

    @property
    def complete(self) -> bool:
        """Every description the gateway offered was read."""
        return self.descriptions_unread == 0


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
    # The identity of the WAN connection service whose table listed it
    # (``WanConnectionService.identity``). The audit sets it when it merges
    # the reads; the reader leaves it empty.
    wan_service: str = ""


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

    ``wan_services`` is set on the audit's merged table: the identity of every
    WAN connection service the gateway offers, or None when the audit cannot
    be sure it saw them all (a description it could not read in full).
    """

    entries: tuple[PortMappingEntry, ...]
    complete: bool
    answered: bool
    refused: bool = False
    wan_services: tuple[str, ...] | None = None


# -- Device description --------------------------------------------------------


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(element, name: str) -> str | None:
    for child in element:
        if _local(child.tag) == name:
            return (child.text or "").strip() or None
    return None


def _is_wan_connection(service_type: str | None) -> bool:
    if service_type is None:
        return False
    if any(service_type.startswith(family + ":") for family in WAN_CONNECTION_FAMILIES):
        return True
    match = _SERVICE_TYPE_RE.fullmatch(service_type)
    return match is not None and match.group(1).lower() in _WAN_CONNECTION_TYPE_NAMES


def _is_unrecognized_service(element) -> bool:
    """A service with a control URL whose type does not say what it is.

    Its type is missing, empty, or not a UPnP service type. It may be the
    port mapping service, so a description declaring one cannot show the
    gateway offers none.
    """
    if not _child_text(element, "controlURL"):
        return False
    service_type = _child_text(element, "serviceType")
    return service_type is None or (
        not _is_wan_connection(service_type)
        and _SERVICE_TYPE_RE.fullmatch(service_type) is None
    )


def _upnp_root_device(root):
    """The root device of a well-formed UPnP device description, or None.

    Well-formed means the document element is ``root`` in the UPnP device
    namespace and it has a ``device`` child, in the same namespace, that
    names its ``deviceType``. A gateway's maintenance or login page, an error
    document, or any other XML fails this, however well-formed it is.
    """
    if root.tag != f"{{{UPNP_DEVICE_NAMESPACE}}}root":
        return None
    device = root.find(f"{{{UPNP_DEVICE_NAMESPACE}}}device")
    if device is None:
        return None
    device_type = device.find(f"{{{UPNP_DEVICE_NAMESPACE}}}deviceType")
    if device_type is None or not (device_type.text or "").strip():
        return None
    return device


def parse_igd_description(xml_text: str, location_url: str) -> IgdDescription | None:
    """Return the WAN connection services an IGD description declares.

    Returns None when the sensor cannot read the document as a UPnP device
    description: it is empty, it is not XML that ``defusedxml`` accepts, or it
    is well-formed XML of another kind (a maintenance page, an error
    document). None says nothing about what the gateway offers.

    Otherwise returns an ``IgdDescription``. It is ``complete`` with no
    services only when a well-formed UPnP device description declares no WAN
    connection service anywhere: that, and nothing else, means this document
    offers no port mapping service. A declared WAN connection service the
    sensor cannot use (no control URL, one that does not resolve, an unknown
    version or domain, or a root device that is not an InternetGatewayDevice
    v1 or v2) makes the result incomplete; the usable services are still
    returned. So does any service with a control URL whose type is missing or
    is not a UPnP service type: it could be the port mapping service.

    A document whose root lacks the UPnP namespace is still searched for an
    IGD root device and its services, so a sloppy router is read, but it is
    never complete: it cannot show that nothing else is there.

    Control URLs are resolved against ``URLBase`` when present, otherwise
    against the description's own LOCATION URL. They are not validated here:
    the reader checks each one against the gateway address before it sends
    anything.
    """
    if not xml_text.strip():
        return None
    try:
        root = ElementTree.fromstring(xml_text)
    except (ElementTree.ParseError, DefusedXmlException, ValueError):
        return None

    root_device = _upnp_root_device(root)
    well_formed = root_device is not None
    if root_device is None and _local(root.tag) == "root":
        root_device = next((child for child in root if _local(child.tag) == "device"), None)
    if root_device is None:
        return None

    service_elements = [
        element for element in root_device.iter() if _local(element.tag) == "service"
    ]
    declared = [
        element for element in service_elements
        if _is_wan_connection(_child_text(element, "serviceType"))
    ]
    unrecognized = sum(1 for element in service_elements if _is_unrecognized_service(element))
    if unrecognized:
        logger.warning(
            "A UPnP description declares %d service(s) whose type the sensor does not "
            "recognize; it cannot rule out a port mapping service", unrecognized,
        )
    is_igd = _child_text(root_device, "deviceType") in IGD_DEVICE_TYPES
    if not is_igd:
        if not well_formed:
            return None
        if declared:
            logger.warning(
                "A UPnP description declares a WAN connection service outside an "
                "Internet Gateway Device; it is not read"
            )
        return IgdDescription((), complete=not declared and not unrecognized)

    base = _child_text(root, "URLBase") or location_url
    services: list[WanConnectionService] = []
    unusable = unrecognized
    for element in declared:
        service_type = _child_text(element, "serviceType")
        control = _child_text(element, "controlURL")
        if service_type not in WAN_CONNECTION_SERVICES or not control:
            unusable += 1
            continue
        try:
            absolute = urljoin(base, control)
        except ValueError:
            unusable += 1
            continue
        service = WanConnectionService(service_type, absolute)
        if service not in services:
            services.append(service)
    if unusable > unrecognized:
        logger.warning(
            "A UPnP description declares %d WAN connection service(s) the sensor "
            "cannot read", unusable - unrecognized,
        )
    if not services and not well_formed:
        return None
    return IgdDescription(tuple(services), complete=well_formed and unusable == 0)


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


# -- Bounded bodies ------------------------------------------------------------

# Sent on every request to a LAN device. UPnP devices answer in plain XML; an
# answer encoded anyway is refused (``read_bounded_body``).
IDENTITY_ENCODING_HEADERS = {"Accept-Encoding": "identity"}


class BodyRefusedError(Exception):
    """A response body the reader will not keep: too large, or encoded."""


async def read_bounded_body(response: httpx.Response, limit: int) -> bytes:
    """Read at most ``limit`` bytes of a streamed response, exactly as sent.

    The limit must hold for the bytes the sensor keeps, not only the bytes on
    the wire. A gzip or deflate body that fits under ``limit`` on the wire can
    inflate a thousandfold, and HTTPX decodes each wire chunk whole before the
    caller sees any of it. So the request asks for identity encoding
    (``IDENTITY_ENCODING_HEADERS``), an answer with any other
    ``Content-Encoding`` is refused before a decoder runs, and the body is read
    raw, with the limit checked before each chunk is kept. Without a decoder,
    wire bytes and kept bytes are the same bytes, and no single chunk can be
    larger than the transport's own read size.
    """
    encodings = [
        token.strip().lower()
        for token in response.headers.get_list("content-encoding", split_commas=True)
    ]
    if any(token not in ("", "identity") for token in encodings):
        raise BodyRefusedError("the answer is compressed")
    declared = response.headers.get("content-length")
    if declared is not None:
        try:
            if int(declared) > limit:
                raise BodyRefusedError("the declared length is over the limit")
        except ValueError:
            pass
    body = bytearray()
    async for chunk in response.aiter_raw():
        if len(body) + len(chunk) > limit:
            raise BodyRefusedError("the answer is over the limit")
        body.extend(chunk)
    return bytes(body)


# -- Reading the table ---------------------------------------------------------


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
            headers=IDENTITY_ENCODING_HEADERS,
            transport=self._transport,
        ) as client:
            for index in range(MAX_MAPPING_ENTRIES):
                try:
                    status, body = await self._post(client, service, index)
                except BodyRefusedError as exc:
                    logger.warning("UPnP answer refused (%s); stopping the read", exc)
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
            received = await read_bounded_body(response, MAX_SOAP_BYTES)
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
