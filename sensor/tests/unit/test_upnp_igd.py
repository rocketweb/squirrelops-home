"""Reading a router's UPnP port mapping table (internet exposure audit).

The client may only read. Every request it sends is a
GetGenericPortMappingEntry SOAP call to the gateway, and nothing else is ever
sent: no AddPortMapping, no DeletePortMapping, no GetExternalIPAddress.
Fixtures use documentation addresses only (RFC 5737).
"""

from __future__ import annotations

import gzip
import tracemalloc

import httpx
import pytest

from squirrelops_home_sensor.network.upnp_igd import (
    GET_ENTRY_ACTION,
    MAX_DESCRIPTION_CHARS,
    MAX_MAPPING_ENTRIES,
    MAX_SOAP_BYTES,
    IGDClient,
    WanConnectionService,
    distinct_identities,
    is_gateway_url,
    parse_igd_description,
    wan_service_identity,
)
from tests.http_streams import StreamingMockTransport

GATEWAY = "192.0.2.1"
WANIP_V1 = "urn:schemas-upnp-org:service:WANIPConnection:1"
WANIP_V2 = "urn:schemas-upnp-org:service:WANIPConnection:2"
WANPPP_V1 = "urn:schemas-upnp-org:service:WANPPPConnection:1"


def _description(device_type: str, services: list[tuple[str, str]], url_base: str = "") -> str:
    service_xml = "".join(
        f"<service><serviceType>{stype}</serviceType>"
        f"<serviceId>urn:upnp-org:serviceId:X</serviceId>"
        f"<controlURL>{control}</controlURL></service>"
        for stype, control in services
    )
    base = f"<URLBase>{url_base}</URLBase>" if url_base else ""
    return f"""<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  {base}
  <device>
    <deviceType>{device_type}</deviceType>
    <friendlyName>Example Router</friendlyName>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>
        <controlURL>/ctl/L3F</controlURL>
      </service>
    </serviceList>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
            <serviceList>{service_xml}</serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>"""


IGD_V1 = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
IGD_V2 = "urn:schemas-upnp-org:device:InternetGatewayDevice:2"


def _entry_response(
    service_type: str,
    *,
    external_port: int = 2222,
    protocol: str = "TCP",
    internal_port: int = 22,
    client: str = "192.0.2.20",
    enabled: str = "1",
    description: str = "nas ssh",
    lease: str = "0",
) -> str:
    return f"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
  s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>
<u:GetGenericPortMappingEntryResponse xmlns:u="{service_type}">
<NewRemoteHost></NewRemoteHost>
<NewExternalPort>{external_port}</NewExternalPort>
<NewProtocol>{protocol}</NewProtocol>
<NewInternalPort>{internal_port}</NewInternalPort>
<NewInternalClient>{client}</NewInternalClient>
<NewEnabled>{enabled}</NewEnabled>
<NewPortMappingDescription>{description}</NewPortMappingDescription>
<NewLeaseDuration>{lease}</NewLeaseDuration>
</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"""


def _fault(code: int, text: str = "SpecifiedArrayIndexInvalid") -> str:
    return f"""<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
  s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>
<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>
<detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
<errorCode>{code}</errorCode><errorDescription>{text}</errorDescription>
</UPnPError></detail></s:Fault></s:Body></s:Envelope>"""


class Router:
    """A fake gateway that records every request it receives."""

    def __init__(self, service_type: str, entries: list[str], *, end: httpx.Response | None = None):
        self.service_type = service_type
        self.entries = entries
        self.end = end or httpx.Response(500, text=_fault(713))
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        body = request.content.decode()
        start = body.index("<NewPortMappingIndex>") + len("<NewPortMappingIndex>")
        index = int(body[start:body.index("</NewPortMappingIndex>")])
        if index < len(self.entries):
            return httpx.Response(200, text=self.entries[index])
        return self.end

    def client(self) -> IGDClient:
        return IGDClient(GATEWAY, transport=StreamingMockTransport(self.handler))

    @property
    def actions(self) -> list[str]:
        return [request.headers.get("soapaction", "") for request in self.requests]


def _service(service_type: str = WANIP_V1, control: str = f"http://{GATEWAY}:5000/ctl/IPConn"):
    return WanConnectionService(service_type=service_type, control_url=control)


# -- Device description ------------------------------------------------------


class TestParseDescription:
    def test_finds_the_wan_ip_connection_on_igd_v1(self) -> None:
        xml = _description(IGD_V1, [(WANIP_V1, "/ctl/IPConn")])
        found = parse_igd_description(xml, f"http://{GATEWAY}:5000/rootDesc.xml")
        assert found is not None and found.complete
        assert found.services == (_service(WANIP_V1, f"http://{GATEWAY}:5000/ctl/IPConn"),)

    def test_finds_v2_and_ppp_services_and_honours_url_base(self) -> None:
        xml = _description(
            IGD_V2,
            [(WANIP_V2, "ctl/IP"), (WANPPP_V1, "/ctl/PPP")],
            url_base=f"http://{GATEWAY}:49000/",
        )
        found = parse_igd_description(xml, f"http://{GATEWAY}:1900/desc.xml")
        assert found is not None and found.complete
        assert found.services == (
            _service(WANIP_V2, f"http://{GATEWAY}:49000/ctl/IP"),
            _service(WANPPP_V1, f"http://{GATEWAY}:49000/ctl/PPP"),
        )

    def test_a_upnp_description_without_a_wan_service_offers_nothing(self) -> None:
        """The one answer that means "no port mapping service here"."""
        for device_type in (IGD_V1, "urn:schemas-upnp-org:device:MediaServer:1"):
            found = parse_igd_description(
                _description(device_type, []), f"http://{GATEWAY}/d.xml"
            )
            assert found is not None
            assert found.services == ()
            assert found.complete

    def test_a_wan_service_outside_an_internet_gateway_is_not_read_or_ruled_out(self) -> None:
        xml = _description(
            "urn:schemas-upnp-org:device:MediaServer:1", [(WANIP_V1, "/ctl/IPConn")]
        )
        found = parse_igd_description(xml, f"http://{GATEWAY}/d.xml")
        assert found is not None
        assert found.services == ()
        assert not found.complete

    @pytest.mark.parametrize("control", ["", "   "])
    def test_a_wan_service_without_a_control_url_is_unusable_not_absent(
        self, control: str
    ) -> None:
        xml = _description(IGD_V1, [(WANIP_V1, "/ctl/IPConn"), (WANPPP_V1, control)])
        found = parse_igd_description(xml, f"http://{GATEWAY}:5000/rootDesc.xml")
        assert found is not None
        assert found.services == (_service(WANIP_V1, f"http://{GATEWAY}:5000/ctl/IPConn"),)
        assert not found.complete

    @pytest.mark.parametrize(
        "service",
        [
            "<controlURL>/ctl/IPConn</controlURL>",
            "<serviceType></serviceType><controlURL>/ctl/IPConn</controlURL>",
            "<serviceType>WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL>",
            "<serviceType>urn:schemas-upnp-org:service:WANIPConnection</serviceType>"
            "<controlURL>/ctl/IPConn</controlURL>",
            "<serviceType>urn:schemas-upnp-org:service:wanipconnection:1</serviceType>"
            "<controlURL>/ctl/IPConn</controlURL>",
            "<serviceType>urn:dslforum-org:service:WANPPPConnection:1</serviceType>"
            "<controlURL>/ctl/PPP</controlURL>",
        ],
    )
    @pytest.mark.parametrize("device_type", [IGD_V1, "urn:schemas-upnp-org:device:MediaServer:1"])
    def test_a_service_whose_type_is_missing_or_unrecognized_is_unread_not_absent(
        self, service: str, device_type: str
    ) -> None:
        """A service with a control URL may be the port mapping service, whatever
        its declared type fails to say."""
        xml = _description(device_type, []).replace(
            "<serviceList></serviceList>", f"<serviceList><service>{service}</service></serviceList>"
        )
        found = parse_igd_description(xml, f"http://{GATEWAY}/d.xml")
        assert found is not None
        assert found.services == ()
        assert not found.complete

    def test_well_formed_services_of_other_kinds_still_leave_the_description_complete(
        self,
    ) -> None:
        xml = _description(
            IGD_V1,
            [
                (WANIP_V1, "/ctl/IPConn"),
                ("urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1", "/ctl/CmnIfCfg"),
                ("urn:schemas-wifialliance-org:service:WFAWLANConfig:1", "/ctl/WFA"),
            ],
        )
        found = parse_igd_description(xml, f"http://{GATEWAY}/d.xml")
        assert found is not None and found.complete
        assert found.services == (_service(WANIP_V1, f"http://{GATEWAY}/ctl/IPConn"),)

    def test_a_wan_service_version_the_reader_does_not_know_is_unusable_not_absent(
        self,
    ) -> None:
        xml = _description(IGD_V1, [("urn:schemas-upnp-org:service:WANIPConnection:3", "/x")])
        found = parse_igd_description(xml, f"http://{GATEWAY}/d.xml")
        assert found is not None
        assert found.services == ()
        assert not found.complete

    def test_a_description_without_the_upnp_namespace_is_read_but_never_complete(
        self,
    ) -> None:
        xml = _description(IGD_V1, [(WANIP_V1, "/ctl/IPConn")]).replace(
            ' xmlns="urn:schemas-upnp-org:device-1-0"', ""
        )
        found = parse_igd_description(xml, f"http://{GATEWAY}:5000/rootDesc.xml")
        assert found is not None
        assert found.services == (_service(WANIP_V1, f"http://{GATEWAY}:5000/ctl/IPConn"),)
        assert not found.complete

    @pytest.mark.parametrize("xml", ["", "<root", "<!DOCTYPE x [<!ENTITY a 'b'>]><root/>"])
    def test_malformed_or_hostile_xml_is_unreadable_not_empty(self, xml: str) -> None:
        """None means "could not read", which the audit must not take for
        "this gateway offers no WAN service" (an empty list)."""
        assert parse_igd_description(xml, f"http://{GATEWAY}/d.xml") is None

    @pytest.mark.parametrize(
        "xml",
        [
            # A gateway's maintenance or login page, served as XHTML.
            '<?xml version="1.0"?><html xmlns="http://www.w3.org/1999/xhtml">'
            "<head><title>Router maintenance</title></head>"
            "<body><p>Firmware update in progress.</p></body></html>",
            "<html><body><p>Please log in</p></body></html>",
            # Well-formed XML that is not a UPnP device description.
            "<root/>",
            "<root><device><deviceType>x</deviceType></device></root>",
            '<root xmlns="urn:schemas-upnp-org:device-1-0"/>',
            '<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion/></root>',
            '<root xmlns="urn:example:other"><device>'
            f"<deviceType>{IGD_V1}</deviceType></device></root>",
            '<root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
            "<friendlyName>No type</friendlyName></device></root>",
            '<error xmlns="urn:schemas-upnp-org:device-1-0"><device>'
            f"<deviceType>{IGD_V1}</deviceType></device></error>",
        ],
    )
    def test_a_document_that_is_not_a_upnp_description_is_unreadable(self, xml: str) -> None:
        """Only a UPnP device description can say the gateway offers no WAN
        service. A maintenance page or any other document says nothing."""
        assert parse_igd_description(xml, f"http://{GATEWAY}/d.xml") is None


class TestWanServiceIdentity:
    """How the exposure ledger tells WAN connection services apart."""

    def test_family_and_path_name_a_service(self) -> None:
        assert wan_service_identity(WANIP_V1, f"http://{GATEWAY}:5000/ctl/IPConn") == (
            "urn:schemas-upnp-org:service:WANIPConnection /ctl/IPConn"
        )
        assert _service(WANIP_V1).identity == wan_service_identity(
            WANIP_V1, f"http://{GATEWAY}:5000/ctl/IPConn"
        )

    def test_a_new_port_after_a_router_restart_keeps_the_identity(self) -> None:
        before = _service(WANIP_V1, f"http://{GATEWAY}:5000/ctl/IPConn")
        after = _service(WANIP_V1, f"http://{GATEWAY}:41952/ctl/IPConn")
        assert before.identity == after.identity

    def test_two_versions_at_one_control_url_are_one_service(self) -> None:
        assert _service(WANIP_V1).identity == _service(WANIP_V2).identity

    def test_paths_queries_and_families_tell_services_apart(self) -> None:
        identities = {
            _service(WANIP_V1, f"http://{GATEWAY}/ctl/IPConn").identity,
            _service(WANIP_V1, f"http://{GATEWAY}/ctl/IPConn2").identity,
            _service(WANIP_V1, f"http://{GATEWAY}/ctl?wan=1").identity,
            _service(WANIP_V1, f"http://{GATEWAY}/ctl?wan=2").identity,
            _service(WANPPP_V1, f"http://{GATEWAY}/ctl/IPConn").identity,
        }
        assert len(identities) == 5

    def test_two_servers_on_one_path_are_named_by_their_full_control_urls(self) -> None:
        first = _service(WANIP_V1, f"http://{GATEWAY}:5000/ctl/IPConn")
        second = _service(WANIP_V1, f"http://{GATEWAY}:5001/ctl/IPConn")
        other = _service(WANIP_V1, f"http://{GATEWAY}:5000/ctl/Other")
        named = distinct_identities([first, second, other])
        assert [service.identity for service in named] == [
            f"urn:schemas-upnp-org:service:WANIPConnection http://{GATEWAY}:5000/ctl/IPConn",
            f"urn:schemas-upnp-org:service:WANIPConnection http://{GATEWAY}:5001/ctl/IPConn",
            other.identity,
        ]
        assert [service.control_url for service in named] == [
            first.control_url, second.control_url, other.control_url,
        ]

    def test_one_control_url_declared_twice_is_not_a_collision(self) -> None:
        services = [_service(WANIP_V1), _service(WANIP_V2)]
        assert distinct_identities(services) == tuple(services)


class TestGatewayUrl:
    @pytest.mark.parametrize(
        "url",
        [
            f"http://{GATEWAY}:5000/ctl/IPConn",
            f"https://{GATEWAY}/ctl",
            f"http://{GATEWAY}/ctl?x=1",
        ],
    )
    def test_accepts_the_gateway_address(self, url: str) -> None:
        assert is_gateway_url(url, GATEWAY)

    @pytest.mark.parametrize(
        "url",
        [
            "http://192.0.2.99:5000/ctl/IPConn",
            "http://198.51.100.7/ctl",
            "http://router.example/ctl",
            f"http://user:pw@{GATEWAY}/ctl",
            f"http://{GATEWAY}/ctl#frag",
            f"ftp://{GATEWAY}/ctl",
            f"http://{GATEWAY}:99999/ctl",
            "http://[::1]/ctl",
            "",
        ],
    )
    def test_refuses_anything_else(self, url: str) -> None:
        assert not is_gateway_url(url, GATEWAY)


# -- Reading the table -------------------------------------------------------


class TestReadPortMappings:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("service_type", [WANIP_V1, WANIP_V2, WANPPP_V1])
    async def test_reads_every_entry_until_the_out_of_range_fault(self, service_type) -> None:
        router = Router(
            service_type,
            [
                _entry_response(service_type),
                _entry_response(
                    service_type, external_port=3074, protocol="UDP",
                    internal_port=3074, client="192.0.2.30", description="console",
                    lease="3600",
                ),
            ],
        )
        table = await router.client().read_port_mappings(_service(service_type))

        assert table.complete
        assert [(e.protocol, e.external_port, e.internal_client, e.internal_port) for e in table.entries] == [
            ("tcp", 2222, "192.0.2.20", 22),
            ("udp", 3074, "192.0.2.30", 3074),
        ]
        assert table.entries[0].description == "nas ssh"
        assert table.entries[1].lease_duration == 3600
        assert all(entry.enabled for entry in table.entries)
        assert router.actions == [f'"{service_type}#{GET_ENTRY_ACTION}"'] * 3

    @pytest.mark.asyncio
    async def test_the_request_log_contains_only_get_generic_port_mapping_entry(self) -> None:
        router = Router(WANIP_V1, [_entry_response(WANIP_V1)] * 3)
        await router.client().read_port_mappings(_service())

        assert router.requests
        for index, request in enumerate(router.requests):
            body = request.content.decode()
            assert request.method == "POST"
            assert request.url.host == GATEWAY
            assert request.headers["soapaction"] == f'"{WANIP_V1}#GetGenericPortMappingEntry"'
            assert f"<u:GetGenericPortMappingEntry xmlns:u=\"{WANIP_V1}\">" in body
            assert f"<NewPortMappingIndex>{index}</NewPortMappingIndex>" in body
            for forbidden in ("AddPortMapping", "DeletePortMapping", "GetExternalIPAddress"):
                assert forbidden not in body
                assert forbidden not in request.headers["soapaction"]

    @pytest.mark.asyncio
    async def test_index_out_of_range_on_an_empty_table_is_a_complete_empty_read(self) -> None:
        router = Router(WANIP_V1, [])
        table = await router.client().read_port_mappings(_service())
        assert table.complete
        assert table.entries == ()
        assert table.answered

    @pytest.mark.asyncio
    async def test_no_such_entry_fault_also_ends_the_table(self) -> None:
        router = Router(
            WANIP_V1, [_entry_response(WANIP_V1)],
            end=httpx.Response(500, text=_fault(714, "NoSuchEntryInArray")),
        )
        table = await router.client().read_port_mappings(_service())
        assert table.complete
        assert len(table.entries) == 1

    @pytest.mark.asyncio
    async def test_any_other_fault_leaves_the_read_incomplete(self) -> None:
        router = Router(
            WANIP_V1, [_entry_response(WANIP_V1)],
            end=httpx.Response(500, text=_fault(606, "Action not authorized")),
        )
        table = await router.client().read_port_mappings(_service())
        assert not table.complete
        assert table.answered
        assert len(table.entries) == 1

    @pytest.mark.asyncio
    async def test_a_malformed_entry_is_skipped_and_marks_the_read_incomplete(self) -> None:
        router = Router(
            WANIP_V1,
            [
                _entry_response(WANIP_V1, external_port=0),
                _entry_response(WANIP_V1, protocol="SCTP"),
                _entry_response(WANIP_V1, client="not-an-address"),
                "<html>not soap</html>",
                _entry_response(WANIP_V1, external_port=8443, internal_port=443),
            ],
        )
        table = await router.client().read_port_mappings(_service())
        assert not table.complete
        assert [(e.external_port, e.internal_port) for e in table.entries] == [(8443, 443)]
        assert len(router.requests) == 6

    @pytest.mark.asyncio
    async def test_an_oversized_response_stops_the_read(self) -> None:
        huge = _entry_response(WANIP_V1, description="x" * (MAX_SOAP_BYTES + 1))
        router = Router(WANIP_V1, [_entry_response(WANIP_V1), huge, _entry_response(WANIP_V1)])
        table = await router.client().read_port_mappings(_service())
        assert not table.complete
        assert len(table.entries) == 1
        assert len(router.requests) == 2

    @pytest.mark.asyncio
    async def test_an_oversized_declared_length_is_refused(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, headers={"content-length": str(MAX_SOAP_BYTES + 1)}, content=b"x"
            )

        client = IGDClient(GATEWAY, transport=StreamingMockTransport(handler))
        table = await client.read_port_mappings(_service())
        assert not table.complete
        assert table.entries == ()

    @pytest.mark.asyncio
    async def test_a_redirect_is_not_followed(self) -> None:
        requests: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(str(request.url))
            return httpx.Response(307, headers={"location": "http://198.51.100.7/ctl"})

        client = IGDClient(GATEWAY, transport=StreamingMockTransport(handler))
        table = await client.read_port_mappings(_service())
        assert not table.complete
        assert not table.answered
        assert requests == [f"http://{GATEWAY}:5000/ctl/IPConn"]

    @pytest.mark.asyncio
    async def test_a_control_url_on_another_host_is_refused_without_a_request(self) -> None:
        requests: list[httpx.Request] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(500, text=_fault(713))

        client = IGDClient(GATEWAY, transport=StreamingMockTransport(handler))
        for control in (
            "http://192.0.2.99:5000/ctl/IPConn",
            "http://198.51.100.7/ctl",
            "http://router.example/ctl",
        ):
            table = await client.read_port_mappings(_service(control=control))
            assert not table.complete
            assert table.refused
        assert requests == []

    @pytest.mark.asyncio
    async def test_a_service_type_outside_the_allow_list_is_refused(self) -> None:
        router = Router(WANIP_V1, [])
        table = await router.client().read_port_mappings(
            _service("urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping")
        )
        assert table.refused
        assert router.requests == []

    @pytest.mark.asyncio
    async def test_stops_at_the_entry_cap(self) -> None:
        router = Router(WANIP_V1, [_entry_response(WANIP_V1)] * (MAX_MAPPING_ENTRIES + 5))
        table = await router.client().read_port_mappings(_service())
        assert not table.complete
        assert len(router.requests) == MAX_MAPPING_ENTRIES
        assert len(table.entries) == MAX_MAPPING_ENTRIES

    @pytest.mark.asyncio
    async def test_descriptions_are_bounded_and_stripped_of_control_characters(self) -> None:
        router = Router(
            WANIP_V1,
            [_entry_response(WANIP_V1, description="cam\n\u202eevil\tname" + "y" * 500)],
        )
        table = await router.client().read_port_mappings(_service())
        description = table.entries[0].description
        assert description is not None
        assert description.startswith("cam evil name")
        for char in ("\n", "\t", "\u202e"):
            assert char not in description
        assert len(description) <= MAX_DESCRIPTION_CHARS

    @pytest.mark.asyncio
    async def test_disabled_entries_are_reported_as_disabled(self) -> None:
        router = Router(WANIP_V1, [_entry_response(WANIP_V1, enabled="0")])
        table = await router.client().read_port_mappings(_service())
        assert table.complete
        assert table.entries[0].enabled is False

    @pytest.mark.asyncio
    async def test_a_connection_error_leaves_the_read_unanswered(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

        client = IGDClient(GATEWAY, transport=StreamingMockTransport(handler))
        table = await client.read_port_mappings(_service())
        assert not table.complete
        assert not table.answered


# -- Compressed answers ----------------------------------------------------------


class _Chunks(httpx.AsyncByteStream):
    """A response body delivered in chunks, counting how many were pulled."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.pulled = 0

    async def __aiter__(self):
        for chunk in self.chunks:
            self.pulled += 1
            yield chunk


class TestCompressedAnswers:
    """The size limit holds for the bytes the reader keeps, not only the wire.

    A compressed answer that fits under ``MAX_SOAP_BYTES`` on the wire can
    inflate a thousandfold. The client asks for identity encoding and refuses
    any answer that is encoded anyway, before a decoder runs.
    """

    @pytest.mark.asyncio
    async def test_a_compressed_answer_cannot_inflate_past_the_limit(self) -> None:
        inflated = 48 * 1024 * 1024
        bomb = gzip.compress(b" " * inflated, compresslevel=9)
        assert len(bomb) < MAX_SOAP_BYTES

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, headers={"content-encoding": "gzip"}, stream=httpx.ByteStream(bomb)
            )

        client = IGDClient(GATEWAY, transport=StreamingMockTransport(handler))
        tracemalloc.start()
        try:
            table = await client.read_port_mappings(_service())
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert not table.complete
        assert table.entries == ()
        assert peak < 8 * 1024 * 1024, f"peak allocation {peak} bytes"

    @pytest.mark.asyncio
    async def test_a_compressed_answer_is_refused_even_when_small(self) -> None:
        body = gzip.compress(_entry_response(WANIP_V1).encode())

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=body, headers={"content-encoding": "gzip"})

        client = IGDClient(GATEWAY, transport=StreamingMockTransport(handler))
        table = await client.read_port_mappings(_service())
        assert not table.complete
        assert table.entries == ()

    @pytest.mark.asyncio
    async def test_requests_ask_for_identity_encoding(self) -> None:
        router = Router(WANIP_V1, [_entry_response(WANIP_V1)])
        table = await router.client().read_port_mappings(_service())
        assert table.complete
        assert {r.headers["accept-encoding"] for r in router.requests} == {"identity"}

    @pytest.mark.asyncio
    async def test_an_explicit_identity_encoding_is_read(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            body = request.content.decode()
            if "<NewPortMappingIndex>0<" in body:
                return httpx.Response(
                    200, text=_entry_response(WANIP_V1), headers={"content-encoding": "identity"}
                )
            return httpx.Response(500, text=_fault(713))

        client = IGDClient(GATEWAY, transport=StreamingMockTransport(handler))
        table = await client.read_port_mappings(_service())
        assert table.complete
        assert len(table.entries) == 1

    @pytest.mark.asyncio
    async def test_the_limit_is_checked_before_a_chunk_is_kept(self) -> None:
        half = MAX_SOAP_BYTES // 2 + 1
        stream = _Chunks([b" " * half, b" " * half, b" " * half])

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, stream=stream)

        client = IGDClient(GATEWAY, transport=StreamingMockTransport(handler))
        table = await client.read_port_mappings(_service())
        assert not table.complete
        assert stream.pulled == 2
