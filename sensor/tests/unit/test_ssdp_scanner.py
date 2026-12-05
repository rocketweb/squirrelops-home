"""Unit tests for SSDP/UPnP scanner.

Tests cover:
- SSDP response header parsing
- UPnP device description XML parsing
- SSDPResult dataclass
- Edge cases (missing fields, malformed XML, empty responses)
"""
from __future__ import annotations

import gzip
import tracemalloc

import httpx
import pytest

from squirrelops_home_sensor.scanner.ssdp_scanner import (
    MAX_GATEWAY_LOCATIONS,
    MAX_XML_BYTES,
    SSDPResult,
    SSDPScanner,
    parse_ssdp_response,
    parse_upnp_xml,
)
from tests.http_streams import StreamingMockTransport

# ---------------------------------------------------------------------------
# SSDP response parsing
# ---------------------------------------------------------------------------

class TestParseSSDPResponse:
    """Test parsing of SSDP M-SEARCH response headers."""

    def test_parse_full_response(self) -> None:
        """All standard headers are extracted."""
        raw = (
            "HTTP/1.1 200 OK\r\n"
            "LOCATION: http://192.168.1.42:49152/description.xml\r\n"
            "SERVER: Linux/4.4, UPnP/1.0, Sonos/70.3-12345\r\n"
            "USN: uuid:RINCON_48A6B88E5FA10100::urn:schemas-upnp-org:device:ZonePlayer:1\r\n"
            "ST: urn:schemas-upnp-org:device:ZonePlayer:1\r\n"
            "\r\n"
        )
        result = parse_ssdp_response(raw, "192.168.1.42")
        assert result is not None
        assert result["location"] == "http://192.168.1.42:49152/description.xml"
        assert "Sonos" in result["server"]
        assert result["usn"] is not None
        assert result["st"] is not None

    def test_parse_missing_location(self) -> None:
        """Response without LOCATION returns None."""
        raw = (
            "HTTP/1.1 200 OK\r\n"
            "SERVER: Linux UPnP\r\n"
            "\r\n"
        )
        result = parse_ssdp_response(raw, "192.168.1.1")
        assert result is None

    def test_parse_case_insensitive_headers(self) -> None:
        """Header names are matched case-insensitively."""
        raw = (
            "HTTP/1.1 200 OK\r\n"
            "location: http://192.168.1.1:80/desc.xml\r\n"
            "server: MyDevice/1.0\r\n"
            "\r\n"
        )
        result = parse_ssdp_response(raw, "192.168.1.1")
        assert result is not None
        assert result["location"] == "http://192.168.1.1:80/desc.xml"

    def test_parse_empty_response(self) -> None:
        """Empty string returns None."""
        assert parse_ssdp_response("", "192.168.1.1") is None


# ---------------------------------------------------------------------------
# UPnP XML parsing
# ---------------------------------------------------------------------------

class TestParseUPnPXML:
    """Test parsing of UPnP device description XML."""

    def test_parse_full_xml(self) -> None:
        """All device fields are extracted from well-formed XML."""
        xml = """<?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device>
            <friendlyName>Living Room Speaker</friendlyName>
            <manufacturer>Sonos, Inc.</manufacturer>
            <modelName>Sonos One</modelName>
            <modelNumber>S13</modelNumber>
          </device>
        </root>"""
        result = parse_upnp_xml(xml)
        assert result is not None
        assert result["friendly_name"] == "Living Room Speaker"
        assert result["manufacturer"] == "Sonos, Inc."
        assert result["model_name"] == "Sonos One"
        assert result["model_number"] == "S13"

    def test_parse_partial_xml(self) -> None:
        """XML with only friendlyName still parses."""
        xml = """<?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <device>
            <friendlyName>My Device</friendlyName>
          </device>
        </root>"""
        result = parse_upnp_xml(xml)
        assert result is not None
        assert result["friendly_name"] == "My Device"
        assert result["manufacturer"] is None
        assert result["model_name"] is None

    def test_parse_no_namespace_xml(self) -> None:
        """XML without the UPnP namespace still parses."""
        xml = """<?xml version="1.0"?>
        <root>
          <device>
            <friendlyName>Router</friendlyName>
            <manufacturer>ASUS</manufacturer>
            <modelName>RT-AX86U</modelName>
          </device>
        </root>"""
        result = parse_upnp_xml(xml)
        assert result is not None
        assert result["friendly_name"] == "Router"
        assert result["manufacturer"] == "ASUS"

    def test_parse_malformed_xml(self) -> None:
        """Malformed XML returns None."""
        assert parse_upnp_xml("<not>valid<xml") is None

    def test_parse_empty_xml(self) -> None:
        """Empty string returns None."""
        assert parse_upnp_xml("") is None

    def test_parse_xml_no_device_element(self) -> None:
        """XML without <device> element returns None."""
        xml = """<?xml version="1.0"?>
        <root xmlns="urn:schemas-upnp-org:device-1-0">
          <specVersion><major>1</major></specVersion>
        </root>"""
        assert parse_upnp_xml(xml) is None

    def test_rejects_xml_entities(self) -> None:
        xml = """<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
        <root><device><friendlyName>&xxe;</friendlyName></device></root>"""
        assert parse_upnp_xml(xml) is None


class TestLocationSecurity:
    @pytest.mark.parametrize(
        ("url", "source"),
        [
            ("http://127.0.0.1/desc.xml", "192.168.1.20"),
            ("http://169.254.169.254/latest", "192.168.1.20"),
            ("http://device.local/desc.xml", "192.168.1.20"),
            ("http://192.168.1.21/desc.xml", "192.168.1.20"),
            ("http://user@192.168.1.20/desc.xml", "192.168.1.20"),
        ],
    )
    def test_rejects_ssrf_targets_not_bound_to_udp_source(self, url, source) -> None:
        assert SSDPScanner._is_safe_location_url(url, source) is False

    def test_allows_exact_private_udp_source(self) -> None:
        assert SSDPScanner._is_safe_location_url(
            "http://192.168.1.20:49152/desc.xml", "192.168.1.20"
        )

    @pytest.mark.asyncio
    async def test_does_not_follow_redirects(self) -> None:
        requests: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            requests.append(str(request.url))
            return httpx.Response(302, headers={"location": "http://127.0.0.1/private"})

        async with httpx.AsyncClient(transport=StreamingMockTransport(handler)) as client:
            result = await SSDPScanner()._fetch_xml(
                client, "http://192.168.1.20/desc.xml", "192.168.1.20"
            )
        assert result is None
        assert requests == ["http://192.168.1.20/desc.xml"]

    @pytest.mark.asyncio
    async def test_caps_description_body_without_content_length(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"x" * (MAX_XML_BYTES + 1))

        async with httpx.AsyncClient(transport=StreamingMockTransport(handler)) as client:
            result = await SSDPScanner()._fetch_xml(
                client, "http://192.168.1.20/desc.xml", "192.168.1.20"
            )
        assert result is None


class TestCompressedDescriptions:
    """The description limit holds for the bytes kept, not only the wire.

    A gzip body under ``MAX_XML_BYTES`` on the wire can inflate a
    thousandfold, and the description reader also runs during ordinary LAN
    discovery against any device that answers SSDP. The reader asks for
    identity encoding and refuses an encoded answer before a decoder runs.
    """

    URL = "http://192.0.2.20/desc.xml"
    SOURCE = "192.0.2.20"

    @pytest.mark.asyncio
    async def test_a_compressed_description_cannot_inflate_past_the_limit(self) -> None:
        bomb = gzip.compress(b" " * (32 * MAX_XML_BYTES), compresslevel=9)
        assert len(bomb) < MAX_XML_BYTES

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200, headers={"content-encoding": "gzip"}, stream=httpx.ByteStream(bomb)
            )

        scanner = SSDPScanner(http_transport=StreamingMockTransport(handler))
        tracemalloc.start()
        try:
            async with scanner._http_client() as client:
                text = await scanner._fetch_text(client, self.URL, self.SOURCE)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        assert text is None
        assert peak < 8 * MAX_XML_BYTES, f"peak allocation {peak} bytes"

    @pytest.mark.asyncio
    async def test_a_compressed_description_is_refused_even_when_small(self) -> None:
        body = gzip.compress(b"<root><device><friendlyName>x</friendlyName></device></root>")

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=body, headers={"content-encoding": "gzip"})

        scanner = SSDPScanner(http_transport=StreamingMockTransport(handler))
        async with scanner._http_client() as client:
            assert await scanner._fetch_xml(client, self.URL, self.SOURCE) is None

    @pytest.mark.asyncio
    async def test_description_requests_ask_for_identity_encoding(self) -> None:
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request.headers["accept-encoding"])
            return httpx.Response(
                200, text="<root><device><friendlyName>x</friendlyName></device></root>"
            )

        scanner = SSDPScanner(http_transport=StreamingMockTransport(handler))
        async with scanner._http_client() as client:
            result = await scanner._fetch_xml(client, self.URL, self.SOURCE)
        assert result is not None and result["friendly_name"] == "x"
        assert seen == ["identity"]


# ---------------------------------------------------------------------------
# SSDPResult dataclass
# ---------------------------------------------------------------------------

class TestSSDPResult:
    """Test SSDPResult dataclass."""

    def test_create_full_result(self) -> None:
        result = SSDPResult(
            ip="192.168.1.42",
            friendly_name="Living Room Speaker",
            manufacturer="Sonos, Inc.",
            model_name="Sonos One",
            server_header="Linux/4.4 UPnP/1.0 Sonos/70.3",
        )
        assert result.ip == "192.168.1.42"
        assert result.friendly_name == "Living Room Speaker"
        assert result.manufacturer == "Sonos, Inc."
        assert result.model_name == "Sonos One"

    def test_create_minimal_result(self) -> None:
        result = SSDPResult(ip="192.168.1.1")
        assert result.ip == "192.168.1.1"
        assert result.friendly_name is None
        assert result.manufacturer is None
        assert result.model_name is None
        assert result.server_header is None


# ---------------------------------------------------------------------------
# Gateway discovery for the internet exposure audit
# ---------------------------------------------------------------------------

_IGD_XML = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <deviceList><device>
      <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
      <deviceList><device>
        <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
        <serviceList><service>
          <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
          <controlURL>/ctl/IPConn</controlURL>
        </service></serviceList>
      </device></deviceList>
    </device></deviceList>
  </device>
</root>"""


_MAINTENANCE_PAGE = """<?xml version="1.0" encoding="utf-8"?>
<html xmlns="http://www.w3.org/1999/xhtml">
  <head><title>Router maintenance</title></head>
  <body><p>The router is updating its firmware. Try again later.</p></body>
</html>"""


def _ssdp_reply(location: str) -> str:
    return (
        "HTTP/1.1 200 OK\r\n"
        f"LOCATION: {location}\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
    )


class TestGatewayServices:
    @pytest.mark.asyncio
    async def test_reads_only_the_gateways_own_descriptions(self, monkeypatch) -> None:
        fetched: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            fetched.append(str(request.url))
            return httpx.Response(200, text=_IGD_XML)

        scanner = SSDPScanner(http_transport=StreamingMockTransport(handler))

        async def fake_msearch():
            return [
                (_ssdp_reply("http://192.0.2.1:5000/rootDesc.xml"), "192.0.2.1"),
                (_ssdp_reply("http://192.0.2.1:5000/rootDesc.xml"), "192.0.2.1"),
                # A second "gateway" elsewhere on the LAN is ignored unfetched.
                (_ssdp_reply("http://192.0.2.50/igd.xml"), "192.0.2.50"),
                # The gateway's datagram cannot point the fetch at another host.
                (_ssdp_reply("http://192.0.2.50/igd.xml"), "192.0.2.1"),
            ]

        monkeypatch.setattr(scanner, "_send_msearch", fake_msearch)
        discovery = await scanner.gateway_services("192.0.2.1")

        assert fetched == ["http://192.0.2.1:5000/rootDesc.xml"]
        assert discovery.responders == 2
        assert discovery.gateway_answered
        assert [(s.service_type, s.control_url) for s in discovery.services] == [
            (
                "urn:schemas-upnp-org:service:WANIPConnection:1",
                "http://192.0.2.1:5000/ctl/IPConn",
            )
        ]

    @pytest.mark.asyncio
    async def test_no_answer_from_the_gateway_means_no_services(self, monkeypatch) -> None:
        scanner = SSDPScanner(http_transport=StreamingMockTransport(lambda r: httpx.Response(500)))

        async def fake_msearch():
            return [(_ssdp_reply("http://192.0.2.50/igd.xml"), "192.0.2.50")]

        monkeypatch.setattr(scanner, "_send_msearch", fake_msearch)
        discovery = await scanner.gateway_services("192.0.2.1")
        assert discovery.services == ()
        assert discovery.responders == 1
        assert not discovery.gateway_answered

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("location", "response"),
        [
            ("http://192.0.2.1:5000/rootDesc.xml", httpx.Response(500)),
            ("http://192.0.2.1:5000/rootDesc.xml", httpx.Response(200, text="<root><device>")),
            ("http://192.0.2.1:5000/rootDesc.xml", httpx.Response(200, text="")),
            (
                "http://192.0.2.1:5000/rootDesc.xml",
                httpx.Response(200, content=b"<" * (MAX_XML_BYTES + 1)),
            ),
            ("http://198.51.100.7/rootDesc.xml", httpx.Response(200, text=_IGD_XML)),
            ("http://router.example/rootDesc.xml", httpx.Response(200, text=_IGD_XML)),
            ("http://192.0.2.1:5000/rootDesc.xml", httpx.Response(200, text=_MAINTENANCE_PAGE)),
            (
                "http://192.0.2.1:5000/rootDesc.xml",
                httpx.Response(200, text=_IGD_XML.replace("<controlURL>/ctl/IPConn</controlURL>", "")),
            ),
            (
                "http://192.0.2.1:5000/rootDesc.xml",
                httpx.Response(200, text=_IGD_XML.replace("/ctl/IPConn", " ")),
            ),
        ],
    )
    async def test_a_description_the_gateway_offered_but_could_not_be_read_is_counted(
        self, monkeypatch, location, response
    ) -> None:
        scanner = SSDPScanner(http_transport=StreamingMockTransport(lambda r: response))

        async def fake_msearch():
            return [(_ssdp_reply(location), "192.0.2.1")]

        monkeypatch.setattr(scanner, "_send_msearch", fake_msearch)
        discovery = await scanner.gateway_services("192.0.2.1")
        assert discovery.services == ()
        assert discovery.gateway_answered
        assert discovery.descriptions_unread == 1
        assert not discovery.complete

    @pytest.mark.asyncio
    async def test_a_connection_error_on_the_description_is_counted(self, monkeypatch) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

        scanner = SSDPScanner(http_transport=StreamingMockTransport(handler))

        async def fake_msearch():
            return [(_ssdp_reply("http://192.0.2.1:5000/rootDesc.xml"), "192.0.2.1")]

        monkeypatch.setattr(scanner, "_send_msearch", fake_msearch)
        discovery = await scanner.gateway_services("192.0.2.1")
        assert discovery.descriptions_unread == 1

    @pytest.mark.asyncio
    async def test_a_readable_description_without_a_wan_service_is_complete(
        self, monkeypatch
    ) -> None:
        media_server = _IGD_XML.replace("InternetGatewayDevice:1", "MediaServer:1").replace(
            "WANIPConnection:1", "ContentDirectory:1"
        )
        scanner = SSDPScanner(
            http_transport=StreamingMockTransport(lambda r: httpx.Response(200, text=media_server))
        )

        async def fake_msearch():
            return [(_ssdp_reply("http://192.0.2.1:5000/rootDesc.xml"), "192.0.2.1")]

        monkeypatch.setattr(scanner, "_send_msearch", fake_msearch)
        discovery = await scanner.gateway_services("192.0.2.1")
        assert discovery.services == ()
        assert discovery.complete

    @pytest.mark.asyncio
    async def test_a_wan_service_without_a_control_url_leaves_the_description_unread(
        self, monkeypatch
    ) -> None:
        """The readable service is still read; the other one may hold
        mappings, so the description does not count as read in full."""
        second = """<service>
          <serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
        </service></serviceList>"""
        partial = _IGD_XML.replace("</serviceList>", second, 1)
        scanner = SSDPScanner(
            http_transport=StreamingMockTransport(lambda r: httpx.Response(200, text=partial))
        )

        async def fake_msearch():
            return [(_ssdp_reply("http://192.0.2.1:5000/rootDesc.xml"), "192.0.2.1")]

        monkeypatch.setattr(scanner, "_send_msearch", fake_msearch)
        discovery = await scanner.gateway_services("192.0.2.1")
        assert [s.control_url for s in discovery.services] == ["http://192.0.2.1:5000/ctl/IPConn"]
        assert discovery.descriptions_unread == 1
        assert not discovery.complete

    @pytest.mark.asyncio
    async def test_locations_past_the_cap_are_counted_unread(self, monkeypatch) -> None:
        scanner = SSDPScanner(
            http_transport=StreamingMockTransport(lambda r: httpx.Response(200, text=_IGD_XML))
        )

        async def fake_msearch():
            return [
                (_ssdp_reply(f"http://192.0.2.1:5000/d{index}.xml"), "192.0.2.1")
                for index in range(MAX_GATEWAY_LOCATIONS + 2)
            ]

        monkeypatch.setattr(scanner, "_send_msearch", fake_msearch)
        discovery = await scanner.gateway_services("192.0.2.1")
        assert len(discovery.services) == 1
        assert discovery.descriptions_unread == 2

    @pytest.mark.asyncio
    async def test_a_gateway_answer_without_a_location_is_counted_unread(self, monkeypatch) -> None:
        """The gateway answered the search but offered no description to read.

        That is "could not look", not proof the gateway has no UPnP service,
        even while other hosts on the LAN answer with descriptions.
        """
        scanner = SSDPScanner(
            http_transport=StreamingMockTransport(lambda r: httpx.Response(200, text=_IGD_XML))
        )

        async def fake_msearch():
            return [
                ("HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:x\r\n\r\n", "192.0.2.1"),
                (_ssdp_reply("http://192.0.2.50:8080/desc.xml"), "192.0.2.50"),
            ]

        monkeypatch.setattr(scanner, "_send_msearch", fake_msearch)
        discovery = await scanner.gateway_services("192.0.2.1")
        assert discovery.gateway_answered is True
        assert discovery.services == ()
        assert discovery.descriptions_unread == 1

    @pytest.mark.asyncio
    async def test_silence_from_the_whole_lan_is_reported_as_silence(self, monkeypatch) -> None:
        scanner = SSDPScanner(http_transport=StreamingMockTransport(lambda r: httpx.Response(500)))

        async def fake_msearch():
            return []

        monkeypatch.setattr(scanner, "_send_msearch", fake_msearch)
        discovery = await scanner.gateway_services("192.0.2.1")
        assert discovery.responders == 0
        assert discovery.services == ()


class TestMulticastInterface:
    """M-SEARCH leaves from the verified LAN address, never the default route.

    With a VPN up, the default route (and the multicast route with it) points
    into the tunnel, so an unpinned M-SEARCH never reaches the LAN.
    """

    def test_the_socket_is_pinned_to_the_lan_address(self) -> None:
        import socket

        sock = SSDPScanner(multicast_interface_ip="127.0.0.1")._open_msearch_socket()
        try:
            assert sock.getsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, 4) == (
                socket.inet_aton("127.0.0.1")
            )
        finally:
            sock.close()

    def test_without_a_lan_address_the_socket_is_left_to_the_system(self) -> None:
        import socket

        sock = SSDPScanner()._open_msearch_socket()
        try:
            assert sock.getsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, 4) == bytes(4)
        finally:
            sock.close()

    @pytest.mark.asyncio
    async def test_an_address_that_cannot_be_pinned_sends_nothing(self, caplog) -> None:
        scanner = SSDPScanner(collect_timeout=0.1, multicast_interface_ip="192.0.2.123")
        assert await scanner._send_msearch_local() == []
        assert "not sending M-SEARCH" in caplog.text
