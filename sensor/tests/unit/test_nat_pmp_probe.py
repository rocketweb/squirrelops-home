"""Detecting a gateway that answers NAT-PMP or PCP.

Neither protocol lets a third party list other clients' mappings, so the
audit only learns whether the gateway answers on UDP 5351. It asks with a PCP
ANNOUNCE, which creates nothing and carries no external address back. A
NAT-PMP-only gateway answers that request with "unsupported version", which
is still an answer. The audit never sends NAT-PMP opcode 0, whose reply is the
household's public address.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket

import pytest

from squirrelops_home_sensor.network.nat_pmp import (
    NAT_PMP_PORT,
    build_pcp_announce,
    is_nat_pmp_or_pcp_answer,
    probe_nat_pmp,
)

CLIENT = "192.0.2.10"


class TestAnnounceRequest:
    def test_is_a_24_byte_pcp_announce_from_the_sensor_address(self) -> None:
        request = build_pcp_announce(CLIENT)
        assert len(request) == 24
        assert request[0] == 2  # PCP version
        assert request[1] == 0  # R=0 (request), opcode 0 = ANNOUNCE
        assert request[4:8] == b"\x00\x00\x00\x00"  # requested lifetime 0
        mapped = ipaddress.IPv6Address(request[8:24])
        assert mapped.ipv4_mapped == ipaddress.IPv4Address(CLIENT)

    def test_is_never_a_nat_pmp_external_address_request(self) -> None:
        # NAT-PMP opcode 0 is version 0, opcode 0: its answer is the public IP.
        assert build_pcp_announce(CLIENT)[:2] != b"\x00\x00"


class TestClassifyAnswer:
    @pytest.mark.parametrize(
        "data",
        [
            bytes([2, 0x80, 0, 0]) + bytes(56),  # PCP ANNOUNCE success
            bytes([2, 0x80, 0, 12]) + bytes(56),  # PCP ADDRESS_MISMATCH
            bytes([0, 0x80, 0, 1]) + bytes(4),  # NAT-PMP "unsupported version"
        ],
    )
    def test_recognises_pcp_and_nat_pmp_answers(self, data: bytes) -> None:
        assert is_nat_pmp_or_pcp_answer(data)

    @pytest.mark.parametrize(
        "data",
        [
            b"",
            b"\x02",
            bytes([2, 0x00, 0, 0]) + bytes(56),  # a request, not a response
            bytes([1, 0x80, 0, 0]) + bytes(8),  # unknown version
            b"HTTP/1.1 200 OK\r\n",
        ],
    )
    def test_rejects_anything_else(self, data: bytes) -> None:
        assert not is_nat_pmp_or_pcp_answer(data)


class _UdpResponder(asyncio.DatagramProtocol):
    def __init__(self, reply: bytes | None) -> None:
        self.reply = reply
        self.received: list[bytes] = []
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr) -> None:
        self.received.append(data)
        if self.reply is not None and self.transport is not None:
            self.transport.sendto(self.reply, addr)


async def _responder(reply: bytes | None) -> tuple[_UdpResponder, int]:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: _UdpResponder(reply), local_addr=("127.0.0.1", 0), family=socket.AF_INET
    )
    port = transport.get_extra_info("sockname")[1]
    return protocol, port


class TestProbe:
    @pytest.mark.asyncio
    async def test_reports_a_gateway_that_answers(self) -> None:
        responder, port = await _responder(bytes([0, 0x80, 0, 1]) + bytes(4))
        try:
            answered = await probe_nat_pmp(
                "127.0.0.1", CLIENT, port=port, timeout=0.5, attempts=1
            )
        finally:
            responder.transport.close()
        assert answered is True
        assert responder.received == [build_pcp_announce(CLIENT)]

    @pytest.mark.asyncio
    async def test_reports_silence_as_not_answering(self) -> None:
        responder, port = await _responder(None)
        try:
            answered = await probe_nat_pmp(
                "127.0.0.1", CLIENT, port=port, timeout=0.1, attempts=2
            )
        finally:
            responder.transport.close()
        assert answered is False
        assert len(responder.received) == 2

    @pytest.mark.asyncio
    async def test_ignores_a_reply_that_is_not_pcp_or_nat_pmp(self) -> None:
        responder, port = await _responder(b"hello")
        try:
            answered = await probe_nat_pmp(
                "127.0.0.1", CLIENT, port=port, timeout=0.1, attempts=1
            )
        finally:
            responder.transport.close()
        assert answered is False

    def test_targets_the_nat_pmp_port_by_default(self) -> None:
        assert NAT_PMP_PORT == 5351
