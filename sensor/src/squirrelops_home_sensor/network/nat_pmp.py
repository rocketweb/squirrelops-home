"""Detect a gateway that answers NAT-PMP or PCP on UDP 5351.

NAT-PMP (RFC 6886) and PCP (RFC 6887) let any device open a port on the
router without UPnP, and neither protocol lets a third party list the
mappings other clients made. The internet exposure audit can therefore only
say that the gateway answers, which it reports as a Low finding.

The probe sends one PCP ANNOUNCE request. ANNOUNCE creates nothing on the
router and its answer carries no external address. A NAT-PMP-only gateway
answers a version 2 request with a NAT-PMP "unsupported version" response,
which still shows that it speaks NAT-PMP. The probe never sends NAT-PMP
opcode 0, whose answer is the household's public IP address.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket

logger = logging.getLogger(__name__)

NAT_PMP_PORT = 5351
PROBE_TIMEOUT_SECONDS = 1.0
PROBE_ATTEMPTS = 2

_PCP_VERSION = 2
_NAT_PMP_VERSION = 0
_OPCODE_ANNOUNCE = 0
_RESPONSE_BIT = 0x80


def build_pcp_announce(client_ip: str) -> bytes:
    """A 24-byte PCP ANNOUNCE request from ``client_ip`` (RFC 6887 section 7.1)."""
    mapped = ipaddress.IPv6Address(f"::ffff:{ipaddress.IPv4Address(client_ip)}")
    return (
        bytes([_PCP_VERSION, _OPCODE_ANNOUNCE, 0, 0])
        + (0).to_bytes(4, "big")  # requested lifetime
        + mapped.packed
    )


def is_nat_pmp_or_pcp_answer(data: bytes) -> bool:
    """True for a PCP response or any NAT-PMP response.

    PCP responses set the R bit in the opcode byte. NAT-PMP responses are
    version 0 with an opcode of 128 or more. Any result code counts: an error
    such as ADDRESS_MISMATCH still proves the gateway speaks the protocol.
    """
    if len(data) < 4:
        return False
    version, opcode = data[0], data[1]
    if version == _PCP_VERSION:
        return bool(opcode & _RESPONSE_BIT)
    if version == _NAT_PMP_VERSION:
        return opcode >= _RESPONSE_BIT
    return False


class _ProbeProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.answered = asyncio.get_running_loop().create_future()

    def datagram_received(self, data: bytes, addr) -> None:
        if is_nat_pmp_or_pcp_answer(data) and not self.answered.done():
            self.answered.set_result(True)

    def error_received(self, exc: Exception) -> None:
        # ICMP port unreachable: nothing listens on 5351.
        if not self.answered.done():
            self.answered.set_result(False)


async def probe_nat_pmp(
    gateway_ip: str,
    client_ip: str,
    *,
    port: int = NAT_PMP_PORT,
    timeout: float = PROBE_TIMEOUT_SECONDS,
    attempts: int = PROBE_ATTEMPTS,
) -> bool:
    """Whether the gateway answers a PCP ANNOUNCE on ``port``.

    The socket is connected to the gateway, so the kernel drops datagrams
    from any other source. Silence after ``attempts`` tries means no.
    """
    request = build_pcp_announce(client_ip)
    loop = asyncio.get_running_loop()
    try:
        transport, protocol = await loop.create_datagram_endpoint(
            _ProbeProtocol,
            remote_addr=(gateway_ip, port),
            family=socket.AF_INET,
        )
    except OSError as exc:
        logger.info("NAT-PMP probe could not open a socket: %s", type(exc).__name__)
        return False
    try:
        for _ in range(max(1, attempts)):
            transport.sendto(request)
            try:
                return await asyncio.wait_for(asyncio.shield(protocol.answered), timeout)
            except TimeoutError:
                continue
        return False
    finally:
        transport.close()
