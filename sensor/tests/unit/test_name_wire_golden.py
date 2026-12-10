"""Deception review: the name lookups must keep their exact shape on the wire.

Each lookup golden file pins one platform's lookup over one protocol: every
socket it opens with every option and bind, and every datagram with its bytes,
destination and send offset, as the transport hands them to the network. The
CSPRNG is replaced by a seeded generator and the start moment is fixed, so the
file is exact. The profile golden files pin each platform's whole wire
profile, so a timing parameter that one seed's draws happen not to reach is
still caught. A diff here is a required deception review of what an attacker
on the LAN sees, not a failure to silence.

To accept a reviewed change, rerun with SQUIRRELOPS_UPDATE_WIRE_GOLDEN=1 and
commit the golden diff together with the code change.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import json
import os
import random
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from squirrelops_home_sensor.security import name_wire, resolved_timing
from squirrelops_home_sensor.security.name_probe import MacOSNameProbeTransport
from squirrelops_home_sensor.security.name_wire import (
    LINUX_WIRE,
    MACOS_WIRE,
    PROTOCOL_LLMNR,
    PROTOCOL_MDNS,
    PROTOCOL_NBNS,
    LocalNameProbeTransport,
    NbnsWalkEntry,
    ResolvedLlmnrHost,
    WireProfile,
)

GOLDEN_DIR = Path(__file__).resolve().parents[1] / "golden" / "name_wire"
UPDATE_ENV = "SQUIRRELOPS_UPDATE_WIRE_GOLDEN"

NAME = "old-nas"
SUBNET = "192.0.2.0/24"
INTERFACE_IP = "192.0.2.10"
WIFI_IP = "192.0.2.11"
IPV6_SCOPE_ID = 2
SEED = 20261203
# The lookup's start on CLOCK_BOOTTIME, in microseconds, and the host's timer
# perturbation: both fixed so the grid replay is exact.
START_USEC = 1_000_000_000
PERTURB_USEC = 123_456
HOST_TRANSACTIONS = 4

# Socket constants reach the transport as their names, so the files read the
# same on every platform that has them.
_CONSTANT_PREFIXES = ("AF_", "SOCK_", "SOL_", "SO_", "IPPROTO_", "IP_", "IPV6_")


# -- Recording the transport's side of the network ------------------------------


class _RecordingSocket:
    def __init__(self, family: str, kind: str, proto: str, opened: list[_RecordingSocket]):
        self.description: dict[str, Any] = {
            "family": family,
            "type": kind,
            "proto": proto,
            "options": [],
            "bind": None,
        }
        opened.append(self)

    def setsockopt(self, level: str, option: str, value: int | bytes) -> None:
        shown = value if isinstance(value, int) else "hex:" + bytes(value).hex()
        self.description["options"].append([level, option, shown])

    def bind(self, address: tuple[Any, ...]) -> None:
        self.description["bind"] = list(address)

    def setblocking(self, flag: bool) -> None:
        pass

    def close(self) -> None:
        pass

    def sendto(self, data: bytes, address: tuple[Any, ...]) -> int:
        # Only a datagram to this host's own address may skip the legs: it
        # never leaves the host. It is recorded with the socket.
        if address[0] != INTERFACE_IP:
            raise AssertionError("a lookup must send through its legs, not straight from a socket")
        self.description.setdefault("to_this_host", []).append([data.hex(), list(address)])
        return len(data)


class _SocketModule:
    """The socket module as name_wire sees it during a recording."""

    def __init__(self, opened: list[_RecordingSocket]) -> None:
        self._opened = opened

    def __getattr__(self, name: str) -> Any:
        if name == "socket":
            return lambda family, kind, proto=0: _RecordingSocket(family, kind, proto, self._opened)
        if name == "inet_pton":
            return lambda family, address: socket.inet_pton(getattr(socket, family), address)
        if name.startswith(_CONSTANT_PREFIXES):
            getattr(socket, name)  # Absent on this platform: absent here too.
            return name
        return getattr(socket, name)


class _SeededSecrets:
    """A fixed stream in place of the CSPRNG, so IDs and timing draws repeat."""

    def __init__(self, seed: int) -> None:
        self._rng = random.Random(seed)

    def randbelow(self, upper: int) -> int:
        return self._rng.randrange(upper)

    def SystemRandom(self) -> random.Random:  # noqa: N802 - mirrors secrets
        return self._rng


@dataclass
class _Recording:
    opened: list[_RecordingSocket] = field(default_factory=list)
    exchanges: list[dict[str, Any]] = field(default_factory=list)


def _describe(
    recording: _Recording, channels: list[Any], legs: list[Any], window_seconds: float | None
) -> dict[str, Any]:
    stops: list[Any] = []

    def stop_group(event: Any) -> int:
        for index, known in enumerate(stops):
            if known is event:
                return index
        stops.append(event)
        return len(stops) - 1

    def socket_index(sock: Any) -> int:
        return next(i for i, known in enumerate(recording.opened) if known is sock)

    described: dict[str, Any] = {
        "channels": [
            {"socket": socket_index(channel.sock), "stops": stop_group(channel.answered)}
            for channel in channels
        ],
        "legs": [
            {
                "precise": leg.precise,
                "stops_on": stop_group(leg.answered),
                "sends": [
                    {
                        "at_usec": round(offset * 1_000_000),
                        "channel": channel_index,
                        "to": list(destination),
                        "packets": [packet.hex() for packet in packets],
                    }
                    for position, offset in enumerate(leg.offsets)
                    for channel_index, packets, destination in leg.sends_at(position)
                ],
            }
            for leg in legs
        ],
    }
    # Only a lookup that listens longer than its profile's window says so.
    if window_seconds is not None:
        described["window_usec"] = round(window_seconds * 1_000_000)
    return described


@pytest.fixture
def record(monkeypatch: pytest.MonkeyPatch) -> _Recording:
    recording = _Recording()
    seeded = _SeededSecrets(SEED)
    monkeypatch.setattr(name_wire, "socket", _SocketModule(recording.opened))
    # The real call passes a pointer to the program; record the program.
    monkeypatch.setattr(
        name_wire,
        "attach_filter",
        lambda sock, program: sock.description["options"].append(
            ["SOL_SOCKET", "SO_ATTACH_FILTER", "bpf:" + program.hex()]
        ),
    )
    monkeypatch.setattr(name_wire, "secrets", seeded)
    monkeypatch.setattr(resolved_timing, "secrets", seeded)

    async def exchange(
        self: Any,
        channels: list[Any],
        legs: Any,
        on_answer: Any = None,
        window_seconds: float | None = None,
    ) -> list[Any]:
        if callable(legs):
            legs = legs(START_USEC)
        recording.exchanges.append(_describe(recording, channels, legs, window_seconds))
        return []

    monkeypatch.setattr(LocalNameProbeTransport, "_exchange", exchange)
    return recording


# -- Cases ------------------------------------------------------------------------


def _linux(*, answer_ends_both: bool) -> LocalNameProbeTransport:
    return LocalNameProbeTransport(
        wire=LINUX_WIRE,
        interface_ip=INTERFACE_IP,
        ipv6_scope_id=IPV6_SCOPE_ID,
        ipv6_protocols=frozenset({PROTOCOL_MDNS, PROTOCOL_LLMNR}),
        llmnr_host=ResolvedLlmnrHost(
            perturb=PERTURB_USEC,
            transactions=HOST_TRANSACTIONS,
            link_ipv4=True,
            link_ipv6=True,
        ),
        llmnr_answer_ends_both=answer_ends_both,
    )


def _walk_entry(interface: str, address: str) -> NbnsWalkEntry:
    network = ipaddress.IPv4Network(f"{address}/24", strict=False)
    return NbnsWalkEntry(interface, address, "255.255.255.0", str(network.broadcast_address))


def _macos() -> MacOSNameProbeTransport:
    # One address on the LAN (another network's ahead of it in the walk is
    # never seen there): the lookup goes from it alone.
    return MacOSNameProbeTransport(
        subnet=SUBNET,
        interface_ip=INTERFACE_IP,
        nbns_walk_source=lambda: [
            _walk_entry("en7", "198.51.100.1"),
            _walk_entry("en0", INTERFACE_IP),
        ],
    )


def _macos_two_addresses() -> MacOSNameProbeTransport:
    # Ethernet and Wi-Fi on one LAN, a VM bridge listed between them: a pair
    # from the Wi-Fi address, a silent turn, a pair from the Ethernet address.
    return MacOSNameProbeTransport(
        subnet=SUBNET,
        interface_ip=INTERFACE_IP,
        nbns_walk_source=lambda: [
            _walk_entry("en1", WIFI_IP),
            _walk_entry("bridge100", "203.0.113.1"),
            _walk_entry("en0", INTERFACE_IP),
        ],
    )


CASES: dict[str, tuple[str, Any]] = {
    "macos-nbns": (PROTOCOL_NBNS, _macos),
    "macos-nbns-two-addresses": (PROTOCOL_NBNS, _macos_two_addresses),
    "linux-mdns": (PROTOCOL_MDNS, lambda: _linux(answer_ends_both=False)),
    "linux-llmnr": (PROTOCOL_LLMNR, lambda: _linux(answer_ends_both=False)),
    "linux-llmnr-one-query": (PROTOCOL_LLMNR, lambda: _linux(answer_ends_both=True)),
}


def _sent_protocols(wire: WireProfile) -> set[str]:
    sent = set()
    if wire.mdns_qtypes:
        sent.add(PROTOCOL_MDNS)
    if wire.llmnr_qtypes:
        sent.add(PROTOCOL_LLMNR)
    if wire.nbns_retransmit:
        sent.add(PROTOCOL_NBNS)
    return sent


def test_every_protocol_a_platform_sends_has_a_golden_case() -> None:
    covered = {(case.split("-")[0], protocol) for case, (protocol, _) in CASES.items()}
    expected = {("macos", p) for p in _sent_protocols(MACOS_WIRE)} | {
        ("linux", p) for p in _sent_protocols(LINUX_WIRE)
    }
    assert covered == expected


def _check_golden(case: str, actual: dict[str, Any]) -> None:
    # A round trip through JSON, so tuples and lists compare as the file stores them.
    actual = json.loads(json.dumps(actual))
    path = GOLDEN_DIR / f"{case}.json"
    if os.environ.get(UPDATE_ENV) == "1":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(actual, indent=2) + "\n", encoding="utf-8")
    assert path.exists(), f"No golden file for {case}; generate it with {UPDATE_ENV}=1"
    expected = json.loads(path.read_text(encoding="utf-8"))
    assert actual == expected, (
        f"Decoy-visible output changed for {case}: what the name lookups put on the wire is "
        f"different. Confirm it is intentional and has had a deception review, then rerun "
        f"with {UPDATE_ENV}=1 and commit the golden diff with the change."
    )


@pytest.mark.parametrize("case", sorted(CASES))
async def test_lookup_matches_its_golden_wire_shape(case: str, record: _Recording) -> None:
    protocol, build = CASES[case]
    transport = build()
    assert await transport.probe(NAME, {protocol}) == []
    _check_golden(
        case,
        {
            "lookup": NAME,
            "protocol": protocol,
            "sockets": [sock.description for sock in record.opened],
            "exchanges": record.exchanges,
        },
    )


@pytest.mark.parametrize(
    ("case", "wire"), [("profile-macos", MACOS_WIRE), ("profile-linux", LINUX_WIRE)]
)
def test_wire_profile_matches_its_golden(case: str, wire: WireProfile) -> None:
    """Every resend schedule and timing parameter, not only the draws one seed makes."""
    _check_golden(case, dataclasses.asdict(wire))


def test_the_recording_is_repeatable(record: _Recording) -> None:
    """The seeded stream makes two recordings of one case identical."""
    import asyncio

    async def twice() -> tuple[list[Any], list[Any]]:
        transport = _linux(answer_ends_both=False)
        await transport.probe(NAME, {PROTOCOL_LLMNR})
        first = json.loads(json.dumps(record.exchanges))
        record.exchanges.clear()
        record.opened.clear()
        name_wire.secrets._rng.seed(SEED)  # type: ignore[attr-defined]
        await transport.probe(NAME, {PROTOCOL_LLMNR})
        return first, json.loads(json.dumps(record.exchanges))

    first, second = asyncio.run(twice())
    assert first == second
    assert first, "the recording saw no exchange"
