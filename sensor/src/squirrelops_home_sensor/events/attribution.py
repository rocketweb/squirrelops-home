"""Which hardware was behind an address when something was observed.

Decoy connections and honey-name lookups arrive with only an IP address. The
scan loop's ARP sweeps say which hardware address answered there, and when.
An observation records that sighting as it is made, in its event's
``source_hardware`` field, because the alert handler may process the event
later, after a newer sweep has given the address to another device. A device
the operator marked as their own scanner must not lend its exemption to
whatever held its address earlier.

``source_hardware`` is ``{"mac": ..., "seen_at": ...}``. A ``mac`` of None
means the producer looked and no sweep had seen the address recently enough
to say who was there; the event then names no device. An event without the
field comes from a producer with no sweep to consult, and its consumer falls
back to the inventory's address.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

FIELD = "source_hardware"


@dataclass(frozen=True)
class HardwareSighting:
    """A hardware address an ARP sweep saw at an address, and when (UTC, ISO 8601)."""

    mac: str
    seen_at: str


HardwareLookup = Callable[[str], HardwareSighting | None]


def source_hardware(lookup: HardwareLookup | None, source_ip: object) -> dict[str, Any] | None:
    """The ``source_hardware`` field for an observation from ``source_ip``, made now.

    None when there is no sweep to consult, so the field is left out.
    """
    if lookup is None:
        return None
    sighting = lookup(source_ip) if isinstance(source_ip, str) and source_ip else None
    if sighting is None:
        return {"mac": None, "seen_at": None}
    return {"mac": sighting.mac, "seen_at": sighting.seen_at}


def with_source_hardware(
    payload: dict[str, Any], lookup: HardwareLookup | None
) -> dict[str, Any]:
    """``payload`` with the sighting for its ``source_ip`` recorded, if there is a sweep."""
    field = source_hardware(lookup, payload.get("source_ip"))
    if field is not None:
        payload[FIELD] = field
    return payload


@dataclass(frozen=True)
class ObservedHardware:
    """What an event says about the hardware behind its source address.

    ``checked`` is True when the producer consulted a sweep; ``mac`` is what
    it found, if anything.
    """

    checked: bool
    mac: str | None


def observed_hardware(payload: Mapping[str, Any]) -> ObservedHardware:
    field = payload.get(FIELD)
    if not isinstance(field, Mapping):
        return ObservedHardware(checked=False, mac=None)
    mac = field.get("mac")
    if not isinstance(mac, str) or not mac:
        return ObservedHardware(checked=True, mac=None)
    return ObservedHardware(checked=True, mac=mac[:32])
