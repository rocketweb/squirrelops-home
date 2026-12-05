"""Which hardware was behind an address when something was observed.

Decoy connections and honey-name lookups arrive with only an IP address. The
scan loop's ARP sweeps say which hardware address answered there, and when.
An observation records that sighting as it is made, in its event's
``source_hardware`` field, because the alert handler may process the event
later, after a newer sweep has given the address to another device. A device
the operator marked as their own scanner must not lend its exemption to
whatever held its address earlier.

Most observations are attributed as they arrive. One that reaches the sensor
late, such as a lookup the Linux network helper buffered until the sensor
polled it, carries the time it was received and is attributed to the sighting
that was current then. ``SightingHistory`` keeps the few recent sightings per
address that this takes.

``source_hardware`` is ``{"mac": ..., "seen_at": ...}``. A ``mac`` of None
means the producer looked and no sweep had seen the address recently enough
to say who was there; the event then names no device. An event without the
field comes from a producer with no sweep to consult, and its consumer falls
back to the inventory's address.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Protocol

FIELD = "source_hardware"

# Sightings kept per address. A sweep runs once per scan interval, so this
# covers the history window several times over; rescans in quick succession
# shorten it, and a lookup older than what is kept names nobody.
HISTORY_DEPTH = 8


@dataclass(frozen=True)
class HardwareSighting:
    """A hardware address an ARP sweep saw at an address, and when (UTC, ISO 8601)."""

    mac: str
    seen_at: str


class HardwareLookup(Protocol):
    """Which hardware a recent sweep saw at an address.

    ``at`` is when the observation was made, on the sensor's monotonic clock;
    omitted, it is now.
    """

    def __call__(self, ip: str, at: float | None = None, /) -> HardwareSighting | None: ...


@dataclass(frozen=True)
class _Seen:
    at: float
    # None from ``at`` on: the hardware last seen here was found elsewhere.
    mac: str | None
    seen_at: str | None


class SightingHistory:
    """Each address's recent ARP sightings, to say who was there at a given time.

    Times are on one monotonic clock, passed in. A sighting names its device
    for at most ``max_age`` after its sweep, and an observation can be
    attributed up to ``max_age`` after it was made; older ones name nobody.
    The history is bounded by both that window and ``HISTORY_DEPTH``.

    Each sweep replaces the whole mapping, whose entries are tuples, so a
    lookup from a decoy's listener thread always reads one consistent sweep.
    """

    def __init__(self) -> None:
        self._by_ip: dict[str, tuple[_Seen, ...]] = {}

    def record(
        self, current: Mapping[str, str], *, now: float, seen_at: str, max_age: float
    ) -> None:
        """Add one successful sweep's answers, ``current`` mapping address to hardware.

        A hardware address this sweep found at a new address no longer speaks
        for an address it was seen at before and that did not answer now: the
        sweep shows it has moved.
        """
        moved = set(current.values())
        horizon = now - 2.0 * max_age
        updated: dict[str, tuple[_Seen, ...]] = {}
        for ip, entries in self._by_ip.items():
            if ip in current:
                entries = (*entries, _Seen(now, current[ip], seen_at))
            elif entries[-1].mac is not None and entries[-1].mac in moved:
                entries = (*entries, _Seen(now, None, None))
            kept = tuple(entry for entry in entries if entry.at >= horizon)[-HISTORY_DEPTH:]
            if kept:
                updated[ip] = kept
        for ip, mac in current.items():
            if ip not in updated:
                updated[ip] = (_Seen(now, mac, seen_at),)
        self._by_ip = updated

    def sighting(
        self, ip: str, *, at: float, now: float, max_age: float
    ) -> HardwareSighting | None:
        """The hardware the latest sweep up to ``at`` saw at ``ip``, if it still counts."""
        at = min(at, now)
        if now - at > max_age:
            return None
        found: _Seen | None = None
        for entry in self._by_ip.get(ip, ()):
            if entry.at > at:
                break
            found = entry
        if found is None or found.mac is None or found.seen_at is None:
            return None
        if at - found.at > max_age:
            return None
        return HardwareSighting(mac=found.mac, seen_at=found.seen_at)


def source_hardware(
    lookup: HardwareLookup | None, source_ip: object, *, at: float | None = None
) -> dict[str, Any] | None:
    """The ``source_hardware`` field for an observation from ``source_ip``.

    The observation was made at ``at`` on the sensor's monotonic clock, or
    now when omitted. None when there is no sweep to consult, so the field
    is left out.
    """
    if lookup is None:
        return None
    sighting: HardwareSighting | None = None
    if isinstance(source_ip, str) and source_ip:
        sighting = lookup(source_ip) if at is None else lookup(source_ip, at)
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
