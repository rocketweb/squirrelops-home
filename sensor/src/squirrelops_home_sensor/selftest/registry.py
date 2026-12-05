"""In-memory registry of expected self-test probe connections.

Before a probe connects, its run registers ``(source address, source port,
decoy)``. The decoy alert handler looks the connection up after the decoy has
already answered and recorded the event. A match marks the evidence as a
self-test and stops before a user-visible alert exists.

The registry lives only in process memory and is never exposed to the API.
The one way in from outside is a probe ticket for the paired app, which the
API issues only to a verified client certificate and binds to the address
that certificate called from. A LAN client cannot mark its own connection as
a test.
"""

from __future__ import annotations

import asyncio
import ipaddress
import secrets
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field

DEFAULT_TTL_SECONDS = 10.0
# Bounds memory. A local run registers one probe at a time.
MAX_OUTSTANDING = 64
# One "Test from this Mac" run, and so one ticket, at a time per paired
# client: several at once would let a client sweep every fake host.
MAX_OUTSTANDING_PER_CLIENT = 1
_CONSUMED_MEMORY = 1024


class TicketError(Exception):
    """A probe ticket could not be issued or redeemed.

    ``code`` is stable and maps to an HTTP status in the API layer:
    ``unknown``, ``expired``, ``reused``, ``wrong_client``, ``unknown_decoy``,
    ``too_many``, ``in_use``, ``in_progress``.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class ProbeOutcome:
    """What the alert handler did with a matched probe."""

    event_seq: int
    evidence_row_id: int | None
    alert_path_reached: bool
    reason: str | None = None


@dataclass(eq=False)
class ProbeTicket:
    nonce: str
    source_ip: str
    source_port: int
    decoy_id: int
    issued_to: str | None
    expires_at: float
    issued_at: float
    claimed: bool = False
    outcome: ProbeOutcome | None = None
    done: asyncio.Event = field(default_factory=asyncio.Event)

    def complete(self, outcome: ProbeOutcome) -> None:
        self.outcome = outcome
        self.done.set()


def normalize_ip(value: str) -> str:
    """Canonical text for an address, unwrapping IPv4-mapped IPv6."""
    try:
        address = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return value
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


class ProbeRegistry:
    """Expected probe connections, each valid once and for ten seconds."""

    def __init__(
        self,
        *,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._ttl = ttl_seconds
        self._monotonic = monotonic
        self._by_key: dict[tuple[str, int], ProbeTicket] = {}
        self._by_nonce: dict[str, ProbeTicket] = {}
        # Retired nonces, oldest first, so a second redemption is "reused"
        # and a late one "expired" rather than "unknown".
        self._consumed: OrderedDict[str, None] = OrderedDict()
        self._expired_nonces: set[str] = set()

    @property
    def ttl_seconds(self) -> float:
        return self._ttl

    def _purge_expired(self) -> None:
        now = self._monotonic()
        for ticket in [t for t in self._by_nonce.values() if t.expires_at <= now]:
            self._by_key.pop((ticket.source_ip, ticket.source_port), None)
            # Keep expired nonces addressable so a late redemption is told
            # "expired" rather than "unknown"; the consumed set bounds them.
            self._remember_consumed(ticket.nonce, expired=True)
            self._by_nonce.pop(ticket.nonce, None)

    def _remember_consumed(self, nonce: str, *, expired: bool = False) -> None:
        self._consumed[nonce] = None
        self._consumed.move_to_end(nonce)
        if expired:
            self._expired_nonces.add(nonce)
        while len(self._consumed) > _CONSUMED_MEMORY:
            old, _ = self._consumed.popitem(last=False)
            self._expired_nonces.discard(old)

    def outstanding_for(self, issued_to: str) -> int:
        self._purge_expired()
        return sum(1 for t in self._by_nonce.values() if t.issued_to == issued_to)

    def register(
        self,
        *,
        source_ip: str,
        source_port: int,
        decoy_id: int,
        issued_to: str | None = None,
    ) -> ProbeTicket:
        """Expect one connection from this address and port to this decoy."""
        if not 0 < int(source_port) <= 65535:
            raise TicketError("in_use", "Source port is out of range")
        self._purge_expired()
        key = (normalize_ip(source_ip), int(source_port))
        if key in self._by_key:
            raise TicketError("in_use", "That source port already has a ticket")
        if len(self._by_nonce) >= MAX_OUTSTANDING:
            raise TicketError("too_many", "Too many outstanding self-test probes")
        if (
            issued_to is not None
            and self.outstanding_for(issued_to) >= MAX_OUTSTANDING_PER_CLIENT
        ):
            raise TicketError(
                "in_progress", "A Test from this Mac run is already in progress"
            )
        now = self._monotonic()
        ticket = ProbeTicket(
            nonce=secrets.token_urlsafe(32),
            source_ip=key[0],
            source_port=key[1],
            decoy_id=int(decoy_id),
            issued_to=issued_to,
            issued_at=now,
            expires_at=now + self._ttl,
        )
        self._by_key[key] = ticket
        self._by_nonce[ticket.nonce] = ticket
        return ticket

    def claim(
        self,
        *,
        source_ip: str,
        source_port: int,
        decoy_id: int,
    ) -> ProbeTicket | None:
        """Match one recorded connection to an unexpired, unclaimed probe.

        Returns ``None`` for anything that is not exactly the registered
        address, port, and decoy, so an unmatched connection takes the normal
        alert path. A ticket matches at most one connection.
        """
        self._purge_expired()
        try:
            key = (normalize_ip(str(source_ip)), int(source_port))
        except (TypeError, ValueError):
            return None
        ticket = self._by_key.get(key)
        if ticket is None or ticket.claimed or ticket.decoy_id != int(decoy_id):
            return None
        ticket.claimed = True
        # The address and port are free for a new probe once matched; the
        # nonce stays redeemable until it expires.
        self._by_key.pop(key, None)
        return ticket

    def expects(self, source_ip: str, source_port: int) -> bool:
        """Whether an unexpired, unclaimed probe is registered for this source.

        Read-only. The Studio Build Mac's campaign grading asks this, through
        an injected callable, to leave a probe's observation unsaved. It does
        not claim the ticket: the alert handler still does that, after the
        decoy has answered.
        """
        self._purge_expired()
        try:
            key = (normalize_ip(str(source_ip)), int(source_port))
        except (TypeError, ValueError):
            return False
        ticket = self._by_key.get(key)
        return ticket is not None and not ticket.claimed

    def seconds_left(self, ticket: ProbeTicket) -> float:
        return max(0.0, ticket.expires_at - self._monotonic())

    def get(self, nonce: str) -> ProbeTicket | None:
        self._purge_expired()
        return self._by_nonce.get(nonce)

    def consume(self, nonce: str, *, issued_to: str | None) -> ProbeTicket:
        """Redeem a ticket's nonce once, by the client it was issued to."""
        self._purge_expired()
        ticket = self._by_nonce.get(nonce)
        if ticket is None:
            if nonce in self._expired_nonces:
                raise TicketError("expired", "The self-test ticket has expired")
            if nonce in self._consumed:
                raise TicketError("reused", "The self-test ticket was already used")
            raise TicketError("unknown", "Unknown self-test ticket")
        if ticket.issued_to != issued_to:
            raise TicketError("wrong_client", "The ticket was issued to another client")
        self._by_nonce.pop(nonce, None)
        self._by_key.pop((ticket.source_ip, ticket.source_port), None)
        self._remember_consumed(nonce)
        return ticket

    def release(self, ticket: ProbeTicket) -> None:
        """Retire a local probe ticket.

        An unclaimed ticket stays registered until it expires, so a decoy
        event that arrives late is still recognised as the probe instead of
        raising an alert against the sensor's own address.
        """
        if ticket.claimed:
            self._by_nonce.pop(ticket.nonce, None)
            self._remember_consumed(ticket.nonce)
