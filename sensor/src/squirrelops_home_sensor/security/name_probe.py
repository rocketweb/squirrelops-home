"""Name-poisoning tripwire.

Now and then the sensor host looks up a short name that nothing on the LAN
uses, the way a host does when someone mistypes a name or an old shortcut
points at a retired device. On an honest network nobody answers. A device that
returns an address for it is answering lookups for names it does not own.

One answer is kept as evidence and raises nothing. Only a source that also
answers a second, unrelated name with an address, within the hold window, is
reported. Some lookups are followed by a second after a randomised delay; which
ones is drawn before the first goes out, so an answer never changes what the
sensor does next.

Most names are asked once. A few stale or legacy names keep coming back on
their own random schedule until they retire, the way a host keeps looking for a
printer that is long gone. Which names recur, and when, never depends on an
answer either.

When a lookup is answered, the sensor sometimes connects to the answering
host the way the program that asked would (``name_connect``). Whether it
does is drawn before the lookup goes out, at the install's own rate. The
connection never raises anything; only answers are evidence.

The feature is off unless the operator turns it on, because it adds traffic
from the sensor host. The schedule, names, and per-platform protocol choice
come from the install's profile and the CSPRNG; nothing here is aligned to
the ARP sweep. Rounds follow the hours this LAN is busy (see
``probe_schedule``).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import math
import os
import secrets
import socket
import sys
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from functools import partial
from typing import Any, Protocol

import aiosqlite

from squirrelops_home_sensor.alerts.name_poisoning import EvidenceWithdrawnError
from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.decoys.profile import (
    NameProbeProfile,
    compile_name_probe_profile,
    derive_key,
)
from squirrelops_home_sensor.fingerprint.signals import normalize_mac
from squirrelops_home_sensor.security import probe_schedule
from squirrelops_home_sensor.security.name_connect import (
    GUID_BYTES,
    KIND_HTTP,
    KIND_SMB,
    SALT_BYTES,
    ConnectPlan,
)
from squirrelops_home_sensor.security.name_wire import (
    LINUX_WIRE,
    MACOS_WIRE,
    NBNS_PORT,
    PROTOCOL_LLMNR,
    PROTOCOL_MDNS,
    PROTOCOL_NBNS,
    Destinations,
    LocalNameProbeTransport,
    NameAnswer,
    NbnsWalkEntry,
    linux_local_transport,
    linux_probe_protocols,
    subnet_broadcast,
)
from squirrelops_home_sensor.security.nbns_walk import macos_nbns_walk
from squirrelops_home_sensor.security.probe_names import (
    DEFAULT_MAX_LENGTH,
    NAME_SHAPE_LEGACY,
    NAME_SHAPE_STALE,
    NETBIOS_MAX_LENGTH,
    LanVocabulary,
    NoNameAvailableError,
    ProbeNameGenerator,
    canonical,
    history_digest,
    history_key,
    host_label,
)

logger = logging.getLogger(__name__)

CONFIG_SECTION = "tripwires"
CONFIG_KEY = "name_poisoning"

_MAX_GAP_SECONDS = 24 * 3600
# How long an answered lookup waits for a second unrelated answer from the
# same source before it no longer counts toward a confirmation.
_HOLD_SECONDS = 72 * 3600
_STAGE_PROBE = "probe"
_STAGE_CONFIRM = "confirm"
# Names a host plausibly keeps looking for. A typo is a one-off.
_RECURRING_SHAPES = frozenset({NAME_SHAPE_STALE, NAME_SHAPE_LEGACY})
_TIMESTAMP = "%Y-%m-%dT%H:%M:%S.%fZ"


def name_probe_enabled(config: dict[str, Any]) -> bool:
    section = config.get(CONFIG_SECTION)
    return isinstance(section, dict) and section.get(CONFIG_KEY) is True


# -- Transports ---------------------------------------------------------------


class NameProbeTransport(Protocol):
    # Whether one lookup uses a single protocol, as a real lookup does, or
    # every protocol the transport offers at once.
    one_protocol_per_lookup: bool

    async def protocols(self) -> frozenset[str]: ...

    async def probe(
        self, name: str, protocols: Iterable[str], connect: ConnectPlan | None = None
    ) -> list[NameAnswer]: ...


class MacOSNameProbeTransport:
    """macOS looks names up over NetBIOS, as its SMB clients do (``MACOS_WIRE``).

    Without a subnet to broadcast on it offers no protocol, and rounds skip.
    ``nbns_walk_source`` reads which of the host's addresses each lookup is
    sent from, as the SMB clients' own list would be; tests fix it.
    """

    one_protocol_per_lookup = MACOS_WIRE.one_protocol_per_lookup

    def __init__(
        self,
        *,
        subnet: str | None,
        interface_ip: str | None,
        nbns_walk_source: Callable[[], list[NbnsWalkEntry] | None] | None = macos_nbns_walk,
    ) -> None:
        broadcast = subnet_broadcast(subnet) if subnet else None
        self._local = LocalNameProbeTransport(
            wire=MACOS_WIRE,
            destinations=Destinations(nbns=(broadcast, NBNS_PORT) if broadcast else None),
            interface_ip=interface_ip,
            lan=subnet,
            nbns_walk_source=nbns_walk_source,
        )
        self._protocols = frozenset({PROTOCOL_NBNS} if broadcast else ())

    async def protocols(self) -> frozenset[str]:
        return self._protocols

    async def probe(
        self, name: str, protocols: Iterable[str], connect: ConnectPlan | None = None
    ) -> list[NameAnswer]:
        return await self._local.probe(name, protocols, connect)


class LinuxLocalNameProbeTransport:
    """A Linux sensor on the host network: speak what the host resolver speaks."""

    one_protocol_per_lookup = LINUX_WIRE.one_protocol_per_lookup

    def __init__(self, *, interface_ip: str | None = None, subnet: str | None = None) -> None:
        self._interface_ip = interface_ip
        self._subnet = subnet

    async def protocols(self) -> frozenset[str]:
        return linux_probe_protocols()

    async def probe(
        self, name: str, protocols: Iterable[str], connect: ConnectPlan | None = None
    ) -> list[NameAnswer]:
        protocols = frozenset(protocols)
        transport = await linux_local_transport(self._interface_ip, protocols, lan=self._subnet)
        return await transport.probe(name, protocols, connect)


class SidecarNameProbeTransport:
    """A containerised Linux sensor: the host-network sidecar sends and listens."""

    # The sidecar sends with LINUX_WIRE.
    one_protocol_per_lookup = LINUX_WIRE.one_protocol_per_lookup

    def __init__(self, client: Any) -> None:
        self._client = client

    async def protocols(self) -> frozenset[str]:
        return frozenset(await self._client.name_probe_protocols())

    async def probe(
        self, name: str, protocols: Iterable[str], connect: ConnectPlan | None = None
    ) -> list[NameAnswer]:
        # The helper connects from the host's own network stack, as the
        # host's own client would; it checks the plan against its LAN.
        return await self._client.name_probe(name, sorted(protocols), connect=connect)


def lookup_protocols(
    available: frozenset[str], *, one_per_lookup: bool, rng: secrets.SystemRandom | None = None
) -> frozenset[str]:
    """The protocols one lookup uses: all of them, or one drawn at random."""
    if not one_per_lookup or len(available) <= 1:
        return available
    return frozenset({(rng or secrets.SystemRandom()).choice(sorted(available))})


@dataclass(frozen=True)
class ConnectDraw:
    """One lookup's connection, drawn before the lookup is sent.

    Every field is drawn whether or not the lookup is answered, and whether
    or not the connection happens, so the random stream, and with it
    everything the sensor does next, never depends on an answer.
    """

    connect: bool
    delay: float
    hold: float
    salt: bytes


def draw_connect(rng: secrets.SystemRandom, percent: int) -> ConnectDraw:
    return ConnectDraw(
        connect=rng.random() * 100 < percent,
        delay=rng.random(),
        hold=rng.random(),
        salt=rng.randbytes(SALT_BYTES),
    )


def connect_kind(protocols: frozenset[str]) -> str:
    """The client a lookup like this one comes from.

    NetBIOS names are looked up by SMB clients; a lookup that includes it is
    an SMB client's. Any other is a browser's.
    """
    return KIND_SMB if PROTOCOL_NBNS in protocols else KIND_HTTP


def connect_host(name: str, protocols: frozenset[str]) -> str:
    """The name as the client was given it: ``NAME.local`` for mDNS, else bare."""
    if PROTOCOL_MDNS in protocols and PROTOCOL_LLMNR not in protocols:
        return f"{name}.local"
    return name


def install_client_guid(seed: bytes) -> bytes:
    """This install's SMB client GUID: stable, as a host's own is, and not
    the host's hardware ID. A random (version 4) UUID in RFC 4122 byte
    order, as a client that copies a ``uuid_t`` into the field sends it."""
    raw = bytearray(derive_key(seed, "name_probe", "smb_client_guid")[:GUID_BYTES])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return bytes(raw)


def connect_plan(
    draw: ConnectDraw,
    *,
    name: str,
    protocols: frozenset[str],
    client_guid: bytes,
    own: Iterable[str],
) -> ConnectPlan | None:
    """The plan a lookup carries, or None when this lookup never connects."""
    if not draw.connect:
        return None
    return ConnectPlan(
        kind=connect_kind(protocols),
        host=connect_host(name, protocols),
        delay=draw.delay,
        hold=draw.hold,
        salt=draw.salt,
        client_guid=client_guid,
        own=frozenset(str(address) for address in own),
    )


def create_name_probe_transport(
    *, subnet: str | None, sensor_ip: str | None
) -> NameProbeTransport:
    helper_socket = os.environ.get("SQUIRRELOPS_NETWORK_HELPER_SOCKET", "")
    if helper_socket:
        from squirrelops_home_sensor.privileged.linux_sidecar import (
            LinuxNetworkHelperClient,
        )

        return SidecarNameProbeTransport(LinuxNetworkHelperClient(helper_socket))
    if sys.platform == "darwin":
        return MacOSNameProbeTransport(subnet=subnet, interface_ip=sensor_ip)
    return LinuxLocalNameProbeTransport(interface_ip=sensor_ip, subnet=subnet)


# -- Findings -----------------------------------------------------------------


@dataclass(frozen=True)
class _Source:
    ip: str
    mac: str | None

    def same_as(self, other: _Source) -> bool:
        if self.mac and other.mac:
            return self.mac == other.mac
        return self.ip == other.ip


@dataclass(frozen=True)
class _Held:
    """An earlier answered lookup's evidence, waiting for a confirmation."""

    row_id: int
    probed_at: str
    source: _Source
    answer: NameAnswer


@dataclass
class PoisoningFinding:
    """A source that answered two unrelated invented names with an address."""

    source_ip: str
    source_mac: str | None
    protocols: set[str] = field(default_factory=set)
    addresses: set[str] = field(default_factory=set)
    first_answered_at: str = ""
    confirmed_at: str = ""
    round_id: str = ""


class FindingRecorder(Protocol):
    async def record(
        self,
        finding: PoisoningFinding,
        *,
        consume: Callable[[aiosqlite.Connection], Awaitable[None]] | None = None,
    ) -> bool:
        """Store the finding's alert, running ``consume`` in the same transaction.

        ``consume`` receives the connection holding the write transaction.
        Either the alert and everything ``consume`` writes are stored, or
        neither is. Returns whether they were; ``consume`` raising
        ``EvidenceWithdrawnError`` stores neither and returns False.
        """
        ...


@dataclass(frozen=True)
class ProbeEvent:
    """One lookup a round sent, for a lab observer. Never persisted."""

    stage: str
    name: str
    protocols: tuple[str, ...]
    started_at: str
    ended_at: str
    answers: tuple[NameAnswer, ...]
    # The client the lookup would connect as if answered, or None.
    connect: str | None = None


ProbeObserver = Callable[[ProbeEvent], None]


# -- Probe --------------------------------------------------------------------


def _format(when: datetime) -> str:
    return when.astimezone(UTC).strftime(_TIMESTAMP)


def _local_now() -> datetime:
    return datetime.now(UTC).astimezone()


def _now() -> str:
    return _format(datetime.now(UTC))


@dataclass
class _Recurring:
    """An earlier name this install still looks up now and then."""

    name: str
    due_at: str


class NameProbe:
    """Run the tripwire on its own schedule until stopped."""

    def __init__(
        self,
        *,
        db: aiosqlite.Connection,
        config: dict[str, Any],
        seed: bytes,
        transport: NameProbeTransport,
        recorder: FindingRecorder,
        self_addresses: Callable[[], Iterable[str]],
        arp_mac: Callable[[str], str | None] | None = None,
        extra_reserved: Callable[[], Awaitable[Iterable[str]]] | None = None,
        rng: secrets.SystemRandom | None = None,
        sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
        observer: ProbeObserver | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._db = db
        self._config = config
        self._profile: NameProbeProfile = compile_name_probe_profile(seed)
        self._history_key = history_key(seed)
        self._client_guid = install_client_guid(seed)
        self._transport = transport
        self._recorder = recorder
        self._self_addresses = self_addresses
        self._arp_mac = arp_mac
        self._extra_reserved = extra_reserved
        self._rng = rng or secrets.SystemRandom()
        self._names = ProbeNameGenerator(self._profile, rng=self._rng)
        self._sleep = sleep
        self._observer = observer
        # The clock gives aware local time: the daily rhythm reads its hour.
        self._clock = clock or _local_now
        self._profile_weights = probe_schedule.profile_weights(self._profile)
        self._weights = self._profile_weights
        self._task: asyncio.Task[None] | None = None
        self._sampler: asyncio.Task[None] | None = None

    # -- Lifecycle -------------------------------------------------------------

    async def start(self) -> None:
        if self._task is None or self._task.done():
            self._task = asyncio.create_task(self._run(), name="name-probe")
        if self._sampler is None or self._sampler.done():
            self._sampler = asyncio.create_task(self._sample_loop(), name="name-probe-activity")

    async def stop(self) -> None:
        tasks = [task for task in (self._task, self._sampler) if task is not None]
        self._task = self._sampler = None
        for task in tasks:
            task.cancel()
        for task in tasks:
            try:
                await task
            except asyncio.CancelledError:
                pass

    async def _run(self) -> None:
        while True:
            try:
                await self.refresh_rhythm()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Name-probe could not read the LAN's daily rhythm")
            await self._sleep(self.next_delay())
            if not name_probe_enabled(self._config):
                continue
            try:
                await self.run_round()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Name-probe round failed")

    def next_delay(self) -> float:
        """Gap to the next probe: a Poisson process with a floor and a ceiling.

        Memoryless gaps carry no interval to learn and no phase relative to
        anything else the sensor does. The rate follows the daily rhythm, so
        rounds thin out in the hours this LAN is quiet.
        """
        return probe_schedule.next_gap(
            self._rng,
            self._clock(),
            self._weights,
            mean_seconds=self._profile.mean_interval_seconds,
            floor_seconds=self._profile.min_interval_seconds,
            cap_seconds=_MAX_GAP_SECONDS,
        )

    # -- Daily rhythm ------------------------------------------------------------

    async def _sample_loop(self) -> None:
        while True:
            try:
                await self.sample_activity()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Name-probe activity sample failed")
            await self._sleep(probe_schedule.SAMPLE_SECONDS)

    async def sample_activity(self) -> None:
        """Fold how many devices are online now into this local hour's mean.

        Reads the database only; nothing goes on the wire.
        """
        async with transaction(self._db):
            async with self._db.execute(
                "SELECT count(*) FROM devices WHERE is_online = 1"
            ) as cursor:
                row = await cursor.fetchone()
            online = float(row[0]) if row else 0.0
            await self._db.execute(
                "INSERT INTO name_probe_activity (hour, mean, samples) VALUES (?, ?, 1) "
                "ON CONFLICT(hour) DO UPDATE SET "
                "mean = mean + ? * (excluded.mean - mean), samples = samples + 1",
                (self._clock().hour, online, probe_schedule.SAMPLE_ALPHA),
            )

    async def refresh_rhythm(self) -> None:
        """Follow the LAN's learned rhythm once there is one, else the profile's."""
        async with self._db.execute(
            "SELECT hour, mean, samples FROM name_probe_activity"
        ) as cursor:
            rows = [(int(r[0]), float(r[1]), int(r[2])) for r in await cursor.fetchall()]
        learned = probe_schedule.learned_weights(rows, quiet_percent=self._profile.quiet_percent)
        self._weights = learned or self._profile_weights

    @property
    def rhythm(self) -> tuple[float, ...]:
        """The hourly weights the schedule follows now, for tests and the lab tool."""
        return self._weights

    def confirm_delay(self) -> float:
        low, high = self._profile.confirm_delay_seconds
        return self._rng.uniform(low, high)

    def recurring_gap(self) -> float:
        """Gap until a recurring name is asked again: memoryless, with a floor."""
        draw = self._rng.random()
        gap = -math.log(1.0 - draw) * self._profile.recurring_mean_gap_seconds
        return float(max(gap, self._profile.min_interval_seconds))

    def _timestamp(self) -> str:
        return _format(self._clock())

    # -- One round ---------------------------------------------------------------

    async def run_round(
        self, *, follow_up: bool | None = None, connect: bool | None = None
    ) -> list[PoisoningFinding]:
        """One lookup, and sometimes a second after the confirm delay.

        Whether the second follows is drawn before the first goes out, at
        this install's rate, so it never depends on an answer: an attacker
        who answers sees the same follow-ups as one who does not. A source is
        confirmed when it answers a second unrelated name within the hold
        window, in this round or a later one. ``follow_up`` fixes the draw,
        for tests and the lab tool.

        Whether each lookup connects to an answering host is drawn here too,
        before anything is sent; ``connect`` fixes those draws.
        """
        available = await self._transport.protocols()
        if not available:
            logger.debug("Name-probe skipped: this host sends no multicast name lookups")
            return []
        # Both lookups of a round use the same protocols, so a responder that
        # answers only one protocol can confirm within the round.
        protocols = lookup_protocols(
            available, one_per_lookup=self._transport.one_protocol_per_lookup, rng=self._rng
        )
        if follow_up is None:
            follow_up = self._rng.random() * 100 < self._profile.follow_up_percent
        # Both lookups' connections are drawn now, used or not.
        draws = [
            draw_connect(self._rng, self._profile.connect_back_percent) for _ in range(2)
        ]
        if connect is not None:
            draws = [replace(draw, connect=connect) for draw in draws]
        max_length = NETBIOS_MAX_LENGTH if PROTOCOL_NBNS in protocols else DEFAULT_MAX_LENGTH
        vocabulary, reserved = await self._name_context()
        used = await self._used_digests()
        recurring = await self._recurring_names(reserved)

        try:
            first_name = await self._pick(recurring, vocabulary, reserved, used, max_length)
        except NoNameAvailableError:
            logger.warning("Name-probe skipped: no acceptable name this round")
            return []
        round_id = secrets.token_hex(8)
        findings = await self._lookup_and_confirm(
            round_id, _STAGE_PROBE, first_name, protocols, draws[0]
        )
        if not follow_up:
            return findings

        await self._sleep(self.confirm_delay())
        # The second name must share no word with the first.
        try:
            second_name = await self._pick(
                recurring, vocabulary, reserved, used, max_length, avoid_parts=_parts(first_name)
            )
        except NoNameAvailableError:
            logger.warning("Name-probe follow-up skipped: no acceptable name")
            return findings
        findings += await self._lookup_and_confirm(
            round_id, _STAGE_CONFIRM, second_name, protocols, draws[1]
        )
        return findings

    async def _lookup_and_confirm(
        self,
        round_id: str,
        stage: str,
        name: str,
        protocols: frozenset[str],
        draw: ConnectDraw,
    ) -> list[PoisoningFinding]:
        probed_at = self._timestamp()
        plan = connect_plan(
            draw,
            name=name,
            protocols=protocols,
            client_guid=self._client_guid,
            own=self._self_addresses(),
        )
        positives = await self._positives(
            await self._lookup(stage, name, protocols, probed_at, plan)
        )
        held = await self._held_evidence(name, probed_at) if positives else []
        await self._record(round_id, stage, probed_at, name, protocols, positives)
        findings = self._match(held, positives, probed_at, round_id)
        recorded: list[PoisoningFinding] = []
        for finding, held in findings:
            # The evidence is used up only if the alert is stored with it, so
            # a failed or interrupted write leaves it to confirm again. It was
            # read before the alert's transaction: if it is gone by then, the
            # recorder stores nothing (``_mark_confirmed``).
            if await self._recorder.record(
                finding,
                consume=partial(self._mark_confirmed, round_id, finding.source_ip, held),
            ):
                recorded.append(finding)
        if positives and not recorded:
            logger.info("Name-probe: an unexpected answer is held as evidence pending confirmation")
        return recorded

    async def _lookup(
        self,
        stage: str,
        name: str,
        protocols: frozenset[str],
        started_at: str,
        plan: ConnectPlan | None,
    ) -> list[NameAnswer]:
        answers = await self._transport.probe(name, protocols, plan)
        if self._observer is not None:
            self._observer(
                ProbeEvent(
                    stage=stage,
                    name=name,
                    protocols=tuple(sorted(protocols)),
                    started_at=started_at,
                    ended_at=self._timestamp(),
                    answers=tuple(answers),
                    connect=plan.kind if plan is not None else None,
                )
            )
        return answers

    # -- Names -----------------------------------------------------------------

    async def draw_names(self, count: int) -> list[str]:
        """Draw ``count`` fresh names as a round would, marking each as used.

        For lab work: the names come from this install's profile and this
        LAN's vocabulary, so a reference host can look up the same shapes.
        """
        if count < 1:
            raise ValueError("count must be at least 1")
        protocols = await self._transport.protocols()
        max_length = NETBIOS_MAX_LENGTH if PROTOCOL_NBNS in protocols else DEFAULT_MAX_LENGTH
        vocabulary, reserved = await self._name_context()
        used = await self._used_digests()
        names = []
        for _ in range(count):
            name, _shape = await self._draw(vocabulary, reserved, used, max_length)
            names.append(name)
        return names

    async def _pick(
        self,
        recurring: list[_Recurring],
        vocabulary: LanVocabulary,
        reserved: set[str],
        used: set[str],
        max_length: int,
        *,
        avoid_parts: set[str] | None = None,
    ) -> str:
        """A recurring name that is due, else a new one.

        A new stale or legacy name takes a free recurring slot when it shares
        no word with the names already there, so two recurring names are
        always unrelated and can confirm each other.
        """
        now = self._clock()
        stamp = _format(now)
        avoid = _canonical_parts(avoid_parts or set())
        due = [
            entry
            for entry in recurring
            if entry.due_at <= stamp
            and len(entry.name) <= max_length
            and not avoid & _canonical_parts(_parts(entry.name))
        ]
        if due:
            entry = min(due, key=lambda candidate: candidate.due_at)
            due_at = _format(now + timedelta(seconds=self.recurring_gap()))
            async with transaction(self._db):
                await self._db.execute(
                    "UPDATE name_probe_recurring SET due_at = ? WHERE name = ?",
                    (due_at, entry.name),
                )
            entry.due_at = due_at
            return entry.name

        name, shape = await self._draw(
            vocabulary, reserved, used, max_length, avoid_parts=avoid_parts
        )
        taken = set().union(*(_canonical_parts(_parts(entry.name)) for entry in recurring))
        if (
            shape in _RECURRING_SHAPES
            and len(recurring) < self._profile.recurring_slots
            and not taken & _canonical_parts(_parts(name))
        ):
            low, high = self._profile.recurring_life_seconds
            entry = _Recurring(name, _format(now + timedelta(seconds=self.recurring_gap())))
            retire_at = _format(now + timedelta(seconds=self._rng.uniform(low, high)))
            async with transaction(self._db):
                await self._db.execute(
                    "INSERT OR IGNORE INTO name_probe_recurring "
                    "(name, added_at, due_at, retire_at) VALUES (?, ?, ?, ?)",
                    (name, stamp, entry.due_at, retire_at),
                )
            recurring.append(entry)
        return name

    async def _recurring_names(self, reserved: set[str]) -> list[_Recurring]:
        """This install's recurring names, after retiring any that are done.

        A name retires when its life is over, or when something on the LAN
        now uses it. Its digest stays in the history, so it never comes back.
        """
        stamp = self._timestamp()
        # The read and the retirements it decides are one write transaction.
        async with transaction(self._db):
            async with self._db.execute(
                "SELECT name, due_at, retire_at FROM name_probe_recurring ORDER BY added_at"
            ) as cursor:
                rows = await cursor.fetchall()
            kept: list[_Recurring] = []
            retired: list[tuple[str]] = []
            for name, due_at, retire_at in rows:
                if retire_at <= stamp or canonical(name) in reserved:
                    retired.append((name,))
                else:
                    kept.append(_Recurring(name, due_at))
            if retired:
                await self._db.executemany(
                    "DELETE FROM name_probe_recurring WHERE name = ?", retired
                )
        return kept

    async def _draw(
        self,
        vocabulary: LanVocabulary,
        reserved: set[str],
        used: set[str],
        max_length: int,
        *,
        avoid_parts: set[str] | None = None,
    ) -> tuple[str, str]:
        avoid = _canonical_parts(avoid_parts or set())

        def is_used(name: str) -> bool:
            if self._digest(name) in used:
                return True
            return bool(avoid & _canonical_parts(_parts(name)))

        name, shape = self._names.draw_with_shape(
            vocabulary, reserved=reserved, max_length=max_length, is_used=is_used
        )
        digest = self._digest(name)
        # Stored before the name is used, so a name is never asked twice.
        async with transaction(self._db):
            await self._db.execute(
                "INSERT OR IGNORE INTO name_probe_history (digest, probed_at) VALUES (?, ?)",
                (digest, self._timestamp()),
            )
        used.add(digest)
        return name, shape

    def _digest(self, name: str) -> str:
        return history_digest(self._history_key, name)

    async def _used_digests(self) -> set[str]:
        async with self._db.execute("SELECT digest FROM name_probe_history") as cursor:
            return {row[0] for row in await cursor.fetchall()}

    async def _name_context(self) -> tuple[LanVocabulary, set[str]]:
        """This LAN's naming style, and every name a probe must never use."""
        lan_names: list[str] = []
        reserved_raw: list[str] = []

        async def column(sql: str) -> list[str]:
            async with self._db.execute(sql) as cursor:
                return [row[0] for row in await cursor.fetchall() if isinstance(row[0], str)]

        lan_names += await column("SELECT hostname FROM devices WHERE hostname IS NOT NULL")
        lan_names += await column(
            "SELECT mdns_hostname FROM device_fingerprints WHERE mdns_hostname IS NOT NULL"
        )
        reserved_raw += lan_names
        reserved_raw += await column("SELECT custom_name FROM devices WHERE custom_name IS NOT NULL")
        reserved_raw += await column("SELECT name FROM decoys")
        reserved_raw += await column("SELECT hostname FROM decoy_hosts")
        reserved_raw += await column("SELECT mdns_name FROM mimic_templates WHERE mdns_name IS NOT NULL")
        reserved_raw += await column(
            "SELECT canary_hostname FROM planted_credentials WHERE canary_hostname IS NOT NULL"
        )
        reserved_raw += await column("SELECT canary_hostname FROM canary_observations")
        for raw in await column("SELECT config FROM decoys WHERE config IS NOT NULL"):
            reserved_raw += _config_names(raw)
        if self._extra_reserved is not None:
            reserved_raw += [name for name in await self._extra_reserved() if isinstance(name, str)]
        reserved_raw.append(socket.gethostname())

        reserved: set[str] = set()
        for raw in reserved_raw:
            reserved |= _reserved_forms(raw)
        return LanVocabulary.from_names(lan_names), reserved

    # -- Answers ----------------------------------------------------------------

    async def _positives(self, answers: list[NameAnswer]) -> list[tuple[_Source, NameAnswer]]:
        own = {str(address) for address in self._self_addresses()}
        positives: list[tuple[_Source, NameAnswer]] = []
        for answer in answers:
            try:
                source = ipaddress.ip_address(answer.source_ip)
                ipaddress.ip_address(answer.address)
            except ValueError:
                continue
            if answer.source_ip in own or source.is_loopback or source.is_unspecified:
                continue
            mac = await self._mac_for(answer.source_ip)
            positives.append((_Source(answer.source_ip, mac), answer))
        return positives

    async def _mac_for(self, ip: str) -> str | None:
        candidates: list[str] = []
        if self._arp_mac is not None:
            mac = self._arp_mac(ip)
            if mac:
                candidates.append(mac)
        if not candidates:
            async with self._db.execute(
                "SELECT mac_address FROM devices WHERE ip_address = ? "
                "AND mac_address IS NOT NULL ORDER BY last_seen DESC LIMIT 1",
                (ip,),
            ) as cursor:
                row = await cursor.fetchone()
            if row:
                candidates.append(str(row[0]))
        for candidate in candidates:
            try:
                return normalize_mac(candidate)
            except (TypeError, ValueError):
                continue
        return None

    async def _held_evidence(self, name: str, now: str) -> list[_Held]:
        """Earlier answered lookups still waiting for a confirmation.

        Only names that share no word with ``name`` count, so one source
        answering two related names is not confirmed by that alone.
        """
        cutoff = _format(
            datetime.strptime(now, _TIMESTAMP).replace(tzinfo=UTC)
            - timedelta(seconds=_HOLD_SECONDS)
        )
        avoid = _canonical_parts(_parts(name))
        async with self._db.execute(
            "SELECT id, probed_at, protocol, answered_by_ip, answered_by_mac, answer, probed_name "
            "FROM name_probe_observations WHERE confirmed = 0 AND answered_by_ip IS NOT NULL "
            "AND probed_name IS NOT NULL AND probed_at >= ? ORDER BY id",
            (cutoff,),
        ) as cursor:
            rows = await cursor.fetchall()
        held: list[_Held] = []
        for row in rows:
            if avoid & _canonical_parts(_parts(row[6])):
                continue
            held.append(
                _Held(
                    row_id=row[0],
                    probed_at=row[1],
                    source=_Source(row[3], row[4]),
                    answer=NameAnswer(row[2], row[3], row[5] or ""),
                )
            )
        return held

    @staticmethod
    def _match(
        held: list[_Held],
        positives: list[tuple[_Source, NameAnswer]],
        confirmed_at: str,
        round_id: str,
    ) -> list[tuple[PoisoningFinding, list[_Held]]]:
        findings: list[tuple[PoisoningFinding, list[_Held]]] = []
        for source, _answer in positives:
            if any(source.same_as(_Source(f.source_ip, f.source_mac)) for f, _ in findings):
                continue
            earlier = [h for h in held if h.source.same_as(source)]
            if not earlier:
                continue
            mac = source.mac or next((h.source.mac for h in earlier if h.source.mac), None)
            finding = PoisoningFinding(
                source_ip=source.ip,
                source_mac=mac,
                first_answered_at=min(h.probed_at for h in earlier),
                confirmed_at=confirmed_at,
                round_id=round_id,
            )
            answers = [h.answer for h in earlier] + [a for s, a in positives if s.same_as(source)]
            for answer in answers:
                finding.protocols.add(answer.protocol)
                if answer.address:
                    finding.addresses.add(answer.address)
            findings.append((finding, earlier))
        return findings

    # -- Persistence --------------------------------------------------------------

    async def _record(
        self,
        round_id: str,
        stage: str,
        probed_at: str,
        name: str,
        protocols: frozenset[str],
        positives: list[tuple[_Source, NameAnswer]],
    ) -> None:
        rows: list[tuple[Any, ...]] = []
        for protocol in sorted(protocols):
            answered = [(s, a) for s, a in positives if a.protocol == protocol]
            if not answered:
                rows.append((probed_at, protocol, None, None, None, round_id, stage, None))
                continue
            for source, answer in answered:
                # The name is kept only when something answered it.
                rows.append(
                    (
                        probed_at,
                        protocol,
                        source.ip,
                        source.mac,
                        answer.address,
                        round_id,
                        stage,
                        name,
                    )
                )
        async with transaction(self._db):
            await self._db.executemany(
                """INSERT INTO name_probe_observations
                   (probed_at, protocol, answered_by_ip, answered_by_mac, answer,
                    probe_round, stage, probed_name)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )

    async def _mark_confirmed(
        self, round_id: str, source_ip: str, held: list[_Held], db: aiosqlite.Connection
    ) -> None:
        """Mark this lookup's answers from the source, and the held evidence it
        confirmed, so neither confirms anything again.

        Runs on ``db`` inside the recorder's alert write transaction (the
        shared connection's coordinator), so the evidence is used up only if
        the alert is stored.

        The held evidence was read before that transaction. If any of it is
        gone (retention purged it) or already confirmed something, this
        confirmation does not stand: ``EvidenceWithdrawnError`` rolls the alert
        back. A row is matched by what it recorded as well as its id: these
        ids are rowids, and a purged row's id is reused by the next insert.
        """
        still_held = 0
        for evidence in held:
            cursor = await db.execute(
                "UPDATE name_probe_observations SET confirmed = 1 "
                "WHERE id = ? AND confirmed = 0 AND probed_at = ? "
                "AND answered_by_ip = ? AND protocol = ?",
                (
                    evidence.row_id,
                    evidence.probed_at,
                    evidence.source.ip,
                    evidence.answer.protocol,
                ),
            )
            still_held += cursor.rowcount
        if still_held != len(held):
            raise EvidenceWithdrawnError(
                f"{len(held) - still_held} of {len(held)} held answers are gone"
            )
        await db.execute(
            "UPDATE name_probe_observations SET confirmed = 1 "
            "WHERE probe_round = ? AND answered_by_ip = ?",
            (round_id, source_ip),
        )


def _parts(name: str) -> set[str]:
    return {part for part in name.replace("_", "-").split("-") if len(part) >= 3}


def _canonical_parts(parts: Iterable[str]) -> set[str]:
    return {canonical(part) for part in parts}


def _reserved_forms(raw: str) -> set[str]:
    """Every form in which a stored name could collide with a probe name."""
    forms: set[str] = set()
    label = host_label(raw)
    if label is not None:
        forms.add(canonical(label))
    text = raw.strip().casefold()
    if text:
        forms.add(text)
        forms.add(text.replace(" ", "-"))
        forms.add(text.replace(" ", ""))
        forms.add(canonical(text))
    return forms


def _config_names(raw: str) -> list[str]:
    """Host-like strings in a decoy's stored config (mimic hostnames and similar)."""
    try:
        decoded = json.loads(raw)
    except (TypeError, ValueError):
        return []
    found: list[str] = []

    def walk(value: Any, key: str = "") -> None:
        if isinstance(value, dict):
            for child_key, child in value.items():
                walk(child, str(child_key).lower())
        elif isinstance(value, list):
            for child in value:
                walk(child, key)
        elif isinstance(value, str) and ("host" in key or "name" in key) and len(value) <= 253:
            found.append(value)

    walk(decoded)
    return found
