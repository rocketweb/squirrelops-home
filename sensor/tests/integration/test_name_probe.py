"""Name-poisoning tripwire, end to end against a stub responder.

The transport is replaced by a responder stub so the detection rule, storage,
and alert are exercised without multicast. The wire itself is covered in
``tests/unit/test_name_wire.py``. Addresses are documentation values.
"""

from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import random
import sqlite3
import statistics
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import aiosqlite
import pytest

from squirrelops_home_sensor.alerts.name_poisoning import TITLE, NamePoisoningAlertRecorder
from squirrelops_home_sensor.alerts.types import AlertType
from squirrelops_home_sensor.db.coordinator import connect_database, transaction
from squirrelops_home_sensor.db.schema import create_all_tables
from squirrelops_home_sensor.decoys.profile import compile_name_probe_profile
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from squirrelops_home_sensor.security import name_probe as name_probe_module
from squirrelops_home_sensor.security.name_probe import (
    LinuxLocalNameProbeTransport,
    MacOSNameProbeTransport,
    NameProbe,
    SidecarNameProbeTransport,
    lookup_protocols,
)
from squirrelops_home_sensor.security.name_wire import NameAnswer

SEED = hashlib.sha256(b"name-probe-integration").digest()
SENSOR_IP = "192.0.2.10"
POISONER_IP = "192.0.2.66"
POISONER_MAC = "00:00:5E:00:53:66"
OTHER_IP = "192.0.2.77"
PROTOCOLS = frozenset({"mdns", "nbns"})


class StubNetwork:
    """Answers lookups the way the configured hosts on a LAN would."""

    def __init__(
        self,
        answerers_per_call: list[list[str]] | None = None,
        *,
        poison_all: str | None = None,
        protocols: frozenset[str] = PROTOCOLS,
        one_protocol_per_lookup: bool = False,
    ):
        self._per_call = answerers_per_call or []
        self._poison_all = poison_all
        self._protocols = protocols
        self.one_protocol_per_lookup = one_protocol_per_lookup
        self.names: list[str] = []
        self.sent: list[frozenset[str]] = []
        self.plans: list[Any] = []

    async def protocols(self) -> frozenset[str]:
        return self._protocols

    async def probe(self, name: str, protocols, connect=None) -> list[NameAnswer]:
        index = len(self.names)
        self.names.append(name)
        self.sent.append(frozenset(protocols))
        self.plans.append(connect)
        if self._poison_all:
            sources = [self._poison_all]
        else:
            sources = self._per_call[index] if index < len(self._per_call) else []
        return [NameAnswer(protocol, source, source) for source in sources for protocol in sorted(protocols)]


class NoSleep:
    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)


class FakeClock:
    """A clock that moves only when the probe sleeps or a test advances it."""

    def __init__(self) -> None:
        self.now = datetime(2026, 12, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)

    async def sleep(self, delay: float) -> None:
        self.advance(delay)


class RepeatAnswerer(StubNetwork):
    """A poisoner that answers only names it has heard asked before."""

    def __init__(self, source: str) -> None:
        super().__init__()
        self._source = source

    async def probe(self, name: str, protocols, connect=None) -> list[NameAnswer]:
        heard = name in self.names
        self.names.append(name)
        self.sent.append(frozenset(protocols))
        self.plans.append(connect)
        if not heard:
            return []
        return [NameAnswer(protocol, self._source, self._source) for protocol in sorted(protocols)]


def _config(enabled: bool = True) -> dict[str, Any]:
    return {"tripwires": {"name_poisoning": enabled}}


async def _device(db, ip: str, mac: str, *, hostname: str = "test-host-a", trusted: bool = False) -> int:
    cursor = await db.execute(
        "INSERT INTO devices (ip_address, mac_address, hostname, vendor, first_seen, last_seen, "
        "trusted_scanner) VALUES (?, ?, ?, 'Example Vendor', '2026-01-01T00:00:00Z', "
        "'2026-01-01T00:00:00Z', ?)",
        (ip, mac, hostname, 1 if trusted else 0),
    )
    await db.commit()
    return cursor.lastrowid


def _probe(
    db, event_bus, network, *, config=None, sleep=None, arp=None, rng=None, clock=None
) -> NameProbe:
    return NameProbe(
        db=db,
        config=config or _config(),
        seed=SEED,
        transport=network,
        recorder=NamePoisoningAlertRecorder(db=db, event_bus=event_bus),
        self_addresses=lambda: {SENSOR_IP},
        arp_mac=arp,
        sleep=sleep or (clock.sleep if clock else NoSleep()),
        rng=rng,
        clock=clock,
    )


async def _alerts(db) -> list[Any]:
    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE alert_type = ? ORDER BY id",
        (AlertType.SECURITY_NAME_POISONING.value,),
    )
    return await cursor.fetchall()


async def _observations(db) -> list[Any]:
    cursor = await db.execute("SELECT * FROM name_probe_observations ORDER BY id")
    return await cursor.fetchall()


def _capture(event_bus) -> list[tuple[str, dict]]:
    seen: list[tuple[str, dict]] = []

    async def collect(event: dict) -> None:
        seen.append((event["event_type"], event["payload"]))

    event_bus.subscribe(["alert.new", "alert.updated"], collect)
    return seen


async def _drain() -> None:
    for _ in range(5):
        await asyncio.sleep(0)


# -- Detection rule ------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_source_answering_two_invented_names_raises_one_critical_alert(db, event_bus) -> None:
    device_id = await _device(db, POISONER_IP, POISONER_MAC)
    seen = _capture(event_bus)
    network = StubNetwork(poison_all=POISONER_IP)

    findings = await _probe(db, event_bus, network).run_round(follow_up=True)
    await _drain()

    assert len(findings) == 1
    [alert] = await _alerts(db)
    assert alert["severity"] == "critical"
    assert alert["title"] == TITLE
    assert alert["source_ip"] == POISONER_IP
    assert alert["source_mac"] == POISONER_MAC
    assert alert["device_id"] == device_id
    assert alert["issue_key"] == f"poison:{POISONER_MAC.lower()}"
    detail = json.loads(alert["detail"])
    assert detail["protocols"] == sorted(PROTOCOLS)
    assert detail["confirmation_count"] == 1
    # The alert never carries the names that were looked up.
    assert not any(name in alert["detail"] for name in network.names)
    assert [event for event, _ in seen] == ["alert.new"]

    # Two different, unrelated names were used.
    first, second = network.names
    assert first.casefold() != second.casefold()


@pytest.mark.asyncio
async def test_a_transport_that_groups_protocols_sends_them_together(db, event_bus) -> None:
    network = StubNetwork(poison_all=POISONER_IP)
    await _probe(db, event_bus, network).run_round(follow_up=True)
    assert network.sent == [PROTOCOLS, PROTOCOLS]


@pytest.mark.asyncio
async def test_linux_style_round_uses_one_protocol_for_both_lookups(db, event_bus) -> None:
    await _device(db, POISONER_IP, POISONER_MAC)
    network = StubNetwork(
        poison_all=POISONER_IP,
        protocols=frozenset({"llmnr", "mdns"}),
        one_protocol_per_lookup=True,
    )

    findings = await _probe(db, event_bus, network).run_round(follow_up=True)

    assert len(findings) == 1
    first, second = network.sent
    assert len(first) == 1 and first == second
    [alert] = await _alerts(db)
    assert json.loads(alert["detail"])["protocols"] == sorted(first)


@pytest.mark.asyncio
async def test_linux_style_rounds_cover_every_protocol(db, event_bus) -> None:
    network = StubNetwork(protocols=frozenset({"llmnr", "mdns"}), one_protocol_per_lookup=True)
    probe = _probe(db, event_bus, network)
    for _ in range(40):
        await probe.run_round()
    assert all(len(sent) == 1 for sent in network.sent)
    assert set().union(*network.sent) == {"llmnr", "mdns"}


def test_lookup_protocols() -> None:
    both = frozenset({"llmnr", "mdns"})
    assert lookup_protocols(both, one_per_lookup=False) == both
    assert lookup_protocols(frozenset({"mdns"}), one_per_lookup=True) == {"mdns"}
    assert lookup_protocols(frozenset(), one_per_lookup=True) == frozenset()
    assert len(lookup_protocols(both, one_per_lookup=True)) == 1


@pytest.mark.asyncio
async def test_macos_looks_names_up_over_netbios_only() -> None:
    # On macOS an mDNS answer sent to the responder port reaches mDNSResponder,
    # not the sensor, so the sensor looks names up the way its SMB clients do.
    on_lan = MacOSNameProbeTransport(subnet="192.0.2.0/24", interface_ip=SENSOR_IP)
    assert await on_lan.protocols() == frozenset({"nbns"})
    no_subnet = MacOSNameProbeTransport(subnet=None, interface_ip=SENSOR_IP)
    assert await no_subnet.protocols() == frozenset()


def test_platform_transports_say_how_a_lookup_groups_protocols() -> None:
    assert MacOSNameProbeTransport.one_protocol_per_lookup is True
    assert LinuxLocalNameProbeTransport.one_protocol_per_lookup is True
    assert SidecarNameProbeTransport.one_protocol_per_lookup is True


@pytest.mark.asyncio
async def test_a_single_answer_is_evidence_only(db, event_bus) -> None:
    await _device(db, POISONER_IP, POISONER_MAC)
    network = StubNetwork([[POISONER_IP], []])

    assert await _probe(db, event_bus, network).run_round(follow_up=True) == []
    assert await _alerts(db) == []
    answered = [row for row in await _observations(db) if row["answered_by_ip"]]
    assert {row["stage"] for row in answered} == {"probe"}
    assert all(row["confirmed"] == 0 for row in answered)
    assert all(row["probed_name"] == network.names[0] for row in answered)


@pytest.mark.asyncio
async def test_a_silent_network_records_probes_without_names(db, event_bus) -> None:
    network = StubNetwork([[], []])

    assert await _probe(db, event_bus, network).run_round(follow_up=True) == []
    rows = await _observations(db)
    assert {row["protocol"] for row in rows} == set(PROTOCOLS)
    assert all(row["answered_by_ip"] is None and row["probed_name"] is None for row in rows)
    # The follow-up goes out though nothing answered.
    assert len(network.names) == 2
    assert await _alerts(db) == []


@pytest.mark.asyncio
async def test_two_different_sources_do_not_confirm_each_other(db, event_bus) -> None:
    await _device(db, POISONER_IP, POISONER_MAC)
    await _device(db, OTHER_IP, "00:00:5E:00:53:77", hostname="test-host-b")
    network = StubNetwork([[POISONER_IP], [OTHER_IP]])

    assert await _probe(db, event_bus, network).run_round(follow_up=True) == []
    assert await _alerts(db) == []


@pytest.mark.asyncio
async def test_answers_from_this_sensor_are_ignored(db, event_bus) -> None:
    network = StubNetwork(poison_all=SENSOR_IP)

    assert await _probe(db, event_bus, network).run_round(follow_up=True) == []
    assert await _alerts(db) == []
    assert all(row["answered_by_ip"] is None for row in await _observations(db))


@pytest.mark.asyncio
async def test_a_later_confirmation_updates_the_open_alert(db, event_bus) -> None:
    await _device(db, POISONER_IP, POISONER_MAC)
    seen = _capture(event_bus)
    probe = _probe(db, event_bus, StubNetwork(poison_all=POISONER_IP))

    await probe.run_round(follow_up=True)
    await db.execute("UPDATE home_alerts SET read_at = '2026-12-01T00:00:00Z'")
    await db.commit()
    await probe.run_round(follow_up=True)
    await _drain()

    [alert] = await _alerts(db)
    assert json.loads(alert["detail"])["confirmation_count"] == 2
    assert alert["read_at"] is None
    assert [event for event, _ in seen] == ["alert.new", "alert.updated"]


@pytest.mark.asyncio
async def test_a_confirmation_after_the_alert_was_actioned_opens_a_new_one(db, event_bus) -> None:
    await _device(db, POISONER_IP, POISONER_MAC)
    probe = _probe(db, event_bus, StubNetwork(poison_all=POISONER_IP))

    await probe.run_round(follow_up=True)
    await db.execute("UPDATE home_alerts SET actioned_at = '2026-12-01T00:00:00Z'")
    await db.commit()
    await probe.run_round(follow_up=True)

    assert len(await _alerts(db)) == 2


@pytest.mark.asyncio
async def test_a_trusted_scanner_still_alerts_and_is_marked(db, event_bus) -> None:
    await _device(db, POISONER_IP, POISONER_MAC, trusted=True)

    await _probe(db, event_bus, StubNetwork(poison_all=POISONER_IP)).run_round(follow_up=True)

    [alert] = await _alerts(db)
    assert json.loads(alert["detail"])["trusted_scanner"] is True


@pytest.mark.asyncio
async def test_unknown_device_is_keyed_by_address_then_joined_once_its_mac_is_known(db, event_bus) -> None:
    probe = _probe(db, event_bus, StubNetwork(poison_all=POISONER_IP))
    await probe.run_round(follow_up=True)
    [alert] = await _alerts(db)
    assert alert["issue_key"] == f"poison:ip:{POISONER_IP}"

    await _device(db, POISONER_IP, POISONER_MAC)
    await probe.run_round(follow_up=True)

    [alert] = await _alerts(db)
    assert alert["issue_key"] == f"poison:{POISONER_MAC.lower()}"
    assert alert["source_mac"] == POISONER_MAC
    assert json.loads(alert["detail"])["confirmation_count"] == 2


@pytest.mark.asyncio
async def test_latest_arp_snapshot_attributes_a_host_not_yet_in_inventory(db, event_bus) -> None:
    probe = _probe(
        db,
        event_bus,
        StubNetwork(poison_all=POISONER_IP),
        arp=lambda ip: "0:0:5e:0:53:66" if ip == POISONER_IP else None,
    )
    await probe.run_round(follow_up=True)
    [alert] = await _alerts(db)
    assert alert["source_mac"] == POISONER_MAC


# -- Follow-ups and held evidence ---------------------------------------------------


async def _schedule(network: StubNetwork, rounds: int) -> list[tuple[int, tuple[float, ...]]]:
    """What a fresh install's rounds send, as lookups and waits per round."""
    conn = await connect_database(":memory:")
    conn.row_factory = aiosqlite.Row
    await create_all_tables(conn)
    try:
        sleep = NoSleep()
        probe = NameProbe(
            db=conn,
            config=_config(),
            seed=SEED,
            transport=network,
            recorder=NamePoisoningAlertRecorder(db=conn, event_bus=EventBus(EventLog(conn))),
            self_addresses=lambda: {SENSOR_IP},
            rng=random.Random(20261204),  # type: ignore[arg-type]
            sleep=sleep,
        )
        shape = []
        for _ in range(rounds):
            before_names, before_waits = len(network.names), len(sleep.delays)
            await probe.run_round()
            shape.append((len(network.names) - before_names, tuple(sleep.delays[before_waits:])))
        return shape
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_follow_ups_never_depend_on_an_answer() -> None:
    answered = await _schedule(StubNetwork(poison_all=POISONER_IP), 60)
    silent = await _schedule(StubNetwork(), 60)
    # The same draws give the same lookups and waits, answered or not.
    assert answered == silent
    assert {count for count, _ in answered} == {1, 2}


@pytest.mark.asyncio
async def test_follow_ups_come_at_the_install_rate(db, event_bus) -> None:
    network = StubNetwork()
    probe = _probe(db, event_bus, network, rng=random.Random(7))
    rounds = 400
    for _ in range(rounds):
        await probe.run_round()
    rate = 100 * (len(network.names) - rounds) / rounds
    assert abs(rate - compile_name_probe_profile(SEED).follow_up_percent) < 10


@pytest.mark.asyncio
async def test_an_answer_held_from_an_earlier_round_is_confirmed_later(db, event_bus) -> None:
    await _device(db, POISONER_IP, POISONER_MAC)
    network = StubNetwork(poison_all=POISONER_IP)
    probe = _probe(db, event_bus, network, rng=random.Random(4))

    assert await probe.run_round(follow_up=False) == []
    assert await _alerts(db) == []
    [finding] = await probe.run_round(follow_up=False)
    # Only unrelated names confirm each other; the seed gives two.
    first, second = network.names
    assert not name_probe_module._canonical_parts(
        name_probe_module._parts(first)
    ) & name_probe_module._canonical_parts(name_probe_module._parts(second))

    first_row = (await _observations(db))[0]
    assert finding.first_answered_at == first_row["probed_at"]
    [alert] = await _alerts(db)
    assert json.loads(alert["detail"])["confirmation_count"] == 1
    assert all(row["confirmed"] == 1 for row in await _observations(db))
    # Used evidence confirms nothing again: the next answer starts a new pair.
    assert await probe.run_round(follow_up=False) == []


@pytest.mark.asyncio
async def test_held_evidence_purged_before_the_alert_write_confirms_nothing(
    db, event_bus, monkeypatch
) -> None:
    """Fourth review audit, name probe. The held answers are read before the
    alert's write transaction; retention can purge them in between. At
    d759416 the alert was raised from evidence that no longer existed (the
    rowcount of the update that used it up was never checked). Now the
    confirmation is withdrawn and nothing is raised."""
    await _device(db, POISONER_IP, POISONER_MAC)
    probe = _probe(db, event_bus, StubNetwork(poison_all=POISONER_IP), rng=random.Random(4))
    assert await probe.run_round(follow_up=False) == []

    read_held = probe._held_evidence

    async def held_then_purged(name: str, now: str):
        held = await read_held(name, now)
        # Retention, in its own write transaction.
        async with transaction(db):
            await db.execute("DELETE FROM name_probe_observations")
        return held

    monkeypatch.setattr(probe, "_held_evidence", held_then_purged)
    assert await probe.run_round(follow_up=False) == []
    assert await _alerts(db) == []


@pytest.mark.asyncio
async def test_held_evidence_expires(db, event_bus) -> None:
    probe = _probe(db, event_bus, StubNetwork(poison_all=POISONER_IP))
    await probe.run_round(follow_up=False)
    await db.execute("UPDATE name_probe_observations SET probed_at = '2026-01-01T00:00:00.000000Z'")
    await db.commit()

    assert await probe.run_round(follow_up=False) == []
    assert await _alerts(db) == []


async def _fail_alert_writes(db) -> None:
    """Make the next alert write fail inside SQLite, as a full disk would."""
    await db.execute(
        "CREATE TRIGGER fail_alert_write BEFORE INSERT ON home_alerts "
        "BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END"
    )
    await db.commit()


async def _restore_alert_writes(db) -> None:
    await db.execute("DROP TRIGGER fail_alert_write")
    await db.commit()


@pytest.mark.asyncio
async def test_evidence_stays_held_when_the_alert_cannot_be_written(db, event_bus) -> None:
    await _device(db, POISONER_IP, POISONER_MAC)
    probe = _probe(db, event_bus, StubNetwork(poison_all=POISONER_IP), rng=random.Random(4))
    await _fail_alert_writes(db)

    with pytest.raises(sqlite3.IntegrityError, match="disk is full"):
        await probe.run_round(follow_up=True)

    # The confirmation did not happen, so none of its evidence is used up.
    assert await _alerts(db) == []
    failed = await _observations(db)
    assert failed and all(row["confirmed"] == 0 for row in failed)

    await _restore_alert_writes(db)
    [finding] = await probe.run_round(follow_up=False)

    assert finding.first_answered_at == failed[0]["probed_at"]
    [alert] = await _alerts(db)
    assert json.loads(alert["detail"])["confirmation_count"] == 1


@pytest.mark.asyncio
async def test_evidence_stays_held_when_the_confirmation_is_interrupted(
    db, event_bus, monkeypatch
) -> None:
    await _device(db, POISONER_IP, POISONER_MAC)
    probe = _probe(db, event_bus, StubNetwork(poison_all=POISONER_IP), rng=random.Random(4))
    original = NamePoisoningAlertRecorder._device

    async def interrupted(self, *args, **kwargs):
        raise asyncio.CancelledError

    monkeypatch.setattr(NamePoisoningAlertRecorder, "_device", interrupted)
    with pytest.raises(asyncio.CancelledError):
        await probe.run_round(follow_up=True)

    assert await _alerts(db) == []
    assert all(row["confirmed"] == 0 for row in await _observations(db))

    monkeypatch.setattr(NamePoisoningAlertRecorder, "_device", original)
    assert len(await probe.run_round(follow_up=False)) == 1
    assert len(await _alerts(db)) == 1


class _Crash(BaseException):
    """The sensor process dying at this point."""


async def _file_db(tmp_path) -> aiosqlite.Connection:
    """The sensor's shared connection on a database file, as in production."""
    conn = await connect_database(str(tmp_path / "squirrelops.db"))
    conn.row_factory = aiosqlite.Row
    await conn.execute("PRAGMA foreign_keys = ON")
    await create_all_tables(conn)
    return conn


@pytest.mark.asyncio
@pytest.mark.parametrize("writers", [("publish",), ("write",), ("publish", "write")])
async def test_other_writers_cannot_commit_evidence_without_its_alert(
    tmp_path, monkeypatch, writers
) -> None:
    """Sensor work on the shared connection commits while the alert is being written.

    An event publish, an ordinary table write that never touches the event
    bus, or both, land between using up the evidence and storing its alert,
    and then the alert write fails. The evidence must stay free to confirm
    again, no alert may exist, and the other writers' work must be kept.
    """
    db = await _file_db(tmp_path)
    try:
        bus = EventBus(EventLog(db))
        await _device(db, POISONER_IP, POISONER_MAC)
        probe = _probe(db, bus, StubNetwork(poison_all=POISONER_IP), rng=random.Random(4))
        others: list[asyncio.Task[Any]] = []

        async def ordinary_write() -> None:
            # As sensor code writes: in its own write transaction.
            async with transaction(db):
                await db.execute(
                    "UPDATE devices SET vendor = 'Example Vendor B' WHERE ip_address = ?",
                    (POISONER_IP,),
                )

        def other_task(coro: Any) -> asyncio.Task[Any]:
            # Other sensor work runs in its own task, not one the recorder
            # started inside its transaction (which would be part of it).
            return asyncio.get_running_loop().create_task(
                coro, context=contextvars.Context()
            )

        async def interrupted_insert(self, *args, **kwargs):
            if "publish" in writers:
                others.append(
                    other_task(bus.publish("system.scan_complete", {"device_count": 1}))
                )
            if "write" in writers:
                others.append(other_task(ordinary_write()))
            await asyncio.sleep(0.2)
            raise sqlite3.OperationalError("disk I/O error")

        monkeypatch.setattr(NamePoisoningAlertRecorder, "_insert", interrupted_insert)
        with pytest.raises(sqlite3.OperationalError):
            await probe.run_round(follow_up=True)
        await asyncio.gather(*others)

        assert await _alerts(db) == []
        observations = await _observations(db)
        assert observations and all(row["confirmed"] == 0 for row in observations)
        # The other writers' work is kept.
        cursor = await db.execute("SELECT vendor FROM devices WHERE ip_address = ?", (POISONER_IP,))
        vendor = (await cursor.fetchone())["vendor"]
        assert vendor == ("Example Vendor B" if "write" in writers else "Example Vendor")
        cursor = await db.execute(
            "SELECT COUNT(*) FROM events WHERE event_type = 'system.scan_complete'"
        )
        assert (await cursor.fetchone())[0] == (1 if "publish" in writers else 0)
    finally:
        await db.close()


@pytest.mark.asyncio
async def test_a_crash_before_fan_out_still_delivers_the_poisoning_alert(
    tmp_path, monkeypatch
) -> None:
    """The process dies after the alert is stored and before anyone hears of it."""
    from tests.integration.outbox_harness import delivered_after_restart

    db = await _file_db(tmp_path)
    try:
        bus = EventBus(EventLog(db))
        await _device(db, POISONER_IP, POISONER_MAC)
        probe = _probe(db, bus, StubNetwork(poison_all=POISONER_IP), rng=random.Random(4))
        _crash_before_alert_fan_out(monkeypatch)

        with pytest.raises(_Crash):
            await probe.run_round(follow_up=True)

        [alert] = await _alerts(db)
        sent = await delivered_after_restart(db)
        assert [(item["event_type"], item["id"]) for item in sent] == [("alert.new", alert["id"])]
    finally:
        await db.close()


def _crash_before_alert_fan_out(monkeypatch) -> None:
    """Kill the process wherever an alert event leaves the recorder."""
    append = EventLog.append
    broadcast = EventBus._broadcast

    async def crashing_append(self, event_type, payload, source_id=None):
        if event_type.startswith("alert."):
            raise _Crash
        return await append(self, event_type, payload, source_id=source_id)

    def crashing_broadcast(self, seq, event_type, payload, source_id):
        if event_type.startswith("alert."):
            raise _Crash
        return broadcast(self, seq, event_type, payload, source_id)

    monkeypatch.setattr(EventLog, "append", crashing_append)
    monkeypatch.setattr(EventBus, "_broadcast", crashing_broadcast)


@pytest.mark.asyncio
async def test_a_related_earlier_name_does_not_confirm(db, event_bus) -> None:
    probe = _probe(db, event_bus, StubNetwork())
    await db.execute(
        "INSERT INTO name_probe_observations (probed_at, protocol, answered_by_ip, answer, "
        "probe_round, stage, probed_name) VALUES (?, 'mdns', ?, ?, 'r1', 'probe', 'garage-printer')",
        (name_probe_module._now(), POISONER_IP, POISONER_IP),
    )
    await db.commit()
    now = name_probe_module._now()
    assert await probe._held_evidence("printer-old", now) == []
    [held] = await probe._held_evidence("study-nas", now)
    assert held.source.ip == POISONER_IP


# -- Names and history ------------------------------------------------------------


@pytest.mark.asyncio
async def test_probe_never_uses_a_name_that_exists_on_this_lan(db, event_bus) -> None:
    await _device(db, OTHER_IP, "00:00:5E:00:53:77", hostname="test-host-b")
    await db.execute(
        "INSERT INTO decoys (name, decoy_type, bind_address, port, status, created_at, updated_at) "
        "VALUES ('files-backup', 'file_share', '192.0.2.20', 8080, 'active', '2026-01-01', '2026-01-01')"
    )
    await db.commit()
    network = StubNetwork([[] for _ in range(300)])
    probe = _probe(db, event_bus, network)
    for _ in range(300):
        await probe.run_round()
    keys = [name.casefold() for name in network.names]
    assert "test-host-b" not in keys and "files-backup" not in keys
    assert len(set(keys)) == len(keys)


@pytest.mark.asyncio
async def test_history_holds_digests_not_names_and_survives_a_restart(db, event_bus) -> None:
    first_network = StubNetwork([[]])
    await _probe(db, event_bus, first_network).run_round(follow_up=False)
    cursor = await db.execute("SELECT digest FROM name_probe_history")
    digests = [row[0] for row in await cursor.fetchall()]
    assert len(digests) == 1
    assert first_network.names[0].casefold() not in digests[0]

    # A new process with the same seed refuses the same name.
    second = _probe(db, event_bus, StubNetwork())
    assert second._digest(first_network.names[0]) in await second._used_digests()


# -- Recurring names --------------------------------------------------------------


async def _recurring_rows(db) -> dict[str, Any]:
    cursor = await db.execute("SELECT * FROM name_probe_recurring")
    return {row["name"]: row for row in await cursor.fetchall()}


async def _run_weeks(
    network: StubNetwork, rounds: int
) -> tuple[list[tuple[str, str]], dict[str, str]]:
    """A fresh install's lookups over weeks of rounds, with their times, and
    when each recurring name was due to retire."""
    conn = await connect_database(":memory:")
    conn.row_factory = aiosqlite.Row
    await create_all_tables(conn)
    clock = FakeClock()
    asked: list[tuple[str, str]] = []

    original = network.probe

    async def timed(name: str, protocols, connect=None) -> list[NameAnswer]:
        asked.append((name, name_probe_module._format(clock())))
        return await original(name, protocols, connect)

    network.probe = timed  # type: ignore[method-assign]
    try:
        probe = _probe(
            conn,
            EventBus(EventLog(conn)),
            network,
            rng=random.Random(20261205),  # type: ignore[arg-type]
            clock=clock,
        )
        retire: dict[str, str] = {}
        for _ in range(rounds):
            clock.advance(probe.next_delay())
            await probe.run_round()
            rows = await _recurring_rows(conn)
            assert len(rows) <= compile_name_probe_profile(SEED).recurring_slots
            parts = [{part.casefold() for part in name_probe_module._parts(name)} for name in rows]
            assert all(not a & b for i, a in enumerate(parts) for b in parts[i + 1 :])
            for name, row in rows.items():
                retire.setdefault(name, row["retire_at"])
        return asked, retire
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_recurring_names_never_depend_on_an_answer() -> None:
    answered, _ = await _run_weeks(StubNetwork(poison_all=POISONER_IP), 150)
    silent, _ = await _run_weeks(StubNetwork(), 150)
    # The same draws ask the same names at the same times, answered or not.
    assert answered == silent


@pytest.mark.asyncio
async def test_only_recurring_names_come_back_and_each_stops_for_good() -> None:
    asked, retire = await _run_weeks(StubNetwork(), 150)
    times: dict[str, list[str]] = {}
    for name, at in asked:
        times.setdefault(name, []).append(at)
    repeated = {name for name, seen in times.items() if len(seen) > 1}

    assert len(repeated) >= 2
    assert repeated <= set(retire)
    # A retired name is never asked again.
    assert all(max(times[name]) < retire[name] for name in repeated)
    # Most names are still asked once.
    assert len(repeated) < len(times) / 4


@pytest.mark.asyncio
async def test_a_recurring_name_comes_back_after_a_random_gap(db, event_bus) -> None:
    clock = FakeClock()
    network = StubNetwork()
    probe = _probe(db, event_bus, network, clock=clock, rng=random.Random(11))
    while not await _recurring_rows(db):
        clock.advance(probe.next_delay())
        await probe.run_round(follow_up=False)
    [(name, row)] = (await _recurring_rows(db)).items()

    # Not before it is due.
    clock.now = datetime.strptime(row["due_at"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    clock.advance(-1)
    await probe.run_round(follow_up=False)
    assert network.names[-1] != name
    clock.advance(1)
    await probe.run_round(follow_up=False)
    assert network.names[-1] == name
    assert (await _recurring_rows(db))[name]["due_at"] > row["due_at"]


@pytest.mark.asyncio
async def test_a_recurring_name_retires_once_something_on_the_lan_uses_it(db, event_bus) -> None:
    clock = FakeClock()
    network = StubNetwork()
    probe = _probe(db, event_bus, network, clock=clock, rng=random.Random(11))
    while not await _recurring_rows(db):
        clock.advance(probe.next_delay())
        await probe.run_round(follow_up=False)
    [name] = await _recurring_rows(db)

    await _device(db, OTHER_IP, "00:00:5E:00:53:77", hostname=name)
    clock.advance(30 * 86400)
    for _ in range(20):
        await probe.run_round(follow_up=False)
    assert name not in await _recurring_rows(db)
    assert network.names.count(name) == 1


@pytest.mark.asyncio
async def test_a_poisoner_answering_only_repeated_names_is_confirmed(db, event_bus) -> None:
    await _device(db, POISONER_IP, POISONER_MAC)
    clock = FakeClock()
    network = RepeatAnswerer(POISONER_IP)
    probe = _probe(db, event_bus, network, clock=clock, rng=random.Random(3))
    for _ in range(120):
        clock.advance(probe.next_delay())
        await probe.run_round()
        if await _alerts(db):
            break
    [alert] = await _alerts(db)
    assert json.loads(alert["detail"])["confirmation_count"] >= 1


# -- Schedule -----------------------------------------------------------------------


@pytest.mark.asyncio
async def test_schedule_has_no_fixed_interval(db, event_bus) -> None:
    clock = FakeClock()
    probe = _probe(db, event_bus, StubNetwork(), clock=clock)
    profile = compile_name_probe_profile(SEED)
    gaps = []
    for _ in range(2000):
        gaps.append(probe.next_delay())
        clock.advance(gaps[-1])

    assert min(gaps) >= profile.min_interval_seconds
    assert max(gaps) <= 24 * 3600
    assert len({round(gap) for gap in gaps}) > 1500
    # Memoryless gaps: spread comparable to the mean, nothing to phase-lock to.
    assert statistics.pstdev(gaps) > 0.5 * statistics.mean(gaps)
    assert 0.5 * profile.mean_interval_seconds < statistics.mean(gaps) < 1.6 * profile.mean_interval_seconds


async def _online(db, count: int) -> None:
    await db.execute("UPDATE devices SET is_online = 0")
    await db.execute(
        "UPDATE devices SET is_online = 1 WHERE id IN (SELECT id FROM devices ORDER BY id LIMIT ?)",
        (count,),
    )
    await db.commit()


@pytest.mark.asyncio
async def test_rounds_follow_the_hours_the_lan_is_busy(db, event_bus) -> None:
    for index in range(20):
        await _device(
            db, f"192.0.2.{100 + index}", f"00:00:5E:00:53:{index:02X}", hostname=f"host-{index}"
        )
    clock = FakeClock()
    network = StubNetwork()
    probe = _probe(db, event_bus, network, clock=clock)
    profile_rhythm = probe.rhythm

    # A week of samples every ten minutes: busy 17:00 to 23:00, quiet 01:00 to 07:00.
    for _ in range(7 * 24 * 6):
        hour = clock().hour
        await _online(db, 18 if 17 <= hour < 23 else 4 if 1 <= hour < 7 else 10)
        await probe.sample_activity()
        await probe.refresh_rhythm()
        clock.advance(600)
        if clock().day == 4:
            # Three days in, not every hour has enough samples yet.
            assert probe.rhythm == profile_rhythm
    assert network.names == []

    rhythm = probe.rhythm
    assert rhythm != profile_rhythm
    assert all(rhythm[hour] == max(rhythm) for hour in range(17, 23))
    assert all(rhythm[hour] == min(rhythm) for hour in range(1, 7))

    times = []
    for _ in range(3000):
        clock.advance(probe.next_delay())
        times.append(clock())
    busy = sum(1 for when in times if 17 <= when.hour < 23) / len(times)
    quiet = sum(1 for when in times if 1 <= when.hour < 7) / len(times)
    assert busy > 2.5 * quiet


@pytest.mark.asyncio
async def test_start_samples_the_lan_and_stop_ends_both_tasks(db, event_bus) -> None:
    await _device(db, OTHER_IP, "00:00:5E:00:53:77", hostname="test-host-b")
    network = StubNetwork()
    probe = _probe(db, event_bus, network, sleep=asyncio.sleep)
    await probe.start()
    for _ in range(50):
        cursor = await db.execute("SELECT count(*) FROM name_probe_activity")
        if (await cursor.fetchone())[0]:
            break
        await asyncio.sleep(0.01)
    await probe.stop()

    cursor = await db.execute("SELECT samples FROM name_probe_activity")
    assert [row[0] for row in await cursor.fetchall()] == [1]
    assert network.names == []
    assert probe._task is None and probe._sampler is None


@pytest.mark.asyncio
async def test_rhythm_reads_local_hours_and_storage_stays_utc(db, event_bus) -> None:
    await _device(db, OTHER_IP, "00:00:5E:00:53:77", hostname="test-host-b")
    clock = FakeClock()
    clock.now = datetime(2026, 12, 1, 23, 30, tzinfo=timezone(timedelta(hours=-5)))
    probe = _probe(db, event_bus, StubNetwork(), clock=clock)
    await probe.sample_activity()
    await probe.run_round(follow_up=False)

    cursor = await db.execute("SELECT hour FROM name_probe_activity")
    assert [row[0] for row in await cursor.fetchall()] == [23]
    row = (await _observations(db))[0]
    assert row["probed_at"] == "2026-12-02T04:30:00.000000Z"


@pytest.mark.asyncio
async def test_activity_samples_survive_a_restart(db, event_bus) -> None:
    await _device(db, OTHER_IP, "00:00:5E:00:53:77", hostname="test-host-b")
    clock = FakeClock()
    first = _probe(db, event_bus, StubNetwork(), clock=clock)
    await first.sample_activity()
    await first.sample_activity()
    cursor = await db.execute("SELECT hour, mean, samples FROM name_probe_activity")
    assert [tuple(row) for row in await cursor.fetchall()] == [(clock().hour, 1.0, 2)]


@pytest.mark.asyncio
async def test_confirmation_delay_is_randomised_within_the_profile(db, event_bus) -> None:
    probe = _probe(db, event_bus, StubNetwork())
    low, high = compile_name_probe_profile(SEED).confirm_delay_seconds
    delays = [probe.confirm_delay() for _ in range(500)]
    assert all(low <= delay <= high for delay in delays)
    assert len({round(delay, 3) for delay in delays}) > 450


@pytest.mark.asyncio
async def test_disabled_tripwire_sends_nothing_and_enabling_takes_effect_live(db, event_bus) -> None:
    config = _config(enabled=False)
    network = StubNetwork(poison_all=POISONER_IP)
    ticks = 0

    async def sleep(_delay: float) -> None:
        nonlocal ticks
        ticks += 1
        if ticks == 3:
            config["tripwires"]["name_poisoning"] = True
        if ticks == 5:
            raise asyncio.CancelledError

    probe = _probe(db, event_bus, network, config=config, sleep=sleep)
    with pytest.raises(asyncio.CancelledError):
        await probe._run()

    # Rounds ran only after the operator turned the tripwire on.
    assert network.names
    assert ticks == 5
    assert len(network.names) <= 2 * 2


# -- Connecting to an answering host -------------------------------------------------


async def _plans(network: StubNetwork, rounds: int) -> list[Any]:
    """What a fresh install's lookups would connect as, round after round."""
    conn = await connect_database(":memory:")
    conn.row_factory = aiosqlite.Row
    await create_all_tables(conn)
    try:
        probe = NameProbe(
            db=conn,
            config=_config(),
            seed=SEED,
            transport=network,
            recorder=NamePoisoningAlertRecorder(db=conn, event_bus=EventBus(EventLog(conn))),
            self_addresses=lambda: {SENSOR_IP},
            rng=random.Random(20261205),  # type: ignore[arg-type]
            sleep=NoSleep(),
        )
        for _ in range(rounds):
            await probe.run_round()
        return list(zip(network.names, network.plans, strict=True))
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_connections_never_depend_on_an_answer() -> None:
    answered = await _plans(StubNetwork(poison_all=POISONER_IP), 60)
    silent = await _plans(StubNetwork(), 60)
    # The same draws give the same lookups carrying the same plans, answered or not.
    assert answered == silent
    assert {plan is None for _, plan in answered} == {True, False}


@pytest.mark.asyncio
async def test_connections_come_at_the_install_rate(db, event_bus) -> None:
    network = StubNetwork()
    probe = _probe(db, event_bus, network, rng=random.Random(11))
    for _ in range(400):
        await probe.run_round()
    rate = 100 * sum(plan is not None for plan in network.plans) / len(network.plans)
    profile = compile_name_probe_profile(SEED)
    assert 50 <= profile.connect_back_percent <= 85
    assert abs(rate - profile.connect_back_percent) < 10


@pytest.mark.asyncio
async def test_the_rate_is_drawn_per_install() -> None:
    rates = {
        compile_name_probe_profile(hashlib.sha256(f"seed-{i}".encode()).digest()).connect_back_percent
        for i in range(40)
    }
    assert len(rates) > 5
    assert min(rates) >= 50 and max(rates) <= 85


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("protocols", "one_per_lookup", "kind", "suffix"),
    [
        (frozenset({"mdns", "nbns"}), False, "smb", ".local"),
        (frozenset({"mdns"}), False, "http", ".local"),
        (frozenset({"llmnr"}), True, "http", ""),
    ],
)
async def test_the_client_follows_the_lookup(
    db, event_bus, protocols, one_per_lookup, kind, suffix
) -> None:
    network = StubNetwork(protocols=protocols, one_protocol_per_lookup=one_per_lookup)
    probe = _probe(db, event_bus, network)
    await probe.run_round(follow_up=True, connect=True)
    assert len(network.plans) == 2
    for name, plan in zip(network.names, network.plans, strict=True):
        assert plan.kind == kind
        assert plan.host == name + suffix
        # Never one of the sensor's own addresses, and the install's own client ID.
        assert plan.own == {SENSOR_IP}
        assert plan.client_guid == name_probe_module.install_client_guid(SEED)
    # Each connection gets its own random fields.
    assert network.plans[0].salt != network.plans[1].salt


@pytest.mark.asyncio
async def test_connect_can_be_pinned_off(db, event_bus) -> None:
    network = StubNetwork(poison_all=POISONER_IP)
    probe = _probe(db, event_bus, network)
    await probe.run_round(follow_up=True, connect=False)
    assert network.plans == [None, None]


def test_the_install_client_guid_is_stable_and_shaped_like_a_random_uuid() -> None:
    import uuid

    guid = name_probe_module.install_client_guid(SEED)
    assert guid == name_probe_module.install_client_guid(SEED)
    assert guid != name_probe_module.install_client_guid(hashlib.sha256(b"other").digest())
    parsed = uuid.UUID(bytes=guid)
    assert parsed.version == 4 and parsed.variant == uuid.RFC_4122


class _ConnectingNetwork(StubNetwork):
    """A poisoner with an SMB server: every answered lookup with a plan is connected to."""

    def __init__(self) -> None:
        super().__init__(poison_all=POISONER_IP)
        self.connections: list[tuple[str, int, list[bytes]]] = []

    async def probe(self, name: str, protocols, connect=None) -> list[NameAnswer]:
        from squirrelops_home_sensor.security.name_connect import MACOS_CLIENTS, ConnectBack

        answers = await super().probe(name, protocols, connect)
        if connect is None:
            return answers
        written: list[bytes] = []

        async def opener(host: str, port: int):
            reader = asyncio.StreamReader()
            reader.feed_data(b"\x00\x00\x00\x45\xfeSMB" + b"\x00" * 0x41)
            reader.feed_eof()

            class Writer:
                def write(self, data: bytes) -> None:
                    written.append(data)

                async def drain(self) -> None:
                    pass

                def close(self) -> None:
                    pass

                async def wait_closed(self) -> None:
                    pass

            self.connections.append((host, port, written))
            return reader, Writer()

        async def no_wait(_seconds: float) -> None:
            pass

        follow = ConnectBack(
            connect, MACOS_CLIENTS, lan="192.0.2.0/24", open_connection=opener, sleep=no_wait
        )
        for answer in answers:
            follow.offer(answer.source_ip, answer.address)
        await follow.finish()
        return answers


@pytest.mark.asyncio
async def test_a_connection_raises_no_alert_and_stores_nothing(db, event_bus) -> None:
    await _device(db, POISONER_IP, POISONER_MAC)
    seen = _capture(event_bus)
    network = _ConnectingNetwork()

    assert await _probe(db, event_bus, network).run_round(follow_up=False, connect=True) == []
    await _drain()

    [(host, port, written)] = network.connections
    assert (host, port) == (POISONER_IP, 445)
    assert written
    # One answered lookup: held as evidence, nothing raised, by the lookup or
    # by the connection, and nothing it received stored anywhere.
    assert await _alerts(db) == []
    assert seen == []
    rows = await _observations(db)
    assert len(rows) == len(PROTOCOLS)
    assert {row["answer"] for row in rows} == {POISONER_IP}


@pytest.mark.asyncio
async def test_every_transport_carries_the_plan_and_the_lan(monkeypatch) -> None:
    from unittest.mock import AsyncMock

    from squirrelops_home_sensor.security import name_wire

    plan = name_probe_module.connect_plan(
        name_probe_module.ConnectDraw(connect=True, delay=0.1, hold=0.2, salt=bytes(32)),
        name="old-nas",
        protocols=frozenset({"mdns"}),
        client_guid=bytes(16),
        own={SENSOR_IP},
    )
    assert plan is not None
    mac = MacOSNameProbeTransport(subnet="192.0.2.0/24", interface_ip=SENSOR_IP)
    assert mac._local.lan == "192.0.2.0/24"
    probe = AsyncMock(return_value=[])
    monkeypatch.setattr(mac._local, "probe", probe)
    await mac.probe("old-nas", {"nbns"}, plan)
    assert probe.await_args.args[2] is plan

    built = AsyncMock(return_value=AsyncMock(probe=AsyncMock(return_value=[])))
    monkeypatch.setattr(name_probe_module, "linux_local_transport", built)
    linux = LinuxLocalNameProbeTransport(interface_ip=SENSOR_IP, subnet="192.0.2.0/24")
    await linux.probe("old-nas", {"mdns"}, plan)
    assert built.await_args.kwargs["lan"] == "192.0.2.0/24"
    assert built.return_value.probe.await_args.args[2] is plan

    client = AsyncMock()
    client.name_probe.return_value = []
    await SidecarNameProbeTransport(client).probe("old-nas", {"mdns"}, plan)
    assert client.name_probe.await_args.kwargs["connect"] is plan
    assert name_wire.LINUX_WIRE.connect_back.smb is None


def test_no_draw_means_no_plan() -> None:
    draw = name_probe_module.ConnectDraw(connect=False, delay=0.1, hold=0.2, salt=bytes(32))
    assert (
        name_probe_module.connect_plan(
            draw, name="x", protocols=frozenset({"mdns"}), client_guid=bytes(16), own=set()
        )
        is None
    )
