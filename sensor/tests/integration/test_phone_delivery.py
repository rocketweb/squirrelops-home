"""Encrypted Linux phone delivery against the real event bus and outbox."""

import asyncio
import os
import sqlite3
import struct
import time
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, x25519

from squirrelops_home_sensor.alerts.dispatcher import AlertDispatcher
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from squirrelops_home_sensor.phone import wire
from squirrelops_home_sensor.phone.delivery import Beat, Recipient, notification
from squirrelops_home_sensor.phone.service import PhoneService
from squirrelops_home_sensor.secrets.encrypted_file import EncryptedFileStore
from tests.integration.outbox_harness import deliveries, raise_alert


def recipient(device, seq=0):
    return Recipient(
        os.urandom(16).hex(), os.urandom(16), device.public_key().public_bytes_raw(), seq
    )


def ack(seq, prior=0, status=0, retry=0):
    return struct.pack(">BQQBII", 0, seq, prior, status, retry, 0).ljust(64, b"\0")


def decrypt(device, beat, frame):
    kind, _, body = wire.decode(frame)
    assert kind in (1, 2)
    return wire.unseal(device, beat.public, body[:16], body[37:1109], body[1109:1173])


def sender(*phones):
    return Beat(
        ec.generate_private_key(ec.SECP256R1()), {p.identifier: p for p in phones}, AsyncMock()
    )


def test_stable_revisions_and_private_digest():
    device = x25519.X25519PrivateKey.generate()
    phone = recipient(device)
    beat = sender(phone)
    item = {
        "id": 8,
        "title": "🚪" * 800,
        "summary": "é" * 4096,
        "severity": "high",
        "_revision": (10, 7),
    }

    def send(items):
        data = notification(beat.key, phone, 2, items)
        assert len(data) == 1280
        return data, decrypt(device, beat, data)

    first, a = send([item])
    second, b = send([item])
    assert first != second and a["msg_id"] == b["msg_id"]
    assert a["alert_id"] == 8 and len(wire.compact(a)) <= 1022
    assert send([dict(item, _revision=(10, 8))])[1]["msg_id"] != a["msg_id"]
    digest = send([item] * 6)[1]
    assert digest["kind"] == "digest" and digest["alert_id"] is None
    assert send([dict(item, title="\x00" * 200)])[1]["title"] == "Sensor alert"


async def test_only_committed_new_high_and_phone_changes(db):
    log = EventLog(db)
    bus = EventBus(log)
    await raise_alert(db, bus)
    phone = recipient(x25519.X25519PrivateKey.generate(), await log.get_latest_seq())
    beat = sender(phone)
    dispatcher = AlertDispatcher(db=db, methods_provider=beat.methods)
    dispatcher.subscribe_to(bus)
    await raise_alert(db, bus, severity="medium")
    added = await raise_alert(db, bus, severity="low", alert_type="system.phone_added")
    high = await raise_alert(db, bus)
    await dispatcher._consume(retry_held=True)
    assert {r["alert_id"] for r in await deliveries(db)} == {added, high}


async def test_waiting_phone_does_not_strand_or_delay_webhooks(db, monkeypatch):
    # The harness normally drains all tasks. This test runs long-lived workers
    # and synchronizes on their actual effects instead.
    monkeypatch.setattr("tests.integration.outbox_harness.settle", AsyncMock())
    bus = EventBus(EventLog(db))
    phone = recipient(x25519.X25519PrivateKey.generate())
    beat = sender(phone)
    submitting, posted = asyncio.Event(), asyncio.Event()
    submit = beat.submit

    async def tracked_submit(*args):
        submitting.set()
        await submit(*args)

    async def post(_payload):
        posted.set()

    monkeypatch.setattr(beat, "submit", tracked_submit)
    webhook = AsyncMock(side_effect=post)
    dispatcher = AlertDispatcher(
        db=db, methods_provider=lambda: beat.methods() + [dict(name="webhook", handler=webhook)]
    )
    dispatcher.subscribe_to(bus)
    await dispatcher.start()
    try:
        await raise_alert(db, bus)
        async with asyncio.timeout(5):
            await submitting.wait()
            await posted.wait()
            posted.clear()
            await raise_alert(db, bus)
            await posted.wait()
        assert "_revision" not in webhook.await_args.args[0]
        await dispatcher.drain_once()
        states = [r["state"] for r in await deliveries(db) if r["method"].startswith("phone:")]
        assert sorted(states) == ["pending", "sending"]
        assert len(beat.waiting) == 1
        assert wire.decode(beat.frame(2))[0] == 1
        await beat.receive(2, ack(2))
        await beat.receive(3, ack(3, 2, 1))
        async with asyncio.timeout(4):
            await asyncio.shield(dispatcher._phone_tasks["phone:" + phone.identifier])
        assert any(
            r["state"] == "delivered" and r["method"].startswith("phone:")
            for r in await deliveries(db)
        )
    finally:
        await dispatcher.stop()
    assert not dispatcher._phone_tasks


@pytest.mark.parametrize("duration,expected", [(610, [600]), (3700, [600, 3600])])
async def test_recovery_respects_each_phone_threshold(duration, expected):
    from dataclasses import replace

    device = x25519.X25519PrivateKey.generate()
    phones = [replace(recipient(device), silence=delay) for delay in (0, 600, 3600)]
    beat = sender(*phones)
    assert beat.last_contact is None
    with pytest.raises(ValueError):
        await beat.receive(1, ack(2))
    assert beat.last_contact is None
    first = struct.pack(">BQQBII", 1, 1, 0, 0, 0, duration).ljust(64, b"\0")
    await beat.receive(1, first)
    assert beat.last_contact is not None
    assert [work.phone.silence for work in beat.waiting if work.kind == "recovery"] == expected
    frames = [beat.frame(n + 2) for n in range(len(expected) + len(phones))]
    messages = [decrypt(device, beat, frame) for frame in frames]
    assert [msg["kind"] for msg in messages] == ["recovery"] * len(expected) + ["silence"] * 3
    for msg in messages[len(expected):]:
        assert msg["title"] == "Sensor stopped reporting"
        assert "may still be running" in msg["body"]
    # The disabled route still gets the control frame that clears its held notice.
    assert [struct.unpack_from(">I", frame, 1182)[0] for frame in frames[len(expected):]] == [
        0, 600, 3600
    ]


async def test_timeout_slowdown_and_removal():
    device = x25519.X25519PrivateKey.generate()
    first, second = recipient(device), recipient(device)
    beat = sender(first, second)
    tasks = [
        asyncio.create_task(beat.submit(p, [{"event_type": "alert.test"}])) for p in (first, second)
    ]
    await asyncio.sleep(0)
    assert wire.decode(beat.frame(2))[2][:16] == first.route
    assert wire.decode(beat.frame(3))[2][:16] == second.route
    await beat.receive(4, ack(4, 3, 3, 100))
    assert beat.paused[second.identifier] > time.monotonic() + 90
    await beat.receive(5, ack(5))
    for task in tasks:
        with pytest.raises(ConnectionError):
            await task
    await beat.receive(6, ack(6, 2, 1))
    assert decrypt(device, beat, beat.frame(7))["kind"] == "silence"
    await beat.receive(8, ack(8, 7, 2))
    beat.gone.assert_awaited_once_with(first)
    assert not beat.sent


async def test_revoked_or_cancelled_work_never_leaves_queue():
    phone = recipient(x25519.X25519PrivateKey.generate())
    beat = sender(phone)
    task = asyncio.create_task(beat.submit(phone, [{"event_type": "alert.test"}]))
    await asyncio.sleep(0)
    beat.phones.clear()
    assert wire.decode(beat.frame(2))[0] == 0
    with pytest.raises(ConnectionError):
        await task


async def test_restore_pending_cleanup_without_contact(db, tmp_path, monkeypatch):
    store = EncryptedFileStore(tmp_path / "alerts.enc", os.urandom(16).hex())
    phone = recipient(x25519.X25519PrivateKey.generate())
    service = PhoneService(store, db)
    await service.restore()
    assert service.beat is None and service.methods() == []
    service.beat = sender(phone)
    service.phones = service.beat.phones
    await service.save()
    monkeypatch.setattr(service, "_call", AsyncMock(side_effect=OSError()))
    with pytest.raises(OSError):
        await service.remove(phone.identifier)
    await service.stop()
    recovered = PhoneService(store, db)
    await recovered.restore()
    assert recovered.beat.worker is None and not recovered.methods()
    assert recovered.cleanup == {phone.route.hex()}
    monkeypatch.setattr(recovered, "_call", AsyncMock())
    await recovered.retry_cleanup()
    recovered._call.assert_awaited_once_with(
        "request", "DELETE", "/v1/sender/routes/" + phone.route.hex()
    )
    assert not recovered.cleanup
    await recovered.stop()


@pytest.mark.parametrize("correct", [False, True])
async def test_confirmation_required_and_persisted(db, tmp_path, monkeypatch, correct):
    store = EncryptedFileStore(tmp_path / "sandbox.enc", os.urandom(32).hex())
    service = PhoneService(store, db)
    service.beat = sender()
    monkeypatch.setattr(PhoneService, "start", lambda self: None)
    monkeypatch.setattr(service, "_call", AsyncMock(return_value="123456"))
    monkeypatch.setattr(service, "_finish", AsyncMock())
    from types import SimpleNamespace

    service.pending = SimpleNamespace(
        expiry=time.time() + 200, route=os.urandom(16), device=os.urandom(32)
    )
    await raise_alert(db, EventBus(EventLog(db)))
    if correct:
        phone = await service.confirm("123456")
        assert phone.after_seq == await EventLog(db).get_latest_seq() > 0
        restored = PhoneService(store, db)
        await restored.restore()
        assert restored.phones == service.phones and restored.beat.public == service.beat.public
    else:
        with pytest.raises(ValueError):
            await service.confirm("654321")
        assert service.methods() == []
    assert service.pending is None and service._finish.await_args.args[1] is correct


async def test_membership_announces_to_other_phones_only(db, tmp_path, monkeypatch):
    from tests.integration.outbox_harness import settle

    store = EncryptedFileStore(tmp_path / "phones.enc", os.urandom(32).hex())
    bus = EventBus(EventLog(db))
    service = PhoneService(store, db, bus)
    one = recipient(x25519.X25519PrivateKey.generate())
    two = recipient(x25519.X25519PrivateKey.generate())
    service.beat = sender(one, two)
    service.phones = service.beat.phones
    dispatcher = AlertDispatcher(db=db, methods_provider=service.methods)
    dispatcher.subscribe_to(bus)
    await service._membership(two, added=True)
    await settle()
    monkeypatch.setattr(service, "_call", AsyncMock())
    await service.remove(two.identifier)
    await settle()
    assert [row["method"] for row in await deliveries(db)] == ["phone:" + one.identifier] * 2


async def test_status_write_failure_does_not_lose_provider_acceptance(caplog):
    phone = recipient(x25519.X25519PrivateKey.generate())
    beat = sender(phone)
    # Isolate the two alerts from the independent silence-notice schedule.
    beat.due[phone.identifier, "silence"] = time.monotonic() + 600
    beat.report = AsyncMock(side_effect=[sqlite3.OperationalError("private detail"), None])
    for seq in (2, 4):
        submit = asyncio.create_task(beat.submit(phone, [{"event_type": "alert.test"}]))
        await asyncio.sleep(0)
        beat.frame(seq)
        await beat.receive(seq + 1, ack(seq + 1, seq, 1))
        await asyncio.wait_for(submit, timeout=1)
    assert beat.report.await_count == 2 and not beat.sent
    assert "OperationalError" in caplog.text and "private detail" not in caplog.text


async def test_worker_reconnects_after_database_failure_and_remains_cancellable(monkeypatch):
    phone = recipient(x25519.X25519PrivateKey.generate())
    beat = sender(phone)
    resumed = asyncio.Event()

    async def session():
        if attempt.await_count == 1:
            raise sqlite3.OperationalError()
        resumed.set()
        await asyncio.Event().wait()

    attempt = AsyncMock(side_effect=session)
    monkeypatch.setattr(beat, "_session", attempt)
    beat.start()
    try:
        await asyncio.wait_for(resumed.wait(), timeout=5)
        assert attempt.await_count == 2 and not beat.worker.done()
    finally:
        await beat.stop()
