"""Isolated acceptance on a development Linux sensor. Never opens the monitoring database."""

import asyncio
import getpass
import logging
import os
import struct
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from squirrelops_home_sensor.__main__ import open_db, run_migrations
from squirrelops_home_sensor.alerts.dispatcher import ConfigurableAlertDispatcher
from squirrelops_home_sensor.alerts.name_poisoning import NamePoisoningAlertRecorder
from squirrelops_home_sensor.events.bus import EventBus
from squirrelops_home_sensor.events.log import EventLog
from squirrelops_home_sensor.phone import wire
from squirrelops_home_sensor.phone.delivery import Beat, Recipient
from squirrelops_home_sensor.phone.service import PhoneService
from squirrelops_home_sensor.secrets.encrypted_file import EncryptedFileStore


async def record(db, bus):
    finding = SimpleNamespace(
        source_ip="192.0.2.91",
        source_mac=None,
        protocols=["mdns"],
        addresses=["192.0.2.92"],
        confirmed_at=None,
    )
    recorder = NamePoisoningAlertRecorder(db=db, event_bus=bus)
    from unittest.mock import patch

    from squirrelops_home_sensor.alerts import name_poisoning

    with patch.object(
        name_poisoning, "TITLE", "[Sandbox test] " + name_poisoning.TITLE
    ):
        recorded = await recorder.record(finding)
    assert recorded


async def through_relay(ws, process, sender, device):
    """Drive a fresh database through the real relay with a fake APNs transport."""
    import base64
    import json

    with tempfile.TemporaryDirectory() as temp:
        db = await open_db(Path(temp) / "loopback.db")
        dispatcher = None
        try:
            await run_migrations(db)
            bus = EventBus(EventLog(db))
            phone = Recipient(os.urandom(16).hex(), sender.route, sender.device, 0)
            service = PhoneService(None, db)
            service.phones[phone.identifier] = phone
            beat = Beat(sender.key, service.phones, service.gone)
            dispatcher = ConfigurableAlertDispatcher(
                {}, db=db, phone_methods=beat.methods
            )
            dispatcher.subscribe_to(bus)
            await dispatcher.start()
            await record(db, bus)
            async with asyncio.timeout(5):
                while not beat.waiting:
                    await asyncio.sleep(0.01)
            ws.send(beat.frame(4))
            await beat.receive(4, ws.recv(timeout=4))
            packet = json.loads(process.stdout.readline())
            assert "mDNS" not in str(packet) and "192.0.2." not in str(packet)
            assert packet["aps"]["interruption-level"] == "time-sensitive"
            so = packet["so"]
            alert = wire.unseal(
                device, beat.public, *(base64.b64decode(so[k]) for k in ("r", "c", "s"))
            )
            assert alert["severity"] == "critical" and "mDNS" in alert["body"]
            assert alert["kind"] == "alert" and alert["alert_id"] == 1
            for seq in (5, 6):
                ws.send(beat.frame(seq))
                await beat.receive(seq, ws.recv(timeout=4))
            async with asyncio.timeout(5):
                while True:
                    row = await (
                        await db.execute("SELECT state FROM alert_deliveries")
                    ).fetchone()
                    if row and row[0] == "delivered":
                        break
                    await asyncio.sleep(0.01)
            print(
                "Linux recorder through WebSocket, APNs adapter, decryption and durable delivery passed."
            )
        finally:
            if dispatcher:
                await dispatcher.stop()
            await db.close()


async def local(db, bus):
    private = x25519.X25519PrivateKey.generate()
    phone = Recipient(
        os.urandom(16).hex(), os.urandom(16), private.public_key().public_bytes_raw(), 0
    )
    service = PhoneService(None, db)
    service.phones[phone.identifier] = phone
    beat = Beat(ec.generate_private_key(ec.SECP256R1()), service.phones, service.gone)
    dispatcher = ConfigurableAlertDispatcher({}, db=db, phone_methods=beat.methods)
    dispatcher.subscribe_to(bus)
    await dispatcher.start()
    try:
        await record(db, bus)
        async with asyncio.timeout(8):
            while not beat.waiting:
                await asyncio.sleep(0.02)
        kind, seq, body = wire.decode(beat.frame(2))
        assert (kind, seq, body[:17]) == (1, 2, phone.route + b"\x01")
        alert = wire.unseal(private, beat.public, phone.route, body[37:-64], body[-64:])
        assert (
            alert["alert_type"] == "security.name_poisoning"
            and alert["severity"] == "critical"
        )
        assert alert["alert_id"] == 1 and "mDNS" in alert["body"]
        assert wire.decode(beat.frame(3))[0] == 2
        await beat.receive(3, struct.pack(">BQQBII", 0, 3, 2, 1, 0, 0).ljust(64, b"\0"))
        async with asyncio.timeout(6):
            while True:
                row = await (
                    await db.execute("SELECT state FROM alert_deliveries")
                ).fetchone()
                if row and row[0] == "delivered":
                    break
                await asyncio.sleep(0.03)
        print(
            "Isolated critical finding, committed event, outbox, signature, decryption and simulated acknowledgment passed."
        )
    finally:
        await dispatcher.stop()


async def probe(service):
    invite = await service.invite()
    assert len(invite) == 110
    await service.cancel()
    test_path = "/v1/sender/routes/" + os.urandom(16).hex()
    info = await service._call("request", "GET", test_path)
    assert info == {"active": False}
    await service._call("request", "DELETE", test_path)
    print("Signed invitation, cancellation and sender cleanup verified over HTTPS.")
    from squirrelops_home_sensor.phone import transport

    child = await asyncio.create_subprocess_exec(
        sys.executable,
        "-IB",
        transport.__file__,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
        env={},
    )
    try:
        data = await asyncio.wait_for(child.stdout.readexactly(65), 20)
        assert data[-1:] == b"+"
        assert wire.decode(service.beat.hello(data[:64]))[0] == 16
    finally:
        child.stdin.close()
        await asyncio.wait_for(child.wait(), 12)
    assert child.returncode == 0
    print("TLS 1.3 WebSocket challenge received. Timer stopped on parent disconnect.")


async def send(service, db, bus):
    import segno

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("Interactive terminal required")
    if service.phones or service.cleanup:
        raise ValueError("Run cleanup before another test")
    dispatcher = ConfigurableAlertDispatcher({}, db=db, phone_methods=service.methods)
    dispatcher.subscribe_to(bus)
    try:
        print("Scan in SquirrelOps under Test iPhone notifications.")
        segno.make_qr(await service.invite(), error="m").terminal(
            compact=True, border=4
        )
        digits = await asyncio.to_thread(
            getpass.getpass, "Enter the six digits displayed on this iPhone. "
        )
        phone = await service.confirm(digits)
        await dispatcher.start()
        print(
            "Phone approved. Sending a labelled delivery test and a sandbox finding from an isolated database."
        )
        print("Lock your iPhone now. The delivery check will go first.")
        await asyncio.sleep(8)
        async with asyncio.timeout(150):
            accepted, _ = await dispatcher.send_test_event("phone:" + phone.identifier)
            if not accepted:
                raise RuntimeError("Test refused")
            print(
                "Apple accepted the test. The next Critical notification is simulated."
            )
            await record(db, bus)
            while True:
                row = await (
                    await db.execute("SELECT state FROM alert_deliveries")
                ).fetchone()
                if row and row[0] == "delivered":
                    break
                await asyncio.sleep(1)
            print(
                "Apple accepted the simulated Critical alert. Check both messages on your iPhone."
            )
        while True:
            choice = await asyncio.to_thread(
                input, "Type REPEAT for two more notifications or DONE to delete this test route. "
            )
            if choice.strip().upper() == "DONE":
                break
            if choice.strip().upper() != "REPEAT":
                continue
            print("Lock your iPhone now. Two labelled test pushes will follow.")
            await asyncio.sleep(8)
            async with asyncio.timeout(150):
                for number, severity in enumerate(("low", "critical"), start=1):
                    await service.beat.submit(phone, [{
                        "event_type": "alert.test",
                        "alert_type": "test.delivery",
                        "severity": severity,
                        "title": f"[Sandbox test] {number} of 2",
                        "summary": "Repeat delivery check. No action is needed.",
                    }])
                    print(f"Apple accepted repeat {number} of 2.")
    finally:
        await dispatcher.stop()
        await cleanup(service)


async def cleanup(service):
    await service.cancel()
    for identifier in list(service.phones):
        await service.remove(identifier)
    await service.retry_cleanup()
    print("Test routes removed. Remove the test registration on the iPhone too.")


async def main(action):
    logging.disable(logging.CRITICAL)
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as temp:
        db = await open_db(Path(temp) / "sandbox.db")
        try:
            await run_migrations(db)
            bus = EventBus(EventLog(db))
            if action == "local":
                if sys.platform == "linux":
                    import socket

                    from squirrelops_home_sensor.recovery import _uid

                    left, right = socket.socketpair()
                    with left, right:
                        assert _uid(left) == os.geteuid()
                    print("Linux kernel recovery peer identity passed.")
                return await local(db, bus)
            if os.geteuid() == 0:
                raise PermissionError("Use the test account")
            path = Path("sender.pem")
            if (
                path.is_symlink()
                or path.stat().st_mode & 0o077
                or path.stat().st_uid != os.geteuid()
            ):
                raise PermissionError("Private sender key required")
            key = ser.load_pem_private_key(path.read_bytes(), None)
            store = EncryptedFileStore(
                Path("sandbox.enc"), Path("sandbox.pass").read_text()
            )
            service = PhoneService(store, db)
            try:
                await service.restore()
                if not service.beat:
                    service.beat = Beat(key, service.phones, service.gone)
                    await service.save()
                if action == "probe":
                    await probe(service)
                elif action == "send":
                    await send(service, db, bus)
                elif action == "cleanup":
                    await cleanup(service)
                else:
                    raise ValueError("Unknown action")
            finally:
                await service.stop()
        finally:
            await db.close()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
