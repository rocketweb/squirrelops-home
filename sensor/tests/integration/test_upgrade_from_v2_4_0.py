"""2.4 to 2.5 upgrade and isolated restore, with no provider or live credentials."""

import sqlite3
from contextlib import closing
from unittest.mock import AsyncMock

import pytest

from squirrelops_home_sensor.alerts.dispatcher import build_methods_from_config
from squirrelops_home_sensor.config_vault import retire_legacy_push
from squirrelops_home_sensor.db import migrations
from squirrelops_home_sensor.db.coordinator import connect_database, transaction
from squirrelops_home_sensor.phone.management import ManagedPhones


@pytest.mark.asyncio
async def test_upgrade_and_restore_preserve_mac_access_without_enrolling_phones(tmp_path, monkeypatch):
    source = tmp_path / "sensor.sqlite"
    restored = tmp_path / "isolated.sqlite"
    pairings = [
        (7, "Local Mac", "a" * 64, 1, "active"),
        (8, "Paired Mac", "b" * 64, 0, "active"),
        (9, "Former Mac", "c" * 64, 0, "revoked"),
    ]
    # Version 34 was the last migration in sensor-v2.4.0. Exercise the
    # historical migration bodies even on CI clones without release tags.
    with monkeypatch.context() as legacy:
        legacy.setattr(migrations, "_MIGRATIONS", [
            step for step in migrations._MIGRATIONS if step[0] <= 34
        ])
        async with connect_database(source) as db:
            await migrations.apply_migrations(db)
            (version,) = await db.execute_fetchall("SELECT max(version) FROM schema_version")
            assert version[0] == 34
            async with transaction(db):
                await db.executemany(
                    """INSERT INTO pairing
                       (id, client_name, client_cert_fingerprint, is_local, status, paired_at)
                       VALUES (?, ?, ?, ?, ?, '2026-01-01T00:00:00Z')""",
                    pairings,
                )
            with closing(sqlite3.connect(source)) as reader, closing(sqlite3.connect(restored)) as copy:
                reader.backup(copy)

    for path in (source, restored):
        store = AsyncMock()
        store.get.return_value = None
        store.list_keys.return_value = []
        config = {"alert_methods": {
            "slack": {"enabled": True, "webhook_url": "https://example.invalid/hook"},
            "apns": {"enabled": True, "device_token": "retired"},
        }}
        for startup in range(2):
            assert await retire_legacy_push(config, store) == (startup == 0)
            assert [entry["name"] for entry in build_methods_from_config(config)] == ["log", "slack"]
            async with connect_database(path) as db:
                await migrations.apply_migrations(db)
                rows = await db.execute_fetchall(
                    """SELECT id, client_name, client_cert_fingerprint, is_local, status,
                              tailscale_enabled FROM pairing ORDER BY id"""
                )
                assert [tuple(row) for row in rows] == [(*row, 0) for row in pairings]
                phones = ManagedPhones(store, db)
                await phones.restore()
                assert phones.can_provision and not phones.ready and phones.beat is None
                assert not await db.execute_fetchall("SELECT 1 FROM phone_recipients")
                assert not await db.execute_fetchall("SELECT 1 FROM phone_requests")
                assert not await db.execute_fetchall("PRAGMA foreign_key_check")
                (integrity,) = await db.execute_fetchall("PRAGMA integrity_check")
                assert integrity[0] == "ok"
        store.set.assert_not_awaited()
