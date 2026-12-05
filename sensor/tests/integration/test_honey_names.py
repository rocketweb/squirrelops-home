"""Honey names end to end: bait, the upgrade swap, and the alert.

Addresses are documentation addresses (RFC 5737); MACs use the documentation
prefix 00:00:5e:00:53.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import struct
from typing import Any
from unittest.mock import AsyncMock

import pytest

from squirrelops_home_sensor.alerts.bait_followed import TITLE, issue_key_for
from squirrelops_home_sensor.alerts.decoy_handler import DecoyAlertHandler
from squirrelops_home_sensor.alerts.incidents import IncidentGrouper
from squirrelops_home_sensor.alerts.types import AlertType
from squirrelops_home_sensor.decoys.honey_names import (
    database_host,
    honey_name_rows,
    vouched_labels,
)
from squirrelops_home_sensor.decoys.name_listener import HoneyNameMonitor, QueryCollector
from squirrelops_home_sensor.decoys.orchestrator import DecoyOrchestrator
from squirrelops_home_sensor.decoys.profile import compile_env_template
from squirrelops_home_sensor.events.attribution import HardwareSighting
from squirrelops_home_sensor.security.name_wire import encode_dns_name

SEED = hashlib.sha256(b"honey-integration-seed").digest()
PEER = "192.0.2.40"
PEER_MAC = "00:00:5e:00:53:40"
SENSOR = "192.0.2.10"
NOW = "2026-12-03T10:00:00.000000Z"
LEGACY_ENV = (
    "# Application environment configuration\n\n"
    "API_KEY=sk-example-only\n"
    "DATABASE_URL=postgresql://app:example-secret@db.local:5432/prod\n"
    "REDIS_URL=redis://localhost:6379/0\n"
    "SENTRY_DSN=https://0123456789abcdef0123456789abcdef@sentry.io/123456\n"  # secretscan:allow
    "JWT_SECRET=example-only"
)


def upgraded(host: str | None, decoy_id: int, lines: str) -> str:
    """What a legacy file becomes: this decoy's host and template, written out by hand."""
    template = compile_env_template(SEED, decoy_type="dev_server", decoy_id=decoy_id)
    body = (
        lines.replace("app:example-secret@db.local:5432/prod",
                      f"{template.db_user}:example-secret@{host}:5432/{template.db_name}")
        .replace("redis://localhost:6379/0", template.redis_url)
        .replace("@sentry.io/123456", f"@{template.sentry_path}")
    )
    return f"{template.header}\n\n{body}" if template.header else body


def orchestrator(db: Any) -> DecoyOrchestrator:
    return DecoyOrchestrator(
        event_bus=AsyncMock(),
        db=db,
        max_decoys=8,
        bind_address="192.0.2.10",
        deployment_secret=SEED,
    )


async def insert_decoy(db: Any, decoy_id: int, decoy_type: str = "dev_server") -> None:
    await db.execute(
        """INSERT INTO decoys (id, name, decoy_type, bind_address, port, status, config,
           created_at, updated_at)
           VALUES (?, 'Dev Server', ?, '192.0.2.10', 3000, 'active', '{}', ?, ?)""",
        (decoy_id, decoy_type, NOW, NOW),
    )
    await db.commit()


async def insert_credential(
    db: Any, decoy_id: int, value: str, *, canary_hostname: str | None = None
) -> int:
    cursor = await db.execute(
        """INSERT INTO planted_credentials
           (credential_type, credential_value, planted_location, decoy_id,
            canary_hostname, created_at)
           VALUES ('env_file', ?, '.env', ?, ?, ?)""",
        (value, decoy_id, canary_hostname, NOW),
    )
    await db.commit()
    return int(cursor.lastrowid)


async def credential_rows(db: Any, decoy_id: int) -> list[Any]:
    cursor = await db.execute(
        "SELECT * FROM planted_credentials WHERE decoy_id = ? ORDER BY id", (decoy_id,)
    )
    return list(await cursor.fetchall())


class TestBait:
    async def test_new_dev_server_serves_its_honey_name(self, db: Any) -> None:
        instance = orchestrator(db)
        decoy, _created = await instance._create_and_persist("dev_server")
        rows = await credential_rows(db, decoy.decoy_id)
        assert len(rows) == 1
        honey = rows[0]["canary_hostname"]
        assert honey and honey.endswith(".local")
        assert database_host(rows[0]["credential_value"]) == honey
        assert decoy._env_content == rows[0]["credential_value"]

        served = await instance._load_credentials(decoy.decoy_id)
        assert [cred.credential_value for cred in served] == [rows[0]["credential_value"]]
        assert len(await credential_rows(db, decoy.decoy_id)) == 1

    async def test_honey_name_avoids_names_on_the_lan(self, db: Any) -> None:
        from squirrelops_home_sensor.decoys.profile import compile_honey_name

        await insert_decoy(db, 1, "file_share")  # take ID 1 so the next decoy is 2
        expected_first = compile_honey_name(SEED, decoy_type="dev_server", decoy_id=2)
        await db.execute(
            """INSERT INTO devices (ip_address, mac_address, hostname, first_seen, last_seen)
               VALUES ('192.0.2.50', '00:00:5e:00:53:50', ?, ?, ?)""",
            (expected_first.upper(), NOW, NOW),
        )
        await db.commit()
        decoy, _ = await orchestrator(db)._create_and_persist("dev_server")
        assert decoy.decoy_id == 2
        honey = (await credential_rows(db, 2))[0]["canary_hostname"]
        assert honey != expected_first

    @pytest.mark.parametrize("source", ["history", "observation", "recurring"])
    async def test_honey_name_avoids_names_the_tripwire_used_or_will_reuse(
        self, db: Any, source: str
    ) -> None:
        # A tripwire lookup of a honey name would read as bait followed, and an
        # answer to a honey name would read as poisoning. The history keeps only
        # a keyed digest of each probed name, so the check has to use the key.
        import hmac

        from squirrelops_home_sensor.decoys.profile import compile_honey_name, derive_key

        await insert_decoy(db, 1, "file_share")  # take ID 1 so the next decoy is 2
        expected_first = compile_honey_name(SEED, decoy_type="dev_server", decoy_id=2)
        label = expected_first.split(".")[0]
        if source == "history":
            digest = hmac.new(
                derive_key(SEED, "name_probe", "history"), label.encode("utf-8"), hashlib.sha256
            ).hexdigest()
            await db.execute(
                "INSERT INTO name_probe_history (digest, probed_at) VALUES (?, ?)", (digest, NOW)
            )
        elif source == "observation":
            await db.execute(
                """INSERT INTO name_probe_observations
                   (probed_at, protocol, answered_by_ip, probe_round, stage, probed_name)
                   VALUES (?, 'mdns', ?, 'round-1', 'probe', ?)""",
                (NOW, PEER, label.upper()),
            )
        else:
            await db.execute(
                """INSERT INTO name_probe_recurring (name, added_at, due_at, retire_at)
                   VALUES (?, ?, ?, ?)""",
                (label, NOW, NOW, "2027-01-01T00:00:00.000000Z"),
            )
        await db.commit()

        decoy, _ = await orchestrator(db)._create_and_persist("dev_server")
        assert decoy.decoy_id == 2
        honey = (await credential_rows(db, 2))[0]["canary_hostname"]
        assert honey.split(".")[0] != label


class TestUpgradeSwap:
    async def test_legacy_env_takes_its_honey_name_and_template_once(self, db: Any) -> None:
        await insert_decoy(db, 5)
        legacy_id = await insert_credential(db, 5, LEGACY_ENV)
        instance = orchestrator(db)

        first = await instance._load_credentials(5)
        assert len(first) == 1
        honey = first[0].canary_hostname
        assert honey and honey.endswith(".local")
        lines = LEGACY_ENV.removeprefix("# Application environment configuration\n\n")
        assert first[0].credential_value == upgraded(honey, 5, lines)

        rows = await credential_rows(db, 5)
        assert [row["id"] for row in rows][0] == legacy_id
        assert rows[0]["credential_value"] == LEGACY_ENV
        assert rows[0]["canary_hostname"] is None
        assert rows[1]["canary_hostname"] == honey

        second = await instance._load_credentials(5)
        assert second == first
        assert len(await credential_rows(db, 5)) == 2

    async def test_env_without_a_database_line_loses_only_the_shared_values(
        self, db: Any
    ) -> None:
        await insert_decoy(db, 6)
        content = "# Application environment configuration\n\nAPI_KEY=sk-example-only"
        await insert_credential(db, 6, content)
        instance = orchestrator(db)
        served = await instance._load_credentials(6)
        assert [cred.credential_value for cred in served] == [
            upgraded(None, 6, "API_KEY=sk-example-only")
        ]
        assert served[0].canary_hostname is None
        assert await instance._load_credentials(6) == served
        assert len(await credential_rows(db, 6)) == 2

    async def test_a_drawn_env_without_a_database_line_is_left_alone(self, db: Any) -> None:
        await insert_decoy(db, 8)
        await insert_credential(db, 8, "API_KEY=sk-example-only")
        served = await orchestrator(db)._load_credentials(8)
        assert [cred.credential_value for cred in served] == ["API_KEY=sk-example-only"]
        assert len(await credential_rows(db, 8)) == 1

    async def test_an_early_honey_file_keeps_its_name_and_gains_its_template(
        self, db: Any
    ) -> None:
        # Bait written by a build with honey names but before drawn templates.
        await insert_decoy(db, 9)
        early = LEGACY_ENV.replace("@db.local:", "@pg-early.local:")
        await insert_credential(db, 9, early, canary_hostname="pg-early.local")
        instance = orchestrator(db)
        served = await instance._load_credentials(9)
        lines = LEGACY_ENV.removeprefix("# Application environment configuration\n\n")
        assert served[0].canary_hostname == "pg-early.local"
        assert served[0].credential_value == upgraded("pg-early.local", 9, lines)
        assert await instance._load_credentials(9) == served
        assert len(await credential_rows(db, 9)) == 2

    async def test_retired_canary_rows_are_untouched_and_never_watched(self, db: Any) -> None:
        await insert_decoy(db, 7, "file_share")
        cursor = await db.execute(
            """INSERT INTO planted_credentials
               (credential_type, credential_value, planted_location, decoy_id,
                canary_hostname, created_at)
               VALUES ('github_pat', 'ghp_example', 'passwords.txt', 7, ?, ?)""",
            ("0123456789abcdef0123456789abcdef.canary.local", NOW),
        )
        await db.commit()
        await orchestrator(db)._load_credentials(7)
        row = await (
            await db.execute("SELECT * FROM planted_credentials WHERE id = ?", (cursor.lastrowid,))
        ).fetchone()
        assert row["canary_hostname"] == "0123456789abcdef0123456789abcdef.canary.local"
        assert await honey_name_rows(db) == []


async def name_device(db: Any, label: str, *, status: str | None) -> None:
    cursor = await db.execute(
        """INSERT INTO devices (ip_address, mac_address, hostname, first_seen, last_seen)
           VALUES ('192.0.2.60', '00:00:5e:00:53:60', ?, ?, ?)""",
        (label, NOW, NOW),
    )
    if status is not None:
        await db.execute(
            "INSERT INTO device_trust (device_id, status, updated_at) VALUES (?, ?, ?)",
            (cursor.lastrowid, status, NOW),
        )
    await db.commit()


class TestNameTakenLater:
    async def test_an_approved_device_taking_the_name_moves_the_bait(self, db: Any) -> None:
        await insert_decoy(db, 11)
        await insert_credential(db, 11, LEGACY_ENV)
        instance = orchestrator(db)
        first = (await instance._load_credentials(11))[0]
        old_name = first.canary_hostname
        await name_device(db, old_name.split(".")[0].upper(), status="approved")

        moved = (await instance._load_credentials(11))[0]
        assert moved.canary_hostname != old_name
        assert database_host(moved.credential_value) == moved.canary_hostname
        assert moved.credential_value == first.credential_value.replace(
            f"@{old_name}:", f"@{moved.canary_hostname}:"
        )
        assert len(await credential_rows(db, 11)) == 3
        assert await instance._load_credentials(11) == [moved]
        assert len(await credential_rows(db, 11)) == 3

    @pytest.mark.parametrize("status", [None, "unknown", "rejected"])
    async def test_an_unapproved_device_cannot_move_or_unwatch_the_bait(
        self, db: Any, event_bus: Any, status: str | None
    ) -> None:
        await insert_decoy(db, 12)
        await insert_credential(db, 12, LEGACY_ENV)
        instance = orchestrator(db)
        first = (await instance._load_credentials(12))[0]
        await name_device(db, first.canary_hostname.split(".")[0], status=status)

        assert await instance._load_credentials(12) == [first]
        assert first.canary_hostname not in await vouched_labels(db)
        assert first.canary_hostname.split(".")[0] not in await vouched_labels(db)

    async def test_the_sensors_own_hostname_is_vouched_for(
        self, db: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            "squirrelops_home_sensor.decoys.honey_names.socket.gethostname",
            lambda: "Test-Sensor.local",
        )
        assert "test-sensor" in await vouched_labels(db)


def served_env(instance: DecoyOrchestrator, decoy_id: int, credentials: list[Any]) -> Any:
    """The ``.env`` the dev server built from these credentials serves."""
    from squirrelops_home_sensor.decoys.orchestrator import _create_decoy_instance

    decoy = _create_decoy_instance(
        decoy_type="dev_server",
        decoy_id=decoy_id,
        name="Dev Server",
        port=0,
        bind_address="127.0.0.1",
        credentials=credentials,
        config={},
        profile=instance._profile_for("dev_server", decoy_id, {}),
    )
    return decoy._build_app().static


def release_of(instance: DecoyOrchestrator, decoy_id: int) -> Any:
    from clownpeanuts.services.http.nextjs import released_at

    version = instance._profile_for("dev_server", decoy_id, {}).framework_version
    return released_at(version)


class TestEnvFileTime:
    """The served ``.env``'s modification time, which Last-Modified and the ETag state."""

    async def test_a_new_dev_servers_env_was_written_after_its_framework_was_released(
        self, db: Any
    ) -> None:
        from datetime import UTC, datetime

        instance = orchestrator(db)
        decoy, _ = await instance._create_and_persist("dev_server")
        static = decoy._build_app().static
        assert release_of(instance, decoy.decoy_id) < static.modified <= datetime.now(UTC)
        assert static.modified.microsecond % 1000 == 0, "a file time to the millisecond"
        # The time is drawn once and kept: a restart serves the same file.
        again = orchestrator(db)
        served = served_env(again, decoy.decoy_id, await again._load_credentials(decoy.decoy_id))
        assert served.modified == static.modified
        assert served.etag == static.etag

    async def test_an_upgraded_env_is_dated_after_the_old_bytes_were_last_served(
        self, db: Any
    ) -> None:
        from datetime import UTC, datetime

        await insert_decoy(db, 21)
        await insert_credential(db, 21, LEGACY_ENV)
        started = datetime.now(UTC)
        instance = orchestrator(db)
        static = served_env(instance, 21, await instance._load_credentials(21))
        # The earlier release served the old bytes until this process started.
        assert started <= static.modified <= datetime.now(UTC)
        assert static.modified > release_of(instance, 21)

    async def test_the_env_time_moves_forward_when_its_honey_name_moves(self, db: Any) -> None:
        from datetime import UTC, datetime

        await insert_decoy(db, 22)
        await insert_credential(db, 22, LEGACY_ENV)
        instance = orchestrator(db)
        first_credentials = await instance._load_credentials(22)
        before = served_env(instance, 22, first_credentials)
        await name_device(
            db, first_credentials[0].canary_hostname.split(".")[0], status="approved"
        )

        moved = await instance._load_credentials(22)
        after = served_env(instance, 22, moved)
        assert moved[0].credential_value != first_credentials[0].credential_value
        assert before.modified < after.modified <= datetime.now(UTC)
        assert after.etag != before.etag
        assert after.etag == f'W/"{len(after.body):x}-{after._millis:x}"'
        # Kept, not drawn again, on the next load.
        assert served_env(instance, 22, await instance._load_credentials(22)).modified == (
            after.modified
        )

    async def test_new_bytes_are_dated_after_the_listener_last_served_the_old_ones(
        self, db: Any
    ) -> None:
        from datetime import UTC, datetime, timedelta
        from types import SimpleNamespace

        from squirrelops_home_sensor.decoys.orchestrator import DecoyRecord

        await insert_decoy(db, 23)
        await insert_credential(db, 23, LEGACY_ENV)
        instance = orchestrator(db)
        first = await instance._load_credentials(23)
        listener = SimpleNamespace(decoy_id=23, is_running=True, stop=AsyncMock())
        instance._records[23] = DecoyRecord(listener)
        # Still serving: the old bytes may be seen until now.
        assert datetime.now(UTC) - instance._last_served(23) < timedelta(seconds=1)
        await instance._stop_listener(listener)
        listener.is_running = False
        stopped = instance._stopped_at[23]
        assert instance._last_served(23) == stopped

        await name_device(db, first[0].canary_hostname.split(".")[0], status="approved")
        moved = served_env(instance, 23, await instance._load_credentials(23))
        assert stopped < moved.modified <= datetime.now(UTC)

    async def test_a_served_env_from_before_file_times_gets_one_and_keeps_it(
        self, db: Any
    ) -> None:
        from datetime import UTC, datetime

        # Bait whose bytes need no rewrite, stored before rows carried a time.
        await insert_decoy(db, 24)
        await insert_credential(db, 24, "API_KEY=sk-example-only")
        instance = orchestrator(db)
        served = await instance._load_credentials(24)
        assert [cred.credential_value for cred in served] == ["API_KEY=sk-example-only"]
        static = served_env(instance, 24, served)
        assert release_of(instance, 24) < static.modified <= datetime.now(UTC)
        rows = await credential_rows(db, 24)
        assert len(rows) == 1
        assert rows[0]["file_modified_at"] == static.modified.isoformat()
        again = served_env(instance, 24, await instance._load_credentials(24))
        assert again.modified == static.modified


async def honey_setup(db: Any) -> tuple[int, str]:
    await insert_decoy(db, 9)
    await insert_credential(db, 9, LEGACY_ENV)
    await orchestrator(db)._load_credentials(9)
    rows = await honey_name_rows(db)
    assert len(rows) == 1
    return rows[0]["credential_id"], rows[0]["name"]


async def add_device(db: Any, *, trusted: bool = False) -> int:
    cursor = await db.execute(
        """INSERT INTO devices (ip_address, mac_address, hostname, vendor, first_seen,
           last_seen, trusted_scanner)
           VALUES (?, ?, 'test-host-a', 'Example', ?, ?, ?)""",
        (PEER, PEER_MAC, NOW, NOW, int(trusted)),
    )
    await db.commit()
    return int(cursor.lastrowid)


async def lookup(handler: DecoyAlertHandler, seq: int, credential_id: int, name: str,
                 timestamp: str = "2026-12-03T10:05:00.000000Z",
                 mac: str | None = PEER_MAC, **extra: Any) -> None:
    await handler._on_decoy_event(
        {
            "seq": seq,
            "event_type": "decoy.bait_followed",
            "payload": {
                **extra,
                "source_ip": PEER,
                "source_mac": mac,
                "honey_name": name,
                "credential_id": credential_id,
                "planted_location": ".env",
                "decoy_id": 9,
                "decoy_name": "Dev Server",
                "protocol": "mdns",
                "timestamp": timestamp,
            },
        }
    )


async def alerts(db: Any) -> list[Any]:
    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE alert_type = ? ORDER BY id",
        (AlertType.DECOY_BAIT_FOLLOWED.value,),
    )
    return list(await cursor.fetchall())


async def observations(db: Any) -> list[Any]:
    return list(await (await db.execute("SELECT * FROM canary_observations")).fetchall())


async def seed_event(db: Any, seq: int) -> None:
    await db.execute(
        "INSERT INTO events (seq, event_type, payload, created_at) VALUES (?, 'decoy.bait_followed', '{}', ?)",
        (seq, NOW),
    )
    await db.commit()


class TestAlert:
    async def test_a_lookup_raises_one_high_alert_for_the_right_bait(
        self, db: Any, event_bus: Any
    ) -> None:
        credential_id, name = await honey_setup(db)
        device_id = await add_device(db)
        await db.execute(
            """INSERT INTO decoy_connections (decoy_id, source_ip, port, request_path, timestamp)
               VALUES (9, ?, 3000, '/.env', '2026-12-03T10:01:00+00:00')""",
            (PEER,),
        )
        await db.commit()
        grouper = IncidentGrouper(db=db, event_bus=event_bus)
        handler = DecoyAlertHandler(db=db, event_bus=event_bus, incident_grouper=grouper)
        await seed_event(db, 101)
        await lookup(handler, 101, credential_id, name)

        rows = await alerts(db)
        assert len(rows) == 1
        alert = rows[0]
        assert alert["severity"] == "high"
        assert alert["title"] == TITLE
        assert alert["device_id"] == device_id
        assert alert["decoy_id"] == 9
        assert alert["issue_key"] == issue_key_for(credential_id, PEER, PEER_MAC)
        assert alert["incident_id"] is not None
        detail = json.loads(alert["detail"])
        assert detail["credential_id"] == credential_id
        assert detail["planted_location"] == ".env"
        assert detail["decoy_name"] == "Dev Server"
        assert detail["fetch_to_lookup_seconds"] == 240
        obs = await observations(db)
        assert [(row["credential_id"], row["queried_by_ip"]) for row in obs] == [
            (credential_id, PEER)
        ]

    async def test_a_repeat_lookup_updates_the_open_alert(self, db: Any, event_bus: Any) -> None:
        credential_id, name = await honey_setup(db)
        await add_device(db)
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        await seed_event(db, 201)
        await seed_event(db, 202)
        await lookup(handler, 201, credential_id, name)
        await db.execute("UPDATE home_alerts SET read_at = ?", (NOW,))
        await db.commit()
        await lookup(handler, 202, credential_id, name, timestamp="2026-12-03T11:00:00.000000Z")

        rows = await alerts(db)
        assert len(rows) == 1
        assert rows[0]["read_at"] is None
        assert json.loads(rows[0]["detail"])["lookup_count"] == 2
        assert len(await observations(db)) == 2

    async def test_trusted_scanner_keeps_evidence_without_an_alert(
        self, db: Any, event_bus: Any
    ) -> None:
        credential_id, name = await honey_setup(db)
        await add_device(db, trusted=True)
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        await seed_event(db, 301)
        await lookup(handler, 301, credential_id, name)
        assert await alerts(db) == []
        assert len(await observations(db)) == 1

    async def test_a_new_device_on_a_trusted_scanners_old_address_still_alerts(
        self, db: Any, event_bus: Any
    ) -> None:
        """The scanner's address moved to another device: its exemption does not move with it."""
        credential_id, name = await honey_setup(db)
        await add_device(db, trusted=True)
        newcomer = "00:00:5e:00:53:41"
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        await seed_event(db, 501)
        await lookup(handler, 501, credential_id, name, mac=newcomer)

        rows = await alerts(db)
        assert len(rows) == 1
        assert rows[0]["source_mac"] == newcomer
        assert rows[0]["device_id"] is None
        assert rows[0]["issue_key"] == issue_key_for(credential_id, PEER, newcomer)
        detail = json.loads(rows[0]["detail"])
        assert "device_name" not in detail
        assert [row["queried_by_mac"] for row in await observations(db)] == [newcomer]

    async def test_a_lookup_without_a_hardware_address_uses_the_device_at_its_address(
        self, db: Any, event_bus: Any
    ) -> None:
        credential_id, name = await honey_setup(db)
        await add_device(db, trusted=True)
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        await seed_event(db, 601)
        await lookup(handler, 601, credential_id, name, mac=None)
        assert await alerts(db) == []
        assert [row["queried_by_mac"] for row in await observations(db)] == [PEER_MAC]

    async def test_an_address_no_recent_sweep_saw_lends_no_exemption(
        self, db: Any, event_bus: Any
    ) -> None:
        """The scanner was last recorded at the address, but no recent sweep saw who is there."""
        credential_id, name = await honey_setup(db)
        await add_device(db, trusted=True)
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        await seed_event(db, 651)
        await lookup(
            handler, 651, credential_id, name, mac=None,
            source_hardware={"mac": None, "seen_at": None},
        )

        [row] = await alerts(db)
        assert (row["source_mac"], row["device_id"]) == (None, None)
        assert row["issue_key"] == issue_key_for(credential_id, PEER, None)
        assert [o["queried_by_mac"] for o in await observations(db)] == [None]

    async def test_the_recorded_sighting_outranks_a_stale_source_mac(
        self, db: Any, event_bus: Any
    ) -> None:
        credential_id, name = await honey_setup(db)
        await add_device(db, trusted=True)
        newcomer = "00:00:5e:00:53:42"
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        await seed_event(db, 661)
        await lookup(
            handler, 661, credential_id, name, mac=PEER_MAC,
            source_hardware={"mac": newcomer, "seen_at": NOW},
        )
        [row] = await alerts(db)
        assert row["source_mac"] == newcomer

    async def test_a_known_device_on_a_new_address_keeps_its_exemption(
        self, db: Any, event_bus: Any
    ) -> None:
        credential_id, name = await honey_setup(db)
        await add_device(db, trusted=True)
        await db.execute("UPDATE devices SET ip_address = '192.0.2.99'")
        await db.commit()
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        await seed_event(db, 701)
        await lookup(handler, 701, credential_id, name, mac=PEER_MAC.upper())
        assert await alerts(db) == []
        assert len(await observations(db)) == 1

    async def test_a_lookup_never_counts_as_a_decoy_connection(
        self, db: Any, event_bus: Any
    ) -> None:
        credential_id, name = await honey_setup(db)
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        await seed_event(db, 401)
        await lookup(handler, 401, credential_id, name)
        decoy = await (await db.execute("SELECT * FROM decoys WHERE id = 9")).fetchone()
        assert decoy["connection_count"] == 0
        assert decoy["credential_trip_count"] == 0
        assert await (await db.execute("SELECT * FROM decoy_connections")).fetchall() == []


class TestBoundedHandling:
    async def test_lookups_waiting_on_the_alert_handler_are_bounded_and_drops_counted(
        self,
        db: Any,
        event_bus: Any,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        monkeypatch.setattr(
            "squirrelops_home_sensor.alerts.decoy_handler._MAX_QUEUED_BAIT_EVENTS", 4,
            raising=False,
        )
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        handler.subscribe_to(event_bus)
        release = asyncio.Event()
        recorded: list[int] = []

        async def slow_record(_payload: dict[str, Any], *, source_event_seq: int) -> None:
            await release.wait()
            recorded.append(source_event_seq)

        monkeypatch.setattr(handler._bait_followed, "record", slow_record)
        tasks_before = len(asyncio.all_tasks())
        with caplog.at_level("WARNING"):
            sequences = [
                await event_bus.publish(
                    "decoy.bait_followed",
                    {"source_ip": f"198.51.100.{host}", "honey_name": "pg-01.local",
                     "credential_id": 1},
                    source_id=f"198.51.100.{host}",
                )
                for host in range(1, 51)
            ]
            for _ in range(20):
                await asyncio.sleep(0)
            # One worker, not a task per lookup waiting on the handler's lock.
            assert len(asyncio.all_tasks()) - tasks_before <= 1
            release.set()
            for _ in range(50):
                await asyncio.sleep(0)
            stop = getattr(handler, "stop", None)
            if stop is not None:
                await stop()
        # The oldest are kept: at most one in hand when the queue filled, then the queue.
        assert 4 <= len(recorded) <= 5
        assert recorded == sequences[: len(recorded)]
        dropped = 50 - len(recorded)
        assert getattr(handler, "dropped_lookups", 0) == dropped
        messages = [r.getMessage() for r in caplog.records]
        assert any(
            str(dropped) in message and "honey-name lookups" in message for message in messages
        )


def mdns_query(name: str) -> bytes:
    return (
        struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
        + encode_dns_name(name.split("."))
        + struct.pack("!HH", 1, 1)
    )


class _CollectorListener:
    """The monitor's listener, fed by a real collector instead of a socket."""

    def __init__(self) -> None:
        self.collector: QueryCollector | None = None

    async def start(self, names: Any, on_query: Any) -> None:
        self.collector = QueryCollector(on_query=on_query)
        self.collector.set_names(names)

    async def set_names(self, names: Any) -> None:
        assert self.collector is not None
        self.collector.set_names(names)

    def watching(self) -> frozenset[str] | None:
        return None if self.collector is None else self.collector.names

    async def stop(self) -> None:
        return None


class TestEndToEnd:
    async def wait_for(self, predicate: Any) -> None:
        for _ in range(200):
            if await predicate():
                return
            await asyncio.sleep(0.01)

    async def test_only_a_peer_lookup_of_a_honey_name_alerts(
        self, db: Any, event_bus: Any
    ) -> None:
        _credential_id, name = await honey_setup(db)
        await add_device(db)
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        handler.subscribe_to(event_bus)
        listener = _CollectorListener()
        monitor = HoneyNameMonitor(
            db=db,
            event_bus=event_bus,
            listener=listener,
            self_addresses=lambda: {SENSOR},
            hardware_sighting=lambda ip, at=None: (
                HardwareSighting(PEER_MAC, NOW) if ip == PEER else None
            ),
            refresh_seconds=3600,
        )
        await monitor.start()
        assert listener.collector is not None
        # A bait name that is not a honey name, and the sensor's own lookup.
        listener.collector.receive(mdns_query("db-prod-01.internal"), PEER)
        listener.collector.receive(mdns_query(name), SENSOR)
        await asyncio.sleep(0.05)
        assert await alerts(db) == []
        # The real thing, sent three times the way a resolver retries.
        for _ in range(3):
            listener.collector.receive(mdns_query(name.upper()), PEER)

        async def raised() -> bool:
            return len(await alerts(db)) == 1

        await self.wait_for(raised)
        await asyncio.sleep(0.05)
        await monitor.stop()
        rows = await alerts(db)
        assert len(rows) == 1
        assert len(await observations(db)) == 1


    async def test_a_lookup_keeps_the_device_seen_when_it_was_made(
        self, db: Any, event_bus: Any
    ) -> None:
        """The address passes to a trusted scanner while the lookup waits to publish.

        The lookup must be attributed to the device the ARP sweep had seen at
        the address when the lookup arrived, not the scanner a later sweep
        found there.
        """
        _credential_id, name = await honey_setup(db)
        await add_device(db)
        scanner_mac = "00:00:5e:00:53:41"
        await db.execute(
            """INSERT INTO devices (ip_address, mac_address, hostname, first_seen, last_seen,
               trusted_scanner) VALUES ('192.0.2.41', ?, 'test-scanner', ?, ?, 1)""",
            (scanner_mac, NOW, NOW),
        )
        await db.commit()
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        handler.subscribe_to(event_bus)
        listener = _CollectorListener()
        arp = {PEER: PEER_MAC}
        monitor = HoneyNameMonitor(
            db=db,
            event_bus=event_bus,
            listener=listener,
            self_addresses=lambda: {SENSOR},
            hardware_sighting=lambda ip, at=None: (
                HardwareSighting(arp[ip], NOW) if ip in arp else None
            ),
            refresh_seconds=3600,
        )
        await monitor.start()
        assert listener.collector is not None
        listener.collector.receive(mdns_query(name), PEER)
        # Before the queued lookup is published, a sweep sees the scanner there.
        arp[PEER] = scanner_mac

        async def raised() -> bool:
            return len(await alerts(db)) == 1

        await self.wait_for(raised)
        await monitor.stop()
        [alert] = await alerts(db)
        assert alert["source_mac"] == PEER_MAC
        [observation] = await observations(db)
        assert observation["queried_by_mac"] == PEER_MAC


    async def test_a_lookup_the_network_helper_buffered_keeps_the_device_seen_when_it_arrived(
        self, db: Any, event_bus: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """On Linux the network helper holds a lookup until the sensor polls it.

        A sweep between the helper receiving the lookup and the sensor reading
        it gives the address to a trusted scanner. The lookup must still be
        attributed to the device the sweeps had seen there when the helper
        received it.
        """
        from unittest.mock import MagicMock

        from squirrelops_home_sensor.decoys.name_listener import SidecarNameQueryListener
        from squirrelops_home_sensor.privileged.linux_sidecar import (
            LinuxNetworkHelperClient,
            LinuxNetworkHelperServer,
        )
        from squirrelops_home_sensor.scanner.loop import ScanLoop

        _credential_id, name = await honey_setup(db)
        await add_device(db)
        scanner_mac = "00:00:5e:00:53:41"
        await db.execute(
            """INSERT INTO devices (ip_address, mac_address, hostname, first_seen, last_seen,
               trusted_scanner) VALUES ('192.0.2.41', ?, 'test-scanner', ?, ?, 1)""",
            (scanner_mac, NOW, NOW),
        )
        await db.commit()
        handler = DecoyAlertHandler(db=db, event_bus=event_bus)
        handler.subscribe_to(event_bus)

        class _Receiver:
            def __init__(self, *_args: Any, **_kwargs: Any) -> None:
                pass

            async def start(self) -> None:
                return None

            async def stop(self) -> None:
                return None

        monkeypatch.setattr(
            "squirrelops_home_sensor.privileged.linux_sidecar.MdnsReceiver", _Receiver
        )
        helper = LinuxNetworkHelperServer(
            socket_path="/nonexistent/helper.sock",
            allowed_subnet="192.0.2.0/24",
            interface="test0",
        )
        monkeypatch.setattr(helper, "_host_lan_ip", lambda: SENSOR)
        client = LinuxNetworkHelperClient("/nonexistent/helper.sock")

        async def call(method: str, params: Any = None, **_kwargs: Any) -> Any:
            # Through JSON, as over the helper socket.
            reply = await helper.dispatch(method, json.loads(json.dumps(params or {})))
            return json.loads(json.dumps(reply))

        client._call = call  # type: ignore[method-assign]
        scan_loop = ScanLoop(
            device_manager=MagicMock(),
            event_bus=MagicMock(),
            privileged_ops=MagicMock(),
            subnet="192.0.2.0/24",
            scan_interval=300,
            port_scanner=MagicMock(),
            mdns_browser=MagicMock(),
            ssdp_scanner=MagicMock(),
        )
        listener = SidecarNameQueryListener(client, poll_seconds=3600)
        monitor = HoneyNameMonitor(
            db=db,
            event_bus=event_bus,
            listener=listener,
            self_addresses=lambda: {SENSOR},
            hardware_sighting=scan_loop.arp_sighting,
            refresh_seconds=3600,
        )
        scan_loop._record_arp_sightings([(PEER, PEER_MAC)])
        await asyncio.sleep(0.02)
        await monitor.start()
        try:
            assert helper._name_collector is not None
            helper._name_collector.receive(mdns_query(name), PEER)
            await asyncio.sleep(0.02)
            # The next sweep, before the sensor polls, finds the scanner there.
            scan_loop._record_arp_sightings([(PEER, scanner_mac)])
            await asyncio.sleep(0.02)
            await listener._read()

            async def raised() -> bool:
                return len(await alerts(db)) == 1

            await self.wait_for(raised)
        finally:
            await monitor.stop()
        cursor = await db.execute(
            "SELECT payload FROM events WHERE event_type = 'decoy.bait_followed'"
        )
        [published] = [json.loads(row["payload"]) for row in await cursor.fetchall()]
        assert published["source_hardware"]["mac"].lower() == PEER_MAC
        [alert] = await alerts(db)
        assert alert["source_mac"].lower() == PEER_MAC
        [observation] = await observations(db)
        assert observation["queried_by_mac"].lower() == PEER_MAC


@pytest.fixture(autouse=True)
def _no_real_listener(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("integration tests must not open an mDNS socket")

    monkeypatch.setattr(
        "squirrelops_home_sensor.decoys.name_listener.open_mdns_listen_socket", refuse
    )

