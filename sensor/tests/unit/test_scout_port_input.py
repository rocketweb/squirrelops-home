"""Squirrel Scouts sees only the ports a deception review admitted.

Scouts turns the open ports of real devices into mimic templates, so the ports
it reads decide what a mimic decoy offers an attacker. The scan list grew to
cover every risk rule and drift class (issue #120). That growth is for alerting.
Of the new ports, only FTP (21) was admitted to Scouts: a mimic replays its
greeting byte for byte (see test_mimic_ftp_greeting.py). A mimic offering
Telnet or MySQL would answer in a way no real server does.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import aiosqlite
import pytest

from squirrelops_home_sensor.db.coordinator import connect_database
from squirrelops_home_sensor.db.migrations import apply_migrations
from squirrelops_home_sensor.scanner.loop import DEFAULT_SCAN_PORTS
from squirrelops_home_sensor.scouts.scheduler import SCOUT_SOURCE_PORTS, ScoutScheduler

# The scan list as it stood before the drift work, plus FTP. Changing what
# scouts reads is a decoy-surface change; this literal is the reviewed set.
_REVIEWED_SCOUT_PORTS = frozenset({
    21, 22, 53, 80, 443, 445, 548, 554, 631, 993, 995,
    3000, 3001, 3389, 5000, 5173, 5353, 5900,
    8000, 8080, 8123, 8443, 8888, 9090, 49152,
})


@pytest.fixture
async def db():
    async with connect_database(":memory:") as conn:
        conn.row_factory = aiosqlite.Row
        await apply_migrations(conn)
        yield conn


def test_scout_ports_are_the_reviewed_set() -> None:
    assert SCOUT_SOURCE_PORTS == _REVIEWED_SCOUT_PORTS


def test_scan_list_now_probes_ports_scouts_must_not_mimic() -> None:
    assert set(DEFAULT_SCAN_PORTS) - SCOUT_SOURCE_PORTS == {23, 2323, 3306, 5432, 5555}


@pytest.mark.asyncio
async def test_scheduler_ignores_ports_outside_the_reviewed_set(db) -> None:
    await db.execute(
        "INSERT INTO devices (id, ip_address, first_seen, last_seen, is_online) "
        "VALUES (1, '192.0.2.10', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)"
    )
    for port in (22, 23, 80, 3306, 5432, 21, 2323, 5555):
        await db.execute(
            "INSERT INTO device_open_ports "
            "(device_id, port, protocol, first_seen, last_seen) "
            "VALUES (1, ?, 'tcp', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')",
            (port,),
        )
    await db.commit()
    scheduler = ScoutScheduler(engine=MagicMock(), db=db, event_bus=MagicMock())

    ports = await scheduler._get_device_ports()

    assert ports == {(1, "192.0.2.10"): [21, 22, 80]}


@pytest.mark.asyncio
async def test_device_with_only_new_ports_is_not_scouted(db) -> None:
    await db.execute(
        "INSERT INTO devices (id, ip_address, first_seen, last_seen, is_online) "
        "VALUES (1, '192.0.2.11', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', 1)"
    )
    await db.execute(
        "INSERT INTO device_open_ports (device_id, port, protocol, first_seen, last_seen) "
        "VALUES (1, 23, 'tcp', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')"
    )
    await db.commit()
    scheduler = ScoutScheduler(engine=MagicMock(), db=db, event_bus=MagicMock())

    assert await scheduler._get_device_ports() == {}
