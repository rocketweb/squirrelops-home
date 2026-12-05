"""Drawn modification times for dated bait files."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

import pytest

from clownpeanuts.services.http.nextjs import NEXT_VERSIONS, released_at
from squirrelops_home_sensor.decoys.file_times import first_file_time, later_file_time

RELEASED = datetime(2026, 8, 3, 20, 34, 17, 82000, tzinfo=UTC)
NOW = datetime(2026, 12, 5, 12, 0, 0, 123456, tzinfo=UTC)


def _whole_millis(when: datetime) -> bool:
    return when.tzinfo is not None and when.microsecond % 1000 == 0


@pytest.mark.parametrize("seed", range(200))
def test_a_first_time_falls_after_the_release_and_no_later_than_now(seed: int) -> None:
    when = first_file_time(RELEASED, NOW, randbelow=random.Random(seed).randrange)
    assert RELEASED < when <= NOW
    assert _whole_millis(when)


def test_first_times_spread_over_the_window() -> None:
    draws = [
        first_file_time(RELEASED, NOW, randbelow=random.Random(seed).randrange)
        for seed in range(400)
    ]
    assert len(set(draws)) == len(draws)
    midpoint = RELEASED + (NOW - RELEASED) / 2
    early = sum(when < midpoint for when in draws)
    assert 120 < early < 280


def test_a_first_time_uses_the_csprng_by_default() -> None:
    assert len({first_file_time(RELEASED, NOW) for _ in range(32)}) > 30


def test_a_release_after_the_sensors_clock_dates_the_file_within_the_last_day() -> None:
    future = NOW + timedelta(days=30)
    for seed in range(50):
        when = first_file_time(future, NOW, randbelow=random.Random(seed).randrange)
        assert NOW - timedelta(days=1) < when <= NOW


@pytest.mark.parametrize("seed", range(200))
def test_a_later_time_falls_after_the_old_one_and_no_later_than_now(seed: int) -> None:
    after = NOW - timedelta(hours=3, microseconds=777)
    when = later_file_time(after, NOW, randbelow=random.Random(seed).randrange)
    assert after < when <= NOW
    assert _whole_millis(when)


def test_a_later_time_is_still_later_when_the_clock_has_not_moved() -> None:
    # A clock that stepped back must not date new bytes before the old ones.
    after = NOW + timedelta(seconds=5)
    when = later_file_time(after, NOW, randbelow=random.Random(1).randrange)
    assert when > after
    assert when - after <= timedelta(milliseconds=1)


def test_every_template_version_has_a_release_time() -> None:
    times = [released_at(version) for version in NEXT_VERSIONS]
    assert all(when.tzinfo is not None for when in times)
    # Versions are listed oldest first; publish times follow.
    assert times == sorted(times)
    with pytest.raises(ValueError):
        released_at("0.0.0")
