"""The name-probe's daily rhythm: profile curve, learned curve, and the gaps."""

from __future__ import annotations

import hashlib
import random
from datetime import UTC, datetime, timedelta

import pytest

from squirrelops_home_sensor.decoys.profile import compile_name_probe_profile
from squirrelops_home_sensor.security import probe_schedule
from squirrelops_home_sensor.security.probe_schedule import (
    HOURS,
    MIN_SAMPLES_PER_HOUR,
    learned_weights,
    next_gap,
    profile_weights,
    weight_at,
)

SEEDS = [hashlib.sha256(f"probe-schedule-{index}".encode()).digest() for index in range(12)]
MIDNIGHT = datetime(2026, 12, 1, tzinfo=UTC)


def _quiet_hours(profile) -> set[int]:
    """Hours whose whole span lies inside the quiet window, ramps excluded."""
    start = profile.quiet_start_minutes + 60
    end = profile.quiet_start_minutes + profile.quiet_minutes - 60
    return {
        hour
        for hour in range(HOURS)
        if all(
            (minute - start) % 1440 < end - start
            for minute in (hour * 60 + offset for offset in range(0, 60, 5))
        )
    }


def test_quiet_window_is_per_install_and_bounded() -> None:
    profiles = [compile_name_probe_profile(seed) for seed in SEEDS]
    for profile in profiles:
        assert 22 * 60 <= profile.quiet_start_minutes <= 25 * 60 + 30
        assert 6 * 60 <= profile.quiet_minutes <= 9 * 60
        assert 5 <= profile.quiet_percent <= 20
    assert len({profile.quiet_start_minutes for profile in profiles}) > 1


@pytest.mark.parametrize("seed", SEEDS[:4])
def test_profile_curve_is_quiet_at_night_and_averages_one(seed: bytes) -> None:
    profile = compile_name_probe_profile(seed)
    weights = profile_weights(profile)
    assert len(weights) == HOURS
    assert sum(weights) / HOURS == pytest.approx(1.0)
    assert min(weights) / max(weights) == pytest.approx(profile.quiet_percent / 100)
    quiet = _quiet_hours(profile)
    assert len(quiet) >= 3
    assert all(weights[hour] == min(weights) for hour in quiet)


def test_the_rate_never_steps_on_the_hour() -> None:
    weights = profile_weights(compile_name_probe_profile(SEEDS[0]))
    for hour in range(HOURS):
        edge = MIDNIGHT + timedelta(hours=hour)
        before = weight_at(weights, edge - timedelta(seconds=1))
        after = weight_at(weights, edge)
        assert abs(after - before) < 0.01
        assert weight_at(weights, edge + timedelta(minutes=30)) == pytest.approx(weights[hour])


def _rows(means: list[float], samples: int = MIN_SAMPLES_PER_HOUR) -> list[tuple[int, float, int]]:
    return [(hour, mean, samples) for hour, mean in enumerate(means)]


def test_learned_rhythm_needs_every_hour_and_enough_samples() -> None:
    busy = [10.0] * 8 + [20.0] * 16
    assert learned_weights(_rows(busy)[:-1], quiet_percent=10) is None
    assert learned_weights(_rows(busy, MIN_SAMPLES_PER_HOUR - 1), quiet_percent=10) is None
    assert learned_weights(_rows(busy), quiet_percent=10) is not None


def test_a_flat_lan_has_no_rhythm_to_learn() -> None:
    flat = [15.0 + 0.4 * (hour % 2) for hour in range(HOURS)]
    assert learned_weights(_rows(flat), quiet_percent=10) is None


def test_learned_rhythm_follows_the_online_count() -> None:
    means = [8.0] * 7 + [14.0] * 10 + [22.0] * 6 + [12.0]
    weights = learned_weights(_rows(means), quiet_percent=10)
    assert weights is not None
    assert sum(weights) / HOURS == pytest.approx(1.0)
    assert min(weights) / max(weights) == pytest.approx(0.10)
    assert all(weights[hour] == max(weights) for hour in range(17, 23))
    assert all(weights[hour] == min(weights) for hour in range(7))


def _simulate(weights, *, mean: float, floor: float, days: int, seed: int) -> list[datetime]:
    rng = random.Random(seed)
    now, end, times = MIDNIGHT, MIDNIGHT + timedelta(days=days), []
    while now < end:
        gap = next_gap(
            rng, now, weights, mean_seconds=mean, floor_seconds=floor, cap_seconds=24 * 3600
        )
        assert floor <= gap <= 24 * 3600
        now += timedelta(seconds=gap)
        times.append(now)
    return times


def test_rounds_per_day_still_match_the_profile() -> None:
    profile = compile_name_probe_profile(SEEDS[1])
    mean, floor = profile.mean_interval_seconds, profile.min_interval_seconds
    times = _simulate(profile_weights(profile), mean=mean, floor=floor, days=400, seed=5)
    per_day = len(times) / 400
    # A dead time of ``floor`` after each round, then the mean gap on average.
    assert per_day == pytest.approx(86400 / (mean + floor), rel=0.08)


def test_rounds_thin_out_in_the_quiet_hours() -> None:
    profile = compile_name_probe_profile(SEEDS[2])
    weights = profile_weights(profile)
    times = _simulate(
        weights,
        mean=profile.mean_interval_seconds,
        floor=profile.min_interval_seconds,
        days=400,
        seed=9,
    )
    quiet = _quiet_hours(profile)
    share = sum(1 for when in times if when.hour in quiet) / len(times)
    expected = sum(weights[hour] for hour in quiet) / HOURS
    assert share == pytest.approx(expected, abs=0.03)
    assert share < 0.5 * len(quiet) / HOURS


def test_sample_settings_give_a_week_half_life() -> None:
    week = 6 * 7
    assert (1 - probe_schedule.SAMPLE_ALPHA) ** week == pytest.approx(0.5)
    assert probe_schedule.SAMPLE_SECONDS == 600
