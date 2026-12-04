"""When the name-probe asks: a daily rhythm for its rounds.

Stray lookups come from people using things: a mistyped name, a shortcut
opened, a laptop waking. A host that makes them evenly around the clock, every
night at 4 a.m. as often as at 8 p.m., stands out after a few days. So the
round rate follows the hours this LAN is busy.

The sensor learns those hours from its own ARP view: how many devices are
online at each local hour, averaged over about a week. Until it has seen
enough, or when the count barely moves over the day, it uses the install's
profile instead: a quiet window of six to nine hours that starts between 22:00
and 01:30 local time. Either way the weights average one over the day, so the
number of rounds a day still matches the profile; only when they happen
changes.

Gaps stay memoryless: the process is a Poisson process whose rate follows the
weights, drawn by thinning, with the profile's floor as a dead time after each
round. Nothing here depends on an answer.
"""

from __future__ import annotations

import math
import secrets
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta

from squirrelops_home_sensor.decoys.profile import NameProbeProfile

HOURS = 24
_MINUTES_PER_DAY = HOURS * 60
# The sampler reads the online count every ten minutes. A one-week half-life
# at six samples an hour lets a changed routine take over within a week or two.
SAMPLE_SECONDS = 600
SAMPLE_ALPHA = 1.0 - 0.5 ** (1.0 / (6 * 7))
# About five days of samples in every hour before the learned rhythm is used.
MIN_SAMPLES_PER_HOUR = 30
# Below a one-device swing over the day there is no rhythm to follow.
MIN_SPREAD = 1.0
_RAMP_MINUTES = 60

Weights = tuple[float, ...]


def normalized(weights: Sequence[float]) -> Weights:
    """Scale hourly weights so they average one over the day."""
    mean = sum(weights) / len(weights)
    return tuple(weight / mean for weight in weights)


def profile_weights(profile: NameProbeProfile) -> Weights:
    """The install's own daily rhythm, used until the LAN's is known.

    The weight is ``quiet_percent`` of the busy rate inside the quiet window,
    with an hour's linear ramp at each edge, read at each hour's midpoint.
    """
    start = profile.quiet_start_minutes % _MINUTES_PER_DAY
    length = profile.quiet_minutes
    quiet = profile.quiet_percent / 100

    def at(minute: float) -> float:
        into = (minute - start) % _MINUTES_PER_DAY
        if into >= length:
            return 1.0
        edge = min(into, length - into)
        if edge >= _RAMP_MINUTES:
            return quiet
        return 1.0 - (1.0 - quiet) * edge / _RAMP_MINUTES

    return normalized([at(hour * 60 + 30) for hour in range(HOURS)])


def learned_weights(
    rows: Iterable[tuple[int, float, int]], *, quiet_percent: int
) -> Weights | None:
    """This LAN's rhythm from the hourly online counts, if there is one.

    ``rows`` are ``(local hour, mean online devices, samples)``. The busiest
    hour gets the full rate and the quietest gets the profile's quiet share,
    with the rest in proportion. Returns ``None`` until every hour has enough
    samples or when the count hardly changes over the day.
    """
    means: dict[int, float] = {}
    for hour, mean, samples in rows:
        if 0 <= hour < HOURS and samples >= MIN_SAMPLES_PER_HOUR:
            means[hour] = float(mean)
    if len(means) < HOURS:
        return None
    low, high = min(means.values()), max(means.values())
    if high - low < MIN_SPREAD:
        return None
    quiet = quiet_percent / 100
    return normalized(
        [quiet + (1.0 - quiet) * (means[hour] - low) / (high - low) for hour in range(HOURS)]
    )


def weight_at(weights: Weights, when: datetime) -> float:
    """The weight at a moment, interpolated between hour midpoints.

    ``when`` is in local time. Interpolating keeps the rate from stepping on
    the hour, which a long capture would show.
    """
    position = when.hour + when.minute / 60 + when.second / 3600 - 0.5
    below = math.floor(position)
    fraction = position - below
    return (1 - fraction) * weights[below % HOURS] + fraction * weights[(below + 1) % HOURS]


def next_gap(
    rng: secrets.SystemRandom,
    now: datetime,
    weights: Weights,
    *,
    mean_seconds: float,
    floor_seconds: float,
    cap_seconds: float,
) -> float:
    """Seconds from ``now`` to the next round.

    After the floor, candidate times arrive at the peak rate and each is kept
    with probability weight / peak, which gives a Poisson process whose rate
    at each moment is ``weight / mean_seconds``.
    """
    peak = max(weights)
    elapsed = float(floor_seconds)
    while True:
        elapsed += -math.log(1.0 - rng.random()) * mean_seconds / peak
        if elapsed >= cap_seconds:
            return float(cap_seconds)
        if rng.random() * peak < weight_at(weights, now + timedelta(seconds=elapsed)):
            return elapsed
