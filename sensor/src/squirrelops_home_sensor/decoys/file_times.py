"""Modification times for bait files a decoy serves with a date.

A served file's modification time is attacker-visible wherever its server
states it: the dev server's ``.env`` sends it as Last-Modified and inside its
ETag. A real file's time cannot predate the software the project was set up
on, cannot lie in the future, and moves forward whenever its bytes change, to
a moment after anyone last saw the old bytes.

Times are drawn with the CSPRNG and stored with the bait row they belong to
(``planted_credentials.file_modified_at``), so a restart serves the same time
and nothing about one install predicts another's. Node reports file times to
the millisecond, so every time here is a whole millisecond.
"""

from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

# A project whose framework was published after the sensor's clock says now
# (a clock that is behind) is dated within the last day instead.
_FALLBACK_WINDOW = timedelta(days=1)
_MILLISECOND = timedelta(milliseconds=1)


def _whole_millis(when: datetime) -> datetime:
    when = when.astimezone(UTC)
    return when - timedelta(microseconds=when.microsecond % 1000)


def _uniform_between(
    low: datetime, high: datetime, randbelow: Callable[[int], int]
) -> datetime:
    """A whole-millisecond time in ``(low, high]``, uniformly drawn."""
    low, high = _whole_millis(low), _whole_millis(high)
    span = (high - low) // _MILLISECOND
    if span <= 0:
        return low + _MILLISECOND
    return low + _MILLISECOND * (1 + randbelow(span))


def first_file_time(
    released: datetime,
    latest: datetime,
    *,
    randbelow: Callable[[int], int] = secrets.randbelow,
) -> datetime:
    """When a bait file was first written: after ``released``, no later than ``latest``.

    ``released`` is when the software the project runs on was published;
    ``latest`` is the last moment the file can have been written, normally
    now.
    """
    if released >= latest:
        released = latest - _FALLBACK_WINDOW
    return _uniform_between(released, latest, randbelow)


def later_file_time(
    after: datetime,
    now: datetime,
    *,
    randbelow: Callable[[int], int] = secrets.randbelow,
) -> datetime:
    """When a bait file's bytes changed: after ``after``, no later than ``now``.

    ``after`` is the later of the file's previous time and the last moment
    its previous bytes can have been served, so nobody who saw the old file
    sees a new one dated before their visit.
    """
    return _uniform_between(after, max(now, after), randbelow)
