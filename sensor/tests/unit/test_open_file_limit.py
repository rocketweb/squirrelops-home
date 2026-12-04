"""The sensor raises its open-file limit at startup, within the hard limit."""

from __future__ import annotations

import resource

import pytest

from squirrelops_home_sensor import __main__ as entry


@pytest.fixture
def limits(monkeypatch: pytest.MonkeyPatch) -> dict[str, object]:
    state: dict[str, object] = {"set": None}

    def getrlimit(which: int) -> tuple[int, int]:
        assert which == resource.RLIMIT_NOFILE
        return state["current"]  # type: ignore[return-value]

    def setrlimit(which: int, value: tuple[int, int]) -> None:
        assert which == resource.RLIMIT_NOFILE
        if state.get("fail"):
            raise ValueError("not allowed")
        state["set"] = value

    monkeypatch.setattr(entry.resource, "getrlimit", getrlimit)
    monkeypatch.setattr(entry.resource, "setrlimit", setrlimit)
    return state


def test_launchds_default_is_raised(limits: dict[str, object]) -> None:
    limits["current"] = (256, resource.RLIM_INFINITY)
    assert entry.raise_open_file_limit() == entry.OPEN_FILE_LIMIT
    assert limits["set"] == (entry.OPEN_FILE_LIMIT, resource.RLIM_INFINITY)


def test_the_hard_limit_caps_the_raise(limits: dict[str, object]) -> None:
    limits["current"] = (256, 1024)
    assert entry.raise_open_file_limit() == 1024
    assert limits["set"] == (1024, 1024)


@pytest.mark.parametrize("current", [(8192, 8192), (4096, 1048576)])
def test_a_limit_already_high_enough_is_left_alone(
    limits: dict[str, object], current: tuple[int, int]
) -> None:
    limits["current"] = current
    assert entry.raise_open_file_limit() == current[0]
    assert limits["set"] is None


def test_a_refused_raise_keeps_the_current_limit(limits: dict[str, object]) -> None:
    limits["current"] = (256, resource.RLIM_INFINITY)
    limits["fail"] = True
    assert entry.raise_open_file_limit() == 256


def test_the_target_covers_the_dev_servers_connections() -> None:
    from clownpeanuts.services.http.node_transport import NODE_MAX_CONNECTIONS

    assert entry.OPEN_FILE_LIMIT >= 8 * NODE_MAX_CONNECTIONS * 2
