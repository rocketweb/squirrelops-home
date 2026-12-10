"""Shared test fixtures for SquirrelOps Home Sensor tests."""

import pathlib

import pytest

from squirrelops_home_sensor.db.coordinator import set_test_mode


def pytest_configure(config: pytest.Config) -> None:
    # Sensor code may write only inside a write transaction, as in
    # production; test code may seed rows directly while none is open.
    set_test_mode(True)

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
SENSOR_ROOT = REPO_ROOT / "sensor"


@pytest.fixture
def repo_root() -> pathlib.Path:
    return REPO_ROOT


@pytest.fixture
def sensor_root() -> pathlib.Path:
    return SENSOR_ROOT
