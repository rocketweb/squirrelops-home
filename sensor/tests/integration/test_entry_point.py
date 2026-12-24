"""Integration tests for the sensor entry point (__main__.py).

Every external subsystem is mocked so the test exercises the wiring and
startup/shutdown orchestration without requiring network access, a real
database, or a running uvicorn server.
"""

from __future__ import annotations

import asyncio
import gc
import logging
import warnings
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import yaml

from squirrelops_home_sensor.security.network_identity import NetworkIdentityMonitor

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def config_file(tmp_path: Path) -> Path:
    """Write a minimal YAML config to a temporary file."""
    config = {
        "sensor": {
            "port": 9443,
            "data_dir": str(tmp_path / "data"),
            "tls": {"enabled": False},
        },
        "scan": {
            "interval": 300,
            "subnet": "192.168.1.0/24",
        },
        "profile": "standard",
    }
    config_path = tmp_path / "config.yaml"
    config_path.write_text(yaml.dump(config))
    return config_path


@pytest.fixture()
def mock_subsystems() -> dict[str, Any]:
    """Patch all subsystems and return the mocks for assertion."""
    mocks: dict[str, Any] = {}

    # Config loader
    mock_load_config = MagicMock()
    mock_load_config.return_value = {
        "sensor": {
            "port": 9443,
            "data_dir": "/tmp/squirrelops_test",
            "tls": {"enabled": False},
        },
        "scan": {"interval": 300, "subnet": "192.168.1.0/24"},
        "profile": "standard",
    }
    mocks["load_config"] = mock_load_config

    # Encrypted secret store
    mock_secret_store = AsyncMock()
    mock_secret_store.get.return_value = None
    mock_create_secret_store = MagicMock(return_value=mock_secret_store)
    mocks["secret_store"] = mock_secret_store
    mocks["create_secret_store"] = mock_create_secret_store

    # Database
    mock_db = AsyncMock()
    mock_db.close = AsyncMock()
    mock_open_db = AsyncMock(return_value=mock_db)
    mocks["open_db"] = mock_open_db
    mocks["db"] = mock_db

    # Migrations
    mock_run_migrations = AsyncMock()
    mocks["run_migrations"] = mock_run_migrations

    # Daily alert retention
    mock_retention_scheduler = AsyncMock()
    mock_retention_scheduler.start = AsyncMock()
    mock_retention_scheduler.stop = AsyncMock()
    mock_create_retention_scheduler = MagicMock(
        return_value=mock_retention_scheduler
    )
    mocks["create_retention_scheduler"] = mock_create_retention_scheduler
    mocks["retention_scheduler"] = mock_retention_scheduler

    # Event bus
    mock_event_bus = MagicMock()
    mock_event_bus.publish = AsyncMock(return_value=1)
    mock_event_bus._log = MagicMock()
    mock_event_bus._log.prune_orphaned_events = AsyncMock(return_value=0)
    mocks["event_bus"] = mock_event_bus
    mock_create_event_bus = MagicMock(return_value=mock_event_bus)
    mocks["create_event_bus"] = mock_create_event_bus

    # Scan loop
    mock_scan_loop = AsyncMock()
    mock_scan_loop.start = AsyncMock()
    mock_scan_loop.stop = AsyncMock()
    mock_scan_loop.set_orchestrator = MagicMock()
    mock_scan_loop.set_hostname_advisor_target = MagicMock()
    mock_scan_loop.set_ip_conflict_handler = MagicMock()
    mock_scan_loop.privileged_ops = MagicMock()
    mock_scan_loop.privileged_ops.is_available = AsyncMock(return_value=True)
    # Specced from the real class so its synchronous methods stay synchronous;
    # an attribute of the AsyncMock above would make every method a coroutine.
    mock_scan_loop.network_identity_monitor = MagicMock(spec=NetworkIdentityMonitor)
    mock_create_scan_loop = MagicMock(return_value=mock_scan_loop)
    mocks["create_scan_loop"] = mock_create_scan_loop
    mocks["scan_loop"] = mock_scan_loop
    mocks["remove_non_device_inventory"] = AsyncMock()

    # Decoy orchestrator
    mock_orchestrator = AsyncMock()
    mock_orchestrator.start = AsyncMock()
    mock_orchestrator.stop = AsyncMock()
    mock_orchestrator.inner = MagicMock()  # .inner returns a plain mock for scan loop wiring
    mock_create_orchestrator = MagicMock(return_value=mock_orchestrator)
    mocks["create_orchestrator"] = mock_create_orchestrator
    mocks["orchestrator"] = mock_orchestrator

    # Squirrel Scouts
    mock_scout_scheduler = AsyncMock()
    mock_scout_scheduler.start = AsyncMock()
    mock_scout_scheduler.stop = AsyncMock()
    mocks["scout_scheduler"] = mock_scout_scheduler

    mock_mimic_orchestrator = AsyncMock()
    mock_mimic_orchestrator.prepare_persisted_network = AsyncMock(return_value=0)
    mock_mimic_orchestrator.resume_active = AsyncMock(return_value=0)
    mock_mimic_orchestrator.stop_all = AsyncMock()
    mock_mimic_orchestrator.reconcile_ip_conflicts = AsyncMock()
    mocks["mimic_orchestrator"] = mock_mimic_orchestrator

    mock_deep_orchestrator = AsyncMock()
    mock_deep_orchestrator.start = AsyncMock(return_value=True)
    mock_deep_orchestrator.stop_all = AsyncMock()
    mock_deep_orchestrator.handle_ip_conflict = AsyncMock(return_value=True)
    mock_deep_orchestrator.active_virtual_ip = "192.168.1.220"
    mock_deep_orchestrator_cls = MagicMock(return_value=mock_deep_orchestrator)
    mock_load_deep_secret = AsyncMock(return_value=b"d" * 32)
    mocks["deep_orchestrator"] = mock_deep_orchestrator
    mocks["deep_orchestrator_cls"] = mock_deep_orchestrator_cls
    mocks["load_deep_secret"] = mock_load_deep_secret

    mock_ip_manager = AsyncMock()
    mock_ip_manager.load_from_db = AsyncMock(return_value=0)
    mock_ip_manager.remove_all = AsyncMock(return_value=0)
    mock_ip_manager.active_ips = set()
    mocks["ip_manager"] = mock_ip_manager

    mock_mimic_mdns = AsyncMock()
    mock_mimic_mdns.start = AsyncMock()
    mock_mimic_mdns.stop = AsyncMock()
    mocks["mimic_mdns"] = mock_mimic_mdns

    mock_port_fwd = AsyncMock()
    mock_port_fwd.clear_all = AsyncMock(return_value=True)
    mocks["port_fwd"] = mock_port_fwd

    mock_scouts = {
        "scheduler": mock_scout_scheduler,
        "mimic_orchestrator": mock_mimic_orchestrator,
        "ip_manager": mock_ip_manager,
        "mimic_mdns": mock_mimic_mdns,
        "port_forward_manager": mock_port_fwd,
    }
    mock_create_scouts = MagicMock(return_value=mock_scouts)
    mocks["create_scouts_subsystem"] = mock_create_scouts

    # Internet exposure audit, on its own schedule.
    mock_exposure_scheduler = MagicMock()
    mock_exposure_scheduler.start = AsyncMock()
    mock_exposure_scheduler.stop = AsyncMock()
    mocks["exposure_scheduler"] = mock_exposure_scheduler
    mocks["create_exposure_audit_scheduler"] = MagicMock(
        return_value=mock_exposure_scheduler
    )

    # FastAPI app factory
    mock_app = MagicMock()
    mock_create_app = MagicMock(return_value=mock_app)
    mocks["create_app"] = mock_create_app
    mocks["app"] = mock_app

    # API listen sockets: the real bind is exercised in
    # test_api_listener_binding.py; here nothing touches a real port.
    mocks["bind_listen_sockets"] = MagicMock(return_value=[])

    # Uvicorn server
    mock_server = MagicMock()
    mock_server.serve = AsyncMock()
    mock_server_cls = MagicMock(return_value=mock_server)
    mocks["uvicorn_server_cls"] = mock_server_cls
    mocks["uvicorn_server"] = mock_server

    # API and mimic mDNS advertisers
    mock_mdns = AsyncMock()
    mock_mdns.start = AsyncMock()
    mock_mdns.stop = AsyncMock()
    mock_create_mdns = MagicMock(return_value=mock_mdns)
    mocks["create_mdns_advertiser"] = mock_create_mdns
    mocks["mdns"] = mock_mdns

    # Honey-name listener: never open a real mDNS socket in these tests.
    mock_honey_names = MagicMock()
    mock_honey_names.start = AsyncMock()
    mock_honey_names.stop = AsyncMock()
    mocks["honey_names"] = mock_honey_names
    mocks["create_honey_name_monitor"] = MagicMock(return_value=mock_honey_names)

    # Peer-verified local pairing socket
    mock_local_pairing = AsyncMock()
    mock_local_pairing.start = AsyncMock()
    mock_local_pairing.stop = AsyncMock()
    mock_local_pairing_cls = MagicMock(return_value=mock_local_pairing)
    mocks["local_pairing_cls"] = mock_local_pairing_cls
    mocks["local_pairing"] = mock_local_pairing

    # Signed-app local enrollment socket
    mock_local_enrollment_authority = MagicMock()
    mock_local_enrollment_authority_cls = MagicMock(
        return_value=mock_local_enrollment_authority
    )
    mocks["local_enrollment_authority_cls"] = mock_local_enrollment_authority_cls
    mocks["local_enrollment_authority"] = mock_local_enrollment_authority

    mock_local_enrollment = AsyncMock()
    mock_local_enrollment.start = AsyncMock()
    mock_local_enrollment.stop = AsyncMock()
    mock_local_enrollment_cls = MagicMock(return_value=mock_local_enrollment)
    mocks["local_enrollment_cls"] = mock_local_enrollment_cls
    mocks["local_enrollment"] = mock_local_enrollment

    return mocks


@pytest.fixture()
def patched(mock_subsystems: dict[str, Any]):
    """Apply all subsystem patches for the duration of a test."""
    import contextlib

    with contextlib.ExitStack() as stack:
        mocks_network = stack.enter_context(
            patch("squirrelops_home_sensor.__main__.resolve_runtime_network", new_callable=AsyncMock)
        )
        mock_subsystems["resolve_runtime_network"] = mocks_network
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.load_config",
                mock_subsystems["load_config"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.create_secret_store",
                mock_subsystems["create_secret_store"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.open_db",
                mock_subsystems["open_db"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.run_migrations",
                mock_subsystems["run_migrations"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.create_retention_scheduler",
                mock_subsystems["create_retention_scheduler"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.create_event_bus",
                mock_subsystems["create_event_bus"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.create_scan_loop",
                mock_subsystems["create_scan_loop"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.remove_non_device_inventory",
                mock_subsystems["remove_non_device_inventory"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.create_orchestrator",
                mock_subsystems["create_orchestrator"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.create_scouts_subsystem",
                mock_subsystems["create_scouts_subsystem"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.create_exposure_audit_scheduler",
                mock_subsystems["create_exposure_audit_scheduler"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.create_app",
                mock_subsystems["create_app"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__._RuntimeManagedServer",
                mock_subsystems["uvicorn_server_cls"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.bind_listen_sockets",
                mock_subsystems["bind_listen_sockets"],
            )
        )
        mock_subsystems["withdraw_leftover_aliases"] = stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.withdraw_leftover_aliases",
                new_callable=AsyncMock,
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.create_mdns_advertiser",
                mock_subsystems["create_mdns_advertiser"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.__main__.create_honey_name_monitor",
                mock_subsystems["create_honey_name_monitor"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.api.local_pairing.LocalPairingServer",
                mock_subsystems["local_pairing_cls"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.api.local_enrollment.LocalEnrollmentAuthority",
                mock_subsystems["local_enrollment_authority_cls"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.api.local_enrollment.LocalEnrollmentServer",
                mock_subsystems["local_enrollment_cls"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.decoys.deep.orchestrator."
                "DeepDecoyOrchestrator",
                mock_subsystems["deep_orchestrator_cls"],
            )
        )
        stack.enter_context(
            patch(
                "squirrelops_home_sensor.decoys.deep.orchestrator."
                "load_or_create_deployment_secret",
                mock_subsystems["load_deep_secret"],
            )
        )
        yield


# ---------------------------------------------------------------------------
# Startup tests
# ---------------------------------------------------------------------------


def test_deep_decoy_operator_stop_is_reported_as_a_stop(caplog) -> None:
    from squirrelops_home_sensor.__main__ import _log_deep_decoy_not_started

    with caplog.at_level(logging.INFO, logger="squirrelops_home_sensor"):
        _log_deep_decoy_not_started({"status": "stopped", "reason": None})

    assert [record.levelname for record in caplog.records] == ["INFO"]
    assert "stopped by the operator" in caplog.records[0].getMessage()
    assert "Decoys tab" in caplog.records[0].getMessage()


def test_deep_decoy_startup_failure_is_a_warning_with_its_reason(caplog) -> None:
    from squirrelops_home_sensor.__main__ import _log_deep_decoy_not_started

    with caplog.at_level(logging.INFO, logger="squirrelops_home_sensor"):
        _log_deep_decoy_not_started(
            {"status": "degraded", "reason": "Studio virtual IP could not be published."}
        )
        _log_deep_decoy_not_started({"status": "degraded", "reason": None})

    assert [record.levelname for record in caplog.records] == ["WARNING", "WARNING"]
    assert "Studio virtual IP could not be published." in caplog.records[0].getMessage()
    assert "no reason recorded" in caplog.records[1].getMessage()


@pytest.mark.asyncio
async def test_open_db_enables_foreign_key_enforcement(tmp_path: Path) -> None:
    """Production connections must enforce the relationships in the schema."""
    from squirrelops_home_sensor.__main__ import open_db

    db = await open_db(tmp_path / "sensor.db")
    try:
        cursor = await db.execute("PRAGMA foreign_keys")
        row = await cursor.fetchone()
        assert row[0] == 1
    finally:
        await db.close()


def test_full_profile_canonicalizes_stale_nested_runtime_limits() -> None:
    """A persisted Full label must reconstruct Full subsystems after restart."""
    from squirrelops_home_sensor.__main__ import _canonicalize_profile_runtime

    config = {
        "profile": "full",
        "network": {"scan_interval": 300},
        "decoys": {"max_decoys": 8},
        "classifier": {"mode": "cloud_llm"},
        "scouts": {
            "interval_minutes": 60,
            "max_mimic_decoys": 10,
            "max_virtual_ips": 10,
        },
    }

    _canonicalize_profile_runtime(config)

    assert config["network"]["scan_interval"] == 60
    assert config["decoys"]["max_decoys"] == 3
    assert config["classifier"]["mode"] == "local_llm"
    assert config["scouts"]["interval_minutes"] == 30
    assert config["scouts"]["max_mimic_decoys"] == 10
    assert config["scouts"]["max_virtual_ips"] == 10


@pytest.mark.parametrize(
    ("provider", "expected_endpoint"),
    [
        ("openrouter", "https://openrouter.ai/api/v1"),
        ("fireworks", "https://api.fireworks.ai/inference/v1"),
    ],
)
def test_cloud_provider_builds_openai_compatible_classifier(
    provider: str,
    expected_endpoint: str,
) -> None:
    from squirrelops_home_sensor.__main__ import _create_llm_classifier

    classifier = _create_llm_classifier({
        "classifier": {
            "mode": "cloud_llm",
            "llm_provider": provider,
            "llm_endpoint": "https://attacker.invalid/v1",
            "llm_model": "provider/model",
            "llm_api_key": "secret",
        },
    })

    assert classifier is not None
    assert classifier._endpoint == expected_endpoint


@pytest.mark.parametrize("provider", ["openrouter", "fireworks"])
def test_cloud_provider_without_key_is_disabled(provider: str) -> None:
    from squirrelops_home_sensor.__main__ import _create_llm_classifier

    classifier = _create_llm_classifier({
        "classifier": {
            "mode": "cloud_llm",
            "llm_provider": provider,
            "llm_model": "provider/model",
        },
    })

    assert classifier is None


class TestEntryPointStartup:
    """Sensor startup wires all components correctly."""

    @pytest.mark.asyncio
    async def test_loads_config_from_cli_arg(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """--config path is passed to the config loader."""
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["load_config"].assert_called_once_with(str(config_file))

    @pytest.mark.asyncio
    async def test_opens_database_and_runs_migrations(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["open_db"].assert_called_once()
        # This run reconciled its own saved virtual IPs; shutdown removes its
        # aliases through the IP manager, not the leftover withdrawal.
        mock_subsystems["withdraw_leftover_aliases"].assert_not_awaited()
        # The migrations get the config the sensor starts with: V23 reads
        # each delivery method's minimum severity from it.
        mock_subsystems["run_migrations"].assert_called_once_with(
            mock_subsystems["db"], mock_subsystems["load_config"].return_value
        )
        mock_subsystems["resolve_runtime_network"].assert_awaited_once()

    @pytest.mark.asyncio
    async def test_a_schema_that_cannot_be_brought_current_stops_startup_first(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
        tmp_path: Path,
        caplog,
    ) -> None:
        from squirrelops_home_sensor.__main__ import (
            SCHEMA_FAILURE_FILE,
            SchemaMigrationFailedError,
            run_sensor,
        )
        from squirrelops_home_sensor.db.migrations import MigrationError

        mock_subsystems["load_config"].return_value["sensor"]["data_dir"] = str(tmp_path)
        mock_subsystems["run_migrations"].side_effect = MigrationError(
            14, "name_probe_observations", "OperationalError: disk I/O error"
        )

        with (
            caplog.at_level(logging.CRITICAL, logger="squirrelops_home_sensor"),
            pytest.raises(SchemaMigrationFailedError),
        ):
            await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        critical = [r for r in caplog.records if r.levelno == logging.CRITICAL]
        assert len(critical) == 1
        assert "V14 (name_probe_observations)" in critical[0].getMessage()
        report = (tmp_path / SCHEMA_FAILURE_FILE).read_text(encoding="utf-8")
        assert report.count("\n") == 1
        assert "V14 (name_probe_observations)" in report
        # Nothing past the schema started, and the database was closed.
        mock_subsystems["create_retention_scheduler"].assert_not_called()
        mock_subsystems["create_event_bus"].assert_not_called()
        mock_subsystems["create_scan_loop"].assert_not_called()
        mock_subsystems["create_orchestrator"].assert_not_called()
        mock_subsystems["db"].close.assert_awaited()
        # The exit came before the saved virtual IPs were reconciled, so any
        # alias a crashed earlier run left is withdrawn on the way out.
        mock_subsystems["withdraw_leftover_aliases"].assert_awaited_once_with(
            mock_subsystems["db"], mock_subsystems["load_config"].return_value
        )

    @pytest.mark.asyncio
    async def test_a_current_schema_clears_an_earlier_failure_report(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
        tmp_path: Path,
    ) -> None:
        from squirrelops_home_sensor.__main__ import SCHEMA_FAILURE_FILE, run_sensor

        mock_subsystems["load_config"].return_value["sensor"]["data_dir"] = str(tmp_path)
        (tmp_path / SCHEMA_FAILURE_FILE).write_text("earlier failure\n", encoding="utf-8")
        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        assert not (tmp_path / SCHEMA_FAILURE_FILE).exists()

    @pytest.mark.asyncio
    async def test_lan_resolution_failure_precedes_database_and_network_start(
        self, config_file: Path, mock_subsystems: dict[str, Any], patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["resolve_runtime_network"].side_effect = RuntimeError("LAN unavailable")
        with pytest.raises(RuntimeError, match="LAN unavailable"):
            await run_sensor(config_path=str(config_file), port=9443, no_tls=True)
        mock_subsystems["open_db"].assert_not_called()
        # Before the database opens (and the API port is held) no network
        # state is touched.
        mock_subsystems["withdraw_leftover_aliases"].assert_not_awaited()
        mock_subsystems["create_scan_loop"].assert_not_called()
        mock_subsystems["create_scouts_subsystem"].assert_not_called()

    @pytest.mark.asyncio
    async def test_initializes_event_bus(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["create_event_bus"].assert_called_once_with(mock_subsystems["db"])

    @pytest.mark.asyncio
    async def test_starts_daily_alert_retention(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["create_retention_scheduler"].assert_called_once()
        mock_subsystems["retention_scheduler"].start.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize("scouts_enabled", [True, False], ids=["scouts", "no-scouts"])
    async def test_starts_and_stops_the_exposure_audit_on_its_own_schedule(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
        scouts_enabled: bool,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        if not scouts_enabled:
            mock_subsystems["create_scouts_subsystem"].return_value = None
        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        create = mock_subsystems["create_exposure_audit_scheduler"]
        create.assert_called_once()
        # Router Guard's monitor gates the audit on the gateway pin.
        assert create.call_args.args[3] is (
            mock_subsystems["scan_loop"].network_identity_monitor
        )
        mock_subsystems["exposure_scheduler"].start.assert_awaited_once()
        mock_subsystems["exposure_scheduler"].stop.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_removes_stored_non_devices_before_scanning_or_serving(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        call_order: list[str] = []
        mock_subsystems["remove_non_device_inventory"].side_effect = (
            lambda *args: call_order.append("cleanup")
        )
        mock_subsystems["scan_loop"].start.side_effect = (
            lambda *args: call_order.append("scan_loop.start")
        )

        async def serve(*args: Any, **kwargs: Any) -> None:
            call_order.append("serve")
            raise asyncio.CancelledError

        mock_subsystems["uvicorn_server"].serve.side_effect = serve

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["remove_non_device_inventory"].assert_awaited_once_with(
            mock_subsystems["db"],
            mock_subsystems["event_bus"],
        )
        assert call_order.index("cleanup") < call_order.index("scan_loop.start")
        assert call_order.index("cleanup") < call_order.index("serve")

    @pytest.mark.asyncio
    async def test_starts_scan_loop(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["scan_loop"].start.assert_called_once()

    @pytest.mark.asyncio
    async def test_router_guard_shares_the_alert_incident_grouper(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """Router Guard alerts join the same incidents as decoy alerts.

        ``set_incident_grouper`` is synchronous, so startup calls it without
        awaiting and must leave no coroutine behind.
        """
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError
        grouper = MagicMock(name="incident_grouper")

        with (
            patch(
                "squirrelops_home_sensor.alerts.incidents.IncidentGrouper",
                return_value=grouper,
            ),
            warnings.catch_warnings(record=True) as caught,
        ):
            warnings.simplefilter("always")
            await run_sensor(config_path=str(config_file), port=9443, no_tls=True)
            gc.collect()

        monitor = mock_subsystems["scan_loop"].network_identity_monitor
        monitor.set_incident_grouper.assert_called_once_with(grouper)
        unawaited = [
            f"__main__.py:{warning.lineno}: {warning.message}"
            for warning in caught
            if issubclass(warning.category, RuntimeWarning)
            and "never awaited" in str(warning.message)
            and Path(warning.filename).name == "__main__.py"
        ]
        assert unawaited == []

    @pytest.mark.asyncio
    async def test_starts_without_router_guard(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError
        mock_subsystems["scan_loop"].network_identity_monitor = None

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["scan_loop"].start.assert_called_once()

    @pytest.mark.asyncio
    async def test_starts_and_stops_honey_name_monitor(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["create_honey_name_monitor"].assert_called_once()
        mock_subsystems["honey_names"].start.assert_awaited_once()
        mock_subsystems["honey_names"].stop.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_starts_decoy_orchestrator(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["orchestrator"].start.assert_called_once()
        mock_subsystems[
            "scan_loop"
        ].set_hostname_advisor_target.assert_called_once_with(
            mock_subsystems["mimic_orchestrator"]
        )

    @pytest.mark.asyncio
    async def test_darwin_starts_deep_decoy_with_encrypted_seed_and_private_state(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """Production wiring owns the seed and guest state outside sensor data."""
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        with patch("squirrelops_home_sensor.__main__.sys.platform", "darwin"):
            await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["load_deep_secret"].assert_awaited_once_with(
            mock_subsystems["secret_store"]
        )
        deep_call = mock_subsystems["deep_orchestrator_cls"].call_args
        assert deep_call is not None
        assert deep_call.kwargs["deployment_secret"] == b"d" * 32
        assert deep_call.kwargs["state_dir"] == Path("/tmp/run/deception-guest")
        assert (
            deep_call.kwargs["backend_bind_address_for"]
            is mock_subsystems["scan_loop"].privileged_ops.listener_bind_address
        )
        mock_subsystems["deep_orchestrator"].start.assert_awaited_once()
        mock_subsystems["deep_orchestrator"].stop_all.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("platform", "deep_enabled"),
        [("linux", True), ("darwin", False)],
    )
    async def test_deep_decoy_is_not_constructed_outside_enabled_macos(
        self,
        platform: str,
        deep_enabled: bool,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["load_config"].return_value["decoys"] = {
            "deep_enabled": deep_enabled,
        }
        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        with patch("squirrelops_home_sensor.__main__.sys.platform", platform):
            await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        # The deployment secret now seeds the classic decoys' presentation on
        # every platform, so it is loaded once regardless; what must not
        # happen here is constructing the deep orchestrator.
        mock_subsystems["load_deep_secret"].assert_awaited_once_with(
            mock_subsystems["secret_store"]
        )
        mock_subsystems["deep_orchestrator_cls"].assert_not_called()

    @pytest.mark.asyncio
    async def test_reclaims_deep_address_before_resuming_mimics(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """The deep reservation has no allocation gap during startup resume."""
        from squirrelops_home_sensor.__main__ import run_sensor

        calls: list[str] = []

        def record(name: str, result: Any = None) -> Any:
            calls.append(name)
            return result

        mock_subsystems["ip_manager"].load_from_db.side_effect = (
            lambda **_kwargs: record("ip:load", 0)
        )
        mock_subsystems["mimic_orchestrator"].prepare_persisted_network.side_effect = (
            lambda: record("mimic:prepare", 0)
        )
        mock_subsystems["deep_orchestrator"].start.side_effect = (
            lambda: record("deep:start", True)
        )
        mock_subsystems["mimic_orchestrator"].resume_active.side_effect = (
            lambda: record("mimic:resume", 0)
        )
        mock_subsystems["scout_scheduler"].start.side_effect = (
            lambda: record("scouts:start")
        )
        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        with patch("squirrelops_home_sensor.__main__.sys.platform", "darwin"):
            await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        assert calls[:5] == [
            "ip:load",
            "mimic:prepare",
            "deep:start",
            "mimic:resume",
            "scouts:start",
        ]

    @pytest.mark.asyncio
    async def test_conflict_hook_routes_deep_and_mimic_addresses(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        deep_ip = "192.168.1.220"
        mimic_ip = "192.168.1.221"
        raw_arp = [(deep_ip, "00:11:22:33:44:55")]
        mock_subsystems["ip_manager"].find_conflicts.return_value = {
            deep_ip: "00:11:22:33:44:55",
            mimic_ip: "00:11:22:33:44:66",
        }
        mock_subsystems["mimic_orchestrator"].handle_ip_conflict = AsyncMock(
            return_value=True
        )
        mock_subsystems["mimic_orchestrator"].evaluate_and_deploy = AsyncMock()
        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        with patch("squirrelops_home_sensor.__main__.sys.platform", "darwin"):
            await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        conflict_handler = mock_subsystems[
            "scan_loop"
        ].set_ip_conflict_handler.call_args.args[0]
        assert await conflict_handler(raw_arp) == 2
        mock_subsystems["deep_orchestrator"].reconcile.assert_awaited_once()
        mock_subsystems["ip_manager"].find_conflicts.assert_awaited_once_with(raw_arp)
        mock_subsystems["deep_orchestrator"].handle_ip_conflict.assert_awaited_once_with(
            deep_ip, "00:11:22:33:44:55"
        )
        mock_subsystems[
            "mimic_orchestrator"
        ].handle_ip_conflict.assert_awaited_once_with(mimic_ip)
        mock_subsystems[
            "mimic_orchestrator"
        ].evaluate_and_deploy.assert_awaited_once_with(raw_arp)

    @pytest.mark.asyncio
    async def test_creates_fastapi_app_with_dependencies(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["create_app"].assert_called_once()
        call_kwargs = mock_subsystems["create_app"].call_args
        assert call_kwargs is not None

    @pytest.mark.asyncio
    async def test_starts_uvicorn_server(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["uvicorn_server_cls"].assert_called_once()
        mock_subsystems["uvicorn_server"].serve.assert_called_once()
        uvicorn_config = mock_subsystems["uvicorn_server_cls"].call_args.args[0]
        assert uvicorn_config.proxy_headers is False

    @pytest.mark.asyncio
    async def test_packaged_defaults_do_not_start_setup_key_socket(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """Production never exposes its setup key through the development socket."""
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError
        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["local_pairing_cls"].assert_not_called()

    @pytest.mark.asyncio
    async def test_packaged_local_enrollment_starts_private_socket(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """The packaged sensor exposes enrollment only when explicitly enabled."""
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["load_config"].return_value["pairing"] = {
            "local_enrollment_enabled": True,
        }
        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["local_enrollment_authority_cls"].assert_called_once()
        enrollment_call = mock_subsystems["local_enrollment_cls"].call_args
        assert enrollment_call is not None
        assert enrollment_call.args == (
            "/tmp/run/enrollment.sock",
            mock_subsystems["local_enrollment_authority"],
        )
        assert (
            mock_subsystems["app"].state.local_enrollment_authority
            is mock_subsystems["local_enrollment_authority"]
        )
        mock_subsystems["local_enrollment"].start.assert_awaited_once()
        mock_subsystems["local_enrollment"].stop.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_disabled_tls_is_forced_to_loopback(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError
        await run_sensor(config_path=str(config_file), port=9443, no_tls=False)

        mock_subsystems["bind_listen_sockets"].assert_called_once_with(("127.0.0.1",), 9443)
        mock_subsystems["uvicorn_server"].serve.assert_awaited_once_with(sockets=[])

    @pytest.mark.asyncio
    async def test_helper_capability_failure_aborts_before_mimic_start(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """The API cannot report healthy when privileged networking is unusable."""
        from squirrelops_home_sensor.__main__ import run_sensor

        privileged_ops = mock_subsystems["scan_loop"].privileged_ops
        privileged_ops.is_available.return_value = False

        with pytest.raises(RuntimeError, match="privileged helper"):
            await run_sensor(
                config_path=str(config_file),
                port=9443,
                no_tls=True,
            )

        privileged_ops.is_available.assert_awaited_once()
        mock_subsystems["mimic_mdns"].start.assert_not_awaited()
        mock_subsystems["scan_loop"].start.assert_not_awaited()
        mock_subsystems["uvicorn_server"].serve.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_mimic_resume_failure_aborts_before_api_start(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """Persisted mimics are mandatory startup state, not best effort."""
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["mimic_orchestrator"].resume_active.side_effect = RuntimeError(
            "mimic resume failed"
        )

        with pytest.raises(RuntimeError, match="mimic resume failed"):
            await run_sensor(
                config_path=str(config_file),
                port=9443,
                no_tls=True,
            )

        mock_subsystems["scout_scheduler"].start.assert_not_awaited()
        mock_subsystems["scan_loop"].start.assert_not_awaited()
        mock_subsystems["uvicorn_server"].serve.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_persisted_alias_withdrawal_failure_aborts_before_api_start(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """Startup quarantine must remain in place when an alias cannot be withdrawn."""
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems[
            "mimic_orchestrator"
        ].prepare_persisted_network.side_effect = RuntimeError(
            "persisted alias withdrawal failed"
        )

        with pytest.raises(RuntimeError, match="persisted alias withdrawal failed"):
            await run_sensor(
                config_path=str(config_file),
                port=9443,
                no_tls=True,
            )

        mock_subsystems["mimic_orchestrator"].resume_active.assert_not_awaited()
        mock_subsystems["scout_scheduler"].start.assert_not_awaited()
        mock_subsystems["scan_loop"].start.assert_not_awaited()
        mock_subsystems["uvicorn_server"].serve.assert_not_awaited()


# ---------------------------------------------------------------------------
# Shutdown tests
# ---------------------------------------------------------------------------


class TestEntryPointShutdown:
    """Graceful shutdown stops components in the correct order."""

    @pytest.mark.asyncio
    async def test_startup_failure_after_network_and_scan_start_unwinds_all(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """A late startup failure cannot leak listeners, aliases, PF, or DB."""
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["mdns"].start.side_effect = RuntimeError("mDNS startup failed")

        with pytest.raises(RuntimeError, match="mDNS startup failed"):
            await run_sensor(
                config_path=str(config_file),
                port=9443,
                no_tls=True,
            )

        mock_subsystems["orchestrator"].start.assert_awaited_once()
        mock_subsystems["mimic_orchestrator"].prepare_persisted_network.assert_awaited_once()
        mock_subsystems["scan_loop"].start.assert_awaited_once()
        mock_subsystems["mdns"].stop.assert_awaited_once()
        mock_subsystems["scan_loop"].stop.assert_awaited_once()
        mock_subsystems["scout_scheduler"].stop.assert_awaited_once()
        mock_subsystems["mimic_orchestrator"].stop_all.assert_awaited_once()
        mock_subsystems["mimic_mdns"].stop.assert_awaited_once()
        mock_subsystems["ip_manager"].remove_all.assert_awaited_once()
        mock_subsystems["port_fwd"].clear_all.assert_awaited_once()
        mock_subsystems["orchestrator"].stop.assert_awaited_once()
        mock_subsystems["db"].close.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_deep_stops_before_shared_network_cleanup(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """Guest listeners stop before aliases and packet-filter rules disappear."""
        from squirrelops_home_sensor.__main__ import run_sensor

        calls: list[str] = []

        def record(name: str, result: Any = None) -> Any:
            calls.append(name)
            return result

        mock_subsystems["deep_orchestrator"].stop_all.side_effect = (
            lambda: record("deep:stop")
        )
        mock_subsystems["mimic_orchestrator"].stop_all.side_effect = (
            lambda: record("mimic:stop")
        )
        mock_subsystems["mimic_mdns"].stop.side_effect = (
            lambda: record("mimic-mdns:stop")
        )
        mock_subsystems["ip_manager"].remove_all.side_effect = (
            lambda: record("aliases:remove", 0)
        )
        mock_subsystems["port_fwd"].clear_all.side_effect = (
            lambda: record("pf:clear", True)
        )
        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        with patch("squirrelops_home_sensor.__main__.sys.platform", "darwin"):
            await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        assert calls.index("deep:stop") < calls.index("mimic:stop")
        assert calls.index("mimic:stop") < calls.index("mimic-mdns:stop")
        assert calls.index("mimic-mdns:stop") < calls.index("aliases:remove")
        assert calls.index("aliases:remove") < calls.index("pf:clear")

    @pytest.mark.asyncio
    async def test_cleanup_failure_does_not_skip_later_critical_cleanup(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """One early stop error is reported only after all later cleanup."""
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["load_config"].return_value["pairing"] = {
            "allow_unsigned_local": True,
        }
        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError
        mock_subsystems["local_pairing"].stop.side_effect = RuntimeError(
            "local pairing stop failed"
        )

        with pytest.raises(
            RuntimeError,
            match="shutdown did not complete cleanly",
        ):
            await run_sensor(
                config_path=str(config_file),
                port=9443,
                no_tls=True,
            )

        mock_subsystems["mdns"].stop.assert_awaited_once()
        mock_subsystems["scan_loop"].stop.assert_awaited_once()
        mock_subsystems["scout_scheduler"].stop.assert_awaited_once()
        mock_subsystems["mimic_orchestrator"].stop_all.assert_awaited_once()
        mock_subsystems["mimic_mdns"].stop.assert_awaited_once()
        mock_subsystems["ip_manager"].remove_all.assert_awaited_once()
        mock_subsystems["port_fwd"].clear_all.assert_awaited_once()
        mock_subsystems["orchestrator"].stop.assert_awaited_once()
        mock_subsystems["db"].close.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_unknown_persisted_alias_state_retains_packet_filter(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """A failed DB reservation load must not make PF cleanup fail open."""
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["ip_manager"].load_from_db.side_effect = RuntimeError(
            "virtual IP load failed"
        )

        with pytest.raises(RuntimeError, match="virtual IP load failed"):
            await run_sensor(
                config_path=str(config_file),
                port=9443,
                no_tls=True,
            )

        mock_subsystems["ip_manager"].remove_all.assert_awaited_once()
        assert mock_subsystems["ip_manager"].active_ips == set()
        mock_subsystems["port_fwd"].clear_all.assert_not_awaited()
        mock_subsystems["scan_loop"].start.assert_not_awaited()
        mock_subsystems["uvicorn_server"].serve.assert_not_awaited()
        mock_subsystems["orchestrator"].stop.assert_awaited_once()
        mock_subsystems["db"].close.assert_awaited_once()

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("remove_error", "active_ips"),
        [
            (RuntimeError("alias removal failed"), set()),
            (None, {"192.168.1.200"}),
        ],
    )
    async def test_alias_cleanup_failure_retains_packet_filter(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
        remove_error: RuntimeError | None,
        active_ips: set[str],
    ) -> None:
        """PF remains loaded unless virtual alias removal is confirmed."""
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError
        mock_subsystems["ip_manager"].active_ips = active_ips
        if remove_error is not None:
            mock_subsystems["ip_manager"].remove_all.side_effect = remove_error

        if remove_error is None:
            await run_sensor(
                config_path=str(config_file),
                port=9443,
                no_tls=True,
            )
        else:
            with pytest.raises(
                RuntimeError,
                match="shutdown did not complete cleanly",
            ):
                await run_sensor(
                    config_path=str(config_file),
                    port=9443,
                    no_tls=True,
                )

        mock_subsystems["port_fwd"].clear_all.assert_not_awaited()
        mock_subsystems["orchestrator"].stop.assert_awaited_once()
        mock_subsystems["db"].close.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_graceful_shutdown_on_cancelled_error(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        """CancelledError (from SIGTERM/SIGINT) triggers ordered shutdown."""
        call_order: list[str] = []

        async def track_scan_stop() -> None:
            call_order.append("scan_loop.stop")

        async def track_orchestrator_stop() -> None:
            call_order.append("orchestrator.stop")

        async def track_db_close() -> None:
            call_order.append("db.close")

        mock_subsystems["scan_loop"].stop = AsyncMock(side_effect=track_scan_stop)
        mock_subsystems["orchestrator"].stop = AsyncMock(side_effect=track_orchestrator_stop)
        mock_subsystems["db"].close = AsyncMock(side_effect=track_db_close)

        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        # Verify all shutdown steps were called
        assert "scan_loop.stop" in call_order
        assert "orchestrator.stop" in call_order
        assert "db.close" in call_order

        # Verify order: scan loop and orchestrator stop before DB close
        assert call_order.index("scan_loop.stop") < call_order.index("db.close")
        assert call_order.index("orchestrator.stop") < call_order.index("db.close")

    @pytest.mark.asyncio
    async def test_shutdown_stops_scan_loop(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["scan_loop"].stop.assert_called_once()

    @pytest.mark.asyncio
    async def test_shutdown_stops_alert_retention_before_closing_database(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        call_order: list[str] = []

        async def stop_retention() -> None:
            call_order.append("retention.stop")

        async def close_db() -> None:
            call_order.append("db.close")

        mock_subsystems["retention_scheduler"].stop.side_effect = stop_retention
        mock_subsystems["db"].close.side_effect = close_db
        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        assert call_order == ["retention.stop", "db.close"]

    @pytest.mark.asyncio
    async def test_shutdown_stops_orchestrator(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["orchestrator"].stop.assert_called_once()

    @pytest.mark.asyncio
    async def test_shutdown_closes_database(
        self,
        config_file: Path,
        mock_subsystems: dict[str, Any],
        patched: None,
    ) -> None:
        from squirrelops_home_sensor.__main__ import run_sensor

        mock_subsystems["uvicorn_server"].serve.side_effect = asyncio.CancelledError

        await run_sensor(config_path=str(config_file), port=9443, no_tls=True)

        mock_subsystems["db"].close.assert_called_once()


# ---------------------------------------------------------------------------
# CLI parsing tests
# ---------------------------------------------------------------------------


def test_main_paces_and_exits_with_the_schema_failure_status() -> None:
    from squirrelops_home_sensor import __main__ as entry

    async def failing(**_: Any) -> None:
        raise entry.SchemaMigrationFailedError("schema migration V14 (x) failed: y")

    with (
        patch.object(entry, "configure_logging"),
        patch.object(entry, "raise_open_file_limit"),
        patch.object(entry, "parse_args", return_value=entry.parse_args([])),
        patch.object(entry, "run_sensor", failing),
        patch.object(entry.time, "sleep") as sleep,
        pytest.raises(SystemExit) as exited,
    ):
        entry.main()

    sleep.assert_called_once_with(entry.SCHEMA_FAILURE_RETRY_SECONDS)
    assert exited.value.code == entry.EXIT_SCHEMA_MIGRATION_FAILED == 65


class TestCLIParsing:
    """The CLI argument parser handles all expected flags."""

    def test_default_args(self) -> None:
        from squirrelops_home_sensor.__main__ import parse_args

        args = parse_args([])
        assert args.config is None
        assert args.port is None
        assert args.no_tls is False

    def test_config_flag(self) -> None:
        from squirrelops_home_sensor.__main__ import parse_args

        args = parse_args(["--config", "/path/to/config.yaml"])
        assert args.config == "/path/to/config.yaml"

    def test_port_flag(self) -> None:
        from squirrelops_home_sensor.__main__ import parse_args

        args = parse_args(["--port", "9999"])
        assert args.port == 9999

    def test_no_tls_flag(self) -> None:
        from squirrelops_home_sensor.__main__ import parse_args

        args = parse_args(["--no-tls"])
        assert args.no_tls is True

    def test_all_flags_combined(self) -> None:
        from squirrelops_home_sensor.__main__ import parse_args

        args = parse_args(["--config", "my.yaml", "--port", "7777", "--no-tls"])
        assert args.config == "my.yaml"
        assert args.port == 7777
        assert args.no_tls is True


class TestLeftoverAliasWithdrawal:
    """A run that exits before reconciling its saved virtual IPs withdraws
    the aliases a crashed earlier run left (fifth release review)."""

    @pytest.mark.asyncio
    async def test_withdraws_every_live_saved_alias_and_changes_no_rows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from squirrelops_home_sensor import __main__ as main_module
        from squirrelops_home_sensor.db.coordinator import transaction
        from squirrelops_home_sensor.privileged import helper

        db = await main_module.open_db(tmp_path / "squirrelops.db")
        try:
            await main_module.run_migrations(db)
            async with transaction(db):
                await db.execute(
                    """INSERT INTO virtual_ips (ip_address, interface, created_at, released_at)
                       VALUES ('192.0.2.200', 'en0', 'x', NULL),
                              ('10.0.0.200', 'en7', 'x', NULL),
                              ('192.0.2.201', 'en0', 'x', '2026-12-05T00:00:00Z')"""
                )
            removed: list[tuple[str, str]] = []

            class Ops:
                async def remove_ip_alias(self, ip: str, interface: str = "en0") -> bool:
                    removed.append((ip, interface))
                    return ip != "10.0.0.200"

            monkeypatch.setattr(helper, "create_privileged_ops", lambda: Ops())

            assert await main_module.withdraw_leftover_aliases(db, {}) == 0
            assert removed == []

            config = {"_lan_context": {"interface": "en0"}}
            assert await main_module.withdraw_leftover_aliases(db, config) == 1
            assert sorted(removed) == [("10.0.0.200", "en7"), ("192.0.2.200", "en0")]
            cursor = await db.execute(
                "SELECT COUNT(*) FROM virtual_ips WHERE released_at IS NULL"
            )
            assert (await cursor.fetchone())[0] == 2
        finally:
            await db.close()
