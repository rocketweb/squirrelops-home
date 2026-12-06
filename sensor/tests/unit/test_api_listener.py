"""Unit tests for the management API's listen addresses and exit behavior."""

from __future__ import annotations

import asyncio
import errno
import logging
import socket
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from pydantic import ValidationError

import squirrelops_home_sensor.__main__ as entry
from squirrelops_home_sensor.api import listener
from squirrelops_home_sensor.api.listener import (
    EXIT_API_LISTENER_UNAVAILABLE,
    EXIT_LAN_ADDRESS_CHANGED,
    ApiListenerUnavailableError,
    LanAddressChangedError,
    LanAddressWatcher,
    ListenPlan,
    bind_listen_sockets,
    clear_listener_failures,
    failure_hold_seconds,
    plan_listen_addresses,
    record_listener_failure,
)
from squirrelops_home_sensor.config import SensorConfig

LAN = {
    "interface": "en0",
    "sensor_ip": "192.0.2.10",
    "subnet": "192.0.2.0/24",
    "gateway_ip": "192.0.2.1",
}


# ---------------------------------------------------------------------------
# Choosing addresses
# ---------------------------------------------------------------------------


class TestPlan:
    def test_verified_lan_and_ipv4_loopback_never_the_wildcard(self) -> None:
        plan = plan_listen_addresses({"_lan_context": LAN}, no_tls=False, environ={})
        assert plan.addresses == ("192.0.2.10", "127.0.0.1")
        assert plan.lan_address == "192.0.2.10"
        assert plan.source == "verified-lan"
        assert plan.follows_verified_lan
        assert not plan.wildcard

    def test_development_without_tls_is_loopback_only_even_with_addresses(self) -> None:
        config = {"_lan_context": LAN, "sensor": {"bind_addresses": ["0.0.0.0"]}}
        plan = plan_listen_addresses(config, no_tls=True, environ={})
        assert plan.addresses == ("127.0.0.1",)
        assert plan.lan_address is None

    def test_operator_addresses_replace_the_automatic_choice(self) -> None:
        config = {
            "_lan_context": LAN,
            "sensor": {"bind_addresses": ["198.51.100.7", "127.0.0.1", "198.51.100.7"]},
        }
        plan = plan_listen_addresses(config, no_tls=False, environ={})
        assert plan.addresses == ("198.51.100.7", "127.0.0.1")
        assert plan.lan_address == "198.51.100.7"
        assert plan.source == "operator"
        assert not plan.follows_verified_lan

    def test_operator_wildcard_is_allowed_with_a_warning_and_no_exact_advert(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        config = {"sensor": {"bind_addresses": ["0.0.0.0"]}}
        with caplog.at_level(logging.WARNING):
            plan = plan_listen_addresses(config, no_tls=False, environ={})
        assert plan.addresses == ("0.0.0.0",)
        assert plan.wildcard
        assert plan.lan_address is None
        assert "every interface" in caplog.text

    def test_constrained_linux_binds_its_bridge_address_and_loopback(self) -> None:
        environ = {
            "SQUIRRELOPS_NETWORK_HELPER_SOCKET": "/run/squirrelops/network-helper.sock",
            "SQUIRRELOPS_SENSOR_BRIDGE_IP": "172.30.0.2",
        }
        plan = plan_listen_addresses({}, no_tls=False, environ=environ)
        assert plan.addresses == ("172.30.0.2", "127.0.0.1")
        assert plan.source == "linux-bridge"

    def test_constrained_linux_defaults_to_the_compose_bridge_address(self) -> None:
        environ = {"SQUIRRELOPS_NETWORK_HELPER_SOCKET": "/run/x.sock"}
        plan = plan_listen_addresses({}, no_tls=False, environ=environ)
        assert plan.addresses == ("172.30.0.2", "127.0.0.1")

    def test_no_verified_lan_is_loopback_only_and_says_how_to_change_it(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.WARNING):
            plan = plan_listen_addresses({}, no_tls=False, environ={})
        assert plan.addresses == ("127.0.0.1",)
        assert plan.lan_address is None
        assert "sensor.bind_addresses" in caplog.text


class TestBindAddressesSetting:
    def test_defaults_to_automatic(self) -> None:
        assert SensorConfig().bind_addresses == []

    def test_environment_value_is_comma_separated(self) -> None:
        config = SensorConfig(bind_addresses=" 198.51.100.7 , ::1,198.51.100.7")  # type: ignore[arg-type]
        assert config.bind_addresses == ["198.51.100.7", "::1"]

    @pytest.mark.parametrize("value", [["sensor.local"], ["198.51.100.7:8443"], ["*"]])
    def test_only_address_literals(self, value: list[str]) -> None:
        with pytest.raises(ValidationError, match="bind_addresses"):
            SensorConfig(bind_addresses=value)

    def test_environment_override_reaches_settings(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from squirrelops_home_sensor.config import load_settings

        monkeypatch.setenv("SQUIRRELOPS_SENSOR__DATA_DIR", str(tmp_path))
        monkeypatch.setenv("SQUIRRELOPS_SENSOR__BIND_ADDRESSES", "198.51.100.7,127.0.0.1")
        settings = load_settings(config_path=tmp_path / "absent.yaml")
        assert settings.sensor.bind_addresses == ["198.51.100.7", "127.0.0.1"]

    def test_paired_clients_cannot_change_or_persist_it(self) -> None:
        from squirrelops_home_sensor.api import routes_config

        assert "bind_addresses" in routes_config.IMMUTABLE_SENSOR_KEYS
        assert "bind_addresses" not in routes_config.MUTABLE_SENSOR_KEYS


# ---------------------------------------------------------------------------
# Binding and its errors
# ---------------------------------------------------------------------------


def _free_loopback_port() -> int:
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


class TestBind:
    def test_binds_each_address_without_listening(self) -> None:
        port = _free_loopback_port()
        sockets = bind_listen_sockets(("127.0.0.1",), port)
        try:
            assert [s.getsockname() for s in sockets] == [("127.0.0.1", port)]
            # Bound but not listening: nothing is accepted until the API is
            # ready (Linux refuses; macOS drops the SYN, so the client retries).
            with pytest.raises(OSError):
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
        finally:
            listener.close_sockets(sockets)

    def test_taken_address_names_port_address_and_how_to_find_the_holder(self) -> None:
        holder = socket.socket()
        holder.bind(("127.0.0.1", 0))
        holder.listen()
        port = holder.getsockname()[1]
        try:
            with pytest.raises(ApiListenerUnavailableError) as raised:
                bind_listen_sockets(("127.0.0.1",), port)
        finally:
            holder.close()
        error = raised.value
        assert error.exit_code == EXIT_API_LISTENER_UNAVAILABLE == 78
        assert (error.address, error.port, error.errno) == ("127.0.0.1", port, errno.EADDRINUSE)
        assert f"API port {port} is already in use on 127.0.0.1:{port}" in str(error)
        assert f"sudo lsof -nP -iTCP:{port} -sTCP:LISTEN" in str(error)
        assert "a second copy of the sensor" in str(error)

    def test_failure_releases_addresses_already_bound(self) -> None:
        # 192.0.2.1 (TEST-NET-1) is assigned to no test host.
        port = _free_loopback_port()
        with pytest.raises(ApiListenerUnavailableError) as raised:
            bind_listen_sockets(("127.0.0.1", "192.0.2.1"), port)
        assert raised.value.errno == errno.EADDRNOTAVAIL
        assert "not assigned to this host" in str(raised.value)
        released = socket.socket()
        try:
            released.bind(("127.0.0.1", port))
        finally:
            released.close()

    def test_ipv6_endpoints_are_bracketed(self) -> None:
        error = ApiListenerUnavailableError("::1", 8443, OSError(errno.EADDRINUSE, "in use"))
        assert "[::1]:8443" in str(error)

    def test_listen_failure_names_the_address(self) -> None:
        sock = MagicMock()
        sock.getsockname.return_value = ("127.0.0.1", 8443)
        sock.listen.side_effect = OSError(errno.EADDRINUSE, "in use")
        with pytest.raises(ApiListenerUnavailableError, match=r"127\.0\.0\.1:8443"):
            listener.listen_on([sock], 8443)


class TestBackOff:
    def test_hold_doubles_to_a_ceiling(self) -> None:
        assert [failure_hold_seconds(n) for n in range(1, 8)] == [30, 60, 120, 240, 300, 300, 300]

    def test_streak_survives_restarts_and_clears_after_a_good_bind(self, tmp_path: Path) -> None:
        assert record_listener_failure(tmp_path) == 30
        assert record_listener_failure(tmp_path) == 60
        assert (tmp_path / "api-listener-failures").stat().st_mode & 0o077 == 0
        clear_listener_failures(tmp_path)
        assert record_listener_failure(tmp_path) == 30

    def test_unwritable_data_directory_still_holds(self, tmp_path: Path) -> None:
        assert record_listener_failure(tmp_path / "missing" / "dir") == 30


# ---------------------------------------------------------------------------
# Exiting: one line, the hold, the documented code
# ---------------------------------------------------------------------------


class TestExit:
    def test_bind_failure_is_one_critical_line_a_hold_and_exit_78(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        error = ApiListenerUnavailableError(
            "127.0.0.1", 8443, OSError(errno.EADDRINUSE, "Address already in use")
        )
        error.retry_after = 60

        async def failing_run(**_: object) -> None:
            raise error

        with (
            patch.object(entry, "configure_logging"),
            patch.object(entry, "raise_open_file_limit"),
            patch.object(entry, "parse_args", return_value=entry.parse_args([])),
            patch.object(entry, "run_sensor", failing_run),
            patch.object(entry.time, "sleep") as hold,
            caplog.at_level(logging.DEBUG, logger="squirrelops_home_sensor"),
            pytest.raises(SystemExit) as exited,
        ):
            entry.main()

        assert exited.value.code == 78
        hold.assert_called_once_with(60)
        critical = [r for r in caplog.records if r.levelno >= logging.ERROR]
        assert len(critical) == 1
        assert critical[0].levelno == logging.CRITICAL
        assert "API port 8443 is already in use on 127.0.0.1:8443" in critical[0].getMessage()
        assert "Exiting with code 78 in 60s" in critical[0].getMessage()

    def test_lan_change_exits_75_without_holding(self, caplog: pytest.LogCaptureFixture) -> None:
        async def moved(**_: object) -> None:
            raise LanAddressChangedError("192.0.2.10", "192.0.2.20")

        with (
            patch.object(entry, "configure_logging"),
            patch.object(entry, "raise_open_file_limit"),
            patch.object(entry, "parse_args", return_value=entry.parse_args([])),
            patch.object(entry, "run_sensor", moved),
            patch.object(entry.time, "sleep") as hold,
            caplog.at_level(logging.DEBUG, logger="squirrelops_home_sensor"),
            pytest.raises(SystemExit) as exited,
        ):
            entry.main()

        assert exited.value.code == EXIT_LAN_ADDRESS_CHANGED == 75
        hold.assert_not_called()
        assert not [r for r in caplog.records if r.levelno >= logging.ERROR]
        assert "from 192.0.2.10 to 192.0.2.20" in caplog.text


# ---------------------------------------------------------------------------
# Following the verified LAN
# ---------------------------------------------------------------------------


async def _run_watch(watcher: LanAddressWatcher, ticks: int) -> None:
    """Run the watcher for ``ticks`` intervals with sleep made instant."""
    real_sleep = asyncio.sleep
    calls = 0

    async def tick(_: float) -> None:
        nonlocal calls
        calls += 1
        if calls > ticks:
            raise asyncio.CancelledError
        await real_sleep(0)

    with patch.object(listener.asyncio, "sleep", tick):
        try:
            await watcher.run()
        except asyncio.CancelledError:
            pass


class TestLanAddressWatcher:
    @pytest.mark.asyncio
    async def test_address_still_assigned_asks_the_helper_nothing(self) -> None:
        verify = AsyncMock()
        changed = MagicMock()
        watcher = LanAddressWatcher(
            "192.0.2.10", verify=verify, on_change=changed, is_local=lambda _: True
        )
        await _run_watch(watcher, ticks=5)
        verify.assert_not_awaited()
        changed.assert_not_called()

    @pytest.mark.asyncio
    async def test_new_verified_address_twice_in_a_row_restarts(self) -> None:
        verify = AsyncMock(return_value={**LAN, "sensor_ip": "192.0.2.20"})
        changed = MagicMock()
        watcher = LanAddressWatcher(
            "192.0.2.10", verify=verify, on_change=changed, is_local=lambda _: False
        )
        await _run_watch(watcher, ticks=5)
        changed.assert_called_once_with("192.0.2.20")
        assert verify.await_count == 2

    @pytest.mark.asyncio
    async def test_unverifiable_or_unchanged_lan_waits(self) -> None:
        answers = [RuntimeError("no LAN"), {**LAN}, RuntimeError("no LAN"), {**LAN}]
        verify = AsyncMock(side_effect=answers)
        changed = MagicMock()
        watcher = LanAddressWatcher(
            "192.0.2.10", verify=verify, on_change=changed, is_local=lambda _: False
        )
        await _run_watch(watcher, ticks=4)
        changed.assert_not_called()

    @pytest.mark.asyncio
    async def test_flapping_candidate_is_not_confirmed(self) -> None:
        answers = [
            {**LAN, "sensor_ip": "192.0.2.20"},
            {**LAN, "sensor_ip": "192.0.2.30"},
            {**LAN, "sensor_ip": "192.0.2.20"},
        ]
        changed = MagicMock()
        watcher = LanAddressWatcher(
            "192.0.2.10",
            verify=AsyncMock(side_effect=answers),
            on_change=changed,
            is_local=lambda _: False,
        )
        await _run_watch(watcher, ticks=3)
        changed.assert_not_called()

    def test_local_address_check_reads_the_interfaces(self) -> None:
        assert listener.address_is_local("127.0.0.1")
        assert not listener.address_is_local("192.0.2.1")

    @pytest.mark.asyncio
    async def test_entry_point_watch_stops_the_server_and_records_exit_75(
        self, tmp_path: Path
    ) -> None:
        runtime = entry._RuntimeResources({"sensor": {"data_dir": str(tmp_path)}})
        server = MagicMock()
        server.should_exit = False
        helper = MagicMock()
        helper.lan_context = AsyncMock(return_value={**LAN, "sensor_ip": "192.0.2.20"})

        def fast_watcher(bound: str, **kwargs: object) -> LanAddressWatcher:
            kwargs.update(interval=0, is_local=lambda _: False)
            return LanAddressWatcher(bound, **kwargs)  # type: ignore[arg-type]

        with (
            patch(
                "squirrelops_home_sensor.privileged.helper.create_privileged_ops",
                return_value=helper,
            ),
            patch.object(entry, "LanAddressWatcher", fast_watcher),
        ):
            await asyncio.wait_for(
                entry._watch_verified_lan("192.0.2.10", runtime, server), timeout=5
            )

        assert server.should_exit is True
        assert isinstance(runtime.exit_reason, LanAddressChangedError)
        assert (runtime.exit_reason.old, runtime.exit_reason.new) == ("192.0.2.10", "192.0.2.20")


# ---------------------------------------------------------------------------
# mDNS advertises the address actually bound
# ---------------------------------------------------------------------------


class TestAdvertisedAddress:
    def test_exact_bound_lan_address_even_outside_rfc1918(self) -> None:
        plan = ListenPlan(("192.0.2.10", "127.0.0.1"), "verified-lan", "192.0.2.10")
        with (
            patch.object(entry, "_detect_sensor_ip", side_effect=AssertionError("VPN lookup")),
            patch("squirrelops_home_sensor.mdns.ServiceAdvertiser") as advertiser,
        ):
            entry.create_mdns_advertiser({"sensor": {"name": "Sensor"}}, 8443, plan)
        advertiser.assert_called_once_with(name="Sensor", port=8443, address="192.0.2.10")

    @pytest.mark.asyncio
    async def test_loopback_only_api_is_not_advertised(self) -> None:
        from squirrelops_home_sensor.mdns import NoAdvertisement

        plan = ListenPlan(("127.0.0.1",), "loopback-only", None)
        with patch("squirrelops_home_sensor.mdns.AsyncZeroconf") as zeroconf:
            advert = entry.create_mdns_advertiser({}, 8443, plan)
            assert isinstance(advert, NoAdvertisement)
            await advert.start()
            await advert.stop()
        zeroconf.assert_not_called()

    def test_operator_wildcard_keeps_interface_selection(self) -> None:
        plan = ListenPlan(("0.0.0.0",), "operator", None)
        with (
            patch.object(entry, "_detect_sensor_ip", return_value="192.0.2.10"),
            patch("squirrelops_home_sensor.mdns.ServiceAdvertiser") as advertiser,
        ):
            entry.create_mdns_advertiser({"sensor": {"name": "Sensor"}}, 8443, plan)
        advertiser.assert_called_once_with(name="Sensor", port=8443, preferred_ip="192.0.2.10")

    @pytest.mark.asyncio
    async def test_advertiser_registers_exactly_the_given_address(self) -> None:
        from squirrelops_home_sensor.mdns import ServiceAdvertiser

        zeroconf = AsyncMock()
        with (
            patch("squirrelops_home_sensor.mdns._collect_interface_ips",
                  side_effect=AssertionError("no interface heuristics")),
            patch("squirrelops_home_sensor.mdns.AsyncZeroconf", return_value=zeroconf),
            patch.dict("os.environ", {"SQUIRRELOPS_NETWORK_HELPER_SOCKET": ""}),
        ):
            advert = ServiceAdvertiser(name="Sensor", port=8443, address="192.0.2.10")
            await advert.start()
        info = zeroconf.async_register_service.call_args.args[0]
        assert info.addresses == [socket.inet_aton("192.0.2.10")]
