"""Scan coverage and drift classes for the port risk knowledge base.

The scan loop is the only writer of ``device_open_ports``, so a risk rule or a
drift class for a port the scan never probes can never fire. Issue #120 was
four such rules (Telnet, FTP, MySQL, PostgreSQL). These tests keep the scan
list a superset of every port a rule or a drift class names.
"""

from __future__ import annotations

from squirrelops_home_sensor.alerts.types import Severity
from squirrelops_home_sensor.scanner.loop import DEFAULT_SCAN_PORTS, DISCOVERY_PORTS
from squirrelops_home_sensor.security.port_risks import (
    ALWAYS_RISKY,
    CONTEXT_RISKY,
    DRIFT_ONLY_PORTS,
    ENCRYPTED_ADMIN_PORTS,
    UNENCRYPTED_ADMIN_PORTS,
    DriftClass,
    drift_port,
    drift_ports,
    risk_rule_ports,
)


class TestScanCoverage:
    def test_every_risk_rule_port_is_scanned(self) -> None:
        missing = risk_rule_ports() - set(DEFAULT_SCAN_PORTS)
        assert not missing, f"risk rules name ports the scan never probes: {sorted(missing)}"

    def test_issue_120_ports_are_scanned(self) -> None:
        for port in (21, 23, 3306, 5432):
            assert port in DEFAULT_SCAN_PORTS

    def test_every_drift_port_is_scanned(self) -> None:
        missing = drift_ports() - set(DEFAULT_SCAN_PORTS)
        assert not missing, f"drift classes name ports the scan never probes: {sorted(missing)}"

    def test_discovery_ports_are_kept(self) -> None:
        assert set(DISCOVERY_PORTS) <= set(DEFAULT_SCAN_PORTS)

    def test_scan_list_is_sorted_and_unique(self) -> None:
        assert list(DEFAULT_SCAN_PORTS) == sorted(set(DEFAULT_SCAN_PORTS))

    def test_scan_list_stays_within_the_existing_bounds(self) -> None:
        # 100 concurrent connections and 2 s per port: the list may grow by a
        # handful of ports, not by an order of magnitude.
        assert len(DEFAULT_SCAN_PORTS) <= 40

    def test_rule_ports_include_admin_ports(self) -> None:
        assert risk_rule_ports() >= UNENCRYPTED_ADMIN_PORTS
        assert risk_rule_ports() >= ENCRYPTED_ADMIN_PORTS


class TestDriftClasses:
    def test_every_rule_carries_a_drift_class(self) -> None:
        for rule in (*ALWAYS_RISKY, *CONTEXT_RISKY):
            assert isinstance(rule.drift_class, DriftClass)

    def test_drift_only_ports_do_not_repeat_rule_ports(self) -> None:
        rule_ports = {rule.port for rule in (*ALWAYS_RISKY, *CONTEXT_RISKY)}
        assert not rule_ports & {entry.port for entry in DRIFT_ONLY_PORTS}

    def test_remote_shell_and_desktop_ports_are_high(self) -> None:
        for port in (22, 23, 2323, 3389, 5900, 5555):
            entry = drift_port(port)
            assert entry.drift_class is DriftClass.REMOTE_ACCESS, port
            assert entry.severity == Severity.HIGH, port

    def test_file_and_database_ports_are_high(self) -> None:
        for port in (21, 445, 548, 3306, 5432):
            entry = drift_port(port)
            assert entry.drift_class is DriftClass.FILE_OR_DATABASE, port
            assert entry.severity == Severity.HIGH, port

    def test_web_admin_ports_are_medium(self) -> None:
        for port in (80, 443, 8080, 8443, 8123):
            entry = drift_port(port)
            assert entry.drift_class is DriftClass.WEB_ADMIN, port
            assert entry.severity == Severity.MEDIUM, port

    def test_other_scanned_port_is_medium_and_named_by_number(self) -> None:
        entry = drift_port(49152)
        assert entry.drift_class is DriftClass.OTHER
        assert entry.severity == Severity.MEDIUM
        assert entry.service_name == "port 49152"

    def test_rule_service_names_are_reused(self) -> None:
        assert drift_port(22).service_name == "SSH"
        assert drift_port(23).service_name == "Telnet"
