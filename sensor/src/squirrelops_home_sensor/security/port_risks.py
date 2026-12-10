"""Port risk knowledge base for security insight generation.

Each rule maps a port number to a risk assessment that varies by device type.
Device types where the port is expected (e.g. SSH on a computer) are excluded
from alerts.

The same knowledge base says what class of service a port is when an approved
device starts offering it (known-device drift). A port's drift class comes
from its rule when it has one, otherwise from ``DRIFT_ONLY_PORTS``, so the
risk alerts and the drift alerts agree on what a port is.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field

from squirrelops_home_sensor.alerts.types import Severity


class DriftClass(enum.Enum):
    """What kind of service a newly opened port offers."""

    REMOTE_ACCESS = "remote_access"
    FILE_OR_DATABASE = "file_or_database"
    WEB_ADMIN = "web_admin"
    OTHER = "other"


DRIFT_CLASS_SEVERITY: dict[DriftClass, Severity] = {
    DriftClass.REMOTE_ACCESS: Severity.HIGH,
    DriftClass.FILE_OR_DATABASE: Severity.HIGH,
    DriftClass.WEB_ADMIN: Severity.MEDIUM,
    DriftClass.OTHER: Severity.MEDIUM,
}


@dataclass(frozen=True)
class PortRisk:
    """A single port risk rule."""

    port: int
    service_name: str
    risk_description: str
    remediation: str
    severity: Severity
    # Device types where this port is expected (no alert generated)
    expected_on: frozenset[str] = field(default_factory=frozenset)
    # What the port is when it newly appears on an approved device
    drift_class: DriftClass = DriftClass.OTHER


@dataclass(frozen=True)
class DriftPort:
    """A port as known-device drift names and grades it."""

    port: int
    service_name: str
    drift_class: DriftClass

    @property
    def severity(self) -> Severity:
        return DRIFT_CLASS_SEVERITY[self.drift_class]


# -- Always-risky ports (alert on ANY device) --------------------------------

ALWAYS_RISKY: list[PortRisk] = [
    PortRisk(
        port=23,
        service_name="Telnet",
        risk_description=(
            "Telnet transmits all data including passwords in plaintext. "
            "Any device running Telnet is vulnerable to credential interception."
        ),
        remediation=(
            "Disable Telnet and use SSH instead. Check your device's admin panel "
            "for a 'Remote Access' or 'Management' setting."
        ),
        severity=Severity.HIGH,
        drift_class=DriftClass.REMOTE_ACCESS,
    ),
    PortRisk(
        port=21,
        service_name="FTP",
        risk_description=(
            "FTP transmits files and credentials in plaintext. "
            "It can be intercepted by anyone on your network."
        ),
        remediation=(
            "Disable FTP and use SFTP or SCP instead. If the device requires "
            "FTP for firmware updates, disable it after updating."
        ),
        severity=Severity.MEDIUM,
        drift_class=DriftClass.FILE_OR_DATABASE,
    ),
]


# -- Context-dependent risky ports --------------------------------------------

CONTEXT_RISKY: list[PortRisk] = [
    PortRisk(
        port=22,
        service_name="SSH",
        risk_description=(
            "SSH access is open. While encrypted, SSH on IoT devices "
            "often uses default credentials that are easy to guess."
        ),
        remediation=(
            "If you don't need remote terminal access, disable SSH in the "
            "device settings. If you do need it, change the default password."
        ),
        severity=Severity.MEDIUM,
        expected_on=frozenset({
            "computer", "network_equipment", "nas", "sbc",
        }),
        drift_class=DriftClass.REMOTE_ACCESS,
    ),
    PortRisk(
        port=445,
        service_name="SMB file sharing",
        risk_description=(
            "Windows file sharing (SMB) is open. SMB has a long history "
            "of critical vulnerabilities including WannaCry and EternalBlue."
        ),
        remediation=(
            "Disable file sharing on this device unless you specifically use it. "
            "Ensure the device firmware is up to date."
        ),
        severity=Severity.HIGH,
        expected_on=frozenset({"computer", "nas"}),
        drift_class=DriftClass.FILE_OR_DATABASE,
    ),
    PortRisk(
        port=3389,
        service_name="Remote Desktop (RDP)",
        risk_description=(
            "Remote Desktop is open. RDP is a frequent target for brute-force "
            "attacks and has had critical vulnerabilities."
        ),
        remediation=(
            "Disable Remote Desktop if you don't use it. If you need it, ensure "
            "strong passwords and Network Level Authentication are enabled."
        ),
        severity=Severity.HIGH,
        expected_on=frozenset({"computer"}),
        drift_class=DriftClass.REMOTE_ACCESS,
    ),
    PortRisk(
        port=5900,
        service_name="VNC",
        risk_description=(
            "VNC remote desktop is open. Many VNC implementations use weak "
            "or no authentication."
        ),
        remediation=(
            "Disable VNC if you don't need remote desktop access. If you do, "
            "set a strong password and consider using SSH tunneling."
        ),
        severity=Severity.MEDIUM,
        expected_on=frozenset({"computer"}),
        drift_class=DriftClass.REMOTE_ACCESS,
    ),
    PortRisk(
        port=3306,
        service_name="MySQL",
        risk_description=(
            "A MySQL database port is exposed on the network. Databases should "
            "not be directly accessible from other devices."
        ),
        remediation=(
            "Configure MySQL to listen only on localhost (127.0.0.1). "
            "Check the bind-address setting in the MySQL configuration."
        ),
        severity=Severity.HIGH,
        expected_on=frozenset({"computer", "nas"}),
        drift_class=DriftClass.FILE_OR_DATABASE,
    ),
    PortRisk(
        port=5432,
        service_name="PostgreSQL",
        risk_description=(
            "A PostgreSQL database port is exposed on the network. Databases should "
            "not be directly accessible from other devices."
        ),
        remediation=(
            "Configure PostgreSQL to listen only on localhost. "
            "Check pg_hba.conf and the listen_addresses setting."
        ),
        severity=Severity.HIGH,
        expected_on=frozenset({"computer", "nas"}),
        drift_class=DriftClass.FILE_OR_DATABASE,
    ),
    PortRisk(
        port=554,
        service_name="RTSP video streaming",
        risk_description=(
            "RTSP video streaming is open. This could allow unauthorized "
            "viewing of camera feeds if authentication is weak or missing."
        ),
        remediation=(
            "Ensure your camera requires authentication for RTSP streams. "
            "Change the default password if you haven't already."
        ),
        severity=Severity.MEDIUM,
        expected_on=frozenset({"camera"}),
        drift_class=DriftClass.OTHER,
    ),
]


# -- Unencrypted admin interface detection ------------------------------------

UNENCRYPTED_ADMIN_PORTS: frozenset[int] = frozenset({80, 8080, 8000, 8888, 9090})
ENCRYPTED_ADMIN_PORTS: frozenset[int] = frozenset({443, 8443})
ADMIN_EXPECTED_DEVICES: frozenset[str] = frozenset({
    "computer", "network_equipment", "nas", "sbc", "streaming",
})


# -- Ports that only matter when they newly appear ---------------------------

DRIFT_ONLY_PORTS: tuple[DriftPort, ...] = (
    DriftPort(2323, "Telnet (alternate port)", DriftClass.REMOTE_ACCESS),
    DriftPort(5555, "Android Debug Bridge", DriftClass.REMOTE_ACCESS),
    DriftPort(548, "AFP file sharing", DriftClass.FILE_OR_DATABASE),
    DriftPort(80, "HTTP", DriftClass.WEB_ADMIN),
    DriftPort(443, "HTTPS", DriftClass.WEB_ADMIN),
    DriftPort(8080, "HTTP (alternate)", DriftClass.WEB_ADMIN),
    DriftPort(8443, "HTTPS (alternate)", DriftClass.WEB_ADMIN),
    DriftPort(8123, "Home Assistant", DriftClass.WEB_ADMIN),
)

_RULES_BY_PORT: dict[int, PortRisk] = {
    rule.port: rule for rule in (*ALWAYS_RISKY, *CONTEXT_RISKY)
}
_DRIFT_ONLY_BY_PORT: dict[int, DriftPort] = {entry.port: entry for entry in DRIFT_ONLY_PORTS}


def drift_port(port: int) -> DriftPort:
    """Name and grade ``port`` for a drift alert.

    A port with a risk rule keeps the rule's service name, so one port reads
    the same in a Port Risk alert and a drift alert.
    """
    rule = _RULES_BY_PORT.get(port)
    if rule is not None:
        return DriftPort(port, rule.service_name, rule.drift_class)
    entry = _DRIFT_ONLY_BY_PORT.get(port)
    if entry is not None:
        return entry
    return DriftPort(port, f"port {port}", DriftClass.OTHER)


# Ports that carry a camera's live video stream. Forwarding one to the
# internet publishes the camera, so the exposure audit grades it High even
# though RTSP's drift class is OTHER (on the LAN it is expected on cameras).
CAMERA_STREAM_PORTS: frozenset[int] = frozenset({554, 8554})


def is_high_risk_exposure(port: int) -> bool:
    """Whether forwarding ``port`` (TCP) from the internet is High.

    Remote shell, remote desktop, file, and database services, as the drift
    classes name them, plus camera streams. The exposure audit and drift use
    the same classes so the two features agree on what "risky" means.
    """
    return (
        drift_port(port).drift_class in (DriftClass.REMOTE_ACCESS, DriftClass.FILE_OR_DATABASE)
        or port in CAMERA_STREAM_PORTS
    )


def risk_rule_ports() -> frozenset[int]:
    """Every port a risk rule can fire on, admin interface checks included."""
    return frozenset(
        {rule.port for rule in (*ALWAYS_RISKY, *CONTEXT_RISKY)}
        | UNENCRYPTED_ADMIN_PORTS
        | ENCRYPTED_ADMIN_PORTS
    )


def drift_ports() -> frozenset[int]:
    """Every port that has a named drift class rather than OTHER."""
    return frozenset(
        {
            rule.port
            for rule in (*ALWAYS_RISKY, *CONTEXT_RISKY)
            if rule.drift_class is not DriftClass.OTHER
        }
        | set(_DRIFT_ONLY_BY_PORT)
    )


def issue_key_for_port_risk(finding: PortRisk) -> str:
    """Generate a canonical issue key for grouping alerts by issue type.

    All unencrypted admin port findings (80, 8080, etc.) are grouped under one
    key.  Other port risks get a per-service key.

    Examples::

        port_risk:ssh:22
        port_risk:smb_file_sharing:445
        port_risk:unencrypted_admin
    """
    service_slug = (
        finding.service_name.lower()
        .replace(" ", "_")
        .replace("(", "")
        .replace(")", "")
    )
    # All unencrypted admin ports group into a single alert
    if "unencrypted" in service_slug:
        return "port_risk:unencrypted_admin"
    return f"port_risk:{service_slug}:{finding.port}"


def evaluate_device_ports(
    open_ports: frozenset[int],
    device_type: str,
) -> list[PortRisk]:
    """Evaluate a device's open ports against the risk knowledge base.

    Returns a list of PortRisk objects for ports that are risky given the
    device's type. Returns an empty list if no risks are found.
    """
    findings: list[PortRisk] = []

    for rule in ALWAYS_RISKY:
        if rule.port in open_ports:
            findings.append(rule)

    for rule in CONTEXT_RISKY:
        if rule.port in open_ports and device_type not in rule.expected_on:
            findings.append(rule)

    # Check for unencrypted admin interfaces on IoT devices
    if device_type not in ADMIN_EXPECTED_DEVICES:
        http_ports = open_ports & UNENCRYPTED_ADMIN_PORTS
        https_ports = open_ports & ENCRYPTED_ADMIN_PORTS
        if http_ports and not https_ports:
            for port in sorted(http_ports):
                findings.append(PortRisk(
                    port=port,
                    service_name=f"Unencrypted admin (port {port})",
                    risk_description=(
                        f"An unencrypted web interface is running on port {port} "
                        f"with no HTTPS alternative. Credentials and data sent to "
                        f"this interface can be intercepted on your network."
                    ),
                    remediation=(
                        "Check if the device supports HTTPS and enable it. If not, "
                        "avoid entering sensitive information through this interface."
                    ),
                    severity=Severity.MEDIUM,
                ))

    return findings
