"""Alert type definitions and severity mapping.

Each alert type has a fixed severity. Severity supports ordering so that
incident grouping can escalate to max(current, new).
"""

from __future__ import annotations

import enum
import functools


@functools.total_ordering
class Severity(enum.Enum):
    """Alert severity levels with ordering support.

    CRITICAL > HIGH > MEDIUM > LOW.
    Uses an internal numeric rank for comparison -- the .value is always the
    lowercase string stored in SQLite.
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def _rank(self) -> int:
        return _SEVERITY_RANK[self]

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self._rank < other._rank

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self._rank == other._rank

    def __hash__(self) -> int:
        return hash(self.value)


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


class AlertType(enum.Enum):
    """All alert types emitted by the sensor."""

    DECOY_CREDENTIAL_TRIP = "decoy.credential_trip"
    DECOY_TRIP = "decoy.trip"
    DECOY_BAIT_FOLLOWED = "decoy.bait_followed"
    DEVICE_NEW = "device.new"
    DEVICE_VERIFICATION_NEEDED = "device.verification_needed"
    DEVICE_MAC_CHANGED = "device.mac_changed"
    DEVICE_SERVICE_OPENED = "device.service_opened"
    SYSTEM_SENSOR_OFFLINE = "system.sensor_offline"
    SYSTEM_LEARNING_COMPLETE = "system.learning_complete"
    SYSTEM_DELIVERY_FAILED = "system.delivery_failed"
    SYSTEM_PHONE_ADDED = "system.phone_added"
    SYSTEM_PHONE_REMOVED = "system.phone_removed"
    SYSTEM_TRIPWIRE_FAILED = "system.tripwire_failed"
    DEVICE_REVIEW_REMINDER = "device.review_reminder"
    BEHAVIORAL_ANOMALY = "behavioral.anomaly"
    SECURITY_ARP_CONFLICT = "security.arp_conflict"
    SECURITY_PORT_RISK = "security.port_risk"
    SECURITY_INTERNET_EXPOSURE = "security.internet_exposure"
    SECURITY_VENDOR_ADVISORY = "security.vendor_advisory"
    SECURITY_ROUTER_IMPERSONATION = "security.router_impersonation"
    SECURITY_ROGUE_DHCP = "security.rogue_dhcp"
    SECURITY_DNS_CHANGED = "security.dns_changed"
    SECURITY_ROGUE_IPV6_ROUTER = "security.rogue_ipv6_router"
    SECURITY_NAME_POISONING = "security.name_poisoning"


# -- Severity mapping ------------------------------------------------

ALERT_SEVERITY_MAP: dict[AlertType, Severity] = {
    AlertType.DECOY_BAIT_FOLLOWED: Severity.HIGH,
    AlertType.DECOY_CREDENTIAL_TRIP: Severity.CRITICAL,
    AlertType.DECOY_TRIP: Severity.HIGH,
    AlertType.DEVICE_NEW: Severity.MEDIUM,
    AlertType.DEVICE_VERIFICATION_NEEDED: Severity.MEDIUM,
    AlertType.DEVICE_MAC_CHANGED: Severity.HIGH,
    # The base severity. Each alert is graded by the drift class of the
    # services it reports (port_risks.DRIFT_CLASS_SEVERITY), up to High.
    AlertType.DEVICE_SERVICE_OPENED: Severity.MEDIUM,
    AlertType.SYSTEM_SENSOR_OFFLINE: Severity.LOW,
    AlertType.SYSTEM_LEARNING_COMPLETE: Severity.LOW,
    AlertType.SYSTEM_DELIVERY_FAILED: Severity.MEDIUM,
    AlertType.SYSTEM_PHONE_ADDED: Severity.MEDIUM,
    AlertType.SYSTEM_PHONE_REMOVED: Severity.MEDIUM,
    AlertType.SYSTEM_TRIPWIRE_FAILED: Severity.HIGH,
    AlertType.DEVICE_REVIEW_REMINDER: Severity.LOW,
    AlertType.BEHAVIORAL_ANOMALY: Severity.MEDIUM,
    AlertType.SECURITY_ARP_CONFLICT: Severity.HIGH,
    AlertType.SECURITY_PORT_RISK: Severity.MEDIUM,
    # The base severity. Each exposure alert is graded by what it forwards:
    # Low for router-wide findings, High for risky services, unapproved
    # devices, and the sensor itself (security.exposure).
    AlertType.SECURITY_INTERNET_EXPOSURE: Severity.MEDIUM,
    AlertType.SECURITY_VENDOR_ADVISORY: Severity.MEDIUM,
    AlertType.SECURITY_ROUTER_IMPERSONATION: Severity.CRITICAL,
    AlertType.SECURITY_ROGUE_DHCP: Severity.HIGH,
    AlertType.SECURITY_DNS_CHANGED: Severity.HIGH,
    AlertType.SECURITY_ROGUE_IPV6_ROUTER: Severity.HIGH,
    AlertType.SECURITY_NAME_POISONING: Severity.CRITICAL,
}


def severity_for_alert_type(alert_type: AlertType) -> Severity:
    """Return the severity for a given alert type.

    Raises ``KeyError`` if the alert type has no mapping (indicates a
    programming error -- every AlertType must have an entry in
    ``ALERT_SEVERITY_MAP``).
    """
    return ALERT_SEVERITY_MAP[alert_type]


# -- Category helpers ------------------------------------------------

def is_decoy_alert(alert_type: AlertType) -> bool:
    """Return True if the alert type belongs to the decoy category."""
    return alert_type.value.startswith("decoy.")


def is_device_alert(alert_type: AlertType) -> bool:
    """Return True if the alert type belongs to the device category."""
    return alert_type.value.startswith("device.")


def is_system_alert(alert_type: AlertType) -> bool:
    """Return True if the alert type belongs to the system category."""
    return alert_type.value.startswith("system.")


def is_security_alert(alert_type: AlertType) -> bool:
    """Return True if the alert type belongs to the security category."""
    return alert_type.value.startswith("security.")


# -- Display helpers -------------------------------------------------

_SEVERITY_EMOJI: dict[Severity, str] = {
    Severity.CRITICAL: "\U0001f534",  # red circle
    Severity.HIGH: "\U0001f7e0",      # orange circle
    Severity.MEDIUM: "\U0001f7e1",    # yellow circle
    Severity.LOW: "\U0001f535",       # blue circle
}


def severity_emoji(severity: Severity) -> str:
    """Return a colored circle emoji for the given severity level."""
    return _SEVERITY_EMOJI[severity]
