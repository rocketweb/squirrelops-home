"""Decide whether an ARP or neighbor sighting can be a device.

An ARP table holds entries that are not hosts. macOS lists the LAN's
directed broadcast address with MAC ff:ff:ff:ff:ff:ff, and multicast groups
with 01:00:5e or 33:33 MACs. None of them is a device, and inventorying one
raises a New Device alert for an address nobody owns.

This module is the one rule. ``DeviceManager.process_scan_result`` applies
it where every scan result enters inventory, whichever platform produced the
sighting, and the startup cleanup applies it to devices already stored.
"""

from __future__ import annotations

import ipaddress

from squirrelops_home_sensor.fingerprint.signals import normalize_mac

_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")

MonitoredNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def device_sighting_rejection(
    ip_address: str,
    mac_address: str | None,
    monitored_network: MonitoredNetwork | None = None,
) -> str | None:
    """Return why a sighting cannot be a device, or None when it can.

    The MAC is rejected when it is broadcast, has the group (I/G) bit set,
    or is all zeros. The address is rejected when it is multicast, the IPv4
    limited broadcast, unspecified, or loopback, and, when the monitored
    subnet is known, when it is that subnet's network or directed broadcast
    address. Link-local hosts are allowed: a host without a lease
    self-assigns one and is a real device. A missing MAC is judged by the
    address alone.
    """
    try:
        address = ipaddress.ip_address(ip_address)
    except ValueError:
        return "unparseable address"

    if address.is_multicast:
        return "multicast address"
    if address == _LIMITED_BROADCAST:
        return "limited broadcast address"
    if address.is_unspecified:
        return "unspecified address"
    if address.is_loopback:
        return "loopback address"
    if (
        monitored_network is not None
        and address.version == monitored_network.version
        and monitored_network.version == 4
        and monitored_network.prefixlen < 31
    ):
        # A /31 or /32 has no network or broadcast address (RFC 3021).
        if address == monitored_network.broadcast_address:
            return "subnet broadcast address"
        if address == monitored_network.network_address:
            return "subnet network address"

    if mac_address is None or not mac_address.strip():
        return None
    try:
        octets = [int(part, 16) for part in normalize_mac(mac_address).split(":")]
    except ValueError:
        return "unparseable MAC"
    if all(octet == 0xFF for octet in octets):
        return "broadcast MAC"
    if octets[0] & 0x01:
        return "multicast MAC"
    if not any(octets):
        return "all-zero MAC"
    return None


def is_device_sighting(
    ip_address: str,
    mac_address: str | None,
    monitored_network: MonitoredNetwork | None = None,
) -> bool:
    """Whether a sighting can be a device (see ``device_sighting_rejection``)."""
    return device_sighting_rejection(ip_address, mac_address, monitored_network) is None
