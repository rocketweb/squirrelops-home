"""The rule that decides whether an ARP or neighbor sighting can be a device.

Addresses are documentation ranges only (RFC 5737, RFC 7042).
"""

from __future__ import annotations

import ipaddress

import pytest

from squirrelops_home_sensor.devices.sighting_filter import (
    device_sighting_rejection,
    is_device_sighting,
)

NETWORK = ipaddress.IPv4Network("192.0.2.0/24")
UNICAST_MAC = "00:00:5E:00:53:01"


class TestMacAddress:
    def test_unicast_mac_is_a_device(self) -> None:
        assert device_sighting_rejection("192.0.2.10", UNICAST_MAC, NETWORK) is None

    def test_unpadded_lowercase_unicast_mac_is_a_device(self) -> None:
        # macOS arp prints octets without leading zeros.
        assert device_sighting_rejection("192.0.2.10", "0:0:5e:0:53:1", NETWORK) is None

    def test_missing_mac_is_judged_by_address_alone(self) -> None:
        assert device_sighting_rejection("192.0.2.10", None, NETWORK) is None

    @pytest.mark.parametrize("mac", ["ff:ff:ff:ff:ff:ff", "FF:FF:FF:FF:FF:FF"])
    def test_broadcast_mac_is_rejected(self, mac: str) -> None:
        assert device_sighting_rejection("192.0.2.10", mac, NETWORK) == "broadcast MAC"

    @pytest.mark.parametrize(
        "mac",
        [
            "01:00:5e:00:00:fb",  # IPv4 multicast (mDNS group)
            "33:33:00:00:00:01",  # IPv6 multicast
            "01:00:5E:00:53:01",  # IANA documentation multicast
            "1:0:5e:7f:ff:fa",  # unpadded, as macOS prints it
        ],
    )
    def test_group_mac_is_rejected(self, mac: str) -> None:
        assert device_sighting_rejection("192.0.2.10", mac, NETWORK) == "multicast MAC"

    def test_locally_administered_unicast_mac_is_a_device(self) -> None:
        # Randomized private Wi-Fi addresses set the U/L bit, not the I/G bit.
        assert device_sighting_rejection("192.0.2.10", "02:00:5E:00:53:01", NETWORK) is None

    def test_all_zero_mac_is_rejected(self) -> None:
        assert (
            device_sighting_rejection("192.0.2.10", "00:00:00:00:00:00", NETWORK)
            == "all-zero MAC"
        )

    def test_unparseable_mac_is_rejected(self) -> None:
        assert (
            device_sighting_rejection("192.0.2.10", "(incomplete)", NETWORK)
            == "unparseable MAC"
        )


class TestIPAddress:
    def test_normal_host_is_a_device(self) -> None:
        assert is_device_sighting("192.0.2.10", UNICAST_MAC, NETWORK)

    def test_link_local_host_is_a_device(self) -> None:
        # A host without a DHCP lease self-assigns 169.254/16; it is real.
        assert device_sighting_rejection("169.254.10.20", UNICAST_MAC, NETWORK) is None
        assert device_sighting_rejection("169.254.10.20", UNICAST_MAC, None) is None

    def test_subnet_directed_broadcast_is_rejected(self) -> None:
        assert (
            device_sighting_rejection("192.0.2.255", UNICAST_MAC, NETWORK)
            == "subnet broadcast address"
        )

    def test_subnet_network_address_is_rejected(self) -> None:
        assert (
            device_sighting_rejection("192.0.2.0", UNICAST_MAC, NETWORK)
            == "subnet network address"
        )

    def test_subnet_edges_follow_the_prefix(self) -> None:
        narrow = ipaddress.IPv4Network("198.51.100.64/26")
        assert device_sighting_rejection("198.51.100.127", UNICAST_MAC, narrow) == (
            "subnet broadcast address"
        )
        assert device_sighting_rejection("198.51.100.64", UNICAST_MAC, narrow) == (
            "subnet network address"
        )
        # The /24's edges are ordinary hosts inside a /23.
        wide = ipaddress.IPv4Network("198.51.100.0/23")
        assert device_sighting_rejection("198.51.100.255", UNICAST_MAC, wide) is None
        assert device_sighting_rejection("198.51.101.0", UNICAST_MAC, wide) is None

    def test_point_to_point_prefixes_have_no_network_or_broadcast(self) -> None:
        # RFC 3021: both addresses of a /31 are hosts.
        link = ipaddress.IPv4Network("203.0.113.10/31")
        assert device_sighting_rejection("203.0.113.10", UNICAST_MAC, link) is None
        assert device_sighting_rejection("203.0.113.11", UNICAST_MAC, link) is None

    def test_subnet_edges_are_not_judged_without_a_known_subnet(self) -> None:
        assert device_sighting_rejection("192.0.2.255", UNICAST_MAC, None) is None
        assert device_sighting_rejection("192.0.2.0", UNICAST_MAC, None) is None

    def test_broadcast_mac_at_the_broadcast_address_is_rejected_without_a_subnet(
        self,
    ) -> None:
        # The reported case: arp -an lists the LAN broadcast with ff:ff:ff:ff:ff:ff.
        assert not is_device_sighting("192.0.2.255", "ff:ff:ff:ff:ff:ff", None)

    @pytest.mark.parametrize(
        ("ip", "reason"),
        [
            ("224.0.0.251", "multicast address"),
            ("239.255.255.250", "multicast address"),
            ("255.255.255.255", "limited broadcast address"),
            ("0.0.0.0", "unspecified address"),
            ("127.0.0.1", "loopback address"),
            ("127.10.20.30", "loopback address"),
            ("not-an-address", "unparseable address"),
        ],
    )
    def test_non_host_addresses_are_rejected(self, ip: str, reason: str) -> None:
        assert device_sighting_rejection(ip, UNICAST_MAC, NETWORK) == reason
        assert device_sighting_rejection(ip, UNICAST_MAC, None) == reason

    def test_ipv6_neighbor_sightings_follow_the_same_rule(self) -> None:
        assert device_sighting_rejection("2001:db8::10", UNICAST_MAC, NETWORK) is None
        assert device_sighting_rejection("fe80::10", UNICAST_MAC, NETWORK) is None
        assert device_sighting_rejection("ff02::1", UNICAST_MAC, NETWORK) == (
            "multicast address"
        )
        assert device_sighting_rejection("::", UNICAST_MAC, NETWORK) == "unspecified address"
        assert device_sighting_rejection("::1", UNICAST_MAC, NETWORK) == "loopback address"
