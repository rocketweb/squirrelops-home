"""The text rules behind Include Device Identifiers off (#113)."""

from __future__ import annotations

import pytest

from squirrelops_home_sensor.alerts.identifiers import hide_addresses, hide_macs


@pytest.mark.parametrize(
    "mac",
    [
        "00:00:5e:00:53:01",
        "00:00:5E:00:53:01",
        "0:0:5e:0:53:1",  # macOS ARP table, unpadded
        "00-00-5e-00-53-01",
        "0000.5e00.5301",
    ],
)
def test_every_mac_form_is_hidden(mac: str) -> None:
    assert hide_macs(f"MAC {mac} to x") == "MAC [hidden] to x"
    assert hide_addresses(f"({mac})") == "([hidden])"
    assert hide_addresses(f"unrecognized MAC {mac}. Do not") == "unrecognized MAC [hidden]. Do not"


@pytest.mark.parametrize(
    "address",
    ["192.0.2.30", "2001:db8::53", "fe80::1%en0", "::ffff:192.0.2.1", "2001:db8:0:0:0:0:0:1"],
)
def test_every_address_form_is_hidden_in_a_summary(address: str) -> None:
    assert hide_addresses(f"{address} answered from 2 MAC addresses") == (
        "[hidden] answered from 2 MAC addresses"
    )
    assert hide_addresses(f"resolvers {address}, {address}.") == "resolvers [hidden], [hidden]."


@pytest.mark.parametrize(
    "text",
    [
        "SSH (22/tcp) is forwarded from the internet to 2 devices.",
        "Detection self-test failed at 08:00:05",
        "OpenSSH 9.6p1, MySQL 8.4.11, firmware 1.2.3",
        "version 999.1.1.1 and Class::method",
        "credential access stage, 3 connections",
    ],
)
def test_text_without_identifiers_is_unchanged(text: str) -> None:
    assert hide_addresses(text) == text
    assert hide_macs(text) == text


def test_titles_keep_ip_addresses() -> None:
    title = "Gateway 192.0.2.1 now answers from unrecognized MAC 00:00:5e:00:53:66"
    assert hide_macs(title) == "Gateway 192.0.2.1 now answers from unrecognized MAC [hidden]"
