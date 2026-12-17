"""Read-only Linux host selection. No interface or command comes from an RPC."""

from __future__ import annotations

import ipaddress
import json
import re
import socket
import struct
import subprocess
from pathlib import Path

from squirrelops_home_sensor.subprocess_security import trusted_executable


def output(tool: str, *args: str) -> str:
    return subprocess.run(
        [trusted_executable(tool), *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=5,
    ).stdout


def validate_lan(context: dict[str, str]) -> dict[str, str]:
    network = ipaddress.IPv4Network(context["subnet"])
    host = ipaddress.IPv4Address(context["sensor_ip"])
    router = ipaddress.IPv4Address(context["gateway_ip"])
    if (
        not 22 <= network.prefixlen <= 30
        or not any(
            network.subnet_of(ipaddress.IPv4Network(cidr))
            for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        )
        or host == router
        or any(
            ip not in network or ip in (network.network_address, network.broadcast_address)
            for ip in (host, router)
        )
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", context["interface"])
    ):
        raise ValueError("Expected one directly connected private IPv4 LAN (/22 to /30)")
    return context


def discover_lan(interface: str = "auto") -> dict[str, str]:
    routes = json.loads(output("ip", "-j", "-4", "route", "show", "default"))
    addresses = json.loads(output("ip", "-j", "-4", "addr", "show", "up"))
    candidates = []
    for route in routes:
        dev = route.get("dev")
        if not dev or not route.get("gateway") or interface not in ("auto", dev):
            continue
        if interface == "auto" and dev.startswith(
            ("docker", "veth", "tun", "wg", "tailscale", "virbr")
        ):
            continue
        gateway = ipaddress.IPv4Address(route["gateway"])
        for link in addresses:
            # Some iproute2 versions leave {} for interfaces filtered out by "up".
            if link.get("ifname") != dev or "BROADCAST" not in link.get("flags", []):
                continue
            for addr in link["addr_info"]:
                if addr["scope"] != "global" or addr["prefixlen"] == 32:
                    continue
                local = ipaddress.IPv4Interface(f"{addr['local']}/{addr['prefixlen']}")
                if gateway in local.network:
                    candidates.append(
                        validate_lan(
                            dict(
                                interface=dev,
                                subnet=str(local.network),
                                gateway_ip=str(gateway),
                                sensor_ip=str(local.ip),
                            )
                        )
                    )
    if len(candidates) != 1:
        raise ValueError(
            "Cannot select a unique LAN. Check the default gateway and pin the LAN interface."
        )
    return candidates[0]


def firewall_backend() -> str:
    """Prefer the active host ruleset. Reject split or unavailable backends."""
    version = output("iptables", "--version")
    if "nf_tables" in version:
        default = "nft"
    elif "legacy" in version:
        default = "legacy"
    else:
        raise RuntimeError("Unknown iptables backend")
    active = []
    available = []
    for kind in ("nft", "legacy"):
        try:
            rules = output(f"iptables-{kind}-save")
            output(f"iptables-{kind}-restore", "--version")
        except (FileNotFoundError, subprocess.CalledProcessError):
            continue
        available.append(kind)
        if any(
            line.startswith(("-A ", "-N ")) or line.startswith(":") and " DROP " in line
            for line in rules.splitlines()
        ):
            active.append(kind)
    if len(active) > 1:
        raise RuntimeError(
            "Both legacy and nft iptables rules are active. Select one host firewall backend."
        )
    selected = active[0] if active else default
    if selected not in available:
        raise RuntimeError(f"Host iptables-{selected} save/restore tools unavailable")
    # A save of all tables can silently succeed without kernel support.
    for table in ("filter", "nat"):
        try:
            output(f"iptables-{selected}", "-t", table, "-S")
        except (OSError, subprocess.CalledProcessError) as error:
            raise RuntimeError(
                f"Host iptables-{selected} cannot read {table}. Check kernel support and NET_ADMIN."
            ) from error
    return f"iptables-{selected}"


def address_absent(address: str) -> bool:
    """Prove absence across all interfaces and prefix lengths, even after restart."""
    links = json.loads(output("ip", "-j", "-4", "addr", "show"))
    if not isinstance(links, list) or not links:
        raise RuntimeError("Could not verify host IPv4 addresses")
    return all(addr["local"] != address for link in links for addr in link["addr_info"])


def alias_present(interface: str, address: str) -> bool:
    links = json.loads(output("ip", "-j", "-4", "addr", "show", "dev", interface))
    return any(
        a["local"] == address and a["prefixlen"] == 32 for link in links for a in link["addr_info"]
    )


def sensor_listeners(uid: int, table: Path = Path("/proc/net/tcp")) -> set[tuple[str, int]]:
    """Only exact IPv4 TCP listeners owned by the sensor may receive native forwards."""
    listeners = set()
    with table.open(encoding="ascii") as stream:
        next(stream, None)
        for row in stream:
            fields = row.split()
            if fields[3] == "0A" and int(fields[7]) == uid:
                address, port = fields[1].split(":")
                ip = socket.inet_ntoa(struct.pack("=I", int(address, 16)))
                listeners.add((ip, int(port, 16)))
    return listeners
