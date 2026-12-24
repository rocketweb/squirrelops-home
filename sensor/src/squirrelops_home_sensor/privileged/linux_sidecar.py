"""Constrained Linux network-helper RPC.

The sensor has no Linux capabilities. Compose also isolates its network namespace.
Only the companion receives
``CAP_NET_RAW`` and ``CAP_NET_ADMIN``.  The two processes communicate over a
Unix-domain socket shared read-only with the sensor container.

The RPC is deliberately not a shell or arbitrary command channel:

* one bounded JSON request is accepted per connection;
* Linux peer credentials must match the configured sensor UID;
* methods and parameters are allow-listed;
* all addresses must be inside the configured LAN subnet; and
* packet-filter destinations are pinned to the Compose bridge or a native
  sensor-owned listener on the same helper-managed alias.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import signal
import socket
import stat
import struct
import subprocess
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from zeroconf import ServiceInfo
from zeroconf.asyncio import AsyncZeroconf

from squirrelops_home_sensor.decoys.honey_names import is_honey_name
from squirrelops_home_sensor.decoys.name_listener import (
    MAX_BUFFERED_QUERIES,
    MAX_WATCHED_NAMES,
    MdnsReceiver,
    NameQuery,
    NameQueryBatch,
    QueryCollector,
)
from squirrelops_home_sensor.netvalidation import is_valid_ipv4
from squirrelops_home_sensor.network.host_policy import HostPolicy
from squirrelops_home_sensor.privileged.helper import (
    DNSQuery,
    HelperOutcomeUnknownError,
    LinuxPrivilegedOps,
    PrivilegedOperations,
    ServiceResult,
)
from squirrelops_home_sensor.privileged.linux_host import (
    address_absent,
    alias_present,
    discover_lan,
    firewall_backend,
    validate_lan,
)
from squirrelops_home_sensor.privileged.network_identity_probe import (
    NetworkIdentityProbe,
    read_resolvers,
)
from squirrelops_home_sensor.scanner.port_scanner import PortScanner
from squirrelops_home_sensor.security.name_connect import ConnectPlan
from squirrelops_home_sensor.security.name_wire import (
    LINUX_WIRE,
    NameAnswer,
    linux_local_transport,
    linux_probe_protocols,
)
from squirrelops_home_sensor.subprocess_security import trusted_executable

logger = logging.getLogger(__name__)

PROTOCOL_VERSION = 1
DEFAULT_SOCKET_PATH = "/run/squirrelops/network-helper.sock"
MAX_REQUEST_BYTES = 64 * 1024
MAX_RULES = 256
MAX_PROTECTED_ENDPOINTS = 64
MAX_SCAN_HOSTS = 1024
MAX_SCAN_PORTS = 128
RPC_TIMEOUT_SECONDS = 30.0
SERVICE_SCAN_MAX_PROBES = 4096

CAPABILITIES = (
    "arp_scan",
    "virtual_ip",
    "port_forward_isolation",
    "listener_publication",
    "multicast_discovery",
    "mdns_advertisement",
)
# Reported by ping but not required by ``is_available``. A sensor paired with
# an older helper keeps every required feature: it has no name-probe
# transport or name listener, and it treats a missing network identity
# observation as unknown.
OPTIONAL_CAPABILITIES = ("lan_context", "name_probe", "name_listener", "network_identity")
MAX_NAME_PROBE_ANSWERS = 64
MAX_CONNECT_OWN_ADDRESSES = 64

_SERVICE_TYPE_RE = re.compile(r"^_[a-z0-9-]{1,32}\._(?:tcp|udp)(?:\.local\.)?$")
_HOST_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_INSTANCE_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9 _-]{0,62})$")
# Names one name listener for its lifetime; a new listener, such as one after a
# helper restart, gets a new id.
_NAME_LISTENER_ID_RE = re.compile(r"^[0-9a-f]{32}$")
# The SHA-256 digest of a listener's watch list.
_WATCH_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class SidecarProtocolError(RuntimeError):
    """The helper request or response violated the constrained protocol."""


def _reply_limit(method: str) -> int:
    """Allow a full bounded SSDP batch without enlarging requests or other RPCs."""
    if method == "ssdp_msearch":
        from squirrelops_home_sensor.scanner.ssdp_scanner import (
            MAX_SSDP_DATAGRAM,
            MAX_SSDP_RESPONSES,
        )

        # JSON can expand each input byte into a six-byte escape. Reserve
        # space for each IPv4 address, field names and the RPC envelope.
        return MAX_REQUEST_BYTES + MAX_SSDP_RESPONSES * (6 * MAX_SSDP_DATAGRAM + 64)
    return MAX_REQUEST_BYTES


def _strict_json_loads(raw: bytes) -> dict[str, Any]:
    """Decode one JSON object while rejecting duplicates and non-finite values."""

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate object key: {key}")
            result[key] = value
        return result

    def reject_constant(value: str) -> Any:
        raise ValueError(f"invalid JSON constant: {value}")

    decoded = json.loads(
        raw,
        object_pairs_hook=unique_object,
        parse_constant=reject_constant,
    )
    if not isinstance(decoded, dict):
        raise ValueError("request must be a JSON object")
    return decoded


class LinuxNetworkHelperClient(PrivilegedOperations):
    """Unprivileged sensor-side client for the Linux network helper."""

    def __init__(
        self,
        socket_path: str = DEFAULT_SOCKET_PATH,
        *,
        sensor_ip: str | None = None,
        rpc_timeout: float = RPC_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.native = os.environ.get("SQUIRRELOPS_NATIVE") == "1"
        self._socket_path = socket_path
        # The sensor's monotonic clock, which its ARP sightings are kept on.
        self._clock = clock
        self._sensor_ip = sensor_ip or os.environ.get(
            "SQUIRRELOPS_SENSOR_BRIDGE_IP",
            "172.30.0.2",
        )
        ipaddress.IPv4Address(self._sensor_ip)
        self._rpc_timeout = rpc_timeout
        self._request_id = 0

    async def _call(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> Any:
        self._request_id += 1
        request_id = self._request_id
        request: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
        }
        if params is not None:
            request["params"] = params
        payload = json.dumps(
            request,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        if len(payload) > MAX_REQUEST_BYTES:
            raise ValueError("network-helper request is too large")

        async def exchange() -> Any:
            limit = _reply_limit(method)
            reader, writer = await asyncio.open_unix_connection(self._socket_path, limit=limit)
            try:
                writer.write(payload)
                await writer.drain()
                response_line = await reader.readline()
                if not response_line.endswith(b"\n") or len(response_line) > limit:
                    raise SidecarProtocolError("invalid network-helper response size")
                response = _strict_json_loads(response_line)
                if (
                    response.get("jsonrpc") != "2.0"
                    or response.get("id") != request_id
                ):
                    raise SidecarProtocolError("invalid network-helper response")
                if "error" in response:
                    error = response["error"]
                    message = (
                        error.get("message", "unknown helper error")
                        if isinstance(error, dict)
                        else "unknown helper error"
                    )
                    if isinstance(error, dict) and method in (
                        "setup_port_forwards", "clear_port_forwards"
                    ):
                        if error.get("code") == -32602:
                            return {"success": False}
                        if error.get("code") == -32603:
                            raise HelperOutcomeUnknownError(f"{method} outcome unknown")
                    raise SidecarProtocolError(str(message))
                if "result" not in response:
                    raise SidecarProtocolError("network-helper response has no result")
                return response["result"]
            finally:
                writer.close()
                await writer.wait_closed()

        try:
            return await asyncio.wait_for(
                exchange(),
                timeout=self._rpc_timeout if timeout is None else timeout,
            )
        except HelperOutcomeUnknownError:
            raise
        except TimeoutError as exc:
            if method in {
                "add_ip_alias", "remove_ip_alias", "setup_port_forwards", "clear_port_forwards",
                "publish_listener", "unpublish_listener", "register_mdns", "unregister_mdns",
                "start_name_listener", "stop_name_listener",
            }:
                raise HelperOutcomeUnknownError(f"Timed out waiting for {method}") from exc
            raise

    async def is_available(self) -> bool:
        try:
            result = await self._call("ping", timeout=2.0)
        except Exception:
            return False
        return (
            isinstance(result, dict)
            and result.get("status") == "ok"
            and result.get("protocol_version") == PROTOCOL_VERSION
            and set(result.get("capabilities", ())) >= set(CAPABILITIES)
        )

    async def host_status(self) -> dict[str, Any]:
        result = await self._call("lan_context")
        if not isinstance(result, dict) or not isinstance(result.get("lan"), dict):
            raise SidecarProtocolError("Missing helper LAN context")
        validate_lan(result["lan"])
        return result

    async def lan_context(self) -> dict[str, str]:
        return (await self.host_status())["lan"]

    def listener_bind_address(self, advertised_ip: str) -> str:
        """Use the native alias or the fixed Compose bridge address."""
        ipaddress.IPv4Address(advertised_ip)
        return advertised_ip if self.native else self._sensor_ip

    async def arp_scan(self, subnet: str) -> list[tuple[str, str]]:
        result = await self._call("arp_scan", {"subnet": subnet})
        if not isinstance(result, list):
            raise SidecarProtocolError("invalid ARP result")
        entries: list[tuple[str, str]] = []
        for item in result:
            if not isinstance(item, dict):
                raise SidecarProtocolError("invalid ARP entry")
            ip = item.get("ip")
            mac = item.get("mac")
            if not isinstance(ip, str) or not isinstance(mac, str):
                raise SidecarProtocolError("invalid ARP entry")
            entries.append((ip, mac))
        return entries

    async def service_scan(
        self,
        targets: list[str],
        ports: list[int],
    ) -> list[ServiceResult]:
        """Use bounded, unprivileged TCP probes from the sensor container."""
        if len(targets) > MAX_SCAN_HOSTS or len(ports) > MAX_SCAN_PORTS:
            raise ValueError("service scan exceeds the configured bounds")
        if len(targets) * len(ports) > SERVICE_SCAN_MAX_PROBES:
            raise ValueError("service scan requests too many probes")
        if any(not isinstance(target, str) or not is_valid_ipv4(target) for target in targets):
            raise ValueError("service scan targets must be IPv4 addresses")
        if any(
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
            for port in ports
        ):
            raise ValueError("service scan ports must be integers in 1..65535")

        scanner = PortScanner(timeout_per_port=2.0, max_concurrent=32)
        scanned = await scanner.scan_with_banners(
            targets=targets,
            ports=ports,
            banner_timeout=2.0,
        )
        return [
            ServiceResult(ip=target, port=result.port, banner=result.banner)
            for target in targets
            for result in scanned.get(target, [])
        ]

    async def bind_listener(self, address: str, port: int) -> socket.socket:
        """Bind only an unprivileged socket inside the sensor namespace."""
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1024 <= port <= 65535
        ):
            raise PermissionError(
                "Linux sensor listeners must use an unprivileged backend port"
            )
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((address, port))
            sock.listen(128)
            sock.setblocking(False)
        except Exception:
            sock.close()
            raise
        return sock

    async def start_dns_sniff(self, interface: str) -> None:
        del interface
        raise NotImplementedError("DNS capture is not implemented by the Linux helper")

    async def stop_dns_sniff(self) -> None:
        return None

    async def get_dns_queries(self, since: datetime) -> list[DNSQuery]:
        del since
        raise NotImplementedError("DNS capture is not implemented by the Linux helper")

    async def add_ip_alias(
        self,
        ip: str,
        interface: str = "eth0",
        mask: str = "255.255.255.255",
    ) -> bool:
        result = await self._call(
            "add_ip_alias",
            {"ip": ip, "interface": interface, "mask": mask},
        )
        return isinstance(result, dict) and result.get("success") is True

    async def remove_ip_alias(self, ip: str, interface: str = "eth0") -> bool:
        result = await self._call(
            "remove_ip_alias",
            {"ip": ip, "interface": interface},
        )
        return isinstance(result, dict) and result.get("success") is True

    async def setup_port_forwards(
        self,
        rules: list[dict],
        interface: str = "eth0",
        protected_endpoints: list[dict] | None = None,
    ) -> bool:
        if len(rules) > MAX_RULES:
            raise ValueError("too many port-forward rules")
        rewritten: list[dict[str, Any]] = []
        for rule in rules:
            if not isinstance(rule, dict):
                raise ValueError("port-forward rules must be objects")
            rewritten.append(
                {
                    "from_ip": rule.get("from_ip"),
                    "from_port": rule.get("from_port"),
                    # The caller cannot choose a host-side forwarding target.
                    "to_ip": rule.get("from_ip") if self.native else self._sensor_ip,
                    "to_port": rule.get("to_port"),
                }
            )
        # Startup quarantine precedes alias allocation. Ask the native helper to
        # isolate existing aliases only, never to filter an unowned destination.
        endpoints = protected_endpoints or []
        quarantine = []
        if self.native:
            forwarding = {rule["from_ip"] for rule in rewritten}
            quarantine = [
                item["ip"] for item in endpoints
                if set(item) == {"ip", "direct_ports"} and item["direct_ports"] == []
                and item["ip"] not in forwarding
            ]
            endpoints = [item for item in endpoints if item["ip"] not in quarantine]
        result = await self._call(
            "setup_port_forwards",
            {
                "rules": rewritten,
                "interface": interface,
                "protected_endpoints": endpoints,
                **({"quarantine": quarantine} if quarantine else {}),
            },
        )
        return isinstance(result, dict) and result.get("success") is True

    async def clear_port_forwards(self) -> bool:
        result = await self._call("clear_port_forwards")
        return isinstance(result, dict) and result.get("success") is True

    async def publish_listener(self, listener_id: int, port: int) -> bool:
        if isinstance(listener_id, bool) or not isinstance(listener_id, int) or listener_id <= 0:
            raise ValueError("listener_id must be a positive integer")
        if isinstance(port, bool) or not isinstance(port, int) or not 1024 <= port <= 65535:
            raise ValueError("published listeners must use ports 1024..65535")
        result = await self._call(
            "publish_listener",
            {"listener_id": listener_id, "port": port},
        )
        return isinstance(result, dict) and result.get("success") is True

    async def unpublish_listener(self, listener_id: int) -> bool:
        if isinstance(listener_id, bool) or not isinstance(listener_id, int) or listener_id <= 0:
            raise ValueError("listener_id must be a positive integer")
        result = await self._call(
            "unpublish_listener",
            {"listener_id": listener_id},
        )
        return isinstance(result, dict) and result.get("success") is True

    async def observe_network_identity(self) -> dict[str, Any]:
        """Gateway, DHCP servers, resolvers and IPv6 routers seen by the helper.

        Shapes are validated again by the sensor; anything malformed there is
        treated as unknown, never as a change.
        """
        result = await self._call("observe_network_identity", timeout=20.0)
        if not isinstance(result, dict):
            raise SidecarProtocolError("invalid network identity result")
        return result

    async def mdns_browse(
        self,
        service_types: list[str],
        timeout: float,
    ) -> list[dict[str, Any]]:
        result = await self._call(
            "mdns_browse",
            {"service_types": service_types, "timeout": timeout},
            timeout=min(max(timeout + 5.0, 5.0), RPC_TIMEOUT_SECONDS),
        )
        if not isinstance(result, list):
            raise SidecarProtocolError("invalid mDNS browse result")
        return result

    async def ssdp_msearch(self, timeout: float) -> list[tuple[str, str]]:
        result = await self._call(
            "ssdp_msearch",
            {"timeout": timeout},
            timeout=min(max(timeout + 5.0, 5.0), RPC_TIMEOUT_SECONDS),
        )
        if not isinstance(result, list):
            raise SidecarProtocolError("invalid SSDP result")
        responses: list[tuple[str, str]] = []
        for item in result:
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("raw"), str)
                or not isinstance(item.get("source_ip"), str)
            ):
                raise SidecarProtocolError("invalid SSDP entry")
            responses.append((item["raw"], item["source_ip"]))
        return responses

    async def name_probe_protocols(self) -> list[str]:
        result = await self._call("name_probe_protocols", {})
        if not isinstance(result, list) or not all(isinstance(item, str) for item in result):
            raise SidecarProtocolError("invalid name-probe protocol list")
        return result

    async def name_probe(
        self, name: str, protocols: list[str], *, connect: ConnectPlan | None = None
    ) -> list[NameAnswer]:
        params: dict[str, Any] = {"name": name, "protocols": protocols}
        if connect is not None:
            params["connect"] = connect.to_params()
        result = await self._call("name_probe", params, timeout=RPC_TIMEOUT_SECONDS)
        if not isinstance(result, list) or len(result) > MAX_NAME_PROBE_ANSWERS:
            raise SidecarProtocolError("invalid name-probe result")
        answers: list[NameAnswer] = []
        for item in result:
            if not isinstance(item, dict) or not all(
                isinstance(item.get(key), str) for key in ("protocol", "source_ip", "address")
            ):
                raise SidecarProtocolError("invalid name-probe answer")
            ipaddress.ip_address(item["source_ip"])
            ipaddress.ip_address(item["address"])
            answers.append(NameAnswer(item["protocol"], item["source_ip"], item["address"]))
        return answers

    async def start_name_listener(self, names: list[str]) -> tuple[str, int, str]:
        """Watch the host network for lookups of ``names``.

        Returns the listener's id, its latest cursor, and the digest of the
        watch list it now holds. The helper keeps one listener and replaces its
        watch list on each call; a new listener's cursor is 0.
        """
        if len(names) > MAX_WATCHED_NAMES or not all(is_honey_name(name) for name in names):
            raise ValueError("invalid honey-name watch list")
        result = await self._call("start_name_listener", {"names": names})
        if not isinstance(result, dict):
            raise SidecarProtocolError("invalid name-listener result")
        listener = result.get("listener")
        cursor = result.get("cursor")
        watch = result.get("watch")
        if not isinstance(listener, str) or not _NAME_LISTENER_ID_RE.fullmatch(listener):
            raise SidecarProtocolError("invalid name-listener id")
        if isinstance(cursor, bool) or not isinstance(cursor, int) or cursor < 0:
            raise SidecarProtocolError("invalid name-listener cursor")
        if not isinstance(watch, str) or not _WATCH_DIGEST_RE.fullmatch(watch):
            raise SidecarProtocolError("invalid name-listener watch digest")
        return listener, cursor, watch

    async def get_name_queries(self, cursor: int) -> NameQueryBatch:
        """Lookups after ``cursor`` and the state of the listener that saw them.

        The listener id and watch digest are ``None`` when the helper has no
        listener, as after it restarts; the caller reinstalls its watch list
        then. The cursor belongs to the listener named, so it can be lower than
        ``cursor`` when that is a new one. ``dropped`` counts lookups after
        ``cursor`` the helper overwrote before this read.

        Each lookup comes with its age, so its ``received_at`` is placed on
        this sensor's clock without comparing the two processes' clocks. It
        is measured from before the request, which can only place the
        receipt early, never after a sweep that followed it.
        """
        asked_at = self._clock()
        result = await self._call("get_name_queries", {"cursor": cursor})
        if not isinstance(result, dict):
            raise SidecarProtocolError("invalid name-listener result")
        queries = result.get("queries")
        next_cursor = result.get("cursor")
        listener = result.get("listener")
        watch = result.get("watch")
        dropped = result.get("dropped")
        if (
            not isinstance(queries, list)
            or len(queries) > MAX_BUFFERED_QUERIES
            or isinstance(next_cursor, bool)
            or not isinstance(next_cursor, int)
            or next_cursor < 0
            or not (
                listener is None
                or (isinstance(listener, str) and _NAME_LISTENER_ID_RE.fullmatch(listener))
            )
            or not (
                (listener is None and watch is None)
                or (
                    listener is not None
                    and isinstance(watch, str)
                    and _WATCH_DIGEST_RE.fullmatch(watch)
                )
            )
            or isinstance(dropped, bool)
            or not isinstance(dropped, int)
            or dropped < 0
            or dropped > next_cursor
            or (listener is None and (queries or dropped))
        ):
            raise SidecarProtocolError("invalid name-listener result")
        parsed: list[NameQuery] = []
        for item in queries:
            if not isinstance(item, dict) or not all(
                isinstance(item.get(key), str)
                for key in ("name", "source_ip", "protocol", "observed_at")
            ):
                raise SidecarProtocolError("invalid name-listener query")
            if not is_honey_name(item["name"]) or item["protocol"] != "mdns":
                raise SidecarProtocolError("invalid name-listener query")
            age = item.get("age")
            if (
                isinstance(age, bool)
                or not isinstance(age, int | float)
                or not math.isfinite(age)
                or age < 0
            ):
                raise SidecarProtocolError("invalid name-listener query age")
            ipaddress.IPv4Address(item["source_ip"])
            parsed.append(
                NameQuery(
                    item["name"],
                    item["source_ip"],
                    item["protocol"],
                    item["observed_at"][:64],
                    asked_at - float(age),
                )
            )
        return NameQueryBatch(parsed, next_cursor, listener, watch, dropped)

    async def stop_name_listener(self) -> None:
        await self._call("stop_name_listener", {})

    async def register_mdns(
        self,
        *,
        registration_id: str,
        virtual_ip: str,
        port: int,
        service_type: str,
        hostname: str,
        instance_name: str,
        properties: dict[str, str],
    ) -> bool:
        result = await self._call(
            "register_mdns",
            {
                "registration_id": registration_id,
                "virtual_ip": virtual_ip,
                "port": port,
                "service_type": service_type,
                "hostname": hostname,
                "instance_name": instance_name,
                "properties": properties,
            },
        )
        return isinstance(result, dict) and result.get("success") is True

    async def unregister_mdns(self, registration_prefix: str) -> bool:
        result = await self._call(
            "unregister_mdns",
            {"registration_prefix": registration_prefix},
        )
        return isinstance(result, dict) and result.get("success") is True


class LinuxNetworkHelperServer:
    """Host-network side of the constrained RPC boundary."""

    def __init__(
        self,
        *,
        socket_path: str = DEFAULT_SOCKET_PATH,
        allowed_uid: int = 10001,
        allowed_subnet: str,
        sensor_ip: str = "172.30.0.2",
        interface: str = "auto",
        operations: LinuxPrivilegedOps | None = None,
        network_identity: NetworkIdentityProbe | None = None,
        native: bool = False,
    ) -> None:
        if allowed_uid <= 0:
            raise ValueError("sensor UID must be non-root")
        self.native = native
        self._verified: dict[str, str] | None = None
        self._expected_rules: tuple | None = None
        self._monitor: asyncio.Task | None = None
        self._instance_id = secrets.token_hex(16)
        self._drift_count = 0
        self._rules_ok = True
        self._journal_pending = False
        self._withdrawal_pending = False
        self.socket_path = Path(socket_path)
        self._saved_backend: str | None = None
        self._saved_interface: str | None = None
        self.state_path = self.socket_path.with_name("network-helper-state.json")
        self.allowed_uid = allowed_uid
        self.allowed_subnet = ipaddress.IPv4Network(allowed_subnet, strict=False)
        self.sensor_ip = str(ipaddress.IPv4Address(sensor_ip))
        self.interface = interface
        self.operations = operations or LinuxPrivilegedOps()
        self.network_identity = network_identity or NetworkIdentityProbe(
            resolver_reader=lambda: read_resolvers(
                upstream=Path("/run/systemd/resolve/resolv.conf") if native else None
            )
        )
        self._server: asyncio.AbstractServer | None = None
        self._owned_aliases: set[str] = set()
        self._mimic_rules: list[dict[str, Any]] = []
        self._protected_endpoints: list[dict[str, Any]] = []
        self._classic_listeners: dict[int, int] = {}
        self._zeroconf: AsyncZeroconf | None = None
        self._mdns_services: dict[str, ServiceInfo] = {}
        self._mdns_registrations: dict[str, dict[str, Any]] = {}
        self._dispatch_lock = asyncio.Lock()
        self._name_collector: QueryCollector | None = None
        self._name_receiver: MdnsReceiver | None = None
        self._name_listener_id: str | None = None

    def _peer_uid(self, writer: asyncio.StreamWriter) -> int:
        transport_socket = writer.get_extra_info("socket")
        if transport_socket is None or not hasattr(socket, "SO_PEERCRED"):
            raise SidecarProtocolError("Linux peer credentials are unavailable")
        raw = transport_socket.getsockopt(
            socket.SOL_SOCKET,
            socket.SO_PEERCRED,
            struct.calcsize("3i"),
        )
        _pid, uid, _gid = struct.unpack("3i", raw)
        return uid

    def _lan_ip(self, value: Any, field: str) -> str:
        if not isinstance(value, str):
            raise ValueError(f"{field} must be an IPv4 string")
        address = ipaddress.IPv4Address(value)
        if address not in self.allowed_subnet:
            raise ValueError(f"{field} is outside the configured LAN subnet")
        return str(address)

    def _lan_subnet(self, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("subnet must be an IPv4 CIDR")
        network = ipaddress.IPv4Network(value, strict=False)
        if not network.subnet_of(self.allowed_subnet):
            raise ValueError("scan subnet is outside the configured LAN subnet")
        if network.num_addresses > MAX_SCAN_HOSTS + 2:
            raise ValueError("scan subnet is too large")
        return str(network)

    @staticmethod
    def _port(value: Any, field: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
            raise ValueError(f"{field} must be an integer in 1..65535")
        return value

    def _effective_interface(self, requested: Any) -> str:
        if self.interface != "auto":
            return self.interface
        del requested
        result = subprocess.run(
            [trusted_executable("ip"), "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        tokens = result.stdout.split()
        interface = ""
        if result.returncode == 0 and "dev" in tokens:
            try:
                interface = tokens[tokens.index("dev") + 1]
            except IndexError as exc:
                raise ValueError("default route omitted its interface") from exc
        if not interface:
            host_ip = self._host_lan_ip()
            addresses = subprocess.run(
                [trusted_executable("ip"), "-4", "-o", "addr", "show"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            for line in addresses.stdout.splitlines():
                fields = line.split()
                if len(fields) >= 4 and fields[2] == "inet":
                    address = fields[3].split("/", 1)[0]
                    if address == host_ip:
                        interface = fields[1].split("@", 1)[0]
                        break
        if not interface:
            raise ValueError("could not resolve the host routed interface")
        if not interface.replace("-", "").replace("_", "").isalnum():
            raise ValueError("invalid default-route interface")
        return interface

    async def dispatch(self, method: str, params: dict[str, Any]) -> Any:
        """Validate and execute one allow-listed operation."""
        if method == "ping":
            if params:
                raise ValueError("ping does not accept parameters")
            return {
                "status": "ok",
                "protocol_version": PROTOCOL_VERSION,
                "capabilities": [*CAPABILITIES, *OPTIONAL_CAPABILITIES],
            }
        if method == "lan_context":
            if params:
                raise ValueError("lan_context does not accept parameters")
            from squirrelops_home_sensor.host import readiness
            context = await asyncio.to_thread(discover_lan, self.interface)
            if self.native and str(self.allowed_subnet) == context["subnet"]:
                if self._verified and self._verified["sensor_ip"] != context["sensor_ip"]:
                    # The sensor restarts on LAN changes. Its helper may survive
                    # that restart, so release bindings before reporting the move.
                    await self._close_lan_bindings()
                    self._mdns_registrations.clear()
                    self._persist_state()
                    # Detect a move and return between two sensor polls as well.
                    self._instance_id = secrets.token_hex(16)
                self._verified = context
            return {
                "lan": context,
                "helper_instance": self._instance_id,
                "readiness": await asyncio.to_thread(readiness, context["interface"]),
                "firewall_ok": self._firewall_ok,
                "firewall_repairs": self._drift_count,
            }
        if method == "arp_scan":
            subnet = self._lan_subnet(params.get("subnet"))
            return [
                {"ip": ip, "mac": mac}
                for ip, mac in await self.operations.arp_scan(subnet)
                if ipaddress.IPv4Address(ip) in self.allowed_subnet
            ]
        if method == "add_ip_alias":
            ip = self._lan_ip(params.get("ip"), "ip")
            interface = self._effective_interface(params.get("interface"))
            mask = params.get("mask", "255.255.255.255")
            if mask != "255.255.255.255":
                raise ValueError("only host-route aliases are allowed")
            if self.native:
                retry = ip in self._owned_aliases
                if not self._safe_alias(ip) or (
                    not retry and len(self._owned_aliases) >= MAX_PROTECTED_ENDPOINTS
                ):
                    raise ValueError("Invalid native alias")
                if retry and await asyncio.to_thread(alias_present, interface, ip):
                    return {"success": True}
                # A journaled intent may have been interrupted before the add.
                # Prove absence on every interface before retrying isolation.
                if not await asyncio.to_thread(address_absent, ip):
                    raise ValueError("Address already present on this host")
                if not retry:
                    self._owned_aliases.add(ip)
                    try:
                        self._persist_state()
                    except Exception:
                        self._owned_aliases.remove(ip)
                        raise
                if not await self._sync_forwards():
                    if not retry:
                        self._owned_aliases.remove(ip)
                        self._persist_state()
                    return {"success": False}
            elif not await asyncio.to_thread(address_absent, ip):
                # The Compose helper also operates in the host network namespace.
                # Never try to add an address owned by another interface.
                return {"success": False}
            success = await self.operations.add_ip_alias(ip, interface, mask)
            if self.native:
                # A failed add can be ambiguous. Never drop isolation while
                # the address may be live.
                if not success and await asyncio.to_thread(address_absent, ip):
                    await self._forget_alias(ip)
                return {"success": success}
            if success:
                self._owned_aliases.add(ip)
                self._persist_state()
            return {"success": success}
        if method == "remove_ip_alias":
            ip = self._lan_ip(params.get("ip"), "ip")
            # A clean stop withdraws the OS address while the database
            # retains the host identity for resume. Never delete an unknown
            # address, even if it is in the verified subnet.
            absent = self._verified is not None and await asyncio.to_thread(address_absent, ip)
            if ip not in self._owned_aliases:
                if absent:
                    return {"success": True}
                raise ValueError("cannot remove an alias not owned by this helper")
            interface = self._effective_interface(params.get("interface"))
            success = absent or await self.operations.remove_ip_alias(ip, interface)
            if success:
                await self._forget_alias(ip)
            return {"success": success}
        if method == "setup_port_forwards":
            return await self._setup_port_forwards(params)
        if method == "clear_port_forwards":
            if params:
                raise ValueError("clear_port_forwards does not accept parameters")
            return await self._replace_forwards([], [])
        if method == "publish_listener":
            listener_id = params.get("listener_id")
            if (
                isinstance(listener_id, bool)
                or not isinstance(listener_id, int)
                or listener_id <= 0
            ):
                raise ValueError("listener_id must be a positive integer")
            port = self._port(params.get("port"), "port")
            if port < 1024:
                raise ValueError("classic listener backends must be unprivileged")
            if self.native:
                # Native classic listeners already bind the verified host address.
                return {"success": True}
            previous = self._classic_listeners.get(listener_id)
            self._classic_listeners[listener_id] = port
            success = await self._sync_forwards()
            if not success:
                if previous is None:
                    self._classic_listeners.pop(listener_id, None)
                else:
                    self._classic_listeners[listener_id] = previous
            else:
                self._persist_state()
            return {"success": success}
        if method == "unpublish_listener":
            listener_id = params.get("listener_id")
            if (
                isinstance(listener_id, bool)
                or not isinstance(listener_id, int)
                or listener_id <= 0
            ):
                raise ValueError("listener_id must be a positive integer")
            previous = self._classic_listeners.pop(listener_id, None)
            if previous is None:
                return {"success": True}
            success = await self._sync_forwards()
            if not success:
                self._classic_listeners[listener_id] = previous
            else:
                self._persist_state()
            return {"success": success}
        if method == "observe_network_identity":
            if params:
                raise ValueError("observe_network_identity does not accept parameters")
            interface = self._effective_interface(None)
            if self.native and self._verified and isinstance(self.network_identity, NetworkIdentityProbe):
                self.network_identity.limit_replies_to(self._verified["sensor_ip"])
            return await self.network_identity.observe(interface, self.allowed_subnet)
        if method == "mdns_browse":
            return await self._mdns_browse(params)
        if method == "ssdp_msearch":
            return await self._ssdp_msearch(params)
        if method == "name_probe_protocols":
            if params:
                raise ValueError("name_probe_protocols does not accept parameters")
            return sorted(self._name_probe_protocols())
        if method == "name_probe":
            return await self._name_probe(params)
        if method == "start_name_listener":
            return await self._start_name_listener(params)
        if method == "get_name_queries":
            return self._get_name_queries(params)
        if method == "stop_name_listener":
            if params:
                raise ValueError("stop_name_listener does not accept parameters")
            await self._stop_name_listener()
            return {"success": True}
        if method == "register_mdns":
            return await self._register_mdns(params)
        if method == "unregister_mdns":
            return await self._unregister_mdns(params)
        raise ValueError("method is not allowed")

    async def _forget_alias(self, ip: str) -> None:
        """Withdraw a confirmed absent address and its dependent rules together."""
        self._owned_aliases.discard(ip)
        if self.native:
            self._mimic_rules = [r for r in self._mimic_rules if r["from_ip"] != ip]
            self._protected_endpoints = [
                item for item in self._protected_endpoints if item["ip"] != ip
            ]
            # A refused load leaves the old kernel snapshot intact. It no longer
            # describes the desired rules once the address has been removed.
            self._withdrawal_pending = True
            self._rules_ok = False
            await self._sync_forwards()
        self._persist_state()

    async def _setup_port_forwards(self, params: dict[str, Any]) -> dict[str, bool]:
        rules = params.get("rules")
        endpoints = params.get("protected_endpoints", [])
        if not isinstance(rules, list) or len(rules) > MAX_RULES:
            raise ValueError("rules must be a bounded list")
        if not isinstance(endpoints, list) or len(endpoints) > MAX_PROTECTED_ENDPOINTS:
            raise ValueError("protected_endpoints must be a bounded list")

        quarantine = params.get("quarantine", [])
        if not isinstance(quarantine, list) or len(quarantine) + len(endpoints) > MAX_PROTECTED_ENDPOINTS:
            raise ValueError("Invalid quarantine list")
        if quarantine:
            if not self.native:
                raise ValueError("Quarantine requires native isolation")
            endpoints = endpoints.copy()
            for address in quarantine:
                ip = self._lan_ip(address, "quarantine")
                if not self._safe_alias(ip):
                    raise ValueError("Invalid quarantine address")
                if ip in self._owned_aliases:
                    endpoints.append({"ip": ip, "direct_ports": []})
                elif not await asyncio.to_thread(address_absent, ip):
                    raise ValueError("Cannot quarantine an address owned by the host")
                # No rule or journal entry for an absent address. add_ip_alias
                # installs isolation before the address can become live.

        validated_rules: list[dict[str, Any]] = []
        for rule in rules:
            if not isinstance(rule, dict) or set(rule) != {
                "from_ip",
                "from_port",
                "to_ip",
                "to_port",
            }:
                raise ValueError("invalid port-forward rule")
            if not self._valid_target(rule) or (
                self.native and rule["from_ip"] not in self._owned_aliases
            ):
                raise ValueError("forward target must be the configured sensor")
            validated_rules.append(
                {
                    "from_ip": self._lan_ip(rule["from_ip"], "from_ip"),
                    "from_port": self._port(rule["from_port"], "from_port"),
                    "to_ip": rule["to_ip"],
                    "to_port": self._port(rule["to_port"], "to_port"),
                }
            )

        validated_endpoints: list[dict[str, Any]] = []
        for endpoint in endpoints:
            if not isinstance(endpoint, dict) or set(endpoint) not in (
                {"ip", "direct_ports"}, {"ip", "direct_ports", "policy"}
            ):
                raise ValueError("invalid protected endpoint")
            settings = {}
            if "policy" in endpoint:
                if not self.native or endpoint["ip"] not in self._owned_aliases:
                    raise ValueError("Policy requires an owned native alias")
                settings = HostPolicy.parse(endpoint["policy"]).fields()
            direct_ports = endpoint["direct_ports"]
            if self.native and (
                direct_ports or not self._safe_alias(endpoint["ip"])
                or endpoint["ip"] not in self._owned_aliases
            ):
                raise ValueError("Native endpoints require alias isolation")
            if not isinstance(direct_ports, list):
                raise ValueError("direct_ports must be a list")
            validated_endpoints.append(
                {
                    "ip": self._lan_ip(endpoint["ip"], "protected endpoint"),
                    **settings,
                    "direct_ports": [
                        self._port(port, "direct port") for port in direct_ports
                    ],
                }
            )

        interface = self._effective_interface(params.get("interface"))
        if self.native and validated_rules:
            from squirrelops_home_sensor.privileged.linux_host import sensor_listeners

            listeners = await asyncio.to_thread(sensor_listeners, self.allowed_uid)
            protected = {item["ip"] for item in validated_endpoints}
            if any(
                rule["from_ip"] not in protected or (rule["to_ip"], rule["to_port"]) not in listeners
                for rule in validated_rules
            ):
                raise ValueError("Expected a protected, sensor-owned listener on the alias")
        return await self._replace_forwards(validated_rules, validated_endpoints, interface)

    async def _replace_forwards(
        self,
        rules: list[dict[str, Any]],
        endpoints: list[dict[str, Any]],
        interface: str | None = None,
    ) -> dict[str, bool]:
        previous = self._mimic_rules, self._protected_endpoints
        self._mimic_rules, self._protected_endpoints = rules, endpoints
        try:
            success = await self._sync_forwards(interface=interface, live_rules=rules)
            if success:
                self._persist_state()
            else:
                self._mimic_rules, self._protected_endpoints = previous
        except Exception as exc:
            # The kernel may already have committed the load before snapshot
            # or journal failure. Only an explicit refusal proves rollback.
            raise HelperOutcomeUnknownError("Forwarding outcome unknown") from exc
        return {"success": success}

    def _safe_alias(self, ip: str) -> bool:
        address = ipaddress.IPv4Address(ip)
        return (
            address in self.allowed_subnet
            and address not in (self.allowed_subnet.broadcast_address, self.allowed_subnet.network_address)
            and (not self._verified or ip not in (self._verified["sensor_ip"], self._verified["gateway_ip"]))
        )

    def _valid_target(self, rule: dict[str, Any]) -> bool:
        if not self.native:
            return rule["to_ip"] == self.sensor_ip
        return (
            rule["to_ip"] == rule["from_ip"]
            and self._safe_alias(rule["from_ip"])
            and self._port(rule["to_port"], "to_port") >= 1024
            and rule["from_port"] != rule["to_port"]
        )

    def _host_lan_ip(self) -> str:
        if self._verified:
            return self._verified["sensor_ip"]
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))
            address = str(ipaddress.IPv4Address(probe.getsockname()[0]))
        finally:
            probe.close()
        if ipaddress.IPv4Address(address) not in self.allowed_subnet:
            raise ValueError("host route address is outside the configured LAN subnet")
        return address

    async def _live_mimic_rules(self) -> list[dict[str, Any]]:
        """A saved forward is never proof that the sensor still owns its socket."""
        if not self.native or not self._mimic_rules:
            return self._mimic_rules
        from squirrelops_home_sensor.privileged.linux_host import sensor_listeners

        try:
            listeners = await asyncio.to_thread(sensor_listeners, self.allowed_uid)
        except (OSError, IndexError, ValueError):
            logger.exception("Cannot verify native listeners, withdrawing forwards")
            return []
        return [
            rule for rule in self._mimic_rules
            if (rule["to_ip"], rule["to_port"]) in listeners
        ]

    async def _sync_forwards(
        self, *, interface: str | None = None, live_rules: list[dict[str, Any]] | None = None
    ) -> bool:
        classic_rules: list[dict[str, Any]] = []
        if self._classic_listeners:
            host_ip = self._host_lan_ip()
            classic_rules = [
                {
                    "from_ip": host_ip,
                    "from_port": port,
                    "to_ip": self.sensor_ip,
                    "to_port": port,
                }
                for port in sorted(set(self._classic_listeners.values()))
            ]
        if live_rules is None:
            live_rules = await self._live_mimic_rules()
        all_rules = [*live_rules, *classic_rules]
        endpoints = list(self._protected_endpoints)
        if self.native:
            protected = {entry["ip"] for entry in endpoints}
            if not protected <= self._owned_aliases:
                raise ValueError("Cannot install rules for an unowned endpoint")
            endpoints.extend({"ip": ip, "direct_ports": []}
                             for ip in sorted(self._owned_aliases - protected))
            if any(rule["from_ip"] not in protected for rule in all_rules):
                raise ValueError("Native forwarding requires a protected alias")
        if not all_rules and not endpoints:
            success = await self.operations.clear_port_forwards()
        else:
            success = await self.operations.setup_port_forwards(
                all_rules,
                interface=interface or self._effective_interface("eth0"),
                protected_endpoints=endpoints,
            )
        if success:
            self._mimic_rules = live_rules
        if self._verified:
            if success:
                self._expected_rules = (
                    await self.operations.owned_snapshot() if endpoints or all_rules else None
                )
                self._withdrawal_pending = False
            self._rules_ok = success
        return success

    @property
    def _firewall_ok(self) -> bool:
        return self._rules_ok and not self._journal_pending

    async def reconcile(self) -> None:
        async with self._dispatch_lock:
            # A refused native clear has no snapshot to compare. Retry the
            # current desired state even if a later journal write succeeded.
            retry_empty = self.native and self._expected_rules is None and not self._rules_ok
            if self._expected_rules is None and not self._withdrawal_pending and not retry_empty:
                if self._journal_pending:
                    self._persist_state()
                return
            # Only a failed rule check or update should leave this false.
            # Journal failures are tracked separately by _journal_pending.
            self._rules_ok = False
            live_rules = await self._live_mimic_rules()
            stale = self._withdrawal_pending or live_rules != self._mimic_rules
            if retry_empty or stale or await self.operations.owned_snapshot() != self._expected_rules:
                if not await self._sync_forwards(live_rules=live_rules):
                    raise RuntimeError("Could not restore owned firewall rules")
                self._drift_count += 1
                logger.warning("Reconciled firewall rules after listener or ruleset change")
            self._rules_ok = True
            # The kernel may already be correct even when the last write failed.
            if stale or self._journal_pending:
                self._persist_state()

    async def _monitor_firewall(self) -> None:
        while True:
            await asyncio.sleep(30)
            try:
                await self.reconcile()
            except Exception:
                logger.exception("Firewall reconciliation failed")

    async def cleanup(self) -> None:
        """Native ExecStopPost runs after the sensor and helper have exited."""
        if not self._load_state(cleanup=True):
            return
        interface = self._saved_interface or self.interface
        for ip in sorted(self._owned_aliases):
            if await asyncio.to_thread(address_absent, ip):
                continue
            # Never delete an address found only on a different interface or
            # with a different prefix. Keep isolation until absence is proven.
            if (
                not await asyncio.to_thread(alias_present, interface, ip)
                or not await self.operations.remove_ip_alias(ip, interface)
                or not await asyncio.to_thread(address_absent, ip)
            ):
                raise RuntimeError(f"Could not withdraw alias {ip} from {interface}")
        # A changed default or a split ruleset must not strand owned aliases.
        # Only pre-v3 journals need discovery, after address withdrawal.
        self.operations.iptables = self._saved_backend or await asyncio.to_thread(firewall_backend)
        if not await self.operations.clear_port_forwards():
            raise RuntimeError("Could not withdraw owned firewall rules")
        self.state_path.unlink(missing_ok=True)

    def _state_payload(self) -> dict[str, Any]:
        backend = self.operations.iptables if self.native else None
        pinned = backend in ("iptables-nft", "iptables-legacy")
        return {
            "schema_version": 5 if pinned else 2,
            **({"firewall_backend": backend, "interface": self.interface,
                "subnet": str(self.allowed_subnet)} if pinned else {}),
            "owned_aliases": sorted(self._owned_aliases),
            "mimic_rules": self._mimic_rules,
            "protected_endpoints": self._protected_endpoints,
            "classic_listeners": {
                str(key): value
                for key, value in sorted(self._classic_listeners.items())
            },
            "mdns_registrations": {
                key: value
                for key, value in sorted(self._mdns_registrations.items())
            },
        }

    @staticmethod
    def _encode_state(state: dict[str, Any]) -> bytes:
        payload = json.dumps(
            state,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        if len(payload) > MAX_REQUEST_BYTES:
            raise RuntimeError("network-helper state exceeds its safety bound")
        return payload

    def _persist_state(self) -> None:
        """Atomically persist only helper-owned network state."""
        self._journal_pending = self.native
        payload = self._encode_state(self._state_payload())
        temporary = self.state_path.with_suffix(".tmp")
        descriptor = os.open(
            temporary,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
            0o600,
        )
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
        finally:
            os.close(descriptor)
        os.replace(temporary, self.state_path)
        os.chmod(self.state_path, 0o600)
        self._journal_pending = False

    def _load_state(self, *, cleanup: bool = False) -> bool:
        """Load and revalidate state that only the helper could write."""
        try:
            metadata = self.state_path.lstat()
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise RuntimeError("network-helper state is not a regular file")
        if metadata.st_uid != 0 or metadata.st_mode & 0o022:
            raise RuntimeError("network-helper state has unsafe ownership or mode")
        raw = self.state_path.read_bytes()
        if not raw or len(raw) > MAX_REQUEST_BYTES:
            raise RuntimeError("network-helper state has an invalid size")
        state = _strict_json_loads(raw)
        required_keys = {
            "schema_version",
            "owned_aliases",
            "mimic_rules",
            "protected_endpoints",
            "classic_listeners",
        }
        schema_version = state.get("schema_version")
        expected_keys = required_keys | (
            {"mdns_registrations"} if schema_version in (2, 3, 4, 5) else set()
        )
        if schema_version in (3, 4, 5):
            expected_keys.add("firewall_backend")
        if schema_version in (4, 5):
            expected_keys.add("interface")
        if schema_version == 5:
            expected_keys.add("subnet")
        if set(state) != expected_keys or schema_version not in (1, 2, 3, 4, 5) or (
            schema_version in (3, 4, 5) and not self.native
        ):
            raise RuntimeError("network-helper state schema is invalid")
        if schema_version in (4, 5):
            interface = state["interface"]
            if not isinstance(interface, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", interface
            ):
                raise RuntimeError("network-helper state interface is invalid")
            if not cleanup and interface != self.interface:
                raise RuntimeError("Clean up the previous LAN interface before startup")
            self._saved_interface = interface
        if schema_version in (3, 4, 5):
            backend = state["firewall_backend"]
            if backend not in ("iptables-nft", "iptables-legacy"):
                raise RuntimeError("network-helper state backend is invalid")
            if not cleanup and backend != self.operations.iptables:
                raise RuntimeError("Clean up the previous firewall backend before startup")
            self._saved_backend = backend

        aliases = state["owned_aliases"]
        if not isinstance(aliases, list) or len(aliases) > MAX_PROTECTED_ENDPOINTS:
            raise RuntimeError("network-helper aliases are invalid")
        subnet = self.allowed_subnet
        if schema_version == 5:
            saved = state["subnet"]
            if not isinstance(saved, str) or str(ipaddress.IPv4Network(saved)) != saved:
                raise RuntimeError("network-helper state subnet is invalid")
            subnet = ipaddress.IPv4Network(saved)
            if subnet != self.allowed_subnet and not cleanup:
                raise RuntimeError("Clean up the previous LAN subnet before startup")
        if any(not isinstance(ip, str) or ipaddress.IPv4Address(ip) not in subnet for ip in aliases):
            raise ValueError("owned alias is outside the recorded LAN subnet")
        self._owned_aliases = set(aliases)

        if cleanup:
            # Only owned addresses are needed for withdrawal. A missing
            # default route must not prevent shutdown after a network change.
            return True

        rules = state["mimic_rules"]
        endpoints = state["protected_endpoints"]
        if not isinstance(rules, list) or not isinstance(endpoints, list):
            raise RuntimeError("network-helper forwarding state is invalid")
        # Reuse the same strict validators without touching the OS.
        if len(rules) > MAX_RULES or len(endpoints) > MAX_PROTECTED_ENDPOINTS:
            raise RuntimeError("network-helper forwarding state exceeds bounds")
        validated_rules: list[dict[str, Any]] = []
        for rule in rules:
            if not isinstance(rule, dict) or set(rule) != {
                "from_ip",
                "from_port",
                "to_ip",
                "to_port",
            }:
                raise RuntimeError("network-helper forwarding rule is invalid")
            if not self._valid_target(rule) or (
                self.native and rule["from_ip"] not in self._owned_aliases
            ):
                raise RuntimeError("network-helper forwarding target is invalid")
            validated_rules.append(
                {
                    "from_ip": self._lan_ip(rule["from_ip"], "from_ip"),
                    "from_port": self._port(rule["from_port"], "from_port"),
                    "to_ip": rule["to_ip"],
                    "to_port": self._port(rule["to_port"], "to_port"),
                }
            )
        validated_endpoints: list[dict[str, Any]] = []
        for endpoint in endpoints:
            if not isinstance(endpoint, dict) or set(endpoint) not in (
                {"ip", "direct_ports"}, {"ip", "direct_ports", "policy"}
            ):
                raise RuntimeError("network-helper protected endpoint is invalid")
            settings = {}
            if "policy" in endpoint:
                if not self.native or endpoint["ip"] not in self._owned_aliases:
                    raise ValueError("Policy requires an owned native alias")
                settings = HostPolicy.parse(endpoint["policy"]).fields()
            direct_ports = endpoint["direct_ports"]
            if self.native and (
                direct_ports or not self._safe_alias(endpoint["ip"])
                or endpoint["ip"] not in self._owned_aliases
            ):
                raise ValueError("Native endpoints require alias isolation")
            if not isinstance(direct_ports, list):
                raise RuntimeError("network-helper direct ports are invalid")
            validated_endpoints.append(
                {
                    "ip": self._lan_ip(endpoint["ip"], "protected endpoint"),
                    **settings,
                    "direct_ports": [
                        self._port(port, "direct port") for port in direct_ports
                    ],
                }
            )
        listeners = state["classic_listeners"]
        if not isinstance(listeners, dict) or len(listeners) > MAX_PROTECTED_ENDPOINTS:
            raise RuntimeError("network-helper listener state is invalid")
        validated_listeners: dict[int, int] = {}
        for raw_id, raw_port in listeners.items():
            if not isinstance(raw_id, str) or not raw_id.isascii() or not raw_id.isdigit():
                raise RuntimeError("network-helper listener ID is invalid")
            listener_id = int(raw_id)
            if listener_id <= 0:
                raise RuntimeError("network-helper listener ID is invalid")
            port = self._port(raw_port, "listener port")
            if port < 1024:
                raise RuntimeError("network-helper listener port is privileged")
            validated_listeners[listener_id] = port

        self._mimic_rules = validated_rules
        self._protected_endpoints = validated_endpoints
        self._classic_listeners = validated_listeners
        registrations = state.get("mdns_registrations", {})
        if (
            not isinstance(registrations, dict)
            or len(registrations) > MAX_PROTECTED_ENDPOINTS
        ):
            raise RuntimeError("network-helper mDNS state is invalid")
        validated_registrations: dict[str, dict[str, Any]] = {}
        for registration_id, spec in registrations.items():
            if not isinstance(spec, dict) or set(spec) != {
                "virtual_ip",
                "port",
                "service_type",
                "hostname",
                "instance_name",
                "properties",
            }:
                raise RuntimeError("network-helper mDNS registration is invalid")
            params = {**spec, "registration_id": registration_id}
            validated_id, validated_spec = self._validated_mdns_registration(params)
            validated_registrations[validated_id] = validated_spec
        self._mdns_registrations = validated_registrations
        return True

    @staticmethod
    def _bounded_timeout(value: Any) -> float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("timeout must be a number")
        timeout = float(value)
        if not 0.1 <= timeout <= 10.0:
            raise ValueError("timeout must be between 0.1 and 10 seconds")
        return timeout

    @staticmethod
    def _service_type(value: Any) -> str:
        if not isinstance(value, str) or not _SERVICE_TYPE_RE.fullmatch(value):
            raise ValueError("invalid DNS-SD service type")
        return value if value.endswith(".local.") else f"{value}.local."

    @staticmethod
    def _host_label(value: Any, field: str) -> str:
        if not isinstance(value, str):
            raise ValueError(f"{field} must be a string")
        label = value.rstrip(".").removesuffix(".local")
        if not _HOST_LABEL_RE.fullmatch(label):
            raise ValueError(f"invalid {field}")
        return label

    async def _mdns_browse(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        service_types = params.get("service_types")
        if not isinstance(service_types, list) or not 1 <= len(service_types) <= 32:
            raise ValueError("service_types must be a bounded list")
        validated = [self._service_type(item) for item in service_types]
        timeout = self._bounded_timeout(params.get("timeout"))
        from squirrelops_home_sensor.scanner.mdns_browser import MDNSBrowser

        results = await MDNSBrowser(
            browse_timeout=timeout,
            service_types=validated,
            delegate_to_helper=False,
            multicast_interface_ip=self._host_lan_ip(),
        ).browse()
        # Reserve the envelope and prioritize base discovery over optional records.
        remaining = MAX_REQUEST_BYTES - 1024
        batch: list[dict[str, Any]] = []
        included = []
        for item in results:
            if ipaddress.IPv4Address(item.ip) not in self.allowed_subnet:
                continue
            entry = {"ip": item.ip, "hostname": item.hostname,
                     "service_types": sorted(item.service_types)}
            cost = len(json.dumps(entry)) + 2
            if cost <= remaining:
                remaining -= cost
                batch.append(entry)
                included.append(item)
        for entry, item in zip(batch, included, strict=True):
            records = [record.as_dict() for record in item.records]
            cost = len(json.dumps(records)) + 32
            if records and cost <= remaining:
                entry["records"] = records
                remaining -= cost
        return batch

    def _name_probe_protocols(self) -> frozenset[str]:
        """What this host's own resolver sends, so the probe matches it.

        Read from the host's listening sockets on every call, so enabling or
        disabling Avahi or LLMNR on the host takes effect without a restart.
        This helper's own mDNS advertisement sockets are excluded.
        """
        return linux_probe_protocols()

    async def _name_probe(self, params: dict[str, Any]) -> list[dict[str, str]]:
        name = params.get("name")
        if not isinstance(name, str) or not _HOST_LABEL_RE.fullmatch(name) or len(name) > 24:
            raise ValueError("invalid probe name")
        protocols = params.get("protocols")
        if (
            not isinstance(protocols, list)
            or not protocols
            or not all(isinstance(item, str) for item in protocols)
        ):
            raise ValueError("protocols must be a non-empty list")
        allowed = self._name_probe_protocols()
        if not set(protocols) <= allowed:
            raise ValueError("protocol is not used by this host's resolver")
        connect = self._name_probe_connect(params.get("connect"), name)
        host_ip = self._host_lan_ip()
        own = {host_ip, *self._owned_aliases}
        if connect is not None:
            # Never this host or an address the helper holds, whatever the
            # sensor sent; the transport keeps it inside the LAN.
            connect = ConnectPlan(
                kind=connect.kind,
                host=connect.host,
                delay=connect.delay,
                hold=connect.hold,
                salt=connect.salt,
                client_guid=connect.client_guid,
                own=connect.own | own,
            )
        # The container's /etc is not the host's, so the host's hosts line is
        # unknown here.
        transport = await linux_local_transport(
            host_ip, protocols, host_root=Path("/") if self.native else None, lan=str(self.allowed_subnet)
        )
        answers = await transport.probe(name, protocols, connect)
        results: list[dict[str, str]] = []
        for answer in answers:
            try:
                source = ipaddress.IPv4Address(answer.source_ip)
            except ValueError:
                continue
            if answer.source_ip in own or source not in self.allowed_subnet:
                continue
            results.append(
                {
                    "protocol": answer.protocol,
                    "source_ip": answer.source_ip,
                    "address": answer.address,
                }
            )
            if len(results) >= MAX_NAME_PROBE_ANSWERS:
                break
        return results

    @staticmethod
    def _name_probe_connect(value: Any, name: str) -> ConnectPlan | None:
        """The sensor's connect plan for one lookup, checked field by field.

        Only a client this host's profile has, for the name being looked up,
        with draws in range: the helper builds every byte itself.
        """
        if value is None:
            return None
        plan = ConnectPlan.from_params(value, max_own=MAX_CONNECT_OWN_ADDRESSES)
        if LINUX_WIRE.connect_back.client(plan.kind) is None:
            raise ValueError("connect kind is not used on this host")
        if plan.host not in (name, f"{name}.local"):
            raise ValueError("connect host does not match the probe name")
        return plan

    async def _start_name_listener(self, params: dict[str, Any]) -> dict[str, Any]:
        """Receive mDNS queries on the host network and keep those for ``names``.

        Passive: the receiver joins the mDNS group and never sends. Queries
        from this host and its decoy aliases, and from outside the LAN, are
        dropped here. Calling it again replaces the watch list. The listener's
        id lets the sensor tell when it is talking to a new one: the watch list
        lives only in this process, so a restart loses it. The reply carries
        the digest of the watch list now held, which every read repeats, so
        the sensor can confirm the helper holds the list it sent.
        """
        names = params.get("names")
        if (
            set(params) != {"names"}
            or not isinstance(names, list)
            or len(names) > MAX_WATCHED_NAMES
            or not all(isinstance(name, str) and is_honey_name(name) for name in names)
        ):
            raise ValueError("names must be a list of honey names")
        collector = self._name_collector
        listener_id = self._name_listener_id
        if collector is None or listener_id is None:
            await self._stop_name_listener()
            host_ip = self._host_lan_ip()
            collector = QueryCollector(
                own_addresses=lambda: {host_ip, *self._owned_aliases},
                allowed_network=self.allowed_subnet,
            )
            receiver = MdnsReceiver(collector, interface_ip=host_ip)
            await receiver.start()
            listener_id = secrets.token_hex(16)
            self._name_collector = collector
            self._name_receiver = receiver
            self._name_listener_id = listener_id
        collector.set_names(names)
        _queries, cursor, _dropped = collector.since(0)
        return {"listener": listener_id, "cursor": cursor, "watch": collector.watch}

    def _get_name_queries(self, params: dict[str, Any]) -> dict[str, Any]:
        cursor = params.get("cursor")
        if (
            set(params) != {"cursor"}
            or isinstance(cursor, bool)
            or not isinstance(cursor, int)
            or cursor < 0
        ):
            raise ValueError("cursor must be a non-negative integer")
        if self._name_collector is None:
            return {"queries": [], "cursor": cursor, "listener": None, "watch": None, "dropped": 0}
        collector = self._name_collector
        queries, next_cursor, dropped = collector.since(cursor)
        return {
            "queries": [
                {
                    "name": query.name,
                    "source_ip": query.source_ip,
                    "protocol": query.protocol,
                    "observed_at": query.observed_at,
                    # Seconds since it was received, on this process's clock;
                    # the sensor places that on its own.
                    "age": collector.age(query),
                }
                for query in queries
            ],
            "cursor": next_cursor,
            "listener": self._name_listener_id,
            "watch": self._name_collector.watch,
            "dropped": dropped,
        }

    async def _stop_name_listener(self) -> None:
        if self._name_receiver is not None:
            await self._name_receiver.stop()
        self._name_receiver = None
        self._name_collector = None
        self._name_listener_id = None

    async def _ssdp_msearch(self, params: dict[str, Any]) -> list[dict[str, str]]:
        timeout = self._bounded_timeout(params.get("timeout"))
        from squirrelops_home_sensor.scanner.ssdp_scanner import SSDPScanner

        responses = await SSDPScanner(
            collect_timeout=timeout,
            multicast_interface_ip=self._verified["sensor_ip"] if self._verified else None,
        )._send_msearch_local()
        return [
            {"raw": raw, "source_ip": source_ip}
            for raw, source_ip in responses
            if ipaddress.IPv4Address(source_ip) in self.allowed_subnet
        ]

    def _validated_mdns_registration(
        self,
        params: dict[str, Any],
    ) -> tuple[str, dict[str, Any]]:
        registration_id = params.get("registration_id")
        if (
            not isinstance(registration_id, str)
            or not 1 <= len(registration_id) <= 128
            or not registration_id.replace(":", "").replace("-", "").isalnum()
        ):
            raise ValueError("invalid registration_id")
        virtual_ip = (
            self._host_lan_ip()
            if registration_id == "sensor"
            else self._lan_ip(params.get("virtual_ip"), "virtual_ip")
        )
        port = self._port(params.get("port"), "port")
        service_type = self._service_type(params.get("service_type"))
        hostname = self._host_label(params.get("hostname"), "hostname")
        instance_name = params.get("instance_name")
        if not isinstance(instance_name, str) or not _INSTANCE_RE.fullmatch(instance_name):
            raise ValueError("invalid instance_name")
        properties = params.get("properties", {})
        if not isinstance(properties, dict) or len(properties) > 32:
            raise ValueError("properties must be a bounded object")
        validated_properties: dict[str, str] = {}
        for key, value in properties.items():
            if (
                not isinstance(key, str)
                or not isinstance(value, str)
                or not 1 <= len(key) <= 64
                or len(value) > 256
            ):
                raise ValueError("invalid mDNS property")
            validated_properties[key] = value
        return registration_id, {
            "virtual_ip": virtual_ip,
            "port": port,
            "service_type": service_type,
            "hostname": hostname,
            "instance_name": instance_name,
            "properties": validated_properties,
        }

    async def _publish_mdns(
        self,
        registration_id: str,
        spec: dict[str, Any],
    ) -> None:
        if self._zeroconf is None:
            self._zeroconf = (
                AsyncZeroconf(interfaces=[self._verified["sensor_ip"]])
                if self._verified else AsyncZeroconf()
            )
        existing = self._mdns_services.pop(registration_id, None)
        if existing is not None:
            await self._zeroconf.async_unregister_service(existing)
        sensor = registration_id == "sensor" and spec["service_type"] == "_squirrelops._tcp.local."
        instance = spec["instance_name"]
        # Two default installations can coalesce in a browser's cache even
        # when no conflict was detected during probing. The host label is
        # already public in the SRV record. Keep custom and mimic names.
        if self.native and sensor and instance == "SquirrelOps Home Sensor":
            instance = f"{instance} - {spec['hostname']}"[:63]
        service_name = f"{instance}.{spec['service_type']}"
        info = ServiceInfo(
            type_=spec["service_type"],
            name=service_name,
            addresses=[socket.inet_aton(spec["virtual_ip"])],
            port=spec["port"],
            server=f"{spec['hostname']}.local.",
            properties=spec["properties"],
        )
        await self._zeroconf.async_register_service(info, allow_name_change=sensor)
        if sensor and info.name != service_name:
            logger.info("Resolved a Bonjour name conflict for sensor discovery")
        self._mdns_services[registration_id] = info

    async def _register_mdns(self, params: dict[str, Any]) -> dict[str, bool]:
        registration_id, spec = self._validated_mdns_registration(params)
        registrations = self._mdns_registrations | {registration_id: spec}
        if len(registrations) > MAX_PROTECTED_ENDPOINTS:
            raise ValueError("Too many mDNS registrations")
        self._encode_state(self._state_payload() | {"mdns_registrations": registrations})
        await self._publish_mdns(registration_id, spec)
        self._mdns_registrations = registrations
        self._persist_state()
        return {"success": True}

    async def _unregister_mdns(self, params: dict[str, Any]) -> dict[str, bool]:
        prefix = params.get("registration_prefix")
        if not isinstance(prefix, str) or not 1 <= len(prefix) <= 128:
            raise ValueError("invalid registration prefix")
        matching_keys = {
            key
            for key in (*self._mdns_services, *self._mdns_registrations)
            if key == prefix or key.startswith(f"{prefix}:")
        }
        for key in matching_keys:
            info = self._mdns_services.pop(key, None)
            if info is not None and self._zeroconf is not None:
                await self._zeroconf.async_unregister_service(info)
            self._mdns_registrations.pop(key, None)
        if matching_keys:
            self._persist_state()
        return {"success": True}

    async def _handle(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        request_id: Any = None
        limit = MAX_REQUEST_BYTES
        try:
            peer_uid = self._peer_uid(writer)
            # Do not reserve a request timeout or parse input for other local users.
            # Root still needs the method check below for the health probe.
            if peer_uid not in (self.allowed_uid, 0):
                writer.close()
                with contextlib.suppress(ConnectionError):
                    await writer.wait_closed()
                return
            raw = await asyncio.wait_for(
                reader.readline(),
                timeout=RPC_TIMEOUT_SECONDS,
            )
            if not raw or len(raw) > MAX_REQUEST_BYTES or not raw.endswith(b"\n"):
                raise ValueError("request is empty, incomplete, or too large")
            request = _strict_json_loads(raw)
            request_id = request.get("id")
            if (
                set(request) - {"jsonrpc", "id", "method", "params"}
                or request.get("jsonrpc") != "2.0"
                or not isinstance(request_id, (int, str))
                or isinstance(request_id, bool)
                or not isinstance(request.get("method"), str)
            ):
                raise ValueError("invalid JSON-RPC request")
            params = request.get("params", {})
            if not isinstance(params, dict):
                raise ValueError("params must be an object")
            if peer_uid != self.allowed_uid and not (
                peer_uid == 0 and request["method"] == "ping"
            ):
                raise PermissionError("unauthorized network-helper peer")
            # Ping returns only constants. Discovery can hold the lock longer
            # than the client's two-second availability deadline.
            guard = contextlib.nullcontext() if request["method"] == "ping" else self._dispatch_lock
            async with guard:
                result = await self.dispatch(request["method"], params)
            limit = _reply_limit(request["method"])
            response = {"jsonrpc": "2.0", "id": request_id, "result": result}
        except Exception as exc:
            reason = str(exc) or type(exc).__name__
            code = -32602 if isinstance(exc, ValueError) else -32603
            logger.warning("Network-helper request failed (%d): %s", code, reason)
            response = {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": code, "message": reason},
            }
        try:
            encoded = json.dumps(
                response,
                allow_nan=False,
                separators=(",", ":"),
            ).encode("utf-8") + b"\n"
            if len(encoded) > limit:
                # Never leave the client with a partial JSON document.
                encoded = json.dumps({
                    "jsonrpc": "2.0",
                    "id": request_id if isinstance(request_id, int) else None,
                    "error": {"code": -32603, "message": "network-helper reply too large"},
                }, separators=(",", ":")).encode("utf-8") + b"\n"
            writer.write(encoded)
            await writer.drain()
        except ConnectionError:
            logger.debug("Network helper client disconnected before reply")
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError):
                await writer.wait_closed()

    async def start(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True)
        restored = self._load_state()
        if not restored and self.native:
            # Never install firewall state without a cleanup journal.
            self._persist_state()
        saved_rules = self._mimic_rules
        if (
            # An empty journal can follow a refused clear and failed stop cleanup.
            # Reconcile owned chains before serving, even with no aliases left.
            (self.native and (restored or self._owned_aliases))
            or self._mimic_rules
            or self._protected_endpoints
            or self._classic_listeners
        ) and not await self._sync_forwards():
            raise RuntimeError("could not restore persisted network-helper state")
        if saved_rules != self._mimic_rules:
            self._persist_state()
        for registration_id, spec in self._mdns_registrations.items():
            try:
                await self._publish_mdns(registration_id, spec)
            except Exception as exc:
                logger.warning(
                    "Could not restore mDNS registration %s: %s",
                    registration_id,
                    exc,
                )
        if self.socket_path.exists() or self.socket_path.is_socket():
            self.socket_path.unlink()
        self._server = await asyncio.start_unix_server(
            self._handle,
            path=str(self.socket_path),
            limit=MAX_REQUEST_BYTES,
        )
        # CAP_CHOWN is intentionally absent. The socket is connectable through
        # the dedicated volume, while SO_PEERCRED remains the authorization
        # boundary and accepts only the fixed sensor UID.
        os.chmod(self.socket_path, 0o666)
        if self._verified:
            self._monitor = asyncio.create_task(self._monitor_firewall())
        logger.info("Linux network helper listening on %s", self.socket_path)

    async def stop(self) -> None:
        if self._monitor:
            self._monitor.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._monitor
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        await self._close_lan_bindings()
        with contextlib.suppress(FileNotFoundError):
            self.socket_path.unlink()

    async def _close_lan_bindings(self) -> None:
        await self._stop_name_listener()
        with contextlib.suppress(Exception):
            await self.network_identity.stop()
        # Do not remove aliases or packet-filter state merely because the
        # helper is restarting. The sensor withdraws its own state before a
        # normal stack shutdown; retaining state here keeps a helper-only
        # restart fail-closed and lets start() reconcile from the private
        # journal.
        if self._zeroconf is not None:
            for info in tuple(self._mdns_services.values()):
                with contextlib.suppress(Exception):
                    await self._zeroconf.async_unregister_service(info)
            self._mdns_services.clear()
            with contextlib.suppress(Exception):
                await self._zeroconf.async_close()
            self._zeroconf = None

    async def serve_forever(self, *, handle_sigterm: bool = False) -> None:
        await self.start()
        server = self._server
        if server is None:
            raise RuntimeError("Network helper server did not start")
        loop = asyncio.get_running_loop()
        # A normal systemd stop must withdraw Bonjour records before ExecStopPost.
        # Register only in the standalone service, never on an embedding loop.
        if handle_sigterm:
            loop.add_signal_handler(signal.SIGTERM, server.close)
        try:
            await server.serve_forever()
        except asyncio.CancelledError:
            if not handle_sigterm or server.is_serving():
                raise
        finally:
            if handle_sigterm:
                loop.remove_signal_handler(signal.SIGTERM)
            await self.stop()


async def _healthcheck(socket_path: str) -> int:
    client = LinuxNetworkHelperClient(socket_path)
    return 0 if await client.is_available() else 1


def _server_from_environment() -> LinuxNetworkHelperServer:
    subnet = os.environ.get("SQUIRRELOPS_LAN_SUBNET", "").strip()
    if not subnet:
        raise RuntimeError("SQUIRRELOPS_LAN_SUBNET is required")
    native = os.environ.get("SQUIRRELOPS_NATIVE") == "1"
    if native:
        import pwd
        uid = pwd.getpwnam("squirrelops").pw_uid
    else:
        uid = int(os.environ.get("SQUIRRELOPS_SENSOR_UID", "10001"))
    return LinuxNetworkHelperServer(
        native=native,
        socket_path=os.environ.get(
            "SQUIRRELOPS_NETWORK_HELPER_SOCKET",
            DEFAULT_SOCKET_PATH,
        ),
        allowed_uid=uid,
        allowed_subnet=subnet,
        sensor_ip=os.environ.get("SQUIRRELOPS_SENSOR_BRIDGE_IP", "172.30.0.2"),
        interface=os.environ.get("SQUIRRELOPS_NETWORK_INTERFACE", "auto"),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="SquirrelOps constrained Linux helper")
    parser.add_argument("--healthcheck", action="store_true")
    parser.add_argument("--cleanup", action="store_true")
    args = parser.parse_args(argv)
    socket_path = os.environ.get(
        "SQUIRRELOPS_NETWORK_HELPER_SOCKET",
        DEFAULT_SOCKET_PATH,
    )
    if args.healthcheck:
        return asyncio.run(_healthcheck(socket_path))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    server = _server_from_environment()
    server.operations.native = server.native
    if args.cleanup:
        if not server.native:
            parser.error("cleanup requires native installation")
        asyncio.run(server.cleanup())
        return 0
    server.operations.iptables = firewall_backend()
    context = discover_lan(server.interface)
    if context["subnet"] != str(server.allowed_subnet) or (
        os.environ.get("SQUIRRELOPS_LAN_IP", context["sensor_ip"]) != context["sensor_ip"]
    ):
        raise RuntimeError("Configured network differs from the routed LAN. Check the LAN pin.")
    server.interface = server.operations.interface = context["interface"]
    server._verified = context
    asyncio.run(server.serve_forever(handle_sigterm=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
