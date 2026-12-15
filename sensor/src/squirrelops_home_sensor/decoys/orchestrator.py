"""Decoy orchestrator — selection, deployment, health monitoring, and event handling.

The orchestrator manages classic host listeners, not mimic or deep hosts. It:
- Selects which decoy types to deploy based on discovered network services
- Auto-deploys decoys after the first scan if none exist
- Resumes previously active decoys from the database at startup
- Deploys and tracks decoy instances
- Monitors health and implements the ACTIVE -> RESTARTING -> DEGRADED state machine,
  persisting the shown status and the operator hold so a restart keeps them
- Processes connection events from decoys and publishes to the event bus
- Enforces resource profile limits on max active decoys
"""

from __future__ import annotations

import asyncio
import enum
import ipaddress
import json as json_mod
import logging
import re
import secrets
import socket
import subprocess
import sys
from contextlib import AbstractAsyncContextManager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, runtime_checkable

from clownpeanuts.services.http.nextjs import released_at
from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.decoys.file_times import first_file_time, later_file_time
from squirrelops_home_sensor.decoys.honey_names import (
    database_host,
    draw_honey_name,
    first_label,
    is_honey_name,
    reserved_labels,
    swap_database_host,
    vouched_labels,
)
from squirrelops_home_sensor.decoys.markers import MarkerIndex
from squirrelops_home_sensor.decoys.profile import (
    DecoyProfile,
    EnvTemplate,
    compile_env_template,
    compile_profile,
)
from squirrelops_home_sensor.decoys.types.base import BaseDecoy, DecoyConnectionEvent
from squirrelops_home_sensor.events.attribution import HardwareLookup, source_hardware
from squirrelops_home_sensor.privileged.helper import PrivilegedOperations
from squirrelops_home_sensor.subprocess_security import (
    UntrustedExecutableError,
    trusted_executable,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

_DEV_PORTS = {3000, 3001, 5173, 8000, 8080}
_HA_PORTS = {8123}
_FILE_SHARE_PORTS = {445, 548}
_HA_MDNS_SERVICE = "_home-assistant._tcp"
# A dead listener gets this many automatic restarts, spread evenly over the
# restart window and starting at the failed health check. A listener still
# down after them is retried every _DEGRADED_RETRY_INTERVAL. Neither depends
# on the health check interval.
_RESTART_ATTEMPTS = 3
_RESTART_WINDOW = timedelta(minutes=5)
_DEGRADED_RETRY_INTERVAL = timedelta(minutes=30)
# The monitor wakes for each scheduled retry; this is only the longest it goes
# without looking.
_DEGRADED_SCAN_SECONDS = 300.0
# How soon the monitor looks again at a retry that was due but skipped
# because an operator action held the decoy.
_RETRY_RECHECK_SECONDS = 1.0


class _BindAddressUnavailableError(RuntimeError):
    """Raised when the host has no concrete LAN address for a classic decoy."""


_DECOY_NAMES = {
    "file_share": "Network Share",
    "dev_server": "Dev Server",
    "home_assistant": "Smart Home",
}

# Positive ownership, shared by SQL selection and instance admission. A new
# decoy family must never be adopted merely because it is not a mimic.
_CLASSIC_TYPES = tuple(_DECOY_NAMES)
_CLASSIC_TYPE_FILTER = "decoy_type IN (" + ", ".join("?" for _ in _CLASSIC_TYPES) + ")"


def _require_classic_type(decoy_type: str) -> None:
    if decoy_type not in _CLASSIC_TYPES:
        raise ValueError(f"Unsupported classic decoy type: {decoy_type!r}")


# ---------------------------------------------------------------------------
# Health states
# ---------------------------------------------------------------------------

class DecoyHealth(enum.Enum):
    """Health states for a managed decoy."""

    ACTIVE = "active"
    RESTARTING = "restarting"
    DEGRADED = "degraded"
    STOPPED = "stopped"


# ---------------------------------------------------------------------------
# Decoy record
# ---------------------------------------------------------------------------

class DecoyRecord:
    """Internal tracking record for a deployed decoy.

    Attributes:
        decoy: The BaseDecoy instance.
        health: Current health state.
        failure_count: Consecutive failed automatic restarts (with automatic
            restarts off, the one failed check that degraded it). Only a
            restart that works resets it.
        last_failure_at: When the most recent failure occurred.
        next_retry_at: When a DEGRADED listener is next restarted
            automatically; None while it waits for the operator.
    """

    def __init__(self, decoy: BaseDecoy) -> None:
        self.decoy = decoy
        self.health = DecoyHealth.ACTIVE
        self.failure_count: int = 0
        self.last_failure_at: datetime | None = None
        self.next_retry_at: datetime | None = None


# ---------------------------------------------------------------------------
# Protocols
# ---------------------------------------------------------------------------

class EventTransactionProtocol(Protocol):
    async def publish(self, event_type: str, payload: dict) -> int: ...


@runtime_checkable
class EventBusProtocol(Protocol):
    async def publish(self, event_type: str, payload: dict) -> int: ...

    def transaction(
        self, db: Any = None
    ) -> AbstractAsyncContextManager[EventTransactionProtocol]: ...


@runtime_checkable
class DBProtocol(Protocol):
    """Minimal DB interface for the orchestrator.

    The connection is the sensor's shared one: writes go inside its write
    coordinator's ``transaction()``, which commits them, so the orchestrator
    never commits or rolls back itself.
    """

    async def execute(self, sql: str, parameters: Any = ...) -> Any: ...

    async def executemany(self, sql: str, parameters: Any) -> Any: ...


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _stored_time(when: datetime | None) -> str | None:
    return None if when is None else when.astimezone(UTC).isoformat()


def _loaded_time(raw: str | None) -> datetime | None:
    """A stored ISO time as an aware UTC datetime (legacy rows may say ``Z``)."""
    if not raw:
        return None
    parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _parse_config(raw: str | None) -> dict:
    """Parse a JSON config string from the DB, returning an empty dict on failure."""
    if not raw:
        return {}
    try:
        return json_mod.loads(raw)
    except (json_mod.JSONDecodeError, TypeError):
        return {}


def _route_selected_ip() -> str | None:
    """Return the address selected by the default route, if available."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return str(ipaddress.IPv4Address(sock.getsockname()[0]))
    except (OSError, ValueError):
        return None
    finally:
        sock.close()


def _interface_ipv4_addresses(interface: str) -> list[str]:
    """Enumerate IPv4 addresses for one configured interface in OS order."""
    try:
        if sys.platform == "darwin":
            command = [trusted_executable("ifconfig"), interface]
        else:
            command = [
                trusted_executable("ip"),
                "-4", "-o", "addr", "show", "dev", interface,
            ]
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except UntrustedExecutableError:
        # Still degrades to "no addresses", because a decoy that cannot pick a
        # bind address should not take the sensor down. But an untrusted
        # interface tool is reported, not swallowed with everything else.
        logger.error(
            "Could not enumerate addresses for %s: no trusted interface tool "
            "on this host",
            interface,
            exc_info=True,
        )
        return []
    except (OSError, subprocess.SubprocessError):
        return []
    return re.findall(r"inet (?:addr:)?(\d+\.\d+\.\d+\.\d+)", result.stdout)


def _resolve_bind_address(
    *,
    interface: str,
    excluded_ips: set[str],
    virtual_ip_range_start: int,
    virtual_ip_range_end: int,
) -> str | None:
    """Return a concrete local address for classic decoy listeners.

    Binding classic decoys to ``0.0.0.0`` also exposed them on every mimic
    virtual-IP alias, making those aliases look exactly like the sensor host.
    The configured interface is authoritative, including when a VPN owns the
    global default route. Prefer the route-selected address only if that
    interface actually owns it. Active virtual IPs and
    the configured allocation range are excluded so a classic listener can
    never accidentally bind to a mimic alias.
    """
    def usable(candidate: str | None, *, exclude_virtual_range: bool) -> bool:
        if not candidate or candidate in excluded_ips:
            return False
        try:
            address = ipaddress.IPv4Address(candidate)
        except ValueError:
            return False
        if address.is_unspecified or address.is_loopback or address.is_link_local:
            return False
        host_octet = int(str(address).rsplit(".", 1)[-1])
        return not (
            exclude_virtual_range
            and virtual_ip_range_start <= host_octet <= virtual_ip_range_end
        )

    interface_addresses = _interface_ipv4_addresses(interface)
    routed = _route_selected_ip()
    if routed in interface_addresses and usable(routed, exclude_virtual_range=False):
        return routed
    for candidate in interface_addresses:
        if usable(candidate, exclude_virtual_range=True):
            return candidate
    return None


def _deferred_bind_marker(candidate: str) -> str:
    """Return a non-listening marker instead of preserving an unsafe address."""
    try:
        address = ipaddress.IPv4Address(candidate)
    except ValueError:
        return "0.0.0.0"
    if address.is_unspecified or address.is_loopback or address.is_link_local:
        return "0.0.0.0"
    return str(address)


def _generate_credentials(
    decoy_type: str,
    *,
    password_filename: str = "passwords.txt",
    canary_enabled: bool = False,
    canary_domain: str = "canary.local",
    honey_name: str | None = None,
    env_template: EnvTemplate | None = None,
) -> list:
    """Generate appropriate planted credentials for a decoy type.

    ``honey_name`` is the dev server's planted database host and
    ``env_template`` its ``.env``'s own non-secret values.
    """
    from squirrelops_home_sensor.decoys.credentials import CredentialGenerator

    gen = CredentialGenerator(
        password_filename=password_filename,
        canary_enabled=canary_enabled,
        canary_domain=canary_domain,
    )
    if decoy_type == "file_share":
        creds = gen.generate_passwords_file()
        creds.append(gen.generate_ssh_key())
        return creds
    elif decoy_type == "dev_server":
        if honey_name is None:
            raise ValueError("a dev server's bait needs its honey name")
        if env_template is None:
            raise ValueError("a dev server's bait needs its .env template")
        return [gen.generate_env_file(db_host=honey_name, template=env_template)]
    elif decoy_type == "home_assistant":
        return [gen.generate_ha_token()]
    else:
        return gen.generate_passwords_file()


def _create_decoy_instance(
    decoy_type: str,
    decoy_id: int,
    name: str,
    port: int,
    bind_address: str,
    credentials: list,
    config: dict | None = None,
    *,
    profile: DecoyProfile | None = None,
) -> BaseDecoy:
    """Factory for creating BaseDecoy subclass instances.

    ``profile`` carries every attacker-visible value; the factory never
    invents one, so a decoy cannot be built from source literals by accident.
    """
    _require_classic_type(decoy_type)
    if profile is None:
        raise ValueError("a compiled decoy profile is required")
    from squirrelops_home_sensor.decoys.types.dev_server import DevServerDecoy
    from squirrelops_home_sensor.decoys.types.file_share import FileShareDecoy
    from squirrelops_home_sensor.decoys.types.home_assistant import HomeAssistantDecoy

    if decoy_type == "dev_server":
        return DevServerDecoy(
            decoy_id=decoy_id, name=name, port=port,
            bind_address=bind_address, planted_credentials=credentials,
            profile=profile,
        )
    elif decoy_type == "home_assistant":
        return HomeAssistantDecoy(
            decoy_id=decoy_id, name=name, port=port,
            bind_address=bind_address, planted_credentials=credentials,
            profile=profile,
        )
    else:
        return FileShareDecoy(
            decoy_id=decoy_id, name=name, port=port,
            bind_address=bind_address, planted_credentials=credentials,
            config=config, profile=profile,
        )


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

class DecoyOrchestrator:
    """Manager for classic host-listener lifecycle and health.

    Args:
        event_bus: Event bus for publishing decoy events.
        db: Database interface for persisting decoy state.
        max_decoys: Maximum number of concurrent decoys (from resource profile).
    """

    def __init__(
        self,
        event_bus: EventBusProtocol,
        db: DBProtocol,
        max_decoys: int = 8,
        canary_enabled: bool = False,
        canary_domain: str = "canary.local",
        credential_filename: str = "passwords.txt",
        bind_address: str | None = None,
        interface: str = "en0",
        virtual_ip_range_start: int = 200,
        virtual_ip_range_end: int = 250,
        network_publisher: PrivilegedOperations | None = None,
        deployment_secret: bytes | None = None,
        restart_max_attempts: int = _RESTART_ATTEMPTS,
        restart_window_seconds: int = int(_RESTART_WINDOW.total_seconds()),
        hardware_sighting: HardwareLookup | None = None,
        marker_index: MarkerIndex | None = None,
    ) -> None:
        # Which hardware a recent ARP sweep saw at a connecting address,
        # recorded with each trip as the connection arrives.
        self._hardware_sighting = hardware_sighting
        self._marker_index = marker_index
        # 0 means the operator wants no automatic restarts: a dead listener
        # is marked degraded at its first failed check and held, in its row,
        # for an operator enable or restart. The hold outlives the process.
        if restart_max_attempts < 0:
            raise ValueError("restart_max_attempts must not be negative")
        if restart_window_seconds <= 0:
            raise ValueError("restart_window_seconds must be positive")
        self._restart_max_attempts = restart_max_attempts
        # The restarts after the first are spaced so that every attempt
        # falls inside the window, whatever the health check interval.
        self._restart_spacing = (
            timedelta(seconds=restart_window_seconds) / restart_max_attempts
            if restart_max_attempts
            else None
        )
        # Serializes each decoy's lifecycle: an operator enable, disable, or
        # restart and an automatic health restart never interleave.
        self._decoy_locks: dict[int, asyncio.Lock] = {}
        self._event_bus = event_bus
        self._db = db
        # Seed for every attacker-visible value a classic decoy presents. The
        # sensor passes the install's deployment secret; without one (tests,
        # ad hoc use) a process-local secret keeps the output unpredictable
        # but not stable across restarts, which is why it is logged.
        if deployment_secret is None:
            logger.warning(
                "Classic decoys are using a process-local seed; presentation "
                "will change on restart"
            )
            deployment_secret = secrets.token_bytes(32)
        self._deployment_secret = deployment_secret
        self._credential_load_lock = asyncio.Lock()
        self._max_decoys = max_decoys
        self._canary_enabled = canary_enabled
        self._canary_domain = canary_domain
        self._credential_filename = credential_filename or "passwords.txt"
        self._bind_address = bind_address
        self._interface = interface
        self._virtual_ip_range_start = virtual_ip_range_start
        self._virtual_ip_range_end = virtual_ip_range_end
        self._network_publisher = network_publisher
        self._records: dict[int, DecoyRecord] = {}
        # The event loop that owns this orchestrator. Captured on deploy (which
        # always runs on the loop) so connection callbacks raised on non-loop
        # threads (HTTP-emulator decoys use ThreadingHTTPServer) can schedule
        # the async handler back onto the loop thread-safely.
        self._loop: asyncio.AbstractEventLoop | None = None
        # When each decoy's listener last stopped serving, and when this
        # process started (the previous one served until it exited). A served
        # file whose bytes change is dated after the old bytes were last seen.
        self._started_at = datetime.now(UTC)
        self._stopped_at: dict[int, datetime] = {}

    async def _stop_listener(self, decoy: BaseDecoy) -> None:
        """Stop a classic listener and note when it stopped serving."""
        try:
            await decoy.stop()
        finally:
            self._stopped_at[decoy.decoy_id] = datetime.now(UTC)

    def _last_served(self, decoy_id: int) -> datetime:
        """The latest moment this decoy's current bytes can have been served."""
        record = self._records.get(decoy_id)
        if record is not None and (
            record.decoy.is_running or decoy_id not in self._stopped_at
        ):
            # A listener this process did not stop may still have served
            # until now.
            return datetime.now(UTC)
        return self._stopped_at.get(decoy_id, self._started_at)

    def _profile_for(
        self, decoy_type: str, decoy_id: int, config: dict | None
    ) -> DecoyProfile:
        password_filename = (
            (config or {}).get("password_filename") or self._credential_filename
        )
        return compile_profile(
            self._deployment_secret,
            decoy_type=decoy_type,
            decoy_id=decoy_id,
            password_filename=password_filename,
        )

    async def _get_bind_address(self) -> str:
        """Resolve a concrete non-mimic listener address or fail closed.

        Dynamic results are deliberately not cached. A sensor that starts
        without networking must retry resolution after the LAN returns, and a
        sensor moved between networks must not keep binding an obsolete host
        address.
        """
        if self._bind_address is not None:
            try:
                configured = ipaddress.IPv4Address(self._bind_address)
            except ValueError as exc:
                raise _BindAddressUnavailableError(
                    "Configured classic-decoy bind address is invalid"
                ) from exc
            if (
                configured.is_unspecified
                or configured.is_loopback
                or configured.is_link_local
            ):
                raise _BindAddressUnavailableError(
                    "Configured classic-decoy bind address is not a LAN address"
                )
            return str(configured)
        excluded: set[str] = set()
        try:
            cursor = await self._db.execute(
                "SELECT ip_address FROM virtual_ips WHERE released_at IS NULL"
            )
            excluded = {row["ip_address"] for row in await cursor.fetchall()}
        except Exception:
            logger.warning(
                "Could not load virtual-IP exclusions for decoy binding",
                exc_info=True,
            )
        bind_address = _resolve_bind_address(
            interface=self._interface,
            excluded_ips=excluded,
            virtual_ip_range_start=self._virtual_ip_range_start,
            virtual_ip_range_end=self._virtual_ip_range_end,
        )
        if bind_address is None:
            raise _BindAddressUnavailableError(
                f"No concrete LAN address is available on {self._interface}"
            )
        return bind_address

    async def _defer_bind(self, decoy_id: int, persisted_bind: str) -> None:
        """Keep active intent retryable without claiming an unreachable listener."""
        now = datetime.now(UTC).isoformat()
        async with transaction(self._db):
            await self._db.execute(
                """UPDATE decoys
                   SET status = 'degraded', bind_address = ?, updated_at = ?
                   WHERE id = ?""",
                (_deferred_bind_marker(persisted_bind), now, decoy_id),
            )

    @property
    def max_decoys(self) -> int:
        """Current classic-decoy capacity."""
        return self._max_decoys

    def set_max_decoys(self, max_decoys: int) -> None:
        """Apply a resource-profile capacity to future deployments."""
        if max_decoys < 0:
            raise ValueError("Maximum decoy count cannot be negative")
        self._max_decoys = max_decoys

    async def reconfigure(self, max_decoys: int) -> list[int]:
        """Apply a live profile limit and return decoys stopped by the change."""
        old_max = self._max_decoys
        stopped: list[int] = []
        self.set_max_decoys(max_decoys)
        try:
            cursor = await self._db.execute(
                f"""SELECT id
                   FROM decoys
                   WHERE status IN ('active', 'degraded')
                     AND {_CLASSIC_TYPE_FILTER}
                   ORDER BY id""",
                _CLASSIC_TYPES,
            )
            rows = await cursor.fetchall()
            excess_ids = [row["id"] for row in rows[max_decoys:]]
            if not excess_ids:
                return stopped

            now = datetime.now(UTC).isoformat()
            for decoy_id in excess_ids:
                async with self._decoy_lock(decoy_id):
                    record = self._records.get(decoy_id)
                    if record is not None:
                        if (
                            self._network_publisher is not None
                            and not await self._network_publisher.unpublish_listener(
                                decoy_id
                            )
                        ):
                            raise RuntimeError(
                                f"Could not withdraw classic decoy {decoy_id}"
                            )
                        await self._stop_listener(record.decoy)
                        record.health = DecoyHealth.STOPPED
                    # Each stop is persisted as soon as its listener is down,
                    # in a write transaction of its own: none spans a
                    # listener stop or a withdrawal.
                    async with transaction(self._db):
                        await self._db.execute(
                            "UPDATE decoys SET status = 'stopped', updated_at = ? WHERE id = ?",
                            (now, decoy_id),
                        )
                stopped.append(decoy_id)
            return stopped
        except Exception:
            self._max_decoys = old_max
            for decoy_id in stopped:
                try:
                    await self.enable_decoy(decoy_id)
                except Exception:
                    logger.exception(
                        "Failed to roll back profile stop for decoy %d",
                        decoy_id,
                    )
            raise

    # -----------------------------------------------------------------
    # Selection
    # -----------------------------------------------------------------

    def select_decoys(
        self,
        discovered_services: list[dict],
        mdns_services: set[str],
    ) -> list[dict]:
        """Select decoy types based on discovered network services.

        Examines open ports and mDNS services to decide which decoy types
        are appropriate for the network. Returns a list of candidate dicts
        with 'decoy_type' and suggested port info, trimmed to max_decoys.

        Args:
            discovered_services: List of dicts with 'ip', 'port', 'protocol'.
            mdns_services: Set of mDNS service type strings.

        Returns:
            List of candidate dicts: [{"decoy_type": str, ...}, ...]
        """
        if self._max_decoys == 0:
            return []

        candidates: list[dict] = []
        open_ports = {s["port"] for s in discovered_services}

        # Dev server decoy — if dev ports detected
        if open_ports & _DEV_PORTS:
            candidates.append({"decoy_type": "dev_server"})

        # Home Assistant decoy — if HA mDNS or port 8123
        if _HA_MDNS_SERVICE in mdns_services or (open_ports & _HA_PORTS):
            candidates.append({"decoy_type": "home_assistant"})

        # File share decoy — if SMB/AFP ports detected
        if open_ports & _FILE_SHARE_PORTS:
            candidates.append({"decoy_type": "file_share"})

        # Fallback: deploy a file share if nothing was detected
        if len(candidates) == 0:
            candidates.append({"decoy_type": "file_share"})

        return candidates[: self._max_decoys]

    # -----------------------------------------------------------------
    # Auto-deploy and resume
    # -----------------------------------------------------------------

    async def resume_active(self) -> int:
        """Load and start active decoys from the database.

        Called at startup to resume decoys that were running before the sensor
        was stopped. A listener held for the operator (it died while automatic
        restarts were off) stays down and degraded until they enable or
        restart it. Returns the number of decoys resumed.
        """
        cursor = await self._db.execute(
            f"""SELECT *
               FROM decoys
               WHERE status IN ('active', 'degraded')
                 AND {_CLASSIC_TYPE_FILTER}
               ORDER BY id""",
            _CLASSIC_TYPES,
        )
        rows = await cursor.fetchall()
        if not rows:
            return 0

        resumable_rows = rows[: self._max_decoys]
        excess_rows = rows[self._max_decoys :]
        if excess_rows:
            now = datetime.now(UTC).isoformat()
            async with transaction(self._db):
                await self._db.executemany(
                    "UPDATE decoys SET status = 'stopped', updated_at = ? WHERE id = ?",
                    [(now, row["id"]) for row in excess_rows],
                )
            logger.warning(
                "Stopped %d persisted classic decoys above the current profile limit of %d",
                len(excess_rows),
                self._max_decoys,
            )

        resumed = 0
        for row in resumable_rows:
            if row["held_for_operator"]:
                logger.info(
                    "Classic decoy '%s' (id=%d) stays down: it stopped answering "
                    "while automatic restarts were off and waits for an operator "
                    "restart",
                    row["name"],
                    row["id"],
                )
                continue
            try:
                creds = await self._load_credentials(row["id"])
                config = _parse_config(row["config"])
                bind_address = await self._get_bind_address()
                decoy = _create_decoy_instance(
                    decoy_type=row["decoy_type"],
                    decoy_id=row["id"],
                    name=row["name"],
                    port=row["port"],
                    bind_address=bind_address,
                    credentials=creds,
                    config=config,
                    profile=self._profile_for(row["decoy_type"], row["id"], config),
                )
                await self.deploy_decoy(decoy)
                now = datetime.now(UTC).isoformat()
                async with transaction(self._db):
                    await self._db.execute(
                        """UPDATE decoys
                           SET status = 'active', bind_address = ?, port = ?,
                               failure_count = 0, last_failure_at = NULL, updated_at = ?
                           WHERE id = ?""",
                        (bind_address, decoy.port, now, row["id"]),
                    )
                resumed += 1
            except _BindAddressUnavailableError as exc:
                await self._defer_bind(row["id"], row["bind_address"])
                logger.warning(
                    "Deferred classic decoy '%s' (id=%d): %s",
                    row["name"],
                    row["id"],
                    exc,
                )
            except Exception:
                logger.exception(
                    "Failed to resume decoy '%s' (id=%d)", row["name"], row["id"],
                )
                now = datetime.now(UTC).isoformat()
                async with transaction(self._db):
                    await self._db.execute(
                        "UPDATE decoys SET status = 'stopped', updated_at = ? WHERE id = ?",
                        (now, row["id"]),
                    )

        logger.info("Resumed %d active decoys from database", resumed)
        return resumed

    async def auto_deploy(
        self,
        discovered_services: list[dict],
        mdns_services: set[str] | None = None,
    ) -> int:
        """Auto-deploy decoys based on scan results if none exist.

        Called after each scan cycle. Checks if any decoys exist in the
        database. If none, selects decoy types based on discovered network
        services, creates instances with planted credentials, persists
        to the database, and starts the decoy servers.

        Returns the number of decoys activated, including deferred listeners
        recovered after networking returns.
        """
        recovered = 0
        cursor = await self._db.execute(
            f"""SELECT id
               FROM decoys
               WHERE status = 'degraded' AND held_for_operator = 0
                 AND {_CLASSIC_TYPE_FILTER}
               ORDER BY id""",
            _CLASSIC_TYPES,
        )
        for row in await cursor.fetchall():
            if await self._recover_after_scan(row["id"]):
                recovered += 1

        cursor = await self._db.execute(
            f"SELECT decoy_type, status FROM decoys WHERE {_CLASSIC_TYPE_FILTER}",
            _CLASSIC_TYPES,
        )
        existing_rows = await cursor.fetchall()
        existing_types = {row["decoy_type"] for row in existing_rows}
        active_count = sum(1 for row in existing_rows if row["status"] == "active")
        remaining = self._max_decoys - active_count
        if remaining <= 0:
            return recovered

        candidates = self.select_decoys(discovered_services, mdns_services or set())
        candidates = [
            candidate
            for candidate in candidates
            if candidate["decoy_type"] not in existing_types
        ][:remaining]
        if not candidates:
            return recovered

        deployed = 0
        for candidate in candidates:
            decoy_type = candidate["decoy_type"]
            decoy: BaseDecoy | None = None
            try:
                decoy, now = await self._create_and_persist(decoy_type)
                await self.deploy_decoy(decoy)

                # Update port in DB (may have been OS-assigned from port=0)
                async with transaction(self._db):
                    await self._db.execute(
                        "UPDATE decoys SET port = ?, updated_at = ? WHERE id = ?",
                        (decoy.port, now, decoy.decoy_id),
                    )

                # Publish full status for the app to pick up via WebSocket
                await self._event_bus.publish(
                    "decoy.status_changed",
                    {
                        "id": decoy.decoy_id,
                        "name": decoy.name,
                        "decoy_type": decoy.decoy_type,
                        "bind_address": decoy.bind_address,
                        "port": decoy.port,
                        "status": "active",
                        "connection_count": 0,
                        "credential_trip_count": 0,
                        "created_at": now,
                        "updated_at": now,
                    },
                )
                deployed += 1
            except _BindAddressUnavailableError as exc:
                logger.warning("Deferred auto-deploy of %s decoy: %s", decoy_type, exc)
            except Exception:
                logger.exception("Failed to auto-deploy %s decoy", decoy_type)
                if decoy is not None:
                    now = datetime.now(UTC).isoformat()
                    async with transaction(self._db):
                        await self._db.execute(
                            "UPDATE decoys SET status = 'stopped', updated_at = ? WHERE id = ?",
                            (now, decoy.decoy_id),
                        )

        logger.info(
            "Activated %d classic decoys (%d recovered, %d newly deployed)",
            recovered + deployed,
            recovered,
            deployed,
        )
        return recovered + deployed

    async def _create_and_persist(self, decoy_type: str) -> tuple[BaseDecoy, str]:
        """Create a decoy instance, generate credentials, and persist to DB.

        Returns (decoy_instance, created_at_iso_string).
        """
        _require_classic_type(decoy_type)
        name = _DECOY_NAMES[decoy_type]
        now = datetime.now(UTC).isoformat()
        bind_address = await self._get_bind_address()

        # Build default config per decoy type
        config: dict = {}
        if decoy_type == "file_share":
            config["password_filename"] = self._credential_filename

        # Insert decoy row to get the ID
        async with transaction(self._db):
            cursor = await self._db.execute(
                """INSERT INTO decoys
                   (name, decoy_type, bind_address, port, status, config, created_at, updated_at)
                   VALUES (?, ?, ?, 0, 'active', ?, ?, ?)""",
                (name, decoy_type, bind_address, json_mod.dumps(config), now, now),
            )
        decoy_id = cursor.lastrowid

        # The honey name is keyed on the decoy's ID, so bait is generated
        # once the row exists.
        honey_name = None
        env_template = None
        if decoy_type == "dev_server":
            honey_name = draw_honey_name(
                self._deployment_secret,
                decoy_type=decoy_type,
                decoy_id=decoy_id,
                reserved=await reserved_labels(self._db, seed=self._deployment_secret),
            )
            env_template = compile_env_template(
                self._deployment_secret, decoy_type=decoy_type, decoy_id=decoy_id
            )
        creds = _generate_credentials(
            decoy_type,
            password_filename=self._credential_filename,
            canary_enabled=self._canary_enabled,
            canary_domain=self._canary_domain,
            honey_name=honey_name,
            env_template=env_template,
        )
        profile = self._profile_for(decoy_type, decoy_id, config)
        if profile.framework_version is not None:
            # The dev server dates its .env: written after the framework the
            # project runs on was published, and before it is first served.
            written = first_file_time(released_at(profile.framework_version), datetime.now(UTC))
            creds = [
                replace(cred, modified_at=written) if cred.credential_type == "env_file" else cred
                for cred in creds
            ]

        # Persist planted credentials. Generation (key material included)
        # is done above, outside the write transaction.
        async with transaction(self._db):
            for cred in creds:
                await self._db.execute(
                    """INSERT INTO planted_credentials
                       (credential_type, credential_value, planted_location,
                        decoy_id, canary_hostname, created_at, file_modified_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (cred.credential_type, cred.credential_value,
                     cred.planted_location, decoy_id, cred.canary_hostname, now,
                     _stored_time(cred.modified_at)),
                )

        decoy = _create_decoy_instance(
            decoy_type=decoy_type,
            decoy_id=decoy_id,
            name=name,
            port=0,
            bind_address=bind_address,
            credentials=creds,
            config=config,
            profile=profile,
        )
        return decoy, now

    async def _load_credentials(self, decoy_id: int) -> list:
        """Load bait, repairing legacy keys once without rewriting trip history."""
        async with self._credential_load_lock:
            return await self._load_served_credentials(decoy_id)

    async def _load_served_credentials(self, decoy_id: int) -> list:
        from squirrelops_home_sensor.decoys.credentials import (
            CredentialGenerator,
            GeneratedCredential,
            is_parseable_ssh_key,
        )

        # The rows read and any .env rewrite they decide are one write
        # transaction.
        async with transaction(self._db):
            cursor = await self._db.execute(
                "SELECT * FROM planted_credentials WHERE decoy_id = ? ORDER BY id",
                (decoy_id,),
            )
            rows = list(await cursor.fetchall())
            rows = await self._serve_honey_env(decoy_id, rows)
        credentials = [
            GeneratedCredential(
                credential_type=row["credential_type"],
                credential_value=row["credential_value"],
                planted_location=row["planted_location"],
                canary_hostname=row["canary_hostname"],
                modified_at=_loaded_time(row["file_modified_at"]),
            )
            for row in rows
        ]
        served = []
        invalid_locations = set()
        for credential in credentials:
            if credential.credential_type == "ssh_key" and not await asyncio.to_thread(
                is_parseable_ssh_key, credential.credential_value,
            ):
                invalid_locations.add(credential.planted_location)
            else:
                served.append(credential)
        valid_locations = {
            credential.planted_location for credential in served
            if credential.credential_type == "ssh_key"
        }
        # Replacement keys are generated before the write transaction opens,
        # then stored together.
        replacements = []
        for location in sorted(invalid_locations - valid_locations):
            replacement = await asyncio.to_thread(CredentialGenerator().generate_ssh_key)
            replacements.append(
                GeneratedCredential(
                    credential_type="ssh_key",
                    credential_value=replacement.credential_value,
                    planted_location=location,
                )
            )
        if replacements:
            async with transaction(self._db):
                for credential in replacements:
                    await self._db.execute(
                        """INSERT INTO planted_credentials
                           (credential_type, credential_value, planted_location,
                            decoy_id, created_at)
                           VALUES ('ssh_key', ?, ?, ?, ?)""",
                        (
                            credential.credential_value,
                            credential.planted_location,
                            decoy_id,
                            datetime.now(UTC).isoformat(),
                        ),
                    )
            served.extend(replacements)
            logger.info("Replaced invalid SSH bait for decoy %d; historical rows retained", decoy_id)
        return served

    async def _serve_honey_env(self, decoy_id: int, rows: list) -> list:
        """Serve one ``.env`` per decoy, upgrading bait from earlier releases.

        Earlier releases planted a database host, header, database user and
        name, Redis URL, and Sentry project that every install shared. On the
        first load after upgrade the served ``.env`` takes this decoy's honey
        name and its own drawn values in their place, and nothing else changes:
        same variables, same secrets, same order. The original row stays for
        history and is no longer served. A file with no ``DATABASE_URL`` line
        gets no honey name but still loses the shared values.
        """
        from squirrelops_home_sensor.decoys.credentials import (
            apply_env_template,
            has_legacy_env_template,
        )

        env_rows = [row for row in rows if row["credential_type"] == "env_file"]
        if not env_rows:
            return rows
        current = next(
            (row for row in reversed(env_rows) if is_honey_name(row["canary_hostname"])),
            env_rows[-1],
        )
        retired = {row["id"] for row in env_rows if row["id"] != current["id"]}
        kept = [row for row in rows if row["id"] not in retired]

        value = current["credential_value"]
        host = current["canary_hostname"]
        reasons = []
        move_host = False
        if is_honey_name(host):
            if first_label(host) in await vouched_labels(self._db):
                # An approved device now uses the name, so it moves. The draw
                # skips every planted name, this one included.
                move_host = True
                reasons.append("its honey name is now an approved device's name")
        elif database_host(value) is not None:
            move_host = True
            reasons.append("it had no honey name")
        legacy_template = has_legacy_env_template(value)
        if legacy_template:
            reasons.append("it carried the shared template values")

        type_cursor = await self._db.execute(
            "SELECT decoy_type FROM decoys WHERE id = ?", (decoy_id,)
        )
        decoy_row = await type_cursor.fetchone()
        decoy_type = decoy_row["decoy_type"] if decoy_row is not None else "dev_server"
        if not reasons:
            return await self._date_served_env(decoy_type, decoy_id, kept, current)
        if move_host:
            honey_name = draw_honey_name(
                self._deployment_secret,
                decoy_type=decoy_type,
                decoy_id=decoy_id,
                reserved=await reserved_labels(self._db, seed=self._deployment_secret),
            )
            swapped = swap_database_host(value, honey_name)
            if swapped is not None:
                value, host = swapped, honey_name
        if legacy_template:
            value = apply_env_template(
                value,
                compile_env_template(
                    self._deployment_secret, decoy_type=decoy_type, decoy_id=decoy_id
                ),
            )
        if value == current["credential_value"]:
            return await self._date_served_env(decoy_type, decoy_id, kept, current)
        # New bytes are a newer file: dated after the old file's time and after
        # anyone can last have been served the old bytes.
        previous = _loaded_time(current["file_modified_at"])
        last_served = self._last_served(decoy_id)
        after = last_served if previous is None else max(previous, last_served)
        modified = _stored_time(later_file_time(after, datetime.now(UTC)))
        now = datetime.now(UTC).isoformat()
        async with transaction(self._db):
            insert = await self._db.execute(
                """INSERT INTO planted_credentials
                   (credential_type, credential_value, planted_location,
                    decoy_id, canary_hostname, created_at, file_modified_at)
                   VALUES ('env_file', ?, ?, ?, ?, ?, ?)""",
                (value, current["planted_location"], decoy_id, host, now, modified),
            )
        logger.info(
            "Rewrote decoy %d's .env because %s; original row retained",
            decoy_id,
            " and ".join(reasons),
        )
        replacement = {
            "id": insert.lastrowid,
            "credential_type": "env_file",
            "credential_value": value,
            "planted_location": current["planted_location"],
            "canary_hostname": host,
            "file_modified_at": modified,
        }
        return [replacement if row["id"] == current["id"] else row for row in kept]

    async def _date_served_env(
        self, decoy_type: str, decoy_id: int, rows: list, current: Any
    ) -> list:
        """Give a served ``.env`` written before file times were stored its time.

        The bytes have not changed, so the time is drawn as the file's first:
        after the framework the project runs on was published, and no later
        than when the row was written if that is possible, else now. It is
        stored, so every later load serves the same time.
        """
        if current["file_modified_at"] is not None:
            return rows
        profile = self._profile_for(decoy_type, decoy_id, None)
        if profile.framework_version is None:
            return rows
        released = released_at(profile.framework_version)
        now = datetime.now(UTC)
        written = _loaded_time(current["created_at"]) or now
        latest = written if released < written < now else now
        modified = _stored_time(first_file_time(released, latest))
        async with transaction(self._db):
            await self._db.execute(
                "UPDATE planted_credentials SET file_modified_at = ? WHERE id = ?",
                (modified, current["id"]),
            )
        dated = {key: current[key] for key in current.keys()}
        dated["file_modified_at"] = modified
        return [dated if row["id"] == current["id"] else row for row in rows]

    # -----------------------------------------------------------------
    # Deployment
    # -----------------------------------------------------------------

    async def deploy_decoy(self, decoy: BaseDecoy) -> None:
        """Deploy a decoy: start it, register the connection callback, and track it.

        Args:
            decoy: The BaseDecoy instance to deploy.
        """
        _require_classic_type(decoy.decoy_type)
        # Capture the running loop so threaded decoy callbacks can reach it.
        self._loop = asyncio.get_running_loop()

        if self._marker_index:
            await self._marker_index.refresh(self._db)
            decoy.marker_index = self._marker_index

        # Register connection callback (closure captures decoy identity)
        decoy.on_connection = lambda event, _did=decoy.decoy_id, _dname=decoy.name: self._handle_connection(event, decoy_id=_did, decoy_name=_dname)

        await decoy.start()
        if (
            self._network_publisher is not None
            and not await self._network_publisher.publish_listener(
                decoy.decoy_id,
                decoy.port,
            )
        ):
            await self._stop_listener(decoy)
            raise RuntimeError(
                f"Could not publish classic decoy {decoy.decoy_id}"
            )

        record = DecoyRecord(decoy)
        self._records[decoy.decoy_id] = record

        await self._event_bus.publish(
            "decoy.health_changed",
            {
                "decoy_id": decoy.decoy_id,
                "name": decoy.name,
                "decoy_type": decoy.decoy_type,
                "health": DecoyHealth.ACTIVE.value,
                "port": decoy.port,
            },
        )

        logger.info(
            "Deployed decoy '%s' (id=%d) on port %d",
            decoy.name,
            decoy.decoy_id,
            decoy.port,
        )

    def get_decoy(self, decoy_id: int) -> DecoyRecord | None:
        """Return the DecoyRecord for a given decoy ID, or None."""
        return self._records.get(decoy_id)

    async def self_test_targets(self) -> list[dict]:
        """Where each deployed classic decoy listens, for the tripwire self-test.

        Read-only. The self-test connects to these like any client would;
        this changes nothing a client of the decoy can see.
        """
        targets: list[dict] = []
        for decoy_id, record in list(self._records.items()):
            decoy = record.decoy
            if record.health == DecoyHealth.RESTARTING:
                state, reason = "restarting", "decoy restarting"
            elif record.health != DecoyHealth.ACTIVE or not decoy.is_running:
                state, reason = "unavailable", f"decoy is {record.health.value}"
            else:
                state, reason = "ready", None
            targets.append(
                {
                    "decoy_id": int(decoy_id),
                    "name": decoy.name,
                    "decoy_type": decoy.decoy_type,
                    "connect_host": decoy.bind_address,
                    "connect_port": int(decoy.port),
                    "advertised_host": decoy.bind_address,
                    "advertised_port": int(decoy.port),
                    "state": state,
                    "reason": reason,
                }
            )
        return targets

    async def stop_all(self) -> None:
        """Stop all deployed decoys."""
        for record in self._records.values():
            try:
                if self._network_publisher is not None:
                    await self._network_publisher.unpublish_listener(
                        record.decoy.decoy_id
                    )
                await self._stop_listener(record.decoy)
                record.health = DecoyHealth.STOPPED
            except Exception:
                logger.exception("Error stopping decoy %d", record.decoy.decoy_id)

    # -----------------------------------------------------------------
    # Health monitoring
    # -----------------------------------------------------------------

    def _decoy_lock(self, decoy_id: int) -> asyncio.Lock:
        lock = self._decoy_locks.get(decoy_id)
        if lock is None:
            lock = asyncio.Lock()
            self._decoy_locks[decoy_id] = lock
        return lock

    async def _restart_listener(self, record: DecoyRecord) -> None:
        """Replace a dead listener: withdraw, stop, start, publish again.

        A dead emulator can still hold its socket or its sidecar publication,
        so it is stopped before the new start, the same order as an operator
        restart. Any step that fails raises and counts as a failed restart.
        """
        decoy = record.decoy
        if (
            self._network_publisher is not None
            and not await self._network_publisher.unpublish_listener(decoy.decoy_id)
        ):
            raise RuntimeError(f"Could not withdraw classic decoy {decoy.decoy_id}")
        try:
            await self._stop_listener(decoy)
        except Exception:
            logger.debug(
                "Stopping dead decoy %d before restart failed", decoy.decoy_id,
                exc_info=True,
            )
        await decoy.start()
        if (
            self._network_publisher is not None
            and not await self._network_publisher.publish_listener(
                decoy.decoy_id, decoy.port,
            )
        ):
            await self._stop_listener(decoy)
            raise RuntimeError(f"Could not publish classic decoy {decoy.decoy_id}")

    async def _save_health(
        self,
        decoy: BaseDecoy,
        status: str,
        *,
        failure_count: int,
        last_failure_at: datetime | None,
        held_for_operator: bool = False,
        health_event: dict[str, Any] | None = None,
    ) -> None:
        """Save an automatic degrade or recovery, then announce it.

        The row (status, counters, and any operator hold) and the events that
        announce it, ``health_event`` as ``decoy.health_changed`` and the saved
        row as ``decoy.status_changed``, commit in one transaction and reach
        subscribers only after it. A crash therefore cannot leave clients told
        a listener is down while its row still says to resume it.

        Only a row the operator left running is touched: a decoy they stopped
        stays stopped, and gets no ``decoy.status_changed``. A decoy with no
        row (tests, ad hoc use) is only announced.
        """
        now = datetime.now(UTC).isoformat()
        async with self._event_bus.transaction(self._db) as transaction:
            cursor = await self._db.execute(
                """UPDATE decoys
                   SET status = ?, failure_count = ?, last_failure_at = ?,
                       held_for_operator = ?, updated_at = ?
                   WHERE id = ? AND status IN ('active', 'degraded')""",
                (
                    status,
                    failure_count,
                    None if last_failure_at is None else last_failure_at.isoformat(),
                    int(held_for_operator),
                    now,
                    decoy.decoy_id,
                ),
            )
            if health_event is not None:
                await transaction.publish("decoy.health_changed", health_event)
            if cursor.rowcount == 1:
                payload = await self._status_payload(decoy.decoy_id)
                if payload is not None:
                    await transaction.publish("decoy.status_changed", payload)

    async def _publish_status(self, decoy_id: int) -> None:
        """Push a decoy's saved row to clients as ``decoy.status_changed``."""
        payload = await self._status_payload(decoy_id)
        if payload is not None:
            await self._event_bus.publish("decoy.status_changed", payload)

    async def _status_payload(self, decoy_id: int) -> dict[str, Any] | None:
        """A decoy's saved row as ``decoy.status_changed`` carries it."""
        cursor = await self._db.execute(
            """SELECT id, name, decoy_type, bind_address, port, status,
                      connection_count, credential_trip_count, created_at, updated_at
               FROM decoys WHERE id = ?""",
            (decoy_id,),
        )
        row = await cursor.fetchone()
        if row is None:
            return None
        return {
            "id": int(row["id"]),
            "name": row["name"],
            "decoy_type": row["decoy_type"],
            "bind_address": row["bind_address"],
            "port": int(row["port"]),
            "status": row["status"],
            "connection_count": int(row["connection_count"]),
            "credential_trip_count": int(row["credential_trip_count"]),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    async def check_health(self) -> None:
        """Check every ACTIVE decoy and restart a dead listener.

        State machine:
            ACTIVE -> health check fails -> RESTARTING, restarted at once
            restart works -> ACTIVE
            restart fails -> DEGRADED, saved and pushed to clients, and retried
            by ``check_degraded``: up to ``restart_max_attempts`` restarts in
            all, spread over ``restart_window_seconds``, then every 30 minutes
            until one works -> ACTIVE, saved and pushed

        A listener whose last restart failed is never shown as active, and
        the failures counted are consecutive failed restarts, so the
        threshold is reached whatever the check interval.

        With ``restart_max_attempts`` 0 a dead listener is not restarted: it
        is DEGRADED and held, in its row, until an operator enable or
        restart, across sensor restarts too.

        A decoy whose lifecycle an operator action currently holds is skipped:
        a listener being stopped on purpose looks dead and must not be revived.
        """
        for decoy_id, record in list(self._records.items()):
            lock = self._decoy_lock(decoy_id)
            if lock.locked():
                continue
            async with lock:
                if (
                    self._records.get(decoy_id) is not record
                    or record.health != DecoyHealth.ACTIVE
                ):
                    continue
                try:
                    healthy = await record.decoy.health_check()
                except Exception:
                    logger.exception("Health check of decoy %d raised", decoy_id)
                    healthy = False
                if healthy:
                    continue
                await self._recover_unhealthy(record)

    async def _recover_unhealthy(self, record: DecoyRecord) -> None:
        now = datetime.now(UTC)
        decoy = record.decoy
        if self._restart_max_attempts == 0:
            logger.warning(
                "Decoy '%s' (id=%d) health check failed; automatic restarts are "
                "off (restart_max_attempts is 0), so it waits for an operator "
                "restart",
                decoy.name,
                decoy.decoy_id,
            )
            await self._hold_for_operator(record, now)
            return
        logger.warning(
            "Decoy '%s' (id=%d) health check failed, attempting restart",
            decoy.name,
            decoy.decoy_id,
        )
        await self._attempt_restart(record, now)

    async def _attempt_restart(self, record: DecoyRecord, now: datetime) -> None:
        """One automatic restart, with its result saved and pushed."""
        record.health = DecoyHealth.RESTARTING
        try:
            await self._restart_listener(record)
        except Exception:
            await self._note_failed_restart(record, now)
            return
        await self._note_restarted(record)

    async def _note_failed_restart(self, record: DecoyRecord, now: datetime) -> None:
        """Count a failed restart, show the listener degraded, schedule the next.

        Called from inside the handler of the failed attempt, so the log
        carries its exception.
        """
        decoy = record.decoy
        # The first failure since the listener was last active; each retry
        # passes through RESTARTING, so the state alone cannot say.
        newly_degraded = record.failure_count == 0
        record.health = DecoyHealth.DEGRADED
        record.failure_count += 1
        record.last_failure_at = now
        if self._restart_spacing is None:
            # Automatic restarts are off; only an operator brings it back.
            record.next_retry_at = None
        elif record.failure_count < self._restart_max_attempts:
            record.next_retry_at = now + self._restart_spacing
        else:
            record.next_retry_at = now + _DEGRADED_RETRY_INTERVAL
        logger.error(
            "Decoy '%s' (id=%d) restart failed (%d consecutive of %d attempts); "
            "next retry %s",
            decoy.name,
            decoy.decoy_id,
            record.failure_count,
            self._restart_max_attempts,
            "waits for an operator restart"
            if record.next_retry_at is None
            else f"at {record.next_retry_at.isoformat()}",
            exc_info=True,
        )
        await self._save_health(
            decoy,
            "degraded",
            failure_count=record.failure_count,
            last_failure_at=now,
            held_for_operator=record.next_retry_at is None,
            health_event=(
                {
                    "decoy_id": decoy.decoy_id,
                    "name": decoy.name,
                    "health": DecoyHealth.DEGRADED.value,
                    "failure_count": record.failure_count,
                }
                if newly_degraded
                else None
            ),
        )

    async def _note_restarted(self, record: DecoyRecord) -> None:
        """An automatic restart worked: the listener is active again."""
        decoy = record.decoy
        was_degraded = record.failure_count > 0
        record.health = DecoyHealth.ACTIVE
        record.failure_count = 0
        record.last_failure_at = None
        record.next_retry_at = None
        logger.info(
            "Decoy '%s' (id=%d) restarted successfully", decoy.name, decoy.decoy_id,
        )
        if not was_degraded:
            # Never shown degraded: the restart happened within the check.
            return
        await self._save_health(
            decoy,
            "active",
            failure_count=0,
            last_failure_at=None,
            health_event={
                "decoy_id": decoy.decoy_id,
                "name": decoy.name,
                "health": DecoyHealth.ACTIVE.value,
            },
        )

    async def _hold_for_operator(self, record: DecoyRecord, now: datetime) -> None:
        """Leave a dead listener down for the operator, saved in its row."""
        decoy = record.decoy
        record.health = DecoyHealth.DEGRADED
        record.failure_count = 1
        record.last_failure_at = now
        record.next_retry_at = None
        await self._save_health(
            decoy,
            "degraded",
            failure_count=record.failure_count,
            last_failure_at=now,
            held_for_operator=True,
            health_event={
                "decoy_id": decoy.decoy_id,
                "name": decoy.name,
                "health": DecoyHealth.DEGRADED.value,
                "failure_count": record.failure_count,
            },
        )

    def next_retry_at(self) -> datetime | None:
        """When the next scheduled automatic restart is due, if any."""
        due = [
            record.next_retry_at
            for record in self._records.values()
            if record.health == DecoyHealth.DEGRADED and record.next_retry_at is not None
        ]
        return min(due, default=None)

    async def check_degraded(self) -> None:
        """Restart each DEGRADED listener whose scheduled retry is due.

        A listener held for the operator has no scheduled retry and is left
        alone.
        """
        for decoy_id, record in list(self._records.items()):
            if record.health != DecoyHealth.DEGRADED:
                continue
            lock = self._decoy_lock(decoy_id)
            if lock.locked():
                continue
            async with lock:
                if (
                    self._records.get(decoy_id) is not record
                    or record.health != DecoyHealth.DEGRADED
                    or record.next_retry_at is None
                ):
                    continue
                now = datetime.now(UTC)
                if now < record.next_retry_at:
                    continue
                logger.info(
                    "Retrying degraded decoy '%s' (id=%d) after %d failed restarts",
                    record.decoy.name,
                    decoy_id,
                    record.failure_count,
                )
                await self._attempt_restart(record, now)

    # -----------------------------------------------------------------
    # Manual restart
    # -----------------------------------------------------------------

    async def restart_decoy(self, decoy_id: int) -> bool:
        """Actually restart a classic decoy listener from persisted config.

        An operator action: it releases a hold left by a failed health check
        while automatic restarts are off.
        """
        async with self._decoy_lock(decoy_id):
            await self._release_hold(decoy_id)
            return await self._restart_decoy(decoy_id)

    async def _restart_decoy(self, decoy_id: int) -> bool:
        record = self._records.get(decoy_id)
        if record is not None:
            try:
                if (
                    self._network_publisher is not None
                    and not await self._network_publisher.unpublish_listener(decoy_id)
                ):
                    return False
                await self._stop_listener(record.decoy)
                record.health = DecoyHealth.STOPPED
            except Exception:
                logger.exception("Failed to stop decoy %d before restart", decoy_id)
                return False
        return await self._enable_decoy(decoy_id)

    async def enable_decoy(self, decoy_id: int) -> bool:
        """Start a classic decoy from its persisted row.

        An operator action: it releases a hold left by a failed health check
        while automatic restarts are off. If the listener cannot bind yet it
        is deferred like any other and started once networking returns.
        """
        async with self._decoy_lock(decoy_id):
            await self._release_hold(decoy_id)
            return await self._enable_decoy(decoy_id)

    async def _release_hold(self, decoy_id: int) -> None:
        async with transaction(self._db):
            cursor = await self._db.execute(
                "UPDATE decoys SET held_for_operator = 0 WHERE id = ? AND held_for_operator = 1",
                (decoy_id,),
            )
        if cursor.rowcount:
            logger.info("Operator released the restart hold on decoy %d", decoy_id)

    async def _recover_after_scan(self, decoy_id: int) -> bool:
        """Start a degraded listener after a network scan.

        This brings back a listener that could not bind while networking was
        down, and retries one whose automatic restarts failed (with a fresh
        bind address). A listener held for the operator is left alone.
        """
        async with self._decoy_lock(decoy_id):
            cursor = await self._db.execute(
                "SELECT status, held_for_operator FROM decoys WHERE id = ?",
                (decoy_id,),
            )
            row = await cursor.fetchone()
            if row is None or row["status"] != "degraded" or row["held_for_operator"]:
                return False
            return await self._enable_decoy(decoy_id, after_scan=True)

    async def _enable_decoy(self, decoy_id: int, *, after_scan: bool = False) -> bool:
        cursor = await self._db.execute(
            f"SELECT * FROM decoys WHERE id = ? AND {_CLASSIC_TYPE_FILTER}",
            (decoy_id, *_CLASSIC_TYPES),
        )
        row = await cursor.fetchone()
        if row is None:
            return False

        record = self._records.get(decoy_id)
        if (
            record is not None
            and record.health == DecoyHealth.ACTIVE
            and record.decoy.is_running
        ):
            return True

        cursor = await self._db.execute(
            f"""SELECT COUNT(*)
               FROM decoys
               WHERE status = 'active' AND {_CLASSIC_TYPE_FILTER} AND id != ?""",
            (*_CLASSIC_TYPES, decoy_id),
        )
        active_count = (await cursor.fetchone())[0]
        if active_count >= self._max_decoys:
            logger.warning(
                "Cannot enable decoy %d: profile limit %d is reached",
                decoy_id,
                self._max_decoys,
            )
            return False

        try:
            bind_address = await self._get_bind_address()
        except _BindAddressUnavailableError as exc:
            if row["status"] in ("active", "degraded"):
                await self._defer_bind(decoy_id, row["bind_address"])
            logger.warning("Deferred enable of classic decoy %d: %s", decoy_id, exc)
            return False

        creds = await self._load_credentials(decoy_id)
        config = _parse_config(row["config"])
        decoy = _create_decoy_instance(
            decoy_type=row["decoy_type"],
            decoy_id=decoy_id,
            name=row["name"],
            port=row["port"],
            bind_address=bind_address,
            credentials=creds,
            config=config,
            profile=self._profile_for(row["decoy_type"], decoy_id, config),
        )

        try:
            await self.deploy_decoy(decoy)
        except Exception:
            if (
                after_scan
                and record is not None
                and record.health == DecoyHealth.DEGRADED
                and record.next_retry_at is not None
            ):
                # Still on its automatic restart schedule: a failed retry,
                # not a stop. It stays degraded and is retried.
                await self._note_failed_restart(record, datetime.now(UTC))
                return False
            logger.exception("Failed to enable classic decoy %d", decoy_id)
            now = datetime.now(UTC).isoformat()
            async with transaction(self._db):
                await self._db.execute(
                    "UPDATE decoys SET status = 'stopped', updated_at = ? WHERE id = ?",
                    (now, decoy_id),
                )
            return False

        now = datetime.now(UTC).isoformat()
        async with transaction(self._db):
            await self._db.execute(
                """UPDATE decoys
                   SET status = 'active', bind_address = ?, port = ?,
                       failure_count = 0, last_failure_at = NULL,
                       held_for_operator = 0, updated_at = ?
                   WHERE id = ?""",
                (bind_address, decoy.port, now, decoy_id),
            )
        if after_scan:
            # No operator request is waiting on this result, so tell clients.
            await self._publish_status(decoy_id)
        return True

    async def disable_decoy(self, decoy_id: int) -> bool:
        """Stop a classic decoy listener and preserve it for later enable."""
        async with self._decoy_lock(decoy_id):
            return await self._disable_decoy(decoy_id)

    async def _disable_decoy(self, decoy_id: int) -> bool:
        cursor = await self._db.execute(
            f"SELECT id FROM decoys WHERE id = ? AND {_CLASSIC_TYPE_FILTER}",
            (decoy_id, *_CLASSIC_TYPES),
        )
        if await cursor.fetchone() is None:
            return False

        record = self._records.get(decoy_id)
        if record is not None:
            try:
                if (
                    self._network_publisher is not None
                    and not await self._network_publisher.unpublish_listener(decoy_id)
                ):
                    return False
                await self._stop_listener(record.decoy)
            except Exception:
                logger.exception("Failed to stop classic decoy %d", decoy_id)
                return False
            record.health = DecoyHealth.STOPPED

        now = datetime.now(UTC).isoformat()
        async with transaction(self._db):
            await self._db.execute(
                """UPDATE decoys
                   SET status = 'stopped', held_for_operator = 0, updated_at = ?
                   WHERE id = ?""",
                (now, decoy_id),
            )
        return True

    # -----------------------------------------------------------------
    # Connection handling
    # -----------------------------------------------------------------

    def _handle_connection(self, event: DecoyConnectionEvent, *, decoy_id: int | None = None, decoy_name: str | None = None) -> None:
        """Process a connection event from a decoy.

        Publishes decoy.trip for all connections, and additionally
        decoy.credential_trip if a planted credential was detected.
        Runs event publishing in a fire-and-forget task.

        This is invoked synchronously from the decoy's connection callback,
        which for HTTP-emulator decoys runs on a ThreadingHTTPServer worker
        thread with no event loop. We therefore schedule the async handler
        onto the captured orchestrator loop with run_coroutine_threadsafe,
        which is safe to call from any thread (including the loop thread).
        """
        loop = self._loop
        if loop is None:
            logger.error(
                "Decoy connection received before orchestrator loop was captured; "
                "dropping trip (decoy_id=%s, decoy_name=%s)",
                decoy_id,
                decoy_name,
            )
            return
        # Who was behind the address now, before the trip waits for the loop.
        hardware = source_hardware(self._hardware_sighting, event.source_ip)
        asyncio.run_coroutine_threadsafe(
            self._async_handle_connection(
                event, decoy_id=decoy_id, decoy_name=decoy_name, hardware=hardware
            ),
            loop,
        )

    async def _async_handle_connection(
        self,
        event: DecoyConnectionEvent,
        *,
        decoy_id: int | None = None,
        decoy_name: str | None = None,
        hardware: dict[str, Any] | None = None,
    ) -> None:
        """Async handler for connection events."""
        attribution = {"source_hardware": hardware} if hardware is not None else {}
        # Publish decoy.trip for every connection
        await self._event_bus.publish(
            "decoy.trip",
            {
                "source_ip": event.source_ip,
                "source_port": event.source_port,
                "dest_port": event.dest_port,
                "protocol": event.protocol,
                "request_path": event.request_path,
                "credential_used": event.credential_used,
                "intruder_intent": event.intruder_intent,
                "narrative_stage": event.narrative_stage,
                "interaction_type": event.interaction_type,
                "timestamp": event.timestamp.isoformat(),
                "decoy_id": decoy_id,
                "decoy_name": decoy_name,
                **attribution,
            },
        )

        # If credential was detected, publish credential_trip
        if event.credential_used is not None:
            await self._event_bus.publish(
                "decoy.credential_trip",
                {
                    "source_ip": event.source_ip,
                    "source_port": event.source_port,
                    "dest_port": event.dest_port,
                    "credential_used": event.credential_used,
                    "request_path": event.request_path,
                    "intruder_intent": event.intruder_intent,
                    "narrative_stage": event.narrative_stage,
                    "interaction_type": event.interaction_type,
                    "timestamp": event.timestamp.isoformat(),
                    "detection_method": "decoy_http",
                    "decoy_id": decoy_id,
                    "decoy_name": decoy_name,
                    **attribution,
                },
            )


class DecoyHealthMonitor:
    """Run ``check_health`` and ``check_degraded`` on a schedule.

    The first health check runs one interval after start, since startup has
    just resumed every decoy. ``check_degraded`` runs when the orchestrator's
    next scheduled restart is due, and at least every ``degraded_interval``.
    An exception in one check is logged and the schedule continues.
    """

    def __init__(
        self,
        orchestrator: DecoyOrchestrator,
        *,
        interval: float,
        degraded_interval: float = _DEGRADED_SCAN_SECONDS,
    ) -> None:
        if interval <= 0 or degraded_interval <= 0:
            raise ValueError("Health check intervals must be positive")
        self._orchestrator = orchestrator
        self._interval = float(interval)
        self._degraded_interval = float(degraded_interval)
        self._task: asyncio.Task[None] | None = None

    @property
    def interval(self) -> float:
        return self._interval

    @property
    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    async def start(self) -> None:
        if not self.running:
            self._task = asyncio.create_task(self._run(), name="decoy-health-monitor")

    async def stop(self) -> None:
        task, self._task = self._task, None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    async def _guarded(self, label: str, check) -> None:
        try:
            await check()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Scheduled decoy %s failed", label)

    def _seconds_to_next_retry(self) -> float | None:
        retry_at = self._orchestrator.next_retry_at()
        if retry_at is None:
            return None
        return max(0.0, (retry_at - datetime.now(UTC)).total_seconds())

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        next_health = loop.time() + self._interval
        next_degraded = loop.time() + self._degraded_interval
        last_degraded_pass = float("-inf")
        while True:
            wake = min(next_health, next_degraded)
            retry_in = self._seconds_to_next_retry()
            if retry_in is not None:
                # A retry still due right after a pass is one an operator
                # action is holding; look again shortly rather than spin.
                wake = min(
                    wake,
                    max(loop.time() + retry_in, last_degraded_pass + _RETRY_RECHECK_SECONDS),
                )
            await asyncio.sleep(max(0.0, wake - loop.time()))
            now = loop.time()
            if now >= next_health:
                await self._guarded("health check", self._orchestrator.check_health)
                next_health = loop.time() + self._interval
            if now >= next_degraded or self._seconds_to_next_retry() == 0.0:
                await self._guarded("degraded recovery", self._orchestrator.check_degraded)
                last_degraded_pass = loop.time()
                next_degraded = last_degraded_pass + self._degraded_interval
