"""Lifecycle owner for the isolated Studio Mini deep-decoy host."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import logging
import os
import secrets
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from squirrelops_home_sensor.db.coordinator import transaction
from squirrelops_home_sensor.decoys.deep.ai_workbench import AIWorkbenchDecoy
from squirrelops_home_sensor.decoys.deep.campaign_store import (
    GradingExclusion,
    NarrativeStore,
)
from squirrelops_home_sensor.decoys.deep.guest_runtime import (
    GuestAuthenticationTelemetry,
    GuestConnectionTelemetry,
    GuestRuntimeController,
)
from squirrelops_home_sensor.decoys.deep.narrative import InteractionEvidence
from squirrelops_home_sensor.decoys.deep.persona import (
    StudioMiniPersona,
    build_studio_mini_persona,
)
from squirrelops_home_sensor.decoys.types.base import DecoyConnectionEvent
from squirrelops_home_sensor.events.attribution import HardwareLookup, source_hardware

logger = logging.getLogger(__name__)

DEEP_SECRET_KEY = "decoys.deep.studio_mini_secret"
DEFAULT_RUNTIME_PATH = Path(
    "/Applications/SquirrelOps Home.app/Contents/Library/Helpers/"
    "com.squirrelops.deception-guest"
)
DEFAULT_GUEST_BUNDLE = Path(
    "/Applications/SquirrelOps Home.app/Contents/Resources/DeceptionGuest"
)

_SERVICES = (
    (445, "smb", "Time Machine and Office Shares", True),
    (22, "ssh", "Remote Login", False),
    (11434, "http", "Ollama", False),
    (1234, "http", "Local Inference API", False),
    (8765, "http", "Studio Build Tools MCP", False),
)
_AI_SURFACES = (
    (11434, "ollama"),
    (1234, "openai"),
    (8765, "mcp"),
)


async def load_deployment_secret(secret_store: Any) -> bytes | None:
    """Read the stable persona seed from encrypted storage, or None if unset."""
    encoded = await secret_store.get(DEEP_SECRET_KEY)
    if encoded is None:
        return None
    try:
        value = base64.urlsafe_b64decode(encoded.encode("ascii"))
    except (ValueError, UnicodeError) as exc:
        raise RuntimeError("Stored deep-decoy persona seed is invalid") from exc
    if len(value) != 32:
        raise RuntimeError("Stored deep-decoy persona seed has an invalid length")
    return value


async def load_or_create_deployment_secret(secret_store: Any) -> bytes:
    """Load the stable persona seed from encrypted storage, creating it once."""
    existing = await load_deployment_secret(secret_store)
    if existing is not None:
        return existing

    value = secrets.token_bytes(32)
    await secret_store.set(DEEP_SECRET_KEY, base64.urlsafe_b64encode(value).decode("ascii"))
    return value


@dataclass
class _ActiveDeepHost:
    primary_id: int
    host_id: int
    virtual_ip: str
    service_ids: dict[int, int]
    guest: Any
    ai_services: list[AIWorkbenchDecoy]
    backend_ports: dict[int, int]


class DeepDecoyOrchestrator:
    """Publish one coherent real-protocol host under a protected virtual IP."""

    def __init__(
        self,
        *,
        db: Any,
        event_bus: Any,
        ip_manager: Any,
        port_forward_manager: Any,
        mdns_advertiser: Any,
        backend_bind_address_for: Callable[[str], str],
        deployment_secret: bytes,
        runtime_path: Path = DEFAULT_RUNTIME_PATH,
        guest_bundle: Path = DEFAULT_GUEST_BUNDLE,
        state_dir: Path | None = None,
        trusted_uids: set[int] | None = None,
        guest_factory: Callable[..., Any] = GuestRuntimeController,
        ai_factory: Callable[..., AIWorkbenchDecoy] = AIWorkbenchDecoy,
        grading_exclusion: GradingExclusion | None = None,
        hardware_sighting: HardwareLookup | None = None,
    ) -> None:
        if len(deployment_secret) < 32:
            raise ValueError("Deep-decoy deployment secret must be at least 32 bytes")
        self._db = db
        self._event_bus = event_bus
        self._ip_manager = ip_manager
        self._port_forward = port_forward_manager
        self._mdns = mdns_advertiser
        self._backend_bind_address_for = backend_bind_address_for
        self._deployment_secret = deployment_secret
        # Keeps the sensor's own self-test probes out of campaign grading. It
        # only decides whether the advanced state is saved, never the state a
        # response is built from; see NarrativeStore.
        self._grading_exclusion = grading_exclusion
        # Which hardware a recent ARP sweep saw at a connecting address,
        # recorded with each trip as its telemetry arrives.
        self._hardware_sighting = hardware_sighting
        self._runtime_path = runtime_path
        self._guest_bundle = guest_bundle
        self._state_dir = state_dir or (
            Path(os.environ.get("TMPDIR", "/tmp")) / "squirrelops-deception-guest"
        )
        self._trusted_uids = trusted_uids
        self._guest_factory = guest_factory
        self._ai_factory = ai_factory
        self._active: _ActiveDeepHost | None = None
        self._mdns_degraded = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._lifecycle_lock = asyncio.Lock()
        self._startup_status = "starting"
        self._failure_reason: str | None = None
        self._next_retry_at = 0.0
        self._shutting_down = False

    @property
    def is_active(self) -> bool:
        return self._active is not None

    @property
    def active_virtual_ip(self) -> str | None:
        return None if self._active is None else self._active.virtual_ip

    @property
    def active_count(self) -> int:
        return 1 if self.diagnostics["status"] == "active" else 0

    @property
    def diagnostics(self) -> dict[str, str | None]:
        """Authenticated operator evidence, including failure before any DB row exists."""
        if self._active is not None:
            status = self.effective_status(self._active.primary_id, "active")
            return {"status": status, "reason": None if status == "active" else (
                "Studio services or Bonjour publication are incomplete."
            )}
        return {"status": self._startup_status, "reason": self._failure_reason}

    def _failed(self, reason: str) -> bool:
        self._startup_status = "degraded"
        self._failure_reason = reason
        return False

    async def reconcile(self) -> bool:
        """Retry enabled unavailable hosts on a later scan, never intentional stops."""
        if self._shutting_down:
            return False
        if self._active is not None:
            return self.diagnostics["status"] == "active"
        if time.monotonic() < self._next_retry_at:
            return False
        return await self.start()

    def effective_status(self, decoy_id: int, persisted_status: str) -> str:
        """Overlay runtime and Bonjour truth without changing restart intent."""
        active = self._active
        if persisted_status != "active":
            return persisted_status
        if active is None or decoy_id not in active.service_ids.values():
            return "degraded"
        if not active.guest.is_running:
            return "degraded"
        if any(not service.is_running for service in active.ai_services):
            return "degraded"
        if self._mdns_degraded:
            return "degraded"
        return persisted_status

    async def self_test_targets(self) -> list[dict[str, Any]]:
        """Where the Studio Build Mac's synthetic API listeners are, for the self-test.

        Read-only, and only the AI workbench surfaces: an SSH or SMB login
        self-test needs its own deception review first. A probe is kept out
        of campaign grading by the exclusion this orchestrator was given.
        """
        active = self._active
        if active is None:
            return []
        busy = self._lifecycle_lock.locked()
        bind_address = self._backend_bind_address_for(active.virtual_ip)
        targets: list[dict[str, Any]] = []
        for advertised_port, _surface in _AI_SURFACES:
            service_id = active.service_ids.get(advertised_port)
            if service_id is None:
                continue
            backend_port = active.backend_ports.get(advertised_port, 0)
            if busy:
                state, reason = "restarting", "decoy restarting"
            elif self.effective_status(service_id, "active") != "active":
                state, reason = "unavailable", "Studio services or Bonjour publication are incomplete"
            elif not backend_port:
                state, reason = "unavailable", "listener has no bound port"
            else:
                state, reason = "ready", None
            targets.append(
                {
                    "decoy_id": int(service_id),
                    "name": "Studio Build Mac",
                    "decoy_type": "deep",
                    "connect_host": bind_address,
                    "connect_port": int(backend_port),
                    "advertised_host": active.virtual_ip,
                    "advertised_port": int(advertised_port),
                    "state": state,
                    "reason": reason,
                }
            )
        return targets

    def _schedule(self, coroutine: Any) -> None:
        loop = self._loop
        if loop is None or loop.is_closed():
            logger.error("Deep-decoy event arrived outside its lifecycle loop")
            coroutine.close()
            return
        try:
            running_loop = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None
        if loop is running_loop:
            loop.create_task(coroutine)
        else:
            asyncio.run_coroutine_threadsafe(coroutine, loop)

    async def start(self) -> bool:
        """Resume an active host or provision the first Studio Mini."""
        async with self._lifecycle_lock:
            if self._shutting_down:
                return False
            if self._active is not None:
                return self.diagnostics["status"] == "active"
            self._next_retry_at = time.monotonic() + 60.0
            self._loop = asyncio.get_running_loop()
            cursor = await self._db.execute(
                """SELECT d.*, h.id AS deep_host_id
                   FROM decoys d
                   JOIN decoy_hosts h ON h.id = d.host_id
                   WHERE d.decoy_type = 'deep'
                     AND d.is_primary = 1
                     AND d.retired_at IS NULL
                   ORDER BY d.id
                   LIMIT 1"""
            )
            row = await cursor.fetchone()
            if row is None:
                return await self._provision()
            if row["status"] == "stopped":
                # Only an operator stop is intent. A persisted "degraded" row
                # is a host that should run but failed, so it is retried.
                self._startup_status = "stopped"
                self._failure_reason = None
                return False
            return await self._activate_existing(row)

    async def _provision(self) -> bool:
        allocated = await self._ip_manager.allocate_verified(1)
        if len(allocated) != 1:
            logger.warning("Deep decoy could not obtain a verified virtual IP")
            return self._failed("No verified virtual IP is available. Startup will retry on a later network scan.")
        virtual_ip = allocated[0]
        created_at = datetime.now(UTC)
        persona = build_studio_mini_persona(self._deployment_secret, created_at)
        now = created_at.isoformat()
        service_ids: dict[int, int] = {}
        try:
            # The host, its services, and their credentials are one write
            # transaction: a failure leaves none of them.
            async with transaction(self._db):
                host_cursor = await self._db.execute(
                    """INSERT INTO decoy_hosts
                           (hostname, bind_address, created_at, updated_at)
                       VALUES (?, ?, ?, ?)""",
                    (persona.hostname, virtual_ip, now, now),
                )
                if host_cursor.lastrowid is None:
                    raise RuntimeError("Deep-decoy host insert did not return an ID")
                host_id = int(host_cursor.lastrowid)
                for port, protocol, service_name, primary in _SERVICES:
                    config = json.dumps(
                        {
                            "persona_id": persona.persona_id,
                            "persona_created_at": now,
                            "release": "2.1",
                        },
                        separators=(",", ":"),
                    )
                    cursor = await self._db.execute(
                        """INSERT INTO decoys
                               (name, decoy_type, bind_address, port, status, config,
                                created_at, updated_at, host_id, protocol,
                                service_name, is_primary)
                           VALUES (?, 'deep', ?, ?, 'active', ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            persona.display_name,
                            virtual_ip,
                            port,
                            config,
                            now,
                            now,
                            host_id,
                            protocol,
                            service_name,
                            1 if primary else 0,
                        ),
                    )
                    if cursor.lastrowid is None:
                        raise RuntimeError("Deep-decoy service insert did not return an ID")
                    service_ids[port] = int(cursor.lastrowid)
                primary_id = service_ids[445]
                credentials = (
                    (service_ids[22], "password", persona.login_password, "SSH buildbot login"),
                    (service_ids[445], "password", persona.login_password, "SMB buildbot login"),
                    (
                        service_ids[1234],
                        "api_key",
                        persona.openai_api_key,
                        "/Users/buildbot/Projects/fieldkit-ios/.env.local",
                    ),
                    (
                        service_ids[8765],
                        "source_token",
                        persona.source_token,
                        "/Users/buildbot/Projects/fieldkit-ios/.env.local",
                    ),
                )
                for decoy_id, kind, value, location in credentials:
                    await self._db.execute(
                        """INSERT INTO planted_credentials
                               (credential_type, credential_value, planted_location,
                                decoy_id, created_at)
                           VALUES (?, ?, ?, ?, ?)""",
                        (kind, value, location, decoy_id, now),
                    )
        except BaseException:
            self._ip_manager.release_reservation(virtual_ip)
            raise

        row_cursor = await self._db.execute(
            "SELECT *, ? AS deep_host_id FROM decoys WHERE id = ?",
            (host_id, primary_id),
        )
        row = await row_cursor.fetchone()
        if row is None:
            raise RuntimeError("Deep-decoy provisioning row disappeared")
        return await self._activate_existing(
            row,
            persona=persona,
            freshly_allocated=True,
        )

    def _on_current_network(self, address: str) -> bool:
        try:
            return ipaddress.IPv4Address(address) in ipaddress.IPv4Network(
                self._ip_manager.subnet, strict=False
            )
        except ValueError:
            return True  # Not an address to judge; the helper decides as before.

    async def _retire_off_network(self, host_id: int, virtual_ip: str) -> bool:
        """Retire a Studio host saved on another network, records kept.

        Its address is withdrawn first (absent is success). Returns False,
        retiring nothing, if it could not be.
        """
        if not await self._ip_manager.remove_alias(virtual_ip):
            logger.error(
                "Studio Build Mac address %s from a previous network could not "
                "be withdrawn",
                virtual_ip,
            )
            return False
        now = datetime.now(UTC).isoformat()
        async with transaction(self._db):
            cursor = await self._db.execute(
                """SELECT id, name, port FROM decoys
                   WHERE host_id = ? AND decoy_type = 'deep' AND retired_at IS NULL
                   ORDER BY port, id""",
                (host_id,),
            )
            services = list(await cursor.fetchall())
            await self._db.execute(
                """UPDATE decoys
                   SET status = 'stopped', retired_at = ?,
                       retirement_reason = 'network_changed', updated_at = ?
                   WHERE host_id = ? AND retired_at IS NULL""",
                (now, now, host_id),
            )
            await self._db.execute(
                """UPDATE decoy_hosts
                   SET retired_at = ?, retirement_reason = 'network_changed',
                       updated_at = ?
                   WHERE id = ?""",
                (now, now, host_id),
            )
            await self._db.execute(
                "DELETE FROM virtual_ips WHERE ip_address = ?", (virtual_ip,)
            )
        logger.warning(
            "Retired the saved Studio Build Mac at %s: it is outside the current "
            "network %s. Its records are kept for history; a new one is set up "
            "on this network.",
            virtual_ip,
            self._ip_manager.subnet,
        )
        for service in services:
            try:
                await self._event_bus.publish(
                    "decoy.status_changed",
                    {
                        "id": service["id"],
                        "name": service["name"],
                        "decoy_type": "deep",
                        "bind_address": virtual_ip,
                        "port": service["port"],
                        "status": "removed",
                    },
                )
            except Exception:
                logger.exception(
                    "Studio service %d was retired but its removal event could "
                    "not be published",
                    service["id"],
                )
        return True

    async def _service_ids(self, host_id: int) -> dict[int, int]:
        cursor = await self._db.execute(
            """SELECT id, port FROM decoys
               WHERE host_id = ? AND decoy_type = 'deep' AND retired_at IS NULL""",
            (host_id,),
        )
        return {int(row["port"]): int(row["id"]) for row in await cursor.fetchall()}

    async def _activate_existing(
        self,
        row: Any,
        *,
        persona: StudioMiniPersona | None = None,
        freshly_allocated: bool = False,
    ) -> bool:
        primary_id = int(row["id"])
        host_id = int(row["deep_host_id"])
        virtual_ip = str(row["bind_address"])
        if not freshly_allocated and not self._on_current_network(virtual_ip):
            # Saved on a network the sensor has left: the helper would refuse
            # to quarantine or publish it. A new host on this network takes
            # its place.
            if not await self._retire_off_network(host_id, virtual_ip):
                return self._failed(
                    "The Studio address from the previous network could not be "
                    "withdrawn. Check the privileged helper."
                )
            return await self._provision()
        service_ids = await self._service_ids(host_id)
        if set(service_ids) != {service[0] for service in _SERVICES}:
            logger.error("Deep-decoy service set is incomplete")
            return self._failed("Studio service records are incomplete. Inspect the sensor startup log.")
        if persona is None:
            try:
                config = json.loads(row["config"] or "{}")
                created_at = datetime.fromisoformat(config["persona_created_at"])
            except (KeyError, TypeError, ValueError, json.JSONDecodeError):
                logger.exception("Deep-decoy persona state is invalid")
                return self._failed("Studio persona state is invalid. Inspect the sensor startup log.")
            persona = build_studio_mini_persona(self._deployment_secret, created_at)

        if not await self._port_forward.quarantine_endpoints({primary_id: virtual_ip}):
            logger.error("Deep-decoy endpoint quarantine could not be established")
            return self._failed("Studio network quarantine could not be established. Check the privileged helper.")
        if not freshly_allocated:
            if not await self._ip_manager.remove_alias(virtual_ip):
                logger.error("Deep-decoy virtual IP could not be withdrawn safely")
                return self._failed("Studio virtual IP could not be withdrawn safely. Check the privileged helper.")
            if not await self._ip_manager.is_verified_free(virtual_ip):
                logger.error("Deep-decoy virtual IP is no longer verified free")
                return self._failed("Studio virtual IP is not verified free. No ports were published.")
        alias_created = await self._ip_manager.add_alias(virtual_ip)
        if not alias_created:
            logger.error("Deep-decoy virtual IP could not be published")
            return self._failed("Studio virtual IP could not be published. Check the privileged helper.")

        try:
            # Short write transactions around the side effects: none spans
            # the guest start, publication, or mDNS.
            async with transaction(self._db):
                await self._db.execute(
                    "UPDATE virtual_ips SET decoy_id = ? WHERE ip_address = ?",
                    (primary_id, virtual_ip),
                )
            active = await self._start_components(
                primary_id=primary_id,
                host_id=host_id,
                virtual_ip=virtual_ip,
                service_ids=service_ids,
                persona=persona,
            )
            if not await self._port_forward.add_forwards(
                primary_id,
                virtual_ip,
                active.backend_ports,
                exposed_ports=set(service_ids),
            ):
                raise RuntimeError("Deep-decoy port publication failed")
            self._active = active
            self._mdns_degraded = not await self._register_mdns(active)
            now = datetime.now(UTC).isoformat()
            async with transaction(self._db):
                await self._db.execute(
                    "UPDATE decoys SET status = 'active', updated_at = ? WHERE host_id = ?",
                    (now, host_id),
                )
                await self._db.execute(
                    "UPDATE decoy_hosts SET updated_at = ? WHERE id = ?",
                    (now, host_id),
                )
            self._startup_status = "active"
            self._failure_reason = None
            await self._publish_status(active, "active", now)
            logger.info("Studio Mini deep decoy active at %s", virtual_ip)
            return True
        except BaseException as exc:
            logger.exception("Deep-decoy activation failed")
            active = locals().get("active")
            if isinstance(active, _ActiveDeepHost):
                await self._stop_components(active)
            self._active = None
            removed = await self._ip_manager.remove_alias(virtual_ip)
            if removed:
                await self._port_forward.remove_forwards(primary_id)
            if isinstance(exc, asyncio.CancelledError):
                raise
            return self._failed("Studio guest or service startup failed. Inspect the sensor startup log for artifact, runtime, or publication errors.")

    async def _start_components(
        self,
        *,
        primary_id: int,
        host_id: int,
        virtual_ip: str,
        service_ids: dict[int, int],
        persona: StudioMiniPersona,
    ) -> _ActiveDeepHost:
        bind_address = self._backend_bind_address_for(virtual_ip)
        campaigns = NarrativeStore(
            self._db, exclude_from_grading=self._grading_exclusion
        )
        guest_kwargs: dict[str, Any] = {
            "executable": self._runtime_path,
            "bundle_root": self._guest_bundle,
            "state_dir": self._state_dir,
            "bind_address": bind_address,
            "persona": persona,
            "on_connection": self._guest_connection_callback(primary_id, persona, campaigns),
            "on_authentication": self._guest_authentication_callback(
                primary_id, persona, campaigns
            ),
            "on_exit": self._guest_exit_callback(primary_id),
        }
        if self._trusted_uids is not None:
            guest_kwargs["trusted_uids"] = self._trusted_uids
        guest = self._guest_factory(**guest_kwargs)
        guest_ports = await guest.start()
        ai_services: list[AIWorkbenchDecoy] = []
        try:
            for advertised_port, surface in _AI_SURFACES:
                decoy = self._ai_factory(
                    decoy_id=primary_id,
                    name=persona.hostname,
                    port=0,
                    advertised_port=advertised_port,
                    surface=surface,
                    bind_address=bind_address,
                    db=self._db,
                    deployment_secret=self._deployment_secret,
                    persona_created_at=persona.created_at,
                    campaign_store=campaigns,
                )
                decoy.on_connection = self._ai_connection_callback(service_ids)
                await decoy.start()
                ai_services.append(decoy)
        except BaseException:
            for service in reversed(ai_services):
                with suppress(Exception):
                    await service.stop()
            await guest.stop()
            raise

        backend_ports = dict(guest_ports)
        backend_ports.update(
            (advertised, service.port)
            for (advertised, _surface), service in zip(
                _AI_SURFACES,
                ai_services,
                strict=True,
            )
        )
        return _ActiveDeepHost(
            primary_id=primary_id,
            host_id=host_id,
            virtual_ip=virtual_ip,
            service_ids=service_ids,
            guest=guest,
            ai_services=ai_services,
            backend_ports=backend_ports,
        )

    def _guest_connection_callback(
        self,
        primary_id: int,
        persona: StudioMiniPersona,
        campaigns: NarrativeStore,
    ) -> Callable[[GuestConnectionTelemetry], None]:
        def callback(telemetry: GuestConnectionTelemetry) -> None:
            # Who was behind the address as the telemetry arrives, before the
            # trip waits for the loop and for campaign grading.
            hardware = source_hardware(self._hardware_sighting, telemetry.source_ip)
            self._schedule(
                self._handle_guest_connection(
                    primary_id, persona, campaigns, telemetry, hardware
                )
            )

        return callback

    def _guest_authentication_callback(
        self,
        primary_id: int,
        persona: StudioMiniPersona,
        campaigns: NarrativeStore,
    ) -> Callable[[GuestAuthenticationTelemetry], None]:
        def callback(telemetry: GuestAuthenticationTelemetry) -> None:
            hardware = source_hardware(self._hardware_sighting, telemetry.source_ip)
            self._schedule(
                self._handle_guest_authentication(
                    primary_id, persona, campaigns, telemetry, hardware
                )
            )

        return callback

    def _ai_connection_callback(
        self,
        service_ids: dict[int, int],
    ) -> Callable[[DecoyConnectionEvent], None]:
        def callback(event: DecoyConnectionEvent) -> None:
            hardware = source_hardware(self._hardware_sighting, event.source_ip)
            self._schedule(
                self._publish_trip(event, service_ids.get(event.dest_port), hardware=hardware)
            )

        return callback

    def _guest_exit_callback(self, primary_id: int) -> Callable[[int], None]:
        def callback(returncode: int) -> None:
            self._schedule(self._handle_guest_exit(primary_id, returncode))

        return callback

    async def _handle_guest_exit(self, primary_id: int, returncode: int) -> None:
        async with self._lifecycle_lock:
            active = self._active
            if active is None or active.primary_id != primary_id:
                return
            logger.error(
                "Deep-decoy runtime exited unexpectedly with status %d",
                returncode,
            )
            quarantined = await self._port_forward.quarantine_endpoints(
                {active.primary_id: active.virtual_ip}
            )
            if not quarantined:
                logger.critical("Deep-decoy quarantine failed after runtime exit")
            await self._stop_components(active)
            self._active = None
            self._failed("Studio guest exited unexpectedly. Recovery will retry on a later network scan.")
            removed = await self._ip_manager.remove_alias(active.virtual_ip)
            if removed:
                if not await self._port_forward.remove_forwards(active.primary_id):
                    logger.error("Deep-decoy forwarding cleanup failed after runtime exit")
            else:
                logger.error("Deep-decoy virtual IP cleanup failed after runtime exit")
            now = datetime.now(UTC).isoformat()
            await self._publish_status(active, "degraded", now)

    async def _handle_guest_connection(
        self,
        primary_id: int,
        persona: StudioMiniPersona,
        campaigns: NarrativeStore,
        telemetry: GuestConnectionTelemetry,
        hardware: dict[str, Any] | None,
    ) -> None:
        campaign = await campaigns.observe(
            decoy_id=primary_id,
            source_ip=telemetry.source_ip,
            persona_id=persona.persona_id,
            evidence=InteractionEvidence(
                method="connect",
                path="",
                protocol="ssh" if telemetry.dest_port == 22 else "smb",
                operation=telemetry.interaction_type,
            ),
        )
        event = DecoyConnectionEvent(
            source_ip=telemetry.source_ip,
            source_port=telemetry.source_port,
            dest_port=telemetry.dest_port,
            protocol=telemetry.protocol,
            timestamp=telemetry.timestamp,
            intruder_intent=campaign.intent.value,
            narrative_stage=int(campaign.stage),
            interaction_type=telemetry.interaction_type,
        )
        active = self._active
        service_id = None if active is None else active.service_ids.get(event.dest_port)
        await self._publish_trip(event, service_id, hardware=hardware)

    async def _handle_guest_authentication(
        self,
        primary_id: int,
        persona: StudioMiniPersona,
        campaigns: NarrativeStore,
        telemetry: GuestAuthenticationTelemetry,
        hardware: dict[str, Any] | None,
    ) -> None:
        """Turn a guest login into evidence, and into a credential trip when it used the bait.

        The guest has exactly one account, and its password is a planted
        credential. An accepted login as that account therefore is the
        credential-use event the HTTP decoys already raise, delivered here
        from the daemon that actually checked the password rather than from
        any inspection of the SSH or SMB stream.
        """
        # "unknown" is deliberate: a Critical alert with an honest blank is
        # better than silence, and better than pinning it on a guessed peer.
        source_ip = telemetry.source_ip or "unknown"
        outcome = "accepted" if telemetry.accepted else "failed"
        campaign = await campaigns.observe(
            decoy_id=primary_id,
            source_ip=source_ip,
            persona_id=persona.persona_id,
            evidence=InteractionEvidence(
                method="auth",
                path="",
                protocol=telemetry.service,
                operation=f"auth_{outcome}",
            ),
        )
        credential_used = (
            persona.login_password
            if telemetry.accepted and telemetry.username == persona.username
            else None
        )
        event = DecoyConnectionEvent(
            source_ip=source_ip,
            source_port=telemetry.source_port or 0,
            dest_port=telemetry.dest_port,
            protocol="tcp",
            timestamp=telemetry.timestamp,
            credential_used=credential_used,
            intruder_intent=campaign.intent.value,
            narrative_stage=int(campaign.stage),
            interaction_type=f"{telemetry.service}.auth_{outcome}",
        )
        active = self._active
        service_id = None if active is None else active.service_ids.get(event.dest_port)
        await self._publish_trip(
            event,
            service_id,
            hardware=hardware,
            extra={
                "username": telemetry.username,
                "auth_method": telemetry.method,
                "attribution": telemetry.attribution,
            },
        )

    async def _publish_trip(
        self,
        event: DecoyConnectionEvent,
        service_id: int | None,
        *,
        hardware: dict[str, Any] | None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        """Publish a trip with the sighting its callback captured on arrival."""
        if service_id is None:
            logger.error(
                "Discarding deep-decoy telemetry for unknown service port %d",
                event.dest_port,
            )
            return
        attribution = {"source_hardware": hardware} if hardware is not None else {}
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
                "decoy_id": service_id,
                "decoy_name": "Studio Build Mac",
                **(extra or {}),
                **attribution,
            },
        )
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
                    "detection_method": "deep_decoy",
                    "decoy_id": service_id,
                    "decoy_name": "Studio Build Mac",
                    **(extra or {}),
                    **attribution,
                },
            )

    async def _register_mdns(self, active: _ActiveDeepHost) -> bool:
        registrations = (
            (22, "_ssh._tcp", "Studio Build Mac"),
            (445, "_smb._tcp", "Studio Build Mac"),
            (11434, "_http._tcp", "Studio Mini Ollama"),
            (1234, "_http._tcp", "Studio Mini Inference"),
            (8765, "_http._tcp", "Studio Build Tools"),
        )
        all_registered = True
        for port, service_type, instance_name in registrations:
            registered = await self._mdns.register(
                active.primary_id,
                active.virtual_ip,
                port,
                service_type,
                "studio-mini",
                instance_name=instance_name,
            )
            if not registered:
                all_registered = False
                logger.warning("Deep-decoy mDNS registration failed for port %d", port)
        return all_registered

    async def _publish_status(
        self,
        active: _ActiveDeepHost,
        status: str,
        updated_at: str,
    ) -> None:
        cursor = await self._db.execute(
            "SELECT * FROM decoys WHERE host_id = ? ORDER BY port, id",
            (active.host_id,),
        )
        for row in await cursor.fetchall():
            await self._event_bus.publish(
                "decoy.status_changed",
                {
                    "id": row["id"],
                    "host_id": row["host_id"],
                    "hostname": "studio-mini.local",
                    "name": row["name"],
                    "decoy_type": "deep",
                    "bind_address": row["bind_address"],
                    "port": row["port"],
                    "protocol": row["protocol"],
                    "service_name": row["service_name"],
                    "status": status,
                    "connection_count": row["connection_count"],
                    "credential_trip_count": row["credential_trip_count"],
                    "created_at": row["created_at"],
                    "updated_at": updated_at,
                },
            )

    async def _stop_components(self, active: _ActiveDeepHost) -> None:
        await self._mdns.unregister(active.primary_id)
        self._mdns_degraded = False
        for service in reversed(active.ai_services):
            with suppress(Exception):
                await service.stop()
        with suppress(Exception):
            await active.guest.stop()

    async def stop_all(self) -> None:
        """Stop listeners under deny-all quarantine; shared cleanup removes IPs."""
        async with self._lifecycle_lock:
            self._shutting_down = True
            active = self._active
            if active is None:
                return
            if not await self._port_forward.quarantine_endpoints(
                {active.primary_id: active.virtual_ip}
            ):
                raise RuntimeError("Deep-decoy quarantine failed during shutdown")
            await self._stop_components(active)
            self._active = None

    async def disable(self, decoy_id: int) -> bool:
        """Stop the grouped host and release its virtual network state."""
        async with self._lifecycle_lock:
            active = self._active
            if active is None:
                cursor = await self._db.execute(
                    """SELECT d.* FROM decoys d WHERE d.decoy_type = 'deep'
                       AND d.is_primary = 1 AND d.retired_at IS NULL
                       AND (d.id = ? OR d.host_id = (SELECT host_id FROM decoys WHERE id = ?))""",
                    (decoy_id, decoy_id),
                )
                row = await cursor.fetchone()
                if row is None:
                    return False
                primary_id, virtual_ip = int(row["id"]), str(row["bind_address"])
                if not await self._port_forward.quarantine_endpoints({primary_id: virtual_ip}):
                    return False
                if not await self._ip_manager.remove_alias(virtual_ip):
                    return False
                if not await self._port_forward.remove_forwards(primary_id):
                    return False
                async with transaction(self._db):
                    await self._db.execute(
                        "UPDATE decoys SET status = 'stopped', updated_at = ? WHERE host_id = ?",
                        (datetime.now(UTC).isoformat(), row["host_id"]),
                    )
                self._startup_status, self._failure_reason = "stopped", None
                return True
            if decoy_id not in active.service_ids.values():
                return False
            if not await self._withdraw_active_host(active):
                return False
            now = datetime.now(UTC).isoformat()
            async with transaction(self._db):
                await self._db.execute(
                    "UPDATE decoys SET status = 'stopped', updated_at = ? WHERE host_id = ?",
                    (now, active.host_id),
                )
            self._startup_status, self._failure_reason = "stopped", None
            await self._publish_status(active, "stopped", now)
            return True

    async def _withdraw_active_host(self, active: _ActiveDeepHost) -> bool:
        """Quarantine, stop, and release the running host's network state.

        Quarantine comes first so a failure anywhere later leaves the address
        isolated rather than exposed. ``_active`` is cleared as soon as the
        components are down, so a failed alias or forwarding release never
        leaves a stopped host reported as running.
        """
        if not await self._port_forward.quarantine_endpoints(
            {active.primary_id: active.virtual_ip}
        ):
            return False
        await self._stop_components(active)
        self._active = None
        if not await self._ip_manager.remove_alias(active.virtual_ip):
            return False
        return await self._port_forward.remove_forwards(active.primary_id)

    async def enable(self, decoy_id: int) -> bool:
        """Enable a stopped deep host through the same fail-closed start path."""
        async with self._lifecycle_lock:
            if self._active is not None:
                return decoy_id in self._active.service_ids.values()
            cursor = await self._db.execute(
                """SELECT d.*, h.id AS deep_host_id
                   FROM decoys d JOIN decoy_hosts h ON h.id = d.host_id
                   WHERE d.decoy_type = 'deep'
                     AND d.is_primary = 1
                     AND d.retired_at IS NULL
                     AND (d.id = ? OR d.host_id = (SELECT host_id FROM decoys WHERE id = ?))""",
                (decoy_id, decoy_id),
            )
            row = await cursor.fetchone()
            return False if row is None else await self._activate_existing(row)

    async def restart(self, decoy_id: int) -> bool:
        """Stop and re-enable the host without turning a failure into a stop.

        ``disable`` persists ``stopped`` so a crash between the two halves
        fails closed. When the re-enable half fails the operator still wants
        the host running, so the rows are returned to ``degraded`` with the
        failure recorded, and the next startup or reconcile retries them
        instead of reading the interrupted restart as an intentional stop.
        """
        was_running = self._active is not None
        if was_running and not await self.disable(decoy_id):
            return False
        if await self.enable(decoy_id):
            return True
        if was_running:
            await self._record_restart_failure(decoy_id)
        return False

    async def _record_restart_failure(self, decoy_id: int) -> None:
        cursor = await self._db.execute(
            """SELECT host_id FROM decoys
               WHERE decoy_type = 'deep' AND retired_at IS NULL AND id = ?""",
            (decoy_id,),
        )
        row = await cursor.fetchone()
        if row is None or row["host_id"] is None:
            return
        await self._save_host_failure(int(row["host_id"]), datetime.now(UTC).isoformat())
        logger.warning(
            "Studio Mini deep decoy restart failed after its stop completed; "
            "saved as degraded for retry: %s",
            self._failure_reason or "no reason recorded",
        )

    async def _save_host_failure(self, host_id: int, now: str) -> None:
        """Persist that an enabled host is down for a reason the operator did not choose."""
        async with transaction(self._db):
            await self._db.execute(
                """UPDATE decoys
                   SET status = 'degraded',
                       failure_count = failure_count + 1,
                       last_failure_at = ?,
                       updated_at = ?
                   WHERE host_id = ? AND retired_at IS NULL""",
                (now, now, host_id),
            )

    async def handle_ip_conflict(self, ip: str, owner_mac: str | None = None) -> bool:
        """Evacuate the deep host when a real LAN device claims its address.

        The operator did not turn the host off, so the rows are saved as
        ``degraded`` with the failure recorded, never as ``stopped``:
        ``reconcile`` retries the host once its address is verified free
        again, and the startup log reports a failure with its reason instead
        of an operator stop.
        """
        async with self._lifecycle_lock:
            active = self._active
            if active is None or active.virtual_ip != ip:
                return False
            claimant = owner_mac or "an unidentified device"
            logger.error(
                "Real device %s claimed deep-decoy address %s; evacuating host",
                claimant,
                ip,
            )
            # The scan that found the claimant is no evidence the address is
            # free again, so the first retry waits for a later scan.
            self._next_retry_at = time.monotonic() + 60.0
            self._failed(
                f"Studio address {ip} was claimed by a real device ({claimant}). "
                "The host was evacuated and is retried once the address is "
                "verified free again."
            )
            if not await self._withdraw_active_host(active):
                logger.error(
                    "Deep-decoy evacuation of %s is incomplete; isolation rules are retained",
                    ip,
                )
                return False
            now = datetime.now(UTC).isoformat()
            await self._save_host_failure(active.host_id, now)
            await self._publish_status(active, "degraded", now)
            return True
