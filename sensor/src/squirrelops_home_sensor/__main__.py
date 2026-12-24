"""SquirrelOps Home Sensor -- entry point.

Usage::

    python -m squirrelops_home_sensor [--config PATH] [--port PORT] [--no-tls]

Startup sequence:
    1. Parse CLI arguments
    2. Load configuration from YAML (or defaults)
    3. Resolve the physical LAN and bind the API's listen addresses
    4. Open SQLite database and run migrations
    5. Initialise the internal event bus
    6. Initialise the scan loop
    7. Initialise the decoy orchestrator
    8. Create the FastAPI application with dependency injection
    9. Start the uvicorn server on the bound sockets
    10. On shutdown signal: stop scan loop, stop decoys, close database

Exit codes: 0 after a normal stop, 78 when the API port cannot be bound on an
address the sensor needs, 75 when the verified LAN address changed and the
sensor must start again on the new one. See squirrelops_home_sensor.api.listener.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import inspect
import logging
import os
import resource
import socket
import ssl
import sys
import time
import uuid
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

import uvicorn

from squirrelops_home_sensor.api.listener import (
    ApiListenerExitError,
    ApiListenerUnavailableError,
    LanAddressChangedError,
    LanAddressWatcher,
    bind_listen_sockets,
    clear_listener_failures,
    close_sockets,
    listen_on,
    plan_listen_addresses,
    record_listener_failure,
)
from squirrelops_home_sensor.app import create_app  # noqa: F401 -- patched in tests
from squirrelops_home_sensor.host import Coverage

logger = logging.getLogger("squirrelops_home_sensor")
SCAN_STOP_TIMEOUT_SECONDS = 10.0
# Open files the sensor wants. launchd starts daemons with a soft limit of 256,
# which every decoy, mimic, and database shares; the dev server decoy alone may
# hold 256 connections (NODE_MAX_CONNECTIONS) under Node's timeouts.
OPEN_FILE_LIMIT = 4096

# When the database schema cannot be brought to this release's version the
# sensor starts nothing, logs one critical line naming the migration, writes
# SCHEMA_FAILURE_FILE in its data directory, waits
# SCHEMA_FAILURE_RETRY_SECONDS, and exits with EXIT_SCHEMA_MIGRATION_FAILED
# (sysexits EX_DATAERR). launchd's KeepAlive then starts it again, so the
# migration is retried every few minutes instead of every ThrottleInterval.
# The package's postinstall reports the file; see docs/USER_GUIDE.md.
EXIT_SCHEMA_MIGRATION_FAILED = 65
SCHEMA_FAILURE_RETRY_SECONDS = 300
SCHEMA_FAILURE_FILE = "schema-migration-failed"


class SchemaMigrationFailedError(RuntimeError):
    """The schema could not be brought current; startup stopped before any
    subsystem started. Already logged."""


class _PrivateRotatingFileHandler(RotatingFileHandler):
    """Rotating log handler that keeps every newly created file private."""

    def _open(self):
        stream = super()._open()
        os.chmod(self.baseFilename, 0o600)
        return stream


def configure_logging(
    *,
    log_path: str | None = None,
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
) -> None:
    """Configure bounded private logs for the packaged daemon."""
    resolved_log_path = (
        log_path if log_path is not None else os.environ.get("SQUIRRELOPS_LOG_PATH", "").strip()
    )
    handler: logging.Handler
    if resolved_log_path:
        destination = Path(resolved_log_path).expanduser()
        destination.parent.mkdir(parents=True, exist_ok=True)
        handler = _PrivateRotatingFileHandler(
            destination,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
    else:
        handler = logging.StreamHandler()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[handler],
        force=True,
    )


# ---------------------------------------------------------------------------
# Integration seams -- thin wrappers around real subsystem constructors.
# These are module-level names so tests can patch them individually.
# ---------------------------------------------------------------------------


def _canonicalize_profile_runtime(config: dict[str, Any]) -> None:
    """Apply the selected profile to every startup runtime setting."""
    from squirrelops_home_sensor.profiles import PROFILE_SETTINGS, ResourceProfile

    try:
        profile = ResourceProfile(config.get("profile", ResourceProfile.STANDARD.value))
    except ValueError:
        logger.warning(
            "Unknown resource profile %r; using standard",
            config.get("profile"),
        )
        profile = ResourceProfile.STANDARD

    settings = PROFILE_SETTINGS[profile]
    config["profile"] = profile.value
    config["scan_interval_seconds"] = settings.scan_interval
    config["max_decoys"] = settings.max_decoys
    config.setdefault("network", {})["scan_interval"] = settings.scan_interval
    config.setdefault("decoys", {})["max_decoys"] = settings.max_decoys
    config.setdefault("classifier", {})["mode"] = settings.llm_mode.value
    scouts = config.setdefault("scouts", {})
    scouts["interval_minutes"] = settings.scout_interval_minutes
    scouts["max_mimic_decoys"] = settings.max_mimic_decoys
    scouts["max_virtual_ips"] = settings.max_virtual_ips


def read_config(config_path: str | None) -> dict[str, Any]:
    """Read configuration without creating or changing anything on disk.

    Wraps the real config loader, converting the pydantic Settings model
    into a plain dict, and resolves the data directory. ``load_config`` adds
    the install's identity on top; tools that must leave an install untouched
    use this directly.
    """
    from squirrelops_home_sensor.config import load_settings

    path = Path(config_path) if config_path else None
    settings = load_settings(config_path=path)
    config = settings.model_dump()
    _canonicalize_profile_runtime(config)

    # Resolve relative data paths next to an explicit package/user config so
    # startup and persisted-config loading agree regardless of cwd.
    data_dir = Path(config["sensor"]["data_dir"]).expanduser()
    if not data_dir.is_absolute() and path is not None:
        data_dir = path.resolve().parent / data_dir
    else:
        data_dir = data_dir.resolve()
    config["sensor"]["data_dir"] = str(data_dir)
    return config


def load_config(config_path: str | None) -> dict[str, Any]:
    """Load configuration from a YAML file or return defaults."""
    config = read_config(config_path)
    data_dir = Path(config["sensor"]["data_dir"])

    # Sensor identity is generated once per installation and kept in a private
    # runtime file. A stable ID is required for pairing key derivation and app
    # credential labels; "unknown" must never become a shared identity.
    from squirrelops_home_sensor.secure_io import atomic_write_private_text

    sensor_id_path = data_dir / "sensor-id"
    sensor_id = str(config["sensor"].get("id", "")).strip()
    if not sensor_id and sensor_id_path.exists():
        sensor_id = sensor_id_path.read_text(encoding="utf-8").strip()
    if not sensor_id:
        sensor_id = str(uuid.uuid4())
        atomic_write_private_text(sensor_id_path, sensor_id + "\n")
    config["sensor"]["id"] = sensor_id

    # Keep the legacy flat runtime aliases while routes and integrations move
    # to the canonical nested sensor model.
    config["sensor_id"] = sensor_id
    config["sensor_name"] = config["sensor"]["name"]
    return config


async def resolve_runtime_network(config: dict[str, Any]) -> None:
    """Use the helper's independently verified physical LAN, not a VPN default.

    This is runtime-only discovery. No persisted operator settings are changed.
    A mismatched explicit configuration fails before any network publication.
    """
    linux = sys.platform == "linux" and os.environ.get("SQUIRRELOPS_NETWORK_HELPER_SOCKET")
    if sys.platform != "darwin" and not linux:
        return
    from squirrelops_home_sensor.privileged.helper import create_privileged_ops

    ops = create_privileged_ops()
    if linux:
        host = await ops.host_status()
        context = host["lan"]
        if (os.environ.get("SQUIRRELOPS_LAN_IP", context["sensor_ip"]) != context["sensor_ip"]
                or os.environ.get("SQUIRRELOPS_LAN_SUBNET", context["subnet"]) != context["subnet"]
                or os.environ.get("SQUIRRELOPS_NETWORK_INTERFACE", "auto") not in ("auto", context["interface"])):
            raise RuntimeError("Installed LAN pin differs from the helper-verified LAN")
        config["_host"] = host
        config["_bridge"] = os.environ.get("SQUIRRELOPS_NATIVE") != "1"
    else:
        context = await ops.lan_context()
    network = config.setdefault("network", {})
    if (
        network.get("interface", "auto") not in ("auto", context["interface"])
        or network.get("subnet", "auto") not in ("auto", context["subnet"])
    ):
        raise RuntimeError("The configured network does not match the helper-verified LAN")
    config["_lan_context"] = context
    logger.info(
        "Verified physical LAN: interface=%s address=%s subnet=%s gateway=%s",
        context["interface"], context["sensor_ip"], context["subnet"], context["gateway_ip"],
    )


def _lan_sensor_ip(config: dict[str, Any]) -> str | None:
    """The helper-verified LAN address, or None when the LAN is unverified.

    SSDP sends its multicast from this address. Without it the search follows
    the multicast route, which a VPN points into its tunnel.
    """
    context = config.get("_lan_context")
    return context.get("sensor_ip") if context else None


def _sensor_ip_for_config(config: dict[str, Any], fallback: str) -> str:
    context = config.get("_lan_context")
    return context["sensor_ip"] if context else _detect_sensor_ip(fallback)


def _runtime_network_config(config: dict[str, Any]) -> dict[str, Any]:
    network = dict(config.get("network", {}))
    if context := config.get("_lan_context"):
        network.update(interface=context["interface"], subnet=context["subnet"])
    return network


def _detect_sensor_ip(fallback: str) -> str:
    """Return the IPv4 address selected by the active default route."""
    import socket as _socket

    sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))
        return str(sock.getsockname()[0])
    except OSError:
        return fallback
    finally:
        sock.close()


def _resolve_network_interface(configured: str, sensor_ip: str) -> str:
    """Resolve ``auto`` to the interface that owns the routed address."""
    if configured != "auto":
        return configured

    try:
        import psutil

        for name, addresses in psutil.net_if_addrs().items():
            if any(address.address == sensor_ip for address in addresses):
                return name
    except Exception:
        logger.warning(
            "Could not resolve interface for %s; using platform default",
            sensor_ip,
            exc_info=True,
        )
    return "en0" if sys.platform == "darwin" else "eth0"


async def open_db(db_path: Path) -> Any:
    """Open the sensor's shared SQLite connection.

    Every write on it goes through its write coordinator
    (``db.coordinator.transaction()``); see ``db/coordinator.py``.
    """
    from squirrelops_home_sensor.db.coordinator import connect_database

    db_path.parent.mkdir(parents=True, exist_ok=True)
    return await connect_database(db_path)


async def run_migrations(db: Any, config: dict[str, Any] | None = None) -> None:
    """Apply pending database migrations.

    ``config`` is the config the sensor starts with: a migration that
    carries delivery state over reads each method's minimum severity from
    it (see ``apply_migrations``).
    """
    from squirrelops_home_sensor.alerts.dispatcher import configured_min_severities
    from squirrelops_home_sensor.db.migrations import apply_migrations

    await apply_migrations(
        db,
        delivery_min_severity=(
            configured_min_severities(config) if config is not None else None
        ),
    )


async def bring_schema_current(
    db: Any, data_dir: Path, config: dict[str, Any] | None = None
) -> None:
    """Run the migrations, or stop startup with one clear error.

    A database whose schema is not this release's would half-work: the
    tables it lacks fail later, far from the cause (retention, the
    name-probe, honey-name draws). So a migration failure stops startup
    here, before any subsystem starts: one critical line naming the version
    and migration, and ``SCHEMA_FAILURE_FILE`` in the data directory for
    the installer. The file is removed once the schema is current.
    """
    from squirrelops_home_sensor.db.migrations import MigrationError

    failure_file = data_dir / SCHEMA_FAILURE_FILE
    try:
        await run_migrations(db, config)
    except MigrationError as error:
        logger.critical(
            "Sensor cannot start: %s. Each migration is all or nothing, so the "
            "database is as the last completed migration left it. The sensor "
            "retries in %d seconds; see 'The sensor will not start after an "
            "upgrade' in the user guide.",
            error,
            SCHEMA_FAILURE_RETRY_SECONDS,
        )
        _write_schema_failure(failure_file, str(error))
        raise SchemaMigrationFailedError(str(error)) from error
    try:
        failure_file.unlink(missing_ok=True)
    except OSError:
        logger.warning("Could not remove %s", failure_file, exc_info=True)


def _write_schema_failure(path: Path, message: str) -> None:
    """Write the one-line failure report atomically, readable by its owner."""
    partial = path.with_name(f".{path.name}.partial")
    try:
        descriptor = os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(message.replace("\n", " ") + "\n")
        os.replace(partial, path)
    except OSError:
        logger.warning("Could not write %s", path, exc_info=True)


def create_retention_scheduler(config: dict[str, Any], db: Any) -> Any:
    """Create the daily retention scheduler on the shared connection."""
    from squirrelops_home_sensor.alerts.retention import AlertRetentionScheduler

    retention_days = int(config.get("alerts", {}).get("retention_days", 90))
    return AlertRetentionScheduler(
        db=db,
        retention_days=retention_days,
    )


def create_event_bus(db: Any) -> Any:
    """Create the event bus backed by the persistent event log."""
    from squirrelops_home_sensor.events.bus import EventBus
    from squirrelops_home_sensor.events.log import EventLog

    event_log = EventLog(db)
    return EventBus(event_log)


async def remove_non_device_inventory(db: Any, event_bus: Any) -> None:
    """Remove stored devices whose address cannot be a device.

    Older sensors inventoried the LAN broadcast entry from ``arp -an`` and
    raised a New Device alert for it. The rule that now keeps such sightings
    out of inventory removes rows already stored, with their alerts and
    replay events. It runs before the API serves: no event announces the
    removal, and every client's next connection loads a fresh snapshot. A
    failure rolls back and leaves the rows; the sensor still starts.
    """
    from squirrelops_home_sensor.devices.removal import (
        remove_non_device_inventory as remove_rows,
    )

    try:
        await remove_rows(db, event_bus._log)
    except Exception:
        logger.exception("Could not remove stored devices whose address cannot be a device")


def create_scan_loop(config: dict[str, Any], db: Any, event_bus: Any) -> Any:
    """Create the periodic scan loop.

    Returns an object with async start() and stop() methods.
    """
    from squirrelops_home_sensor.devices.classifier import DeviceClassifier
    from squirrelops_home_sensor.devices.manager import DeviceManager
    from squirrelops_home_sensor.devices.signatures import SignatureDB
    from squirrelops_home_sensor.privileged.helper import create_privileged_ops
    from squirrelops_home_sensor.scanner.loop import ScanLoop
    from squirrelops_home_sensor.scanner.port_scanner import PortScanner
    from squirrelops_home_sensor.scanner.ssdp_scanner import SSDPScanner

    # Build signature DB. Runtime overrides in the data dir win, then the
    # packaged signatures bundled into Docker/wheels are used.
    data_dir = Path(config.get("sensor", {}).get("data_dir", "./data"))
    signature_candidates = [
        data_dir / "device_signatures.json",
        Path.cwd() / "signatures" / "device_signatures.json",
        Path(__file__).resolve().parents[2] / "signatures" / "device_signatures.json",
    ]
    sig_file = next((path for path in signature_candidates if path.exists()), None)
    if sig_file is not None:
        logger.info("Loading device signatures from %s", sig_file)
        sig_db = SignatureDB.load(sig_file)
    else:
        logger.warning("No device signature database found; using empty signature DB")
        sig_db = SignatureDB(oui_prefixes={}, dhcp_fingerprints={}, mdns_patterns=[])

    # Build optional LLM classifier
    llm = _create_llm_classifier(config)

    # Build device classifier with local DB + optional LLM
    classifier = DeviceClassifier(signature_db=sig_db, llm=llm)

    # Build the device manager
    device_manager = DeviceManager(
        db=db,
        event_bus=event_bus,
        classifier=classifier,
        config=config,
    )

    # Build privileged operations
    priv_ops = create_privileged_ops()

    # Build port scanner
    port_scanner = PortScanner(timeout_per_port=2.0, max_concurrent=100)

    network_cfg = _runtime_network_config(config)
    subnet = network_cfg.get("subnet", "192.168.1.0/24")
    scan_interval = network_cfg.get("scan_interval", 300)

    # Build optional Home Assistant client
    ha_config = config.get("home_assistant", {})
    ha_client = None
    if ha_config.get("enabled") and ha_config.get("url") and ha_config.get("token"):
        from squirrelops_home_sensor.integrations.home_assistant import HomeAssistantClient

        ha_client = HomeAssistantClient(url=ha_config["url"], token=ha_config["token"])
        logger.info("Home Assistant integration enabled: %s", ha_config["url"])

    # Build security insight analyzer
    from squirrelops_home_sensor.security.analyzer import SecurityInsightAnalyzer

    security_analyzer = SecurityInsightAnalyzer(db=db, event_bus=event_bus)

    # Router Guard: pins the gateway, DHCP servers, resolvers and IPv6 routers.
    network_identity_monitor = _create_network_identity_monitor(
        db=db,
        event_bus=event_bus,
        privileged_ops=priv_ops,
        config=config,
        subnet=subnet,
    )

    from squirrelops_home_sensor.security.drift import PortDriftMonitor

    drift_monitor = PortDriftMonitor(db=db, event_bus=event_bus)

    # Orchestrator is attached later via set_orchestrator()
    wrapper = _ScanLoopWrapper(
        ScanLoop(
            device_manager=device_manager,
            event_bus=event_bus,
            privileged_ops=priv_ops,
            subnet=subnet,
            scan_interval=scan_interval,
            port_scanner=port_scanner,
            ha_client=ha_client,
            ha_config=ha_config,
            config=config,
            security_analyzer=security_analyzer,
            network_identity_monitor=network_identity_monitor,
            drift_monitor=drift_monitor,
            ssdp_scanner=SSDPScanner(
                multicast_interface_ip=_lan_sensor_ip(config),
            ),
        ),
        llm=llm,
    )
    wrapper.coverage = wrapper._loop.coverage = Coverage(db)
    wrapper.privileged_ops = priv_ops
    wrapper.network_identity_monitor = network_identity_monitor
    return wrapper


def _create_network_identity_monitor(
    *,
    db: Any,
    event_bus: Any,
    privileged_ops: Any,
    config: dict[str, Any],
    subnet: str,
) -> Any:
    """Build Router Guard with the host observer for this platform.

    macOS reads the sensor host's own lease, resolvers and router list in the
    sensor process. Linux asks the network helper, which alone sees the host
    network namespace. Without a usable source the monitor still pins and
    watches the gateway from ARP, and reports the rest as unknown.
    """
    from squirrelops_home_sensor.scanner.loop import _resolve_subnet
    from squirrelops_home_sensor.security.network_identity import (
        MacOSHostObserver,
        NetworkIdentityMonitor,
        SidecarHostObserver,
    )

    observer: Any = None
    if sys.platform == "darwin":
        context = config.get("_lan_context") or {}
        interface = context.get("interface")
        if interface:
            try:
                observer = MacOSHostObserver(
                    interface=interface,
                    subnet=context.get("subnet") or _resolve_subnet(subnet),
                    fallback_gateway_ip=context.get("gateway_ip"),
                )
            except ValueError:
                logger.warning(
                    "Router Guard host observation disabled: unusable interface name"
                )
        else:
            logger.warning(
                "Router Guard host observation disabled: no helper-verified LAN interface"
            )
    else:
        observer = SidecarHostObserver(privileged_ops)
    return NetworkIdentityMonitor(db, event_bus, observer)


def _create_llm_classifier(config: dict[str, Any]) -> Any:
    """Create the LLM classifier from config, or None if not configured."""
    classifier_cfg = config.get("classifier", {})
    if classifier_cfg.get("mode") in {"local", "local_signatures", "none"}:
        return None
    from squirrelops_home_sensor.devices.llm_classifier import (
        CLOUD_LLM_PROVIDERS,
        OpenAICompatibleClassifier,
        resolve_llm_endpoint,
    )

    provider = str(classifier_cfg.get("llm_provider") or "").strip().lower()
    endpoint = resolve_llm_endpoint(
        provider,
        classifier_cfg.get("llm_endpoint"),
    )
    model = classifier_cfg.get("llm_model")
    api_key = classifier_cfg.get("llm_api_key")

    if not endpoint or not model:
        return None
    if provider in CLOUD_LLM_PROVIDERS and not api_key:
        logger.warning(
            "LLM classifier provider %s requires an API key; classifier disabled",
            provider,
        )
        return None

    logger.info(
        "LLM classifier enabled: %s at %s (model: %s)",
        provider or "custom",
        endpoint,
        model,
    )
    return OpenAICompatibleClassifier(
        endpoint=endpoint,
        model=model,
        api_key=api_key,
    )


class _ScanLoopWrapper:
    """Wraps ScanLoop to provide start()/stop() instead of run(event)."""

    def __init__(self, loop: Any, *, llm: Any = None) -> None:
        self._loop = loop
        self.coverage: Coverage | None = None
        self._llm = llm
        self._hostname_advisor_target: Any = None
        self._shutdown = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._llm_close_tasks: set[asyncio.Task[None]] = set()

    def set_orchestrator(self, orchestrator: Any) -> None:
        """Attach a DecoyOrchestrator for auto-deploy after scans."""
        self._loop._orchestrator = orchestrator

    def set_hostname_advisor_target(self, orchestrator: Any) -> None:
        """Share the live optional AI client with fake-host naming."""
        self._hostname_advisor_target = orchestrator
        if hasattr(orchestrator, "bonjour_names"):
            orchestrator.bonjour_names = lambda: self._loop.bonjour_names
        setter = getattr(orchestrator, "set_hostname_advisor", None)
        if callable(setter):
            setter(self._llm)

    @property
    def scan_interval(self) -> int:
        """Current live scan interval."""
        return self._loop.scan_interval

    def set_scan_interval(self, scan_interval: int) -> None:
        """Apply a profile scan interval to the running loop."""
        self._loop.set_scan_interval(scan_interval)

    @property
    def subnet(self) -> str:
        """The resolved LAN CIDR the loop scans."""
        return self._loop.subnet

    @property
    def monitored_network(self) -> Any:
        """The scanned LAN when its prefix is known, None when only guessed."""
        return self._loop.monitored_network

    def latest_mac_for(self, ip: str) -> str | None:
        """The hardware address a recent ARP sweep saw at ``ip``."""
        return self._loop.latest_mac_for(ip)

    def arp_sighting(self, ip: str, at: float | None = None) -> Any:
        """The hardware address a recent ARP sweep saw at ``ip`` as of ``at``, and when."""
        return self._loop.arp_sighting(ip, at)

    def set_classifier_mode(self, mode: str, config: dict[str, Any]) -> None:
        """Rebuild the optional LLM fallback for a live profile change."""
        classifier_config = dict(config.get("classifier", {}))
        classifier_config["mode"] = mode
        runtime_config = dict(config)
        runtime_config["classifier"] = classifier_config
        self._replace_llm(_create_llm_classifier(runtime_config))

    def set_classifier_config(self, config: dict[str, Any]) -> None:
        """Apply provider, endpoint, model, and key changes without a restart."""
        self._replace_llm(_create_llm_classifier(config))

    def _replace_llm(self, llm: Any) -> None:
        previous = self._loop._manager._classifier.set_llm(llm)
        self._llm = llm
        setter = getattr(
            self._hostname_advisor_target,
            "set_hostname_advisor",
            None,
        )
        if callable(setter):
            setter(llm)
        self._schedule_llm_close(previous)

    def _schedule_llm_close(self, llm: Any) -> None:
        if llm is None or not callable(getattr(llm, "aclose", None)):
            return
        task = asyncio.create_task(self._close_llm(llm))
        self._llm_close_tasks.add(task)
        task.add_done_callback(self._llm_close_tasks.discard)

    @staticmethod
    async def _close_llm(llm: Any) -> None:
        close = getattr(llm, "aclose", None)
        if not callable(close):
            return
        try:
            result = close()
            if inspect.isawaitable(result):
                await result
        except Exception:
            logger.warning("Failed to close LLM classifier client", exc_info=True)

    async def _close_classifier_clients(self) -> None:
        setter = getattr(
            self._hostname_advisor_target,
            "set_hostname_advisor",
            None,
        )
        if callable(setter):
            setter(None)
        self._llm = None
        manager = getattr(self._loop, "_manager", None)
        classifier = getattr(manager, "_classifier", None)
        set_llm = getattr(classifier, "set_llm", None)
        if callable(set_llm):
            await self._close_llm(set_llm(None))
        pending = tuple(self._llm_close_tasks)
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
            self._llm_close_tasks.difference_update(pending)

    def set_ip_conflict_handler(self, handler: Any) -> None:
        """Attach raw-ARP virtual-IP conflict reconciliation."""
        self._loop.set_ip_conflict_handler(handler)

    async def start(self) -> None:
        self._shutdown.clear()
        self._task = asyncio.create_task(self._loop.run(self._shutdown))

    async def stop(self) -> None:
        self._shutdown.set()
        task = self._task
        self._task = None
        try:
            if task is not None:
                await asyncio.wait_for(
                    asyncio.shield(task),
                    timeout=SCAN_STOP_TIMEOUT_SECONDS,
                )
        except TimeoutError:
            logger.warning(
                "Scan loop did not stop in %.0fs; cancelling it",
                SCAN_STOP_TIMEOUT_SECONDS,
            )
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        except asyncio.CancelledError:
            if task is not None:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
            raise
        finally:
            await self._close_classifier_clients()
            if self.coverage is not None:
                await self.coverage.tick(self._loop.scan_interval, clean=True)


def create_name_probe(
    *,
    config: dict[str, Any],
    db: Any,
    event_bus: Any,
    scan_loop: Any,
    ip_manager: Any | None,
    deployment_secret: bytes,
) -> Any:
    """Build the name-poisoning tripwire and its alert recorder."""
    from squirrelops_home_sensor.alerts.name_poisoning import NamePoisoningAlertRecorder
    from squirrelops_home_sensor.security.name_probe import (
        NameProbe,
        create_name_probe_transport,
    )

    subnet = scan_loop.subnet
    sensor_ip = _sensor_ip_for_config(config, "")

    def self_addresses() -> set[str]:
        addresses = {sensor_ip} if sensor_ip else set()
        if ip_manager is not None:
            addresses |= set(getattr(ip_manager, "active_ips", ()) or ())
        return addresses

    return NameProbe(
        db=db,
        config=config,
        seed=deployment_secret,
        transport=create_name_probe_transport(subnet=subnet, sensor_ip=sensor_ip or None),
        recorder=NamePoisoningAlertRecorder(db=db, event_bus=event_bus),
        self_addresses=self_addresses,
        arp_mac=scan_loop.latest_mac_for,
    )


def create_honey_name_monitor(
    *,
    config: dict[str, Any],
    db: Any,
    event_bus: Any,
    scan_loop: Any,
    ip_manager: Any | None,
) -> Any | None:
    """Build the passive listener for lookups of planted honey names.

    Needs the sensor's LAN address: the mDNS group is joined on it, because
    a membership on the wildcard address receives nothing on macOS and the
    default route can belong to a VPN.
    """
    from squirrelops_home_sensor.decoys.name_listener import (
        HoneyNameMonitor,
        create_name_query_listener,
    )

    sensor_ip = _sensor_ip_for_config(config, "")
    if not sensor_ip:
        logger.warning("No LAN address for the sensor; honey-name lookups will not be seen")
        return None

    def self_addresses() -> set[str]:
        addresses = {sensor_ip}
        if ip_manager is not None:
            addresses |= set(getattr(ip_manager, "active_ips", ()) or ())
        return addresses

    return HoneyNameMonitor(
        db=db,
        event_bus=event_bus,
        listener=create_name_query_listener(sensor_ip=sensor_ip),
        self_addresses=self_addresses,
        hardware_sighting=scan_loop.arp_sighting,
    )


def existing_secret_passphrase(config: dict[str, Any]) -> str | None:
    """The secret store passphrase this install already has, if any.

    Checks, in order: the ``SQUIRRELOPS_SECRET_PASSPHRASE`` environment
    variable (injected at service start and never persisted), an explicit
    ``sensor.secret_passphrase`` that is not the legacy default, and the
    auto-generated ``data_dir/.secret_passphrase`` file. Reads only.
    """
    import os as _os

    env_passphrase = _os.environ.get("SQUIRRELOPS_SECRET_PASSPHRASE")
    if env_passphrase:
        return env_passphrase
    explicit = config.get("sensor", {}).get("secret_passphrase")
    if explicit and explicit != "squirrelops-default":
        return str(explicit)
    passphrase_file = Path(config.get("sensor", {}).get("data_dir", "./data")) / ".secret_passphrase"
    if passphrase_file.exists():
        return passphrase_file.read_text().strip()
    return None


def create_secret_store(config: dict[str, Any]) -> Any:
    """Create the platform-appropriate secret store.

    Passphrase resolution order:
    1. ``SQUIRRELOPS_SECRET_PASSPHRASE`` environment variable. Preferred for
       production: the key is injected at service start (launchd/systemd
       credential) and never written to the data directory beside the
       ciphertext it protects.
    2. Explicit ``sensor.secret_passphrase`` in config (if not the legacy default).
    3. Auto-generated passphrase file (``data_dir/.secret_passphrase``).
    4. Fresh install: generate a cryptographically random passphrase and persist it.
    5. Legacy install (secrets.enc exists but no passphrase file): the store is
       migrated off the old hardcoded default by re-encrypting it under a fresh
       random passphrase. If it cannot be decrypted with the legacy default, we
       fail closed rather than silently using a constant key.
    """
    import secrets as _secrets

    from cryptography.fernet import InvalidToken

    from squirrelops_home_sensor.fsutil import write_text_atomic
    from squirrelops_home_sensor.secrets.encrypted_file import (
        EncryptedFileStore,
        reencrypt_store,
    )

    data_dir = Path(config.get("sensor", {}).get("data_dir", "./data"))
    secrets_file = data_dir / "secrets.enc"
    passphrase_file = data_dir / ".secret_passphrase"

    def _persist_passphrase(value: str) -> None:
        write_text_atomic(passphrase_file, value, mode=0o600)

    existing = existing_secret_passphrase(config)
    if existing is not None:
        passphrase = existing
    elif not secrets_file.exists():
        # Fresh install — generate a strong passphrase and persist it
        passphrase = _secrets.token_urlsafe(32)
        _persist_passphrase(passphrase)
        logger.info("Generated new secret store passphrase at %s", passphrase_file)
    else:
        # Legacy install: secrets.enc exists but no passphrase file. Migrate it
        # off the old hardcoded default key onto a fresh random passphrase.
        new_passphrase = _secrets.token_urlsafe(32)
        try:
            reencrypt_store(
                secrets_file,
                old_password="squirrelops-default",
                new_password=new_passphrase,
            )
        except InvalidToken as exc:
            raise RuntimeError(
                f"Existing secret store at {secrets_file} cannot be decrypted "
                "and no passphrase is available. Set SQUIRRELOPS_SECRET_PASSPHRASE "
                "or sensor.secret_passphrase, or remove the file to re-pair."
            ) from exc
        _persist_passphrase(new_passphrase)
        passphrase = new_passphrase
        logger.warning(
            "Migrated legacy secret store at %s off the default passphrase onto "
            "a freshly generated one.",
            secrets_file,
        )

    return EncryptedFileStore(
        file_path=secrets_file,
        master_password=passphrase,
    )


def create_mdns_advertiser(config: dict[str, Any], port: int, plan: Any) -> Any:
    """Create the mDNS service advertiser for the address the API listens on.

    ``plan`` is the API's ``ListenPlan``. Its LAN address is advertised
    exactly. An operator's wildcard bind keeps the interface heuristics, and
    an API on loopback only is not advertised at all. The constrained Linux
    helper always advertises the host's LAN address, where Docker publishes
    the port.
    """
    from squirrelops_home_sensor.mdns import NoAdvertisement, ServiceAdvertiser

    sensor_name = config.get("sensor", {}).get("name", "SquirrelOps")
    if plan.wildcard:
        route_selected_ip = _sensor_ip_for_config(config, "")
        return ServiceAdvertiser(
            name=sensor_name,
            port=port,
            preferred_ip=route_selected_ip or None,
        )
    if plan.lan_address is None:
        return NoAdvertisement("the API listens on loopback only")
    return ServiceAdvertiser(name=sensor_name, port=port, address=plan.lan_address)


def create_orchestrator(
    config: dict[str, Any],
    db: Any,
    event_bus: Any,
    deployment_secret: bytes | None = None,
    hardware_sighting: Any | None = None,
    marker_index: Any | None = None,
) -> Any:
    """Create the decoy orchestrator.

    Returns an object with async start()/stop() methods. ``deployment_secret``
    seeds every attacker-visible value the classic decoys present.
    """
    from squirrelops_home_sensor.decoys.orchestrator import DecoyOrchestrator

    decoy_cfg = config.get("decoys", {})
    max_decoys = decoy_cfg.get("max_decoys", 8)
    network_cfg = _runtime_network_config(config)
    sensor_ip = _sensor_ip_for_config(config, "127.0.0.1")
    interface = _resolve_network_interface(
        network_cfg.get("interface", "auto"),
        sensor_ip,
    )
    scouts_cfg = config.get("scouts", {})
    from squirrelops_home_sensor.privileged.helper import create_privileged_ops

    network_publisher = create_privileged_ops()

    return _OrchestratorWrapper(
        DecoyOrchestrator(
            marker_index=marker_index,
            event_bus=event_bus,
            db=db,
            max_decoys=max_decoys,
            credential_filename=config.get("credential_filename", "passwords.txt"),
            interface=interface,
            virtual_ip_range_start=scouts_cfg.get("virtual_ip_range_start", 200),
            virtual_ip_range_end=scouts_cfg.get("virtual_ip_range_end", 250),
            network_publisher=network_publisher,
            bind_address=(network_publisher.listener_bind_address(sensor_ip)
                          if "_bridge" in config else None),
            deployment_secret=deployment_secret,
            restart_max_attempts=int(decoy_cfg.get("restart_max_attempts", 3)),
            restart_window_seconds=int(decoy_cfg.get("restart_window_seconds", 300)),
            hardware_sighting=hardware_sighting,
        ),
        health_check_interval=int(decoy_cfg.get("health_check_interval", 1800)),
    )


def create_scouts_subsystem(
    config: dict[str, Any],
    db: Any,
    event_bus: Any,
    priv_ops: Any,
    hardware_sighting: Any | None = None,
    marker_index: Any | None = None,
    deployment_secret: bytes | None = None,
) -> dict[str, Any] | None:
    """Create the Squirrel Scouts subsystem (scout engine, scheduler, IP manager, mimic orchestrator).

    Returns a dict with 'scheduler', 'mimic_orchestrator', 'ip_manager' keys,
    or None if scouts are disabled.
    """
    scouts_cfg = config.get("scouts", {})
    if not scouts_cfg.get("enabled", True):
        logger.info("Squirrel Scouts disabled in config")
        return None

    from squirrelops_home_sensor.mdns import _get_mdns_hostname
    from squirrelops_home_sensor.network.port_forward import PortForwardManager
    from squirrelops_home_sensor.network.virtual_ip import IPAllocator, VirtualIPManager
    from squirrelops_home_sensor.scouts.engine import ScoutEngine
    from squirrelops_home_sensor.scouts.mdns import MimicMDNSAdvertiser
    from squirrelops_home_sensor.scouts.orchestrator import MimicOrchestrator
    from squirrelops_home_sensor.scouts.scheduler import ScoutScheduler
    from squirrelops_home_sensor.scouts.templates import MimicTemplateGenerator

    # Resolve subnet and sensor IP for IP allocation
    network_cfg = _runtime_network_config(config)
    from squirrelops_home_sensor.scanner.loop import _resolve_subnet

    subnet = _resolve_subnet(network_cfg.get("subnet", "192.168.1.0/24"))

    import ipaddress

    network = ipaddress.IPv4Network(subnet, strict=False)
    # Gateway is typically .1.
    first_host = str(next(network.hosts()))
    gateway_ip = config.get("_lan_context", {}).get("gateway_ip", first_host)
    sensor_ip = _sensor_ip_for_config(config, first_host)
    interface = _resolve_network_interface(
        network_cfg.get("interface", "auto"),
        sensor_ip,
    )

    # Build IP allocator
    allocator = IPAllocator(
        subnet=subnet,
        gateway_ip=gateway_ip,
        sensor_ip=sensor_ip,
        range_start=scouts_cfg.get("virtual_ip_range_start", 200),
        range_end=scouts_cfg.get("virtual_ip_range_end", 250),
        installation_id=str(config.get("sensor_id") or ""),
    )

    # Build virtual IP manager
    ip_manager = VirtualIPManager(
        privileged_ops=priv_ops,
        allocator=allocator,
        db=db,
        interface=interface,
    )

    # Build scout engine
    scout_engine = ScoutEngine(
        db=db,
        deployment_secret=deployment_secret,
        max_concurrent=scouts_cfg.get("max_concurrent_probes", 20),
    )

    # Build scout scheduler
    interval = scouts_cfg.get("interval_minutes", 30)
    scheduler = ScoutScheduler(
        engine=scout_engine,
        db=db,
        event_bus=event_bus,
        interval_minutes=interval,
    )

    # Build mDNS advertiser for mimic hostnames
    mimic_mdns = MimicMDNSAdvertiser()

    # Build port forward manager for privileged port remapping
    port_fwd = PortForwardManager(privileged_ops=priv_ops, interface=interface)

    # Build mimic orchestrator
    template_gen = MimicTemplateGenerator()
    max_mimics = scouts_cfg.get("max_mimic_decoys", 5)
    import socket

    sensor_hostnames = {
        _get_mdns_hostname(),
        socket.gethostname(),
        socket.getfqdn(),
    }
    mimic_orchestrator = MimicOrchestrator(
        native_host=getattr(priv_ops, "native", False) is True,
        credential_filename=config.get("credential_filename"),
        marker_index=marker_index,
        deployment_secret=deployment_secret,
        scout_engine=scout_engine,
        template_generator=template_gen,
        ip_manager=ip_manager,
        event_bus=event_bus,
        db=db,
        max_mimics=max_mimics,
        mdns_advertiser=mimic_mdns,
        port_forward_manager=port_fwd,
        sensor_hostnames=sensor_hostnames,
        installation_id=str(config.get("sensor_id") or ""),
        backend_bind_address_for=priv_ops.listener_bind_address,
        hardware_sighting=hardware_sighting,
    )
    # Every scheduled or manual scout cycle also fills available mimic capacity.
    scheduler.set_post_scout_hook(mimic_orchestrator.evaluate_and_deploy)

    logger.info(
        "Squirrel Scouts initialized: interval=%dm, max_mimics=%d, ip_range=.%d-.%d",
        interval,
        max_mimics,
        scouts_cfg.get("virtual_ip_range_start", 200),
        scouts_cfg.get("virtual_ip_range_end", 250),
    )

    return {
        "scheduler": scheduler,
        "mimic_orchestrator": mimic_orchestrator,
        "ip_manager": ip_manager,
        "mimic_mdns": mimic_mdns,
        "port_forward_manager": port_fwd,
    }


def create_exposure_audit(
    config: dict[str, Any],
    db: Any,
    event_bus: Any,
    network_identity_monitor: Any | None,
) -> Any:
    """Build the internet exposure audit (squirrelops/docs/home-specs/2026-12-02-internet-exposure-audit.md).

    The audit trusts only the gateway the privileged helper verified
    (``_lan_context``). Without one, it
    records ``no_gateway`` and sends nothing. With one, Router Guard must also
    vouch for it (``RouterGuardGatewayCheck``): while the gateway pin is
    missing, contested, or changed, the audit records ``gateway_unverified``
    and sends nothing.
    """
    from squirrelops_home_sensor.network.nat_pmp import probe_nat_pmp
    from squirrelops_home_sensor.network.upnp_igd import IGDClient
    from squirrelops_home_sensor.scanner.ssdp_scanner import SSDPScanner
    from squirrelops_home_sensor.security.exposure import (
        ExposureLedger,
        GatewayContext,
        InternetExposureAudit,
        RouterGuardGatewayCheck,
    )

    def gateway() -> GatewayContext | None:
        context = config.get("_lan_context")
        if not context or not context.get("gateway_ip") or not context.get("sensor_ip"):
            return None
        return GatewayContext(
            gateway_ip=context["gateway_ip"], sensor_ip=context["sensor_ip"]
        )

    if network_identity_monitor is None:
        # Production always builds Router Guard with the scan loop. Without it
        # nothing could vouch for the gateway, so the audit must not run.
        raise RuntimeError("The internet exposure audit requires Router Guard")

    verified = gateway()
    ledger = ExposureLedger(
        db=db,
        event_bus=event_bus,
        sensor_ip=verified.sensor_ip if verified else None,
    )
    return InternetExposureAudit(
        ledger=ledger,
        gateway=gateway,
        discover=SSDPScanner(
            multicast_interface_ip=verified.sensor_ip if verified else None,
        ).gateway_services,
        client_factory=IGDClient,
        nat_pmp_probe=probe_nat_pmp,
        gateway_pin_intact=RouterGuardGatewayCheck(network_identity_monitor, db),
    )


def create_exposure_audit_scheduler(
    config: dict[str, Any],
    db: Any,
    event_bus: Any,
    network_identity_monitor: Any | None,
) -> Any:
    """Run the internet exposure audit on its own timer.

    It used to ride on the Squirrel Scouts cycle, so turning Scouts off (the
    Lite profile, or ``scouts.enabled: false``) silently stopped it. Its
    interval is ``exposure_audit.interval_minutes``, 30 by default, the
    Scouts default it ran on before.
    """
    from squirrelops_home_sensor.security.exposure import (
        DEFAULT_AUDIT_INTERVAL_MINUTES,
        ExposureAuditScheduler,
    )

    audit = create_exposure_audit(config, db, event_bus, network_identity_monitor)
    interval_minutes = int(
        (config.get("exposure_audit") or {}).get(
            "interval_minutes", DEFAULT_AUDIT_INTERVAL_MINUTES
        )
    )
    return ExposureAuditScheduler(
        audit.run, event_bus, interval_seconds=interval_minutes * 60.0
    )


class _OrchestratorWrapper:
    """Wraps DecoyOrchestrator: resume at start, then health checks on a schedule."""

    def __init__(self, orchestrator: Any, *, health_check_interval: int = 1800) -> None:
        from squirrelops_home_sensor.decoys.orchestrator import DecoyHealthMonitor

        self._orchestrator = orchestrator
        self.health_monitor = DecoyHealthMonitor(
            orchestrator, interval=health_check_interval
        )

    @property
    def inner(self) -> Any:
        return self._orchestrator

    async def start(self) -> None:
        """Resume any previously active decoys from the database."""
        try:
            resumed = await self._orchestrator.resume_active()
            if resumed:
                logger.info("Resumed %d decoys at startup", resumed)
        except Exception:
            logger.exception("Failed to resume decoys at startup")
        await self.health_monitor.start()

    async def stop(self) -> None:
        # Stop checking first, or shutdown looks like every listener died.
        await self.health_monitor.stop()
        await self._orchestrator.stop_all()


def _log_deep_decoy_not_started(diagnostics: dict[str, str | None]) -> None:
    """Tell the operator whether Studio is stopped on purpose or failed to start."""
    if diagnostics.get("status") == "stopped":
        logger.info(
            "Studio Mini deep decoy is stopped by the operator; enable it from "
            "the Decoys tab to publish it"
        )
        return
    logger.warning(
        "Studio Mini deep decoy is unavailable; no real-protocol ports were "
        "published. Reason: %s",
        diagnostics.get("reason") or "no reason recorded",
    )


# ---------------------------------------------------------------------------
# CLI argument parsing
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse command-line arguments.

    Parameters
    ----------
    argv:
        Argument list.  Defaults to ``sys.argv[1:]`` when ``None``.
    """
    parser = argparse.ArgumentParser(
        prog="squirrelops_home_sensor",
        description="SquirrelOps Home network security sensor",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Path to YAML configuration file",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Port for the API server (default: config/env value or 8443)",
    )
    parser.add_argument(
        "--no-tls",
        action="store_true",
        default=False,
        help="Disable TLS (development only)",
    )
    parser.add_argument(
        "--show-pairing-code",
        action="store_true",
        default=False,
        help="Print the current one-time setup key from a running sensor and exit",
    )
    return parser.parse_args(argv)


# ---------------------------------------------------------------------------
# Pairing setup-key display
# ---------------------------------------------------------------------------


def _pairing_key_file(config: dict[str, Any]) -> Path:
    data_dir = Path(config.get("sensor", {}).get("data_dir", "./data"))
    return data_dir / "pairing-key"


def _local_pairing_socket(config: dict[str, Any]) -> Path:
    configured = config.get("pairing", {}).get("socket_path")
    if configured:
        return Path(configured).expanduser()
    data_dir = Path(config.get("sensor", {}).get("data_dir", "./data"))
    return data_dir.parent / "run" / "pairing.sock"


def _local_enrollment_socket(config: dict[str, Any]) -> Path:
    data_dir = Path(config.get("sensor", {}).get("data_dir", "./data"))
    return data_dir.parent / "run" / "enrollment.sock"


def _display_pairing_code(code: str, config: dict[str, Any]) -> None:
    """Print the setup key and store a private recovery copy.

    The file is mode 0600 inside the private data directory for an administrator
    or service operator using ``--show-pairing-code``; no secret is written to
    a shared temporary directory. Production never serves this key over a local
    socket because a connected descriptor can outlive or be passed away from
    the process identity checked at accept time.
    """
    from squirrelops_home_sensor.secure_io import atomic_write_private_text

    sensor_name = config.get("sensor", {}).get("name", "SquirrelOps")

    banner = (
        "\n"
        "╔════════════════════════════════════════════════════════════╗\n"
        "║                                                            ║\n"
        f"║   🐿️  {sensor_name} Sensor Setup Key\n"
        "║                                                            ║\n"
        f"║       {code}\n"
        "║                                                            ║\n"
        "║   Enter this key in the SquirrelOps Home app to pair.      ║\n"
        "║   It expires after 10 minutes or after it is used.         ║\n"
        "║                                                            ║\n"
        "╚════════════════════════════════════════════════════════════╝\n"
    )
    # Only show the setup key in an interactive terminal. Packaged launchd
    # stdout is a log file and must never receive pairing credentials.
    if sys.stdout.isatty():
        print(banner, flush=True)

    # Refresh the administrator-only recovery file without logging the key.
    key_file = _pairing_key_file(config)
    atomic_write_private_text(key_file, code + "\n")
    logger.info("Pairing setup key stored privately at %s", key_file)


# ---------------------------------------------------------------------------
# Main run coroutine
# ---------------------------------------------------------------------------


class _RuntimeResources:
    """Mutable ownership record for partially started sensor resources."""

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.db: Any | None = None
        self.retention_scheduler: Any | None = None
        self.retention_start_attempted = False
        self.phones: Any | None = None
        self.alert_dispatcher: Any | None = None
        self.alert_dispatcher_start_attempted = False
        self.self_test: Any | None = None
        self.self_test_start_attempted = False
        self.orchestrator: Any | None = None
        self.orchestrator_start_attempted = False
        self.scan_loop: Any | None = None
        self.scan_start_attempted = False
        self.name_probe: Any | None = None
        self.name_probe_start_attempted = False
        self.honey_names: Any | None = None
        self.honey_names_start_attempted = False
        self.decoy_alert_handler: Any | None = None
        self.exposure_scheduler: Any | None = None
        self.exposure_scheduler_start_attempted = False
        self.scout_scheduler: Any | None = None
        self.scout_scheduler_start_attempted = False
        self.mimic_orchestrator: Any | None = None
        self.mimic_start_attempted = False
        self.deep_orchestrator: Any | None = None
        self.deep_start_attempted = False
        self.ip_manager: Any | None = None
        self.mimic_network_attempted = False
        self.mimic_network_state_known = False
        self.mimic_mdns: Any | None = None
        self.mimic_mdns_start_attempted = False
        self.port_fwd: Any | None = None
        self.mdns: Any | None = None
        self.mdns_start_attempted = False
        self.tailnet: Any | None = None
        self.recovery: Any | None = None
        self.local_pairing: Any | None = None
        self.local_pairing_start_attempted = False
        self.local_enrollment: Any | None = None
        self.local_enrollment_start_attempted = False
        self.api_sockets: list[socket.socket] = []
        # Set when the sensor must exit with a documented code after an
        # otherwise orderly shutdown (for example, the verified LAN moved).
        self.exit_reason: ApiListenerExitError | None = None
        self.cleaned = False


async def withdraw_leftover_aliases(db: Any, config: dict[str, Any]) -> int:
    """Withdraw OS aliases an earlier run left, for a run that never
    reconciled its own persisted network.

    A run that crashed leaves its fake hosts' aliases published. The next run
    withdraws them in its startup reconciliation, under the packet-filter
    quarantine. A run that exits before that point (a schema migration that
    fails, or any other startup error after the database opens) would leave
    them published until a later run gets further, so its shutdown withdraws
    every alias still recorded as live. The rows stay unreleased, so the next
    run's reconciliation still quarantines and settles each one, and the
    packet filter is left as it is (it can only deny more).

    Only after the database opened: by then this process holds the API port,
    so no other sensor is serving from this data directory. Only with a
    helper-verified LAN (``_lan_context``); without one there is no helper to
    ask. A port-in-use exit happens before the database opens and changes no
    network state: the port's holder may be another sensor whose aliases
    these are. Returns the number withdrawn.
    """
    context = config.get("_lan_context")
    if not context:
        return 0
    try:
        cursor = await db.execute(
            "SELECT ip_address, interface FROM virtual_ips WHERE released_at IS NULL"
        )
        rows = [(str(row[0]), row[1]) for row in await cursor.fetchall()]
    except Exception:
        logger.warning(
            "Could not read the saved virtual IPs; leaving any aliases from an "
            "earlier run for the next startup",
            exc_info=True,
        )
        return 0
    if not rows:
        return 0
    from squirrelops_home_sensor.privileged.helper import create_privileged_ops

    ops = create_privileged_ops()
    withdrawn = 0
    for ip, interface in rows:
        try:
            removed = await ops.remove_ip_alias(
                ip, interface=str(interface or context["interface"])
            )
        except Exception:
            logger.exception("Could not withdraw virtual IP alias %s", ip)
            removed = False
        if removed:
            withdrawn += 1
        else:
            logger.error(
                "Virtual IP alias %s from an earlier run could not be withdrawn; "
                "its packet-filter isolation is retained",
                ip,
            )
    logger.warning(
        "Startup ended before reconciling saved virtual IPs: withdrew %d of %d "
        "alias(es) left by an earlier run",
        withdrawn,
        len(rows),
    )
    return withdrawn


async def _cleanup_runtime(runtime: _RuntimeResources) -> list[BaseException]:
    """Unwind all attempted startup steps without skipping later cleanup."""
    if runtime.cleaned:
        return []
    runtime.cleaned = True
    errors: list[BaseException] = []

    async def stop_step(label: str, operation: Any) -> Any | None:
        logger.info("%s...", label)
        try:
            result = operation()
            if inspect.isawaitable(result):
                return await result
            return result
        except BaseException as exc:
            errors.append(exc)
            logger.exception("%s failed during sensor shutdown", label)
            return None

    if runtime.api_sockets:
        # Uvicorn closes its servers on a normal stop; these may never have
        # been served if startup failed after the bind.
        close_sockets(runtime.api_sockets)
        runtime.api_sockets = []

    if (
        runtime.retention_scheduler is not None
        and runtime.retention_start_attempted
    ):
        await stop_step(
            "Stopping alert retention scheduler",
            runtime.retention_scheduler.stop,
        )

    # Stop probing before any decoy is torn down, so shutdown is never
    # reported as a detection failure.
    if runtime.self_test is not None and runtime.self_test_start_attempted:
        await stop_step("Stopping tripwire self-test", runtime.self_test.stop)
    if runtime.alert_dispatcher is not None and runtime.alert_dispatcher_start_attempted:
        await stop_step(
            "Stopping alert delivery",
            runtime.alert_dispatcher.stop,
        )

    if runtime.tailnet is not None:
        await stop_step("Stopping remote management", runtime.tailnet.stop)
    if runtime.recovery is not None:
        await stop_step("Stopping Linux recovery socket", runtime.recovery.stop)
    if runtime.phones is not None:
        await stop_step("Stopping phone alerts", runtime.phones.stop)

    if runtime.local_pairing is not None and runtime.local_pairing_start_attempted:
        await stop_step(
            "Stopping local pairing socket",
            runtime.local_pairing.stop,
        )

    if runtime.local_enrollment is not None and runtime.local_enrollment_start_attempted:
        await stop_step(
            "Stopping local enrollment socket",
            runtime.local_enrollment.stop,
        )

    if runtime.mdns is not None and runtime.mdns_start_attempted:
        await stop_step("Stopping mDNS advertisement", runtime.mdns.stop)

    if runtime.name_probe is not None and runtime.name_probe_start_attempted:
        await stop_step("Stopping name-poisoning tripwire", runtime.name_probe.stop)

    if runtime.honey_names is not None and runtime.honey_names_start_attempted:
        await stop_step("Stopping honey-name listener", runtime.honey_names.stop)

    # After the honey-name listener, so the lookups it published on the way
    # out are recorded too.
    if runtime.decoy_alert_handler is not None:
        await stop_step("Stopping honey-name alert recording", runtime.decoy_alert_handler.stop)

    if runtime.exposure_scheduler is not None and runtime.exposure_scheduler_start_attempted:
        await stop_step(
            "Stopping internet exposure audit",
            runtime.exposure_scheduler.stop,
        )

    if runtime.scan_loop is not None and runtime.scan_start_attempted:
        await stop_step("Stopping scan loop", runtime.scan_loop.stop)

    if runtime.scout_scheduler is not None and runtime.scout_scheduler_start_attempted:
        await stop_step(
            "Stopping scout scheduler",
            runtime.scout_scheduler.stop,
        )

    if runtime.deep_orchestrator is not None and runtime.deep_start_attempted:
        await stop_step(
            "Stopping Studio Mini deep decoy",
            runtime.deep_orchestrator.stop_all,
        )

    if runtime.mimic_orchestrator is not None and (
        runtime.mimic_start_attempted or runtime.mimic_network_attempted
    ):
        await stop_step(
            "Stopping mimic orchestrator",
            runtime.mimic_orchestrator.stop_all,
        )

    if runtime.mimic_mdns is not None and runtime.mimic_mdns_start_attempted:
        await stop_step(
            "Stopping mimic mDNS advertiser",
            runtime.mimic_mdns.stop,
        )

    if runtime.ip_manager is not None and runtime.mimic_network_attempted:
        logger.info("Removing virtual IP aliases...")
        alias_state_known = True
        try:
            removed = await runtime.ip_manager.remove_all()
            if removed:
                logger.info("Removed %d virtual IP aliases", removed)
        except BaseException as exc:
            alias_state_known = False
            errors.append(exc)
            logger.exception("Removing virtual IP aliases failed during sensor shutdown")

        active_ips: set[str] = set()
        if alias_state_known:
            try:
                active_ips = set(runtime.ip_manager.active_ips)
            except BaseException as exc:
                alias_state_known = False
                errors.append(exc)
                logger.exception("Could not verify virtual IP alias state during shutdown")

        if not runtime.mimic_network_state_known:
            logger.critical(
                "Retaining packet-filter isolation because persisted virtual "
                "IP reconciliation did not complete"
            )
        elif not alias_state_known:
            logger.critical(
                "Retaining packet-filter isolation because virtual IP alias "
                "removal could not be verified"
            )
        elif active_ips:
            logger.critical(
                "Retaining packet-filter isolation because %d virtual IP "
                "alias(es) could not be removed: %s",
                len(active_ips),
                ", ".join(sorted(active_ips)),
            )
        elif runtime.port_fwd is not None:
            clear_result = await stop_step(
                "Clearing port forwarding rules",
                runtime.port_fwd.clear_all,
            )
            if clear_result is False:
                error = RuntimeError("Failed to clear port forwarding rules")
                errors.append(error)
                logger.error("%s", error)

    if runtime.orchestrator is not None and runtime.orchestrator_start_attempted:
        await stop_step(
            "Stopping decoy orchestrator",
            runtime.orchestrator.stop,
        )

    if runtime.db is not None and not runtime.mimic_network_attempted:
        # This run never reconciled the saved virtual IPs; withdraw any alias
        # a crashed earlier run left published.
        await stop_step(
            "Withdrawing virtual IP aliases left by an earlier run",
            lambda: withdraw_leftover_aliases(runtime.db, runtime.config),
        )

    if runtime.db is not None:
        await stop_step("Closing database", runtime.db.close)

    try:
        _pairing_key_file(runtime.config).unlink(missing_ok=True)
    except OSError:
        logger.warning(
            "Could not remove the ephemeral pairing setup-key file",
            exc_info=True,
        )

    if not errors:
        logger.info("Sensor shutdown complete")
    else:
        logger.error(
            "Sensor shutdown completed with %d cleanup error(s)",
            len(errors),
        )
    return errors


class _RuntimeManagedServer(uvicorn.Server):
    """HTTP server bound to the sensor's resource lifetime."""

    def __init__(self, config: uvicorn.Config, *, runtime: _RuntimeResources) -> None:
        super().__init__(config)
        self._runtime = runtime

    async def _serve(self, sockets: list[socket.socket] | None = None) -> None:
        # Uvicorn's serve() replays captured signals after _serve() returns.
        # SIGTERM can terminate the process immediately, while SIGINT can cancel
        # async cleanup. Keep resource teardown inside that signal boundary.
        # Real-process regression tests protect this pinned Uvicorn contract.
        try:
            await super()._serve(sockets)
        finally:
            startup_or_run_failed = sys.exc_info()[0] is not None
            cleanup_errors = await _cleanup_runtime(self._runtime)
            if cleanup_errors and not startup_or_run_failed:
                raise RuntimeError(
                    "Sensor shutdown did not complete cleanly"
                ) from cleanup_errors[0]


async def run_sensor(
    config_path: str | None = None,
    port: int | None = None,
    no_tls: bool = False,
) -> None:
    """Start the sensor and run until cancelled.

    This is the top-level coroutine that wires all subsystems together.
    It is designed to be called from ``main()`` or directly in tests.
    """
    # 1. Load config
    config: dict[str, Any] = load_config(config_path)

    config.setdefault("sensor", {})
    if port is not None:
        config["sensor"]["port"] = port
    port = int(config.get("sensor", {}).get("port", 8443))
    no_tls = no_tls or not bool(config.get("sensor", {}).get("tls", {}).get("enabled", True))
    if no_tls:
        config["sensor"].setdefault("tls", {})
        config["sensor"]["tls"]["enabled"] = False

    runtime = _RuntimeResources(config)
    try:
        # Configuration credentials live in the encrypted store, not YAML.
        # Existing plaintext values are migrated before any subsystem reads
        # them, and the legacy YAML copy is scrubbed atomically.
        from squirrelops_home_sensor.config_vault import (
            hydrate_vaulted_config_secrets,
            retire_legacy_push,
            scrub_persisted_config_file,
        )

        secret_store = create_secret_store(config)
        if await retire_legacy_push(config, secret_store):
            logger.warning(
                "Manual APNs delivery retired. Enroll a phone to receive alerts. "
                "Mac notification preferences are unchanged."
            )
        await hydrate_vaulted_config_secrets(config, secret_store)
        config_data_dir = Path(
            config.get("sensor", {}).get("data_dir", "./data")
        )
        if scrub_persisted_config_file(config_data_dir):
            logger.warning(
                "Migrated plaintext configuration credentials into encrypted storage"
            )

        # Resolve the physical LAN before opening state or starting background
        # tasks. The helper remains the authority at every later mutation.
        await resolve_runtime_network(config)

        # Claim the API's addresses before anything is published on the
        # network or opened on disk: a taken port is then one error with
        # nothing to unwind. The sockets listen only once the API can answer.
        listen_plan = plan_listen_addresses(config, no_tls=no_tls)
        listener_data_dir = config["sensor"].get("data_dir", "./data")
        try:
            runtime.api_sockets = bind_listen_sockets(listen_plan.addresses, port)
        except ApiListenerUnavailableError as error:
            error.retry_after = record_listener_failure(listener_data_dir)
            raise
        clear_listener_failures(listener_data_dir)
        logger.info(
            "API will listen on %s (%s)",
            ", ".join(
                f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
                for address in listen_plan.addresses
            ),
            listen_plan.source,
        )

        # 2. Open database
        data_dir = config.get("sensor", {}).get("data_dir", "./data")
        db = await open_db(Path(data_dir) / "squirrelops.db")
        runtime.db = db

        # 3. Run migrations. A schema that cannot be brought current stops
        # startup here, before anything else starts (see main()).
        await bring_schema_current(db, Path(data_dir), config)

        # 3a. Start daily history retention only after the schema is current.
        # Each purge is one write transaction on the shared connection; it
        # runs once immediately, then every 24 hours.
        retention_scheduler = create_retention_scheduler(config, db)
        runtime.retention_scheduler = retention_scheduler
        runtime.retention_start_attempted = True
        await retention_scheduler.start()

        # 3b. Init TLS certs (unless --no-tls)
        ca_key = None
        ca_cert = None
        ssl_certfile = None
        ssl_keyfile = None
        if not no_tls:
            from squirrelops_home_sensor.tls import ensure_tls_certs

            data_dir_path = Path(config.get("sensor", {}).get("data_dir", "./data"))
            sensor_name = config.get("sensor", {}).get(
                "name",
                "SquirrelOps",
            )
            cert_path, key_path, ca_key, ca_cert = await ensure_tls_certs(
                secret_store,
                data_dir=data_dir_path,
                sensor_name=sensor_name,
            )
            ssl_certfile = str(cert_path)
            ssl_keyfile = str(key_path)

        # 4. Init event bus
        event_bus = create_event_bus(db)

        # 4b. Prune orphaned events from the replay log to prevent phantom
        # decoys/alerts from appearing in the app after WebSocket replay.
        pruned = await event_bus._log.prune_orphaned_events()
        if pruned:
            logger.info("Pruned %d orphaned events at startup", pruned)

        # 5. Init scan loop
        scan_loop = create_scan_loop(
            config=config,
            db=db,
            event_bus=event_bus,
        )
        runtime.scan_loop = scan_loop

        # 5a. Remove stored devices the sighting rule rejects (the LAN
        # broadcast entry older sensors inventoried), before any scan or
        # client sees them.
        await remove_non_device_inventory(db, event_bus)

        # 6. Init decoy orchestrator. The install's deployment secret seeds
        # what every decoy presents, so it is loaded before any decoy exists.
        from squirrelops_home_sensor.decoys.deep.orchestrator import (
            load_or_create_deployment_secret,
        )

        deployment_secret = await load_or_create_deployment_secret(secret_store)
        from squirrelops_home_sensor.decoys.markers import MarkerIndex

        markers = MarkerIndex(deployment_secret)
        orchestrator = create_orchestrator(
            marker_index=markers,
            config=config,
            db=db,
            event_bus=event_bus,
            deployment_secret=deployment_secret,
            hardware_sighting=scan_loop.arp_sighting,
        )
        runtime.orchestrator = orchestrator

        # 6b. Init Squirrel Scouts subsystem (scout engine, scheduler, IP
        # manager, mimics).
        priv_ops = scan_loop.privileged_ops
        scouts = create_scouts_subsystem(
            marker_index=markers,
            config=config,
            deployment_secret=deployment_secret,
            db=db,
            event_bus=event_bus,
            priv_ops=priv_ops,
            hardware_sighting=scan_loop.arp_sighting,
        )
        scout_scheduler = scouts["scheduler"] if scouts else None
        mimic_orchestrator = scouts["mimic_orchestrator"] if scouts else None
        ip_manager = scouts["ip_manager"] if scouts else None
        mimic_mdns = scouts["mimic_mdns"] if scouts else None
        port_fwd = scouts["port_forward_manager"] if scouts else None
        runtime.scout_scheduler = scout_scheduler
        runtime.mimic_orchestrator = mimic_orchestrator
        runtime.ip_manager = ip_manager
        runtime.mimic_mdns = mimic_mdns
        runtime.port_fwd = port_fwd
        # The tripwire self-test registers its probes here before connecting.
        # The alert handler reads it after a decoy answered, and the Studio
        # Build Mac's campaign grading asks it, through an injected callable,
        # to leave a probe's observation unsaved. No decoy imports it.
        from squirrelops_home_sensor.selftest.registry import ProbeRegistry

        probe_registry = ProbeRegistry()
        if mimic_orchestrator is not None:
            from squirrelops_home_sensor.decoys.deep.campaign_store import NarrativeStore

            mimic_orchestrator.campaigns = NarrativeStore(
                db, exclude_from_grading=probe_registry.expects,
            )
        deep_orchestrator = None
        if (
            scouts is not None
            and sys.platform == "darwin"
            and bool(config.get("decoys", {}).get("deep_enabled", True))
        ):
            from squirrelops_home_sensor.decoys.deep.orchestrator import (
                DeepDecoyOrchestrator,
            )

            deep_orchestrator = DeepDecoyOrchestrator(
                db=db,
                event_bus=event_bus,
                ip_manager=ip_manager,
                port_forward_manager=port_fwd,
                mdns_advertiser=mimic_mdns,
                backend_bind_address_for=priv_ops.listener_bind_address,
                deployment_secret=deployment_secret,
                state_dir=Path(config["sensor"]["data_dir"]).parent
                / "run/deception-guest",
                grading_exclusion=probe_registry.expects,
                hardware_sighting=scan_loop.arp_sighting,
            )
        runtime.deep_orchestrator = deep_orchestrator
        if mimic_orchestrator is not None:
            scan_loop.set_hostname_advisor_target(mimic_orchestrator)
            # Reuse every regular scan's fresh ARP snapshot to evacuate
            # conflicts before virtual IPs are filtered from device inventory.
            async def _reconcile_deception_ip_conflicts(
                arp_results: list[tuple[str, str]] | None = None,
            ) -> int:
                if deep_orchestrator is None:
                    return await mimic_orchestrator.reconcile_ip_conflicts(arp_results)
                conflicts = await ip_manager.find_conflicts(arp_results)
                evacuated = 0
                for conflict_ip, owner_mac in conflicts.items():
                    if conflict_ip == deep_orchestrator.active_virtual_ip:
                        removed = await deep_orchestrator.handle_ip_conflict(
                            conflict_ip, owner_mac
                        )
                    else:
                        removed = await mimic_orchestrator.handle_ip_conflict(conflict_ip)
                    if removed:
                        evacuated += 1
                if evacuated:
                    await mimic_orchestrator.evaluate_and_deploy(arp_results)
                await deep_orchestrator.reconcile()
                return evacuated

            conflict_hook_result = scan_loop.set_ip_conflict_handler(
                _reconcile_deception_ip_conflicts
            )
            if inspect.isawaitable(conflict_hook_result):
                await conflict_hook_result

        # 7. Create FastAPI app
        app = create_app(config=config, ca_key=ca_key, ca_cert=ca_cert)

        # 7b. Wire up dependency overrides for production
        from squirrelops_home_sensor.api.deps import (
            get_config as _get_config_dep,
        )
        from squirrelops_home_sensor.api.deps import get_db as _get_db_dep
        from squirrelops_home_sensor.api.deps import (
            get_event_bus as _get_event_bus_dep,
        )
        from squirrelops_home_sensor.api.deps import (
            get_privileged_ops as _get_priv_ops_dep,
        )
        from squirrelops_home_sensor.api.deps import (
            get_secret_store as _get_secret_store_dep,
        )
        from squirrelops_home_sensor.api.routes_system import (
            get_scan_loop as _get_scan_loop_dep,
        )

        async def _prod_get_db():
            yield db

        async def _prod_get_config():
            return config

        async def _prod_get_event_bus():
            return event_bus

        async def _prod_get_priv_ops():
            return priv_ops

        async def _prod_get_secret_store():
            return secret_store

        async def _prod_get_scan_loop():
            return scan_loop

        from squirrelops_home_sensor.api.routes_network import (
            get_network_identity_monitor as _get_netid_dep,
        )

        async def _prod_get_network_identity_monitor():
            return getattr(scan_loop, "network_identity_monitor", None)

        app.dependency_overrides[_get_netid_dep] = _prod_get_network_identity_monitor

        app.dependency_overrides[_get_db_dep] = _prod_get_db
        app.dependency_overrides[_get_config_dep] = _prod_get_config
        app.dependency_overrides[_get_event_bus_dep] = _prod_get_event_bus
        app.dependency_overrides[_get_priv_ops_dep] = _prod_get_priv_ops
        app.dependency_overrides[_get_secret_store_dep] = _prod_get_secret_store
        app.dependency_overrides[_get_scan_loop_dep] = _prod_get_scan_loop

        # 7b2. Wire scouts API dependencies
        from squirrelops_home_sensor.api.routes_scouts import (
            get_mimic_orchestrator as _get_mimic_dep,
        )
        from squirrelops_home_sensor.api.routes_scouts import (
            get_scout_scheduler as _get_sched_dep,
        )

        async def _prod_get_scout_scheduler():
            return scout_scheduler

        async def _prod_get_mimic_orchestrator():
            return mimic_orchestrator

        app.dependency_overrides[_get_sched_dep] = _prod_get_scout_scheduler
        app.dependency_overrides[_get_mimic_dep] = _prod_get_mimic_orchestrator

        # 7b3. Wire decoy orchestrator into decoy routes
        from squirrelops_home_sensor.api.routes_decoys import (
            get_decoy_orchestrator as _get_decoy_orch_dep,
        )
        from squirrelops_home_sensor.api.routes_decoys import (
            get_deep_decoy_orchestrator as _get_deep_decoy_orch_dep,
        )

        async def _prod_get_decoy_orchestrator():
            return orchestrator.inner

        async def _prod_get_deep_decoy_orchestrator():
            return deep_orchestrator

        app.dependency_overrides[_get_decoy_orch_dep] = _prod_get_decoy_orchestrator
        app.dependency_overrides[
            _get_deep_decoy_orch_dep
        ] = _prod_get_deep_decoy_orchestrator

        # 7c. Wire up live WebSocket broadcast from event bus
        from squirrelops_home_sensor.api.ws import broadcast_event

        async def _ws_broadcast(event: dict) -> None:
            await broadcast_event(
                seq=event["seq"],
                event_type=event["event_type"],
                payload=event["payload"],
            )

        event_bus.subscribe(["*"], _ws_broadcast)

        # 7c2. Wire alert pipeline: decoy events → alerts → incidents →
        # dispatch.
        from squirrelops_home_sensor.alerts.decoy_handler import (
            DecoyAlertHandler,
        )
        from squirrelops_home_sensor.alerts.dispatcher import (
            ConfigurableAlertDispatcher,
        )
        from squirrelops_home_sensor.alerts.incidents import IncidentGrouper

        incident_grouper = IncidentGrouper(db=db, event_bus=event_bus)
        network_identity_monitor = getattr(scan_loop, "network_identity_monitor", None)
        if network_identity_monitor is not None:
            # A resolver change and a rogue router or DHCP server from one MAC
            # land in one incident, which escalates to Critical.
            network_identity_monitor.set_incident_grouper(incident_grouper)

        from squirrelops_home_sensor import __version__ as sensor_version

        # The response contract names the sensor that observed the alert so a
        # receiver with several sensors can tell them apart.
        if sys.platform == "linux" and config.get("_bridge") is False:
            from squirrelops_home_sensor.phone.management import ManagedPhones

            runtime.phones = ManagedPhones(secret_store, db, event_bus)
            app.state.phones = runtime.phones
            await runtime.phones.restore()
        alert_dispatcher = ConfigurableAlertDispatcher(
            config,
            phone_methods=runtime.phones.methods if runtime.phones else list,
            db=db,
            sensor_id=str(config.get("sensor", {}).get("id") or "") or None,
            sensor_version=sensor_version,
        )
        alert_dispatcher.subscribe_to(event_bus)
        runtime.alert_dispatcher = alert_dispatcher
        # Delivery is durable: re-queue alert events the last run published
        # but never queued, then start the per-method delivery loop.
        runtime.alert_dispatcher_start_attempted = True
        await alert_dispatcher.start()

        decoy_alert_handler = DecoyAlertHandler(
            db=db,
            event_bus=event_bus,
            incident_grouper=incident_grouper,
            probe_registry=probe_registry,
        )
        decoy_alert_handler.subscribe_to(event_bus)
        runtime.decoy_alert_handler = decoy_alert_handler

        from squirrelops_home_sensor.api.routes_self_test import (
            get_self_test_service as _get_self_test_dep,
        )
        from squirrelops_home_sensor.decoys.profile import derive_key
        from squirrelops_home_sensor.selftest.service import SelfTestService
        from squirrelops_home_sensor.selftest.targets import OrchestratorTargetSource

        self_test = SelfTestService(
            db=db,
            event_bus=event_bus,
            registry=probe_registry,
            targets=OrchestratorTargetSource(
                classic=orchestrator.inner,
                mimic=mimic_orchestrator,
                deep=deep_orchestrator,
            ),
            dispatcher=alert_dispatcher,
            sensor_id=str(config.get("sensor", {}).get("id") or "squirrelops"),
            schedule_key=derive_key(deployment_secret, "selftest", "schedule"),
        )
        runtime.self_test = self_test

        async def _prod_get_self_test_service():
            return self_test

        app.dependency_overrides[_get_self_test_dep] = _prod_get_self_test_service

        # Device lifecycle events already existed; this is the subscriber that
        # turns an unknown device joining, a device needing verification, or a
        # MAC change into an alert row.
        from squirrelops_home_sensor.alerts.device_handler import DeviceAlertHandler

        device_alert_handler = DeviceAlertHandler(db=db, event_bus=event_bus)
        device_alert_handler.subscribe_to(event_bus)
        # Alerts written before their device was named (by an earlier version,
        # or while the sensor was down) take the device's current name.
        try:
            await device_alert_handler.refresh_titles()
        except Exception:
            logger.exception("Could not bring device alert titles up to date")

        # 7c3. Name-poisoning tripwire. It always runs its own schedule and
        # reads the live configuration before every probe, so turning it on
        # or off in the app takes effect without a restart. Off by default.
        name_probe = create_name_probe(
            config=config,
            db=db,
            event_bus=event_bus,
            scan_loop=scan_loop,
            ip_manager=ip_manager,
            deployment_secret=deployment_secret,
        )
        runtime.name_probe = name_probe

        # 7c4. Honey-name listener. Passive: it joins the mDNS group and
        # watches for lookups of names that exist only in planted bait.
        honey_names = create_honey_name_monitor(
            config=config,
            db=db,
            event_bus=event_bus,
            scan_loop=scan_loop,
            ip_manager=ip_manager,
        )
        runtime.honey_names = honey_names

        # 7c5. Internet exposure audit, on its own schedule so it runs whether
        # or not Squirrel Scouts does. Router Guard gates every run on the
        # gateway pin.
        exposure_scheduler = create_exposure_audit_scheduler(
            config,
            db,
            event_bus,
            getattr(scan_loop, "network_identity_monitor", None),
        )
        runtime.exposure_scheduler = exposure_scheduler

        # 7d. Wire orchestrator into scan loop for auto-deploy
        scan_loop.set_orchestrator(orchestrator.inner)
        logger.info("Decoy orchestrator wired to scan loop for auto-deploy")

        # 8. Start subsystems (resume decoys first, then start scanning).
        # Flags are set before awaiting start so a component that starts
        # partially and then raises is still asked to unwind.
        runtime.orchestrator_start_attempted = True
        await orchestrator.start()

        # 8b. Start scouts subsystem (restore virtual IPs, resume mimics,
        # start scheduler).
        if scouts:
            missing_components = [
                name
                for name, component in (
                    ("scheduler", scout_scheduler),
                    ("orchestrator", mimic_orchestrator),
                    ("IP manager", ip_manager),
                    ("mDNS advertiser", mimic_mdns),
                    ("port-forward manager", port_fwd),
                )
                if component is None
            ]
            if missing_components:
                raise RuntimeError(
                    "Squirrel Scouts initialization omitted: "
                    + ", ".join(missing_components)
                )
            if not await priv_ops.is_available():
                raise RuntimeError("Squirrel Scouts require a compatible privileged helper")

            runtime.mimic_mdns_start_attempted = True
            await mimic_mdns.start()

            runtime.mimic_network_attempted = True
            # Reserve durable addresses without publishing them. The
            # orchestrator first installs an atomic deny-all quarantine
            # for the complete persisted set, then resumes each listener.
            await ip_manager.load_from_db(restore_aliases=False)
            cleaned = await mimic_orchestrator.prepare_persisted_network()
            if cleaned:
                logger.info(
                    "Removed %d orphaned or stopped virtual IP aliases",
                    cleaned,
                )
            runtime.mimic_network_state_known = True

            if deep_orchestrator is not None:
                runtime.deep_start_attempted = True
                deep_started = await deep_orchestrator.start()
                if not deep_started:
                    _log_deep_decoy_not_started(deep_orchestrator.diagnostics)
            runtime.mimic_start_attempted = True
            resumed = await mimic_orchestrator.resume_active()
            if resumed:
                logger.info("Resumed %d mimic decoys", resumed)
            runtime.scout_scheduler_start_attempted = True
            await scout_scheduler.start()

        # Subscribe before the scan loop starts, so the first scan-complete
        # event that starts the audit's clock is never missed.
        runtime.exposure_scheduler_start_attempted = True
        await exposure_scheduler.start()

        runtime.scan_start_attempted = True
        await scan_loop.start()

        runtime.name_probe_start_attempted = True
        await name_probe.start()

        # After decoys resumed, so bait moved to its honey name on upgrade is
        # in the first watch list.
        if honey_names is not None:
            runtime.honey_names_start_attempted = True
            await honey_names.start()
        # First run waits for resumed decoys to settle, then daily at a
        # per-install minute, with a staleness check between runs.
        runtime.self_test_start_attempted = True
        await self_test.start()

        # 9. Configure and start uvicorn
        uvicorn_kwargs: dict[str, Any] = {}
        if ssl_certfile and ssl_keyfile:
            uvicorn_kwargs["ssl_certfile"] = ssl_certfile
            uvicorn_kwargs["ssl_keyfile"] = ssl_keyfile
            uvicorn_kwargs["ssl_cert_reqs"] = ssl.CERT_OPTIONAL
            uvicorn_kwargs["ssl_ca_certs"] = str(Path(config["sensor"]["data_dir"]) / "ca.crt")

        from squirrelops_home_sensor.tls_client_auth import (
            ClientCertH11Protocol,
            ClientCertWebSocketProtocol,
        )

        if no_tls:
            logger.warning(
                "TLS disabled for development; API restricted to %s",
                ", ".join(listen_plan.addresses),
            )

        # The sockets bound at startup are served; host and port here only
        # label uvicorn's configuration.
        uvicorn_config = uvicorn.Config(
            app=app,
            host=listen_plan.addresses[0],
            port=port,
            log_level="info",
            log_config=None,
            http=ClientCertH11Protocol,
            ws=ClientCertWebSocketProtocol,
            proxy_headers=False,
            **uvicorn_kwargs,
        )
        server = _RuntimeManagedServer(uvicorn_config, runtime=runtime)

        # 10. Start mDNS advertisement of the address the API listens on
        mdns = create_mdns_advertiser(config, port, listen_plan)
        runtime.mdns = mdns
        runtime.mdns_start_attempted = True
        await mdns.start()

        # Generate the one-time setup key before the app connects.
        from squirrelops_home_sensor.api.routes_pairing import (
            _init_pairing_state,
            _maybe_regenerate_code,
        )

        pairing_state = _init_pairing_state(app.state, config)
        if runtime.phones:
            pairing_state["phones"] = runtime.phones

        # Display the pairing setup key and store a private recovery copy.
        pairing_code = getattr(app.state, "pairing_code", None)
        if isinstance(pairing_code, str) and pairing_code:
            _display_pairing_code(pairing_code, config)

        local_enrollment_enabled = bool(
            config.get("pairing", {}).get(
                "local_enrollment_enabled",
                False,
            )
        )
        if local_enrollment_enabled:
            from squirrelops_home_sensor.api.local_enrollment import (
                LocalEnrollmentAuthority,
                LocalEnrollmentServer,
            )

            sensor_config = config.get("sensor", {})
            authority = LocalEnrollmentAuthority(
                db=db,
                ca_key=pairing_state["ca_key"],
                ca_cert=pairing_state["ca_cert"],
                sensor_id=str(
                    sensor_config.get("id")
                    or config.get("sensor_id")
                    or "squirrelops-local"
                ),
                sensor_name=str(
                    sensor_config.get("name")
                    or config.get("sensor_name")
                    or "SquirrelOps Home Sensor"
                ),
            )
            async def invite_device() -> dict:
                from squirrelops_home_sensor.api.routes_pairing import local_device_invitation

                return await local_device_invitation(
                    pairing_state, config, listen_plan.lan_address, port
                )

            app.state.local_enrollment_authority = authority
            local_enrollment = LocalEnrollmentServer(
                str(_local_enrollment_socket(config)),
                authority,
                invitation=invite_device if sys.platform == "darwin" else None,
            )
            runtime.local_enrollment = local_enrollment
            runtime.local_enrollment_start_attempted = True
            await local_enrollment.start()

        # The local socket is deliberately development-only. Kernel peer
        # identity authenticates the process that connected, not necessarily
        # the process that later reads or writes a passed descriptor. Production
        # pairing therefore requires the administrator-readable setup key.
        if bool(
            config.get("pairing", {}).get(
                "allow_unsigned_local",
                False,
            )
        ):
            from squirrelops_home_sensor.api.local_pairing import (
                LocalPairingServer,
            )

            def _get_local_pairing_code() -> str:
                state = _init_pairing_state(app.state, config)
                _maybe_regenerate_code(state)
                return state["code"]

            local_pairing = LocalPairingServer(
                str(_local_pairing_socket(config)),
                _get_local_pairing_code,
                allowed_app_requirement=None,
                allow_unsigned_local=True,
            )
            runtime.local_pairing = local_pairing
            runtime.local_pairing_start_attempted = True
            try:
                await local_pairing.start()
            except Exception:
                logger.warning(
                    "Failed to start development local pairing socket",
                    exc_info=True,
                )
        elif local_enrollment_enabled:
            logger.info(
                "Development setup-key socket disabled; signed-app local "
                "enrollment enabled"
            )
        else:
            logger.info(
                "Local enrollment disabled; retrieve the setup key "
                "with --show-pairing-code"
            )

        if sys.platform == "linux" and config.get("_bridge") is False:
            from squirrelops_home_sensor.recovery import RecoveryServer

            if uvicorn_kwargs and not no_tls:
                from squirrelops_home_sensor.api.tailnet import Tailnet

                runtime.tailnet = Tailnet(app, db, port, uvicorn_kwargs)
                runtime.tailnet.start()
            runtime.recovery = RecoveryServer(db, pairing_state, event_bus=event_bus)
            runtime.recovery.phones = runtime.phones
            try:
                await runtime.recovery.start()
            except OSError:
                logger.exception("Linux client recovery unavailable. Check the runtime directory.")
                runtime.recovery = None

        key_watch = None
        if sys.platform == "darwin":
            key_watch = asyncio.create_task(
                _maintain_setup_key(pairing_state), name="mac-setup-key"
            )
        lan_watch: asyncio.Task[None] | None = None
        if "_bridge" in config:
            lan_watch = asyncio.create_task(
                _monitor_linux_host(config, runtime, server, pairing_state),
                name="linux-host-watch",
            )
        elif listen_plan.follows_verified_lan and listen_plan.lan_address:
            lan_watch = asyncio.create_task(
                _watch_verified_lan(listen_plan.lan_address, runtime, server),
                name="api-lan-watch",
            )
        try:
            try:
                listen_on(runtime.api_sockets, port)
            except ApiListenerUnavailableError as error:
                error.retry_after = record_listener_failure(listener_data_dir)
                raise
            await server.serve(sockets=runtime.api_sockets)
        except asyncio.CancelledError:
            logger.info("Shutdown signal received -- stopping sensor")
        finally:
            if key_watch is not None:
                key_watch.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await key_watch
            if lan_watch is not None:
                lan_watch.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await lan_watch
        if runtime.exit_reason is not None:
            raise runtime.exit_reason
    finally:
        startup_or_run_failed = sys.exc_info()[0] is not None
        cleanup_errors = await _cleanup_runtime(runtime)
        if cleanup_errors and not startup_or_run_failed:
            raise RuntimeError("Sensor shutdown did not complete cleanly") from cleanup_errors[0]


async def _maintain_setup_key(state: dict) -> None:
    """A Mac can be paired remotely after days of unattended operation."""
    from squirrelops_home_sensor.api.routes_pairing import _maybe_regenerate_code

    while True:
        await asyncio.sleep(5)
        async with state["lifecycle_lock"]:
            _maybe_regenerate_code(state)


async def _monitor_linux_host(config: dict, runtime: _RuntimeResources, server: Any, pairing: dict) -> None:
    """Recheck the full route even when the old address is still assigned."""
    from squirrelops_home_sensor.api.routes_pairing import _maybe_regenerate_code
    from squirrelops_home_sensor.cli import write_status
    from squirrelops_home_sensor.privileged.helper import create_privileged_ops

    ops = create_privileged_ops()
    expected = config["_lan_context"]
    helper_id = config["_host"].get("helper_instance")
    failures = 0
    while True:
        try:
            _maybe_regenerate_code(pairing)
            host = await ops.host_status()
            config["_host"] = host
            failures = 0
            changed = host["lan"] != expected or (
                not config["_bridge"] and host.get("helper_instance") != helper_id
            )
        except Exception:
            failures += 1
            logger.exception("Unable to revalidate the installed LAN")
            config["_host"]["firewall_ok"] = False
            changed = failures >= 2
        try:
            write_status(config)
        except OSError:
            logger.exception("Cannot refresh local sensor status")
        if changed:
            logger.error("LAN or native helper changed or is unavailable. Re-verifying on restart.")
            runtime.exit_reason = LanAddressChangedError(
                expected["sensor_ip"], config["_host"]["lan"]["sensor_ip"] if not failures else "unknown",
            )
            server.should_exit = True
            return
        await asyncio.sleep(30)


async def _watch_verified_lan(
    bound_address: str,
    runtime: _RuntimeResources,
    server: Any,
) -> None:
    """Stop the sensor, for a restart, once the verified LAN address moved."""
    from squirrelops_home_sensor.privileged.helper import create_privileged_ops

    def restart(new_address: str) -> None:
        runtime.exit_reason = LanAddressChangedError(bound_address, new_address)
        logger.warning(
            "Verified LAN address moved from %s to %s; stopping the sensor",
            bound_address,
            new_address,
        )
        server.should_exit = True

    await LanAddressWatcher(
        bound_address,
        verify=create_privileged_ops().lan_context,
        on_change=restart,
    ).run()


def exit_for_listener(error: ApiListenerExitError) -> None:
    """Log one line, hold for the back-off, and exit with the documented code."""
    logger.log(error.log_level, "%s", error.operator_message())
    if error.retry_after > 0:
        # Nothing is bound, published or open: SIGTERM may end this at once.
        time.sleep(error.retry_after)
    sys.exit(error.exit_code)


# ---------------------------------------------------------------------------
# Script entry point
# ---------------------------------------------------------------------------


def raise_open_file_limit(target: int = OPEN_FILE_LIMIT) -> int:
    """Raise the soft open-file limit to ``target``, within the hard limit.

    Returns the soft limit in effect afterwards. Never lowers it.
    """
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = target if hard == resource.RLIM_INFINITY else min(target, hard)
    if soft != resource.RLIM_INFINITY and soft < wanted:
        try:
            resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
        except (OSError, ValueError) as error:
            logger.warning("Could not raise the open-file limit from %d: %s", soft, error)
            return soft
        logger.info("Raised the open-file limit from %d to %d", soft, wanted)
        return wanted
    return soft


def main() -> None:
    """Parse CLI args and run the sensor."""
    configure_logging()
    raise_open_file_limit()

    args = parse_args()

    if args.show_pairing_code:
        config = load_config(args.config)
        key_file = _pairing_key_file(config)
        try:
            from squirrelops_home_sensor.api.routes_pairing import CODE_EXPIRY_SECONDS

            with key_file.open(encoding="utf-8") as stream:
                remaining = os.fstat(stream.fileno()).st_mtime + CODE_EXPIRY_SECONDS - time.time()
                if remaining < 30 or remaining > CODE_EXPIRY_SECONDS:
                    sys.exit("Setup key is rotating. Run the command again in 35 seconds.")
                code = stream.read(128).strip()
            print(f"Current pairing setup key: {code}")
        except FileNotFoundError:
            sys.exit("No current setup key. Check the service and retry in a few seconds.")
        except PermissionError:
            print(f"Permission denied reading {key_file}; run as the sensor service user or root.")
        sys.exit(0)

    try:
        asyncio.run(
            run_sensor(
                config_path=args.config,
                port=args.port,
                no_tls=args.no_tls,
            )
        )
    except KeyboardInterrupt:
        logger.info("Interrupted by user")
        sys.exit(0)
    except SchemaMigrationFailedError:
        # Logged where it failed. Waiting before the exit paces launchd's
        # restarts; SIGTERM still ends the wait at once.
        time.sleep(SCHEMA_FAILURE_RETRY_SECONDS)
        sys.exit(EXIT_SCHEMA_MIGRATION_FAILED)
    except ApiListenerExitError as error:
        exit_for_listener(error)


if __name__ == "__main__":
    main()
