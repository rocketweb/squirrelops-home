"""Schema version tracking and migration runner.

Checks the current schema version in the database and applies any pending
migrations in order. Version 0 means no schema exists yet.

From version 14 on, a migration is identified by its version and a stable
name, both recorded in ``schema_version``, and it carries a probe that checks
the tables, columns, and indexes it creates. A version number alone does not
prove that this release's migration ran: an unreleased build once recorded
its own migration as 14, and the runner then skipped the real 14. See
"Schema migrations" in ``docs/DEVELOPMENT.md`` for the rules.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import logging
import re
from collections.abc import Awaitable, Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import aiosqlite

from squirrelops_home_sensor.db.coordinator import execute_script, transaction
from squirrelops_home_sensor.db.schema import SCHEMA_V1_SQL
from squirrelops_home_sensor.db.versions import (
    ATTEMPT_VERSION,
    CAPTURES_VERSION,
    CLIENT_VERSION,
    DEPTH_VERSION,
    PHONES_VERSION,
    POLICY_VERSION,
    REPLIES_VERSION,
    SCHEDULE_VERSION,
    TAILSCALE_VERSION,
)

logger = logging.getLogger(__name__)

Migration = Callable[[aiosqlite.Connection], Awaitable[None]]
# What a migration's probe returns: the artifacts it creates that the
# database lacks, as short descriptions ("table x", "column x.y", "index z").
# Empty means the migration's schema is present.
Probe = Callable[[aiosqlite.Connection], Awaitable[list[str]]]


@dataclass(frozen=True)
class MigrationIdentity:
    """Who a migration is: its version, a name that never changes once it has
    shipped in any build, and the probe for what it creates."""

    version: int
    name: str
    probe: Probe


class MigrationError(RuntimeError):
    """The schema could not be brought to the current version.

    ``version`` and ``migration`` name the step that failed (``version`` is
    None for the runner's own bookkeeping). Each migration is one
    transaction, so the database is left as the last completed step left it.
    """

    def __init__(self, version: int | None, migration: str, reason: str) -> None:
        self.version = version
        self.migration = migration
        self.reason = reason
        step = f"V{version} ({migration})" if version is not None else migration
        super().__init__(f"schema migration {step} failed: {reason}")


class RegisteredMigration:
    """A migration body run as one write transaction: it applies whole or not
    at all, on its own (as tests call it) as under ``apply_migrations``.

    A named migration (``identity``) also checks its own probe once the body
    has run and records its version and name, in the same transaction: a
    migration that did not produce its schema is rolled back, and a recorded
    name always means the schema was there when it was recorded.
    """

    def __init__(
        self,
        migrate: Migration,
        *,
        foreign_keys: bool,
        identity: MigrationIdentity | None,
    ) -> None:
        functools.update_wrapper(self, migrate)
        self.body = migrate
        self.label = migrate.__name__
        self.foreign_keys = foreign_keys
        self.identity = identity

    async def __call__(self, db: aiosqlite.Connection) -> None:
        async with transaction(
            db, label=f"migration {self.label}", foreign_keys=self.foreign_keys
        ):
            await self.body(db)
            identity = self.identity
            if identity is None:
                return
            missing = await identity.probe(db)
            if missing:
                raise RuntimeError(
                    f"V{identity.version} ({identity.name}) ran but its schema is "
                    f"incomplete: missing {_summarize(missing)}"
                )
            await _record_identity(db, identity)


def _migration(
    *,
    foreign_keys: bool = True,
    version: int | None = None,
    name: str | None = None,
    probe: Probe | None = None,
) -> Callable[[Migration], RegisteredMigration]:
    """Register a migration body. See ``RegisteredMigration``.

    From version 14 on, give ``version``, ``name``, and ``probe``. The name
    never changes once it has shipped in any build, and the probe checks only
    what stays true after every later migration (a later rebuild may change
    an earlier table's shape).

    ``foreign_keys=False`` is for a rebuild that drops and replaces a parent
    table: enforcement is off for the transaction, and the coordinator
    refuses to commit a foreign key violation the rebuild introduced.
    """
    named = (version, name, probe)
    if any(part is not None for part in named) and not all(
        part is not None for part in named
    ):
        raise ValueError("a named migration needs its version, name, and probe")
    identity = (
        MigrationIdentity(version, name, probe)
        if version is not None and name is not None and probe is not None
        else None
    )

    def wrap(migrate: Migration) -> RegisteredMigration:
        return RegisteredMigration(migrate, foreign_keys=foreign_keys, identity=identity)

    return wrap


def _summarize(missing: list[str]) -> str:
    shown = ", ".join(missing[:4])
    return shown if len(missing) <= 4 else f"{shown} and {len(missing) - 4} more"


async def _schema_version_columns(db: aiosqlite.Connection) -> set[str]:
    cursor = await db.execute("PRAGMA table_info(schema_version)")
    return {row[1] for row in await cursor.fetchall()}


async def _ensure_identity_column(db: aiosqlite.Connection) -> None:
    """Add ``schema_version.name`` when the table exists without it. Rows
    written before it keep NULL. Older builds insert ``(version,
    applied_at)`` only, which still works."""
    columns = await _schema_version_columns(db)
    if columns and "name" not in columns:
        await db.execute("ALTER TABLE schema_version ADD COLUMN name TEXT")


async def _record_identity(db: aiosqlite.Connection, identity: MigrationIdentity) -> None:
    """Record ``identity`` as applied now, over any row another migration of
    the same version left. Run inside the migration's transaction."""
    await _ensure_identity_column(db)
    await db.execute(
        """INSERT INTO schema_version (version, applied_at, name) VALUES (?, ?, ?)
           ON CONFLICT(version) DO UPDATE SET
               name = excluded.name, applied_at = excluded.applied_at
           WHERE schema_version.name IS NOT excluded.name""",
        (identity.version, datetime.now(UTC).isoformat(), identity.name),
    )


@_migration()
async def _apply_v1(db: aiosqlite.Connection) -> None:
    """Apply schema version 1: create all initial tables and indexes."""
    await execute_script(db, SCHEMA_V1_SQL)
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT INTO schema_version (version, applied_at) VALUES (?, ?)",
        (1, now),
    )


async def _column_exists(db: aiosqlite.Connection, table: str, column: str) -> bool:
    """Check whether a column already exists in a table."""
    cursor = await db.execute(f"PRAGMA table_info({table})")
    rows = await cursor.fetchall()
    return any(row[1] == column for row in rows)


@_migration()
async def _apply_v2(db: aiosqlite.Connection) -> None:
    """Apply schema version 2: add model_name column to devices."""
    if not await _column_exists(db, "devices", "model_name"):
        await db.execute("ALTER TABLE devices ADD COLUMN model_name TEXT")
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT INTO schema_version (version, applied_at) VALUES (?, ?)",
        (2, now),
    )


@_migration()
async def _apply_v3(db: aiosqlite.Connection) -> None:
    """V3: Add area column to devices table."""
    if not await _column_exists(db, "devices", "area"):
        await db.execute("ALTER TABLE devices ADD COLUMN area TEXT")
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (3, now),
    )


async def _table_exists(db: aiosqlite.Connection, table: str) -> bool:
    """Check whether a table already exists in the database."""
    cursor = await db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
        (table,),
    )
    return await cursor.fetchone() is not None


@_migration()
async def _apply_v4(db: aiosqlite.Connection) -> None:
    """V4: Add device_open_ports and security_insight_state tables."""
    if not await _table_exists(db, "device_open_ports"):
        await execute_script(db, """
            CREATE TABLE device_open_ports (
                id          INTEGER PRIMARY KEY,
                device_id   INTEGER NOT NULL REFERENCES devices(id),
                port        INTEGER NOT NULL,
                protocol    TEXT NOT NULL DEFAULT 'tcp',
                first_seen  TEXT NOT NULL,
                last_seen   TEXT NOT NULL,
                UNIQUE(device_id, port, protocol)
            );
            CREATE INDEX idx_device_ports_device ON device_open_ports(device_id);
            CREATE INDEX idx_device_ports_port ON device_open_ports(port);
        """)

    if not await _table_exists(db, "security_insight_state"):
        await execute_script(db, """
            CREATE TABLE security_insight_state (
                id          INTEGER PRIMARY KEY,
                device_id   INTEGER NOT NULL REFERENCES devices(id),
                insight_key TEXT NOT NULL,
                alert_id    INTEGER REFERENCES home_alerts(id),
                dismissed   INTEGER NOT NULL DEFAULT 0,
                created_at  TEXT NOT NULL,
                resolved_at TEXT,
                UNIQUE(device_id, insight_key)
            );
            CREATE INDEX idx_insight_state_device ON security_insight_state(device_id);
            CREATE INDEX idx_insight_state_key ON security_insight_state(insight_key);
        """)

    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (4, now),
    )


@_migration()
async def _apply_v5(db: aiosqlite.Connection) -> None:
    """V5: Add service_name and banner columns to device_open_ports."""
    if not await _column_exists(db, "device_open_ports", "service_name"):
        await db.execute("ALTER TABLE device_open_ports ADD COLUMN service_name TEXT")
    if not await _column_exists(db, "device_open_ports", "banner"):
        await db.execute("ALTER TABLE device_open_ports ADD COLUMN banner TEXT")

    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (5, now),
    )


@_migration()
async def _apply_v6(db: aiosqlite.Connection) -> None:
    """V6: Add Squirrel Scouts tables -- service profiles, virtual IPs, mimic templates."""
    if not await _table_exists(db, "service_profiles"):
        await execute_script(db, """
            CREATE TABLE service_profiles (
                id INTEGER PRIMARY KEY,
                device_id INTEGER NOT NULL REFERENCES devices(id),
                ip_address TEXT NOT NULL,
                port INTEGER NOT NULL,
                protocol TEXT NOT NULL DEFAULT 'tcp',
                service_name TEXT,
                http_status INTEGER,
                http_headers TEXT,
                http_body_snippet TEXT,
                http_server_header TEXT,
                favicon_hash TEXT,
                tls_cn TEXT,
                tls_issuer TEXT,
                tls_not_after TEXT,
                protocol_version TEXT,
                scouted_at TEXT NOT NULL,
                UNIQUE(device_id, port, protocol)
            );
            CREATE INDEX idx_svc_profiles_device ON service_profiles(device_id);
        """)

    if not await _table_exists(db, "virtual_ips"):
        await execute_script(db, """
            CREATE TABLE virtual_ips (
                id INTEGER PRIMARY KEY,
                ip_address TEXT NOT NULL UNIQUE,
                interface TEXT NOT NULL DEFAULT 'en0',
                decoy_id INTEGER REFERENCES decoys(id),
                created_at TEXT NOT NULL,
                released_at TEXT
            );
        """)

    if not await _table_exists(db, "mimic_templates"):
        await execute_script(db, """
            CREATE TABLE mimic_templates (
                id INTEGER PRIMARY KEY,
                source_device_id INTEGER REFERENCES devices(id),
                source_ip TEXT NOT NULL,
                device_category TEXT NOT NULL,
                routes_json TEXT NOT NULL,
                server_header TEXT,
                credential_types_json TEXT,
                mdns_service_type TEXT,
                mdns_name TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
        """)

    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (6, now),
    )


@_migration()
async def _apply_v7(db: aiosqlite.Connection) -> None:
    """V7: Deduplicate historical security alerts.

    Before the security_insight_state dedup table was introduced (V4), the
    analyzer created a new alert for every scan cycle that found the same open
    port on the same device.  This migration removes those historical duplicates,
    keeping only the latest alert per unique (device_id, alert_type, title)
    combination. Insight state entries that reference a discarded duplicate are
    repointed to the retained alert before cleanup.
    """
    # Step 1: Count duplicates so we can log useful info
    cursor = await db.execute("""
        SELECT COUNT(*) FROM home_alerts
        WHERE incident_id IS NULL
        AND id NOT IN (
            SELECT MAX(id) FROM home_alerts
            WHERE incident_id IS NULL
            GROUP BY device_id, alert_type, title
        )
    """)
    row = await cursor.fetchone()
    dup_count = row[0] if row else 0

    if dup_count > 0:
        # Step 2: Repoint insight state before deleting referenced alerts.
        await db.execute("""
            UPDATE security_insight_state
            SET alert_id = (
                SELECT MAX(winner.id)
                FROM home_alerts AS referenced
                JOIN home_alerts AS winner
                  ON winner.incident_id IS NULL
                 AND winner.device_id IS referenced.device_id
                 AND winner.alert_type = referenced.alert_type
                 AND winner.title = referenced.title
                WHERE referenced.id = security_insight_state.alert_id
                  AND referenced.incident_id IS NULL
            )
            WHERE alert_id IN (
                SELECT id FROM home_alerts
                WHERE incident_id IS NULL
                AND id NOT IN (
                    SELECT MAX(id) FROM home_alerts
                    WHERE incident_id IS NULL
                    GROUP BY device_id, alert_type, title
                )
            )
        """)

        # Step 3: Delete duplicate standalone alerts, keeping only the latest.
        await db.execute("""
            DELETE FROM home_alerts
            WHERE incident_id IS NULL
            AND id NOT IN (
                SELECT MAX(id) FROM home_alerts
                WHERE incident_id IS NULL
                GROUP BY device_id, alert_type, title
            )
        """)

        # Step 4: Clean up pre-existing orphaned insight state.
        await db.execute("""
            DELETE FROM security_insight_state
            WHERE alert_id IS NOT NULL
            AND alert_id NOT IN (SELECT id FROM home_alerts)
        """)

    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (7, now),
    )

    if dup_count > 0:
        logger.info(
            "V7 migration: removed %d duplicate alerts, keeping latest per condition",
            dup_count,
        )


async def _apply_v8_steps(db: aiosqlite.Connection) -> None:
    """V8: Alert grouping by issue type.

    Adds columns for grouped alerts (issue_key, affected_devices, device_count,
    risk_description, remediation) and consolidates existing per-device
    security.port_risk alerts into one grouped alert per issue type.
    """
    import json

    # -- Schema additions --
    if not await _column_exists(db, "home_alerts", "issue_key"):
        await db.execute("ALTER TABLE home_alerts ADD COLUMN issue_key TEXT")
    if not await _column_exists(db, "home_alerts", "affected_devices"):
        await db.execute("ALTER TABLE home_alerts ADD COLUMN affected_devices TEXT")
    if not await _column_exists(db, "home_alerts", "device_count"):
        await db.execute(
            "ALTER TABLE home_alerts ADD COLUMN device_count INTEGER DEFAULT 1"
        )
    if not await _column_exists(db, "home_alerts", "risk_description"):
        await db.execute("ALTER TABLE home_alerts ADD COLUMN risk_description TEXT")
    if not await _column_exists(db, "home_alerts", "remediation"):
        await db.execute("ALTER TABLE home_alerts ADD COLUMN remediation TEXT")

    # Index for fast issue_key lookups
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_alerts_issue_key "
        "ON home_alerts(issue_key) WHERE issue_key IS NOT NULL"
    )

    # -- Data migration: consolidate per-device alerts into grouped alerts --
    cursor = await db.execute(
        "SELECT * FROM home_alerts WHERE alert_type = 'security.port_risk' "
        "AND issue_key IS NULL ORDER BY created_at DESC"
    )
    rows = list(await cursor.fetchall())
    groups: dict[str, list[dict]] = {}

    if rows:
        # Group alerts by (port, service_name) extracted from detail JSON
        for row in rows:
            detail = row["detail"]
            if isinstance(detail, str):
                try:
                    detail = json.loads(detail)
                except (json.JSONDecodeError, TypeError):
                    detail = {}
            if not isinstance(detail, dict):
                detail = {}

            port = detail.get("port")
            service_name = detail.get("service_name", "")

            # Build issue key matching the new logic
            service_slug = service_name.lower().replace(" ", "_")
            if "unencrypted" in service_slug:
                issue_key = "port_risk:unencrypted_admin"
            elif port is not None:
                issue_key = f"port_risk:{service_slug}:{port}"
            else:
                continue

            groups.setdefault(issue_key, []).append(dict(row))

        for issue_key, alert_rows in groups.items():
            # First row is the latest (ORDER BY created_at DESC)
            winner = alert_rows[0]
            winner_id = winner["id"]

            # Build affected_devices from all alerts in this group
            affected = []
            seen_device_ids: set[int] = set()
            for a in alert_rows:
                detail = a["detail"]
                if isinstance(detail, str):
                    try:
                        detail = json.loads(detail)
                    except (json.JSONDecodeError, TypeError):
                        detail = {}
                did = a.get("device_id") or detail.get("device_id")
                if did and did not in seen_device_ids:
                    seen_device_ids.add(did)
                    svc = detail.get("service_name", "")
                    title_str = a.get("title", "")
                    display = title_str.replace(f"{svc} open on ", "") if svc else title_str
                    affected.append({
                        "device_id": did,
                        "ip_address": a.get("source_ip", ""),
                        "mac_address": a.get("source_mac"),
                        "display_name": display,
                        "port": detail.get("port", 0),
                    })

            # Extract risk info from winner's detail
            winner_detail = winner["detail"]
            if isinstance(winner_detail, str):
                try:
                    winner_detail = json.loads(winner_detail)
                except (json.JSONDecodeError, TypeError):
                    winner_detail = {}
            risk_desc = winner_detail.get("risk_description", "")
            remediation_text = winner_detail.get("remediation_steps", "")

            # Compute new title
            service_name = winner_detail.get("service_name", "Unknown")
            n = len(affected)
            new_title = f"{service_name} open on {n} device{'s' if n > 1 else ''}"

            # Update the winner alert with grouped data
            await db.execute(
                "UPDATE home_alerts SET "
                "issue_key = ?, affected_devices = ?, device_count = ?, "
                "risk_description = ?, remediation = ?, title = ?, "
                "source_ip = NULL, source_mac = NULL, device_id = NULL "
                "WHERE id = ?",
                (
                    issue_key,
                    json.dumps(affected),
                    n,
                    risk_desc,
                    remediation_text,
                    new_title,
                    winner_id,
                ),
            )

            # Delete non-winner alerts and update insight_state references
            non_winner_ids = [a["id"] for a in alert_rows if a["id"] != winner_id]
            if non_winner_ids:
                placeholders = ",".join("?" * len(non_winner_ids))
                await db.execute(
                    f"UPDATE security_insight_state SET alert_id = ? "
                    f"WHERE alert_id IN ({placeholders})",
                    [winner_id] + non_winner_ids,
                )
                await db.execute(
                    f"DELETE FROM home_alerts WHERE id IN ({placeholders})",
                    non_winner_ids,
                )

    # -- Clean stale alert events from the events replay table --
    # Old alert.new/alert.updated events referencing deleted alerts would
    # cause the app to re-add per-device alerts during WebSocket replay.
    await db.execute(
        "DELETE FROM events WHERE event_type IN ('alert.new', 'alert.updated') "
        "AND json_extract(payload, '$.id') NOT IN (SELECT id FROM home_alerts)"
    )

    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (8, now),
    )
    if rows:
        logger.info(
            "V8 migration: consolidated %d per-device alerts into %d grouped alerts",
            len(rows),
            len(groups),
        )


@_migration()
async def _apply_v8(db: aiosqlite.Connection) -> None:
    """Apply the V8 schema and data migration atomically."""
    await _apply_v8_steps(db)


def _v9_hostname(raw: object, bind_address: str) -> str:
    """Return a durable, canonical ``.local`` hostname for a mimic host."""
    import re

    candidate = str(raw or "").strip().rstrip(".")
    if candidate.lower().endswith(".local"):
        candidate = candidate[:-6].rstrip(".")
    candidate = candidate.lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", candidate):
        suffix = bind_address.rsplit(".", 1)[-1]
        candidate = f"decoy-{suffix}" if suffix.isdigit() else "decoy-host"
    return f"{candidate}.local"


def _v9_unique_hostname(
    hostname: str,
    bind_address: str,
    used: set[str],
) -> str:
    """Return a deterministic collision-free canonical migration hostname."""
    canonical = hostname.lower()
    if canonical not in used:
        used.add(canonical)
        return hostname

    label = hostname.removesuffix(".local")
    address_suffix = bind_address.rsplit(".", 1)[-1]
    suffix = f"-{address_suffix}" if address_suffix.isdigit() else "-2"
    candidate = f"{label[: 63 - len(suffix)].rstrip('-')}{suffix}.local"
    counter = 2
    while candidate.lower() in used:
        suffix = f"-{counter}"
        candidate = f"{label[: 63 - len(suffix)].rstrip('-')}{suffix}.local"
        counter += 1
    used.add(candidate.lower())
    return candidate


def _v9_latest_failure_at(
    current: object,
    candidate: object,
) -> str | None:
    """Return the chronologically latest meaningful legacy failure time."""
    values = [
        str(value).strip()
        for value in (current, candidate)
        if value is not None and str(value).strip()
    ]
    if not values:
        return None

    parsed: list[tuple[datetime, str]] = []
    for value in values:
        normalized = (
            f"{value[:-1]}+00:00"
            if value.upper().endswith("Z")
            else value
        )
        try:
            timestamp = datetime.fromisoformat(normalized)
        except ValueError:
            continue
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(tzinfo=UTC)
        parsed.append((timestamp.astimezone(UTC), value))
    if parsed:
        return max(parsed, key=lambda item: (item[0], item[1]))[1]
    return max(values)


def _v9_service_config(
    raw_config: object,
    *,
    fallback_port: int,
) -> list[dict]:
    """Normalize the legacy multi-port config without discarding behavior."""
    import json

    from squirrelops_home_sensor.scanner.service_names import get_service_name

    config: dict = {}
    if isinstance(raw_config, str):
        try:
            decoded = json.loads(raw_config)
        except (TypeError, json.JSONDecodeError):
            decoded = {}
        if isinstance(decoded, dict):
            config = decoded
    elif isinstance(raw_config, dict):
        config = dict(raw_config)

    raw_services = config.get("port_configs")
    if not isinstance(raw_services, list):
        raw_services = [{"port": fallback_port}]

    services: list[dict] = []
    seen: set[tuple[int, str]] = set()
    for raw_service in raw_services:
        if not isinstance(raw_service, dict):
            continue
        try:
            port = int(raw_service.get("port", fallback_port))
        except (TypeError, ValueError):
            continue
        if not 1 <= port <= 65535:
            continue
        protocol = str(raw_service.get("protocol") or "tcp").strip().lower()
        if protocol not in {"tcp", "udp"}:
            protocol = "tcp"
        key = (port, protocol)
        if key in seen:
            continue
        service = dict(raw_service)
        service["port"] = port
        service["protocol"] = protocol
        if bool(service.get("tls")) or port in {443, 8443, 993, 995, 8883}:
            service["tls"] = True
        service_name = str(
            service.get("service_name") or get_service_name(port) or f"Port {port}"
        ).strip()
        service["service_name"] = service_name
        services.append(service)
        seen.add(key)

    if not services and 1 <= fallback_port <= 65535:
        services.append(
            {
                "port": fallback_port,
                "protocol": "tcp",
                "service_name": get_service_name(fallback_port)
                or f"Port {fallback_port}",
                "protocol_banner": "",
            }
        )
    return services


@_migration()
async def _apply_v9(db: aiosqlite.Connection) -> None:
    """V9: Persist host identities and one stable decoy row per service.

    Older mimic rows represented a complete virtual host and hid all but the
    first advertised port in ``config.port_configs``.  V9 preserves the
    original row as the runtime owner/primary service and creates stable rows
    for the remaining services.  Every service on one virtual IP references
    the same durable ``decoy_hosts`` identity.
    """
    import json

    await db.execute(
        """CREATE TABLE IF NOT EXISTS decoy_hosts (
               id INTEGER PRIMARY KEY,
               hostname TEXT NOT NULL,
               bind_address TEXT NOT NULL,
               source_device_id INTEGER REFERENCES devices(id),
               template_id INTEGER REFERENCES mimic_templates(id),
               tls_cert_pem TEXT,
               tls_key_pem TEXT,
               retired_at TEXT,
               retirement_reason TEXT,
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL
           )"""
    )
    if not await _column_exists(db, "decoys", "host_id"):
        await db.execute(
            "ALTER TABLE decoys ADD COLUMN "
            "host_id INTEGER REFERENCES decoy_hosts(id)"
        )
    if not await _column_exists(db, "decoys", "protocol"):
        await db.execute("ALTER TABLE decoys ADD COLUMN protocol TEXT")
    if not await _column_exists(db, "decoys", "service_name"):
        await db.execute("ALTER TABLE decoys ADD COLUMN service_name TEXT")
    if not await _column_exists(db, "decoys", "is_primary"):
        await db.execute(
            "ALTER TABLE decoys ADD COLUMN "
            "is_primary INTEGER NOT NULL DEFAULT 0"
        )
    if not await _column_exists(db, "decoys", "retired_at"):
        await db.execute("ALTER TABLE decoys ADD COLUMN retired_at TEXT")
    if not await _column_exists(db, "decoys", "retirement_reason"):
        await db.execute(
            "ALTER TABLE decoys ADD COLUMN retirement_reason TEXT"
        )
    if not await _column_exists(db, "service_profiles", "favicon_body"):
        await db.execute(
            "ALTER TABLE service_profiles ADD COLUMN favicon_body BLOB"
        )

    cursor = await db.execute(
        """SELECT *
           FROM decoys
           WHERE decoy_type = 'mimic'
           ORDER BY bind_address,
                    CASE status WHEN 'active' THEN 0 ELSE 1 END,
                    id"""
    )
    mimic_rows = list(await cursor.fetchall())
    rows_by_address: dict[str, list[aiosqlite.Row]] = {}
    for row in mimic_rows:
        rows_by_address.setdefault(row["bind_address"], []).append(row)

    used_hostnames: set[str] = set()
    for bind_address, rows in rows_by_address.items():
        try:
            parsed_bind_address = ipaddress.ip_address(bind_address)
            invalid_binding = (
                parsed_bind_address.version != 4
                or parsed_bind_address.is_unspecified
                or parsed_bind_address.is_loopback
                or parsed_bind_address.is_link_local
                or parsed_bind_address.is_multicast
                or not parsed_bind_address.is_private
            )
        except ValueError:
            invalid_binding = True
        primary_row = rows[0]
        primary_config: dict = {}
        try:
            decoded = json.loads(primary_row["config"] or "{}")
            if isinstance(decoded, dict):
                primary_config = decoded
        except (TypeError, json.JSONDecodeError):
            pass
        raw_hostname = (
            primary_config.get("mdns_hostname")
            or primary_row["name"]
        )
        template_id = primary_config.get("template_id")
        source_device_id = None
        source_ip = None
        source_hostname = None
        template_routes: list[dict] = []
        if isinstance(template_id, int) and not isinstance(template_id, bool):
            source_cursor = await db.execute(
                """SELECT source_device_id, source_ip, mdns_name,
                          routes_json
                   FROM mimic_templates WHERE id = ?""",
                (template_id,),
            )
            source_row = await source_cursor.fetchone()
            if source_row is not None:
                source_device_id = source_row[0]
                source_ip = source_row[1]
                source_hostname = source_row[2]
                try:
                    decoded_routes = json.loads(source_row[3] or "[]")
                except (TypeError, json.JSONDecodeError):
                    decoded_routes = []
                if isinstance(decoded_routes, list):
                    template_routes = [
                        dict(route)
                        for route in decoded_routes
                        if isinstance(route, dict)
                    ]
        hostname = _v9_unique_hostname(
            _v9_hostname(raw_hostname, bind_address),
            bind_address,
            used_hostnames,
        )
        legacy_services = [
            service
            for row in rows
            for service in _v9_service_config(
                row["config"],
                fallback_port=int(row["port"]),
            )
        ]
        routes_by_port: dict[int, list[dict]] = {}
        for route in template_routes:
            try:
                route_port = int(route.get("port"))
            except (TypeError, ValueError):
                continue
            routes_by_port.setdefault(route_port, []).append(route)
        enriched_services: dict[tuple[int, str], dict] = {}
        for service in legacy_services:
            enriched = dict(service)
            routes = enriched.get("routes")
            if not isinstance(routes, list) or not routes:
                routes = routes_by_port.get(int(enriched["port"]), [])
            if routes:
                enriched_routes: list[dict] = []
                for route in routes:
                    if not isinstance(route, dict):
                        continue
                    enriched_route = dict(route)
                    if source_ip:
                        enriched_route.setdefault("_source_ip", source_ip)
                    if source_hostname:
                        enriched_route.setdefault(
                            "_source_hostname",
                            source_hostname,
                        )
                    enriched_routes.append(enriched_route)
                enriched["routes"] = enriched_routes
                enriched.pop("protocol_banner", None)
            enriched_services[
                (int(enriched["port"]), str(enriched["protocol"]))
            ] = enriched
        legacy_services = list(enriched_services.values())
        tls_cert_pem = None
        tls_key_pem = None
        if any(
            bool(service.get("tls"))
            or int(service["port"]) in {443, 8443, 993, 995, 8883}
            for service in legacy_services
        ):
            from squirrelops_home_sensor.decoys.tls_identity import (
                generate_host_tls_identity,
            )

            tls_cert_pem, tls_key_pem = generate_host_tls_identity(
                hostname,
                bind_address,
            )
        now = primary_row["updated_at"] or datetime.now(UTC).isoformat()
        created_at = primary_row["created_at"] or now
        retired_at = now if invalid_binding else None
        retirement_reason = (
            "invalid_legacy_bind_address"
            if invalid_binding
            else None
        )
        await db.execute(
            """INSERT INTO decoy_hosts
               (hostname, bind_address, source_device_id, template_id,
                tls_cert_pem, tls_key_pem, retired_at,
                retirement_reason, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                hostname,
                bind_address,
                source_device_id,
                template_id,
                tls_cert_pem,
                tls_key_pem,
                retired_at,
                retirement_reason,
                created_at,
                now,
            ),
        )
        host_cursor = await db.execute(
            "SELECT id FROM decoy_hosts WHERE bind_address = ?",
            (bind_address,),
        )
        host_row = await host_cursor.fetchone()
        if host_row is None:
            raise RuntimeError(
                f"Could not create host identity for {bind_address}"
            )
        host_id = int(host_row[0])

        # Existing duplicate host rows are retained when they describe a
        # distinct port. The first row remains the runtime owner.
        used_services: set[tuple[int, str]] = set()
        primary_id = int(primary_row["id"])
        for source_index, row in enumerate(rows):
            source_id = int(row["id"])
            services = _v9_service_config(
                row["config"],
                fallback_port=int(row["port"]),
            )
            services = [
                dict(
                    enriched_services.get(
                        (
                            int(service["port"]),
                            str(service["protocol"]),
                        ),
                        service,
                    )
                )
                for service in services
            ]
            if not services:
                continue

            try:
                base_config = json.loads(row["config"] or "{}")
            except (TypeError, json.JSONDecodeError):
                base_config = {}
            if not isinstance(base_config, dict):
                base_config = {}
            label = hostname.removesuffix(".local")

            protocols_by_port: dict[int, set[str]] = {}
            for port, protocol in used_services:
                protocols_by_port.setdefault(port, set()).add(protocol)
            for service in services:
                protocols_by_port.setdefault(
                    int(service["port"]),
                    set(),
                ).add(str(service["protocol"]))
            available = [
                service
                for service in services
                if (service["port"], service["protocol"]) not in used_services
            ]
            duplicate_services = [
                service
                for service in services
                if (service["port"], service["protocol"]) in used_services
            ]
            if not available:
                # A corrupt legacy duplicate must not violate the new
                # service identity. Dispatch exact evidence to each
                # retained service; only ambiguous evidence and aggregate
                # residuals belong on the primary service.
                service_targets: dict[tuple[int, str], int] = {}
                for service in services:
                    port = int(service["port"])
                    protocol = str(service["protocol"])
                    target_cursor = await db.execute(
                        """SELECT id FROM decoys
                           WHERE host_id = ? AND port = ?
                             AND protocol = ?
                           ORDER BY is_primary DESC, id LIMIT 1""",
                        (host_id, port, protocol),
                    )
                    target = await target_cursor.fetchone()
                    if target is None:
                        raise RuntimeError(
                            "Missing V9 service merge target"
                        )
                    service_targets[(port, protocol)] = int(target[0])

                retained_ids = list(
                    dict.fromkeys(
                        [primary_id, *service_targets.values()]
                    )
                )
                retained_placeholders = ",".join(
                    "?" for _ in retained_ids
                )
                retained_cursor = await db.execute(
                    f"""SELECT d.id, d.connection_count,
                               d.credential_trip_count,
                               COUNT(c.id) AS evidence_connections,
                               SUM(
                                   CASE
                                       WHEN c.credential_used IS NOT NULL
                                         OR c.credential_id IS NOT NULL
                                       THEN 1 ELSE 0
                                   END
                               ) AS evidence_trips
                        FROM decoys d
                        LEFT JOIN decoy_connections c
                          ON c.decoy_id = d.id
                        WHERE d.id IN ({retained_placeholders})
                        GROUP BY d.id""",
                    retained_ids,
                )
                retained_residuals = {
                    int(item["id"]): (
                        max(
                            0,
                            int(item["connection_count"] or 0)
                            - int(item["evidence_connections"] or 0),
                        ),
                        max(
                            0,
                            int(item["credential_trip_count"] or 0)
                            - int(item["evidence_trips"] or 0),
                        ),
                    )
                    for item in await retained_cursor.fetchall()
                }
                source_evidence_cursor = await db.execute(
                    """SELECT COUNT(*) AS connection_count,
                              SUM(
                                  CASE
                                      WHEN credential_used IS NOT NULL
                                        OR credential_id IS NOT NULL
                                      THEN 1 ELSE 0
                                  END
                              ) AS credential_trip_count
                       FROM decoy_connections
                       WHERE decoy_id = ?""",
                    (source_id,),
                )
                source_evidence = await source_evidence_cursor.fetchone()
                source_connection_residual = max(
                    0,
                    int(row["connection_count"] or 0)
                    - int(source_evidence["connection_count"] or 0),
                )
                source_trip_residual = max(
                    0,
                    int(row["credential_trip_count"] or 0)
                    - int(
                        source_evidence["credential_trip_count"] or 0
                    ),
                )

                for (
                    port,
                    protocol,
                ), target_id in service_targets.items():
                    owns_legacy_null = (
                        len(protocols_by_port[port]) == 1
                    )
                    await db.execute(
                        """UPDATE decoy_connections
                           SET decoy_id = ?
                           WHERE decoy_id = ? AND port = ?
                             AND (
                                 lower(protocol) = ?
                                 OR (protocol IS NULL AND ?)
                             )""",
                        (
                            target_id,
                            source_id,
                            port,
                            protocol,
                            1 if owns_legacy_null else 0,
                        ),
                    )
                    await db.execute(
                        """UPDATE home_alerts
                           SET decoy_id = ?
                           WHERE decoy_id = ?
                             AND CASE
                                 WHEN NOT json_valid(detail) THEN 0
                                 WHEN json_type(
                                     detail,
                                     '$.dest_port'
                                 ) = 'integer'
                                 THEN json_extract(
                                     detail,
                                     '$.dest_port'
                                 ) = ?
                                 WHEN (
                                     json_type(
                                         detail,
                                         '$.dest_port'
                                     ) IS NULL
                                     OR json_type(
                                         detail,
                                         '$.dest_port'
                                     ) = 'null'
                                 )
                                 AND json_type(
                                     detail,
                                     '$.port'
                                 ) = 'integer'
                                 THEN json_extract(
                                     detail,
                                     '$.port'
                                 ) = ?
                                 ELSE 0
                             END
                             AND (
                                 lower(
                                     json_extract(
                                         detail,
                                         '$.protocol'
                                     )
                                 ) = ?
                                 OR (
                                     json_extract(
                                         detail,
                                         '$.protocol'
                                     ) IS NULL
                                     AND ?
                                 )
                             )""",
                        (
                            target_id,
                            source_id,
                            port,
                            port,
                            protocol,
                            1 if owns_legacy_null else 0,
                        ),
                    )

                # Anything not attributable to an advertised service stays
                # attached to the durable primary row.
                await db.execute(
                    "UPDATE home_alerts SET decoy_id = ? WHERE decoy_id = ?",
                    (primary_id, source_id),
                )
                await db.execute(
                    "UPDATE planted_credentials SET decoy_id = ? "
                    "WHERE decoy_id = ?",
                    (primary_id, source_id),
                )
                await db.execute(
                    "UPDATE decoy_connections SET decoy_id = ? "
                    "WHERE decoy_id = ?",
                    (primary_id, source_id),
                )
                await db.execute(
                    "UPDATE virtual_ips SET decoy_id = ? WHERE decoy_id = ?",
                    (primary_id, source_id),
                )
                primary_metadata_cursor = await db.execute(
                    """SELECT status, failure_count, last_failure_at
                       FROM decoys WHERE id = ?""",
                    (primary_id,),
                )
                primary_metadata = await primary_metadata_cursor.fetchone()
                if primary_metadata is None:
                    raise RuntimeError(
                        "Missing V9 primary service merge target"
                    )
                # Failure history is cumulative. A degraded duplicate is
                # actionable, but its stopped lifecycle state must not
                # disable an otherwise healthy retained host.
                primary_status = str(primary_metadata["status"])
                duplicate_status = str(row["status"])
                merged_status = (
                    "degraded"
                    if primary_status == "active"
                    and duplicate_status == "degraded"
                    else primary_status
                )
                merged_failure_count = max(
                    0,
                    int(primary_metadata["failure_count"] or 0),
                ) + max(0, int(row["failure_count"] or 0))
                merged_last_failure_at = _v9_latest_failure_at(
                    primary_metadata["last_failure_at"],
                    row["last_failure_at"],
                )
                await db.execute(
                    """UPDATE decoys
                       SET status = ?, failure_count = ?,
                           last_failure_at = ?
                       WHERE id = ?""",
                    (
                        merged_status,
                        merged_failure_count,
                        merged_last_failure_at,
                        primary_id,
                    ),
                )
                await db.execute("DELETE FROM decoys WHERE id = ?", (source_id,))

                evidence_cursor = await db.execute(
                    f"""SELECT decoy_id,
                               COUNT(*) AS connection_count,
                               SUM(
                                   CASE
                                       WHEN credential_used IS NOT NULL
                                         OR credential_id IS NOT NULL
                                       THEN 1 ELSE 0
                                   END
                               ) AS credential_trip_count
                        FROM decoy_connections
                        WHERE decoy_id IN ({retained_placeholders})
                        GROUP BY decoy_id""",
                    retained_ids,
                )
                evidence = {
                    int(item["decoy_id"]): (
                        int(item["connection_count"] or 0),
                        int(item["credential_trip_count"] or 0),
                    )
                    for item in await evidence_cursor.fetchall()
                }
                for retained_id in retained_ids:
                    known_connections, known_trips = evidence.get(
                        retained_id,
                        (0, 0),
                    )
                    prior_connection_residual, prior_trip_residual = (
                        retained_residuals.get(retained_id, (0, 0))
                    )
                    await db.execute(
                        """UPDATE decoys
                           SET connection_count = ?,
                               credential_trip_count = ?
                           WHERE id = ?""",
                        (
                            known_connections
                            + prior_connection_residual
                            + (
                                source_connection_residual
                                if retained_id == primary_id
                                else 0
                            ),
                            known_trips
                            + prior_trip_residual
                            + (
                                source_trip_residual
                                if retained_id == primary_id
                                else 0
                            ),
                            retained_id,
                        ),
                    )
                continue

            duplicate_moved_connections = 0
            duplicate_moved_trips = 0
            for duplicate in duplicate_services:
                duplicate_port = int(duplicate["port"])
                duplicate_protocol = str(duplicate["protocol"])
                owns_legacy_null = (
                    len(protocols_by_port[duplicate_port]) == 1
                )
                target_cursor = await db.execute(
                    """SELECT id FROM decoys
                       WHERE host_id = ? AND port = ? AND protocol = ?
                       ORDER BY is_primary DESC, id LIMIT 1""",
                    (host_id, duplicate_port, duplicate_protocol),
                )
                target = await target_cursor.fetchone()
                if target is None:
                    raise RuntimeError(
                        "Missing V9 partial-overlap service target"
                    )
                target_id = int(target[0])
                evidence_cursor = await db.execute(
                    """SELECT COUNT(*) AS connection_count,
                              SUM(
                                  CASE
                                      WHEN credential_used IS NOT NULL
                                        OR credential_id IS NOT NULL
                                      THEN 1 ELSE 0
                                  END
                              ) AS credential_trip_count
                       FROM decoy_connections
                       WHERE decoy_id = ? AND port = ?
                         AND (
                             lower(protocol) = ?
                             OR (protocol IS NULL AND ?)
                         )""",
                    (
                        source_id,
                        duplicate_port,
                        duplicate_protocol,
                        1 if owns_legacy_null else 0,
                    ),
                )
                duplicate_evidence = await evidence_cursor.fetchone()
                moved_connections = int(
                    duplicate_evidence["connection_count"] or 0
                )
                moved_trips = int(
                    duplicate_evidence["credential_trip_count"] or 0
                )
                duplicate_moved_connections += moved_connections
                duplicate_moved_trips += moved_trips
                await db.execute(
                    """UPDATE decoy_connections
                       SET decoy_id = ?
                       WHERE decoy_id = ? AND port = ?
                         AND (
                             lower(protocol) = ?
                             OR (protocol IS NULL AND ?)
                         )""",
                    (
                        target_id,
                        source_id,
                        duplicate_port,
                        duplicate_protocol,
                        1 if owns_legacy_null else 0,
                    ),
                )
                await db.execute(
                    """UPDATE home_alerts
                       SET decoy_id = ?
                       WHERE decoy_id = ?
                         AND CASE
                             WHEN NOT json_valid(detail) THEN 0
                             WHEN json_type(
                                 detail,
                                 '$.dest_port'
                             ) = 'integer'
                             THEN json_extract(
                                 detail,
                                 '$.dest_port'
                             ) = ?
                             AND (
                                 lower(
                                     json_extract(
                                         detail,
                                         '$.protocol'
                                     )
                                 ) = ?
                                 OR (
                                     json_extract(
                                         detail,
                                         '$.protocol'
                                     ) IS NULL
                                     AND ?
                                 )
                             )
                             WHEN (
                                 json_type(
                                     detail,
                                     '$.dest_port'
                                 ) IS NULL
                                 OR json_type(
                                     detail,
                                     '$.dest_port'
                                 ) = 'null'
                             )
                             AND json_type(
                                 detail,
                                 '$.port'
                             ) = 'integer'
                             THEN json_extract(
                                 detail,
                                 '$.port'
                             ) = ?
                             AND (
                                 lower(
                                     json_extract(
                                         detail,
                                         '$.protocol'
                                     )
                                 ) = ?
                                 OR (
                                     json_extract(
                                         detail,
                                         '$.protocol'
                                     ) IS NULL
                                     AND ?
                                 )
                             )
                             ELSE 0
                         END""",
                    (
                        target_id,
                        source_id,
                        duplicate_port,
                        duplicate_protocol,
                        1 if owns_legacy_null else 0,
                        duplicate_port,
                        duplicate_protocol,
                        1 if owns_legacy_null else 0,
                    ),
                )
                await db.execute(
                    """UPDATE decoys
                       SET connection_count = connection_count + ?,
                           credential_trip_count =
                               credential_trip_count + ?
                       WHERE id = ?""",
                    (moved_connections, moved_trips, target_id),
                )
            if duplicate_services:
                await db.execute(
                    """UPDATE planted_credentials
                       SET decoy_id = ?
                       WHERE decoy_id = ?""",
                    (primary_id, source_id),
                )
                await db.execute(
                    """UPDATE home_alerts
                       SET decoy_id = ?
                       WHERE decoy_id = ?
                         AND CASE
                             WHEN NOT json_valid(detail) THEN 1
                             WHEN json_type(
                                 detail,
                                 '$.dest_port'
                             ) = 'integer'
                             THEN 0
                             WHEN (
                                 json_type(
                                     detail,
                                     '$.dest_port'
                                 ) IS NULL
                                 OR json_type(
                                     detail,
                                     '$.dest_port'
                                 ) = 'null'
                             )
                             AND json_type(
                                 detail,
                                 '$.port'
                             ) = 'integer'
                             THEN 0
                             ELSE 1
                         END""",
                    (primary_id, source_id),
                )

            if source_id != primary_id:
                for ambiguous_port, protocols in protocols_by_port.items():
                    if len(protocols) <= 1:
                        continue
                    ambiguous_cursor = await db.execute(
                        """SELECT COUNT(*) AS connection_count,
                                  SUM(
                                      CASE
                                          WHEN credential_used IS NOT NULL
                                            OR credential_id IS NOT NULL
                                          THEN 1 ELSE 0
                                      END
                                  ) AS credential_trip_count
                           FROM decoy_connections
                           WHERE decoy_id = ? AND port = ?
                             AND protocol IS NULL""",
                        (source_id, ambiguous_port),
                    )
                    ambiguous = await ambiguous_cursor.fetchone()
                    ambiguous_connections = int(
                        ambiguous["connection_count"] or 0
                    )
                    ambiguous_trips = int(
                        ambiguous["credential_trip_count"] or 0
                    )
                    duplicate_moved_connections += ambiguous_connections
                    duplicate_moved_trips += ambiguous_trips
                    await db.execute(
                        """UPDATE decoy_connections
                           SET decoy_id = ?
                           WHERE decoy_id = ? AND port = ?
                             AND protocol IS NULL""",
                        (primary_id, source_id, ambiguous_port),
                    )
                    await db.execute(
                        """UPDATE home_alerts
                           SET decoy_id = ?
                           WHERE decoy_id = ?
                             AND CASE
                                 WHEN NOT json_valid(detail) THEN 0
                                 WHEN json_type(
                                     detail,
                                     '$.dest_port'
                                 ) = 'integer'
                                 THEN json_extract(
                                     detail,
                                     '$.dest_port'
                                 ) = ?
                                 WHEN (
                                     json_type(
                                         detail,
                                         '$.dest_port'
                                     ) IS NULL
                                     OR json_type(
                                         detail,
                                         '$.dest_port'
                                     ) = 'null'
                                 )
                                 AND json_type(
                                     detail,
                                     '$.port'
                                 ) = 'integer'
                                 THEN json_extract(
                                     detail,
                                     '$.port'
                                 ) = ?
                                 ELSE 0
                             END
                             AND json_extract(
                                 detail,
                                 '$.protocol'
                             ) IS NULL""",
                        (
                            primary_id,
                            source_id,
                            ambiguous_port,
                            ambiguous_port,
                        ),
                    )
                    await db.execute(
                        """UPDATE decoys
                           SET connection_count = connection_count + ?,
                               credential_trip_count =
                                   credential_trip_count + ?
                           WHERE id = ?""",
                        (
                            ambiguous_connections,
                            ambiguous_trips,
                            primary_id,
                        ),
                    )

            service_ids: dict[tuple[int, str], int] = {}
            known_cursor = await db.execute(
                """SELECT port, COUNT(*) AS count
                   FROM decoy_connections
                   WHERE decoy_id = ?
                   GROUP BY port""",
                (source_id,),
            )
            known_counts = {
                int(item["port"]): int(item["count"])
                for item in await known_cursor.fetchall()
            }
            non_primary_known = sum(
                known_counts.get(int(service["port"]), 0)
                for service in available[1:]
            )
            primary_count = max(
                known_counts.get(int(available[0]["port"]), 0),
                int(row["connection_count"] or 0)
                - duplicate_moved_connections
                - non_primary_known,
            )

            for service_index, service in enumerate(available):
                service_config = dict(base_config)
                service_config["mdns_hostname"] = label
                service_config["port_configs"] = [service]
                service_name = service["service_name"]
                protocol = service["protocol"]
                port = int(service["port"])
                connection_count = (
                    primary_count
                    if service_index == 0
                    else known_counts.get(port, 0)
                )
                if service_index == 0:
                    service_id = source_id
                    await db.execute(
                        """UPDATE decoys
                           SET name = ?, host_id = ?, port = ?,
                               protocol = ?, service_name = ?,
                               is_primary = ?, config = ?,
                               connection_count = ?
                           WHERE id = ?""",
                        (
                            hostname,
                            host_id,
                            port,
                            protocol,
                            service_name,
                            1 if source_index == 0 else 0,
                            json.dumps(service_config),
                            connection_count,
                            service_id,
                        ),
                    )
                else:
                    insert_cursor = await db.execute(
                        """INSERT INTO decoys
                           (name, decoy_type, bind_address, port, status,
                            config, connection_count,
                            credential_trip_count, failure_count,
                            last_failure_at, created_at, updated_at,
                            host_id, protocol, service_name, is_primary)
                           VALUES (?, 'mimic', ?, ?, ?, ?, ?, 0, ?, ?,
                                   ?, ?, ?, ?, ?, 0)""",
                        (
                            hostname,
                            bind_address,
                            port,
                            row["status"],
                            json.dumps(service_config),
                            connection_count,
                            row["failure_count"],
                            row["last_failure_at"],
                            row["created_at"],
                            row["updated_at"],
                            host_id,
                            protocol,
                            service_name,
                        ),
                    )
                    if insert_cursor.lastrowid is None:
                        raise RuntimeError("V9 service insert returned no ID")
                    service_id = int(insert_cursor.lastrowid)
                service_ids[(port, protocol)] = service_id
                used_services.add((port, protocol))

            # Historical connection rows already contain the advertised
            # port, so move each record to its now-stable service identity.
            for (port, protocol), service_id in service_ids.items():
                owns_legacy_null = (
                    len(protocols_by_port[port]) == 1
                )
                await db.execute(
                    """UPDATE decoy_connections
                       SET decoy_id = ?
                       WHERE decoy_id = ?
                         AND port = ?
                         AND (
                             lower(protocol) = ?
                             OR (protocol IS NULL AND ?)
                         )""",
                    (
                        service_id,
                        source_id,
                        port,
                        protocol,
                        1 if owns_legacy_null else 0,
                    ),
                )
                await db.execute(
                    """UPDATE home_alerts
                       SET decoy_id = ?
                       WHERE decoy_id = ?
                         AND CASE
                             WHEN NOT json_valid(detail) THEN 0
                             WHEN json_type(
                                 detail,
                                 '$.dest_port'
                             ) = 'integer'
                             THEN json_extract(
                                 detail,
                                 '$.dest_port'
                             ) = ?
                             WHEN (
                                 json_type(
                                     detail,
                                     '$.dest_port'
                                 ) IS NULL
                                 OR json_type(
                                     detail,
                                     '$.dest_port'
                                 ) = 'null'
                             )
                             AND json_type(
                                 detail,
                                 '$.port'
                             ) = 'integer'
                             THEN json_extract(
                                 detail,
                                 '$.port'
                             ) = ?
                             ELSE 0
                         END
                         AND (
                             lower(json_extract(
                                 detail,
                                 '$.protocol'
                             )) = ?
                             OR (
                                 json_extract(
                                     detail,
                                     '$.protocol'
                                 ) IS NULL
                                 AND ?
                             )
                         )""",
                    (
                        service_id,
                        source_id,
                        port,
                        port,
                        protocol,
                        1 if owns_legacy_null else 0,
                    ),
                )

            # Recompute split counters from exact evidence. Any legacy
            # aggregate residual that predates connection logging remains
            # on the original/primary service so totals never decrease.
            split_ids = list(service_ids.values())
            split_placeholders = ",".join("?" for _ in split_ids)
            evidence_cursor = await db.execute(
                f"""SELECT decoy_id,
                           COUNT(*) AS connection_count,
                           SUM(
                               CASE
                                   WHEN credential_used IS NOT NULL
                                     OR credential_id IS NOT NULL
                                   THEN 1 ELSE 0
                               END
                           ) AS credential_trip_count
                    FROM decoy_connections
                    WHERE decoy_id IN ({split_placeholders})
                    GROUP BY decoy_id""",
                split_ids,
            )
            evidence = {
                int(item["decoy_id"]): (
                    int(item["connection_count"] or 0),
                    int(item["credential_trip_count"] or 0),
                )
                for item in await evidence_cursor.fetchall()
            }
            primary_service_id = service_ids[
                (
                    int(available[0]["port"]),
                    str(available[0]["protocol"]),
                )
            ]
            total_known_connections = sum(
                counts[0] for counts in evidence.values()
            )
            total_known_trips = sum(
                counts[1] for counts in evidence.values()
            )
            connection_residual = max(
                0,
                int(row["connection_count"] or 0)
                - duplicate_moved_connections
                - total_known_connections,
            )
            trip_residual = max(
                0,
                int(row["credential_trip_count"] or 0)
                - duplicate_moved_trips
                - total_known_trips,
            )
            for service_id in split_ids:
                known_connections, known_trips = evidence.get(
                    service_id,
                    (0, 0),
                )
                await db.execute(
                    """UPDATE decoys
                       SET connection_count = ?,
                           credential_trip_count = ?
                       WHERE id = ?""",
                    (
                        known_connections
                        + (
                            connection_residual
                            if service_id == primary_service_id
                            else 0
                        ),
                        known_trips
                        + (
                            trip_residual
                            if service_id == primary_service_id
                            else 0
                        ),
                        service_id,
                    ),
                )

        await db.execute(
            """UPDATE decoys
               SET is_primary = CASE WHEN id = ? THEN 1 ELSE 0 END
               WHERE host_id = ?""",
            (primary_id, host_id),
        )
        await db.execute(
            "UPDATE virtual_ips SET decoy_id = ? WHERE ip_address = ?",
            (primary_id, bind_address),
        )
        if invalid_binding:
            await db.execute(
                """UPDATE decoys
                   SET status = 'stopped',
                       retired_at = ?,
                       retirement_reason = ?
                   WHERE host_id = ?""",
                (retired_at, retirement_reason, host_id),
            )
            await db.execute(
                "DELETE FROM virtual_ips WHERE ip_address = ?",
                (bind_address,),
            )

    # Classic decoys are already one service per row. Add descriptive
    # metadata without assigning them a virtual-host identity.
    classic_cursor = await db.execute(
        "SELECT id, port FROM decoys WHERE decoy_type != 'mimic'"
    )
    from squirrelops_home_sensor.scanner.service_names import get_service_name

    for row in await classic_cursor.fetchall():
        port = int(row["port"])
        await db.execute(
            """UPDATE decoys
               SET protocol = COALESCE(protocol, 'tcp'),
                   service_name = COALESCE(service_name, ?)
               WHERE id = ?""",
            (get_service_name(port) or f"Port {port}", row["id"]),
        )

    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_decoys_host ON decoys(host_id)"
    )
    await db.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS
           idx_decoy_hosts_hostname_nocase
           ON decoy_hosts(hostname COLLATE NOCASE)
           WHERE retired_at IS NULL"""
    )
    await db.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS
           idx_decoy_hosts_active_bind_address
           ON decoy_hosts(bind_address)
           WHERE retired_at IS NULL"""
    )
    await db.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_decoys_host_service
           ON decoys(host_id, port, protocol)
           WHERE host_id IS NOT NULL"""
    )
    await db.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_decoys_host_primary
           ON decoys(host_id)
           WHERE host_id IS NOT NULL AND is_primary = 1"""
    )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) "
        "VALUES (?, ?)",
        (9, now),
    )


def _v10_canonical_hostname(raw: object, bind_address: str) -> str:
    """Return a supported durable hostname for a legacy V9 row."""
    from squirrelops_home_sensor.decoys.identity import canonicalize_decoy_hostname

    try:
        return canonicalize_decoy_hostname(str(raw or ""))
    except ValueError:
        # V9 normally guarantees a valid ``.local`` hostname. Keep the upgrade
        # fail-safe for manually edited/corrupt rows by reusing its deterministic
        # address-based fallback rather than leaving an unindexable identity.
        return _v9_hostname(raw, bind_address)


def _v10_unique_hostname(
    canonical: str,
    host_id: int,
    used_labels: set[str],
    reserved_labels: set[str],
) -> str:
    """Preserve the first identity and deterministically rename later collisions."""
    from squirrelops_home_sensor.decoys.identity import mdns_label

    label = mdns_label(canonical)
    suffix = canonical[len(label):]
    if label not in used_labels:
        used_labels.add(label)
        return canonical

    attempt = 1
    while True:
        discriminator = (
            f"-{host_id}"
            if attempt == 1
            else f"-{host_id}-{attempt}"
        )
        base = label[: 63 - len(discriminator)].rstrip("-") or "decoy"
        candidate_label = f"{base}{discriminator}"
        if (
            candidate_label not in used_labels
            and candidate_label not in reserved_labels
        ):
            used_labels.add(candidate_label)
            return f"{candidate_label}{suffix}"
        attempt += 1


@_migration()
async def _apply_v10(db: aiosqlite.Connection) -> None:
    """V10: enforce one active durable host per normalized mDNS label.

    V9 only made the complete hostname unique. Once bare and ``.localdomain``
    forms became valid, ``server``, ``server.local``, and
    ``server.localdomain`` could bypass that index while all advertising the
    same ``server.local`` mDNS identity. Preserve the oldest active host and
    deterministically suffix later collisions before adding an expression
    index over the normalized label.
    """
    import json

    from squirrelops_home_sensor.decoys.identity import mdns_label
    from squirrelops_home_sensor.decoys.tls_identity import (
        generate_host_tls_identity,
    )

    cursor = await db.execute(
        """SELECT id, hostname, bind_address, tls_cert_pem, tls_key_pem
           FROM decoy_hosts
           WHERE retired_at IS NULL
           ORDER BY id"""
    )
    rows = list(await cursor.fetchall())
    canonical_rows = [
        (
            row,
            _v10_canonical_hostname(
                row["hostname"],
                str(row["bind_address"]),
            ),
        )
        for row in rows
    ]
    reserved_labels = {
        mdns_label(canonical)
        for _row, canonical in canonical_rows
    }
    used_labels: set[str] = set()
    reconciled_rows: list[tuple[aiosqlite.Row, str]] = []
    now = datetime.now(UTC).isoformat()

    for row, canonical in canonical_rows:
        host_id = int(row["id"])
        reconciled = _v10_unique_hostname(
            canonical,
            host_id,
            used_labels,
            reserved_labels,
        )
        reconciled_rows.append((row, reconciled))

    # Move every changed row through a unique temporary label first. This
    # prevents the existing V9 full-hostname index from rejecting a valid
    # reconciliation when one row's final name is still occupied by a row
    # that will itself be renamed later in this migration.
    occupied_hostnames = {
        str(row["hostname"]).casefold()
        for row in rows
    }
    for row, reconciled in reconciled_rows:
        if reconciled == row["hostname"]:
            continue
        host_id = int(row["id"])
        attempt = 1
        while True:
            discriminator = (
                f"{host_id}"
                if attempt == 1
                else f"{host_id}-{attempt}"
            )
            temporary = f"squirrelops-v10-migration-{discriminator}.local"
            if temporary.casefold() not in occupied_hostnames:
                occupied_hostnames.add(temporary.casefold())
                break
            attempt += 1
        await db.execute(
            "UPDATE decoy_hosts SET hostname = ? WHERE id = ?",
            (temporary, host_id),
        )

    for row, reconciled in reconciled_rows:
        if reconciled == row["hostname"]:
            continue
        host_id = int(row["id"])
        bind_address = str(row["bind_address"])
        cert_pem = row["tls_cert_pem"]
        key_pem = row["tls_key_pem"]
        if cert_pem is not None or key_pem is not None:
            cert_pem, key_pem = generate_host_tls_identity(
                reconciled,
                bind_address,
            )

        await db.execute(
            """UPDATE decoy_hosts
               SET hostname = ?,
                   tls_cert_pem = ?,
                   tls_key_pem = ?,
                   updated_at = ?
               WHERE id = ?""",
            (
                reconciled,
                cert_pem,
                key_pem,
                now,
                host_id,
            ),
        )

        service_cursor = await db.execute(
            """SELECT id, config
               FROM decoys
               WHERE host_id = ?
                 AND retired_at IS NULL
               ORDER BY id""",
            (host_id,),
        )
        for service in await service_cursor.fetchall():
            try:
                decoded = json.loads(service["config"] or "{}")
            except (TypeError, json.JSONDecodeError):
                decoded = {}
            config = dict(decoded) if isinstance(decoded, dict) else {}
            config["mdns_hostname"] = mdns_label(reconciled)
            await db.execute(
                """UPDATE decoys
                   SET name = ?, config = ?, updated_at = ?
                   WHERE id = ?""",
                (
                    reconciled,
                    json.dumps(config),
                    now,
                    service["id"],
                ),
            )

    # Normalize whitespace, a terminal root dot, the two supported durable
    # suffixes, and case in the database itself. This remains authoritative
    # even if another process or future write path bypasses the orchestrator.
    await db.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS
           idx_decoy_hosts_active_mdns_label_nocase
           ON decoy_hosts (
               lower(
                   CASE
                       WHEN lower(rtrim(trim(hostname), '.'))
                            LIKE '%.localdomain'
                       THEN substr(
                           rtrim(trim(hostname), '.'),
                           1,
                           length(rtrim(trim(hostname), '.')) - 12
                       )
                       WHEN lower(rtrim(trim(hostname), '.'))
                            LIKE '%.local'
                       THEN substr(
                           rtrim(trim(hostname), '.'),
                           1,
                           length(rtrim(trim(hostname), '.')) - 6
                       )
                       ELSE rtrim(trim(hostname), '.')
                   END
               )
           )
           WHERE retired_at IS NULL"""
    )
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) "
        "VALUES (?, ?)",
        (10, now),
    )


@_migration()
async def _apply_v11(db: aiosqlite.Connection) -> None:
    """V11: Add pending local enrollment lifecycle to paired clients."""
    columns = (
        ("status", "TEXT NOT NULL DEFAULT 'active'"),
        ("enrollment_request_id", "TEXT"),
        ("enrollment_csr_fingerprint", "TEXT"),
        ("enrollment_client_cert_pem", "TEXT"),
        ("enrollment_expires_at", "TEXT"),
    )
    for name, declaration in columns:
        if not await _column_exists(db, "pairing", name):
            await db.execute(f"ALTER TABLE pairing ADD COLUMN {name} {declaration}")
    await db.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_pairing_enrollment_request
           ON pairing(enrollment_request_id)
           WHERE enrollment_request_id IS NOT NULL"""
    )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (11, now),
    )


@_migration()
async def _apply_v12(db: aiosqlite.Connection) -> None:
    """V12: Persist one monotonic deep-deception narrative per source and host."""
    connection_columns = (
        ("intruder_intent", "TEXT"),
        ("narrative_stage", "INTEGER"),
        ("interaction_type", "TEXT"),
    )
    for name, declaration in connection_columns:
        if not await _column_exists(db, "decoy_connections", name):
            await db.execute(
                f"ALTER TABLE decoy_connections ADD COLUMN {name} {declaration}"
            )
    await db.execute(
        """CREATE TABLE IF NOT EXISTS deception_campaigns (
               decoy_id INTEGER NOT NULL REFERENCES decoys(id) ON DELETE CASCADE,
               source_ip TEXT NOT NULL,
               persona_id TEXT NOT NULL,
               intent TEXT NOT NULL CHECK(intent IN (
                   'unknown', 'scanner', 'credential_hunter', 'ransomware',
                   'developer_agent', 'human_operator'
               )),
               stage INTEGER NOT NULL CHECK(stage BETWEEN 0 AND 4),
               scores_json TEXT NOT NULL,
               observation_count INTEGER NOT NULL DEFAULT 0
                   CHECK(observation_count >= 0),
               first_seen_at TEXT NOT NULL,
               last_seen_at TEXT NOT NULL,
               PRIMARY KEY (decoy_id, source_ip)
           )"""
    )
    await db.execute(
        """CREATE INDEX IF NOT EXISTS idx_deception_campaigns_last_seen
           ON deception_campaigns(last_seen_at)"""
    )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (12, now),
    )


@_migration()
async def _apply_v13(db: aiosqlite.Connection) -> None:
    """V13: devices.trusted_scanner.

    The operator's statement that a device is their own scanner (a media
    server, a monitoring box, their laptop). Decoy trips from it are kept as
    forensic evidence but do not raise or feed alerts. It is independent of
    trust status and changes nothing the decoy sends.
    """
    if not await _column_exists(db, "devices", "trusted_scanner"):
        await db.execute(
            "ALTER TABLE devices ADD COLUMN trusted_scanner INTEGER NOT NULL DEFAULT 0"
        )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (13, now),
    )


# ---------------------------------------------------------------------------
# Probes for the named migrations (V14 on). Each checks what its migration
# creates and what still holds after every later migration: V23 rebuilds
# ``alert_deliveries`` (so V20's probe does not ask for the columns V23 moved
# out), V24 rebuilds ``idx_port_mappings_active`` (so V19's asks only that it
# exists), and V26 rebuilds three tables with AUTOINCREMENT.
# ---------------------------------------------------------------------------


async def _need_columns(
    db: aiosqlite.Connection, table: str, columns: tuple[str, ...]
) -> list[str]:
    """``table`` with every one of ``columns``, or what is missing."""
    cursor = await db.execute(f"PRAGMA table_info({table})")
    present = {row[1] for row in await cursor.fetchall()}
    if not present:
        return [f"table {table}"]
    return [f"column {table}.{column}" for column in columns if column not in present]


async def _need_indexes(db: aiosqlite.Connection, *names: str) -> list[str]:
    cursor = await db.execute(
        f"SELECT name FROM sqlite_master WHERE type = 'index' "
        f"AND name IN ({', '.join('?' for _ in names)})",
        names,
    )
    present = {row[0] for row in await cursor.fetchall()}
    return [f"index {name}" for name in names if name not in present]


async def _table_definition(db: aiosqlite.Connection, table: str) -> str | None:
    cursor = await db.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    )
    row = await cursor.fetchone()
    return str(row[0]) if row is not None else None


async def _probe_v14(db: aiosqlite.Connection) -> list[str]:
    return [
        *await _need_columns(
            db,
            "name_probe_observations",
            (
                "id", "probed_at", "protocol", "answered_by_ip", "answered_by_mac",
                "answer", "confirmed", "probe_round", "stage", "probed_name",
            ),
        ),
        *await _need_indexes(
            db, "idx_name_probe_observations_at", "idx_name_probe_observations_round"
        ),
        *await _need_columns(db, "name_probe_history", ("digest", "probed_at")),
    ]


async def _probe_v15(db: aiosqlite.Connection) -> list[str]:
    return await _need_columns(
        db, "name_probe_recurring", ("name", "added_at", "due_at", "retire_at")
    )


async def _probe_v16(db: aiosqlite.Connection) -> list[str]:
    return await _need_columns(db, "name_probe_activity", ("hour", "mean", "samples"))


async def _probe_v17(db: aiosqlite.Connection) -> list[str]:
    return [
        *await _need_columns(
            db,
            "network_identity_pins",
            ("id", "kind", "value", "accepted_by", "accepted_at", "superseded_at"),
        ),
        *await _need_indexes(db, "idx_pins_kind_active"),
    ]


async def _probe_v18(db: aiosqlite.Connection) -> list[str]:
    return [
        *await _need_columns(db, "device_open_ports", ("banner_identity",)),
        *await _need_columns(
            db,
            "device_port_events",
            (
                "id", "device_id", "port", "protocol", "change", "service_name",
                "banner", "observed_at",
            ),
        ),
        *await _need_indexes(db, "idx_port_events_device"),
        *await _need_columns(
            db,
            "device_port_baselines",
            (
                "device_id", "baseline_ports", "observed_ports", "candidate_ports",
                "reported_ports", "conclusive_scans", "learning_started_at",
                "established_at", "alert_id", "accepted_by", "accepted_at", "updated_at",
            ),
        ),
    ]


async def _probe_v19(db: aiosqlite.Connection) -> list[str]:
    return [
        *await _need_columns(
            db,
            "port_mappings",
            (
                "id", "protocol", "external_port", "internal_ip", "internal_port",
                "device_id", "description", "accepted_at", "accepted_by", "first_seen",
                "last_seen", "removed_at", "alert_id", "missed_reads", "sensor_target",
            ),
        ),
        *await _need_indexes(db, "idx_port_mappings_active", "idx_port_mappings_alert"),
        *await _need_columns(
            db,
            "exposure_audit_state",
            (
                "id", "established_at", "last_run_at", "last_status", "last_read_complete",
                "upnp_active", "upnp_misses", "upnp_alert_id", "natpmp_active",
                "natpmp_misses", "natpmp_alert_id", "updated_at",
            ),
        ),
    ]


async def _probe_v20(db: aiosqlite.Connection) -> list[str]:
    missing = [
        # The columns V23's rebuild keeps.
        *await _need_columns(
            db,
            "alert_deliveries",
            (
                "id", "alert_id", "method", "event_type", "event_seq", "state", "attempts",
                "next_attempt_at", "last_error", "last_attempt_at", "enqueued_at",
                "delivered_at", "finished_at",
            ),
        ),
        *await _need_indexes(
            db, "idx_deliveries_due", "idx_deliveries_open", "idx_deliveries_alert"
        ),
        *await _need_columns(
            db,
            "alert_delivery_methods",
            (
                "method", "consecutive_failures", "retry_after", "failing_since",
                "last_error", "last_attempt_at", "last_delivered_at",
            ),
        ),
    ]
    watermark = await _need_columns(db, "alert_delivery_watermark", ("id", "last_seq"))
    if not watermark:
        cursor = await db.execute("SELECT 1 FROM alert_delivery_watermark WHERE id = 1")
        if await cursor.fetchone() is None:
            watermark = ["row alert_delivery_watermark.id = 1"]
    return [*missing, *watermark]


async def _probe_v21(db: aiosqlite.Connection) -> list[str]:
    return [
        *await _need_columns(
            db,
            "self_test_runs",
            ("id", "started_at", "finished_at", "mode", "result", "detail"),
        ),
        *await _need_indexes(db, "idx_self_test_runs_started", "idx_conn_self_test"),
        *await _need_columns(db, "decoy_connections", ("self_test",)),
    ]


async def _probe_v22(db: aiosqlite.Connection) -> list[str]:
    return await _need_columns(db, "planted_credentials", ("file_modified_at",))


async def _probe_v23(db: aiosqlite.Connection) -> list[str]:
    missing = [
        *await _need_columns(db, "alert_deliveries", ("episode", "raised_at")),
        *await _need_indexes(db, "idx_deliveries_sending", "idx_delivery_held_alert"),
        *await _need_columns(
            db,
            "alert_delivery_notified",
            (
                "alert_id", "method", "episode", "event_seq", "severity", "title",
                "notified_at", "renotified_at", "certain",
            ),
        ),
        *await _need_columns(db, "alert_delivery_episodes", ("alert_id", "episode", "open")),
        *await _need_columns(
            db,
            "alert_delivery_held",
            (
                "seq", "alert_id", "severity", "raised_at", "held_since", "attempts",
                "next_retry_at", "last_error",
            ),
        ),
        *await _need_columns(
            db, "alert_delivery_levels", ("delivery_id", "severity", "event_seq", "episode")
        ),
        *await _need_columns(
            db,
            "alert_delivery_methods",
            ("last_problem_at", "delivered_since_problem", "report_due"),
        ),
    ]
    definition = await _table_definition(db, "alert_deliveries")
    if definition is not None and "'sending'" not in definition:
        missing.append("state 'sending' on alert_deliveries")
    return missing


async def _probe_v24(db: aiosqlite.Connection) -> list[str]:
    missing = await _need_columns(db, "port_mappings", ("wan_service",))
    cursor = await db.execute("PRAGMA index_info(idx_port_mappings_active)")
    keys = [row[2] for row in sorted(await cursor.fetchall(), key=lambda row: row[0])]
    if not keys or keys[0] != "wan_service":
        missing.append("index idx_port_mappings_active led by wan_service")
    return missing


async def _probe_v26(db: aiosqlite.Connection) -> list[str]:
    missing: list[str] = []
    for table in _V26_TABLES:
        definition = await _table_definition(db, table)
        if definition is None:
            missing.append(f"table {table}")
            continue
        if "AUTOINCREMENT" not in definition.upper():
            missing.append(f"AUTOINCREMENT on {table}")
            continue
        cursor = await db.execute("SELECT 1 FROM sqlite_sequence WHERE name = ?", (table,))
        if await cursor.fetchone() is None:
            missing.append(f"sqlite_sequence row for {table}")
    return missing


async def _probe_v25(db: aiosqlite.Connection) -> list[str]:
    return await _need_columns(db, "decoys", ("held_for_operator",))


@_migration(version=14, name="name_probe_observations", probe=_probe_v14)
async def _apply_v14(db: aiosqlite.Connection) -> None:
    """V14: name-probe observations and history.

    ``name_probe_observations`` records every probe and every answer. The
    probed name is stored only on rows where something answered, and the
    table is pruned with alert retention. ``name_probe_history`` holds a keyed
    digest of every name ever probed, never the name, so a name is not reused.
    """
    await execute_script(db, 
        """
        CREATE TABLE IF NOT EXISTS name_probe_observations (
            id INTEGER PRIMARY KEY,
            probed_at TEXT NOT NULL,
            protocol TEXT NOT NULL,
            answered_by_ip TEXT,
            answered_by_mac TEXT,
            answer TEXT,
            confirmed INTEGER NOT NULL DEFAULT 0,
            probe_round TEXT NOT NULL,
            stage TEXT NOT NULL CHECK(stage IN ('probe', 'confirm')),
            probed_name TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_name_probe_observations_at
            ON name_probe_observations(probed_at);
        CREATE INDEX IF NOT EXISTS idx_name_probe_observations_round
            ON name_probe_observations(probe_round);
        CREATE TABLE IF NOT EXISTS name_probe_history (
            digest TEXT PRIMARY KEY,
            probed_at TEXT NOT NULL
        );
        """
    )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (14, now),
    )


@_migration(
    version=15, name="name_probe_recurring", probe=_probe_v15
)
async def _apply_v15(db: aiosqlite.Connection) -> None:
    """V15: the few earlier names the name-probe keeps asking for.

    A real host keeps looking for a retired printer or an old share, so a
    handful of probe names come back on their own schedule until they retire.
    Only those names are stored, at most the profile's slot count at a time;
    a retired name's row is deleted and its digest in ``name_probe_history``
    keeps it from ever being drawn again.
    """
    await execute_script(db, 
        """
        CREATE TABLE IF NOT EXISTS name_probe_recurring (
            name TEXT PRIMARY KEY,
            added_at TEXT NOT NULL,
            due_at TEXT NOT NULL,
            retire_at TEXT NOT NULL
        );
        """
    )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (15, now),
    )


@_migration(
    version=16, name="name_probe_activity", probe=_probe_v16
)
async def _apply_v16(db: aiosqlite.Connection) -> None:
    """V16: how busy this LAN is at each local hour, for the name-probe.

    One row per local hour: a slowly decaying mean of how many devices were
    online, and how many samples went into it. The name-probe's rounds follow
    this rhythm once every hour has enough samples.
    """
    await execute_script(db, 
        """
        CREATE TABLE IF NOT EXISTS name_probe_activity (
            hour INTEGER PRIMARY KEY CHECK(hour BETWEEN 0 AND 23),
            mean REAL NOT NULL,
            samples INTEGER NOT NULL
        );
        """
    )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (16, now),
    )


@_migration(
    version=17, name="network_identity_pins", probe=_probe_v17
)
async def _apply_v17(db: aiosqlite.Connection) -> None:
    """V17: network_identity_pins.

    What the operator has accepted as the network's own infrastructure: the
    gateway's IP and MAC, the DHCP servers, the DNS resolvers, and the IPv6
    routers. One active row per kind. Superseded rows are kept as the audit
    trail of what the network looked like and who accepted each change.
    ``accepted_by`` is the accepting client certificate fingerprint, or NULL
    for a pin the sensor took on first use.
    """
    await db.execute(
        """CREATE TABLE IF NOT EXISTS network_identity_pins (
               id            INTEGER PRIMARY KEY,
               kind          TEXT NOT NULL CHECK(kind IN (
                   'gateway', 'dhcp_server', 'dns_resolver', 'ipv6_router'
               )),
               value         TEXT NOT NULL,
               accepted_by   TEXT,
               accepted_at   TEXT NOT NULL,
               superseded_at TEXT
           )"""
    )
    # Unique, not just indexed: two active pins for one kind would make the
    # comparison ambiguous, and the store relies on there being at most one.
    await db.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_pins_kind_active
           ON network_identity_pins(kind) WHERE superseded_at IS NULL"""
    )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (17, now),
    )



@_migration(
    version=20, name="durable_alert_outbox", probe=_probe_v20
)
async def _apply_v20(db: aiosqlite.Connection) -> None:
    """V20: durable alert delivery (alert_deliveries, method health, watermark).

    ``alert_deliveries`` holds one row per alert and delivery method. It
    stores no payload, URL, or secret: ``event_seq`` points at the event the
    send renders, and ``last_error`` holds an exception class name only.
    ``notified_severity`` and ``notified_title`` are what a delivered row
    told the method; they are cleared when the alert is dismissed or
    resolved so a reactivation is news again.

    The watermark starts at the current event high-water mark, so upgrading
    does not resend history. Tables use IF NOT EXISTS so the migration can
    be renumbered if another feature lands a schema version first. It
    follows the name-probe tripwire (V14 to V16), Router Guard (V17),
    known-device drift (V18), and the internet exposure audit (V19).
    """
    await db.execute(
        """CREATE TABLE IF NOT EXISTS alert_deliveries (
               id                INTEGER PRIMARY KEY,
               alert_id          INTEGER NOT NULL
                                 REFERENCES home_alerts(id) ON DELETE CASCADE,
               method            TEXT NOT NULL,
               event_type        TEXT NOT NULL
                                 CHECK(event_type IN ('alert.new', 'alert.updated')),
               event_seq         INTEGER NOT NULL,
               state             TEXT NOT NULL CHECK(state IN (
                   'pending', 'delivered', 'expired', 'dropped', 'cancelled'
               )),
               attempts          INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
               next_attempt_at   TEXT NOT NULL,
               last_error        TEXT,
               last_attempt_at   TEXT,
               enqueued_at       TEXT NOT NULL,
               delivered_at      TEXT,
               finished_at       TEXT,
               notified_severity TEXT,
               notified_title    TEXT
           )"""
    )
    await db.execute(
        """CREATE INDEX IF NOT EXISTS idx_deliveries_due
           ON alert_deliveries(method, state, next_attempt_at)"""
    )
    await db.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_deliveries_open
           ON alert_deliveries(alert_id, method) WHERE state = 'pending'"""
    )
    await db.execute(
        """CREATE INDEX IF NOT EXISTS idx_deliveries_alert
           ON alert_deliveries(alert_id, method, state)"""
    )
    await db.execute(
        """CREATE TABLE IF NOT EXISTS alert_delivery_methods (
               method               TEXT PRIMARY KEY,
               consecutive_failures INTEGER NOT NULL DEFAULT 0,
               retry_after          TEXT,
               failing_since        TEXT,
               last_error           TEXT,
               last_attempt_at      TEXT,
               last_delivered_at    TEXT
           )"""
    )
    await db.execute(
        """CREATE TABLE IF NOT EXISTS alert_delivery_watermark (
               id       INTEGER PRIMARY KEY CHECK(id = 1),
               last_seq INTEGER NOT NULL
           )"""
    )
    await db.execute(
        """INSERT OR IGNORE INTO alert_delivery_watermark (id, last_seq)
           SELECT 1, COALESCE(MAX(seq), 0) FROM events"""
    )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (20, now),
    )


@_migration(
    version=21, name="tripwire_self_test", probe=_probe_v21
)
async def _apply_v21(db: aiosqlite.Connection) -> None:
    """V21: tripwire self-test results and self-test evidence marking.

    ``self_test_runs`` records each run of the detection self-test and the
    first stage each decoy failed. ``decoy_connections.self_test`` marks the
    evidence rows a probe produced so they stay out of connection counts,
    campaign grading, incident grouping, and the Recent Connections card.
    Existing rows are real connections and keep the default of 0. The
    table uses IF NOT EXISTS and the column is added only when missing, so
    the migration is safe to renumber; it follows the durable alert outbox
    (V20).
    """
    await db.execute(
        """CREATE TABLE IF NOT EXISTS self_test_runs (
            id          INTEGER PRIMARY KEY,
            started_at  TEXT NOT NULL,
            finished_at TEXT,
            mode        TEXT NOT NULL
                        CHECK(mode IN ('scheduled', 'on_demand', 'from_app')),
            result      TEXT NOT NULL
                        CHECK(result IN ('passed', 'failed', 'partial', 'skipped')),
            detail      TEXT NOT NULL
        )"""
    )
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_self_test_runs_started "
        "ON self_test_runs(started_at)"
    )
    if not await _column_exists(db, "decoy_connections", "self_test"):
        await db.execute(
            "ALTER TABLE decoy_connections "
            "ADD COLUMN self_test INTEGER NOT NULL DEFAULT 0"
        )
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_conn_self_test "
        "ON decoy_connections(self_test, timestamp) WHERE self_test = 1"
    )
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (21, datetime.now(UTC).isoformat()),
    )

# Tables whose ids must never be reused, and, per table, extra places that
# hold one of its ids without a foreign key: (sql, parameters). Columns with
# a foreign key to the table are found from the schema.
_V26_TABLES: tuple[str, ...] = ("incidents", "home_alerts", "alert_deliveries")
_V26_INTEGER = "CASE WHEN typeof({0}) = 'integer' THEN {0} END"
_V26_EVENT_IDS: dict[str, list[str]] = {
    "home_alerts": [
        "SELECT MAX({}) FROM events WHERE event_type IN ('alert.new', 'alert.updated') "
        "AND json_valid(payload)".format(_V26_INTEGER.format("json_extract(payload, '$.id')")),
        "SELECT MAX({}) FROM events WHERE json_valid(payload)".format(
            _V26_INTEGER.format("json_extract(payload, '$.alert_id')")
        ),
    ],
    "incidents": [
        "SELECT MAX({}) FROM events WHERE event_type IN ('incident.new', 'incident.updated') "
        "AND json_valid(payload)".format(
            _V26_INTEGER.format("json_extract(payload, '$.incident_id')")
        ),
        "SELECT MAX({}) FROM events WHERE event_type IN ('incident.new', 'incident.updated') "
        "AND json_valid(payload)".format(_V26_INTEGER.format("json_extract(payload, '$.id')")),
        "SELECT MAX({}) FROM events WHERE event_type IN ('alert.new', 'alert.updated') "
        "AND json_valid(payload)".format(
            _V26_INTEGER.format("json_extract(payload, '$.incident_id')")
        ),
    ],
    "alert_deliveries": [],
}


@_migration(
    foreign_keys=False, version=26, name="alert_ids_never_reused", probe=_probe_v26
)
async def _apply_v26(db: aiosqlite.Connection) -> None:
    """V26: alert, incident, and delivery ids are never reused.

    ``home_alerts``, ``incidents``, and ``alert_deliveries`` had
    ``INTEGER PRIMARY KEY`` ids, which SQLite hands out as one more than the
    largest id present. Clear History deletes every alert and incident (and
    with them every delivery row), and retention and housekeeping delete the
    oldest, so a new row could take the id of one that was gone, and work
    that started before the deletion (a recorder that had read the alert, a
    send in flight, an event not yet applied) landed on the new row. Each
    table is rebuilt with ``INTEGER PRIMARY KEY AUTOINCREMENT``, so an id is
    used once: a stale update by id now finds no row.

    The rebuild keeps every row, column, constraint, and index: the new table
    is created from the table's own stored definition with only the key
    changed, the rows are copied with their ids, the old table is dropped,
    and the new one takes its name. Tables that reference these keep
    referencing them by name. The migration runs with foreign key
    enforcement off (``_migration(foreign_keys=False)``), as a parent table cannot be
    dropped and replaced otherwise, and the coordinator refuses to commit it
    if it leaves a foreign key violation that was not there before.

    ``sqlite_sequence`` is then set so the next id of each table is above
    every id still referenced anywhere: rows of the table, columns that
    reference it, and ids in event payloads (an event can outlive the alert
    it announced). Ids no longer referenced anywhere cannot be known.

    Decoys are not rebuilt: a decoy row is retired, never deleted, so its id
    cannot be reused.

    A table already rebuilt is skipped and the sequence is only ever raised,
    so the migration is idempotent and safe to renumber.
    """
    for table in _V26_TABLES:
        await _v26_rebuild_autoincrement(db, table)
    for table in _V26_TABLES:
        await _v26_seed_sequence(db, table)
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (26, datetime.now(UTC).isoformat()),
    )


async def _v26_rebuild_autoincrement(db: aiosqlite.Connection, table: str) -> None:
    cursor = await db.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)
    )
    row = await cursor.fetchone()
    if row is None:
        return
    definition = str(row[0])
    if "AUTOINCREMENT" in definition.upper():
        return
    rebuilt_name = f"{table}_v26"
    pattern = re.compile(r"\bid\s+INTEGER\s+PRIMARY\s+KEY\b", re.IGNORECASE)
    if len(pattern.findall(definition)) != 1:
        raise RuntimeError(f"V26 cannot find the id key of {table}")
    head = re.compile(rf"^\s*CREATE\s+TABLE\s+(IF\s+NOT\s+EXISTS\s+)?\"?{table}\"?", re.I)
    if not head.match(definition):
        raise RuntimeError(f"V26 cannot read the definition of {table}")
    rebuilt = head.sub(f"CREATE TABLE {rebuilt_name}", definition, count=1)
    rebuilt = pattern.sub("id INTEGER PRIMARY KEY AUTOINCREMENT", rebuilt, count=1)

    cursor = await db.execute(
        "SELECT sql FROM sqlite_master WHERE tbl_name = ? AND type IN ('index', 'trigger') "
        "AND sql IS NOT NULL ORDER BY type, name",
        (table,),
    )
    dependents = [str(r[0]) for r in await cursor.fetchall()]
    cursor = await db.execute(f"PRAGMA table_info({table})")
    columns = ", ".join(f'"{r[1]}"' for r in await cursor.fetchall())

    await db.execute(f"DROP TABLE IF EXISTS {rebuilt_name}")
    await db.execute(rebuilt)
    await db.execute(
        f"INSERT INTO {rebuilt_name} ({columns}) SELECT {columns} FROM {table} ORDER BY id"
    )
    await db.execute(f"DROP TABLE {table}")
    await db.execute(f"ALTER TABLE {rebuilt_name} RENAME TO {table}")
    for statement in dependents:
        await db.execute(statement)


async def _v26_seed_sequence(db: aiosqlite.Connection, table: str) -> None:
    queries = [f"SELECT MAX(id) FROM {table}"]
    cursor = await db.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    )
    for (child,) in await cursor.fetchall():
        keys = await db.execute(f"PRAGMA foreign_key_list({child})")
        for key in await keys.fetchall():
            if key[2] == table and key[4] in (None, "id"):
                column = key[3]
                queries.append(
                    f"SELECT MAX({_V26_INTEGER.format(chr(34) + column + chr(34))}) "
                    f"FROM {child}"
                )
    queries.extend(_V26_EVENT_IDS[table])
    highest = 0
    for query in queries:
        cursor = await db.execute(query)
        value = (await cursor.fetchone())[0]
        if isinstance(value, int) and value > highest:
            highest = value
    cursor = await db.execute("SELECT seq FROM sqlite_sequence WHERE name = ?", (table,))
    row = await cursor.fetchone()
    if row is None:
        await db.execute(
            "INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)", (table, highest)
        )
    elif int(row[0] or 0) < highest:
        await db.execute(
            "UPDATE sqlite_sequence SET seq = ? WHERE name = ?", (highest, table)
        )


# Ordered list of migration functions. Index 0 = migration to version 1.


@_migration(
    version=18, name="known_device_drift", probe=_probe_v18
)
async def _apply_v18(db: aiosqlite.Connection) -> None:
    """V18: device_port_events and device_port_baselines (known-device drift).

    ``device_port_events`` records every conclusive change to a device's open
    ports, whether or not it alerts. ``device_port_baselines`` holds what each
    approved device offered while the sensor learned it, the ports waiting for
    a second confirming scan, the ports already reported, and who accepted the
    current baseline. Port sets are JSON arrays of integers.

    ``device_open_ports.banner_identity`` holds the stable part of each
    port's banner (see ``scanner.port_scanner.banner_identity``). Drift
    compares it, not the raw banner, so a per-connection value such as an
    HTTP ``Date`` header does not read as a changed service. Rows from before
    this version start with no identity, and the next scan fills it in
    without recording a change.

    Both tables are created with IF NOT EXISTS, and the column is added only
    when missing, so the migration can be renumbered when another feature
    lands a schema version first.

    V18 follows the name-probe tripwire (V14 to V16) and Router Guard (V17).
    It does not depend on their tables, and the order in which they ship does
    not matter: from ``_GAP_FILL_FROM_VERSION`` on, ``apply_migrations`` runs
    every version whose own row is missing, so a database that reached V18
    first still gets V14 to V17 when they arrive.
    """
    if not await _column_exists(db, "device_open_ports", "banner_identity"):
        await db.execute(
            "ALTER TABLE device_open_ports ADD COLUMN banner_identity TEXT"
        )
    await db.execute(
        """CREATE TABLE IF NOT EXISTS device_port_events (
               id           INTEGER PRIMARY KEY,
               device_id    INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
               port         INTEGER NOT NULL,
               protocol     TEXT NOT NULL DEFAULT 'tcp',
               change       TEXT NOT NULL CHECK(change IN ('opened', 'closed', 'banner_changed')),
               service_name TEXT,
               banner       TEXT,
               observed_at  TEXT NOT NULL
           )"""
    )
    await db.execute(
        """CREATE INDEX IF NOT EXISTS idx_port_events_device
           ON device_port_events(device_id, observed_at)"""
    )
    await db.execute(
        """CREATE TABLE IF NOT EXISTS device_port_baselines (
               device_id           INTEGER PRIMARY KEY
                                   REFERENCES devices(id) ON DELETE CASCADE,
               baseline_ports      TEXT NOT NULL DEFAULT '[]',
               observed_ports      TEXT NOT NULL DEFAULT '[]',
               candidate_ports     TEXT NOT NULL DEFAULT '{}',
               reported_ports      TEXT NOT NULL DEFAULT '[]',
               conclusive_scans    INTEGER NOT NULL DEFAULT 0
                                   CHECK(conclusive_scans >= 0),
               learning_started_at TEXT NOT NULL,
               established_at      TEXT,
               alert_id            INTEGER REFERENCES home_alerts(id) ON DELETE SET NULL,
               accepted_by         TEXT,
               accepted_at         TEXT,
               updated_at          TEXT NOT NULL
           )"""
    )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (18, now),
    )


@_migration(
    version=19, name="internet_exposure_audit", probe=_probe_v19
)
async def _apply_v19(db: aiosqlite.Connection) -> None:
    """V19: port_mappings and exposure_audit_state (internet exposure audit).

    ``port_mappings`` holds every port the router has reported forwarding
    from the internet through UPnP, one row per (protocol, external port,
    internal address, internal port) while it is active. ``removed_at`` is
    set once the mapping is missing from ``missed_reads`` consecutive complete
    reads. ``accepted_at`` and ``accepted_by`` record the operator's
    "Expected"; acceptance carries to later rows with the same device,
    protocol, and internal port. ``alert_id`` is the alert that reported the
    row; Clear History deletes alerts and the link becomes NULL, which keeps a
    reported mapping quiet. ``sensor_target`` marks a mapping to the sensor
    host or one of its decoys, which can never be accepted.

    ``exposure_audit_state`` is a single row: when the first complete read
    established the review, the last run's outcome, and the router-wide Low
    findings (UPnP and NAT-PMP) with their alerts.

    Tables are created with IF NOT EXISTS so the version can be renumbered if
    another feature lands a schema version first. V19 follows known-device
    drift (V18) and does not depend on any table from V14 to V18, so it may
    reach a database before them: ``apply_migrations`` still runs each of
    those versions whose own row is missing.
    """
    await db.execute(
        """CREATE TABLE IF NOT EXISTS port_mappings (
               id             INTEGER PRIMARY KEY,
               protocol       TEXT NOT NULL CHECK(protocol IN ('tcp', 'udp')),
               external_port  INTEGER NOT NULL CHECK(external_port BETWEEN 1 AND 65535),
               internal_ip    TEXT NOT NULL,
               internal_port  INTEGER NOT NULL CHECK(internal_port BETWEEN 1 AND 65535),
               device_id      INTEGER REFERENCES devices(id) ON DELETE SET NULL,
               description    TEXT,
               accepted_at    TEXT,
               accepted_by    TEXT,
               first_seen     TEXT NOT NULL,
               last_seen      TEXT NOT NULL,
               removed_at     TEXT,
               alert_id       INTEGER REFERENCES home_alerts(id) ON DELETE SET NULL,
               missed_reads   INTEGER NOT NULL DEFAULT 0 CHECK(missed_reads >= 0),
               sensor_target  INTEGER NOT NULL DEFAULT 0 CHECK(sensor_target IN (0, 1))
           )"""
    )
    await db.execute(
        """CREATE UNIQUE INDEX IF NOT EXISTS idx_port_mappings_active
           ON port_mappings(protocol, external_port, internal_ip, internal_port)
           WHERE removed_at IS NULL"""
    )
    await db.execute(
        """CREATE INDEX IF NOT EXISTS idx_port_mappings_alert
           ON port_mappings(alert_id)"""
    )
    await db.execute(
        """CREATE TABLE IF NOT EXISTS exposure_audit_state (
               id                  INTEGER PRIMARY KEY CHECK(id = 1),
               established_at      TEXT,
               last_run_at         TEXT,
               last_status         TEXT,
               last_read_complete  INTEGER,
               upnp_active         INTEGER,
               upnp_misses         INTEGER NOT NULL DEFAULT 0,
               upnp_alert_id       INTEGER REFERENCES home_alerts(id) ON DELETE SET NULL,
               natpmp_active       INTEGER,
               natpmp_misses       INTEGER NOT NULL DEFAULT 0,
               natpmp_alert_id     INTEGER REFERENCES home_alerts(id) ON DELETE SET NULL,
               updated_at          TEXT NOT NULL
           )"""
    )
    now = datetime.now(UTC).isoformat()
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (19, now),
    )


@_migration(
    version=22, name="bait_file_modified_at", probe=_probe_v22
)
async def _apply_v22(db: aiosqlite.Connection) -> None:
    """V22: the modification time a served bait file reports.

    ``planted_credentials.file_modified_at`` is when the served file was last
    written, as its server states it (the dev server's ``.env`` sends it as
    Last-Modified and in its ETag). It is drawn once when the file is first
    served and moves forward only when the served bytes change, so it is
    stored with the row that holds those bytes. NULL on rows written before
    this version; the orchestrator draws a time for a served row on its next
    load. The column is added only when missing, so the migration is safe to
    renumber.
    """
    if not await _column_exists(db, "planted_credentials", "file_modified_at"):
        await db.execute("ALTER TABLE planted_credentials ADD COLUMN file_modified_at TEXT")
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (22, datetime.now(UTC).isoformat()),
    )


_V23_DELIVERIES = """CREATE TABLE alert_deliveries (
    id                INTEGER PRIMARY KEY,
    alert_id          INTEGER NOT NULL REFERENCES home_alerts(id) ON DELETE CASCADE,
    method            TEXT NOT NULL,
    event_type        TEXT NOT NULL CHECK(event_type IN ('alert.new', 'alert.updated')),
    event_seq         INTEGER NOT NULL,
    episode           INTEGER NOT NULL DEFAULT 1 CHECK(episode >= 1),
    state             TEXT NOT NULL CHECK(state IN (
        'pending', 'sending', 'delivered', 'expired', 'dropped', 'cancelled'
    )),
    attempts          INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    next_attempt_at   TEXT NOT NULL,
    last_error        TEXT,
    last_attempt_at   TEXT,
    raised_at         TEXT NOT NULL,
    enqueued_at       TEXT NOT NULL,
    delivered_at      TEXT,
    finished_at       TEXT
)"""


@_migration(
    version=23, name="delivery_state_machine", probe=_probe_v23
)
async def _apply_v23(db: aiosqlite.Connection) -> None:
    """V23: delivery state machine for the durable alert outbox.

    The release review of 2.3.0 found that the V20 outbox kept state it
    needed for correctness in places a restart or housekeeping erased: the
    time an unqueued event was first raised (in memory), what each method was
    last told about an alert (on delivered rows, pruned after seven days),
    and when a method last dropped or expired an event (also on those rows).
    This version gives each a home that only an alert's own deletion removes.

    - ``alert_deliveries`` is rebuilt with a ``sending`` state (a row claimed
      by a send in flight, so a newer event queues beside it rather than
      moving it), ``episode`` (the alert episode of the row's event), and
      ``raised_at`` (when the first event the row carries was raised, from
      ``events.created_at``). ``notified_severity`` and ``notified_title``
      move to ``alert_delivery_notified``.
    - ``alert_delivery_notified``: per alert and method, the episode and the
      summary last delivered, when, and when the last update went (the
      five-minute cooldown). ``certain`` is cleared when a send may have
      reached the receiver without being acknowledged.
    - ``alert_delivery_episodes``: per alert, its current episode and whether
      it is open. A dismissal or resolution closes it; the next notifiable
      event opens a new one, which every method is told about afresh.
    - ``alert_delivery_held``: alert events that could not be queued, with
      when they were raised, retried in order and reported when they age out.
    - ``alert_delivery_levels``: per open row and severity, the latest event
      of that severity the row carries. When a minimum severity is raised, a
      row whose latest event falls below it goes back to the latest event
      the method still takes instead of being cancelled with it.
    - ``alert_delivery_methods`` gains ``last_problem_at`` and
      ``delivered_since_problem`` (the last drop or expiry, and whether a send
      has succeeded since) and ``report_due``, set with a drop or expiry and
      cleared with the ``system.delivery_failed`` alert that reports it, so a
      restart between the two still reports it.

    Existing rows are carried over, ``episode`` 1, and the notified summary
    from each alert's latest delivered row that still has one. An open V22
    row folded every event of its alert after the method's previous row; for
    those still in the log, ``alert_delivery_levels`` gets the latest of each
    severity (so a Critical the row folded before a Low update is still owed
    at High), and ``raised_at`` takes when the first of them was raised,
    never later than ``enqueued_at`` (so an old event never looks fresh).
    Each method's problem state comes from all V22 evidence: its expired and
    dropped rows, and an open ``system.delivery_failed`` alert, which means
    the problem is open even if housekeeping pruned the rows behind it. A
    loss with no success after it and no open alert is reported on the first
    pass. ``home_alerts.detail`` may be any text. Every step checks before it
    acts, so the migration is idempotent and safe to renumber; it follows V22.
    """
    await db.execute(
        """CREATE TABLE IF NOT EXISTS alert_delivery_notified (
               alert_id      INTEGER NOT NULL
                             REFERENCES home_alerts(id) ON DELETE CASCADE,
               method        TEXT NOT NULL,
               episode       INTEGER NOT NULL CHECK(episode >= 1),
               event_seq     INTEGER NOT NULL,
               severity      TEXT NOT NULL,
               title         TEXT NOT NULL,
               notified_at   TEXT NOT NULL,
               renotified_at TEXT,
               certain       INTEGER NOT NULL DEFAULT 1 CHECK(certain IN (0, 1)),
               PRIMARY KEY (alert_id, method)
           )"""
    )
    await db.execute(
        """CREATE TABLE IF NOT EXISTS alert_delivery_episodes (
               alert_id INTEGER PRIMARY KEY
                        REFERENCES home_alerts(id) ON DELETE CASCADE,
               episode  INTEGER NOT NULL CHECK(episode >= 1),
               open     INTEGER NOT NULL CHECK(open IN (0, 1))
           )"""
    )
    await db.execute(
        """CREATE TABLE IF NOT EXISTS alert_delivery_held (
               seq           INTEGER PRIMARY KEY,
               alert_id      INTEGER NOT NULL
                             REFERENCES home_alerts(id) ON DELETE CASCADE,
               severity      TEXT,
               raised_at     TEXT NOT NULL,
               held_since    TEXT NOT NULL,
               attempts      INTEGER NOT NULL DEFAULT 1 CHECK(attempts >= 1),
               next_retry_at TEXT NOT NULL,
               last_error    TEXT
           )"""
    )
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_delivery_held_alert "
        "ON alert_delivery_held(alert_id, seq)"
    )

    cursor = await db.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'alert_deliveries'"
    )
    row = await cursor.fetchone()
    rebuild = row is not None and "'sending'" not in str(row[0])
    if rebuild:
        await _v23_rebuild_deliveries(db)
    await db.execute(
        """CREATE TABLE IF NOT EXISTS alert_delivery_levels (
               delivery_id INTEGER NOT NULL
                           REFERENCES alert_deliveries(id) ON DELETE CASCADE,
               severity    TEXT NOT NULL
                           CHECK(severity IN ('low', 'medium', 'high', 'critical')),
               event_seq   INTEGER NOT NULL,
               episode     INTEGER NOT NULL CHECK(episode >= 1),
               PRIMARY KEY (delivery_id, severity)
           )"""
    )
    if rebuild:
        await _v23_carry_open_rows(db)

    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_deliveries_due "
        "ON alert_deliveries(method, state, next_attempt_at)"
    )
    await db.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_deliveries_open "
        "ON alert_deliveries(alert_id, method) WHERE state = 'pending'"
    )
    await db.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_deliveries_sending "
        "ON alert_deliveries(alert_id, method) WHERE state = 'sending'"
    )
    await db.execute(
        "CREATE INDEX IF NOT EXISTS idx_deliveries_alert "
        "ON alert_deliveries(alert_id, method, state)"
    )

    await db.execute(
        """INSERT OR IGNORE INTO alert_delivery_levels
               (delivery_id, severity, event_seq, episode)
           SELECT d.id, s.severity, d.event_seq, d.episode
           FROM alert_deliveries d
           JOIN (SELECT seq,
                        CASE WHEN json_valid(payload)
                             THEN json_extract(payload, '$.severity') END AS severity
                 FROM events) s ON s.seq = d.event_seq
           WHERE d.state IN ('pending', 'sending')
             AND s.severity IN ('low', 'medium', 'high', 'critical')"""
    )

    carry_problems = not await _column_exists(
        db, "alert_delivery_methods", "last_problem_at"
    )
    if carry_problems:
        await db.execute("ALTER TABLE alert_delivery_methods ADD COLUMN last_problem_at TEXT")
    if not await _column_exists(db, "alert_delivery_methods", "delivered_since_problem"):
        await db.execute(
            "ALTER TABLE alert_delivery_methods ADD COLUMN delivered_since_problem "
            "INTEGER NOT NULL DEFAULT 0 CHECK(delivered_since_problem IN (0, 1))"
        )
    if not await _column_exists(db, "alert_delivery_methods", "report_due"):
        await db.execute(
            "ALTER TABLE alert_delivery_methods ADD COLUMN report_due "
            "INTEGER NOT NULL DEFAULT 0 CHECK(report_due IN (0, 1))"
        )
    if carry_problems:
        await _v23_carry_problem_state(db)
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (23, datetime.now(UTC).isoformat()),
    )


async def _v23_rebuild_deliveries(db: aiosqlite.Connection) -> None:
    """Carry V20 delivery rows into the V23 table, notified state included."""
    has_notified = await _column_exists(db, "alert_deliveries", "notified_title")
    if has_notified:
        # The latest delivered summary per alert and method, in episode 1.
        await db.execute(
            """INSERT OR IGNORE INTO alert_delivery_notified
                   (alert_id, method, episode, event_seq, severity, title, notified_at,
                    renotified_at, certain)
               SELECT d.alert_id, d.method, 1, d.event_seq, d.notified_severity,
                      d.notified_title, d.delivered_at,
                      (SELECT MAX(u.delivered_at) FROM alert_deliveries u
                       WHERE u.alert_id = d.alert_id AND u.method = d.method
                         AND u.state = 'delivered' AND u.event_type = 'alert.updated'
                         AND u.notified_title IS NOT NULL),
                      1
               FROM alert_deliveries d
               WHERE d.state = 'delivered' AND d.notified_title IS NOT NULL
                 AND d.delivered_at IS NOT NULL
                 AND d.id = (SELECT x.id FROM alert_deliveries x
                             WHERE x.alert_id = d.alert_id AND x.method = d.method
                               AND x.state = 'delivered' AND x.notified_title IS NOT NULL
                             ORDER BY x.delivered_at DESC, x.id DESC LIMIT 1)"""
        )
    # Every alert with delivery history is in its first episode; it is open
    # unless the alert is now read, actioned, or resolved.
    await db.execute(
        """INSERT OR IGNORE INTO alert_delivery_episodes (alert_id, episode, open)
           SELECT a.id, 1,
                  CASE WHEN a.read_at IS NULL AND a.actioned_at IS NULL
                            AND (CASE WHEN json_valid(a.detail)
                                      THEN json_extract(a.detail, '$.resolved_at') END)
                                IS NULL
                       THEN 1 ELSE 0 END
           FROM home_alerts a
           WHERE a.id IN (SELECT alert_id FROM alert_deliveries)"""
    )
    await db.execute("DROP INDEX IF EXISTS idx_deliveries_due")
    await db.execute("DROP INDEX IF EXISTS idx_deliveries_open")
    await db.execute("DROP INDEX IF EXISTS idx_deliveries_alert")
    await db.execute("ALTER TABLE alert_deliveries RENAME TO alert_deliveries_v20")
    await db.execute(_V23_DELIVERIES)
    await db.execute(
        """INSERT INTO alert_deliveries
               (id, alert_id, method, event_type, event_seq, episode, state, attempts,
                next_attempt_at, last_error, last_attempt_at, raised_at, enqueued_at,
                delivered_at, finished_at)
           SELECT id, alert_id, method, event_type, event_seq, 1, state, attempts,
                  next_attempt_at, last_error, last_attempt_at, enqueued_at, enqueued_at,
                  delivered_at, finished_at
           FROM alert_deliveries_v20"""
    )
    await db.execute("DROP TABLE alert_deliveries_v20")


_ALERT_LEVELS = ("low", "medium", "high", "critical")
# Each delivery method's minimum severity in the config the sensor starts
# with, set by ``apply_migrations`` for the migrations it runs. None when the
# caller has no config (a fresh database, a lab copy, a test).
_DELIVERY_MIN_SEVERITY: ContextVar[Mapping[str, str] | None] = ContextVar(
    "_DELIVERY_MIN_SEVERITY", default=None
)


def _v23_minimum(method: str) -> int:
    """The rank in ``_ALERT_LEVELS`` of the minimum severity V22 applied to
    ``method``, from the config at upgrade time: V22 read the same setting,
    and a sensor is upgraded with the config it ran. ``low`` (V22's default)
    when the method has no valid setting or no config was given."""
    minimums = _DELIVERY_MIN_SEVERITY.get() or {}
    configured = minimums.get(method, "low")
    return _ALERT_LEVELS.index(configured) if configured in _ALERT_LEVELS else 0
# V22's outbox constants, as released: finished rows were deleted this long
# after they finished, and a row this old was expired.
_V22_FINISHED_RETENTION = timedelta(days=7)
_V22_DELIVERY_MAX_AGE = timedelta(hours=24)


def _v23_time(raw: object) -> datetime | None:
    """A stored timestamp, or None if it is not one."""
    if not isinstance(raw, str) or not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _v23_iso(value: datetime) -> str:
    """The outbox's own timestamp format."""
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _v23_lifecycle(payload: dict) -> bool:
    detail = payload.get("detail")
    return bool(
        payload.get("read_at")
        or payload.get("actioned_at")
        or (isinstance(detail, dict) and detail.get("resolved_at"))
    )


async def _v23_carry_open_rows(db: aiosqlite.Connection) -> None:
    """What each open V22 row carried: its folded severities and its age.

    A V22 row folded every event of its alert after the method's previous
    row for the alert (V22 skipped an event at or below the method's
    highest queued sequence), up to its current event, whenever those events
    were raised: a restart replay queues events raised long before it. So a
    row's events are those after the previous row still in the table, or,
    with none, every event of the alert still in the log.

    One exception. V22 housekeeping deleted finished rows seven days
    (``_V22_FINISHED_RETENTION``) after they finished, and a pending row
    that V22 had not expired was queued within a day
    (``_V22_DELIVERY_MAX_AGE``) of V22's last pass. An ``alert.updated``
    row with no earlier row left may follow such a pruned row; the events
    that row carried were raised more than six days before this row was
    queued, and are not this row's. An ``alert.new`` row is the alert's
    first, so every earlier event is its own.

    V22 also skipped an event below the method's minimum severity, so such
    an event was never folded into the row. The minimum V22 applied is not
    in the database; the config at upgrade time is the best evidence of it
    (``_v23_minimum``). An event belongs to the row only if its severity
    meets that minimum, or it is the row's own event (the minimum may have
    been raised after it was queued). A rejected event left in the log must
    not age the row: a Low raised a day before a Critical the row carries
    would expire the Critical unsent.

    ``alert_delivery_levels`` gets the latest folded event of each severity,
    and ``raised_at`` when the first was raised if that is earlier than
    ``enqueued_at``. Events are read once, in one pass over the log.
    """
    cursor = await db.execute(
        """SELECT id, alert_id, method, event_type, event_seq, enqueued_at, raised_at
           FROM alert_deliveries WHERE state IN ('pending', 'sending')"""
    )
    rows = list(await cursor.fetchall())
    if not rows:
        return
    alerts = {int(row[1]) for row in rows}
    cursor = await db.execute(
        """SELECT seq, payload, created_at FROM events
           WHERE event_type IN ('alert.new', 'alert.updated') AND seq <= ?
           ORDER BY seq""",
        (max(int(row[4]) for row in rows),),
    )
    by_alert: dict[int, list[tuple[int, dict, datetime | None]]] = {}
    for seq, raw, created_at in await cursor.fetchall():
        try:
            payload = json.loads(raw) if isinstance(raw, str) else None
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            continue
        alert_id = payload.get("id")
        if isinstance(alert_id, int) and alert_id in alerts:
            by_alert.setdefault(alert_id, []).append((int(seq), payload, _v23_time(created_at)))

    pruned_before = _V22_FINISHED_RETENTION - _V22_DELIVERY_MAX_AGE
    for delivery_id, alert_id, method, event_type, event_seq, enqueued_at, raised_at in rows:
        cursor = await db.execute(
            """SELECT MAX(event_seq) FROM alert_deliveries
               WHERE alert_id = ? AND method = ? AND id != ? AND event_seq < ?""",
            (alert_id, method, delivery_id, event_seq),
        )
        previous = (await cursor.fetchone())[0] or 0
        minimum = _v23_minimum(str(method))
        folded = [
            event for event in by_alert.get(int(alert_id), [])
            if previous < event[0] <= event_seq
            and (
                event[0] == event_seq
                or (
                    not _v23_lifecycle(event[1])
                    and event[1].get("severity") in _ALERT_LEVELS[minimum:]
                )
            )
        ]
        queued = _v23_time(enqueued_at)
        if not previous and event_type != "alert.new" and queued is not None:
            folded = [
                event for event in folded
                if event[0] == event_seq
                or event[2] is None
                or event[2] >= queued - pruned_before
            ]
        latest: dict[str, int] = {}
        for seq, payload, _ in folded:
            severity = payload.get("severity")
            if severity in _ALERT_LEVELS:
                latest[severity] = max(latest.get(severity, 0), seq)
        for severity, seq in latest.items():
            await db.execute(
                """INSERT INTO alert_delivery_levels (delivery_id, severity, event_seq, episode)
                   VALUES (?, ?, ?, 1)
                   ON CONFLICT(delivery_id, severity) DO UPDATE SET
                       event_seq = excluded.event_seq
                   WHERE excluded.event_seq > alert_delivery_levels.event_seq""",
                (delivery_id, severity, seq),
            )
        times = [e[2] for e in folded if e[2] is not None]
        current = _v23_time(raised_at)
        if times and current is not None and min(times) < current:
            await db.execute(
                "UPDATE alert_deliveries SET raised_at = ? WHERE id = ?",
                (_v23_iso(min(times)), delivery_id),
            )


async def _v23_carry_problem_state(db: aiosqlite.Connection) -> None:
    """Each method's last drop or expiry, from every piece of V22 evidence.

    An open ``system.delivery_failed`` alert for a method means its problem
    is open: the rows behind it may have been pruned, and a success older
    than the alert is no recovery. Expired and dropped rows still present
    date the problem too. A loss with no success after it and no open alert
    was never reported, so a report is due. A method with no row yet gets
    one.
    """
    # Per method: the latest loss, open alert, and success; and whether an
    # open alert exists (its time may be unreadable).
    evidence: dict[str, dict[str, datetime | None]] = {}
    has_open_alert: set[str] = set()

    def note(method: str, key: str, value: object) -> None:
        when = _v23_time(value)
        entry = evidence.setdefault(method, {"loss": None, "alert": None, "delivered": None})
        current = entry[key]
        if when is not None and (current is None or when > current):
            entry[key] = when

    cursor = await db.execute(
        """SELECT method, finished_at FROM alert_deliveries
           WHERE state IN ('expired', 'dropped')"""
    )
    for method, finished_at in await cursor.fetchall():
        note(str(method), "loss", finished_at)
    cursor = await db.execute(
        "SELECT method, delivered_at FROM alert_deliveries WHERE state = 'delivered'"
    )
    for method, delivered_at in await cursor.fetchall():
        note(str(method), "delivered", delivered_at)
    cursor = await db.execute(
        """SELECT issue_key, created_at FROM home_alerts
           WHERE alert_type = 'system.delivery_failed' AND issue_key LIKE 'delivery:%'
             AND (CASE WHEN json_valid(detail)
                       THEN json_extract(detail, '$.resolved_at') END) IS NULL"""
    )
    for issue_key, created_at in await cursor.fetchall():
        method = str(issue_key).removeprefix("delivery:")
        note(method, "alert", created_at)
        has_open_alert.add(method)
    cursor = await db.execute("SELECT method, last_delivered_at FROM alert_delivery_methods")
    for method, last_delivered_at in await cursor.fetchall():
        note(str(method), "delivered", last_delivered_at)

    for method, entry in evidence.items():
        loss, alert, delivered = entry["loss"], entry["alert"], entry["delivered"]
        is_open = method in has_open_alert
        problems = [when for when in (loss, alert) if when is not None]
        last_problem = max(problems) if problems else None
        if is_open:
            delivered_since = False
        elif loss is not None:
            delivered_since = delivered is not None and delivered > loss
        else:
            delivered_since = delivered is not None
        report_due = loss is not None and not delivered_since and not is_open
        await db.execute(
            """INSERT INTO alert_delivery_methods
                   (method, consecutive_failures, last_problem_at, delivered_since_problem,
                    report_due)
               VALUES (?, 0, ?, ?, ?)
               ON CONFLICT(method) DO UPDATE SET
                   last_problem_at = excluded.last_problem_at,
                   delivered_since_problem = excluded.delivered_since_problem,
                   report_due = excluded.report_due""",
            (
                method,
                _v23_iso(last_problem) if last_problem is not None else None,
                1 if delivered_since else 0,
                1 if report_due else 0,
            ),
        )


@_migration(
    version=24, name="port_mapping_wan_service", probe=_probe_v24
)
async def _apply_v24(db: aiosqlite.Connection) -> None:
    """V24: the WAN connection service each port mapping came from.

    A gateway with several internet connections lists one port mapping
    table per WAN connection service, and two of them can use one external
    port for different internal destinations. ``port_mappings.wan_service``
    holds the identity of the service that listed the row
    (``network.upnp_igd.wan_service_identity``), and the unique index over
    active rows now leads with it, so the same forward on two services is
    two rows. Acceptance is keyed on it too.

    Rows written before this version keep NULL: the sensor cannot tell which
    connection they were on. The next read adopts each active one into the
    first service that lists the same protocol, external port, internal
    address, and internal port, acceptance included; a legacy row that no
    service lists is missed and removed as usual. An acceptance on a legacy
    row that is already removed passes to no later mapping.

    V23 is left for a change being built alongside this one. From V14 on
    the runner applies every version whose own row is missing, so the gap
    is harmless and V23 still runs when it lands. The column is added only
    when missing and the index is rebuilt by name, so the migration is safe
    to renumber or repeat.
    """
    if not await _column_exists(db, "port_mappings", "wan_service"):
        await db.execute("ALTER TABLE port_mappings ADD COLUMN wan_service TEXT")
    await db.execute("DROP INDEX IF EXISTS idx_port_mappings_active")
    await db.execute(
        """CREATE UNIQUE INDEX idx_port_mappings_active
           ON port_mappings(wan_service, protocol, external_port, internal_ip, internal_port)
           WHERE removed_at IS NULL"""
    )
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (24, datetime.now(UTC).isoformat()),
    )



@_migration(
    version=25, name="decoy_operator_hold", probe=_probe_v25
)
async def _apply_v25(db: aiosqlite.Connection) -> None:
    """V25: the operator hold on a classic listener, kept in its row.

    With ``decoys.restart_max_attempts: 0`` a listener that fails its health
    check is degraded and left for the operator. ``decoys.held_for_operator``
    is 1 while it waits, so startup and the after-scan pass leave it down
    after a sensor restart too. An operator enable or restart clears it, and
    so does any path that sets the row active or stopped. It means nothing
    unless the row is degraded. Existing rows start at 0: a hold set before
    this version lived only in memory and ended with that process.

    Numbered 25 because 23 and 24 may be claimed by other branches; the
    runner applies a missing version even when a higher one is recorded, and
    the column is added only when missing, so the order does not matter.
    """
    if not await _column_exists(db, "decoys", "held_for_operator"):
        await db.execute(
            "ALTER TABLE decoys ADD COLUMN held_for_operator INTEGER NOT NULL DEFAULT 0"
        )
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (25, datetime.now(UTC).isoformat()),
    )


async def _probe_v27(db: aiosqlite.Connection) -> list[str]:
    missing = []
    for table, required in (
        ("coverage_gaps", {"started", "ended", "cause"}),
        ("coverage_checkpoint", {"id", "seen", "clean"}),
    ):
        cursor = await db.execute(f"PRAGMA table_info({table})")
        columns = {row[1] for row in await cursor.fetchall()}
        missing.extend(f"column {table}.{name}" for name in sorted(required - columns))
    return missing


@_migration(version=27, name="host_coverage", probe=_probe_v27)
async def _apply_v27(db: aiosqlite.Connection) -> None:
    await db.execute(
        "CREATE TABLE IF NOT EXISTS coverage_gaps ("
        "started REAL NOT NULL, ended REAL NOT NULL, cause TEXT NOT NULL)"
    )
    await db.execute(
        "CREATE TABLE IF NOT EXISTS coverage_checkpoint ("
        "id INTEGER PRIMARY KEY CHECK(id=1), seen REAL NOT NULL, clean INTEGER NOT NULL)"
    )
    await db.execute(
        "INSERT OR IGNORE INTO schema_version (version, applied_at) VALUES (?, ?)",
        (27, datetime.now(UTC).isoformat()),
    )


_SERVICE_FIELDS = {
    "decoys": {
        "depth": "INTEGER CHECK(depth BETWEEN 0 AND 5)",
        "fidelity_tier": "TEXT",
        "gate_reason": "TEXT",
        "fidelity_checked": "TEXT",
    },
    "decoy_connections": {
        "http_method": "TEXT",
        "user_agent": "TEXT",
        "host_header": "TEXT",
        "duration_ms": "INTEGER",
        "bytes_in": "INTEGER",
        "bytes_out": "INTEGER",
    },
}


async def _probe_service_fields(db: aiosqlite.Connection) -> list[str]:
    missing = []
    for table, columns in _SERVICE_FIELDS.items():
        missing.extend(await _need_columns(db, table, tuple(columns)))
    return missing


@_migration(
    version=DEPTH_VERSION,
    name="local_service_details" if DEPTH_VERSION >= 9000 else "service_details",
    probe=_probe_service_fields,
)
async def _apply_service_fields(db: aiosqlite.Connection) -> None:
    for table, columns in _SERVICE_FIELDS.items():
        for name, declaration in columns.items():
            if not await _column_exists(db, table, name):
                await db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")


async def _probe_tailscale(db: aiosqlite.Connection) -> list[str]:
    return await _need_columns(db, "pairing", ("tailscale_enabled",))


@_migration(version=TAILSCALE_VERSION, name="tailscale_access", probe=_probe_tailscale)
async def _apply_tailscale(db: aiosqlite.Connection) -> None:
    if not await _column_exists(db, "pairing", "tailscale_enabled"):
        await db.execute(
            "ALTER TABLE pairing ADD COLUMN tailscale_enabled INTEGER NOT NULL "
            "DEFAULT 0 CHECK (tailscale_enabled IN (0,1))"
        )


async def _probe_phones(db: aiosqlite.Connection) -> list[str]:
    missing = await _need_columns(db, "phone_recipients", (
        "id", "route", "device", "owner_id", "owner", "actor", "enrollment", "label",
        "minimum", "silence", "revision", "state", "created", "after_seq", "platform",
        "transport", "test_id", "test_state", "accepted", "checked", "error",
    ))
    missing += await _need_columns(db, "phone_requests", ("actor", "request_id", "digest", "created"))
    missing += await _need_indexes(db, "phone_owner")
    keys = await db.execute_fetchall("PRAGMA foreign_key_list(phone_recipients)")
    if not any(k[2:5] == ("pairing", "owner_id", "id") and k[6] == "SET NULL" for k in keys):
        missing.append("unlink phone owner")
    return missing


@_migration(version=PHONES_VERSION, name="phone_recipients", probe=_probe_phones)
async def _apply_phones(db: aiosqlite.Connection) -> None:
    await db.execute("""CREATE TABLE IF NOT EXISTS phone_recipients (
        id TEXT PRIMARY KEY NOT NULL, route BLOB NOT NULL UNIQUE, device BLOB NOT NULL,
        owner_id INTEGER REFERENCES pairing(id) ON DELETE SET NULL, owner TEXT,
        actor TEXT NOT NULL, enrollment TEXT NOT NULL UNIQUE, label TEXT NOT NULL,
        platform TEXT NOT NULL DEFAULT 'ios', transport TEXT NOT NULL DEFAULT 'apns_relay',
        minimum TEXT NOT NULL DEFAULT 'high', silence INTEGER NOT NULL DEFAULT 600,
        revision INTEGER NOT NULL DEFAULT 1, state TEXT NOT NULL
            CHECK (state IN ('activating','active','cleanup')),
        created INTEGER NOT NULL, after_seq INTEGER NOT NULL DEFAULT 0,
        test_id TEXT, test_state TEXT, accepted INTEGER, checked INTEGER, error TEXT)""")
    await db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS phone_owner
        ON phone_recipients(owner) WHERE state != 'cleanup'""")
    await db.execute("""CREATE TABLE IF NOT EXISTS phone_requests (
        actor TEXT NOT NULL, request_id TEXT NOT NULL, digest TEXT NOT NULL,
        created INTEGER NOT NULL, PRIMARY KEY(actor,request_id))""")


async def _probe_schedule(db: aiosqlite.Connection) -> list[str]:
    missing = await _need_columns(db, "capture_schedule", ("device_id", "started_at"))
    missing += await _need_columns(db, "service_captures", ("pair_matches",))
    keys = await db.execute_fetchall("PRAGMA foreign_key_list(capture_schedule)")
    if not any(k[2:5] == ("devices", "device_id", "id") and k[6] == "CASCADE" for k in keys):
        missing.append("cascade capture_schedule.device_id")
    return missing


@_migration(
    version=SCHEDULE_VERSION,
    name="local_capture_schedule" if SCHEDULE_VERSION >= 9000 else "capture_schedule",
    probe=_probe_schedule,
)
async def _apply_schedule(db: aiosqlite.Connection) -> None:
    if not await _column_exists(db, "service_captures", "pair_matches"):
        await db.execute("ALTER TABLE service_captures ADD COLUMN pair_matches INTEGER")
    await db.execute(
        """CREATE TABLE IF NOT EXISTS capture_schedule (
            device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
            started_at TEXT NOT NULL
        )"""
    )


_CLIENT_COLUMNS = ("tls_sni", "ssh_client_ident", "tool_guess", "request_headers_json")


async def _probe_client(db: aiosqlite.Connection) -> list[str]:
    return await _need_columns(db, "decoy_connections", _CLIENT_COLUMNS)


@_migration(
    version=CLIENT_VERSION,
    name="local_client_metadata" if CLIENT_VERSION >= 9000 else "client_metadata",
    probe=_probe_client,
)
async def _apply_client(db: aiosqlite.Connection) -> None:
    for field in _CLIENT_COLUMNS:
        if not await _column_exists(db, "decoy_connections", field):
            await db.execute(f"ALTER TABLE decoy_connections ADD COLUMN {field} TEXT")


_REPLY_COLUMNS = ("reply_ip", "reply_mac", "udp_checked", "echo_checked")


async def _probe_replies(db: aiosqlite.Connection) -> list[str]:
    return await _need_columns(db, "host_observations", _REPLY_COLUMNS)


@_migration(
    version=REPLIES_VERSION,
    name="local_host_replies" if REPLIES_VERSION >= 9000 else "host_replies",
    probe=_probe_replies,
)
async def _apply_replies(db: aiosqlite.Connection) -> None:
    for field in _REPLY_COLUMNS:
        if not await _column_exists(db, "host_observations", field):
            await db.execute(f"ALTER TABLE host_observations ADD COLUMN {field} TEXT")


async def _probe_attempt(db: aiosqlite.Connection) -> list[str]:
    return await _need_columns(db, "decoy_connections", ("http_auth_present",))


@_migration(
    version=ATTEMPT_VERSION,
    name="local_http_attempt" if ATTEMPT_VERSION >= 9000 else "http_attempt",
    probe=_probe_attempt,
)
async def _apply_attempt(db: aiosqlite.Connection) -> None:
    if not await _column_exists(db, "decoy_connections", "http_auth_present"):
        await db.execute(
            "ALTER TABLE decoy_connections ADD COLUMN http_auth_present "
            "INTEGER CHECK(http_auth_present IN (0,1))"
        )


async def _probe_policy(db: aiosqlite.Connection) -> list[str]:
    return await _need_columns(db, "host_observations", ("policy_ip", "policy_checked"))


@_migration(
    version=POLICY_VERSION,
    name="local_host_policy" if POLICY_VERSION >= 9000 else "host_policy",
    probe=_probe_policy,
)
async def _apply_policy(db: aiosqlite.Connection) -> None:
    for field in ("policy_ip", "policy_checked"):
        if not await _column_exists(db, "host_observations", field):
            await db.execute(f"ALTER TABLE host_observations ADD COLUMN {field} TEXT")


async def _probe_captures(db: aiosqlite.Connection) -> list[str]:
    missing = await _need_columns(db, "service_captures", (
        "id", "device_id", "source_ip", "port", "transport", "probe", "sample",
        "request_bytes", "response_bytes", "response_sha256", "volatile_spans",
        "ok", "captured_at", "attempted_at",
    ))
    missing += await _need_columns(db, "host_observations", (
        "device_id", "closed_tcp", "closed_udp", "answers_echo", "ttl",
        "rtt_ms_p50", "rtt_ms_p95", "mdns_records_json", "observed_at",
    ))
    for table in ("service_captures", "host_observations"):
        keys = await db.execute_fetchall(f"PRAGMA foreign_key_list({table})")
        if not any(k[2:5] == ("devices", "device_id", "id") and k[6] == "CASCADE" for k in keys):
            missing.append(f"cascade {table}.device_id")
    missing += await _need_indexes(db, "idx_capture_sample")
    return missing


@_migration(
    version=CAPTURES_VERSION,
    name="local_service_captures" if CAPTURES_VERSION >= 9000 else "service_captures",
    probe=_probe_captures,
)
async def _apply_captures(db: aiosqlite.Connection) -> None:
    await execute_script(db, """
        CREATE TABLE IF NOT EXISTS service_captures (
            id INTEGER PRIMARY KEY,
            device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
            source_ip TEXT NOT NULL,
            port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535),
            transport TEXT NOT NULL CHECK(transport IN ('tcp','udp')),
            probe TEXT NOT NULL CHECK(length(probe) BETWEEN 1 AND 2048),
            sample INTEGER NOT NULL CHECK(sample IN (1,2)),
            request_bytes BLOB,
            response_bytes BLOB CHECK(length(response_bytes) <= 262144),
            response_sha256 TEXT,
            volatile_spans TEXT,
            ok INTEGER NOT NULL CHECK(ok IN (0,1)),
            captured_at TEXT,
            attempted_at TEXT NOT NULL
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_capture_sample
            ON service_captures(device_id,port,transport,probe,sample);
        CREATE TABLE IF NOT EXISTS host_observations (
            device_id INTEGER PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
            closed_tcp TEXT, closed_udp TEXT, answers_echo INTEGER, ttl INTEGER,
            rtt_ms_p50 REAL, rtt_ms_p95 REAL, mdns_records_json TEXT, observed_at TEXT NOT NULL
        );
    """)


# Ordered list of migration functions. Index 0 = migration to version 1.
_MIGRATIONS: list[tuple[int, Migration]] = [
    (1, _apply_v1),
    (2, _apply_v2),
    (3, _apply_v3),
    (4, _apply_v4),
    (5, _apply_v5),
    (6, _apply_v6),
    (7, _apply_v7),
    (8, _apply_v8),
    (9, _apply_v9),
    (10, _apply_v10),
    (11, _apply_v11),
    (12, _apply_v12),
    (13, _apply_v13),
    (14, _apply_v14),
    (15, _apply_v15),
    (16, _apply_v16),
    (17, _apply_v17),
    (18, _apply_v18),
    (19, _apply_v19),
    (20, _apply_v20),
    (21, _apply_v21),
    (22, _apply_v22),
    (23, _apply_v23),
    (24, _apply_v24),
    (25, _apply_v25),
    (26, _apply_v26),
    (27, _apply_v27),
    (CAPTURES_VERSION, _apply_captures),
    (DEPTH_VERSION, _apply_service_fields),
    (POLICY_VERSION, _apply_policy),
    (ATTEMPT_VERSION, _apply_attempt),
    (REPLIES_VERSION, _apply_replies),
    (CLIENT_VERSION, _apply_client),
    (SCHEDULE_VERSION, _apply_schedule),
    (PHONES_VERSION, _apply_phones),
    (TAILSCALE_VERSION, _apply_tailscale),
]


# Versions below this were applied by a runner that tracked only the highest
# recorded version, so a missing row among them does not prove the migration
# never ran, and they have no names. From this version on, every migration
# has a name and a probe (``MigrationIdentity``) and is applied unless its
# own name is recorded at its version and its probe passes.
_NAMED_FROM_VERSION = 14

# Versions from here up are reserved for local and test builds: a released
# migration never takes one, so a build made for testing cannot claim a
# version a release will need. See "Schema migrations" in docs/DEVELOPMENT.md.
LOCAL_BUILD_VERSIONS_FROM = 9000

_NOT_RECORDED = object()


async def _recorded_versions(db: aiosqlite.Connection) -> dict[int, str | None]:
    """Every version recorded in schema_version with its name (None when the
    row has none), or nothing on a new database."""
    columns = await _schema_version_columns(db)
    if not columns:
        return {}
    name = "name" if "name" in columns else "NULL"
    cursor = await db.execute(f"SELECT version, {name} FROM schema_version")
    return {row[0]: row[1] for row in await cursor.fetchall()}


def _identity_of(version: int, migrate: Migration) -> MigrationIdentity | None:
    identity = getattr(migrate, "identity", None)
    if version < _NAMED_FROM_VERSION:
        return None
    if not isinstance(identity, MigrationIdentity):
        raise RuntimeError(f"migration {version} has no name and probe")
    if identity.version != version:
        raise RuntimeError(
            f"migration {identity.name} is listed as {version} but named {identity.version}"
        )
    return identity


async def _pending(
    db: aiosqlite.Connection, identity: MigrationIdentity, recorded: object
) -> bool:
    """Whether a named migration has to run.

    - Not recorded: it runs.
    - Recorded under its own name: applied, if its probe passes. If the
      probe fails, something outside the runner changed the schema; the
      migration runs again (every named migration is idempotent).
    - Recorded without a name (an earlier 2.3.0 build, or another build
      that took the number): applied if its probe passes, and the name is
      recorded; otherwise it runs.
    - Recorded under another name: another migration took the number. Ours
      runs and its row replaces the other's; tables the other created stay.
    """
    if recorded is _NOT_RECORDED:
        return True
    version, name = identity.version, identity.name
    if recorded is not None and recorded != name:
        logger.warning(
            "Schema version %d is recorded as %r, not this release's %r: another "
            "build used the number. Applying %r and recording it in its place; "
            "what the other migration created is left alone.",
            version, recorded, name, name,
        )
        return True
    missing = await identity.probe(db)
    if not missing:
        if recorded is None:
            async with transaction(db, label=f"migration name {name}"):
                await _ensure_identity_column(db)
                await db.execute(
                    "UPDATE schema_version SET name = ? WHERE version = ? AND name IS NULL",
                    (name, version),
                )
            logger.info(
                "Schema version %d was recorded without a name; its schema is "
                "present, so it is recorded as %r",
                version, name,
            )
        return False
    if recorded is None:
        logger.warning(
            "Schema version %d is recorded without a name, but this release's %r "
            "is not in the database (missing %s): another build used the number. "
            "Applying %r; what the other migration created is left alone.",
            version, name, _summarize(missing), name,
        )
    else:
        logger.error(
            "Schema version %d (%r) is recorded as applied, but %s is missing: "
            "the schema was changed outside the sensor. Applying %r again.",
            version, name, _summarize(missing), name,
        )
    return True


async def apply_migrations(
    db: aiosqlite.Connection,
    *,
    delivery_min_severity: Mapping[str, str] | None = None,
) -> None:
    """Bring the schema to the current version, in ascending version order.

    ``delivery_min_severity`` is each delivery method's minimum severity in
    the config the sensor starts with (``configured_min_severities``). A
    migration that carries delivery state over takes it as evidence of what
    the previous release queued. Without it, every method is taken at
    ``low``.

    A named migration (from ``_NAMED_FROM_VERSION``) is applied unless its
    own name is recorded at its version and its probe passes (``_pending``),
    even when a higher version already is: two branches can claim adjacent
    versions and merge in either order, so a database may reach 15 before
    14 exists. Such a migration can therefore run after higher-numbered
    ones and must not depend on their absence.

    A migration below that version keeps the original rule: it is pending
    only while it is above the highest recorded version.

    Raises ``MigrationError`` naming the step that failed. Safe to call
    multiple times: applied migrations are skipped.
    """
    token = _DELIVERY_MIN_SEVERITY.set(
        dict(delivery_min_severity) if delivery_min_severity is not None else None
    )
    try:
        await _apply_pending(db)
    finally:
        _DELIVERY_MIN_SEVERITY.reset(token)


async def _apply_pending(db: aiosqlite.Connection) -> None:
    try:
        if "name" not in await _schema_version_columns(db) and await _table_exists(
            db, "schema_version"
        ):
            async with transaction(db, label="schema_version name column"):
                await _ensure_identity_column(db)
        recorded = await _recorded_versions(db)
    except Exception as exc:
        raise MigrationError(None, "schema_version bookkeeping", _describe(exc)) from exc
    highest = max(recorded, default=0)

    for version, migrate in _MIGRATIONS:
        identity = None
        label = getattr(migrate, "label", None) or getattr(migrate, "__name__", str(version))
        try:
            identity = _identity_of(version, migrate)
            if identity is None:
                if version in recorded or version <= highest:
                    continue
            else:
                label = identity.name
                if not await _pending(db, identity, recorded.get(version, _NOT_RECORDED)):
                    continue
            # Each migration is its own write transaction (see ``_migration``).
            await migrate(db)
        except Exception as exc:
            raise MigrationError(version, label, _describe(exc)) from exc
        recorded[version] = identity.name if identity is not None else None
        highest = max(highest, version)


def _describe(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"
