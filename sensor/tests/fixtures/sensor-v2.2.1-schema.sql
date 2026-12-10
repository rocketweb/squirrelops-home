-- An empty SquirrelOps Home sensor database at schema version 13, as the
-- sensor-v2.2.1 tag's migration runner creates it (sqlite3 iterdump, applied_at
-- times fixed). Regenerate with tests/integration/test_upgrade_from_v2_2_1.py;
-- test_the_fixture_is_what_the_v2_2_1_runner_creates checks it against the tag.
BEGIN TRANSACTION;
CREATE TABLE canary_observations (
    id INTEGER PRIMARY KEY,
    credential_id INTEGER NOT NULL REFERENCES planted_credentials(id),
    canary_hostname TEXT NOT NULL,
    queried_by_ip TEXT NOT NULL,
    queried_by_mac TEXT,
    event_seq INTEGER REFERENCES events(seq),
    observed_at TEXT NOT NULL
);
CREATE TABLE connection_baselines (
    id          INTEGER PRIMARY KEY,
    device_id   INTEGER NOT NULL REFERENCES devices(id),
    dest_ip     TEXT    NOT NULL,
    dest_port   INTEGER NOT NULL,
    hit_count   INTEGER NOT NULL DEFAULT 1,
    first_seen  TEXT    NOT NULL,
    last_seen   TEXT    NOT NULL,
    UNIQUE(device_id, dest_ip, dest_port)
);
CREATE TABLE deception_campaigns (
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
           );
CREATE TABLE decoy_connections (
    id INTEGER PRIMARY KEY,
    decoy_id INTEGER NOT NULL REFERENCES decoys(id),
    source_ip TEXT NOT NULL,
    source_mac TEXT,
    port INTEGER NOT NULL,
    protocol TEXT,
    request_path TEXT,
    credential_used TEXT,
    credential_id INTEGER REFERENCES planted_credentials(id),
    event_seq INTEGER REFERENCES events(seq),
    timestamp TEXT NOT NULL
, intruder_intent TEXT, narrative_stage INTEGER, interaction_type TEXT);
CREATE TABLE decoy_hosts (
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
               );
CREATE TABLE decoys (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    decoy_type TEXT NOT NULL,
    bind_address TEXT NOT NULL,
    port INTEGER NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('active', 'degraded', 'stopped')) DEFAULT 'active',
    config TEXT,
    connection_count INTEGER NOT NULL DEFAULT 0,
    credential_trip_count INTEGER NOT NULL DEFAULT 0,
    failure_count INTEGER NOT NULL DEFAULT 0,
    last_failure_at TEXT,
    retired_at TEXT,
    retirement_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
, host_id INTEGER REFERENCES decoy_hosts(id), protocol TEXT, service_name TEXT, is_primary INTEGER NOT NULL DEFAULT 0);
CREATE TABLE device_fingerprints (
    id INTEGER PRIMARY KEY,
    device_id INTEGER REFERENCES devices(id),
    mac_address TEXT,
    mdns_hostname TEXT,
    dhcp_fingerprint_hash TEXT,
    connection_pattern_hash TEXT,
    open_ports_hash TEXT,
    composite_hash TEXT,
    signal_count INTEGER NOT NULL,
    confidence REAL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);
CREATE TABLE device_open_ports (
                id          INTEGER PRIMARY KEY,
                device_id   INTEGER NOT NULL REFERENCES devices(id),
                port        INTEGER NOT NULL,
                protocol    TEXT NOT NULL DEFAULT 'tcp',
                first_seen  TEXT NOT NULL,
                last_seen   TEXT NOT NULL, service_name TEXT, banner TEXT,
                UNIQUE(device_id, port, protocol)
            );
CREATE TABLE device_trust (
    device_id INTEGER PRIMARY KEY REFERENCES devices(id),
    status TEXT NOT NULL CHECK(status IN ('approved', 'rejected', 'unknown')),
    approved_by TEXT,
    updated_at TEXT NOT NULL
);
CREATE TABLE devices (
    id INTEGER PRIMARY KEY,
    ip_address TEXT NOT NULL,
    mac_address TEXT,
    hostname TEXT,
    vendor TEXT,
    device_type TEXT NOT NULL DEFAULT 'unknown',
    model_name TEXT,
    area TEXT,
    custom_name TEXT,
    notes TEXT,
    is_online INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    trusted_scanner INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    source_id TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE TABLE home_alerts (
    id INTEGER PRIMARY KEY,
    incident_id INTEGER REFERENCES incidents(id),
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low')),
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    source_ip TEXT,
    source_mac TEXT,
    device_id INTEGER REFERENCES devices(id),
    decoy_id INTEGER REFERENCES decoys(id),
    read_at TEXT,
    actioned_at TEXT,
    action_note TEXT,
    event_seq INTEGER REFERENCES events(seq),
    issue_key TEXT,
    affected_devices TEXT,
    device_count INTEGER DEFAULT 1,
    risk_description TEXT,
    remediation TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE TABLE incidents (
    id INTEGER PRIMARY KEY,
    source_ip TEXT NOT NULL,
    source_mac TEXT,
    status TEXT NOT NULL CHECK(status IN ('active', 'closed')) DEFAULT 'active',
    severity TEXT NOT NULL CHECK(severity IN ('critical', 'high', 'medium', 'low')),
    alert_count INTEGER NOT NULL DEFAULT 1,
    first_alert_at TEXT NOT NULL,
    last_alert_at TEXT NOT NULL,
    closed_at TEXT,
    summary TEXT
);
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
CREATE TABLE pairing (
    id INTEGER PRIMARY KEY,
    client_name TEXT NOT NULL,
    client_cert_fingerprint TEXT NOT NULL,
    is_local INTEGER NOT NULL DEFAULT 0,
    paired_at TEXT NOT NULL,
    last_connected_at TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    enrollment_request_id TEXT,
    enrollment_csr_fingerprint TEXT,
    enrollment_client_cert_pem TEXT,
    enrollment_expires_at TEXT
);
CREATE TABLE planted_credentials (
    id INTEGER PRIMARY KEY,
    credential_type TEXT NOT NULL,
    credential_value TEXT NOT NULL,
    canary_hostname TEXT,
    planted_location TEXT NOT NULL,
    decoy_id INTEGER REFERENCES decoys(id),
    tripped INTEGER NOT NULL DEFAULT 0,
    first_tripped_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE schema_version (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);
INSERT INTO "schema_version" VALUES(1,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(2,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(3,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(4,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(5,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(6,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(7,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(8,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(9,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(10,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(11,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(12,'2026-10-01T00:00:00+00:00');
INSERT INTO "schema_version" VALUES(13,'2026-10-01T00:00:00+00:00');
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
                scouted_at TEXT NOT NULL, favicon_body BLOB,
                UNIQUE(device_id, port, protocol)
            );
CREATE TABLE virtual_ips (
                id INTEGER PRIMARY KEY,
                ip_address TEXT NOT NULL UNIQUE,
                interface TEXT NOT NULL DEFAULT 'en0',
                decoy_id INTEGER REFERENCES decoys(id),
                created_at TEXT NOT NULL,
                released_at TEXT
            );
CREATE INDEX idx_events_type ON events(event_type);
CREATE INDEX idx_events_created ON events(created_at);
CREATE INDEX idx_devices_mac ON devices(mac_address);
CREATE INDEX idx_devices_ip ON devices(ip_address);
CREATE INDEX idx_fp_device ON device_fingerprints(device_id);
CREATE INDEX idx_fp_composite ON device_fingerprints(composite_hash);
CREATE INDEX idx_incidents_source ON incidents(source_ip);
CREATE INDEX idx_incidents_active ON incidents(status) WHERE status = 'active';
CREATE INDEX idx_alerts_severity ON home_alerts(severity);
CREATE INDEX idx_alerts_type ON home_alerts(alert_type);
CREATE INDEX idx_alerts_created ON home_alerts(created_at);
CREATE INDEX idx_alerts_incident ON home_alerts(incident_id);
CREATE INDEX idx_alerts_unread ON home_alerts(read_at) WHERE read_at IS NULL;
CREATE INDEX idx_alerts_issue_key ON home_alerts(issue_key) WHERE issue_key IS NOT NULL;
CREATE INDEX idx_creds_canary ON planted_credentials(canary_hostname) WHERE canary_hostname IS NOT NULL;
CREATE INDEX idx_creds_value ON planted_credentials(credential_value);
CREATE INDEX idx_conn_decoy ON decoy_connections(decoy_id);
CREATE INDEX idx_conn_source ON decoy_connections(source_ip);
CREATE UNIQUE INDEX idx_pairing_enrollment_request
ON pairing(enrollment_request_id) WHERE enrollment_request_id IS NOT NULL;
CREATE INDEX idx_canary_hostname ON canary_observations(canary_hostname);
CREATE INDEX idx_baseline_device ON connection_baselines(device_id);
CREATE INDEX idx_device_ports_device ON device_open_ports(device_id);
CREATE INDEX idx_device_ports_port ON device_open_ports(port);
CREATE INDEX idx_insight_state_device ON security_insight_state(device_id);
CREATE INDEX idx_insight_state_key ON security_insight_state(insight_key);
CREATE INDEX idx_svc_profiles_device ON service_profiles(device_id);
CREATE INDEX idx_decoys_host ON decoys(host_id);
CREATE UNIQUE INDEX idx_decoy_hosts_hostname_nocase
               ON decoy_hosts(hostname COLLATE NOCASE)
               WHERE retired_at IS NULL;
CREATE UNIQUE INDEX idx_decoy_hosts_active_bind_address
               ON decoy_hosts(bind_address)
               WHERE retired_at IS NULL;
CREATE UNIQUE INDEX idx_decoys_host_service
               ON decoys(host_id, port, protocol)
               WHERE host_id IS NOT NULL;
CREATE UNIQUE INDEX idx_decoys_host_primary
               ON decoys(host_id)
               WHERE host_id IS NOT NULL AND is_primary = 1;
CREATE UNIQUE INDEX idx_decoy_hosts_active_mdns_label_nocase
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
               WHERE retired_at IS NULL;
CREATE INDEX idx_deception_campaigns_last_seen
           ON deception_campaigns(last_seen_at);
DELETE FROM "sqlite_sequence";
COMMIT;
