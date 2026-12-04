// app/Tests/SquirrelOpsHomeTests/ModelsTests.swift
import Foundation
import Testing

@testable import SquirrelOpsHome

@Suite("Codable Models")
struct ModelsTests {

    @Test("Studio diagnostics decode without breaking older sensor status")
    func decodeDeepDecoyStatus() throws {
        let base: [String: Any] = ["profile": "standard", "learning_mode": false,
                                   "device_count": 1, "decoy_count": 0, "alert_count": 0]
        let old = try JSONDecoder().decode(StatusResponse.self, from: JSONSerialization.data(withJSONObject: base))
        #expect(old.deepDecoy == nil)
        var updated = base
        updated["deep_decoy"] = ["status": "degraded", "reason": "No verified virtual IP is available."]
        let current = try JSONDecoder().decode(StatusResponse.self, from: JSONSerialization.data(withJSONObject: updated))
        #expect(current.deepDecoy?.needsAttention == true)
        #expect(current.deepDecoy?.reason == "No verified virtual IP is available.")
    }

    // MARK: - DeviceSummary decoding

    @Test("Decode DeviceSummary from snake_case JSON")
    func decodeDeviceSummary() throws {
        let json = """
        {
            "id": 42,
            "ip_address": "192.168.1.101",
            "mac_address": "AA:BB:CC:DD:EE:01",
            "hostname": "living-room-hub",
            "vendor": "Apple Inc.",
            "device_type": "smart_speaker",
            "custom_name": "Living Room Hub",
            "trust_status": "approved",
            "is_online": true,
            "first_seen": "2026-02-20T00:00:00Z",
            "last_seen": "2026-02-22T12:30:00Z"
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let device = try decoder.decode(DeviceSummary.self, from: json)

        #expect(device.id == 42)
        #expect(device.ipAddress == "192.168.1.101")
        #expect(device.macAddress == "AA:BB:CC:DD:EE:01")
        #expect(device.hostname == "living-room-hub")
        #expect(device.vendor == "Apple Inc.")
        #expect(device.deviceType == "smart_speaker")
        #expect(device.customName == "Living Room Hub")
        #expect(device.trustStatus == "approved")
        #expect(device.isOnline == true)
        #expect(device.firstSeen == "2026-02-20T00:00:00Z")
        #expect(device.lastSeen == "2026-02-22T12:30:00Z")
    }

    @Test("Decode DeviceSummary with null optional fields")
    func decodeDeviceSummaryNullOptionals() throws {
        let json = """
        {
            "id": 1,
            "ip_address": "10.0.0.5",
            "mac_address": null,
            "hostname": null,
            "vendor": null,
            "device_type": "unknown",
            "custom_name": null,
            "trust_status": "unknown",
            "is_online": false,
            "first_seen": "2026-02-22T00:00:00Z",
            "last_seen": "2026-02-22T00:00:00Z"
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let device = try decoder.decode(DeviceSummary.self, from: json)

        #expect(device.macAddress == nil)
        #expect(device.hostname == nil)
        #expect(device.vendor == nil)
        #expect(device.customName == nil)
        #expect(device.isOnline == false)
    }

    @Test("DeviceSummary carries the operator's trusted-scanner flag")
    func decodeDeviceSummaryTrustedScanner() throws {
        let json = """
        {
            "id": 7,
            "ip_address": "192.168.1.50",
            "mac_address": null,
            "hostname": "plex",
            "vendor": null,
            "device_type": "media",
            "custom_name": null,
            "trust_status": "approved",
            "trusted_scanner": true,
            "is_online": true,
            "first_seen": "2026-10-01T00:00:00Z",
            "last_seen": "2026-10-18T00:00:00Z"
        }
        """.data(using: .utf8)!

        let device = try JSONDecoder().decode(DeviceSummary.self, from: json)
        #expect(device.isTrustedScanner == true)
    }

    @Test("DeviceSummary from a sensor without the flag is not a trusted scanner")
    func decodeDeviceSummaryWithoutTrustedScannerKey() throws {
        let json = """
        {
            "id": 8,
            "ip_address": "192.168.1.51",
            "mac_address": null,
            "hostname": null,
            "vendor": null,
            "device_type": "unknown",
            "custom_name": null,
            "trust_status": "unknown",
            "is_online": true,
            "first_seen": "2026-10-01T00:00:00Z",
            "last_seen": "2026-10-18T00:00:00Z"
        }
        """.data(using: .utf8)!

        let device = try JSONDecoder().decode(DeviceSummary.self, from: json)
        #expect(device.isTrustedScanner == false)
    }

    // MARK: - PaginatedDevices decoding

    @Test("Decode PaginatedDevices with items array")
    func decodePaginatedDevices() throws {
        let json = """
        {
            "items": [
                {
                    "id": 1,
                    "ip_address": "192.168.1.100",
                    "mac_address": "AA:BB:CC:DD:EE:01",
                    "hostname": "device-1",
                    "vendor": "Vendor-1",
                    "device_type": "unknown",
                    "custom_name": null,
                    "trust_status": "unknown",
                    "is_online": true,
                    "first_seen": "2026-02-20T00:00:00Z",
                    "last_seen": "2026-02-22T00:00:00Z"
                },
                {
                    "id": 2,
                    "ip_address": "192.168.1.101",
                    "mac_address": "AA:BB:CC:DD:EE:02",
                    "hostname": "device-2",
                    "vendor": "Vendor-2",
                    "device_type": "laptop",
                    "custom_name": "My Laptop",
                    "trust_status": "approved",
                    "is_online": true,
                    "first_seen": "2026-02-20T00:00:00Z",
                    "last_seen": "2026-02-22T00:00:00Z"
                }
            ],
            "total": 15,
            "limit": 2,
            "offset": 0
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let paginated = try decoder.decode(PaginatedDevices.self, from: json)

        #expect(paginated.items.count == 2)
        #expect(paginated.total == 15)
        #expect(paginated.limit == 2)
        #expect(paginated.offset == 0)
        #expect(paginated.items[0].ipAddress == "192.168.1.100")
        #expect(paginated.items[1].customName == "My Laptop")
    }

    // MARK: - AlertSeverity comparison

    @Test("AlertSeverity ordering: critical > high > medium > low")
    func alertSeverityComparison() {
        #expect(AlertSeverity.critical > AlertSeverity.high)
        #expect(AlertSeverity.high > AlertSeverity.medium)
        #expect(AlertSeverity.medium > AlertSeverity.low)
        #expect(AlertSeverity.critical > AlertSeverity.low)

        let sorted: [AlertSeverity] = [.low, .critical, .medium, .high].sorted()
        #expect(sorted == [.low, .medium, .high, .critical])
    }

    @Test("AlertSeverity raw values are strings")
    func alertSeverityRawValues() {
        #expect(AlertSeverity.critical.rawValue == "critical")
        #expect(AlertSeverity.high.rawValue == "high")
        #expect(AlertSeverity.medium.rawValue == "medium")
        #expect(AlertSeverity.low.rawValue == "low")
    }

    // MARK: - AlertType raw values

    @Test("AlertType raw values match sensor API event names")
    func alertTypeRawValues() {
        #expect(AlertType.newDevice.rawValue == "device.new")
        #expect(AlertType.verificationNeeded.rawValue == "device.verification_needed")
        #expect(AlertType.macChanged.rawValue == "device.mac_changed")
        #expect(AlertType.decoyTrip.rawValue == "decoy.trip")
        #expect(AlertType.credentialTrip.rawValue == "decoy.credential_trip")
        #expect(AlertType.baitFollowed.rawValue == "decoy.bait_followed")
        #expect(AlertType.sensorOffline.rawValue == "system.sensor_offline")
        #expect(AlertType.learningComplete.rawValue == "system.learning_complete")
    }

    // MARK: - Enum raw values

    @Test("TrustStatus raw values")
    func trustStatusRawValues() {
        #expect(TrustStatus.approved.rawValue == "approved")
        #expect(TrustStatus.rejected.rawValue == "rejected")
        #expect(TrustStatus.unknown.rawValue == "unknown")
    }

    @Test("DecoyType raw values match sensor API")
    func decoyTypeRawValues() {
        #expect(DecoyType.devServer.rawValue == "dev_server")
        #expect(DecoyType.homeAssistant.rawValue == "home_assistant")
        #expect(DecoyType.fileShare.rawValue == "file_share")
    }

    @Test("DecoyStatus raw values")
    func decoyStatusRawValues() {
        #expect(DecoyStatus.active.rawValue == "active")
        #expect(DecoyStatus.degraded.rawValue == "degraded")
        #expect(DecoyStatus.stopped.rawValue == "stopped")
    }

    @Test("IncidentStatus raw values")
    func incidentStatusRawValues() {
        #expect(IncidentStatus.active.rawValue == "active")
        #expect(IncidentStatus.closed.rawValue == "closed")
    }

    @Test("ResourceProfile raw values")
    func resourceProfileRawValues() {
        #expect(ResourceProfile.lite.rawValue == "lite")
        #expect(ResourceProfile.standard.rawValue == "standard")
        #expect(ResourceProfile.full.rawValue == "full")
    }

    // MARK: - AnyCodableValue

    @Test("Decode AnyCodableValue nested JSON")
    func decodeAnyCodableValueNested() throws {
        let json = """
        {
            "name": "test",
            "count": 42,
            "rate": 3.14,
            "active": true,
            "tags": ["alpha", "beta"],
            "meta": {
                "nested_key": "nested_value",
                "nested_count": 7
            },
            "empty": null
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let value = try decoder.decode([String: AnyCodableValue].self, from: json)

        #expect(value["name"] == .string("test"))
        #expect(value["count"] == .int(42))
        #expect(value["rate"] == .double(3.14))
        #expect(value["active"] == .bool(true))
        #expect(value["empty"] == .null)

        if case let .array(tags) = value["tags"] {
            #expect(tags.count == 2)
            #expect(tags[0] == .string("alpha"))
            #expect(tags[1] == .string("beta"))
        } else {
            Issue.record("Expected .array for tags")
        }

        if case let .object(meta) = value["meta"] {
            #expect(meta["nested_key"] == .string("nested_value"))
            #expect(meta["nested_count"] == .int(7))
        } else {
            Issue.record("Expected .object for meta")
        }
    }

    @Test("Encode AnyCodableValue round-trips")
    func encodeAnyCodableValueRoundTrip() throws {
        let original: [String: AnyCodableValue] = [
            "name": .string("test"),
            "count": .int(42),
            "active": .bool(true),
            "nothing": .null,
        ]

        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        let data = try encoder.encode(original)
        let decoder = JSONDecoder()
        let decoded = try decoder.decode([String: AnyCodableValue].self, from: data)

        #expect(decoded["name"] == .string("test"))
        #expect(decoded["count"] == .int(42))
        #expect(decoded["active"] == .bool(true))
        #expect(decoded["nothing"] == .null)
    }

    // MARK: - VerifyRequest encoding

    @Test("Encode VerifyRequest produces snake_case keys")
    func encodeVerifyRequestSnakeCase() throws {
        let request = VerifyRequest(
            challengeId: "challenge-123",
            response: "hmac_response_hex",
            clientNonce: "abc123nonce",
            clientName: "Matt's MacBook Pro"
        )

        let encoder = JSONEncoder()
        let data = try encoder.encode(request)
        let jsonObject = try JSONSerialization.jsonObject(with: data) as! [String: Any]

        #expect(jsonObject["challenge_id"] as? String == "challenge-123")
        #expect(jsonObject["response"] as? String == "hmac_response_hex")
        #expect(jsonObject["client_nonce"] as? String == "abc123nonce")
        #expect(jsonObject["client_name"] as? String == "Matt's MacBook Pro")

        // Ensure camelCase keys are NOT present
        #expect(jsonObject["clientNonce"] == nil)
        #expect(jsonObject["clientName"] == nil)
    }

    // MARK: - CompleteRequest encoding

    @Test("Encode CompleteRequest produces snake_case keys")
    func encodeCompleteRequestSnakeCase() throws {
        let request = CompleteRequest(
            challengeId: "challenge-123", encryptedCsr: "base64-encrypted-csr-data"
        )

        let encoder = JSONEncoder()
        let data = try encoder.encode(request)
        let jsonObject = try JSONSerialization.jsonObject(with: data) as! [String: Any]

        #expect(jsonObject["challenge_id"] as? String == "challenge-123")
        #expect(jsonObject["encrypted_csr"] as? String == "base64-encrypted-csr-data")
        #expect(jsonObject["encryptedCsr"] == nil)
    }

    // MARK: - HealthResponse decoding

    @Test("Decode HealthResponse from snake_case JSON")
    func decodeHealthResponse() throws {
        let json = """
        {
            "version": "0.1.0",
            "sensor_id": "sensor-abc-123",
            "uptime_seconds": 3661.5
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let health = try decoder.decode(HealthResponse.self, from: json)

        #expect(health.version == "0.1.0")
        #expect(health.sensorId == "sensor-abc-123")
        #expect(health.uptimeSeconds == 3661.5)
    }

    // MARK: - StatusResponse decoding

    @Test("Decode StatusResponse from snake_case JSON")
    func decodeStatusResponse() throws {
        let json = """
        {
            "version": "1.1.4",
            "profile": "standard",
            "learning_mode": true,
            "device_count": 12,
            "decoy_count": 4,
            "alert_count": 7
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let status = try decoder.decode(StatusResponse.self, from: json)

        #expect(status.version == "1.1.4")
        #expect(status.profile == "standard")
        #expect(status.learningMode == true)
        #expect(status.deviceCount == 12)
        #expect(status.decoyCount == 4)
        #expect(status.alertCount == 7)
    }

    // MARK: - AlertDetail decoding with AnyCodableValue detail field

    @Test("Decode AlertDetail with nested detail JSON")
    func decodeAlertDetail() throws {
        let json = """
        {
            "id": 5,
            "incident_id": 2,
            "alert_type": "decoy.trip",
            "severity": "critical",
            "title": "Decoy connection detected",
            "detail": {
                "decoy_name": "fake-nas",
                "protocol": "HTTP",
                "request_path": "/admin"
            },
            "source_ip": "192.168.1.55",
            "source_mac": "FF:FF:FF:FF:FF:01",
            "device_id": 10,
            "decoy_id": 3,
            "read_at": null,
            "actioned_at": null,
            "action_note": null,
            "created_at": "2026-02-22T10:15:00Z"
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let alert = try decoder.decode(AlertDetail.self, from: json)

        #expect(alert.id == 5)
        #expect(alert.incidentId == 2)
        #expect(alert.alertType == "decoy.trip")
        #expect(alert.severity == "critical")
        #expect(alert.sourceIp == "192.168.1.55")
        #expect(alert.readAt == nil)

        if case let .object(detail) = alert.detail {
            #expect(detail["decoy_name"] == .string("fake-nas"))
            #expect(detail["protocol"] == .string("HTTP"))
        } else {
            Issue.record("Expected .object for alert detail")
        }
    }

    // MARK: - DeviceDetail with nested FingerprintEntry

    @Test("Decode DeviceDetail with latest fingerprint")
    func decodeDeviceDetailWithFingerprint() throws {
        let json = """
        {
            "id": 42,
            "ip_address": "192.168.1.101",
            "mac_address": "AA:BB:CC:DD:EE:01",
            "hostname": "living-room-hub",
            "vendor": "Apple Inc.",
            "device_type": "smart_speaker",
            "custom_name": "Living Room Hub",
            "notes": "Main smart home device",
            "trust_status": "approved",
            "trust_updated_at": "2026-02-21T14:00:00Z",
            "is_online": true,
            "first_seen": "2026-02-20T00:00:00Z",
            "last_seen": "2026-02-22T12:30:00Z",
            "latest_fingerprint": {
                "id": 7,
                "mac_address": "AA:BB:CC:DD:EE:01",
                "mdns_hostname": "living-room-hub.local",
                "signal_count": 4,
                "confidence": 0.92,
                "first_seen": "2026-02-20T00:00:00Z",
                "last_seen": "2026-02-22T12:30:00Z"
            }
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let device = try decoder.decode(DeviceDetail.self, from: json)

        #expect(device.id == 42)
        #expect(device.notes == "Main smart home device")
        #expect(device.trustUpdatedAt == "2026-02-21T14:00:00Z")
        #expect(device.latestFingerprint != nil)
        #expect(device.latestFingerprint?.signalCount == 4)
        #expect(device.latestFingerprint?.confidence == 0.92)
        #expect(device.latestFingerprint?.mdnsHostname == "living-room-hub.local")
    }

    // MARK: - IncidentDetail decoding

    @Test("Decode folded decoy activity summary")
    func decodeFoldedDecoyActivitySummary() throws {
        let json = """
        {
            "id": 73,
            "incident_id": 9,
            "alert_type": "decoy.trip",
            "severity": "high",
            "title": "Port scan detected from 192.168.1.7",
            "source_ip": "192.168.1.7",
            "read_at": null,
            "actioned_at": null,
            "created_at": "2026-09-03T05:11:01Z",
            "alert_count": 1,
            "connection_count": 10,
            "ports": [22, 445],
            "service_counts": {"22": 4, "445": 6}
        }
        """.data(using: .utf8)!

        let alert = try JSONDecoder().decode(AlertSummary.self, from: json)

        #expect(alert.connectionCount == 10)
        #expect(alert.ports == [22, 445])
        #expect(alert.serviceCounts == ["22": 4, "445": 6])
        #expect(alert.decoyActivitySummary == "10 connections · SSH 4 · SMB 6")
        #expect(alert.decoyActivityTypeLabel == "Port scan detected")
    }

    @Test("Decode IncidentDetail with child alerts")
    func decodeIncidentDetail() throws {
        let json = """
        {
            "id": 1,
            "source_ip": "192.168.1.99",
            "source_mac": "FF:FF:FF:FF:FF:01",
            "status": "active",
            "severity": "high",
            "alert_count": 2,
            "first_alert_at": "2026-02-22T01:00:00Z",
            "last_alert_at": "2026-02-22T01:10:00Z",
            "closed_at": null,
            "summary": "2 events from 192.168.1.99",
            "alerts": [
                {
                    "id": 10,
                    "incident_id": 1,
                    "alert_type": "decoy.trip",
                    "severity": "high",
                    "title": "Decoy connection",
                    "detail": {"info": "first"},
                    "source_ip": "192.168.1.99",
                    "source_mac": "FF:FF:FF:FF:FF:01",
                    "device_id": null,
                    "decoy_id": 2,
                    "read_at": null,
                    "actioned_at": null,
                    "action_note": null,
                    "created_at": "2026-02-22T01:00:00Z"
                },
                {
                    "id": 11,
                    "incident_id": 1,
                    "alert_type": "decoy.credential_trip",
                    "severity": "critical",
                    "title": "Credential used",
                    "detail": {"credential_type": "aws_key"},
                    "source_ip": "192.168.1.99",
                    "source_mac": "FF:FF:FF:FF:FF:01",
                    "device_id": null,
                    "decoy_id": 2,
                    "read_at": null,
                    "actioned_at": null,
                    "action_note": null,
                    "created_at": "2026-02-22T01:10:00Z"
                }
            ]
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let incident = try decoder.decode(IncidentDetail.self, from: json)

        #expect(incident.id == 1)
        #expect(incident.sourceIp == "192.168.1.99")
        #expect(incident.status == "active")
        #expect(incident.alertCount == 2)
        #expect(incident.alerts.count == 2)
        #expect(incident.alerts[0].alertType == "decoy.trip")
        #expect(incident.alerts[1].alertType == "decoy.credential_trip")
        #expect(incident.closedAt == nil)
        #expect(incident.summary == "2 events from 192.168.1.99")
    }

    // MARK: - ChallengeResponse decoding

    @Test("Decode ChallengeResponse")
    func decodeChallengeResponse() throws {
        let json = """
        {
            "protocol_version": 2,
            "challenge_id": "challenge-123",
            "challenge": "a1b2c3d4e5f6",
            "sensor_id": "sensor-001",
            "sensor_name": "SquirrelOps-Kitchen"
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let challenge = try decoder.decode(ChallengeResponse.self, from: json)

        #expect(challenge.challenge == "a1b2c3d4e5f6")
        #expect(challenge.protocolVersion == 2)
        #expect(challenge.challengeId == "challenge-123")
        #expect(challenge.sensorId == "sensor-001")
        #expect(challenge.sensorName == "SquirrelOps-Kitchen")
    }

    // MARK: - VerifyResponse decoding

    @Test("Decode VerifyResponse")
    func decodeVerifyResponse() throws {
        let json = """
        {
            "encrypted_ca_cert": "base64-encrypted-ca-cert",
            "server_nonce": "server-nonce-hex"
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let verify = try decoder.decode(VerifyResponse.self, from: json)

        #expect(verify.encryptedCaCert == "base64-encrypted-ca-cert")
        #expect(verify.serverNonce == "server-nonce-hex")
    }

    // MARK: - CompleteResponse decoding

    @Test("Decode CompleteResponse")
    func decodeCompleteResponse() throws {
        let json = """
        {
            "encrypted_client_cert": "base64-encrypted-client-cert",
            "pairing_id": 42
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let complete = try decoder.decode(CompleteResponse.self, from: json)

        #expect(complete.encryptedClientCert == "base64-encrypted-client-cert")
        #expect(complete.pairingId == 42)
    }

    // MARK: - DecoySummary decoding

    @Test("Decode DecoySummary from snake_case JSON")
    func decodeDecoySummary() throws {
        let json = """
        {
            "id": 3,
            "name": "fake-nas",
            "decoy_type": "file_share",
            "bind_address": "192.168.1.200",
            "port": 8080,
            "status": "active",
            "connection_count": 15,
            "credential_trip_count": 2,
            "host_id": 9,
            "hostname": "fake-nas.local",
            "protocol": "http",
            "service_name": "Admin UI",
            "created_at": "2026-02-20T00:00:00Z",
            "updated_at": "2026-02-22T08:00:00Z"
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let decoy = try decoder.decode(DecoySummary.self, from: json)

        #expect(decoy.id == 3)
        #expect(decoy.name == "fake-nas")
        #expect(decoy.decoyType == "file_share")
        #expect(decoy.port == 8080)
        #expect(decoy.connectionCount == 15)
        #expect(decoy.credentialTripCount == 2)
        #expect(decoy.hostId == 9)
        #expect(decoy.hostname == "fake-nas.local")
        #expect(decoy.serviceProtocol == "http")
        #expect(decoy.serviceLabel == "Admin UI")
    }

    @Test("Virtual services group by host and remain separate port entries")
    func decoyServicesGroupByHost() {
        let services = [
            DecoySummary(
                id: 12,
                name: "printer",
                decoyType: "mimic",
                bindAddress: "192.168.1.203",
                port: 443,
                status: "active",
                connectionCount: 2,
                credentialTripCount: 1,
                createdAt: "2026-07-24T00:00:00Z",
                updatedAt: "2026-07-24T00:00:00Z",
                hostId: nil,
                hostname: "printer.local",
                serviceProtocol: "https",
                serviceName: "Secure web"
            ),
            DecoySummary(
                id: 11,
                name: "printer",
                decoyType: "mimic",
                bindAddress: "192.168.1.203",
                port: 80,
                status: "active",
                connectionCount: 3,
                credentialTripCount: 0,
                createdAt: "2026-07-24T00:00:00Z",
                updatedAt: "2026-07-24T00:00:00Z",
                hostId: 4,
                hostname: "printer.local",
                serviceProtocol: "http",
                serviceName: "Web"
            ),
            DecoySummary(
                id: 13,
                name: "camera",
                decoyType: "mimic",
                bindAddress: "192.168.1.204",
                port: 554,
                status: "active",
                connectionCount: 0,
                credentialTripCount: 0,
                createdAt: "2026-07-24T00:00:00Z",
                updatedAt: "2026-07-24T00:00:00Z",
                hostId: 5,
                hostname: "camera.local",
                serviceProtocol: "rtsp",
                serviceName: "Camera stream"
            ),
        ]

        let groups = DecoyHostGroup.grouping(services)

        #expect(groups.count == 2)
        #expect(groups[0].services.map(\.id) == [11, 12])
        #expect(groups[0].services.map(\.port) == [80, 443])
        #expect(groups[0].connectionCount == 5)
        #expect(groups[0].credentialTripCount == 1)
    }

    @Test("Operational decoy inventory excludes stopped records everywhere")
    func operationalDecoyInventoryExcludesStoppedRecords() {
        func decoy(
            id: Int,
            type: String,
            address: String,
            status: String,
            hostId: Int? = nil
        ) -> DecoySummary {
            DecoySummary(
                id: id,
                name: "decoy-\(id)",
                decoyType: type,
                bindAddress: address,
                port: 8_000 + id,
                status: status,
                connectionCount: 0,
                credentialTripCount: 0,
                createdAt: "2026-07-26T00:00:00Z",
                updatedAt: "2026-07-26T00:00:00Z",
                hostId: hostId
            )
        }

        let inventory = OperationalDecoyInventory([
            decoy(
                id: 1,
                type: "mimic",
                address: "192.168.1.200",
                status: "active",
                hostId: 10
            ),
            decoy(
                id: 2,
                type: "mimic",
                address: "192.168.1.201",
                status: "degraded",
                hostId: 11
            ),
            decoy(
                id: 3,
                type: "mimic",
                address: "192.168.1.202",
                status: "stopped",
                hostId: 12
            ),
            decoy(
                id: 4,
                type: "dev_server",
                address: "0.0.0.0",
                status: "active"
            ),
            decoy(
                id: 5,
                type: "file_share",
                address: "0.0.0.0",
                status: "stopped"
            ),
        ])

        #expect(inventory.decoys.map(\.id) == [1, 2, 4])
        #expect(inventory.mimicGroups.flatMap(\.services).map(\.id) == [1, 2])
        #expect(inventory.hostListeners.map(\.id) == [4])
        #expect(inventory.summary.fakeHostCount == 2)
        #expect(inventory.summary.serviceDecoyCount == 2)
        #expect(inventory.summary.hostListenerCount == 1)
    }

    @Test("Stopped deep host stays listed so its enable control is reachable")
    func stoppedDeepHostStaysListedWithoutCountingAsDeployed() {
        func decoy(
            id: Int,
            type: String,
            address: String,
            port: Int,
            status: String,
            hostId: Int
        ) -> DecoySummary {
            DecoySummary(
                id: id,
                name: "Studio Build Mac",
                decoyType: type,
                bindAddress: address,
                port: port,
                status: status,
                connectionCount: 0,
                credentialTripCount: 0,
                createdAt: "2026-09-01T00:00:00Z",
                updatedAt: "2026-09-03T00:00:00Z",
                hostId: hostId
            )
        }

        let inventory = OperationalDecoyInventory([
            decoy(id: 1045, type: "deep", address: "192.168.1.203", port: 445, status: "stopped", hostId: 20),
            decoy(id: 1046, type: "deep", address: "192.168.1.203", port: 22, status: "stopped", hostId: 20),
            decoy(id: 1603, type: "mimic", address: "192.168.1.245", port: 22, status: "stopped", hostId: 21),
            decoy(id: 1700, type: "mimic", address: "192.168.1.200", port: 80, status: "active", hostId: 22),
        ])

        // The Decoys tab is the only place a deep host can be enabled, so a
        // stopped one must still render its host card and toggle.
        #expect(inventory.decoys.map(\.id) == [1045, 1046, 1700])
        #expect(inventory.virtualHostGroups.map(\.bindAddress) == ["192.168.1.200", "192.168.1.203"])
        #expect(inventory.virtualHostGroups.last?.services.map(\.port) == [22, 445])
        // A stopped mimic is still dropped: its lifecycle lives in Scouts.
        #expect(inventory.mimicGroups.flatMap(\.services).map(\.id) == [1700])
        // Listing it is not the same as counting it as deployed.
        #expect(inventory.summary.fakeHostCount == 1)
        #expect(inventory.summary.serviceDecoyCount == 1)
    }

    @Test("Mimic summaries decode host identity and group per service")
    func mimicServicesDecodeAndGroup() throws {
        let json = """
        [
          {
            "id": 21,
            "name": "printer",
            "bind_address": "192.168.1.205",
            "port": 9100,
            "status": "active",
            "source_device_id": 7,
            "device_category": "printer",
            "connection_count": 4,
            "created_at": "2026-07-24T00:00:00Z",
            "mdns_hostname": "old-printer",
            "host_id": 8,
            "hostname": "printer-232.local",
            "protocol": "raw",
            "service_name": "JetDirect"
          },
          {
            "id": 20,
            "name": "printer",
            "bind_address": "192.168.1.205",
            "port": 80,
            "status": "active",
            "source_device_id": 7,
            "device_category": "printer",
            "connection_count": 1,
            "created_at": "2026-07-24T00:00:00Z",
            "mdns_hostname": "old-printer",
            "host_id": 8,
            "hostname": "printer-232.local",
            "protocol": "http",
            "service_name": "Web"
          }
        ]
        """.data(using: .utf8)!

        let mimics = try JSONDecoder().decode([MimicDecoySummary].self, from: json)
        let groups = MimicHostGroup.grouping(mimics)

        #expect(groups.count == 1)
        #expect(groups[0].hostname == "printer-232.local")
        #expect(groups[0].services.map(\.port) == [80, 9100])
        #expect(groups[0].services.map(\.serviceLabel) == ["Web", "JetDirect"])
        #expect(groups[0].connectionCount == 5)
    }

    @Test("Mimic deployment breakdown separates active and stopped counts")
    func mimicDeploymentBreakdownSeparatesRuntimeState() throws {
        let json = """
        [
          {
            "id": 20,
            "name": "printer",
            "bind_address": "192.168.1.205",
            "port": 80,
            "status": "active",
            "connection_count": 0,
            "created_at": "2026-07-24T00:00:00Z",
            "host_id": 8
          },
          {
            "id": 21,
            "name": "printer",
            "bind_address": "192.168.1.205",
            "port": 9100,
            "status": "active",
            "connection_count": 0,
            "created_at": "2026-07-24T00:00:00Z",
            "host_id": 8
          },
          {
            "id": 30,
            "name": "old-camera",
            "bind_address": "192.168.1.206",
            "port": 554,
            "status": "stopped",
            "connection_count": 0,
            "created_at": "2026-07-23T00:00:00Z",
            "host_id": 9
          }
        ]
        """.data(using: .utf8)!
        let mimics = try JSONDecoder().decode(
            [MimicDecoySummary].self,
            from: json
        )

        let breakdown = MimicDeploymentBreakdown(mimics)

        #expect(breakdown.activeHostCount == 1)
        #expect(breakdown.activeServiceCount == 2)
        #expect(breakdown.stoppedHostCount == 1)
        #expect(breakdown.stoppedServiceCount == 1)
        #expect(
            breakdown.activeLabel
                == "1 active fake host · 2 active service decoys"
        )
        #expect(
            breakdown.stoppedLabel
                == "1 stopped fake host · 1 stopped service decoy"
        )
    }

    @Test("Operational mimic grouping excludes stopped fake hosts")
    func operationalMimicGroupingExcludesStoppedHosts() {
        let active = MimicDecoySummary(
            id: 1,
            name: "files.local",
            bindAddress: "192.168.1.200",
            port: 80,
            status: "active",
            connectionCount: 0,
            createdAt: "2026-07-25T12:00:00Z",
            hostId: 10
        )
        let degraded = MimicDecoySummary(
            id: 2,
            name: "media.local",
            bindAddress: "192.168.1.201",
            port: 443,
            status: "degraded",
            connectionCount: 0,
            createdAt: "2026-07-25T12:00:00Z",
            hostId: 11
        )
        let stopped = MimicDecoySummary(
            id: 3,
            name: "office.local",
            bindAddress: "192.168.1.202",
            port: 22,
            status: "stopped",
            connectionCount: 0,
            createdAt: "2026-07-25T12:00:00Z",
            hostId: 12
        )

        let groups = MimicHostGroup.operationalGrouping([
            stopped, degraded, active,
        ])

        #expect(groups.map(\.hostId) == [10, 11])
    }

    @Test("Mimic hostname presentation canonicalizes mDNS suffixes")
    func mimicHostnamePresentationCanonicalizesLocalSuffix() {
        let mimic = MimicDecoySummary(
            id: 30,
            name: "Camera",
            bindAddress: "192.168.1.206",
            port: 554,
            status: "active",
            connectionCount: 0,
            createdAt: "2026-07-24T00:00:00Z",
            mdnsHostname: "Living-Room.local."
        )

        #expect(mimic.displayHostname == "Living-Room.local")
    }

    @Test("Durable mimic hostname preserves localdomain and a bare name")
    func mimicHostnamePresentationPreservesDurableName() {
        let localdomain = MimicDecoySummary(
            id: 31,
            name: "Server",
            bindAddress: "192.168.1.207",
            port: 22,
            status: "active",
            connectionCount: 0,
            createdAt: "2026-07-24T00:00:00Z",
            mdnsHostname: "ignored-mdns-label",
            hostname: "server.localdomain"
        )
        let bare = MimicDecoySummary(
            id: 32,
            name: "Printer",
            bindAddress: "192.168.1.208",
            port: 9100,
            status: "active",
            connectionCount: 0,
            createdAt: "2026-07-24T00:00:00Z",
            mdnsHostname: "ignored-mdns-label",
            hostname: "printer"
        )

        #expect(localdomain.displayHostname == "server.localdomain")
        #expect(bare.displayHostname == "printer")
    }

    @Test("Hostname update response identifies every changed service")
    func hostnameUpdateResponseDecodes() throws {
        let json = """
        {
          "host_id": 8,
          "hostname": "printer-232.local",
          "bind_address": "192.168.1.205",
          "decoy_ids": [20, 21],
          "services": [
            {
              "id": 20,
              "name": "printer",
              "decoy_type": "mimic",
              "bind_address": "192.168.1.205",
              "port": 80,
              "status": "active",
              "connection_count": 1,
              "credential_trip_count": 0,
              "created_at": "2026-07-24T00:00:00Z",
              "updated_at": "2026-07-24T01:00:00Z",
              "host_id": 8,
              "hostname": "printer-232.local",
              "protocol": "http",
              "service_name": "Web"
            }
          ]
        }
        """.data(using: .utf8)!

        let response = try JSONDecoder().decode(
            DecoyHostnameUpdateResponse.self,
            from: json
        )

        #expect(response.hostId == 8)
        #expect(response.decoyIds == [20, 21])
        #expect(response.services[0].hostname == "printer-232.local")
    }

    @Test("Wildcard decoy address is presented as a host listener")
    func wildcardDecoyPresentation() {
        let decoy = DecoySummary(
            id: 4,
            name: "Dev Server",
            decoyType: "dev_server",
            bindAddress: "0.0.0.0",
            port: 63217,
            status: "active",
            connectionCount: 0,
            credentialTripCount: 0,
            createdAt: "2026-07-23T00:00:00Z",
            updatedAt: "2026-07-23T00:00:00Z"
        )

        #expect(decoy.isWildcardBind)
        #expect(decoy.isActiveDeployment)
        #expect(decoy.isHostListener)
        #expect(!decoy.isVirtualMimic)
        #expect(decoy.endpointLabel == "All sensor interfaces · port 63217")
        #expect(decoy.deploymentScopeLabel == "Host listener")
    }

    @Test("Mimic decoy address is presented as a virtual IP")
    func mimicDecoyPresentation() {
        let decoy = DecoySummary(
            id: 5,
            name: "docs.local",
            decoyType: "mimic",
            bindAddress: "192.168.1.202",
            port: 80,
            status: "active",
            connectionCount: 0,
            credentialTripCount: 0,
            createdAt: "2026-07-23T00:00:00Z",
            updatedAt: "2026-07-23T00:00:00Z"
        )

        #expect(!decoy.isWildcardBind)
        #expect(decoy.isActiveDeployment)
        #expect(decoy.isVirtualMimic)
        #expect(!decoy.isHostListener)
        #expect(decoy.endpointLabel == "192.168.1.202:80")
        #expect(decoy.deploymentScopeLabel == "Virtual IP")
    }

    @Test("Stopped mimic is not an active deployment")
    func stoppedMimicIsInactive() {
        let decoy = DecoySummary(
            id: 7,
            name: "old.local",
            decoyType: "mimic",
            bindAddress: "192.168.1.203",
            port: 80,
            status: "stopped",
            connectionCount: 0,
            credentialTripCount: 0,
            createdAt: "2026-07-23T00:00:00Z",
            updatedAt: "2026-07-23T00:00:00Z"
        )

        #expect(!decoy.isActiveDeployment)
        #expect(decoy.isVirtualMimic)
    }

    @Test("Deep service is grouped as a virtual fake host")
    func deepDecoyPresentation() {
        let decoy = DecoySummary(
            id: 8,
            name: "Studio Build Mac",
            decoyType: "deep",
            bindAddress: "192.168.1.240",
            port: 445,
            status: "active",
            connectionCount: 0,
            credentialTripCount: 0,
            createdAt: "2026-08-31T00:00:00Z",
            updatedAt: "2026-08-31T00:00:00Z",
            hostId: 3,
            hostname: "studio-mini.local"
        )

        #expect(decoy.isDeepDecoy)
        #expect(decoy.isVirtualHostService)
        #expect(!decoy.isVirtualMimic)
        #expect(!decoy.isHostListener)
        #expect(decoy.deploymentScopeLabel == "Virtual IP")
        #expect(OperationalDecoyInventory([decoy]).virtualHostGroups.count == 1)

        let previewDeepServices = PreviewData.decoys.filter(\.isDeepDecoy)
        #expect(previewDeepServices.count == 5)
        #expect(
            OperationalDecoyInventory(PreviewData.decoys)
                .virtualHostGroups
                .contains { group in
                    group.hostname == "studio-mini.local" && group.services.count == 5
                }
        )
    }

    @Test("Concrete classic address is still presented as a host listener")
    func concreteClassicDecoyPresentation() {
        let decoy = DecoySummary(
            id: 6,
            name: "Dev Server",
            decoyType: "dev_server",
            bindAddress: "192.168.1.18",
            port: 63217,
            status: "active",
            connectionCount: 0,
            credentialTripCount: 0,
            createdAt: "2026-07-23T00:00:00Z",
            updatedAt: "2026-07-23T00:00:00Z"
        )

        #expect(decoy.endpointLabel == "192.168.1.18:63217")
        #expect(decoy.deploymentScopeLabel == "Host listener")
    }

    @Test("Decode full resource profile and describe all decoy capacity")
    func resourceProfileResponseDecodes() throws {
        let json = """
        {
            "profile": "full",
            "scan_interval_seconds": 60,
            "max_decoys": 3,
            "llm_classification": "local_llm",
            "scout_interval_minutes": 30,
            "max_mimic_decoys": 10,
            "max_virtual_ips": 10,
            "total_decoy_capacity": 13
        }
        """.data(using: .utf8)!

        let profile = try JSONDecoder().decode(ResourceProfileResponse.self, from: json)

        #expect(profile.profile == "full")
        #expect(profile.maxDecoys == 3)
        #expect(profile.maxMimicDecoys == 10)
        #expect(profile.totalDecoyCapacity == 13)
        #expect(
            profile.userSummary.contains(
                "Up to 10 fake hosts and 3 host listeners"
            )
        )
        #expect(
            profile.userSummary.contains(
                "Actual deployment depends on eligible discovered services"
            )
        )
        #expect(!profile.userSummary.contains("deployed identities"))
        #expect(profile.userSummary.contains("Scouts every 30 min"))
    }

    @Test("Scout result decodes automatic mimic deployment feedback")
    func scoutRunResponseDecodes() throws {
        let json = """
        {
            "profiles_created": 123,
            "mimics_deployed": 4,
            "mimic_deployment_error": null
        }
        """.data(using: .utf8)!

        let response = try JSONDecoder().decode(ScoutRunResponse.self, from: json)

        #expect(response.profilesCreated == 123)
        #expect(response.mimicsDeployed == 4)
        #expect(response.userSummary.contains("deployed 4 mimics"))
    }

    @Test("Scout status separates fake hosts from per-port service decoys")
    func scoutStatusResponseDecodesDeploymentCounts() throws {
        let json = """
        {
            "enabled": true,
            "is_running": false,
            "lifecycle_busy": true,
            "last_scout_at": "2026-07-24T10:38:53.374407Z",
            "last_scout_duration_ms": 1250,
            "total_profiles": 8,
            "interval_minutes": 30,
            "active_mimics": 3,
            "max_mimics": 30,
            "fake_host_count": 3,
            "service_decoy_count": 11
        }
        """.data(using: .utf8)!

        let status = try JSONDecoder().decode(ScoutStatusResponse.self, from: json)

        #expect(status.fakeHostCount == 3)
        #expect(status.serviceDecoyCount == 11)
        #expect(status.lifecycleBusy == true)
        #expect(status.activityLabel == "Updating")
    }

    @Test("Alert history clear response decodes backup result")
    func alertHistoryClearResponseDecodes() throws {
        let json = """
        {
            "alerts_deleted": 12,
            "incidents_deleted": 3,
            "replay_events_deleted": 15,
            "backup_file": "/var/lib/squirrelops/backups/alerts-20260723.json",
            "cleared_at": "2026-07-23T16:00:00Z"
        }
        """.data(using: .utf8)!

        let response = try JSONDecoder().decode(AlertHistoryClearResponse.self, from: json)

        #expect(response.alertsDeleted == 12)
        #expect(response.incidentsDeleted == 3)
        #expect(response.replayEventsDeleted == 15)
        #expect(response.userSummary == "Cleared 12 alerts. A recovery backup was created.")
    }

    // MARK: - LearningStatusResponse decoding

    @Test("LearningStatusResponse decodes from JSON")
    func learningStatusDecodes() throws {
        let json = """
        {"enabled": true, "hours_elapsed": 12.5, "hours_total": 48, "phase": "learning"}
        """.data(using: .utf8)!
        let status = try JSONDecoder().decode(LearningStatusResponse.self, from: json)
        #expect(status.enabled == true)
        #expect(status.hoursElapsed == 12.5)
        #expect(status.hoursTotal == 48)
        #expect(status.phase == "learning")
    }

    // MARK: - ConfigResponse decoding

    @Test("ConfigResponse decodes from JSON")
    func configResponseDecodes() throws {
        let json = """
        {"profile": "standard", "alert_methods": {"push": true, "slack": false}, "llm_endpoint": null, "llm_api_key": null}
        """.data(using: .utf8)!
        let config = try JSONDecoder().decode(ConfigResponse.self, from: json)
        #expect(config.profile == "standard")
        #expect(config.alertMethods["push"] == true)
        #expect(config.alertMethods["slack"] == false)
        #expect(config.llmEndpoint == nil)
        #expect(config.llmApiKey == nil)
    }

    // MARK: - DecoyDetail decoding

    @Test("Decode DecoyDetail with config as AnyCodableValue")
    func decodeDecoyDetail() throws {
        let json = """
        {
            "id": 3,
            "name": "fake-nas",
            "decoy_type": "file_share",
            "bind_address": "192.168.1.200",
            "port": 8080,
            "status": "active",
            "config": {"banner": "FreeNAS", "directory_listing": true},
            "connection_count": 15,
            "credential_trip_count": 2,
            "failure_count": 0,
            "last_failure_at": null,
            "created_at": "2026-02-20T00:00:00Z",
            "updated_at": "2026-02-22T08:00:00Z"
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        let decoy = try decoder.decode(DecoyDetail.self, from: json)

        #expect(decoy.id == 3)
        #expect(decoy.failureCount == 0)
        #expect(decoy.lastFailureAt == nil)

        if case let .object(config) = decoy.config {
            #expect(config["banner"] == .string("FreeNAS"))
            #expect(config["directory_listing"] == .bool(true))
        } else {
            Issue.record("Expected .object for decoy config")
        }
    }
}
