import Foundation
import Testing
@testable import SquirrelOpsHome

@Suite("Alert detail presentation")
struct AlertDetailPresentationTests {
    private static func alert(
        type: String,
        detail: AnyCodableValue,
        sourceIp: String? = nil,
        sourceMac: String? = nil,
        deviceId: Int? = nil,
        decoyId: Int? = nil,
        actionedAt: String? = nil,
        actionNote: String? = nil,
        affectedDevices: [AffectedDevice]? = nil,
        riskDescription: String? = nil,
        remediation: String? = nil
    ) -> AlertDetail {
        AlertDetail(
            id: 1, incidentId: nil, alertType: type, severity: "high", title: "Synthetic alert",
            detail: detail, sourceIp: sourceIp, sourceMac: sourceMac, deviceId: deviceId,
            decoyId: decoyId, readAt: nil, actionedAt: actionedAt, actionNote: actionNote,
            createdAt: "2026-11-02T10:00:00Z", affectedDevices: affectedDevices,
            riskDescription: riskDescription, remediation: remediation
        )
    }

    private static let ipConflict: AnyCodableValue = .object([
        "kind": .string("ip_claimed_by_multiple_macs"),
        "ip_addresses": .array([.string("192.0.2.10")]),
        "mac_addresses": .array([.string("02:00:00:00:00:0A"), .string("02:00:00:00:00:0B")]),
        "known_devices": .array([
            .object([
                "device_id": .int(7),
                "display_name": .string("Printer"),
                "vendor": .string("Example Vendor"),
                "ip_address": .string("192.0.2.10"),
                "mac_address": .string("02:00:00:00:00:0A"),
                "matched_on": .array([.string("ip"), .string("mac")]),
            ]),
        ]),
    ])

    private static let macConflict: AnyCodableValue = .object([
        "kind": .string("mac_observed_at_multiple_ips"),
        "ip_addresses": .array([.string("192.0.2.3"), .string("192.0.2.50"), .string("192.0.2.51")]),
        "mac_addresses": .array([.string("02:00:00:00:00:50")]),
    ])

    private static let openARPAlert = alert(
        type: "security.arp_conflict",
        detail: .object([
            "issue_key": .string("arp:identity-conflict"),
            "conflict_count": .int(2),
            "conflicts": .array([ipConflict, macConflict]),
        ]),
        riskDescription: "One IP is claimed by several MAC addresses.",
        remediation: "Inspect switch and ARP tables."
    )

    // MARK: - ARP identity conflicts

    @Test("ARP conflicts render their own section instead of empty decoy cards")
    func arpConflictRouting() {
        let presentation = AlertDetailPresentation(Self.openARPAlert)
        #expect(presentation.sections == [.arpConflicts, .guidance])
        #expect(presentation.rows(.arpConflicts) == [
            AlertDetailRow(label: "Conflicts", value: "2", mono: true),
        ])
        #expect(presentation.rows(.guidance) == [
            AlertDetailRow(label: "Risk", value: "One IP is claimed by several MAC addresses."),
            AlertDetailRow(label: "Fix", value: "Inspect switch and ARP tables."),
        ])
    }

    @Test("Each conflict says what happened in plain language")
    func arpConflictHeadlines() {
        let conflicts = AlertDetailPresentation(Self.openARPAlert).arpConflicts
        #expect(conflicts.map(\.headline) == [
            "192.0.2.10 answered from 2 MAC addresses",
            "One MAC answered at 3 IP addresses",
        ])
        #expect(conflicts.allSatisfy { !$0.explanation.isEmpty })
    }

    @Test("Each address names the known device behind it, or says there is none")
    func arpConflictAddresses() {
        let conflict = AlertDetailPresentation(Self.openARPAlert).arpConflicts[0]
        #expect(conflict.addresses.map(\.value) == [
            "192.0.2.10", "02:00:00:00:00:0A", "02:00:00:00:00:0B",
        ])
        #expect(conflict.addresses.map(\.kind) == [.ip, .mac, .mac])
        #expect(conflict.addresses.map { $0.devices.map(\.deviceId) } == [[7], [7], []])

        let device = conflict.knownDevices[0]
        #expect(device.name == "Printer")
        #expect(device.vendor == "Example Vendor")
        #expect(device.matchDescription == "Matched by IP and MAC")
    }

    @Test("A known device without a name falls back to its vendor")
    func arpConflictDeviceNameFallback() {
        let device = ARPConflictPresentation.KnownDevice(.object([
            "device_id": .int(9),
            "display_name": .null,
            "vendor": .string("Example Vendor"),
            "ip_address": .string("192.0.2.44"),
            "mac_address": .string("02:00:00:00:00:0B"),
            "matched_on": .array([.string("mac")]),
        ]))
        #expect(device?.name == "Example Vendor")
        #expect(device?.matchDescription == "Matched by MAC")
    }

    @Test("A resolved ARP alert says so and keeps the conflicts it resolved")
    func resolvedARPAlert() {
        let resolved = Self.alert(
            type: "security.arp_conflict",
            detail: .object([
                "issue_key": .string("arp:identity-conflict"),
                "conflict_count": .int(0),
                "conflicts": .array([]),
                "resolved_at": .string("2026-11-02T11:00:00Z"),
                "resolved_conflicts": .array([Self.macConflict]),
            ]),
            actionedAt: "2026-11-02T11:00:00Z",
            actionNote: "Automatically resolved by a clean ARP scan",
            riskDescription: "Risk text.",
            remediation: "Fix text."
        )
        let presentation = AlertDetailPresentation(resolved)
        #expect(presentation.sections == [.status, .arpConflicts, .guidance])
        #expect(presentation.rows(.status).map(\.label) == ["Status", "Resolved", "Note"])
        #expect(presentation.rows(.status).first?.value == "Resolved")
        #expect(presentation.arpConflictsAreHistorical)
        #expect(presentation.arpConflicts.map(\.headline) == ["One MAC answered at 3 IP addresses"])
        #expect(presentation.rows(.arpConflicts) == [
            AlertDetailRow(label: "Open Now", value: "0", mono: true),
            AlertDetailRow(label: "Previously", value: "1", mono: true),
        ])
    }

    // MARK: - Name poisoning

    @Test("A name-poisoning alert names the device and what it answered, never the probe")
    func namePoisoningRouting() {
        let presentation = AlertDetailPresentation(Self.alert(
            type: "security.name_poisoning",
            detail: .object([
                "issue_key": .string("poison:00:00:5e:00:53:66"),
                "protocols": .array([.string("mdns"), .string("nbns")]),
                "answered_addresses": .array([.string("192.0.2.66")]),
                "confirmation_count": .int(2),
                "first_confirmed": .string("2026-12-01T10:00:00Z"),
                "last_confirmed": .string("2026-12-02T10:00:00Z"),
                "hostname": .string("test-host-a"),
                "vendor": .string("Example Vendor"),
                "trusted_scanner": .bool(true),
            ]),
            sourceIp: "192.0.2.66", sourceMac: "00:00:5E:00:53:66", deviceId: 9,
            riskDescription: "Risk text.", remediation: "Fix text."
        ))
        #expect(presentation.sections == [.source, .details, .guidance])
        let rows = presentation.rows(.details)
        #expect(rows.map(\.label) == [
            "Answered Over", "Addresses Given", "Confirmations", "First Confirmed",
            "Last Confirmed", "Note",
        ])
        #expect(rows.first?.value == "mDNS, NetBIOS")
        #expect(rows[1].value == "192.0.2.66")
        #expect(!rows.map(\.label).contains("Issue Key"))
    }

    // MARK: - Bait followed

    @Test("A bait-followed alert shows the device, the bait it used, and how soon")
    func baitFollowedRouting() {
        let presentation = AlertDetailPresentation(Self.alert(
            type: "decoy.bait_followed",
            detail: .object([
                "issue_key": .string("bait:4:00:00:5e:00:53:40"),
                "honey_name": .string("pg-01.local"),
                "planted_location": .string(".env"),
                "credential_id": .int(4),
                "protocol": .string("mdns"),
                "lookup_count": .int(2),
                "first_seen": .string("2026-12-03T10:05:00Z"),
                "last_seen": .string("2026-12-03T11:00:00Z"),
                "fetched_at": .string("2026-12-03T10:01:00Z"),
                "fetch_to_lookup_seconds": .int(240),
                "decoy_name": .string("Dev Server"),
                "hostname": .string("test-host-a"),
            ]),
            sourceIp: "192.0.2.40", sourceMac: "00:00:5E:00:53:40", deviceId: 3, decoyId: 9,
            riskDescription: "Risk text.", remediation: "Fix text."
        ))
        #expect(presentation.sections == [.source, .details, .decoy, .guidance])
        let rows = presentation.rows(.details)
        #expect(rows.map(\.label) == [
            "Looked Up", "Planted In", "Lookup Over", "Lookups", "Bait Fetched",
            "Fetch to Lookup", "First Seen", "Last Seen",
        ])
        #expect(rows[0].value == "pg-01.local")
        #expect(rows[2].value == "mDNS")
        #expect(rows[5].value == "4 min")
        #expect(!rows.map(\.label).contains("Issue Key"))
        #expect(!rows.map(\.label).contains("Credential Id"))
    }

    @Test("Fetch-to-lookup delays read the way a person says them")
    func friendlyDelay() {
        #expect(AlertDetailPresentation.friendlyDelay(-3) == "0 s")
        #expect(AlertDetailPresentation.friendlyDelay(45) == "45 s")
        #expect(AlertDetailPresentation.friendlyDelay(600) == "10 min")
        #expect(AlertDetailPresentation.friendlyDelay(7200) == "2 h")
        #expect(AlertDetailPresentation.friendlyDelay(7500) == "2 h 5 min")
        #expect(AlertDetailPresentation.friendlyDelay(90000) == "1 d 1 h")
    }

    // MARK: - Other alert types

    @Test("New and unverified devices show the device the sensor recorded",
          arguments: ["device.new", "device.verification_needed"])
    func deviceAlertRouting(type: String) {
        let presentation = AlertDetailPresentation(Self.alert(
            type: type,
            detail: .object([
                "ip_address": .string("192.0.2.20"),
                "mac_address": .string("02:00:00:00:00:20"),
                "hostname": .string("tablet"),
                "vendor": .string("Example Vendor"),
                "device_type": .string("tablet"),
                "trust_status": .string("unknown"),
            ]),
            sourceIp: "192.0.2.20", sourceMac: "02:00:00:00:00:20", deviceId: 4
        ))
        #expect(presentation.sections == [.device])
        let labels = presentation.rows(.device).map(\.label)
        #expect(labels == ["Name", "IP Address", "MAC Address", "Vendor", "Type", "Trust", "Device ID"])
    }

    @Test("A MAC change shows the device and both hardware addresses")
    func macChangedRouting() {
        let presentation = AlertDetailPresentation(Self.alert(
            type: "device.mac_changed",
            detail: .object([
                "device_name": .string("tablet"),
                "ip_address": .string("192.0.2.20"),
                "hostname": .string("tablet"),
                "old_mac": .string("02:00:00:00:00:20"),
                "new_mac": .string("02:00:00:00:00:21"),
                "confidence": .double(0.82),
                "change_count": .int(2),
            ]),
            sourceIp: "192.0.2.20", sourceMac: "02:00:00:00:00:21", deviceId: 4
        ))
        #expect(presentation.sections == [.device, .macChange])
        #expect(!presentation.rows(.device).map(\.label).contains("MAC Address"))
        #expect(presentation.rows(.macChange).map(\.label) == [
            "Previous MAC", "New MAC", "Confidence", "Changes",
        ])
        #expect(presentation.rows(.macChange)[2].value == "82%")
    }

    @Test("Text-only alerts show their recorded description",
          arguments: ["device.review_reminder", "behavioral.anomaly"])
    func textDetailRouting(type: String) {
        let presentation = AlertDetailPresentation(Self.alert(
            type: type,
            detail: .string("Device at 192.0.2.20 contacted something new."),
            sourceIp: "192.0.2.20", deviceId: 4
        ))
        #expect(presentation.sections == [.device, .details])
        #expect(presentation.detailsText == "Device at 192.0.2.20 contacted something new.")
    }

    @Test("Port risk keeps its device list and moves risk and fix into guidance")
    func portRiskRouting() {
        let presentation = AlertDetailPresentation(Self.alert(
            type: "security.port_risk",
            detail: .string("tablet (192.0.2.20)"),
            affectedDevices: [AffectedDevice(
                deviceId: 4, ipAddress: "192.0.2.20", macAddress: nil, displayName: "tablet", port: 23
            )],
            riskDescription: "Telnet is unencrypted.",
            remediation: "Disable Telnet."
        ))
        #expect(presentation.sections == [.portRisk, .guidance])
    }

    @Test("Decoy alerts keep their source and intrusion evidence")
    func decoyRouting() {
        let presentation = AlertDetailPresentation(Self.alert(
            type: "decoy.credential_trip",
            detail: .object([
                "connection_count": .int(3),
                "dest_port": .int(22),
                "credential_used": .string("canary-token"),
                "username": .string("admin"),
                "decoy_name": .string("Build box"),
            ]),
            sourceIp: "192.0.2.30", decoyId: 2
        ))
        #expect(presentation.sections == [.source, .intrusion, .credential, .decoy])
        #expect(presentation.rows(.credential).map(\.label) == ["Credential", "Username"])
    }

    @Test("Alert types with no producer yet still show what they carry",
          arguments: ["security.vendor_advisory", "system.sensor_offline", "system.learning_complete"])
    func fallbackRouting(type: String) {
        let presentation = AlertDetailPresentation(Self.alert(
            type: type,
            detail: .object(["advisory_id": .string("EX-1"), "nested": .object([:])]),
            riskDescription: "Example risk."
        ))
        #expect(presentation.sections == [.details, .guidance])
        #expect(presentation.rows(.details) == [AlertDetailRow(label: "Advisory Id", value: "EX-1")])
    }

    @Test("No alert type produces an empty card", arguments: [
        "decoy.trip", "decoy.credential_trip", "decoy.bait_followed", "device.new",
        "device.verification_needed", "device.mac_changed", "device.service_opened",
        "device.review_reminder", "behavioral.anomaly",
        "security.arp_conflict", "security.port_risk", "security.internet_exposure",
        "security.vendor_advisory",
        "system.sensor_offline", "system.learning_complete", "unrecognized.type",
    ])
    func noEmptySections(type: String) {
        for detail: AnyCodableValue in [.object([:]), .string(""), .null] {
            let presentation = AlertDetailPresentation(Self.alert(type: type, detail: detail))
            for section in presentation.sections {
                #expect(presentation.hasContent(section), "\(type) shows an empty \(section) card")
            }
            #expect(!presentation.sections.contains(.source))
            #expect(!presentation.sections.contains(.intrusion))
        }
    }

    // MARK: - Known-device drift

    private static let driftDetail: AnyCodableValue = .object([
        "device_name": .string("Living Room Camera"),
        "ip_address": .string("192.0.2.20"),
        "mac_address": .string("00:00:5E:00:53:20"),
        "vendor": .string("Example Vendor"),
        "device_type": .string("camera"),
        "services": .array([
            .object([
                "port": .int(22), "protocol": .string("tcp"), "service_name": .string("SSH"),
                "drift_class": .string("remote_access"), "severity": .string("high"),
                "reported_at": .string("2026-12-02T10:00:00.000000Z"),
            ]),
            .object([
                "port": .int(8080), "protocol": .string("tcp"),
                "service_name": .string("HTTP (alternate)"),
                "drift_class": .string("web_admin"), "severity": .string("medium"),
            ]),
        ]),
        "baseline_ports": .array([.int(80), .int(443)]),
        "baseline_established_at": .string("2026-11-30T08:00:00.000000Z"),
        "recent_port_events": .array([
            .object([
                "port": .int(22), "protocol": .string("tcp"), "change": .string("opened"),
                "service_name": .string("ssh"), "observed_at": .string("2026-12-02T09:00:00.000000Z"),
            ]),
            .object(["port": .string("bad")]),
        ]),
    ])

    @Test("Drift alerts list the new services before the device and offer Expected")
    func driftRouting() {
        let presentation = AlertDetailPresentation(Self.alert(
            type: "device.service_opened",
            detail: Self.driftDetail,
            deviceId: 5,
            riskDescription: "An approved device started offering a service.",
            remediation: "Check for a firmware update."
        ))

        #expect(presentation.sections == [.serviceDrift, .device, .guidance])
        #expect(presentation.driftServices.map(\.port) == [22, 8080])
        #expect(presentation.driftServices.first?.serviceName == "SSH")
        #expect(presentation.driftServices.last?.reportedAt == nil)
        #expect(presentation.driftPortEvents.count == 1)
        #expect(presentation.driftPortEvents.first?.changeLabel == "Opened")
        #expect(presentation.rows(.serviceDrift).first == AlertDetailRow(
            label: "Baseline", value: "80, 443", mono: true
        ))
        #expect(presentation.canMarkServicesExpected)
    }

    @Test("A drift alert marked Expected shows as resolved and offers no action")
    func driftResolved() {
        guard case .object(var fields) = Self.driftDetail else {
            Issue.record("fixture is not an object")
            return
        }
        fields["resolution"] = .string("expected")
        fields["resolved_at"] = .string("2026-12-02T11:00:00.000000Z")
        let presentation = AlertDetailPresentation(Self.alert(
            type: "device.service_opened",
            detail: .object(fields),
            deviceId: 5,
            actionedAt: "2026-12-02T11:00:00.000000Z",
            actionNote: "Marked as expected"
        ))

        #expect(!presentation.canMarkServicesExpected)
        #expect(presentation.rows(.status).first == AlertDetailRow(label: "Status", value: "Resolved"))
    }

    @Test("A drift alert with no device offers no Expected action")
    func driftWithoutDevice() {
        let presentation = AlertDetailPresentation(Self.alert(
            type: "device.service_opened", detail: Self.driftDetail
        ))
        #expect(!presentation.canMarkServicesExpected)
    }

    // MARK: - Internet exposure

    private static func exposureMapping(
        id: Int,
        port: Int,
        state: String,
        flags: [String] = [],
        canMarkExpected: Bool = true
    ) -> AnyCodableValue {
        .object([
            "mapping_id": .int(id),
            "protocol": .string("tcp"),
            "external_port": .int(port + 2000),
            "internal_ip": .string("192.0.2.20"),
            "internal_port": .int(port),
            "device_id": flags.isEmpty ? .int(3) : .null,
            "device_name": .string(flags.isEmpty ? "Family NAS" : "Unknown device"),
            "trust_status": flags.isEmpty ? .string("approved") : .null,
            "service_name": .string(port == 22 ? "SSH" : "HTTPS"),
            "severity": .string(port == 22 ? "high" : "medium"),
            "flags": .array(flags.map { .string($0) }),
            "description": .string("device text"),
            "first_seen": .string("2026-12-01T08:00:00.000000Z"),
            "last_seen": .string("2026-12-01T09:00:00.000000Z"),
            "accepted_at": state == "accepted" ? .string("2026-12-01T09:30:00.000000Z") : .null,
            "removed_at": .null,
            "state": .string(state),
            "can_mark_expected": .bool(canMarkExpected),
        ])
    }

    @Test("Exposure alerts list each port forward and offer Expected while open")
    func exposureRouting() {
        let presentation = AlertDetailPresentation(Self.alert(
            type: "security.internet_exposure",
            detail: .object([
                "issue_key": .string("exposure:review"),
                "mappings": .array([
                    Self.exposureMapping(id: 1, port: 22, state: "active"),
                    Self.exposureMapping(id: 2, port: 443, state: "accepted", canMarkExpected: false),
                    Self.exposureMapping(
                        id: 3, port: 443, state: "active", flags: ["unknown_device"]
                    ),
                    .object(["mapping_id": .string("bad")]),
                ]),
            ]),
            riskDescription: "Your router forwards this port.",
            remediation: "Turn off UPnP."
        ))

        #expect(presentation.sections == [.portForwards, .guidance])
        #expect(presentation.exposureMappings.map(\.mappingId) == [1, 2, 3])
        #expect(presentation.exposureIsOpen)
        #expect(presentation.rows(.portForwards) == [
            AlertDetailRow(label: "Open Now", value: "2", mono: true),
        ])
    }

    @Test("One malformed forward does not hide the others")
    func exposureMalformedEntry() {
        let presentation = AlertDetailPresentation(Self.alert(
            type: "security.internet_exposure",
            detail: .object([
                "mappings": .array([
                    Self.exposureMapping(id: 1, port: 22, state: "active"),
                    .object(["mapping_id": .int(9), "internal_port": .string("bad")]),
                    Self.exposureMapping(id: 2, port: 443, state: "removed"),
                ]),
            ])
        ))
        let mappings = presentation.exposureMappings
        #expect(mappings.map(\.mappingId) == [1, 2])
        #expect(mappings.first?.forwardLabel == "Internet 2022 \u{2192} 22/tcp")
        #expect(mappings.first?.mappingDescription == "device text")
        #expect(mappings.last?.stateLabel == "Closed")
    }

    @Test("A resolved exposure alert offers no Expected action")
    func exposureResolved() {
        let presentation = AlertDetailPresentation(Self.alert(
            type: "security.internet_exposure",
            detail: .object([
                "resolved_at": .string("2026-12-02T11:00:00.000000Z"),
                "mappings": .array([Self.exposureMapping(id: 1, port: 22, state: "accepted")]),
            ]),
            actionedAt: "2026-12-02T11:00:00.000000Z",
            actionNote: "Marked as expected"
        ))
        #expect(!presentation.exposureIsOpen)
        #expect(presentation.sections.first == .status)
    }

    @Test("Flags read as plain language")
    func exposureFlags() {
        let mapping = PortMapping(
            mappingId: 1, externalPort: 8080, internalIp: "192.0.2.10", internalPort: 8080,
            deviceName: "This sensor or a decoy", serviceName: "HTTP (alternate)",
            flags: ["sensor_or_decoy", "unapproved_device", "unknown_device"],
            firstSeen: "x", lastSeen: "x", canMarkExpected: false
        )
        #expect(mapping.flagLabels == [
            "Reaches the sensor or a decoy", "Device not approved", "Unknown device",
        ])
    }
}
