// app/Sources/SquirrelOpsHome/Networking/Models.swift
import Foundation

// MARK: - Enums

public enum TrustStatus: String, Codable, Sendable {
    case approved
    case rejected
    case unknown
}

public enum AlertSeverity: String, Codable, Sendable, Comparable {
    case critical
    case high
    case medium
    case low

    private var rank: Int {
        switch self {
        case .critical: return 3
        case .high: return 2
        case .medium: return 1
        case .low: return 0
        }
    }

    public static func < (lhs: AlertSeverity, rhs: AlertSeverity) -> Bool {
        lhs.rank < rhs.rank
    }
}

public enum AlertType: String, Codable, Sendable {
    case newDevice = "device.new"
    case verificationNeeded = "device.verification_needed"
    case macChanged = "device.mac_changed"
    case decoyTrip = "decoy.trip"
    case credentialTrip = "decoy.credential_trip"
    case baitFollowed = "decoy.bait_followed"
    case sensorOffline = "system.sensor_offline"
    case learningComplete = "system.learning_complete"
    case tripwireFailed = "system.tripwire_failed"
    case reviewReminder = "device.review_reminder"
    case behavioralAnomaly = "behavioral.anomaly"
    case securityARPConflict = "security.arp_conflict"
    case securityPortRisk = "security.port_risk"
    case securityVendorAdvisory = "security.vendor_advisory"
    case securityRouterImpersonation = "security.router_impersonation"
    case securityRogueDHCP = "security.rogue_dhcp"
    case securityDNSChanged = "security.dns_changed"
    case securityRogueIPv6Router = "security.rogue_ipv6_router"
    case securityNamePoisoning = "security.name_poisoning"

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let rawValue = try container.decode(String.self)
        self = AlertType(rawValue: rawValue) ?? .newDevice
    }
}

public enum DecoyType: String, Codable, Sendable {
    case devServer = "dev_server"
    case homeAssistant = "home_assistant"
    case fileShare = "file_share"
    case deep
}

public enum DecoyStatus: String, Codable, Sendable {
    case active
    case degraded
    case stopped
}

public enum IncidentStatus: String, Codable, Sendable {
    case active
    case closed
}

public enum ResourceProfile: String, Codable, Sendable {
    case lite
    case standard
    case full
}

// MARK: - AnyCodableValue

public enum AnyCodableValue: Sendable, Equatable {
    case string(String)
    case int(Int)
    case double(Double)
    case bool(Bool)
    case null
    case array([AnyCodableValue])
    case object([String: AnyCodableValue])
}

extension AnyCodableValue: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()

        if container.decodeNil() {
            self = .null
            return
        }

        if let boolValue = try? container.decode(Bool.self) {
            self = .bool(boolValue)
            return
        }

        if let intValue = try? container.decode(Int.self) {
            self = .int(intValue)
            return
        }

        if let doubleValue = try? container.decode(Double.self) {
            self = .double(doubleValue)
            return
        }

        if let stringValue = try? container.decode(String.self) {
            self = .string(stringValue)
            return
        }

        if let arrayValue = try? container.decode([AnyCodableValue].self) {
            self = .array(arrayValue)
            return
        }

        if let objectValue = try? container.decode([String: AnyCodableValue].self) {
            self = .object(objectValue)
            return
        }

        throw DecodingError.typeMismatch(
            AnyCodableValue.self,
            DecodingError.Context(
                codingPath: decoder.codingPath,
                debugDescription: "Unable to decode AnyCodableValue"
            )
        )
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let value):
            try container.encode(value)
        case .int(let value):
            try container.encode(value)
        case .double(let value):
            try container.encode(value)
        case .bool(let value):
            try container.encode(value)
        case .null:
            try container.encodeNil()
        case .array(let value):
            try container.encode(value)
        case .object(let value):
            try container.encode(value)
        }
    }
}

// MARK: - Response Structs

public struct DeviceSummary: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let ipAddress: String
    public let macAddress: String?
    public let hostname: String?
    public let vendor: String?
    public let deviceType: String
    public let modelName: String?
    public let area: String?
    public let customName: String?
    public let trustStatus: String
    /// Operator's own-scanner flag. Optional so a sensor older than schema
    /// v13 still decodes; read it through `isTrustedScanner`.
    public let trustedScanner: Bool?
    public let isOnline: Bool
    public let firstSeen: String
    public let lastSeen: String

    public var isTrustedScanner: Bool { trustedScanner ?? false }

    public init(
        id: Int,
        ipAddress: String,
        macAddress: String?,
        hostname: String?,
        vendor: String?,
        deviceType: String,
        modelName: String? = nil,
        area: String? = nil,
        customName: String?,
        trustStatus: String,
        trustedScanner: Bool? = nil,
        isOnline: Bool,
        firstSeen: String,
        lastSeen: String
    ) {
        self.id = id
        self.ipAddress = ipAddress
        self.macAddress = macAddress
        self.hostname = hostname
        self.vendor = vendor
        self.deviceType = deviceType
        self.modelName = modelName
        self.area = area
        self.customName = customName
        self.trustStatus = trustStatus
        self.trustedScanner = trustedScanner
        self.isOnline = isOnline
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
    }

    enum CodingKeys: String, CodingKey {
        case id
        case ipAddress = "ip_address"
        case macAddress = "mac_address"
        case hostname
        case vendor
        case deviceType = "device_type"
        case modelName = "model_name"
        case area
        case customName = "custom_name"
        case trustStatus = "trust_status"
        case trustedScanner = "trusted_scanner"
        case isOnline = "is_online"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
    }
}

public struct PaginatedDevices: Codable, Sendable {
    public let items: [DeviceSummary]
    public let total: Int
    public let limit: Int
    public let offset: Int

    public init(items: [DeviceSummary], total: Int, limit: Int, offset: Int) {
        self.items = items
        self.total = total
        self.limit = limit
        self.offset = offset
    }
}

public struct FingerprintEntry: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let macAddress: String?
    public let mdnsHostname: String?
    public let signalCount: Int
    public let confidence: Double?
    public let firstSeen: String
    public let lastSeen: String

    public init(
        id: Int,
        macAddress: String?,
        mdnsHostname: String?,
        signalCount: Int,
        confidence: Double?,
        firstSeen: String,
        lastSeen: String
    ) {
        self.id = id
        self.macAddress = macAddress
        self.mdnsHostname = mdnsHostname
        self.signalCount = signalCount
        self.confidence = confidence
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
    }

    enum CodingKeys: String, CodingKey {
        case id
        case macAddress = "mac_address"
        case mdnsHostname = "mdns_hostname"
        case signalCount = "signal_count"
        case confidence
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
    }
}

public struct DeviceDetail: Codable, Sendable {
    public let id: Int
    public let ipAddress: String
    public let macAddress: String?
    public let hostname: String?
    public let vendor: String?
    public let deviceType: String
    public let modelName: String?
    public let area: String?
    public let customName: String?
    public let notes: String?
    public let trustStatus: String
    public let trustUpdatedAt: String?
    public let trustedScanner: Bool?
    public let isOnline: Bool
    public let firstSeen: String
    public let lastSeen: String
    public let latestFingerprint: FingerprintEntry?

    public var isTrustedScanner: Bool { trustedScanner ?? false }

    public init(
        id: Int,
        ipAddress: String,
        macAddress: String?,
        hostname: String?,
        vendor: String?,
        deviceType: String,
        modelName: String? = nil,
        area: String? = nil,
        customName: String?,
        notes: String?,
        trustStatus: String,
        trustUpdatedAt: String?,
        trustedScanner: Bool? = nil,
        isOnline: Bool,
        firstSeen: String,
        lastSeen: String,
        latestFingerprint: FingerprintEntry?
    ) {
        self.id = id
        self.ipAddress = ipAddress
        self.macAddress = macAddress
        self.hostname = hostname
        self.vendor = vendor
        self.deviceType = deviceType
        self.modelName = modelName
        self.area = area
        self.customName = customName
        self.notes = notes
        self.trustStatus = trustStatus
        self.trustUpdatedAt = trustUpdatedAt
        self.trustedScanner = trustedScanner
        self.isOnline = isOnline
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
        self.latestFingerprint = latestFingerprint
    }

    enum CodingKeys: String, CodingKey {
        case id
        case ipAddress = "ip_address"
        case macAddress = "mac_address"
        case hostname
        case vendor
        case deviceType = "device_type"
        case modelName = "model_name"
        case area
        case customName = "custom_name"
        case notes
        case trustStatus = "trust_status"
        case trustUpdatedAt = "trust_updated_at"
        case trustedScanner = "trusted_scanner"
        case isOnline = "is_online"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
        case latestFingerprint = "latest_fingerprint"
    }
}

public struct HAStatusResponse: Codable, Sendable {
    public let connected: Bool
    public let deviceCount: Int

    enum CodingKeys: String, CodingKey {
        case connected
        case deviceCount = "device_count"
    }
}

public struct AlertSummary: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let incidentId: Int?
    public let alertType: String
    public let severity: String
    public let title: String
    public let sourceIp: String?
    public let readAt: String?
    public let actionedAt: String?
    public let createdAt: String
    public let alertCount: Int?
    public let connectionCount: Int?
    public let ports: [Int]?
    public let serviceCounts: [String: Int]?
    public let deviceCount: Int?
    public let issueKey: String?

    public var groupedDeviceCount: Int? {
        // Destination keys deduplicate a single device's behavioral alert;
        // only grouped security findings replace the source address with a count.
        // Router Guard alerts carry a count of changed identities, not
        // devices, and name their claimant by address instead.
        guard alertType.hasPrefix("security."), let issueKey,
              !issueKey.hasPrefix("netid:"),
              let deviceCount, deviceCount > 0 else { return nil }
        return deviceCount
    }

    public init(
        id: Int,
        incidentId: Int? = nil,
        alertType: String,
        severity: String,
        title: String,
        sourceIp: String? = nil,
        readAt: String? = nil,
        actionedAt: String? = nil,
        createdAt: String,
        alertCount: Int? = nil,
        connectionCount: Int? = nil,
        ports: [Int]? = nil,
        serviceCounts: [String: Int]? = nil,
        deviceCount: Int? = nil,
        issueKey: String? = nil
    ) {
        self.id = id
        self.incidentId = incidentId
        self.alertType = alertType
        self.severity = severity
        self.title = title
        self.sourceIp = sourceIp
        self.readAt = readAt
        self.actionedAt = actionedAt
        self.createdAt = createdAt
        self.alertCount = alertCount
        self.connectionCount = connectionCount
        self.ports = ports
        self.serviceCounts = serviceCounts
        self.deviceCount = deviceCount
        self.issueKey = issueKey
    }

    enum CodingKeys: String, CodingKey {
        case id
        case incidentId = "incident_id"
        case alertType = "alert_type"
        case severity
        case title
        case sourceIp = "source_ip"
        case readAt = "read_at"
        case actionedAt = "actioned_at"
        case createdAt = "created_at"
        case alertCount = "alert_count"
        case connectionCount = "connection_count"
        case ports
        case serviceCounts = "service_counts"
        case deviceCount = "device_count"
        case issueKey = "issue_key"
    }

    public var decoyActivityTypeLabel: String {
        guard alertType == "decoy.trip" else { return alertType }
        return (ports?.count ?? 0) >= 2 ? "Port scan detected" : "Decoy activity"
    }

    public var decoyActivitySummary: String? {
        guard alertType == "decoy.trip", let connectionCount else { return nil }
        let noun = connectionCount == 1 ? "connection" : "connections"
        var parts = ["\(connectionCount) \(noun)"]
        if let serviceCounts {
            let serviceParts: [(port: Int, label: String)] = serviceCounts.compactMap {
                key, count in
                guard let port = Int(key), count > 0 else { return nil }
                return (port, "\(Self.decoyServiceName(port)) \(count)")
            }
            parts.append(
                contentsOf: serviceParts.sorted { $0.port < $1.port }.map(\.label)
            )
        }
        return parts.joined(separator: " · ")
    }

    public static func relayOutcomeDescription(_ interaction: String?) -> String? {
        guard let interaction else { return nil }
        let parts = interaction.split(separator: ".")
        guard parts.count == 2, parts[0] == "ssh" || parts[0] == "smb" else { return nil }
        switch parts[1] {
        case "guest_connected": return "Guest connected"
        case "capacity_rejected": return "Rejected: guest at capacity"
        case "guest_connect_failed": return "Guest connection failed"
        case "guest_connect_timeout": return "Guest connection timed out"
        default: return nil // Legacy .connection did not prove guest admission.
        }
    }

    public static func decoyServiceName(_ port: Int) -> String {
        switch port {
        case 22: return "SSH"
        case 445: return "SMB"
        case 1234: return "Inference"
        case 8765: return "MCP"
        case 11434: return "Ollama"
        default: return "Port \(port)"
        }
    }
}

public struct PaginatedAlerts: Codable, Sendable {
    public let items: [AlertSummary]
    public let total: Int
    public let limit: Int
    public let offset: Int

    public init(items: [AlertSummary], total: Int, limit: Int, offset: Int) {
        self.items = items
        self.total = total
        self.limit = limit
        self.offset = offset
    }
}

public struct OpenPortEntry: Codable, Sendable, Identifiable, Equatable, Hashable {
    public var id: String { "\(port)-\(protocol_)" }
    public let port: Int
    public let protocol_: String
    public let serviceName: String?
    public let banner: String?
    public let firstSeen: String
    public let lastSeen: String

    public init(
        port: Int,
        protocol_: String,
        serviceName: String? = nil,
        banner: String? = nil,
        firstSeen: String,
        lastSeen: String
    ) {
        self.port = port
        self.protocol_ = protocol_
        self.serviceName = serviceName
        self.banner = banner
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
    }

    enum CodingKeys: String, CodingKey {
        case port
        case protocol_ = "protocol"
        case serviceName = "service_name"
        case banner
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
    }
}

public struct DeviceOpenPortsResponse: Codable, Sendable {
    public let items: [OpenPortEntry]

    public init(items: [OpenPortEntry]) {
        self.items = items
    }
}

/// One recorded change to a device's open ports (known-device drift evidence).
public struct DevicePortEvent: Codable, Sendable, Equatable, Hashable {
    public let port: Int
    public let protocol_: String
    public let change: String
    public let serviceName: String?
    public let banner: String?
    public let observedAt: String

    public init(
        port: Int,
        protocol_: String = "tcp",
        change: String,
        serviceName: String? = nil,
        banner: String? = nil,
        observedAt: String
    ) {
        self.port = port
        self.protocol_ = protocol_
        self.change = change
        self.serviceName = serviceName
        self.banner = banner
        self.observedAt = observedAt
    }

    enum CodingKeys: String, CodingKey {
        case port
        case protocol_ = "protocol"
        case change
        case serviceName = "service_name"
        case banner
        case observedAt = "observed_at"
    }

    /// "Opened", "Closed", or "Banner changed".
    public var changeLabel: String {
        switch change {
        case "opened": return "Opened"
        case "closed": return "Closed"
        case "banner_changed": return "Banner changed"
        default: return change.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }
}

public struct DevicePortEventsResponse: Codable, Sendable {
    public let items: [DevicePortEvent]

    public init(items: [DevicePortEvent]) {
        self.items = items
    }
}

/// The sensor's answer to "Expected": the device's accepted ports.
public struct AcceptDevicePortsResponse: Codable, Sendable, Equatable {
    public let deviceId: Int
    public let baselinePorts: [Int]
    public let acceptedAt: String
    public let resolvedAlertId: Int?

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case baselinePorts = "baseline_ports"
        case acceptedAt = "accepted_at"
        case resolvedAlertId = "resolved_alert_id"
    }
}

/// A port the router reports forwarding from the internet (internet exposure audit).
///
/// `mappingDescription` is text the device chose when it asked the router for
/// the mapping. It is shown as is, as plain text, and never trusted.
public struct PortMapping: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let mappingId: Int
    /// The router's WAN connection service that lists the forward. Two
    /// forwards that differ only here are the same forward on two internet
    /// connections. `nil` from an older sensor or for a row no read has
    /// listed since the upgrade.
    public let wanService: String?
    public let protocol_: String
    public let externalPort: Int
    public let internalIp: String
    public let internalPort: Int
    public let deviceId: Int?
    public let deviceName: String
    public let trustStatus: String?
    public let serviceName: String
    public let severity: String
    public let flags: [String]
    public let mappingDescription: String?
    public let firstSeen: String
    public let lastSeen: String
    public let acceptedAt: String?
    public let state: String
    public let canMarkExpected: Bool

    public var id: Int { mappingId }

    public init(
        mappingId: Int,
        wanService: String? = nil,
        protocol_: String = "tcp",
        externalPort: Int,
        internalIp: String,
        internalPort: Int,
        deviceId: Int? = nil,
        deviceName: String,
        trustStatus: String? = nil,
        serviceName: String,
        severity: String = "medium",
        flags: [String] = [],
        mappingDescription: String? = nil,
        firstSeen: String,
        lastSeen: String,
        acceptedAt: String? = nil,
        state: String = "active",
        canMarkExpected: Bool = true
    ) {
        self.mappingId = mappingId
        self.wanService = wanService
        self.protocol_ = protocol_
        self.externalPort = externalPort
        self.internalIp = internalIp
        self.internalPort = internalPort
        self.deviceId = deviceId
        self.deviceName = deviceName
        self.trustStatus = trustStatus
        self.serviceName = serviceName
        self.severity = severity
        self.flags = flags
        self.mappingDescription = mappingDescription
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen
        self.acceptedAt = acceptedAt
        self.state = state
        self.canMarkExpected = canMarkExpected
    }

    enum CodingKeys: String, CodingKey {
        case mappingId = "mapping_id"
        case wanService = "wan_service"
        case protocol_ = "protocol"
        case externalPort = "external_port"
        case internalIp = "internal_ip"
        case internalPort = "internal_port"
        case deviceId = "device_id"
        case deviceName = "device_name"
        case trustStatus = "trust_status"
        case serviceName = "service_name"
        case severity
        case flags
        case mappingDescription = "description"
        case firstSeen = "first_seen"
        case lastSeen = "last_seen"
        case acceptedAt = "accepted_at"
        case state
        case canMarkExpected = "can_mark_expected"
    }

    /// "Internet 2222 → 22/tcp", the forward as the router reports it.
    public var forwardLabel: String {
        "Internet \(externalPort) \u{2192} \(internalPort)/\(protocol_)"
    }

    /// "Open", "Expected", or "Closed".
    public var stateLabel: String {
        switch state {
        case "active": return "Open"
        case "accepted": return "Expected"
        case "removed": return "Closed"
        default: return state.capitalized
        }
    }

    /// Why this forward is graded High beyond its service, for display.
    public var flagLabels: [String] {
        flags.map { flag in
            switch flag {
            case "sensor_or_decoy": return "Reaches the sensor or a decoy"
            case "unknown_device": return "Unknown device"
            case "unapproved_device": return "Device not approved"
            default: return flag.replacingOccurrences(of: "_", with: " ").capitalized
            }
        }
    }
}

/// "Connection 1", "Connection 2": the names the app gives the router's
/// internet connections. The router's service identities mean nothing to a
/// person, so they are numbered in a stable order instead.
///
/// The numbering is made once, from the open forwards the exposure status
/// reports (the dashboard card's list), and every view that names a
/// connection uses it, so one connection has one name everywhere. A view
/// showing a connection that has no open forward, such as an alert's closed
/// forward, numbers it after the others (``including(_:)``). Names are shown
/// only when there is more than one connection to tell apart.
public struct ConnectionNames: Sendable, Equatable {
    /// Service identities in numbering order.
    private let services: [String]

    public init(openMappings: [PortMapping]) {
        services = Set(openMappings.compactMap(\.wanService)).sorted()
    }

    private init(services: [String]) {
        self.services = services
    }

    /// The same numbering, with any connection of ``mappings`` it lacks
    /// numbered after the rest.
    public func including(_ mappings: [PortMapping]) -> ConnectionNames {
        let known = Set(services)
        let extra = Set(mappings.compactMap(\.wanService)).subtracting(known).sorted()
        return ConnectionNames(services: services + extra)
    }

    /// The name of the connection ``mapping`` is on, or nil when there is
    /// only one connection or the router did not say which.
    public func name(for mapping: PortMapping) -> String? {
        guard services.count > 1,
              let service = mapping.wanService,
              let index = services.firstIndex(of: service) else { return nil }
        return "Connection \(index + 1)"
    }
}

/// What the router reports forwarding now, and its router-wide findings.
public struct InternetExposureStatus: Codable, Sendable, Equatable {
    public let establishedAt: String?
    public let lastRunAt: String?
    public let lastStatus: String?
    public let lastReadComplete: Bool?
    public let upnpEnabled: Bool?
    public let natpmpEnabled: Bool?
    public let mappings: [PortMapping]

    public init(
        establishedAt: String? = nil,
        lastRunAt: String? = nil,
        lastStatus: String? = nil,
        lastReadComplete: Bool? = nil,
        upnpEnabled: Bool? = nil,
        natpmpEnabled: Bool? = nil,
        mappings: [PortMapping] = []
    ) {
        self.establishedAt = establishedAt
        self.lastRunAt = lastRunAt
        self.lastStatus = lastStatus
        self.lastReadComplete = lastReadComplete
        self.upnpEnabled = upnpEnabled
        self.natpmpEnabled = natpmpEnabled
        self.mappings = mappings
    }

    enum CodingKeys: String, CodingKey {
        case establishedAt = "established_at"
        case lastRunAt = "last_run_at"
        case lastStatus = "last_status"
        case lastReadComplete = "last_read_complete"
        case upnpEnabled = "upnp_enabled"
        case natpmpEnabled = "natpmp_enabled"
        case mappings
    }

    /// The forwards the router reports open now: the dashboard card's list.
    public var openMappings: [PortMapping] {
        mappings.filter { $0.state == "active" }
    }

    /// The app's names for the router's internet connections, numbered from
    /// ``openMappings``.
    public var connectionNames: ConnectionNames {
        ConnectionNames(openMappings: openMappings)
    }

    /// One line on where the audit stands, or nil when it read the router.
    public var auditNote: String? {
        switch lastStatus {
        case nil:
            return "Not checked yet. The first check runs shortly after the sensor's first scan."
        case "no_gateway":
            return "The sensor has not verified your router's address, so it has not asked the router."
        case "gateway_unverified":
            return "Skipped: Router Guard has not confirmed this router, or reports that it changed. The sensor does not ask a router it cannot vouch for. Check Router Guard in Settings and any Router Guard alert."
        case "timeout":
            return "The router did not finish answering. The next cycle tries again."
        case "no_upnp":
            return "Your router does not offer UPnP port mapping, so devices cannot open ports through it."
        case "discovery_silent":
            return "No device on your network answered the sensor's UPnP search, so it could not check your router. A VPN or a network privacy setting on the sensor's computer can cause this. The last known forwards are kept."
        case "description_unreadable":
            return "Your router answered the sensor's UPnP search, but the sensor could not read its UPnP description, so it could not check the router. The last known forwards and findings are kept, and the next cycle tries again."
        case "error":
            return "The last check failed before it reached the router. The next cycle tries again."
        default:
            return nil
        }
    }
}

/// The sensor's answer to marking a port forward Expected.
public struct MarkMappingExpectedResponse: Codable, Sendable, Equatable {
    public let mappingId: Int
    public let acceptedAt: String
    public let resolvedAlertIds: [Int]
    public let updatedAlertIds: [Int]

    enum CodingKeys: String, CodingKey {
        case mappingId = "mapping_id"
        case acceptedAt = "accepted_at"
        case resolvedAlertIds = "resolved_alert_ids"
        case updatedAlertIds = "updated_alert_ids"
    }
}

public struct NetworkPortDevice: Codable, Sendable, Identifiable, Equatable, Hashable {
    public var id: Int { deviceId }
    public let deviceId: Int
    public let ipAddress: String
    public let hostname: String?
    public let customName: String?
    public let deviceType: String
    public let banner: String?

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case ipAddress = "ip_address"
        case hostname
        case customName = "custom_name"
        case deviceType = "device_type"
        case banner
    }
}

public struct NetworkPortEntry: Codable, Sendable, Identifiable, Equatable, Hashable {
    public var id: Int { port }
    public let port: Int
    public let protocol_: String
    public let serviceName: String?
    public let deviceCount: Int
    public let devices: [NetworkPortDevice]

    enum CodingKeys: String, CodingKey {
        case port
        case protocol_ = "protocol"
        case serviceName = "service_name"
        case deviceCount = "device_count"
        case devices
    }
}

public struct NetworkPortsResponse: Codable, Sendable {
    public let items: [NetworkPortEntry]
    public let totalPorts: Int
    public let totalDevices: Int

    enum CodingKeys: String, CodingKey {
        case items
        case totalPorts = "total_ports"
        case totalDevices = "total_devices"
    }
}

public struct ProbeRequest: Encodable, Sendable {
    public let ipAddress: String
    public let ports: [Int]

    public init(ipAddress: String, ports: [Int]) {
        self.ipAddress = ipAddress
        self.ports = ports
    }

    enum CodingKeys: String, CodingKey {
        case ipAddress = "ip_address"
        case ports
    }
}

public struct ProbeResult: Codable, Sendable, Identifiable, Equatable, Hashable {
    public var id: Int { port }
    public let ip: String
    public let port: Int
    public let serviceName: String?
    public let banner: String?

    enum CodingKeys: String, CodingKey {
        case ip
        case port
        case serviceName = "service_name"
        case banner
    }
}

public struct PaginatedFingerprints: Codable, Sendable {
    public let items: [FingerprintEntry]

    public init(items: [FingerprintEntry]) {
        self.items = items
    }
}

public protocol PaginatedResponse {
    associatedtype Item
    var pageItems: [Item] { get }
    var pageTotal: Int { get }
}

extension PaginatedDevices: PaginatedResponse {
    public var pageItems: [DeviceSummary] { items }
    public var pageTotal: Int { total }
}

extension PaginatedAlerts: PaginatedResponse {
    public var pageItems: [AlertSummary] { items }
    public var pageTotal: Int { total }
}

public struct AffectedDevice: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let deviceId: Int
    public let ipAddress: String
    public let macAddress: String?
    public let displayName: String
    public let port: Int

    public var id: Int { deviceId }

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case ipAddress = "ip_address"
        case macAddress = "mac_address"
        case displayName = "display_name"
        case port
    }
}

public struct AlertDetail: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let incidentId: Int?
    public let alertType: String
    public let severity: String
    public let title: String
    public let detail: AnyCodableValue
    public let sourceIp: String?
    public let sourceMac: String?
    public let deviceId: Int?
    public let decoyId: Int?
    public let readAt: String?
    public let actionedAt: String?
    public let actionNote: String?
    public let createdAt: String
    public let issueKey: String?
    public let affectedDevices: [AffectedDevice]?
    public let deviceCount: Int?
    public let riskDescription: String?
    public let remediation: String?
    /// Each delivery method's latest state for this alert (GET /alerts/{id} only).
    public let deliveries: [AlertDeliveryEntry]?

    public init(
        id: Int,
        incidentId: Int?,
        alertType: String,
        severity: String,
        title: String,
        detail: AnyCodableValue,
        sourceIp: String?,
        sourceMac: String?,
        deviceId: Int?,
        decoyId: Int?,
        readAt: String?,
        actionedAt: String?,
        actionNote: String?,
        createdAt: String,
        issueKey: String? = nil,
        affectedDevices: [AffectedDevice]? = nil,
        deviceCount: Int? = nil,
        riskDescription: String? = nil,
        remediation: String? = nil,
        deliveries: [AlertDeliveryEntry]? = nil
    ) {
        self.id = id
        self.incidentId = incidentId
        self.alertType = alertType
        self.severity = severity
        self.title = title
        self.detail = detail
        self.sourceIp = sourceIp
        self.sourceMac = sourceMac
        self.deviceId = deviceId
        self.decoyId = decoyId
        self.readAt = readAt
        self.actionedAt = actionedAt
        self.actionNote = actionNote
        self.createdAt = createdAt
        self.issueKey = issueKey
        self.affectedDevices = affectedDevices
        self.deviceCount = deviceCount
        self.riskDescription = riskDescription
        self.remediation = remediation
        self.deliveries = deliveries
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }

    enum CodingKeys: String, CodingKey {
        case id
        case incidentId = "incident_id"
        case alertType = "alert_type"
        case severity
        case title
        case detail
        case sourceIp = "source_ip"
        case sourceMac = "source_mac"
        case deviceId = "device_id"
        case decoyId = "decoy_id"
        case readAt = "read_at"
        case actionedAt = "actioned_at"
        case actionNote = "action_note"
        case createdAt = "created_at"
        case issueKey = "issue_key"
        case affectedDevices = "affected_devices"
        case deviceCount = "device_count"
        case riskDescription = "risk_description"
        case remediation
        case deliveries
    }
}

/// One delivery method's latest state for an alert. ``lastError`` is an
/// exception class name; the sensor never sends message text or a URL.
public struct AlertDeliveryEntry: Codable, Sendable, Equatable, Hashable {
    public let method: String
    public let label: String
    public let state: String
    public let attempts: Int
    public let lastError: String?
    public let enqueuedAt: String
    public let deliveredAt: String?
    public let finishedAt: String?

    public init(
        method: String,
        label: String,
        state: String,
        attempts: Int,
        lastError: String? = nil,
        enqueuedAt: String,
        deliveredAt: String? = nil,
        finishedAt: String? = nil
    ) {
        self.method = method
        self.label = label
        self.state = state
        self.attempts = attempts
        self.lastError = lastError
        self.enqueuedAt = enqueuedAt
        self.deliveredAt = deliveredAt
        self.finishedAt = finishedAt
    }

    enum CodingKeys: String, CodingKey {
        case method, label, state, attempts
        case lastError = "last_error"
        case enqueuedAt = "enqueued_at"
        case deliveredAt = "delivered_at"
        case finishedAt = "finished_at"
    }
}

public struct IncidentDetail: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let sourceIp: String
    public let sourceMac: String?
    public let status: String
    public let severity: String
    public let alertCount: Int
    public let firstAlertAt: String
    public let lastAlertAt: String
    public let closedAt: String?
    public let summary: String?
    public let alerts: [AlertDetail]

    public init(
        id: Int,
        sourceIp: String,
        sourceMac: String?,
        status: String,
        severity: String,
        alertCount: Int,
        firstAlertAt: String,
        lastAlertAt: String,
        closedAt: String?,
        summary: String?,
        alerts: [AlertDetail]
    ) {
        self.id = id
        self.sourceIp = sourceIp
        self.sourceMac = sourceMac
        self.status = status
        self.severity = severity
        self.alertCount = alertCount
        self.firstAlertAt = firstAlertAt
        self.lastAlertAt = lastAlertAt
        self.closedAt = closedAt
        self.summary = summary
        self.alerts = alerts
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }

    enum CodingKeys: String, CodingKey {
        case id
        case sourceIp = "source_ip"
        case sourceMac = "source_mac"
        case status
        case severity
        case alertCount = "alert_count"
        case firstAlertAt = "first_alert_at"
        case lastAlertAt = "last_alert_at"
        case closedAt = "closed_at"
        case summary
        case alerts
    }
}

public struct ExportResponse: Codable, Sendable {
    public let alerts: [AlertDetail]
    public let incidents: [IncidentDetail]
    public let exportedAt: String

    enum CodingKeys: String, CodingKey {
        case alerts
        case incidents
        case exportedAt = "exported_at"
    }
}

public struct AlertHistoryClearResponse: Codable, Sendable, Equatable {
    public let alertsDeleted: Int
    public let incidentsDeleted: Int
    public let replayEventsDeleted: Int
    public let backupFile: String
    public let clearedAt: String

    public init(
        alertsDeleted: Int,
        incidentsDeleted: Int,
        replayEventsDeleted: Int,
        backupFile: String,
        clearedAt: String
    ) {
        self.alertsDeleted = alertsDeleted
        self.incidentsDeleted = incidentsDeleted
        self.replayEventsDeleted = replayEventsDeleted
        self.backupFile = backupFile
        self.clearedAt = clearedAt
    }

    public var userSummary: String {
        let noun = alertsDeleted == 1 ? "alert" : "alerts"
        return "Cleared \(alertsDeleted) \(noun). A recovery backup was created."
    }

    enum CodingKeys: String, CodingKey {
        case alertsDeleted = "alerts_deleted"
        case incidentsDeleted = "incidents_deleted"
        case replayEventsDeleted = "replay_events_deleted"
        case backupFile = "backup_file"
        case clearedAt = "cleared_at"
    }
}

public struct DecoySummary: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let name: String
    public let decoyType: String
    public let bindAddress: String
    public let port: Int
    public let status: String
    public let connectionCount: Int
    public let credentialTripCount: Int
    public let createdAt: String
    public let updatedAt: String
    public let hostId: Int?
    public let hostname: String?
    public let serviceProtocol: String?
    public let serviceName: String?

    public init(
        id: Int,
        name: String,
        decoyType: String,
        bindAddress: String,
        port: Int,
        status: String,
        connectionCount: Int,
        credentialTripCount: Int,
        createdAt: String,
        updatedAt: String,
        hostId: Int? = nil,
        hostname: String? = nil,
        serviceProtocol: String? = nil,
        serviceName: String? = nil
    ) {
        self.id = id
        self.name = name
        self.decoyType = decoyType
        self.bindAddress = bindAddress
        self.port = port
        self.status = status
        self.connectionCount = connectionCount
        self.credentialTripCount = credentialTripCount
        self.createdAt = createdAt
        self.updatedAt = updatedAt
        self.hostId = hostId
        self.hostname = hostname
        self.serviceProtocol = serviceProtocol
        self.serviceName = serviceName
    }

    public var isWildcardBind: Bool {
        ["", "0.0.0.0", "::", "[::]", "*"].contains(bindAddress)
    }

    public var isActiveDeployment: Bool {
        status == "active"
    }

    public var isOperationalDeployment: Bool {
        status == "active" || status == "degraded"
    }

    /// Whether the Decoys tab lists this record.
    ///
    /// Operational records are listed because they are deployed. A deep host
    /// is listed in every state because the Decoys tab holds its only
    /// lifecycle control: hiding it while stopped left no way to enable it.
    /// A stopped mimic stays out; its lifecycle lives in Scouts.
    public var isListedInDecoyInventory: Bool {
        isOperationalDeployment || isDeepDecoy
    }

    public var isVirtualMimic: Bool {
        decoyType == "mimic"
    }

    public var isDeepDecoy: Bool {
        decoyType == "deep"
    }

    public var isVirtualHostService: Bool {
        isVirtualMimic || isDeepDecoy
    }

    public var isHostListener: Bool {
        !isVirtualHostService
    }

    public var endpointLabel: String {
        if isWildcardBind {
            return "All sensor interfaces · port \(port)"
        }
        return "\(bindAddress):\(port)"
    }

    public var deploymentScopeLabel: String {
        if isVirtualHostService {
            return "Virtual IP"
        }
        return "Host listener"
    }

    /// Spoken name for the lifecycle switch; its checked state conveys enabled/disabled.
    public var enableControlLabel: String {
        if isVirtualHostService {
            let host = hostname?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            return "Enable fake host \(host.isEmpty ? name : host) at \(bindAddress)"
        }
        return "Enable listener \(name) at \(endpointLabel)"
    }

    public var serviceLabel: String {
        if let serviceName, !serviceName.isEmpty {
            return serviceName
        }
        return name
    }

    public func replacingConnectionCounts(
        connectionCount: Int,
        credentialTripCount: Int,
        updatedAt: String? = nil
    ) -> DecoySummary {
        DecoySummary(
            id: id,
            name: name,
            decoyType: decoyType,
            bindAddress: bindAddress,
            port: port,
            status: status,
            connectionCount: connectionCount,
            credentialTripCount: credentialTripCount,
            createdAt: createdAt,
            updatedAt: updatedAt ?? self.updatedAt,
            hostId: hostId,
            hostname: hostname,
            serviceProtocol: serviceProtocol,
            serviceName: serviceName
        )
    }

    public func replacingHostname(
        _ hostname: String,
        updatedAt: String? = nil
    ) -> DecoySummary {
        DecoySummary(
            id: id,
            name: name,
            decoyType: decoyType,
            bindAddress: bindAddress,
            port: port,
            status: status,
            connectionCount: connectionCount,
            credentialTripCount: credentialTripCount,
            createdAt: createdAt,
            updatedAt: updatedAt ?? self.updatedAt,
            hostId: hostId,
            hostname: hostname,
            serviceProtocol: serviceProtocol,
            serviceName: serviceName
        )
    }

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case decoyType = "decoy_type"
        case bindAddress = "bind_address"
        case port
        case status
        case connectionCount = "connection_count"
        case credentialTripCount = "credential_trip_count"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
        case hostId = "host_id"
        case hostname
        case serviceProtocol = "protocol"
        case serviceName = "service_name"
    }
}

public struct DecoyDeploymentSummary: Sendable, Equatable {
    public let fakeHostCount: Int
    public let serviceDecoyCount: Int
    public let hostListenerCount: Int

    public var deploymentCount: Int {
        fakeHostCount + hostListenerCount
    }

    public var breakdownLabel: String {
        "\(fakeHostCount) \(Self.pluralized(fakeHostCount, singular: "fake host")) · "
            + "\(serviceDecoyCount) \(Self.pluralized(serviceDecoyCount, singular: "service decoy")) · "
            + "\(hostListenerCount) \(Self.pluralized(hostListenerCount, singular: "host listener"))"
    }

    public static func active(in decoys: [DecoySummary]) -> DecoyDeploymentSummary {
        let active = decoys.filter(\.isActiveDeployment)
        let virtualHostServices = active.filter(\.isVirtualHostService)
        return DecoyDeploymentSummary(
            fakeHostCount: DecoyHostGroup.grouping(virtualHostServices).count,
            serviceDecoyCount: virtualHostServices.count,
            hostListenerCount: active.filter(\.isHostListener).count
        )
    }

    public static func operational(in decoys: [DecoySummary]) -> DecoyDeploymentSummary {
        let operational = decoys.filter(\.isOperationalDeployment)
        let virtualHostServices = operational.filter(\.isVirtualHostService)
        return DecoyDeploymentSummary(
            fakeHostCount: DecoyHostGroup.grouping(virtualHostServices).count,
            serviceDecoyCount: virtualHostServices.count,
            hostListenerCount: operational.filter(\.isHostListener).count
        )
    }

    private static func pluralized(_ count: Int, singular: String) -> String {
        count == 1 ? singular : "\(singular)s"
    }
}

public struct DecoyHostGroup: Sendable, Identifiable, Equatable, Hashable {
    public let id: String
    public let hostId: Int?
    public let bindAddress: String
    public let hostname: String?
    public let services: [DecoySummary]

    public var connectionCount: Int {
        services.reduce(into: 0) { $0 += $1.connectionCount }
    }

    public var credentialTripCount: Int {
        services.reduce(into: 0) { $0 += $1.credentialTripCount }
    }

    public static func grouping(_ decoys: [DecoySummary]) -> [DecoyHostGroup] {
        let buckets = Dictionary(grouping: decoys, by: groupingKey)
        return buckets.map { addressKey, unsortedServices in
            let services = unsortedServices.sorted(by: serviceSort)
            let first = services[0]
            return DecoyHostGroup(
                id: first.hostId.map { "host:\($0)" } ?? addressKey,
                hostId: first.hostId,
                bindAddress: first.bindAddress,
                hostname: services.compactMap(\.hostname).first(where: { !$0.isEmpty }),
                services: services
            )
        }
        .sorted {
            let addressOrder = $0.bindAddress.localizedStandardCompare($1.bindAddress)
            return addressOrder == .orderedSame
                ? $0.id < $1.id
                : addressOrder == .orderedAscending
        }
    }

    private static func groupingKey(_ decoy: DecoySummary) -> String {
        return "address:\(decoy.bindAddress.lowercased())"
    }

    private static func serviceSort(_ lhs: DecoySummary, _ rhs: DecoySummary) -> Bool {
        lhs.port == rhs.port ? lhs.id < rhs.id : lhs.port < rhs.port
    }
}

public struct OperationalDecoyInventory: Sendable, Equatable {
    /// Records the Decoys tab renders. This is wider than the deployed set:
    /// `summary` still counts only operational records.
    public let decoys: [DecoySummary]

    public init(_ decoys: [DecoySummary]) {
        self.decoys = decoys.filter(\.isListedInDecoyInventory)
    }

    public var virtualHostGroups: [DecoyHostGroup] {
        DecoyHostGroup.grouping(decoys.filter(\.isVirtualHostService))
    }

    public var mimicGroups: [DecoyHostGroup] {
        DecoyHostGroup.grouping(decoys.filter(\.isVirtualMimic))
    }

    public var hostListeners: [DecoySummary] {
        decoys.filter(\.isHostListener)
    }

    public var summary: DecoyDeploymentSummary {
        DecoyDeploymentSummary.operational(in: decoys)
    }
}

public struct DecoyHostnameUpdateResponse: Codable, Sendable, Equatable {
    public let hostId: Int
    public let hostname: String
    public let bindAddress: String
    public let decoyIds: [Int]
    public let services: [DecoySummary]

    enum CodingKeys: String, CodingKey {
        case hostId = "host_id"
        case hostname
        case bindAddress = "bind_address"
        case decoyIds = "decoy_ids"
        case services
    }
}

public struct DecoyListResponse: Codable, Sendable {
    public let items: [DecoySummary]

    public init(items: [DecoySummary]) {
        self.items = items
    }
}

public struct DecoyDetail: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let name: String
    public let decoyType: String
    public let bindAddress: String
    public let port: Int
    public let status: String
    public let config: AnyCodableValue
    public let connectionCount: Int
    public let credentialTripCount: Int
    public let failureCount: Int
    public let lastFailureAt: String?
    public let createdAt: String
    public let updatedAt: String

    public init(
        id: Int,
        name: String,
        decoyType: String,
        bindAddress: String,
        port: Int,
        status: String,
        config: AnyCodableValue,
        connectionCount: Int,
        credentialTripCount: Int,
        failureCount: Int,
        lastFailureAt: String?,
        createdAt: String,
        updatedAt: String
    ) {
        self.id = id
        self.name = name
        self.decoyType = decoyType
        self.bindAddress = bindAddress
        self.port = port
        self.status = status
        self.config = config
        self.connectionCount = connectionCount
        self.credentialTripCount = credentialTripCount
        self.failureCount = failureCount
        self.lastFailureAt = lastFailureAt
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case decoyType = "decoy_type"
        case bindAddress = "bind_address"
        case port
        case status
        case config
        case connectionCount = "connection_count"
        case credentialTripCount = "credential_trip_count"
        case failureCount = "failure_count"
        case lastFailureAt = "last_failure_at"
        case createdAt = "created_at"
        case updatedAt = "updated_at"
    }
}

public struct DecoyConnectionEntry: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let decoyId: Int
    public let sourceIp: String
    public let sourceMac: String?
    public let port: Int
    public let `protocol`: String?
    public let requestPath: String?
    public let credentialUsed: String?
    public let timestamp: String

    public init(
        id: Int,
        decoyId: Int,
        sourceIp: String,
        sourceMac: String?,
        port: Int,
        protocol: String?,
        requestPath: String?,
        credentialUsed: String?,
        timestamp: String
    ) {
        self.id = id
        self.decoyId = decoyId
        self.sourceIp = sourceIp
        self.sourceMac = sourceMac
        self.port = port
        self.protocol = `protocol`
        self.requestPath = requestPath
        self.credentialUsed = credentialUsed
        self.timestamp = timestamp
    }

    enum CodingKeys: String, CodingKey {
        case id
        case decoyId = "decoy_id"
        case sourceIp = "source_ip"
        case sourceMac = "source_mac"
        case port
        case `protocol`
        case requestPath = "request_path"
        case credentialUsed = "credential_used"
        case timestamp
    }
}

public struct PaginatedDecoyConnections: Codable, Sendable {
    public let items: [DecoyConnectionEntry]
    public let total: Int
    public let limit: Int
    public let offset: Int

    public init(items: [DecoyConnectionEntry], total: Int, limit: Int, offset: Int) {
        self.items = items
        self.total = total
        self.limit = limit
        self.offset = offset
    }
}

public struct DecoyCredentialEntry: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let credentialType: String
    public let plantedLocation: String
    public let tripped: Bool
    public let firstTrippedAt: String?
    public let createdAt: String

    public init(
        id: Int,
        credentialType: String,
        plantedLocation: String,
        tripped: Bool,
        firstTrippedAt: String?,
        createdAt: String
    ) {
        self.id = id
        self.credentialType = credentialType
        self.plantedLocation = plantedLocation
        self.tripped = tripped
        self.firstTrippedAt = firstTrippedAt
        self.createdAt = createdAt
    }

    enum CodingKeys: String, CodingKey {
        case id
        case credentialType = "credential_type"
        case plantedLocation = "planted_location"
        case tripped
        case firstTrippedAt = "first_tripped_at"
        case createdAt = "created_at"
    }
}

public struct HealthResponse: Codable, Sendable {
    // version and sensor_id are no longer returned by the unauthenticated
    // /system/health probe (they are not disclosed before authentication), so
    // they are optional here. Sensor identity comes from the pairing challenge.
    public let version: String?
    public let sensorId: String?
    public let uptimeSeconds: Double

    public init(version: String? = nil, sensorId: String? = nil, uptimeSeconds: Double) {
        self.version = version
        self.sensorId = sensorId
        self.uptimeSeconds = uptimeSeconds
    }

    enum CodingKeys: String, CodingKey {
        case version
        case sensorId = "sensor_id"
        case uptimeSeconds = "uptime_seconds"
    }
}

public struct DeepDecoyStatus: Codable, Sendable, Equatable {
    public let status: String
    public let reason: String?

    public var operationalNote: String? {
        guard !["active", "stopped", "disabled"].contains(status) else { return nil }
        let detail = reason?.trimmingCharacters(in: .whitespacesAndNewlines)
        let summary: String
        switch status {
        case "starting": summary = "Preparing Studio Build Mac…"
        case "degraded": summary = "Studio Build Mac needs attention."
        case "unavailable": summary = "Studio Build Mac is unavailable."
        default:
            guard let detail, !detail.isEmpty else { return nil }
            return "Studio Build Mac: \(detail)"
        }
        return detail.map { $0.isEmpty ? summary : "\(summary) \($0)" } ?? summary
    }

    public var needsAttention: Bool {
        status == "degraded" || status == "unavailable"
    }
}

public struct SensorHost: Codable, Sendable {
    public struct Readiness: Codable, Sendable {
        public let verdict: String
        public let connection: String
    }

    public let platform: String
    public let architecture: String
    public let installation: String
    public let capabilities: [String]
    public let readiness: Readiness?
    public let firewallOK: Bool?
    public let firewallRepairs: Int?

    enum CodingKeys: String, CodingKey {
        case platform, architecture, installation, capabilities, readiness
        case firewallOK = "firewall_ok"
        case firewallRepairs = "firewall_repairs"
    }

    var upgradeCommand: String? {
        guard platform == "Linux" else { return nil }
        switch installation {
        case "native": return "sudo apt install ./squirrelops-sensor_*.deb"
        case "compose": return "sudo bash install.sh --upgrade"
        default: return nil
        }
    }
}

public struct SensorCoverage: Codable, Sendable {
    public let days: Int
    public let sleepSeconds: Int
    public let gapSeconds: Int
    public let gapCount: Int

    enum CodingKeys: String, CodingKey {
        case days
        case sleepSeconds = "sleep_seconds"
        case gapSeconds = "gap_seconds"
        case gapCount = "gap_count"
    }

    private func duration(_ seconds: Int) -> String {
        seconds < 60 ? "\(seconds) s" : "\(seconds / 3600) h \(seconds / 60 % 60) m"
    }

    var summary: String {
        if gapCount == 0 { return "No coverage gaps recorded in the last \(days) days." }
        if gapSeconds == sleepSeconds {
            return "This sensor’s host slept for \(duration(sleepSeconds)) in the last \(days) days."
        }
        return "Coverage gaps totaled \(duration(gapSeconds)) in the last \(days) days, including \(duration(sleepSeconds)) of sleep."
    }
}

public struct StatusResponse: Codable, Sendable {
    public let version: String?
    public let apiProtocolVersion: Int?
    public let profile: String
    public let learningMode: Bool
    public let deviceCount: Int
    public let decoyCount: Int
    public let alertCount: Int
    public let eventSeq: Int?
    public let deepDecoy: DeepDecoyStatus?
    /// Queued delivery methods' health. Absent from sensors before durable delivery.
    public let alertDelivery: [AlertDeliveryStatus]?
    public let lastScanAt: String?
    /// When detection was last proven end to end. `nil` from a sensor that
    /// predates the tripwire self-test.
    public let tripwire: TripwireStatus?
    public let host: SensorHost?
    public let coverage: SensorCoverage?

    public init(
        profile: String,
        learningMode: Bool,
        deviceCount: Int,
        decoyCount: Int,
        alertCount: Int,
        version: String? = nil,
        apiProtocolVersion: Int? = nil,
        eventSeq: Int? = nil,
        deepDecoy: DeepDecoyStatus? = nil,
        alertDelivery: [AlertDeliveryStatus]? = nil,
        lastScanAt: String? = nil,
        tripwire: TripwireStatus? = nil,
        host: SensorHost? = nil,
        coverage: SensorCoverage? = nil
    ) {
        self.version = version
        self.apiProtocolVersion = apiProtocolVersion
        self.profile = profile
        self.learningMode = learningMode
        self.deviceCount = deviceCount
        self.decoyCount = decoyCount
        self.alertCount = alertCount
        self.eventSeq = eventSeq
        self.deepDecoy = deepDecoy
        self.alertDelivery = alertDelivery
        self.lastScanAt = lastScanAt
        self.tripwire = tripwire
        self.host = host
        self.coverage = coverage
    }

    /// The same status with a different profile or alert count; everything
    /// else, the tripwire summary included, carries over.
    public func replacing(profile: String? = nil, alertCount: Int? = nil) -> StatusResponse {
        StatusResponse(
            profile: profile ?? self.profile,
            learningMode: learningMode,
            deviceCount: deviceCount,
            decoyCount: decoyCount,
            alertCount: alertCount ?? self.alertCount,
            version: version,
            apiProtocolVersion: apiProtocolVersion,
            eventSeq: eventSeq,
            deepDecoy: deepDecoy,
            alertDelivery: alertDelivery,
            lastScanAt: lastScanAt,
            tripwire: tripwire,
            host: host,
            coverage: coverage
        )
    }

    enum CodingKeys: String, CodingKey {
        case version
        case apiProtocolVersion = "api_protocol_version"
        case profile
        case learningMode = "learning_mode"
        case deviceCount = "device_count"
        case decoyCount = "decoy_count"
        case alertCount = "alert_count"
        case eventSeq = "event_seq"
        case deepDecoy = "deep_decoy"
        case alertDelivery = "alert_delivery"
        case lastScanAt = "last_scan_at"
        case tripwire, host, coverage
    }
}

/// One queued alert delivery method's health, from GET /system/status.
public struct AlertDeliveryStatus: Codable, Sendable, Equatable {
    public let method: String
    public let label: String
    public let pending: Int
    public let failingSince: String?
    public let lastDeliveredAt: String?
    public let expired24h: Int
    public let dropped24h: Int

    public init(
        method: String,
        label: String,
        pending: Int,
        failingSince: String? = nil,
        lastDeliveredAt: String? = nil,
        expired24h: Int = 0,
        dropped24h: Int = 0
    ) {
        self.method = method
        self.label = label
        self.pending = pending
        self.failingSince = failingSince
        self.lastDeliveredAt = lastDeliveredAt
        self.expired24h = expired24h
        self.dropped24h = dropped24h
    }

    enum CodingKeys: String, CodingKey {
        case method, label, pending
        case failingSince = "failing_since"
        case lastDeliveredAt = "last_delivered_at"
        case expired24h = "expired_24h"
        case dropped24h = "dropped_24h"
    }
}

public struct ResourceProfileResponse: Codable, Sendable, Equatable {
    public let profile: String
    public let scanIntervalSeconds: Int
    public let maxDecoys: Int
    public let llmClassification: String
    public let scoutIntervalMinutes: Int
    public let maxMimicDecoys: Int
    public let maxVirtualIPs: Int
    public let totalDecoyCapacity: Int

    public init(
        profile: String,
        scanIntervalSeconds: Int,
        maxDecoys: Int,
        llmClassification: String,
        scoutIntervalMinutes: Int,
        maxMimicDecoys: Int,
        maxVirtualIPs: Int,
        totalDecoyCapacity: Int
    ) {
        self.profile = profile
        self.scanIntervalSeconds = scanIntervalSeconds
        self.maxDecoys = maxDecoys
        self.llmClassification = llmClassification
        self.scoutIntervalMinutes = scoutIntervalMinutes
        self.maxMimicDecoys = maxMimicDecoys
        self.maxVirtualIPs = maxVirtualIPs
        self.totalDecoyCapacity = totalDecoyCapacity
    }

    public var userSummary: String {
        let scan = Self.durationLabel(seconds: scanIntervalSeconds)
        let classification: String
        switch llmClassification {
        case "cloud_llm":
            classification = "Cloud AI"
        case "local_llm":
            classification = "Local AI"
        case "local_signatures", "none":
            classification = "Local signature"
        default:
            classification = llmClassification
                .replacingOccurrences(of: "_", with: " ")
                .capitalized
        }

        if maxMimicDecoys == 0 || scoutIntervalMinutes == 0 {
            return "Network scan every \(scan). Up to \(maxDecoys) host listeners. Fake hosts and Scouts disabled. \(classification) classification."
        }

        let scout = Self.durationLabel(seconds: scoutIntervalMinutes * 60)
        return "Network scan every \(scan). Up to \(maxMimicDecoys) fake hosts and \(maxDecoys) host listeners. Each fake host can expose multiple service decoys. Actual deployment depends on eligible discovered services. Scouts every \(scout). \(classification) classification."
    }

    private static func durationLabel(seconds: Int) -> String {
        if seconds.isMultiple(of: 60) {
            let minutes = seconds / 60
            return minutes == 1 ? "1 min" : "\(minutes) min"
        }
        return seconds == 1 ? "1 sec" : "\(seconds) sec"
    }

    enum CodingKeys: String, CodingKey {
        case profile
        case scanIntervalSeconds = "scan_interval_seconds"
        case maxDecoys = "max_decoys"
        case llmClassification = "llm_classification"
        case scoutIntervalMinutes = "scout_interval_minutes"
        case maxMimicDecoys = "max_mimic_decoys"
        case maxVirtualIPs = "max_virtual_ips"
        case totalDecoyCapacity = "total_decoy_capacity"
    }
}

public struct LearningStatusResponse: Codable, Sendable {
    public let enabled: Bool
    public let hoursElapsed: Double
    public let hoursTotal: Int
    public let phase: String

    public init(enabled: Bool, hoursElapsed: Double, hoursTotal: Int, phase: String) {
        self.enabled = enabled
        self.hoursElapsed = hoursElapsed
        self.hoursTotal = hoursTotal
        self.phase = phase
    }

    enum CodingKeys: String, CodingKey {
        case enabled
        case hoursElapsed = "hours_elapsed"
        case hoursTotal = "hours_total"
        case phase
    }
}

public struct ConfigResponse: Codable, Sendable {
    public let profile: String
    public let alertMethods: [String: Bool]
    public let llmEndpoint: String?
    public let llmApiKey: String?

    public init(profile: String, alertMethods: [String: Bool], llmEndpoint: String?, llmApiKey: String?) {
        self.profile = profile
        self.alertMethods = alertMethods
        self.llmEndpoint = llmEndpoint
        self.llmApiKey = llmApiKey
    }

    enum CodingKeys: String, CodingKey {
        case profile
        case alertMethods = "alert_methods"
        case llmEndpoint = "llm_endpoint"
        case llmApiKey = "llm_api_key"
    }
}

public struct ChallengeResponse: Codable, Sendable {
    public let protocolVersion: Int
    public let challengeId: String
    public let challenge: String
    public let sensorId: String
    public let sensorName: String

    public init(
        protocolVersion: Int = 2,
        challengeId: String = "test-challenge",
        challenge: String,
        sensorId: String,
        sensorName: String
    ) {
        self.protocolVersion = protocolVersion
        self.challengeId = challengeId
        self.challenge = challenge
        self.sensorId = sensorId
        self.sensorName = sensorName
    }

    enum CodingKeys: String, CodingKey {
        case protocolVersion = "protocol_version"
        case challengeId = "challenge_id"
        case challenge
        case sensorId = "sensor_id"
        case sensorName = "sensor_name"
    }
}

public struct VerifyRequest: Encodable, Sendable {
    public let challengeId: String
    public let response: String
    public let clientNonce: String
    public let clientName: String

    public init(
        challengeId: String = "test-challenge",
        response: String,
        clientNonce: String,
        clientName: String
    ) {
        self.challengeId = challengeId
        self.response = response
        self.clientNonce = clientNonce
        self.clientName = clientName
    }

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case response
        case clientNonce = "client_nonce"
        case clientName = "client_name"
    }
}

public struct VerifyResponse: Codable, Sendable {
    public let encryptedCaCert: String
    public let serverNonce: String

    public init(encryptedCaCert: String, serverNonce: String) {
        self.encryptedCaCert = encryptedCaCert
        self.serverNonce = serverNonce
    }

    enum CodingKeys: String, CodingKey {
        case encryptedCaCert = "encrypted_ca_cert"
        case serverNonce = "server_nonce"
    }
}

public struct CompleteRequest: Encodable, Sendable {
    public let challengeId: String
    public let encryptedCsr: String

    public init(challengeId: String = "test-challenge", encryptedCsr: String) {
        self.challengeId = challengeId
        self.encryptedCsr = encryptedCsr
    }

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case encryptedCsr = "encrypted_csr"
    }
}

public struct CompleteResponse: Codable, Sendable {
    public let encryptedClientCert: String
    public let pairingId: Int

    public init(encryptedClientCert: String, pairingId: Int = 0) {
        self.encryptedClientCert = encryptedClientCert
        self.pairingId = pairingId
    }

    enum CodingKeys: String, CodingKey {
        case encryptedClientCert = "encrypted_client_cert"
        case pairingId = "pairing_id"
    }
}

// MARK: - Squirrel Scouts

public struct ScoutStatusResponse: Codable, Sendable {
    public let enabled: Bool
    public let isRunning: Bool
    public let lifecycleBusy: Bool?
    public let lastScoutAt: String?
    public let lastScoutDurationMs: Int?
    public let totalProfiles: Int
    public let intervalMinutes: Int
    public let activeMimics: Int
    public let maxMimics: Int
    public let fakeHostCount: Int?
    public let serviceDecoyCount: Int?

    enum CodingKeys: String, CodingKey {
        case enabled
        case isRunning = "is_running"
        case lifecycleBusy = "lifecycle_busy"
        case lastScoutAt = "last_scout_at"
        case lastScoutDurationMs = "last_scout_duration_ms"
        case totalProfiles = "total_profiles"
        case intervalMinutes = "interval_minutes"
        case activeMimics = "active_mimics"
        case maxMimics = "max_mimics"
        case fakeHostCount = "fake_host_count"
        case serviceDecoyCount = "service_decoy_count"
    }

    public var activityLabel: String {
        if isRunning {
            return "Scouting"
        }
        if lifecycleBusy == true {
            return "Updating"
        }
        return "Idle"
    }
}

public struct ServiceProfileSummary: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let deviceId: Int
    public let ipAddress: String
    public let port: Int
    public let protocol_: String
    public let serviceName: String?
    public let httpStatus: Int?
    public let httpServerHeader: String?
    public let tlsCn: String?
    public let protocolVersion: String?
    public let scoutedAt: String

    enum CodingKeys: String, CodingKey {
        case id
        case deviceId = "device_id"
        case ipAddress = "ip_address"
        case port
        case protocol_ = "protocol"
        case serviceName = "service_name"
        case httpStatus = "http_status"
        case httpServerHeader = "http_server_header"
        case tlsCn = "tls_cn"
        case protocolVersion = "protocol_version"
        case scoutedAt = "scouted_at"
    }
}

public struct MimicDecoySummary: Codable, Sendable, Identifiable, Equatable, Hashable {
    public let id: Int
    public let name: String
    public let bindAddress: String
    public let port: Int
    public let status: String
    public let sourceDeviceId: Int?
    public let deviceCategory: String?
    public let connectionCount: Int
    public let createdAt: String
    public let mdnsHostname: String?
    public let hostId: Int?
    public let hostname: String?
    public let serviceProtocol: String?
    public let serviceName: String?
    public let depth: Int?
    public let gateReason: String?

    public var responseLabel: String? {
        switch depth {
        case 0: return "Not listening"
        case 1: return "Listening"
        case 2: return "Replays first response"
        case 3: return "Holds a conversation"
        case 4: return "Real service"
        case 5: return "Interactive session"
        default: return nil
        }
    }

    public init(
        id: Int,
        name: String,
        bindAddress: String,
        port: Int,
        status: String,
        sourceDeviceId: Int? = nil,
        deviceCategory: String? = nil,
        connectionCount: Int,
        createdAt: String,
        mdnsHostname: String? = nil,
        hostId: Int? = nil,
        hostname: String? = nil,
        serviceProtocol: String? = nil,
        serviceName: String? = nil,
        depth: Int? = nil,
        gateReason: String? = nil
    ) {
        self.id = id
        self.name = name
        self.bindAddress = bindAddress
        self.port = port
        self.status = status
        self.sourceDeviceId = sourceDeviceId
        self.deviceCategory = deviceCategory
        self.connectionCount = connectionCount
        self.createdAt = createdAt
        self.mdnsHostname = mdnsHostname
        self.hostId = hostId
        self.hostname = hostname
        self.serviceProtocol = serviceProtocol
        self.serviceName = serviceName
        self.depth = depth
        self.gateReason = gateReason
    }

    public var displayHostname: String? {
        if let durable = hostname?.trimmingCharacters(
            in: .whitespacesAndNewlines
        ), !durable.isEmpty {
            return durable.hasSuffix(".") ? String(durable.dropLast()) : durable
        }

        guard let mdns = mdnsHostname?.trimmingCharacters(
            in: .whitespacesAndNewlines
        ), !mdns.isEmpty else {
            return nil
        }
        let withoutTrailingDot = mdns.hasSuffix(".")
            ? String(mdns.dropLast())
            : mdns
        if withoutTrailingDot.lowercased().hasSuffix(".local") {
            return withoutTrailingDot
        }
        return withoutTrailingDot + ".local"
    }

    public var serviceLabel: String {
        if let serviceName, !serviceName.isEmpty {
            return serviceName
        }
        return name
    }

    public func replacingConnectionCount(_ connectionCount: Int) -> MimicDecoySummary {
        MimicDecoySummary(
            id: id,
            name: name,
            bindAddress: bindAddress,
            port: port,
            status: status,
            sourceDeviceId: sourceDeviceId,
            deviceCategory: deviceCategory,
            connectionCount: connectionCount,
            createdAt: createdAt,
            mdnsHostname: mdnsHostname,
            hostId: hostId,
            hostname: hostname,
            serviceProtocol: serviceProtocol,
            serviceName: serviceName,
            depth: depth,
            gateReason: gateReason
        )
    }

    public func replacingHostname(_ hostname: String) -> MimicDecoySummary {
        MimicDecoySummary(
            id: id,
            name: name,
            bindAddress: bindAddress,
            port: port,
            status: status,
            sourceDeviceId: sourceDeviceId,
            deviceCategory: deviceCategory,
            connectionCount: connectionCount,
            createdAt: createdAt,
            mdnsHostname: mdnsHostname,
            hostId: hostId,
            hostname: hostname,
            serviceProtocol: serviceProtocol,
            serviceName: serviceName,
            depth: depth,
            gateReason: gateReason
        )
    }

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case bindAddress = "bind_address"
        case port
        case status
        case sourceDeviceId = "source_device_id"
        case deviceCategory = "device_category"
        case connectionCount = "connection_count"
        case createdAt = "created_at"
        case mdnsHostname = "mdns_hostname"
        case hostId = "host_id"
        case hostname
        case serviceProtocol = "protocol"
        case serviceName = "service_name"
        case depth
        case gateReason = "gate_reason"
    }
}

public struct MimicHostGroup: Sendable, Identifiable, Equatable, Hashable {
    public let id: String
    public let hostId: Int?
    public let bindAddress: String
    public let hostname: String?
    public let deviceCategory: String?
    public let services: [MimicDecoySummary]

    public var connectionCount: Int {
        services.reduce(into: 0) { $0 += $1.connectionCount }
    }

    public var copiedCount: Int {
        services.filter { $0.depth != 0 }.count
    }

    public static func grouping(_ mimics: [MimicDecoySummary]) -> [MimicHostGroup] {
        let buckets = Dictionary(grouping: mimics, by: groupingKey)
        return buckets.map { addressKey, unsortedServices in
            let services = unsortedServices.sorted(by: serviceSort)
            let first = services[0]
            return MimicHostGroup(
                id: first.hostId.map { "host:\($0)" } ?? addressKey,
                hostId: first.hostId,
                bindAddress: first.bindAddress,
                hostname: services.compactMap(\.displayHostname).first,
                deviceCategory: services.compactMap(\.deviceCategory).first,
                services: services
            )
        }
        .sorted {
            let addressOrder = $0.bindAddress.localizedStandardCompare($1.bindAddress)
            return addressOrder == .orderedSame
                ? $0.id < $1.id
                : addressOrder == .orderedAscending
        }
    }

    public static func operationalGrouping(
        _ mimics: [MimicDecoySummary]
    ) -> [MimicHostGroup] {
        grouping(
            mimics.filter {
                $0.status == "active" || $0.status == "degraded" || $0.status == "withheld"
            }
        ).filter { $0.copiedCount > 0 }
    }

    private static func groupingKey(_ mimic: MimicDecoySummary) -> String {
        return "address:\(mimic.bindAddress.lowercased())"
    }

    private static func serviceSort(
        _ lhs: MimicDecoySummary,
        _ rhs: MimicDecoySummary
    ) -> Bool {
        lhs.port == rhs.port ? lhs.id < rhs.id : lhs.port < rhs.port
    }
}

public struct MimicDeploymentBreakdown: Sendable, Equatable {
    public let activeHostCount: Int
    public let activeServiceCount: Int
    public let stoppedHostCount: Int
    public let stoppedServiceCount: Int

    public init(_ mimics: [MimicDecoySummary]) {
        let groups = MimicHostGroup.grouping(mimics)
        activeHostCount = groups.lazy.filter {
            $0.services.allSatisfy { $0.status == "active" }
        }.count
        stoppedHostCount = groups.lazy.filter {
            $0.services.allSatisfy { $0.status == "stopped" }
        }.count
        activeServiceCount = mimics.lazy.filter {
            $0.status == "active"
        }.count
        stoppedServiceCount = mimics.lazy.filter {
            $0.status == "stopped"
        }.count
    }

    public var activeLabel: String {
        "\(activeHostCount) active "
            + (activeHostCount == 1 ? "fake host" : "fake hosts")
            + " · \(activeServiceCount) active "
            + (activeServiceCount == 1
                ? "service decoy"
                : "service decoys")
    }

    public var stoppedLabel: String {
        "\(stoppedHostCount) stopped "
            + (stoppedHostCount == 1 ? "fake host" : "fake hosts")
            + " · \(stoppedServiceCount) stopped "
            + (stoppedServiceCount == 1
                ? "service decoy"
                : "service decoys")
    }
}

public struct ScoutRunResponse: Codable, Sendable {
    public let profilesCreated: Int
    public let mimicsDeployed: Int
    public let mimicDeploymentError: String?

    public init(
        profilesCreated: Int,
        mimicsDeployed: Int,
        mimicDeploymentError: String? = nil
    ) {
        self.profilesCreated = profilesCreated
        self.mimicsDeployed = mimicsDeployed
        self.mimicDeploymentError = mimicDeploymentError
    }

    public var userSummary: String {
        let profileNoun = profilesCreated == 1 ? "service profile" : "service profiles"
        let mimicNoun = mimicsDeployed == 1 ? "mimic" : "mimics"
        if let mimicDeploymentError, !mimicDeploymentError.isEmpty {
            return "Refreshed \(profilesCreated) \(profileNoun). Mimic deployment needs attention: \(mimicDeploymentError)"
        }
        if mimicsDeployed > 0 {
            return "Refreshed \(profilesCreated) \(profileNoun) and deployed \(mimicsDeployed) \(mimicNoun)."
        }
        return "Refreshed \(profilesCreated) \(profileNoun). No additional mimics were eligible or needed."
    }

    enum CodingKeys: String, CodingKey {
        case profilesCreated = "profiles_created"
        case mimicsDeployed = "mimics_deployed"
        case mimicDeploymentError = "mimic_deployment_error"
    }
}

public struct MimicDeployResponse: Codable, Sendable {
    public let deployed: Int

    public init(deployed: Int) {
        self.deployed = deployed
    }

    public var userSummary: String {
        if deployed == 0 {
            return "No additional mimics were eligible or capacity is already full."
        }
        let noun = deployed == 1 ? "mimic" : "mimics"
        return "Deployed \(deployed) \(noun)."
    }
}


// MARK: - Router Guard (network identity pins)

/// The inventory device the sensor matched to a pinned identity.
public struct NetworkPinDevice: Codable, Sendable, Equatable, Hashable {
    public let deviceId: Int
    public let displayName: String?
    public let vendor: String?
    public let ipAddress: String?
    public let macAddress: String?

    public init(
        deviceId: Int,
        displayName: String? = nil,
        vendor: String? = nil,
        ipAddress: String? = nil,
        macAddress: String? = nil
    ) {
        self.deviceId = deviceId
        self.displayName = displayName
        self.vendor = vendor
        self.ipAddress = ipAddress
        self.macAddress = macAddress
    }

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case displayName = "display_name"
        case vendor
        case ipAddress = "ip_address"
        case macAddress = "mac_address"
    }
}

/// One accepted network identity: the gateway, the DHCP servers, the DNS
/// resolvers, or the IPv6 routers. `confirmed` is false for a value the
/// sensor pinned on first use that no operator has confirmed yet.
public struct NetworkPin: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let kind: String
    public let value: AnyCodableValue
    public let acceptedAt: String
    public let confirmed: Bool
    public let device: NetworkPinDevice?

    public var id: String { kind }

    public init(
        kind: String,
        value: AnyCodableValue,
        acceptedAt: String,
        confirmed: Bool,
        device: NetworkPinDevice? = nil
    ) {
        self.kind = kind
        self.value = value
        self.acceptedAt = acceptedAt
        self.confirmed = confirmed
        self.device = device
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(kind)
        hasher.combine(acceptedAt)
    }

    enum CodingKeys: String, CodingKey {
        case kind
        case value
        case acceptedAt = "accepted_at"
        case confirmed
        case device
    }
}

public struct NetworkPinsResponse: Codable, Sendable, Equatable {
    public let pins: [NetworkPin]

    public init(pins: [NetworkPin]) {
        self.pins = pins
    }
}

/// "This was me": accept what the sensor currently observes, or confirm a
/// first-use pin. The sensor refuses a value it is not currently seeing.
public struct NetworkPinAcceptRequest: Codable, Sendable, Equatable {
    public let kind: String
    public let value: AnyCodableValue

    public init(kind: String, value: AnyCodableValue) {
        self.kind = kind
        self.value = value
    }
}

public struct NetworkPinAcceptResponse: Codable, Sendable, Equatable {
    public let pin: NetworkPin
    public let resolvedAlertId: Int?

    enum CodingKeys: String, CodingKey {
        case pin
        case resolvedAlertId = "resolved_alert_id"
    }
}

// MARK: - Tripwire self-test

/// One thing the last self-test found broken: a decoy at a stage, or a
/// delivery method (stage 4).
public struct TripwireFailure: Codable, Sendable, Equatable {
    public let decoyId: Int?
    public let method: String?
    public let name: String?
    /// The port the decoy is published on. A fake host publishes several
    /// services under one name, so the port says which one failed.
    public let port: Int?
    public let stage: Int?
    public let stageName: String?
    public let reason: String?

    public init(
        decoyId: Int? = nil,
        method: String? = nil,
        name: String? = nil,
        port: Int? = nil,
        stage: Int? = nil,
        stageName: String? = nil,
        reason: String? = nil
    ) {
        self.decoyId = decoyId
        self.method = method
        self.name = name
        self.port = port
        self.stage = stage
        self.stageName = stageName
        self.reason = reason
    }

    /// "docs.local port 445 (listener)", "Dev Server (alert path)", or
    /// "slack (delivery)".
    public var label: String {
        var subject = name ?? method ?? "Decoy"
        if name != nil, let port, port > 0 {
            subject += " port \(port)"
        }
        guard let stageName, !stageName.isEmpty else { return subject }
        return "\(subject) (\(stageName))"
    }

    enum CodingKeys: String, CodingKey {
        case decoyId = "decoy_id"
        case method, name, port, stage
        case stageName = "stage_name"
        case reason
    }
}

/// The `tripwire` block of `GET /system/status`.
public struct TripwireStatus: Codable, Sendable, Equatable {
    public let lastPassedAt: String?
    public let lastRunAt: String?
    public let result: String?
    public let failing: [TripwireFailure]
    public let stale: Bool

    public init(
        lastPassedAt: String? = nil,
        lastRunAt: String? = nil,
        result: String? = nil,
        failing: [TripwireFailure] = [],
        stale: Bool = false
    ) {
        self.lastPassedAt = lastPassedAt
        self.lastRunAt = lastRunAt
        self.result = result
        self.failing = failing
        self.stale = stale
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        lastPassedAt = try container.decodeIfPresent(String.self, forKey: .lastPassedAt)
        lastRunAt = try container.decodeIfPresent(String.self, forKey: .lastRunAt)
        result = try container.decodeIfPresent(String.self, forKey: .result)
        failing = try container.decodeIfPresent([TripwireFailure].self, forKey: .failing) ?? []
        stale = try container.decodeIfPresent(Bool.self, forKey: .stale) ?? false
    }

    enum CodingKeys: String, CodingKey {
        case lastPassedAt = "last_passed_at"
        case lastRunAt = "last_run_at"
        case result, failing, stale
    }
}

public struct SelfTestDecoyResult: Codable, Sendable, Equatable, Identifiable {
    public let decoyId: Int
    public let name: String
    public let decoyType: String
    public let address: String
    public let port: Int
    public let status: String
    public let lastStagePassed: Int
    public let failedStage: Int?
    public let reason: String?

    public var id: Int { decoyId }

    enum CodingKeys: String, CodingKey {
        case decoyId = "decoy_id"
        case name
        case decoyType = "decoy_type"
        case address, port, status
        case lastStagePassed = "last_stage_passed"
        case failedStage = "failed_stage"
        case reason
    }
}

public struct SelfTestDeliveryCheck: Codable, Sendable, Equatable {
    public let method: String
    public let ok: Bool
    public let source: String
    public let error: String?

    enum CodingKeys: String, CodingKey {
        case method, ok, source, error
    }
}

/// One run, as `POST /system/self-test` and the app ticket result return it.
public struct SelfTestRunResult: Codable, Sendable, Equatable {
    public let runId: Int?
    public let mode: String
    public let result: String
    public let startedAt: String
    public let finishedAt: String
    public let reason: String?
    public let decoys: [SelfTestDecoyResult]
    public let delivery: [SelfTestDeliveryCheck]
    public let failing: [TripwireFailure]

    enum CodingKeys: String, CodingKey {
        case runId = "run_id"
        case mode, result
        case startedAt = "started_at"
        case finishedAt = "finished_at"
        case reason, decoys, delivery, failing
    }
}

/// Per decoy service: when a local run last proved it, and when this Mac
/// last proved the LAN path to it.
public struct SelfTestDecoyVerification: Codable, Sendable, Equatable, Identifiable {
    public let decoyId: Int
    public let name: String
    public let decoyType: String
    public let address: String
    public let port: Int
    public let lastVerifiedAt: String?
    public let lanVerifiedAt: String?
    public let lastResult: String?
    public let failedStage: Int?
    public let reason: String?

    public var id: Int { decoyId }

    public init(
        decoyId: Int,
        name: String,
        decoyType: String,
        address: String,
        port: Int,
        lastVerifiedAt: String? = nil,
        lanVerifiedAt: String? = nil,
        lastResult: String? = nil,
        failedStage: Int? = nil,
        reason: String? = nil
    ) {
        self.decoyId = decoyId
        self.name = name
        self.decoyType = decoyType
        self.address = address
        self.port = port
        self.lastVerifiedAt = lastVerifiedAt
        self.lanVerifiedAt = lanVerifiedAt
        self.lastResult = lastResult
        self.failedStage = failedStage
        self.reason = reason
    }

    /// Fake hosts sit behind proxy ARP and port forwarding, which only a
    /// probe from another machine crosses.
    public var isFakeHost: Bool { decoyType == "mimic" || decoyType == "deep" }

    enum CodingKeys: String, CodingKey {
        case decoyId = "decoy_id"
        case name
        case decoyType = "decoy_type"
        case address, port
        case lastVerifiedAt = "last_verified_at"
        case lanVerifiedAt = "lan_verified_at"
        case lastResult = "last_result"
        case failedStage = "failed_stage"
        case reason
    }
}

/// `GET /system/self-test`.
public struct SelfTestDetail: Codable, Sendable, Equatable {
    public let summary: TripwireStatus
    public let decoys: [SelfTestDecoyVerification]
    public let lanTestAvailable: Bool
    public let nextScheduledAt: String?

    public init(
        summary: TripwireStatus,
        decoys: [SelfTestDecoyVerification] = [],
        lanTestAvailable: Bool = false,
        nextScheduledAt: String? = nil
    ) {
        self.summary = summary
        self.decoys = decoys
        self.lanTestAvailable = lanTestAvailable
        self.nextScheduledAt = nextScheduledAt
    }

    public init(from decoder: Decoder) throws {
        summary = try TripwireStatus(from: decoder)
        let container = try decoder.container(keyedBy: CodingKeys.self)
        decoys = try container.decodeIfPresent(
            [SelfTestDecoyVerification].self, forKey: .decoys
        ) ?? []
        lanTestAvailable = try container.decodeIfPresent(Bool.self, forKey: .lanTestAvailable) ?? false
        nextScheduledAt = try container.decodeIfPresent(String.self, forKey: .nextScheduledAt)
    }

    public func encode(to encoder: Encoder) throws {
        try summary.encode(to: encoder)
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(decoys, forKey: .decoys)
        try container.encode(lanTestAvailable, forKey: .lanTestAvailable)
        try container.encodeIfPresent(nextScheduledAt, forKey: .nextScheduledAt)
    }

    /// Verification for one decoy row. A fake host's card covers several
    /// service rows; it is only as verified as its least recent service.
    public func verification(forDecoyIDs ids: [Int]) -> SelfTestDecoyVerification? {
        let matches = decoys.filter { ids.contains($0.decoyId) }
        guard !matches.isEmpty else { return nil }
        if let failed = matches.first(where: { $0.lastResult == "failed" }) {
            return failed
        }
        if matches.contains(where: { $0.lastVerifiedAt == nil }) {
            return matches.first(where: { $0.lastVerifiedAt == nil })
        }
        return matches.min { ($0.lastVerifiedAt ?? "") < ($1.lastVerifiedAt ?? "") }
    }

    enum CodingKeys: String, CodingKey {
        case decoys
        case lanTestAvailable = "lan_test_available"
        case nextScheduledAt = "next_scheduled_at"
    }
}

/// `POST /system/self-test/ticket`. It names only the port this Mac bound;
/// the sensor draws which fake host the run probes.
public struct SelfTestTicketRequest: Encodable, Sendable {
    public let sourcePort: Int

    public init(sourcePort: Int) {
        self.sourcePort = sourcePort
    }

    enum CodingKeys: String, CodingKey {
        case sourcePort = "source_port"
    }
}

public struct SelfTestTicket: Codable, Sendable, Equatable {
    public let nonce: String
    public let decoyId: Int
    public let name: String
    public let address: String
    public let port: Int
    public let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case nonce
        case decoyId = "decoy_id"
        case name, address, port
        case expiresAt = "expires_at"
    }
}
