// app/Sources/SquirrelOpsHome/Networking/Endpoint.swift
import Foundation

// MARK: - Request body types

public struct DeviceUpdateRequest: Encodable, Sendable {
    public let customName: String?
    public let notes: String?
    public let deviceType: String?
    /// Operator statement that this device is their own scanner. Decoy trips
    /// from it are kept as evidence without raising alerts. `nil` leaves the
    /// sensor's value unchanged.
    public let trustedScanner: Bool?

    public init(
        customName: String? = nil,
        notes: String? = nil,
        deviceType: String? = nil,
        trustedScanner: Bool? = nil
    ) {
        self.customName = customName
        self.notes = notes
        self.deviceType = deviceType
        self.trustedScanner = trustedScanner
    }

    enum CodingKeys: String, CodingKey {
        case customName = "custom_name"
        case notes
        case deviceType = "device_type"
        case trustedScanner = "trusted_scanner"
    }
}

public struct DecoyHostnameUpdateRequest: Encodable, Sendable {
    public let hostname: String

    public init(hostname: String) {
        self.hostname = hostname
    }
}

public struct LocalEnrollmentConfirmRequest: Encodable, Sendable {
    public let requestID: String

    public init(requestID: String) {
        self.requestID = requestID
    }

    enum CodingKeys: String, CodingKey {
        case requestID = "request_id"
    }
}

public struct LocalEnrollmentConfirmResponse: Decodable, Sendable {
    public let pairingID: Int
    public let status: String

    enum CodingKeys: String, CodingKey {
        case pairingID = "pairing_id"
        case status
    }
}

// MARK: - Endpoint

/// Phone identifiers come from the selected sensor and occupy one path segment.
public struct PhoneIdentifier: Hashable, Sendable, Decodable {
    let value: String

    init?(_ value: String) {
        guard value.utf8.count == 32, value.utf8.allSatisfy({
            (48...57).contains($0) || (97...102).contains($0)
        }) else { return nil }
        self.value = value
    }

    public init(from decoder: Decoder) throws {
        let field = try decoder.singleValueContainer()
        guard let identifier = Self(try field.decode(String.self)) else {
            throw DecodingError.dataCorruptedError(in: field, debugDescription: "Invalid phone identifier")
        }
        self = identifier
    }
}

public enum Endpoint: Sendable {
    // System
    case health
    case tailnet
    case setTailnet(Bool)
    case status
    case profile
    case learning
    case updateProfile(profile: String)
    case selfTest
    case runSelfTest
    case selfTestTicket(body: SelfTestTicketRequest)
    case selfTestTicketResult(nonce: String)

    // Devices
    case devices(limit: Int = 50, offset: Int = 0)
    case device(id: Int)
    case updateDevice(id: Int, body: DeviceUpdateRequest)
    case approveDevice(id: Int)
    case rejectDevice(id: Int)
    case ignoreDevice(id: Int)
    case verifyDevice(id: Int)
    case deviceFingerprints(id: Int)
    case devicePorts(id: Int)
    case devicePortEvents(id: Int, limit: Int = 50)
    case acceptDevicePorts(id: Int)

    // Internet exposure audit
    case internetExposure
    case markMappingExpected(id: Int)

    // Ports (network-wide)
    case networkPorts
    case probePorts(body: ProbeRequest)

    // Alerts
    case alerts(limit: Int = 50, offset: Int = 0, severity: String? = nil)
    case alert(id: Int)
    case readAlert(id: Int)
    case actionAlert(id: Int, note: String?)
    case clearAlertHistory
    case incident(id: Int)
    case readIncident(id: Int)
    case exportAlerts(dateFrom: String? = nil, dateTo: String? = nil)

    // Router Guard
    case networkPins
    case acceptNetworkPin(body: NetworkPinAcceptRequest)

    // Decoys
    case decoys
    case decoy(id: Int)
    case restartDecoy(id: Int)
    case updateDecoyHostname(id: Int, hostname: String)
    case updateDecoyConfig(id: Int, config: [String: AnyCodableValue])
    case decoyCredentials(id: Int)
    case decoyConnections(id: Int, limit: Int = 50, offset: Int = 0)
    case enableDecoy(id: Int)
    case disableDecoy(id: Int)

    // Config
    case config
    case updateConfig(body: [String: AnyCodableValue])
    case alertMethods
    case phones
    case pendingPhones
    case inspectPhone(PhoneIdentifier)
    case confirmPhone(PhoneIdentifier, claim: String, requestID: UUID)
    case cancelPhone(PhoneIdentifier, requestID: UUID)
    case testPhone(PhoneIdentifier, requestID: UUID)
    case removePhone(PhoneIdentifier, requestID: UUID)
    case updateAlertMethods(body: [String: AnyCodableValue])
    case haStatus
    case aiModels
    case aiTest

    // Pairing
    case pairingChallenge
    case pairingVerify(body: VerifyRequest)
    case pairingComplete(body: CompleteRequest)
    case confirmLocalEnrollment(body: LocalEnrollmentConfirmRequest)
    case unpair(id: Int)

    // Scouts
    case scoutStatus
    case runScout
    case scoutProfiles
    case scoutProfile(id: Int)
    case mimicDecoys
    case deployMimics
    case restartMimic(id: Int)
    case removeMimic(id: Int)

    // MARK: - Computed Properties

    public var path: String {
        switch self {
        case .tailnet, .setTailnet: return "/system/tailscale"
        case .health:
            return "/system/health"
        case .status:
            return "/system/status"
        case .profile, .updateProfile:
            return "/system/profile"
        case .selfTest, .runSelfTest:
            return "/system/self-test"
        case .selfTestTicket:
            return "/system/self-test/ticket"
        case .selfTestTicketResult(let nonce):
            return "/system/self-test/ticket/\(nonce)/result"
        case .learning:
            return "/system/learning"
        case .devices:
            return "/devices"
        case .device(let id):
            return "/devices/\(id)"
        case .updateDevice(let id, _):
            return "/devices/\(id)"
        case .approveDevice(let id):
            return "/devices/\(id)/approve"
        case .rejectDevice(let id):
            return "/devices/\(id)/reject"
        case .ignoreDevice(let id):
            return "/devices/\(id)/ignore"
        case .verifyDevice(let id):
            return "/devices/\(id)/verify"
        case .deviceFingerprints(let id):
            return "/devices/\(id)/fingerprints"
        case .devicePorts(let id):
            return "/devices/\(id)/ports"
        case .devicePortEvents(let id, _):
            return "/devices/\(id)/port-events"
        case .acceptDevicePorts(let id):
            return "/devices/\(id)/ports/accept"
        case .internetExposure:
            return "/exposure"
        case .markMappingExpected(let id):
            return "/exposure/mappings/\(id)/expected"
        case .networkPorts:
            return "/ports/network"
        case .probePorts:
            return "/ports/probe"
        case .alerts, .clearAlertHistory:
            return "/alerts"
        case .alert(let id):
            return "/alerts/\(id)"
        case .readAlert(let id):
            return "/alerts/\(id)/read"
        case .actionAlert(let id, _):
            return "/alerts/\(id)/action"
        case .incident(let id):
            return "/incidents/\(id)"
        case .readIncident(let id):
            return "/incidents/\(id)/read"
        case .exportAlerts:
            return "/alerts/export"
        case .networkPins:
            return "/network/pins"
        case .acceptNetworkPin:
            return "/network/pins/accept"
        case .decoys:
            return "/decoys"
        case .decoy(let id):
            return "/decoys/\(id)"
        case .restartDecoy(let id):
            return "/decoys/\(id)/restart"
        case .updateDecoyHostname(let id, _):
            return "/decoys/\(id)/hostname"
        case .updateDecoyConfig(let id, _):
            return "/decoys/\(id)/config"
        case .decoyCredentials(let id):
            return "/decoys/\(id)/credentials"
        case .decoyConnections(let id, _, _):
            return "/decoys/\(id)/connections"
        case .enableDecoy(let id):
            return "/decoys/\(id)/enable"
        case .disableDecoy(let id):
            return "/decoys/\(id)/disable"
        case .config, .updateConfig:
            return "/config"
        case .phones: return "/phones"
        case .pendingPhones: return "/phones/enrollments"
        case .inspectPhone(let id), .cancelPhone(let id, _): return "/phones/enrollments/\(id.value)"
        case .confirmPhone(let id, _, _): return "/phones/enrollments/\(id.value)/confirm"
        case .testPhone(let id, _): return "/phones/\(id.value)/test"
        case .removePhone(let id, _): return "/phones/\(id.value)"
        case .alertMethods, .updateAlertMethods:
            return "/config/alert-methods"
        case .haStatus:
            return "/config/ha-status"
        case .aiModels:
            return "/config/ai/models"
        case .aiTest:
            return "/config/ai/test"
        case .pairingChallenge:
            return "/pairing/code/challenge"
        case .pairingVerify:
            return "/pairing/verify"
        case .pairingComplete:
            return "/pairing/complete"
        case .confirmLocalEnrollment:
            return "/pairing/local/confirm"
        case .unpair(let id):
            return "/pairing/\(id)"
        case .scoutStatus:
            return "/scouts/status"
        case .runScout:
            return "/scouts/run"
        case .scoutProfiles:
            return "/scouts/profiles"
        case .scoutProfile(let id):
            return "/scouts/profiles/\(id)"
        case .mimicDecoys:
            return "/scouts/mimics"
        case .deployMimics:
            return "/scouts/mimics/deploy"
        case .restartMimic(let id):
            return "/scouts/mimics/\(id)/restart"
        case .removeMimic(let id):
            return "/scouts/mimics/\(id)"
        }
    }

    public var method: String {
        switch self {
        case .health, .status, .tailnet, .profile, .learning, .selfTest,
             .devices, .device, .deviceFingerprints, .devicePorts, .devicePortEvents,
             .internetExposure,
             .alerts, .alert, .incident,
             .exportAlerts, .networkPins,
             .decoys, .decoy, .decoyCredentials, .decoyConnections,
             .config, .alertMethods, .haStatus, .phones, .pendingPhones, .inspectPhone,
             .networkPorts,
             .pairingChallenge,
             .scoutStatus, .scoutProfiles, .scoutProfile, .mimicDecoys:
            return "GET"
        case .approveDevice, .rejectDevice, .ignoreDevice, .verifyDevice, .acceptDevicePorts,
             .markMappingExpected,
             .restartDecoy, .enableDecoy, .disableDecoy,
             .probePorts, .acceptNetworkPin, .confirmPhone, .testPhone,
             .pairingVerify, .pairingComplete, .confirmLocalEnrollment,
             .runScout, .deployMimics, .restartMimic, .aiModels, .aiTest,
             .runSelfTest, .selfTestTicket, .selfTestTicketResult:
            return "POST"
        case .setTailnet, .updateProfile, .updateDevice, .readAlert, .actionAlert,
             .readIncident,
             .updateDecoyHostname, .updateDecoyConfig,
             .updateConfig, .updateAlertMethods:
            return "PUT"
        case .unpair, .removeMimic, .clearAlertHistory, .cancelPhone, .removePhone:
            return "DELETE"
        }
    }

    public var body: Data? {
        let encoder = JSONEncoder()
        switch self {
        case .setTailnet(let value): return try? encoder.encode(["enabled": value])
        case .confirmPhone(_, let claim, _):
            return try? encoder.encode(["claim": claim])
        case .updateProfile(let profile):
            return try? encoder.encode(["profile": profile])
        case .updateDevice(_, let body):
            return try? encoder.encode(body)
        case .actionAlert(_, let note):
            return try? encoder.encode(["note": note])
        case .clearAlertHistory:
            return try? encoder.encode(["confirmation": "DELETE ALL ALERTS"])
        case .updateDecoyHostname(_, let hostname):
            return try? encoder.encode(DecoyHostnameUpdateRequest(hostname: hostname))
        case .updateDecoyConfig(_, let config):
            return try? encoder.encode(config)
        case .updateConfig(let body):
            return try? encoder.encode(body)
        case .updateAlertMethods(let body):
            return try? encoder.encode(body)
        case .pairingVerify(let body):
            return try? encoder.encode(body)
        case .pairingComplete(let body):
            return try? encoder.encode(body)
        case .confirmLocalEnrollment(let body):
            return try? encoder.encode(body)
        case .probePorts(let body):
            return try? encoder.encode(body)
        case .acceptNetworkPin(let body):
            return try? encoder.encode(body)
        case .selfTestTicket(let body):
            return try? encoder.encode(body)
        default:
            return nil
        }
    }

    public var queryItems: [URLQueryItem]? {
        switch self {
        case .devices(let limit, let offset):
            return [
                URLQueryItem(name: "limit", value: String(limit)),
                URLQueryItem(name: "offset", value: String(offset)),
            ]
        case .alerts(let limit, let offset, let severity):
            var items = [
                URLQueryItem(name: "limit", value: String(limit)),
                URLQueryItem(name: "offset", value: String(offset)),
            ]
            if let severity {
                items.append(URLQueryItem(name: "severity", value: severity))
            }
            return items
        case .devicePortEvents(_, let limit):
            return [URLQueryItem(name: "limit", value: String(limit))]
        case .decoyConnections(_, let limit, let offset):
            return [
                URLQueryItem(name: "limit", value: String(limit)),
                URLQueryItem(name: "offset", value: String(offset)),
            ]
        case .exportAlerts(let dateFrom, let dateTo):
            var items: [URLQueryItem] = []
            if let dateFrom {
                items.append(URLQueryItem(name: "date_from", value: dateFrom))
            }
            if let dateTo {
                items.append(URLQueryItem(name: "date_to", value: dateTo))
            }
            return items.isEmpty ? nil : items
        default:
            return nil
        }
    }

    public var timeoutInterval: TimeInterval {
        switch self {
        case .tailnet, .setTailnet, .pairingChallenge: return 6
        case .runScout, .deployMimics:
            return 600
        case .clearAlertHistory:
            return 300
        case .runSelfTest:
            // Every decoy is probed in turn, each bounded by a few seconds.
            return 300
        default:
            return 60
        }
    }

    public func urlRequest(baseURL: URL) -> URLRequest {
        var components = URLComponents(url: baseURL.appendingPathComponent(path), resolvingAgainstBaseURL: false)!
        components.queryItems = queryItems

        var request = URLRequest(url: components.url!)
        request.httpMethod = method
        request.httpBody = body
        request.timeoutInterval = timeoutInterval
        switch self {
        case .confirmPhone(_, _, let id), .cancelPhone(_, let id),
             .testPhone(_, let id), .removePhone(_, let id):
            request.setValue(id.uuidString, forHTTPHeaderField: "Idempotency-Key")
        default: break
        }

        if body != nil {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }

        return request
    }
}


struct TailnetStatus: Codable, Equatable, Sendable {
    let sensor_id: String
    let address: String?
    let port: Int
    let enabled: Bool
    let remote: Bool

    // Never interpret a sensor-supplied string as a URL, name or route prefix.
    func candidate(port expected: Int, sensorID: String? = nil) -> URL? {
        guard let address, !sensor_id.isEmpty, sensor_id.utf8.count <= 128,
              sensorID == nil || sensorID == sensor_id,
              port == expected, (1...65535).contains(port) else { return nil }
        let parts = address.split(separator: ".", omittingEmptySubsequences: false)
        let bytes = parts.compactMap { UInt8($0) }
        guard parts.count == 4, bytes.count == 4, bytes[0] == 100,
              (64...127).contains(bytes[1]), bytes.map(String.init).joined(separator: ".") == address
        else { return nil }
        return URL(string: "https://\(address):\(port)")
    }

    func confirmsLAN(sensorID: String, port expected: Int) -> Bool {
        !remote && !sensorID.isEmpty && sensor_id == sensorID && port == expected
    }

    func confirms(_ candidate: URL, sensorID: String) -> Bool {
        enabled && remote && self.candidate(port: candidate.port ?? 0, sensorID: sensorID) == candidate
    }

    static func unreachable(_ error: Error) -> Bool {
        guard let e = error as? URLError else { return false }
        return [.timedOut, .cannotConnectToHost, .cannotFindHost, .networkConnectionLost,
                .notConnectedToInternet, .dnsLookupFailed, .dataNotAllowed].contains(e.code)
    }
}
