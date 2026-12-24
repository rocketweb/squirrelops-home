import CryptoKit
import Foundation
import Network
import Security
import SquirrelOpsLocalEnrollment

// MARK: - ServiceResolver

/// Resolves a Bonjour service name to a host and port using NetService.
@MainActor
private final class ServiceResolver: NSObject, NetServiceDelegate {
    private let service: NetService
    private var continuation: CheckedContinuation<(String?, UInt16?), Never>?

    init(name: String, type: String, domain: String) {
        self.service = NetService(domain: domain, type: type, name: name)
        super.init()
        self.service.delegate = self
    }

    func resolve() async -> (String?, UInt16?) {
        await withCheckedContinuation { cont in
            self.continuation = cont
            self.service.schedule(in: .main, forMode: .common)
            self.service.resolve(withTimeout: 5.0)
        }
    }

    nonisolated func netServiceDidResolveAddress(_ sender: NetService) {
        var host: String?
        let port = UInt16(sender.port)

        // Extract the IPv4 address from the resolved addresses
        if let addresses = sender.addresses {
            for data in addresses {
                if data.count >= MemoryLayout<sockaddr_in>.size {
                    let family = data.withUnsafeBytes { $0.load(fromByteOffset: 1, as: UInt8.self) }
                    if family == UInt8(AF_INET) {
                        // IPv4
                        data.withUnsafeBytes { ptr in
                            let sa = ptr.baseAddress!.assumingMemoryBound(to: sockaddr_in.self).pointee
                            var addr = sa.sin_addr
                            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                            if inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                                let bytes = buf.prefix { $0 != 0 }.map {
                                    UInt8(bitPattern: $0)
                                }
                                host = String(decoding: bytes, as: UTF8.self)
                            }
                        }
                        if host != nil { break }
                    }
                }
            }
        }

        // Fallback to hostName (may include trailing dot)
        if host == nil {
            host = sender.hostName?.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        }

        sender.stop()
        Task { @MainActor in
            continuation?.resume(returning: (host, port))
            continuation = nil
        }
    }

    nonisolated func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
        sender.stop()
        Task { @MainActor in
            continuation?.resume(returning: (nil, nil))
            continuation = nil
        }
    }
}

// MARK: - PairingClientProtocol

/// Abstracts the REST calls needed by PairingManager for testability.
public protocol PairingClientProtocol: Sendable {
    func fetchChallenge(baseURL: URL) async throws -> ChallengeResponse
    func postVerify(baseURL: URL, body: VerifyRequest) async throws -> VerifyResponse
    func postComplete(baseURL: URL, body: CompleteRequest) async throws -> CompleteResponse
    func deleteUnpair(baseURL: URL, id: Int) async throws
}

// MARK: - SensorClient + PairingClientProtocol

extension SensorClient: PairingClientProtocol {

    /// Perform a pairing request with a specific base URL (sensor discovered via mDNS).
    /// Uses the SensorClient's session to honor TLS configuration.
    private func pairingRequest<T: Decodable>(baseURL: URL, endpoint: Endpoint) async throws -> T {
        let urlRequest = endpoint.urlRequest(baseURL: baseURL)
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: urlRequest)
        } catch {
            throw SensorClientError.transport(error)
        }
        guard let httpResponse = response as? HTTPURLResponse else {
            throw SensorClientError.connectionFailed("Invalid response type")
        }
        guard (200..<300).contains(httpResponse.statusCode) else {
            throw SensorClientError.badResponse(statusCode: httpResponse.statusCode)
        }
        do {
            return try JSONDecoder().decode(T.self, from: data)
        } catch {
            throw SensorClientError.decodingFailed
        }
    }

    private func pairingRequestVoid(baseURL: URL, endpoint: Endpoint) async throws {
        let urlRequest = endpoint.urlRequest(baseURL: baseURL)
        let response: URLResponse
        do {
            (_, response) = try await session.data(for: urlRequest)
        } catch {
            throw SensorClientError.transport(error)
        }
        guard let httpResponse = response as? HTTPURLResponse else {
            throw SensorClientError.connectionFailed("Invalid response type")
        }
        guard (200..<300).contains(httpResponse.statusCode) else {
            throw SensorClientError.badResponse(statusCode: httpResponse.statusCode)
        }
    }

    public func fetchChallenge(baseURL: URL) async throws -> ChallengeResponse {
        try await pairingRequest(baseURL: baseURL, endpoint: .pairingChallenge)
    }

    public func postVerify(baseURL: URL, body: VerifyRequest) async throws -> VerifyResponse {
        try await pairingRequest(baseURL: baseURL, endpoint: .pairingVerify(body: body))
    }

    public func postComplete(baseURL: URL, body: CompleteRequest) async throws -> CompleteResponse {
        try await pairingRequest(baseURL: baseURL, endpoint: .pairingComplete(body: body))
    }

    public func deleteUnpair(baseURL: URL, id: Int) async throws {
        try await pairingRequestVoid(baseURL: baseURL, endpoint: .unpair(id: id))
    }
}

// MARK: - PairingError

public enum PairingError: Error, LocalizedError, Sendable {
    case setupKeyRejected
    case alreadySaved
    case noHostResolved
    case csrGenerationFailed(String)
    case decryptionFailed(String)
    case invalidCertificateData
    case keychainStoreFailed(String)
    case unsupportedProtocol(Int)
    case nonceGenerationFailed
    case cleanupUnconfirmed

    public var errorDescription: String? {
        switch self {
        case .setupKeyRejected:
            return "The setup key was rejected or expired. Get a fresh key from this sensor and try again."
        case .alreadySaved:
            return "This sensor is already paired. Select it from the sensor menu."
        case .noHostResolved:
            return "Could not resolve host and port from discovered sensor"
        case .csrGenerationFailed(let detail):
            return "Failed to generate client certificate request: \(detail)"
        case .decryptionFailed(let detail):
            return "Decryption failed: \(detail)"
        case .invalidCertificateData:
            return "Invalid certificate data received from sensor"
        case .keychainStoreFailed(let detail):
            return "Failed to store credentials in Keychain: \(detail)"
        case .unsupportedProtocol(let version):
            return "The sensor uses unsupported pairing protocol version \(version)"
        case .cleanupUnconfirmed:
            return "Pairing stopped. Check Keychain access and review Paired clients on the sensor. Remove this Mac’s unfinished pairing if it appears."
        case .nonceGenerationFailed:
            return "Could not securely generate the pairing nonce"
        }
    }
}

// MARK: - PairingManager

/// All public methods must be called from the main actor.
/// Full @MainActor isolation deferred to Phase 3 (NWBrowser callbacks require careful actor hopping).
@Observable
public final class PairingManager: @unchecked Sendable {

    // MARK: - Nested Types

    public struct DiscoveredSensor: Sendable, Identifiable {
        public let id: UUID
        public let name: String
        public let endpoint: NWEndpoint

        /// Manual enrollment uses a literal LAN address so resolution cannot
        /// redirect setup to another host. Remote access follows local pairing.
        static func manual(address: String, port: String) -> Self? {
            guard address.utf8.count <= 15, port.utf8.count <= 5,
                  let number = UInt16(port), number > 0, String(number) == port,
                  let endpointPort = NWEndpoint.Port(rawValue: number) else { return nil }
            let parts = address.split(separator: ".", omittingEmptySubsequences: false)
            let octets = parts.compactMap { UInt8($0) }
            guard parts.count == 4, octets.count == 4,
                  octets.map(String.init).joined(separator: ".") == address,
                  octets[0] == 10 || (octets[0] == 172 && (16...31).contains(octets[1]))
                    || (octets[0] == 192 && octets[1] == 168) else { return nil }
            return Self(name: address, endpoint: .hostPort(host: NWEndpoint.Host(address), port: endpointPort),
                        host: address, port: number)
        }

        /// Keep the selected port visible when several sensors share one host.
        var pairingLabel: String {
            guard let host, let port else { return name }
            return name == host ? "\(host):\(port)" : "\(name) (\(host):\(port))"
        }

        public let host: String?
        public let port: UInt16?

        public init(
            id: UUID = UUID(),
            name: String,
            endpoint: NWEndpoint,
            host: String? = nil,
            port: UInt16? = nil
        ) {
            self.id = id
            self.name = name
            self.endpoint = endpoint
            self.host = host
            self.port = port
        }
    }

    public struct PairedSensor: Sendable, Codable {
        public let id: Int
        public let name: String
        public let baseURL: URL
        public let certFingerprint: String
        public let credentialIdentifier: String

        var supportsLANMove: Bool {
            !SensorWaitStatus.isLocal(baseURL) && credentialIdentifier.count == 24 &&
                credentialIdentifier.allSatisfy { $0.isHexDigit }
        }

        func movingToLANHost(_ input: String) throws -> Self {
            let host = input.trimmingCharacters(in: .whitespacesAndNewlines)
            guard supportsLANMove, let port = baseURL.port, host != baseURL.host,
                  DiscoveredSensor.manual(address: host, port: String(port)) != nil,
                  let url = URL(string: "https://\(host):\(port)") else { throw PairingError.noHostResolved }
            return Self(id: id, name: name == baseURL.host ? host : name,
                        baseURL: url, certFingerprint: certFingerprint, credentialIdentifier: credentialIdentifier)
        }

        func verifyLANMove() async throws {
            // Use the existing identity directly. A fallback to Tailscale here
            // would prove nothing about the proposed LAN address.
            let client = SensorClient(
                baseURL: baseURL, certFingerprint: certFingerprint,
                caCertData: try PairingManager.loadCACertificateData(for: self),
                clientIdentity: try PairingManager.loadClientIdentity(for: self)
            )
            defer { client.session.invalidateAndCancel() }
            let info: TailnetStatus = try await client.request(.tailnet)
            guard !info.remote, info.port == baseURL.port, !info.sensor_id.isEmpty,
                  PairingManager.credentialIdentifier(for: info.sensor_id) == credentialIdentifier
            else { throw URLError(.badServerResponse) }
        }

        public init(
            id: Int,
            name: String,
            baseURL: URL,
            certFingerprint: String,
            credentialIdentifier: String? = nil
        ) {
            self.id = id
            self.name = name
            self.baseURL = baseURL
            self.certFingerprint = certFingerprint
            self.credentialIdentifier = credentialIdentifier ?? String(id)
        }

        enum CodingKeys: String, CodingKey {
            case id, name, baseURL, certFingerprint, credentialIdentifier
        }

        public init(from decoder: Decoder) throws {
            let values = try decoder.container(keyedBy: CodingKeys.self)
            id = try values.decode(Int.self, forKey: .id)
            name = try values.decode(String.self, forKey: .name)
            baseURL = try values.decode(URL.self, forKey: .baseURL)
            certFingerprint = try values.decode(String.self, forKey: .certFingerprint)
            credentialIdentifier = try values.decodeIfPresent(
                String.self, forKey: .credentialIdentifier
            ) ?? String(id)
        }
    }

    public enum PairingState: Sendable {
        case idle
        case discovering
        case found([DiscoveredSensor])
        case pairing
        case paired(PairedSensor)
        case error(String)
    }

    // MARK: - Public Properties

    public private(set) var state: PairingState = .idle
    public private(set) var discoveredSensors: [DiscoveredSensor] = []

    // MARK: - Private Properties

    private let client: any PairingClientProtocol
    private let localEnrollmentProvider: any LocalEnrollmentProviding
    // Internal injection point for testing Security framework failures.
    var fillRandomBytes: (UnsafeMutableRawBufferPointer) -> OSStatus = { buffer in
        SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
    }
    private var browser: NWBrowser?
    private var browserStateHandler: ((NWBrowser.State) -> Void)?

    let existingSensors: [PairedSensor]
    private let onEnrollment: (@MainActor @Sendable (PairedSensor) throws -> Void)?

    var isPairing: Bool {
        if case .pairing = state { return true }
        return false
    }

    static func credentialIdentifier(for sensorID: String) -> String {
        SHA256.hash(data: Data(sensorID.utf8)).prefix(12).map {
            String(format: "%02x", $0)
        }.joined()
    }

    static func checkNewSensor(_ url: URL, identifier: String? = nil, against saved: [PairedSensor]) throws {
        guard !saved.contains(where: {
            $0.credentialIdentifier == identifier ||
            ($0.baseURL.host?.lowercased() == url.host?.lowercased() && $0.baseURL.port == url.port) ||
            (SensorWaitStatus.isLocal(url) && SensorWaitStatus.isLocal($0.baseURL))
        }) else { throw PairingError.alreadySaved }
    }

    @MainActor private var enrollmentCancelled = false

    @MainActor
    func cancelEnrollment() {
        enrollmentCancelled = true
        stopDiscovery()
    }

    @MainActor
    func finishEnrollment(
        _ sensor: PairedSensor,
        revoke: @escaping @Sendable (PairedSensor) async throws -> Void = PairingManager.revokeNewPairing,
        discard: @escaping @Sendable (PairedSensor) throws -> Void = PairingManager.deleteIdentityCredentials
    ) async throws {
        do {
            try Task.checkCancellation()
            guard !enrollmentCancelled else { throw CancellationError() }
            if let onEnrollment {
                try onEnrollment(sensor)
            } else {
                Self.persistNewPairing(sensor)
            }
            state = .paired(sensor)
        } catch {
            try await Self.rollbackNewPairing(sensor, revoke: revoke, discard: discard)
            throw error
        }
    }

    static func rollbackNewPairing(
        _ sensor: PairedSensor,
        revoke: @escaping @Sendable (PairedSensor) async throws -> Void = PairingManager.revokeNewPairing,
        discard: @escaping @Sendable (PairedSensor) throws -> Void = PairingManager.deleteIdentityCredentials
    ) async throws {
        // A cancelled task cannot reliably finish a network request. Keep the
        // identity until the authenticated self-removal attempt finishes.
        let cleaned = await Task.detached {
            let revoked = (try? await revoke(sensor)) != nil
            let discarded = (try? discard(sensor)) != nil
            return revoked && discarded
        }.value
        guard cleaned else { throw PairingError.cleanupUnconfirmed }
    }

    private static func revokeNewPairing(_ sensor: PairedSensor) async throws {
        let authenticated = SensorClient(
            baseURL: sensor.baseURL, certFingerprint: sensor.certFingerprint,
            caCertData: try loadCACertificateData(for: sensor),
            clientIdentity: try loadClientIdentity(for: sensor)
        )
        defer { authenticated.session.invalidateAndCancel() }
        try await revokeNewPairing(sensor) { request in
            let (data, response) = try await authenticated.session.data(for: request)
            guard (response as? HTTPURLResponse)?.statusCode == 200 else {
                throw PairingError.cleanupUnconfirmed
            }
            return data
        }
    }

    static func revokeNewPairing(
        _ sensor: PairedSensor, send: (URLRequest) async throws -> Data
    ) async throws {
        struct Manager: Decodable {
            let id: Int
            let is_current: Bool
            let revision: String
        }
        // Never delete by the unauthenticated completion response's ID alone.
        // Older sensors lacking the authenticated list require manual review.
        var list = URLRequest(url: sensor.baseURL.appendingPathComponent("pairing"))
        list.timeoutInterval = 6
        let managers = try JSONDecoder().decode([Manager].self, from: await send(list))
        let revision = PairingCrypto.hexEncode(Data(SHA256.hash(data: Data(sensor.certFingerprint.utf8))))
        guard managers.contains(where: { $0.id == sensor.id && $0.is_current && $0.revision == revision })
        else { throw PairingError.cleanupUnconfirmed }
        var removal = Endpoint.unpair(id: sensor.id).urlRequest(baseURL: sensor.baseURL)
        removal.timeoutInterval = 6
        removal.setValue("\"\(revision)\"", forHTTPHeaderField: "If-Match")
        _ = try await send(removal)
    }

    // MARK: - Init

    public init(
        client: any PairingClientProtocol,
        localEnrollmentProvider: any LocalEnrollmentProviding =
            PrivilegedLocalEnrollmentProvider(),
        existingSensors: [PairedSensor] = [],
        onEnrollment: (@MainActor @Sendable (PairedSensor) throws -> Void)? = nil
    ) {
        self.existingSensors = existingSensors
        self.onEnrollment = onEnrollment
        self.client = client
        self.localEnrollmentProvider = localEnrollmentProvider
    }

    // MARK: - Local Sensor Detection

    /// Default port for the local sensor installed by the .pkg postinstall script.
    private static let localSensorPort: UInt16 = 8443

    /// Check if a sensor is running on localhost (installed by the .pkg).
    /// Returns a DiscoveredSensor pointing at localhost if the health endpoint responds.
    public func detectLocalSensor() async -> DiscoveredSensor? {
        let port = PairingManager.localSensorPort
        guard let url = URL(string: "https://localhost:\(port)/system/health") else {
            return nil
        }

        // Use a TOFU session to accept the sensor's self-signed cert
        let delegate = TLSPinningDelegate(serverTrustMode: .pairingTOFU)
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 5
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.invalidateAndCancel() }

        do {
            let (_, response) = try await session.data(from: url)
            guard let http = response as? HTTPURLResponse,
                  (200..<300).contains(http.statusCode) else {
                return nil
            }
            let name = "Local Sensor"
            let endpoint = NWEndpoint.hostPort(
                host: NWEndpoint.Host("127.0.0.1"),
                port: NWEndpoint.Port(integerLiteral: port)
            )
            return DiscoveredSensor(
                name: name,
                endpoint: endpoint,
                host: "127.0.0.1",
                port: port
            )
        } catch {
            return nil
        }
    }

    /// Check if the local sensor LaunchDaemon is installed (system-level .pkg install).
    public static var isLocalSensorInstalled: Bool {
        FileManager.default.fileExists(atPath: "/Library/LaunchDaemons/com.squirrelops.sensor.plist")
    }

    /// Enroll through the signed-app-only helper and prove possession of the
    /// Keychain private key over mTLS before the local pairing becomes active.
    public func autoLocalPair(sensor: DiscoveredSensor) async throws -> PairedSensor {
        state = .pairing
        do {
            let result = try await executeLocalEnrollment(sensor: sensor)
            try await finishEnrollment(result)
            return result
        } catch {
            state = .error(error.localizedDescription)
            throw error
        }
    }

    private func executeLocalEnrollment(
        sensor: DiscoveredSensor
    ) async throws -> PairedSensor {
        let (host, port) = await resolveHostPort(sensor: sensor)
        guard let host, let port,
              let baseURL = URL(string: "https://\(host):\(port)") else {
            throw PairingError.noHostResolved
        }

        try Self.checkNewSensor(baseURL, against: existingSensors)
        let requestID = UUID().uuidString.lowercased()
        let credentialIdentifier = "local-" + requestID.replacingOccurrences(
            of: "-",
            with: ""
        )
        let caLabel = "io.squirrelops.home.ca.\(credentialIdentifier)"
        let clientLabel = "io.squirrelops.home.client.\(credentialIdentifier)"
        let privateKeyAccount = "io.squirrelops.home.key.\(credentialIdentifier)"
        let clientName = Host.current().localizedName ?? "SquirrelOps Mac"

        let candidate: PairedSensor
        let confirmationClient: SensorClient
        do {
            let privateKey = try KeychainStore.createClientPrivateKey(
                privateKeyLabel: privateKeyAccount
            )
            let csrPEM = try PairingCrypto.generateCSR(
                privateKey: privateKey,
                commonName: clientName
            )
            let response = try await localEnrollmentProvider.enroll(
                request: LocalEnrollmentRequest(
                    requestID: requestID,
                    clientName: clientName,
                    csrPEM: csrPEM
                )
            )
            guard response.requestID.lowercased() == requestID,
                  response.pairingID > 0,
                  !response.sensorID.isEmpty,
                  !response.sensorName.isEmpty else {
                throw LocalEnrollmentClientError.invalidResponse
            }

            let caCertData = Data(response.caCertPEM.utf8)
            let clientCertData = Data(response.clientCertPEM.utf8)
            guard Self.certificateFingerprint(clientCertData)
                    == response.certFingerprint else {
                throw LocalEnrollmentClientError.invalidResponse
            }

            try KeychainStore.storeCertificate(caCertData, label: caLabel)
            try KeychainStore.storeCertificate(clientCertData, label: clientLabel)
            let identity = try KeychainStore.storeClientIdentity(
                certificateData: clientCertData,
                certificateLabel: clientLabel,
                privateKeyLabel: privateKeyAccount
            )

            try Task.checkCancellation()
            guard await !enrollmentCancelled else { throw CancellationError() }
            confirmationClient = SensorClient(
                baseURL: baseURL,
                certFingerprint: response.certFingerprint,
                caCertData: caCertData,
                clientIdentity: identity
            )
            candidate = PairedSensor(
                id: response.pairingID, name: response.sensorName, baseURL: baseURL,
                certFingerprint: response.certFingerprint, credentialIdentifier: credentialIdentifier
            )
        } catch {
            do {
                try KeychainStore.attemptAll([
                    { try KeychainStore.deleteClientIdentity(
                        certificateLabel: clientLabel, privateKeyLabel: privateKeyAccount
                    ) },
                    { try KeychainStore.deleteCertificate(label: clientLabel) },
                    { try KeychainStore.deleteCertificate(label: caLabel) },
                ])
            } catch { throw PairingError.cleanupUnconfirmed }
            throw error
        }
        defer { confirmationClient.session.invalidateAndCancel() }
        return try await Self.confirmCandidate(candidate) {
            try await self.confirmLocalEnrollment(using: confirmationClient, requestID: requestID)
        }
    }

    static func confirmCandidate(
        _ candidate: PairedSensor,
        revoke: @escaping @Sendable (PairedSensor) async throws -> Void = PairingManager.revokeNewPairing,
        discard: @escaping @Sendable (PairedSensor) throws -> Void = PairingManager.deleteIdentityCredentials,
        confirm: () async throws -> LocalEnrollmentConfirmResponse
    ) async throws -> PairedSensor {
        do {
            let confirmation = try await confirm()
            guard confirmation.pairingID == candidate.id, confirmation.status == "active" else {
                throw LocalEnrollmentClientError.invalidResponse
            }
            return candidate
        } catch {
            // The sensor can activate the manager even if its reply is lost.
            try await rollbackNewPairing(candidate, revoke: revoke, discard: discard)
            throw error
        }
    }

    private func confirmLocalEnrollment(
        using client: SensorClient,
        requestID: String
    ) async throws -> LocalEnrollmentConfirmResponse {
        let endpoint = Endpoint.confirmLocalEnrollment(
            body: LocalEnrollmentConfirmRequest(requestID: requestID)
        )
        do {
            return try await client.request(endpoint)
        } catch SensorClientError.connectionFailed {
            try await Task.sleep(for: .milliseconds(200))
            return try await client.request(endpoint)
        }
    }

    // MARK: - Discovery

    /// Start mDNS discovery for SquirrelOps sensors on the local network.
    public func startDiscovery() {
        stopDiscovery()
        state = .discovering
        discoveredSensors = []

        let parameters = NWParameters()
        parameters.includePeerToPeer = true

        let browser = NWBrowser(
            for: .bonjour(type: "_squirrelops._tcp", domain: nil),
            using: parameters
        )

        browser.stateUpdateHandler = { [weak self] newState in
            guard let self else { return }
            switch newState {
            case .failed:
                self.state = .error("mDNS browser failed")
            case .cancelled:
                break
            default:
                break
            }
        }

        browser.browseResultsChangedHandler = { [weak self] results, _ in
            guard let self else { return }
            var sensors: [DiscoveredSensor] = []
            for result in results {
                let name: String
                if case .service(let n, _, _, _) = result.endpoint {
                    name = n
                } else {
                    name = "Unknown Sensor"
                }

                var host: String?
                var port: UInt16?
                if case .hostPort(let h, let p) = result.endpoint {
                    host = "\(h)"
                    port = p.rawValue
                }

                sensors.append(DiscoveredSensor(
                    name: name,
                    endpoint: result.endpoint,
                    host: host,
                    port: port
                ))
            }
            self.discoveredSensors = sensors
            if sensors.isEmpty {
                self.state = .discovering
            } else {
                self.state = .found(sensors)
            }
        }

        browser.start(queue: .main)
        self.browser = browser
    }

    /// Stop mDNS discovery.
    public func stopDiscovery() {
        browser?.cancel()
        browser = nil
    }

    // MARK: - Pairing

    struct LocalChallenge: Sendable {
        let url: URL
        let response: ChallengeResponse
        let started: ContinuousClock.Instant

        func response(for endpoint: URL, now: ContinuousClock.Instant = .now) -> ChallengeResponse? {
            // Leave time for verification before the sensor's five-minute limit.
            guard url == endpoint, started.duration(to: now) < .seconds(270) else { return nil }
            return response
        }
    }

    /// Packaged Mac sensors refresh their recovery key on the next challenge.
    /// Start the session before asking the operator to read that key.
    func prepareLocalRecovery(for sensor: DiscoveredSensor) async throws -> LocalChallenge? {
        guard let host = sensor.host, let port = sensor.port,
              let url = URL(string: "https://\(host):\(port)"), SensorWaitStatus.isLocal(url)
        else { return nil }
        try Self.checkNewSensor(url, against: existingSensors)
        let started = ContinuousClock.now
        let challenge = try await client.fetchChallenge(baseURL: url)
        return LocalChallenge(url: url, response: challenge, started: started)
    }

    /// Execute the full pairing challenge-response protocol with a discovered sensor.
    ///
    /// Flow:
    /// 1. Resolve host:port from DiscoveredSensor
    /// 2. GET challenge
    /// 3. HMAC(challenge, code)
    /// 4. Generate 32-byte client nonce
    /// 5. POST verify with HMAC hex + client nonce hex + client name
    /// 6. Derive shared key via HKDF
    /// 7. Decrypt CA cert from verify response
    /// 8. Generate Ed25519 key pair, encrypt public key as CSR
    /// 9. POST complete with encrypted CSR
    /// 10. Decrypt client cert
    /// 11. Store CA + client cert + private key in Keychain
    /// 12. Return PairedSensor
    public func pair(sensor: DiscoveredSensor, code: String) async throws -> PairedSensor {
        try await pair(sensor: sensor, code: code, prepared: nil)
    }

    func pair(
        sensor: DiscoveredSensor, code: String, prepared: LocalChallenge?
    ) async throws -> PairedSensor {
        state = .pairing

        do {
            let result = try await executePairing(
                sensor: sensor,
                code: code, prepared: prepared
            )
            try await finishEnrollment(result)
            return result
        } catch {
            state = .error(error.localizedDescription)
            throw error
        }
    }

    private func executePairing(
        sensor: DiscoveredSensor,
        code: String, prepared: LocalChallenge?
    ) async throws -> PairedSensor {
        // Step 1: Resolve host and port
        let (host, port) = await resolveHostPort(sensor: sensor)
        guard let host, let port else {
            throw PairingError.noHostResolved
        }
        guard let baseURL = URL(string: "https://\(host):\(port)") else {
            throw PairingError.noHostResolved
        }

        try Self.checkNewSensor(baseURL, against: existingSensors)
        // Step 2: GET challenge
        let challengeResponse: ChallengeResponse
        if let ready = prepared?.response(for: baseURL) {
            challengeResponse = ready
        } else {
            challengeResponse = try await client.fetchChallenge(baseURL: baseURL)
        }

        guard challengeResponse.protocolVersion == 2 else {
            throw PairingError.unsupportedProtocol(challengeResponse.protocolVersion)
        }

        // Reject an alias of a saved sensor before creating a key with its label.
        let credentialIdentifier = Self.credentialIdentifier(for: challengeResponse.sensorId)
        try Self.checkNewSensor(baseURL, identifier: credentialIdentifier, against: existingSensors)

        // Step 3: Generate nonce and authenticate the v2 pairing transcript.
        let challengeData = try PairingCrypto.hexDecode(challengeResponse.challenge)
        var clientNonce = Data(count: 32)
        let randomStatus = clientNonce.withUnsafeMutableBytes(fillRandomBytes)
        guard randomStatus == errSecSuccess else { throw PairingError.nonceGenerationFailed }
        let clientNonceHex = PairingCrypto.hexEncode(clientNonce)
        let hmac = PairingCrypto.computeHMAC(
            challenge: challengeData,
            clientNonce: clientNonce,
            sensorId: challengeResponse.sensorId,
            code: code
        )
        let hmacHex = PairingCrypto.hexEncode(hmac)

        // Step 5: POST verify
        let clientName = Host.current().localizedName ?? "SquirrelOps Mac"
        let verifyBody = VerifyRequest(
            challengeId: challengeResponse.challengeId,
            response: hmacHex,
            clientNonce: clientNonceHex,
            clientName: clientName
        )
        let verifyResponse: VerifyResponse
        do {
            verifyResponse = try await client.postVerify(baseURL: baseURL, body: verifyBody)
        } catch let error as SensorClientError where error.httpStatusCode == 403 || error.httpStatusCode == 400 {
            throw PairingError.setupKeyRejected
        }

        // Step 6: Derive shared key via HKDF (must match sensor parameters)
        let sharedKey = PairingCrypto.deriveSharedKey(
            code: code,
            challenge: challengeData,
            clientNonce: clientNonce,
            sensorId: challengeResponse.sensorId
        )

        // Step 7: Decrypt CA cert (sensor sends hex-encoded nonce + ciphertext)
        let encryptedCaCertData: Data
        do {
            encryptedCaCertData = try PairingCrypto.hexDecode(verifyResponse.encryptedCaCert)
        } catch {
            throw PairingError.invalidCertificateData
        }
        let caCertData: Data
        do {
            caCertData = try PairingCrypto.decrypt(data: encryptedCaCertData, key: sharedKey)
        } catch {
            throw PairingError.decryptionFailed("CA certificate: \(error.localizedDescription)")
        }

        let caLabel = "io.squirrelops.home.ca.\(credentialIdentifier)"
        let clientLabel = "io.squirrelops.home.client.\(credentialIdentifier)"
        let privateKeyAccount = "io.squirrelops.home.key.\(credentialIdentifier)"

        try Task.checkCancellation()
        guard await !enrollmentCancelled else { throw CancellationError() }
        return try await Self.storeEnrollment { writes in
            // Step 8: Generate a Keychain-backed P-256 key pair and create a PEM CSR.
            let privateKey: SecKey
            let csrPem: String
            do {
                privateKey = try KeychainStore.createClientPrivateKey(privateKeyLabel: privateKeyAccount)
                writes.undo.append {
                    try KeychainStore.deleteClientIdentity(
                        certificateLabel: clientLabel, privateKeyLabel: privateKeyAccount
                    )
                }
                csrPem = try PairingCrypto.generateCSR(privateKey: privateKey, commonName: clientName)
            } catch {
                throw PairingError.csrGenerationFailed(error.localizedDescription)
            }

            let encryptedCsr: Data
            do {
                encryptedCsr = try PairingCrypto.encrypt(data: Data(csrPem.utf8), key: sharedKey)
            } catch {
                throw PairingError.decryptionFailed("CSR encryption: \(error.localizedDescription)")
            }
            let encryptedCsrHex = PairingCrypto.hexEncode(encryptedCsr)

            // Step 9: POST complete
            let completeBody = CompleteRequest(
                challengeId: challengeResponse.challengeId,
                encryptedCsr: encryptedCsrHex
            )
            try Task.checkCancellation()
            guard await !enrollmentCancelled else { throw CancellationError() }
            writes.submitted = true
            let completeResponse = try await client.postComplete(baseURL: baseURL, body: completeBody)

            // Step 10: Decrypt client cert (sensor sends hex-encoded nonce + ciphertext)
            let encryptedClientCertData: Data
            do {
                encryptedClientCertData = try PairingCrypto.hexDecode(completeResponse.encryptedClientCert)
            } catch {
                throw PairingError.invalidCertificateData
            }
            let clientCertData: Data
            do {
                clientCertData = try PairingCrypto.decrypt(data: encryptedClientCertData, key: sharedKey)
            } catch {
                throw PairingError.decryptionFailed("Client certificate: \(error.localizedDescription)")
            }

            // Step 11: Store CA + client cert and bind the cert to the private key.
            do {
                try KeychainStore.storeCertificate(caCertData, label: caLabel)
                writes.undo.append { try KeychainStore.deleteCertificate(label: caLabel) }
                try KeychainStore.storeCertificate(clientCertData, label: clientLabel)
                writes.undo.append { try KeychainStore.deleteCertificate(label: clientLabel) }
                try KeychainStore.storeClientIdentity(
                    certificateData: clientCertData,
                    certificateLabel: clientLabel,
                    privateKeyLabel: privateKeyAccount
                )
            } catch {
                throw PairingError.keychainStoreFailed(error.localizedDescription)
            }

            guard let certFingerprint = Self.certificateFingerprint(clientCertData) else {
                throw PairingError.invalidCertificateData
            }
            // Step 12: Return PairedSensor
            return PairedSensor(
                id: completeResponse.pairingId,
                name: challengeResponse.sensorName,
                baseURL: baseURL,
                certFingerprint: certFingerprint,
                credentialIdentifier: credentialIdentifier
            )
        }
    }

    // Record cleanup only after each successful Keychain write. Failure of
    // one removal must not keep the other credentials from being discarded.
    struct EnrollmentWrites {
        var undo: [() throws -> Void] = []
        var submitted = false
    }

    static func storeEnrollment(
        _ operation: (inout EnrollmentWrites) async throws -> PairedSensor
    ) async throws -> PairedSensor {
        var writes = EnrollmentWrites()
        do {
            return try await operation(&writes)
        } catch {
            var incomplete = writes.submitted
            for cleanup in writes.undo.reversed() {
                do { try cleanup() } catch { incomplete = true }
            }
            if incomplete { throw PairingError.cleanupUnconfirmed }
            throw error
        }
    }

    // MARK: - Unpair

    /// Unpair from a sensor: DELETE on the sensor API, then clean up Keychain entries.
    public func unpair(sensor: PairedSensor) async throws {
        try await client.deleteUnpair(baseURL: sensor.baseURL, id: sensor.id)

        try Self.deleteStoredCredentials(for: sensor)
        state = .idle
    }

    // MARK: - Persistence

    nonisolated(unsafe) static var pairedSensorAccountOverride: String?
    static var pairedSensorAccount: String {
        pairedSensorAccountOverride ?? "io.squirrelops.home.paired-sensor"
    }

    /// Persists a pairing that was just created. Replaced in tests.
    nonisolated(unsafe) static var persistNewPairing: (PairedSensor) -> Void = { sensor in
        persistSealedPairing(sensor)
    }

    /// Write the pairing record sealed with the new identity (see
    /// `AppLockStore`). If sealing fails the record is written unsealed, as
    /// earlier versions did: the next launch accepts and seals it, because
    /// it was written minutes after the client certificate was issued.
    static func persistSealedPairing(_ sensor: PairedSensor) {
        do {
            try AppLockStore.production().sealNewPairing(sensor)
        } catch {
            guard (try? (KeychainAppLockKeychain().loadPairingRecord() == nil)) == true else { return }
            if let data = try? JSONEncoder().encode(sensor) {
                try? KeychainStore.replaceData(data, account: pairedSensorAccount)
            }
        }
    }

    /// Save a paired sensor to the Keychain for persistence across launches.
    public static func savePairedSensor(_ sensor: PairedSensor) throws {
        let data = try JSONEncoder().encode(sensor)
        let json = String(data: data, encoding: .utf8)!
        try KeychainStore.storePassword(json, account: pairedSensorAccount)
    }

    /// Load the paired sensor from the Keychain. Returns nil if not found.
    public static func loadPairedSensor() -> PairedSensor? {
        guard let json = try? KeychainStore.loadPassword(account: pairedSensorAccount) else {
            return nil
        }
        guard let data = json.data(using: .utf8) else { return nil }
        return try? JSONDecoder().decode(PairedSensor.self, from: data)
    }

    /// Delete the paired sensor from the Keychain.
    public static func deletePairedSensor() throws {
        try KeychainStore.deletePassword(account: pairedSensorAccount)
    }

    public static func deleteStoredCredentials(for sensor: PairedSensor) throws {
        try AppLockStore.production().resetThisMac(sensor: sensor)
    }

    /// Delete the certificates, private key, and app lock record of one
    /// pairing, leaving the pairing record itself to the caller.
    static func deleteIdentityCredentials(for sensor: PairedSensor) throws {
        let caLabel = "io.squirrelops.home.ca.\(sensor.credentialIdentifier)"
        let clientLabel = "io.squirrelops.home.client.\(sensor.credentialIdentifier)"
        let privateKeyAccount = "io.squirrelops.home.key.\(sensor.credentialIdentifier)"

        try KeychainStore.attemptAll([
            { try KeychainStore.deleteCertificate(label: caLabel) },
            { try KeychainStore.deleteCertificate(label: clientLabel) },
            { try KeychainStore.deleteClientIdentity(
                certificateLabel: clientLabel, privateKeyLabel: privateKeyAccount
            ) },
            { try KeychainStore.deletePassword(account: privateKeyAccount) },
            { try KeychainStore.deletePassword(account: MacSensorRoute.key(sensor.credentialIdentifier)) },
            { try KeychainAppLockKeychain().deleteLockRecord(credentialIdentifier: sensor.credentialIdentifier) },
        ])
    }

    public static func loadCACertificateData(for sensor: PairedSensor) throws -> Data {
        try KeychainStore.loadCertificateData(
            label: "io.squirrelops.home.ca.\(sensor.credentialIdentifier)"
        )
    }

    public static func loadClientIdentity(for sensor: PairedSensor) throws -> SecIdentity {
        try KeychainStore.loadClientIdentity(
            certificateLabel: "io.squirrelops.home.client.\(sensor.credentialIdentifier)",
            privateKeyLabel: "io.squirrelops.home.key.\(sensor.credentialIdentifier)"
        )
    }

    // MARK: - Helpers

    private static func certificateFingerprint(_ certificateData: Data) -> String? {
        guard let derData = TLSPinningDelegate.certificateDERData(
            from: certificateData
        ) else {
            return nil
        }
        let digest = SHA256.hash(data: derData)
        return "sha256:" + digest.map { String(format: "%02x", $0) }.joined()
    }

    private func resolveHostPort(sensor: DiscoveredSensor) async -> (String?, UInt16?) {
        // Prefer explicit host/port if available
        if let host = sensor.host, let port = sensor.port {
            return (host, port)
        }

        // Try extracting from NWEndpoint
        if case .hostPort(let h, let p) = sensor.endpoint {
            return ("\(h)", p.rawValue)
        }

        // Resolve .service endpoints via NetService
        if case .service(let name, let type, let domain, _) = sensor.endpoint {
            return await MainActor.run {
                let resolver = ServiceResolver(name: name, type: type, domain: domain)
                return resolver
            }.resolve()
        }

        return (nil, nil)
    }
}
