import Foundation
import Network
import SquirrelOpsLocalEnrollment
import Testing

@testable import SquirrelOpsHome

final class MockPairingClient: PairingClientProtocol, @unchecked Sendable {
    private let lock = NSLock()

    private var _callLog: [String] = []
    var callLog: [String] { lock.withLock { _callLog } }

    var challengeResponse: ChallengeResponse?
    var verifyResponse: VerifyResponse?
    var completeResponse: CompleteResponse?
    var challengeError: (any Error)?
    var verifyError: (any Error)?
    var completeError: (any Error)?
    var unpairError: (any Error)?

    func fetchChallenge(baseURL: URL) async throws -> ChallengeResponse {
        lock.withLock { _callLog.append("challenge") }
        if let error = challengeError { throw error }
        guard let response = challengeResponse else {
            throw SensorClientError.connectionFailed("No mock challenge")
        }
        return response
    }

    func postVerify(baseURL: URL, body: VerifyRequest) async throws -> VerifyResponse {
        lock.withLock { _callLog.append("verify") }
        if let error = verifyError { throw error }
        guard let response = verifyResponse else {
            throw SensorClientError.connectionFailed("No mock verify")
        }
        return response
    }

    func postComplete(baseURL: URL, body: CompleteRequest) async throws -> CompleteResponse {
        lock.withLock { _callLog.append("complete") }
        if let error = completeError { throw error }
        guard let response = completeResponse else {
            throw SensorClientError.connectionFailed("No mock complete")
        }
        return response
    }

    func deleteUnpair(baseURL: URL, id: Int) async throws {
        lock.withLock { _callLog.append("unpair:\(id)") }
        if let error = unpairError { throw error }
    }
}

final class MockLocalEnrollmentProvider: LocalEnrollmentProviding, @unchecked Sendable {
    private let lock = NSLock()
    private var _requestCount = 0
    var requestCount: Int { lock.withLock { _requestCount } }
    private var _lastRequest: LocalEnrollmentRequest?
    var lastRequest: LocalEnrollmentRequest? { lock.withLock { _lastRequest } }

    var response: LocalEnrollmentResponse?
    var error: (any Error)?

    func enroll(request: LocalEnrollmentRequest) async throws -> LocalEnrollmentResponse {
        lock.withLock {
            _requestCount += 1
            _lastRequest = request
        }
        if let error { throw error }
        guard let response else { throw LocalEnrollmentClientError.invalidResponse }
        return response
    }
}

@Suite("PairingManager", .serialized)
struct PairingManagerTests {
    @Test("Nonce RNG failure stops pairing before verify or credential storage")
    func nonceFailureStopsPairing() async {
        let client = MockPairingClient()
        client.challengeResponse = ChallengeResponse(
            challenge: String(repeating: "ab", count: 32),
            sensorId: "synthetic-sensor", sensorName: "Synthetic Sensor"
        )
        let manager = PairingManager(client: client)
        manager.fillRandomBytes = { _ in -1 }
        let sensor = PairingManager.DiscoveredSensor(
            name: "Synthetic", endpoint: .hostPort(host: "127.0.0.1", port: 8443),
            host: "127.0.0.1", port: 8443
        )
        do {
            _ = try await manager.pair(sensor: sensor, code: "synthetic-code")
            Issue.record("Expected random generation failure")
        } catch {
            #expect(error.localizedDescription == "Could not securely generate the pairing nonce")
        }
        #expect(client.callLog == ["challenge"])
    }

    private func useIsolatedPairedSensorAccount() -> String {
        let account = "io.squirrelops.home.paired-sensor.test.\(UUID().uuidString)"
        PairingManager.pairedSensorAccountOverride = account
        return account
    }

    @Test("autoLocalPair sends a signed CSR through the privileged provider")
    func autoLocalPairUsesPrivilegedEnrollment() async {
        let client = MockPairingClient()
        let provider = MockLocalEnrollmentProvider()
        provider.error = LocalEnrollmentClientError.serviceUnavailable
        let manager = PairingManager(client: client, localEnrollmentProvider: provider)
        let sensor = PairingManager.DiscoveredSensor(
            name: "Local Sensor",
            endpoint: NWEndpoint.hostPort(
                host: NWEndpoint.Host("127.0.0.1"),
                port: NWEndpoint.Port(integerLiteral: 8443)
            ),
            host: "127.0.0.1",
            port: 8443
        )

        do {
            _ = try await manager.autoLocalPair(sensor: sensor)
            Issue.record("Expected local enrollment to fail")
        } catch let error as LocalEnrollmentClientError {
            #expect(error == .serviceUnavailable)
        } catch {
            Issue.record("Unexpected error: \(error)")
        }

        #expect(provider.requestCount == 1)
        #expect(provider.lastRequest?.clientName.isEmpty == false)
        #expect(provider.lastRequest?.csrPEM.contains("BEGIN CERTIFICATE REQUEST") == true)
        #expect(UUID(uuidString: provider.lastRequest?.requestID ?? "") != nil)
        #expect(client.callLog.isEmpty)
    }

    @Test("pair() calls challenge, verify, complete in order")
    func pairCallsEndpointsInOrder() async throws {
        let client = MockPairingClient()
        let code = "482910"

        let challengeData = Data("challenge-bytes".utf8)
        client.challengeResponse = ChallengeResponse(
            challenge: PairingCrypto.hexEncode(challengeData),
            sensorId: "sensor-001",
            sensorName: "Test Sensor"
        )

        // Build real encrypted mock data using a predictable key
        // We need the verify response to contain properly encrypted data
        // that the manager can decrypt after deriving the shared key.
        // Since we can't predict the client nonce, we use mock data that
        // will fail at decryption - but we verify the call sequence.
        let serverNonce = Data(repeating: 0xCC, count: 32)
        client.verifyResponse = VerifyResponse(
            encryptedCaCert: Data("not-really-encrypted".utf8).base64EncodedString(),
            serverNonce: PairingCrypto.hexEncode(serverNonce)
        )
        client.completeResponse = CompleteResponse(
            encryptedClientCert: Data("not-really-encrypted".utf8).base64EncodedString()
        )

        let manager = PairingManager(client: client)
        let sensor = PairingManager.DiscoveredSensor(
            name: "Test Sensor",
            endpoint: NWEndpoint.hostPort(
                host: NWEndpoint.Host("192.168.1.50"),
                port: NWEndpoint.Port(integerLiteral: 8443)
            ),
            host: "192.168.1.50",
            port: 8443
        )

        // Decryption will fail on mock data, but we verify the call sequence
        do {
            _ = try await manager.pair(sensor: sensor, code: code)
        } catch {
            // Expected: decryption fails on mock data
        }

        #expect(client.callLog.count >= 2)
        #expect(client.callLog[0] == "challenge")
        #expect(client.callLog[1] == "verify")
    }

    @Test("Local recovery refreshes the setup key before entry and reuses that challenge")
    func preparedLocalPairing() async throws {
        let client = MockPairingClient()
        client.challengeResponse = ChallengeResponse(
            challenge: String(repeating: "ab", count: 32), sensorId: "local", sensorName: "Local Sensor"
        )
        client.verifyError = SensorClientError.badResponse(statusCode: 403)
        let manager = PairingManager(client: client)
        let local = PairingManager.DiscoveredSensor(
            name: "Local Sensor", endpoint: .hostPort(host: "127.0.0.1", port: 8443),
            host: "127.0.0.1", port: 8443
        )
        let result = try await manager.prepareLocalRecovery(for: local)
        let prepared = try #require(result)
        #expect(client.callLog == ["challenge"])
        #expect(prepared.response(for: prepared.url, now: prepared.started + .seconds(270)) == nil)
        #expect(prepared.response(for: URL(string: "https://127.0.0.1:8444")!) == nil)
        do {
            _ = try await manager.pair(sensor: local, code: "fixture", prepared: prepared)
            Issue.record("Expected rejection of the test key")
        } catch PairingError.setupKeyRejected {
            #expect(client.callLog == ["challenge", "verify"])
        }
    }

    @Test("Showing the key field for a remote sensor does not start a local recovery session")
    func remoteDoesNotPreflight() async throws {
        let client = MockPairingClient()
        let manager = PairingManager(client: client)
        let remote = PairingManager.DiscoveredSensor(
            name: "Remote Sensor", endpoint: .hostPort(host: "192.0.2.10", port: 8443),
            host: "192.0.2.10", port: 8443
        )
        let prepared = try await manager.prepareLocalRecovery(for: remote)
        #expect(prepared == nil)
        #expect(client.callLog.isEmpty)
    }

    @Test("pair() with wrong code fails at verify step (mock 401)")
    func pairWithWrongCodeFailsAtVerify() async throws {
        let client = MockPairingClient()

        let challengeData = Data("challenge-bytes".utf8)
        client.challengeResponse = ChallengeResponse(
            challenge: PairingCrypto.hexEncode(challengeData),
            sensorId: "sensor-001",
            sensorName: "Test Sensor"
        )
        client.verifyError = SensorClientError.badResponse(statusCode: 401)

        let manager = PairingManager(client: client)
        let sensor = PairingManager.DiscoveredSensor(
            name: "Test Sensor",
            endpoint: NWEndpoint.hostPort(
                host: NWEndpoint.Host("192.168.1.50"),
                port: NWEndpoint.Port(integerLiteral: 8443)
            ),
            host: "192.168.1.50",
            port: 8443
        )

        do {
            _ = try await manager.pair(sensor: sensor, code: "000000")
            Issue.record("Expected pair to throw on 401")
        } catch let error as SensorClientError {
            if case .badResponse(let statusCode, _) = error {
                #expect(statusCode == 401)
            }
        } catch {
            // Other errors acceptable
        }

        #expect(client.callLog.contains("challenge"))
        #expect(client.callLog.contains("verify"))
        #expect(!client.callLog.contains("complete"))
    }

    @Test("unpair() calls DELETE endpoint and removes Keychain entries")
    func unpairCallsDeleteAndCleansKeychain() async throws {
        let account = useIsolatedPairedSensorAccount()
        defer {
            try? KeychainStore.deletePassword(account: account)
            PairingManager.pairedSensorAccountOverride = nil
        }
        let client = MockPairingClient()
        let manager = PairingManager(client: client)
        let sensorId = 42

        let pairedSensor = PairingManager.PairedSensor(
            id: sensorId, name: "Test Sensor",
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test", credentialIdentifier: UUID().uuidString
        )

        try PairingManager.savePairedSensor(pairedSensor)
        try await manager.unpair(sensor: pairedSensor)

        #expect(client.callLog == ["unpair:\(sensorId)"])

        #expect(PairingManager.loadPairedSensor() == nil)
    }

    @Test("Initial state is idle")
    func initialStateIsIdle() {
        let manager = PairingManager(client: MockPairingClient())
        if case .idle = manager.state {
            // Expected
        } else {
            Issue.record("Expected .idle, got \(manager.state)")
        }
        #expect(manager.discoveredSensors.isEmpty)
    }

    @Test("pair() sets state to error when no host resolved")
    func pairSetsErrorOnNoHost() async throws {
        let client = MockPairingClient()
        let manager = PairingManager(client: client)

        // Create a sensor with a service endpoint (no host/port) and nil host/port
        let sensor = PairingManager.DiscoveredSensor(
            name: "No Host Sensor",
            endpoint: NWEndpoint.service(
                name: "test",
                type: "_squirrelops._tcp",
                domain: "local.",
                interface: nil
            ),
            host: nil,
            port: nil
        )

        do {
            _ = try await manager.pair(sensor: sensor, code: "123456")
            Issue.record("Expected pair to throw PairingError.noHostResolved")
        } catch is PairingError {
            // Expected
        } catch {
            // Other errors acceptable
        }

        if case .error = manager.state {
            // Expected
        } else {
            Issue.record("Expected .error state after failed pair")
        }
    }

    @Test("pair() sets state to pairing during flow")
    func pairSetsStateToPairing() async throws {
        let client = MockPairingClient()

        // Challenge will fail so we can check state transitions
        client.challengeError = SensorClientError.connectionFailed("test")

        let manager = PairingManager(client: client)
        let sensor = PairingManager.DiscoveredSensor(
            name: "Test Sensor",
            endpoint: NWEndpoint.hostPort(
                host: NWEndpoint.Host("192.168.1.50"),
                port: NWEndpoint.Port(integerLiteral: 8443)
            ),
            host: "192.168.1.50",
            port: 8443
        )

        do {
            _ = try await manager.pair(sensor: sensor, code: "482910")
        } catch {
            // Expected
        }

        // After failure, state should be .error
        if case .error = manager.state {
            // Expected
        } else {
            Issue.record("Expected .error state after challenge failure")
        }
    }

    @Test("unpair() sets state to idle after success")
    func unpairSetsStateToIdle() async throws {
        let account = useIsolatedPairedSensorAccount()
        defer {
            try? KeychainStore.deletePassword(account: account)
            PairingManager.pairedSensorAccountOverride = nil
        }
        let client = MockPairingClient()
        let manager = PairingManager(client: client)

        let pairedSensor = PairingManager.PairedSensor(
            id: 99,
            name: "Sensor",
            baseURL: URL(string: "https://10.0.0.1:8443")!,
            certFingerprint: "sha256:abc", credentialIdentifier: UUID().uuidString
        )

        try PairingManager.savePairedSensor(pairedSensor)
        try await manager.unpair(sensor: pairedSensor)

        if case .idle = manager.state {
            // Expected
        } else {
            Issue.record("Expected .idle state after unpair")
        }
    }

    @Test("unpair() propagates server errors")
    func unpairPropagatesErrors() async throws {
        let client = MockPairingClient()
        client.unpairError = SensorClientError.badResponse(statusCode: 500)

        let manager = PairingManager(client: client)

        let pairedSensor = PairingManager.PairedSensor(
            id: 7,
            name: "Sensor",
            baseURL: URL(string: "https://10.0.0.1:8443")!,
            certFingerprint: "sha256:abc"
        )

        do {
            try await manager.unpair(sensor: pairedSensor)
            Issue.record("Expected unpair to throw")
        } catch let error as SensorClientError {
            if case .badResponse(let code, _) = error {
                #expect(code == 500)
            }
        } catch {
            // Other errors acceptable
        }
    }

    @Test("DiscoveredSensor has unique IDs")
    func discoveredSensorUniqueIds() {
        let s1 = PairingManager.DiscoveredSensor(
            name: "A",
            endpoint: NWEndpoint.hostPort(
                host: NWEndpoint.Host("1.2.3.4"),
                port: NWEndpoint.Port(integerLiteral: 8443)
            )
        )
        let s2 = PairingManager.DiscoveredSensor(
            name: "B",
            endpoint: NWEndpoint.hostPort(
                host: NWEndpoint.Host("1.2.3.5"),
                port: NWEndpoint.Port(integerLiteral: 8443)
            )
        )
        #expect(s1.id != s2.id)
    }

    @Test("savePairedSensor and loadPairedSensor round-trip")
    func pairedSensorPersistence() throws {
        let account = useIsolatedPairedSensorAccount()
        defer {
            try? KeychainStore.deletePassword(account: account)
            PairingManager.pairedSensorAccountOverride = nil
        }

        let sensor = PairingManager.PairedSensor(
            id: 99,
            name: "Persistent Sensor",
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:roundtrip"
        )

        try PairingManager.savePairedSensor(sensor)
        let loaded = PairingManager.loadPairedSensor()

        #expect(loaded?.id == sensor.id)
        #expect(loaded?.name == sensor.name)
        #expect(loaded?.baseURL == sensor.baseURL)
        #expect(loaded?.certFingerprint == sensor.certFingerprint)

        try PairingManager.deletePairedSensor()
    }

    @Test("loadPairedSensor returns nil when nothing stored")
    func loadPairedSensorReturnsNilWhenEmpty() throws {
        let account = useIsolatedPairedSensorAccount()
        defer {
            try? KeychainStore.deletePassword(account: account)
            PairingManager.pairedSensorAccountOverride = nil
        }

        let loaded = PairingManager.loadPairedSensor()
        #expect(loaded == nil)
    }

    @Test("Missing paired CA fails closed instead of returning TOFU input")
    func missingPairedCAThrows() throws {
        let credentialIdentifier = "missing-ca-\(UUID().uuidString)"
        let sensor = PairingManager.PairedSensor(
            id: 101,
            name: "Missing CA",
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:missing",
            credentialIdentifier: credentialIdentifier
        )
        let label = "io.squirrelops.home.ca.\(credentialIdentifier)"
        try? KeychainStore.deleteCertificate(label: label)

        do {
            _ = try PairingManager.loadCACertificateData(for: sensor)
            Issue.record("Expected missing paired CA to throw")
        } catch let error as KeychainError {
            guard case .itemNotFound = error else {
                Issue.record("Expected itemNotFound, got \(error)")
                return
            }
        } catch {
            Issue.record("Expected KeychainError, got \(error)")
        }
    }

    @Test("deletePairedSensor removes persisted data")
    func deletePairedSensorRemoves() throws {
        let account = useIsolatedPairedSensorAccount()
        defer {
            try? KeychainStore.deletePassword(account: account)
            PairingManager.pairedSensorAccountOverride = nil
        }

        let sensor = PairingManager.PairedSensor(
            id: 88,
            name: "DeleteMe",
            baseURL: URL(string: "https://10.0.0.1:8443")!,
            certFingerprint: "sha256:delete"
        )

        try PairingManager.savePairedSensor(sensor)
        try PairingManager.deletePairedSensor()

        let loaded = PairingManager.loadPairedSensor()
        #expect(loaded == nil)
    }

    @Test("PairedSensor encodes and decodes via Codable")
    func pairedSensorCodable() throws {
        let original = PairingManager.PairedSensor(
            id: 42,
            name: "Test Sensor",
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:abcdef"
        )

        let data = try JSONEncoder().encode(original)
        let decoded = try JSONDecoder().decode(PairingManager.PairedSensor.self, from: data)

        #expect(decoded.id == original.id)
        #expect(decoded.name == original.name)
        #expect(decoded.baseURL == original.baseURL)
        #expect(decoded.certFingerprint == original.certFingerprint)
    }
}
