import Foundation
import Testing

@testable import SquirrelOpsHome

// MARK: - Mock SensorClient

final class MockSensorClient: SensorClientProtocol, @unchecked Sendable {
    private let lock = NSLock()

    private var _requestedEndpoints: [String] = []
    var requestedEndpoints: [String] {
        lock.withLock { _requestedEndpoints }
    }

    private var _statusEventSeq = 0
    var statusEventSeq: Int {
        get { lock.withLock { _statusEventSeq } }
        set { lock.withLock { _statusEventSeq = newValue } }
    }

    private var _statusAPIProtocolVersion: Int? = 2
    var statusAPIProtocolVersion: Int? {
        get { lock.withLock { _statusAPIProtocolVersion } }
        set { lock.withLock { _statusAPIProtocolVersion = newValue } }
    }

    private var _shouldFail = false
    var shouldFail: Bool {
        get { lock.withLock { _shouldFail } }
        set { lock.withLock { _shouldFail = newValue } }
    }

    /// Per-endpoint error overrides. Key is the endpoint path (e.g. "/system/status").
    private var _endpointErrors: [String: SensorClientError] = [:]
    func setError(_ error: SensorClientError, for path: String) {
        lock.withLock { _endpointErrors[path] = error }
    }

    /// Fail this many health checks, then answer normally: a sensor that
    /// starts listening between two requests.
    private var _healthFailuresRemaining = 0
    var healthFailuresRemaining: Int {
        get { lock.withLock { _healthFailuresRemaining } }
        set { lock.withLock { _healthFailuresRemaining = newValue } }
    }

    func request<T: Decodable>(_ endpoint: Endpoint) async throws -> T {
        lock.withLock { _requestedEndpoints.append(endpoint.path) }

        if let error = lock.withLock({ _endpointErrors[endpoint.path] }) {
            throw error
        }
        if T.self == HealthResponse.self {
            let fail = lock.withLock { () -> Bool in
                guard _healthFailuresRemaining > 0 else { return false }
                _healthFailuresRemaining -= 1
                return true
            }
            if fail {
                throw SensorClientError.connectionFailed("Could not connect to the server.")
            }
        }
        if lock.withLock({ _shouldFail }) {
            throw SensorClientError.connectionFailed("Mock connection failure")
        }

        if T.self == HealthResponse.self {
            return HealthResponse(sensorId: "test-sensor", uptimeSeconds: 100.0) as! T
        }
        if T.self == StatusResponse.self {
            let eventSeq = statusEventSeq
            let protocolField = statusAPIProtocolVersion.map {
                "\"api_protocol_version\": \($0),"
            } ?? ""
            let data = Data(
                """
                {
                  "version": "1.1.4",
                  \(protocolField)
                  "profile": "standard",
                  "learning_mode": false,
                  "device_count": 5,
                  "decoy_count": 2,
                  "alert_count": 3,
                  "event_seq": \(eventSeq)
                }
                """.utf8
            )
            return try JSONDecoder().decode(StatusResponse.self, from: data) as! T
        }
        if T.self == ResourceProfileResponse.self {
            return ResourceProfileResponse(
                profile: "standard",
                scanIntervalSeconds: 300,
                maxDecoys: 8,
                llmClassification: "cloud_llm",
                scoutIntervalMinutes: 60,
                maxMimicDecoys: 10,
                maxVirtualIPs: 10,
                totalDecoyCapacity: 18
            ) as! T
        }
        if T.self == PaginatedDevices.self {
            return PaginatedDevices(items: [], total: 0, limit: 50, offset: 0) as! T
        }
        if T.self == PaginatedAlerts.self {
            return PaginatedAlerts(items: [], total: 0, limit: 50, offset: 0) as! T
        }
        if T.self == DecoyListResponse.self {
            return DecoyListResponse(items: []) as! T
        }
        if T.self == LearningStatusResponse.self {
            return LearningStatusResponse(enabled: false, hoursElapsed: 48, hoursTotal: 48, phase: "complete") as! T
        }
        throw SensorClientError.decodingFailed
    }

    func request(_ endpoint: Endpoint) async throws {
        lock.withLock { _requestedEndpoints.append(endpoint.path) }
        if lock.withLock({ _shouldFail }) {
            throw SensorClientError.connectionFailed("Mock connection failure")
        }
    }
}

// MARK: - Mock WebSocketManager

final class MockWSManager: WebSocketManagerProtocol, @unchecked Sendable {
    private let lock = NSLock()

    private var _isConnected = false
    var isConnected: Bool { lock.withLock { _isConnected } }

    private var _lastSeq = 0
    var lastSeq: Int { lock.withLock { _lastSeq } }

    private var _authSent = false
    var authSent: Bool { lock.withLock { _authSent } }

    private var _replaySent = false
    var replaySent: Bool { lock.withLock { _replaySent } }

    private var _requestedReplaySeq: Int?
    var requestedReplaySeq: Int? { lock.withLock { _requestedReplaySeq } }

    var framesToDeliver: [WSFrame] = []
    /// When set, the stream ends after the queued frames, which the service
    /// treats as a lost connection.
    var finishStreamAfterFrames = false

    func connect() { lock.withLock { _isConnected = true } }
    func disconnect() { lock.withLock { _isConnected = false } }

    func sendAuth(certFingerprint: String?, token: String?) async throws {
        lock.withLock { _authSent = true }
    }

    func requestReplay(sinceSeq: Int) async throws {
        lock.withLock {
            _replaySent = true
            _requestedReplaySeq = sinceSeq
        }
    }

    func receiveMessages() -> AsyncStream<WSFrame> {
        let frames = framesToDeliver
        return AsyncStream { continuation in
            for frame in frames { continuation.yield(frame) }
            // A live WebSocket remains open after replay completes. Individual
            // tests disconnect the service, which cancels the consumer task.
            if finishStreamAfterFrames { continuation.finish() }
        }
    }
}

// MARK: - Tests

@Suite("Sensor Connection Service")
struct ConnectionServiceTests {

    @Test("Initial state is disconnected")
    func initialStateIsDisconnected() {
        let service = SensorConnectionService(
            sensorClient: MockSensorClient(),
            webSocketManager: MockWSManager(),
            onEvent: { _ in }
        )
        #expect(service.state == .disconnected)
        #expect(service.lastError == nil)
    }

    @Test("Connect transitions to live state")
    func connectTransitionsToLive() async throws {
        let client = MockSensorClient()
        let wsManager = MockWSManager()
        wsManager.framesToDeliver = [.replayComplete(lastSeq: 0)]

        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            onEvent: { _ in }
        )
        defer { service.disconnect() }

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(service.state == .live)
        #expect(client.requestedEndpoints.contains("/system/health"))
        #expect(client.requestedEndpoints.contains("/system/status"))
        #expect(client.requestedEndpoints.contains("/system/profile"))
        #expect(client.requestedEndpoints.contains("/devices"))
        #expect(client.requestedEndpoints.contains("/alerts"))
        #expect(client.requestedEndpoints.contains("/decoys"))
        #expect(wsManager.authSent == true)
        #expect(wsManager.replaySent == true)
    }

    @Test("Protocol mismatch is terminal and never starts WebSocket")
    func protocolMismatchIsRejected() async {
        let client = MockSensorClient()
        client.statusAPIProtocolVersion = 1
        let wsManager = MockWSManager()
        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            onEvent: { _ in }
        )

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(service.state == .incompatible)
        #expect(service.lastError?.contains("protocol 1") == true)
        #expect(wsManager.isConnected == false)
    }

    @Test("Missing protocol contract is rejected as a pre-2 sensor")
    func missingProtocolIsRejected() async {
        let client = MockSensorClient()
        client.statusAPIProtocolVersion = nil
        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: MockWSManager(),
            onEvent: { _ in }
        )

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(service.state == .incompatible)
        #expect(service.lastError?.contains("predates") == true)
    }

    @Test("Initial REST snapshot replays only events after its server cursor")
    func initialSnapshotUsesServerEventCursor() async {
        let client = MockSensorClient()
        client.statusEventSeq = 9_876
        let wsManager = MockWSManager()
        wsManager.framesToDeliver = [.replayComplete(lastSeq: 9_876)]
        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            onEvent: { _ in }
        )
        defer { service.disconnect() }

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(wsManager.requestedReplaySeq == 9_876)
    }

    @Test("Failed health check sets state to disconnected with error")
    func failedHealthCheckSetsError() async {
        let client = MockSensorClient()
        client.shouldFail = true
        let wsManager = MockWSManager()

        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            onEvent: { _ in }
        )

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(service.state == .disconnected)
        #expect(service.lastError != nil)
    }

    @Test("A reachable local sensor cannot invalidate a remote pairing")
    @MainActor
    func remoteHealthFailureKeepsPairing() async {
        let client = MockSensorClient()
        client.shouldFail = true
        let appState = AppState()
        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: MockWSManager(),
            appState: appState,
            localSensorProbe: { true },
            onEvent: { _ in }
        )

        await service.connect(
            baseURL: URL(string: "https://10.0.0.1:8443")!,
            certFingerprint: "sha256:stale"
        )

        defer { service.disconnect() }
        #expect(service.state == .disconnected)
        #expect(appState.connectionState == .disconnected)
        #expect(client.requestedEndpoints.filter { $0 == "/system/health" }.count == 1)
    }

    @Test("A sensor that starts listening during the local probe is not a pairing mismatch")
    @MainActor
    func sensorStartingDuringProbeConnects() async {
        let client = MockSensorClient()
        client.healthFailuresRemaining = 1
        let wsManager = MockWSManager()
        wsManager.framesToDeliver = [.replayComplete(lastSeq: 0)]
        let appState = AppState()
        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            appState: appState,
            localSensorProbe: { true },
            onEvent: { _ in }
        )
        defer { service.disconnect() }

        await service.connect(
            baseURL: URL(string: "https://127.0.0.1:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(service.state == .live, "state \(service.state), error \(service.lastError ?? "none")")
        #expect(client.requestedEndpoints.filter { $0 == "/system/health" }.count == 2)
    }

    @Test("A reachable local sensor that still refuses the pairing requires re-pair")
    @MainActor
    func persistentMismatchStillRequiresRepair() async {
        let client = MockSensorClient()
        client.healthFailuresRemaining = 2
        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: MockWSManager(),
            localSensorProbe: { true },
            onEvent: { _ in }
        )

        await service.connect(
            baseURL: URL(string: "https://127.0.0.1:8443")!,
            certFingerprint: "sha256:stale"
        )

        #expect(service.state == .authFailed)
    }

    @Test("A sensor on this Mac is retried every 3 seconds, a remote one every 30")
    func reconnectDelayFollowsLocation() {
        #expect(SensorConnectionService.reconnectDelaySeconds(for: URL(string: "https://127.0.0.1:8443")!) == 3)
        #expect(SensorConnectionService.reconnectDelaySeconds(for: URL(string: "https://localhost:8443")!) == 3)
        #expect(SensorConnectionService.reconnectDelaySeconds(for: URL(string: "https://[::1]:8443")!) == 3)
        #expect(SensorConnectionService.reconnectDelaySeconds(for: URL(string: "https://192.0.2.10:8443")!) == 30)
    }

    @Test("A live stream with another path gets one quick reconnect before normal backoff")
    func alternateRouteReconnect() {
        let sensor = URL(string: "https://192.0.2.10:8443")!
        #expect(SensorConnectionService.reconnectDelaySeconds(for: sensor, tryAlternate: true) == 1)
        #expect(SensorConnectionService.reconnectDelaySeconds(for: sensor) == 30)
    }

    @Test("Disconnect sets state to disconnected")
    func disconnectSetsState() async {
        let client = MockSensorClient()
        let wsManager = MockWSManager()
        wsManager.framesToDeliver = [.replayComplete(lastSeq: 0)]

        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            onEvent: { _ in }
        )

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )
        #expect(service.state == .live)

        service.disconnect()
        #expect(service.state == .disconnected)
    }

    @Test("Connect populates AppState with sync data")
    @MainActor
    func connectPopulatesAppState() async {
        let client = MockSensorClient()
        let wsManager = MockWSManager()
        wsManager.framesToDeliver = [.replayComplete(lastSeq: 0)]
        let appState = AppState()

        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            appState: appState,
            onEvent: { _ in }
        )
        defer { service.disconnect() }

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(appState.sensorInfo != nil)
        #expect(appState.sensorInfo?.version == "1.1.4")
        #expect(appState.systemStatus != nil)
        #expect(appState.resourceProfile?.totalDecoyCapacity == 18)
        #expect(appState.connectionState == .live)
    }

    @Test("Alert collection failure does not hide version or disconnect")
    @MainActor
    func alertCollectionFailureKeepsAuthenticatedStatus() async {
        let client = MockSensorClient()
        client.setError(
            .connectionFailed("history is slow"),
            for: "/alerts"
        )
        let wsManager = MockWSManager()
        wsManager.framesToDeliver = [.replayComplete(lastSeq: 0)]
        let appState = AppState()
        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            appState: appState,
            onEvent: { _ in }
        )
        defer { service.disconnect() }

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(service.state == .live)
        #expect(appState.sensorInfo?.version == "1.1.4")
        #expect(appState.systemStatus?.deviceCount == 5)
        #expect(appState.alerts.isEmpty)
    }

    @Test("Disconnect updates AppState connectionState")
    @MainActor
    func disconnectUpdatesAppState() async {
        let client = MockSensorClient()
        let wsManager = MockWSManager()
        wsManager.framesToDeliver = [.replayComplete(lastSeq: 0)]
        let appState = AppState()

        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            appState: appState,
            onEvent: { _ in }
        )

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )
        #expect(appState.connectionState == .live)

        service.disconnect()
        await Task.yield()
        #expect(appState.connectionState == .disconnected)
    }

    @Test("Client certificate refusal during sync is terminal, unlike connectivity or server trust errors")
    @MainActor
    func refusedClientCertificate() async {
        for code in [URLError.Code.clientCertificateRequired, .clientCertificateRejected,
                     .serverCertificateUntrusted, .timedOut] {
            let client = MockSensorClient()
            client.setError(.transport(URLError(code)), for: "/system/status")
            let ws = MockWSManager()
            let state = AppState()
            let service = SensorConnectionService(sensorClient: client, webSocketManager: ws,
                                                  appState: state, onEvent: { _ in })
            await service.connect(baseURL: URL(string: "https://192.0.2.21:8443")!, certFingerprint: "test")
            let rejected = code == .clientCertificateRequired || code == .clientCertificateRejected
            #expect(state.connectionState == (rejected ? .authFailed : .disconnected))
            #expect(!ws.authSent)
            service.disconnect()
        }
    }

    @Test("403 on status transitions to authFailed, not disconnected")
    @MainActor
    func authFailedOn403() async {
        let client = MockSensorClient()
        client.setError(.badResponse(statusCode: 403), for: "/system/status")
        let wsManager = MockWSManager()
        let appState = AppState()

        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            appState: appState,
            onEvent: { _ in }
        )

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(service.state == .authFailed)
        #expect(appState.connectionState == .authFailed)
        #expect(service.lastError == "Pairing credentials rejected by sensor")
        // WebSocket should NOT have been set up
        #expect(wsManager.authSent == false)
    }

    @Test("Connect fetches learning status during sync")
    func connectFetchesLearning() async throws {
        let client = MockSensorClient()
        let wsManager = MockWSManager()
        wsManager.framesToDeliver = [.replayComplete(lastSeq: 0)]

        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            onEvent: { _ in }
        )
        defer { service.disconnect() }

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(client.requestedEndpoints.contains("/system/learning"))
    }

    @Test("Connect populates AppState learningStatus")
    @MainActor
    func connectPopulatesLearningStatus() async {
        let client = MockSensorClient()
        let wsManager = MockWSManager()
        wsManager.framesToDeliver = [.replayComplete(lastSeq: 0)]
        let appState = AppState()

        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            appState: appState,
            onEvent: { _ in }
        )
        defer { service.disconnect() }

        await service.connect(
            baseURL: URL(string: "https://192.168.1.50:8443")!,
            certFingerprint: "sha256:test"
        )

        #expect(appState.learningStatus != nil)
    }
}

@Suite("DisconnectAlert")
struct DisconnectAlertTests {

    @Test("Synthetic disconnect alert has correct properties")
    @MainActor
    func syntheticAlertProperties() {
        let alert = SensorConnectionService.makeDisconnectAlert()
        #expect(alert.severity == "medium")
        #expect(alert.alertType == "system.sensor_offline")
        #expect(alert.title == "Sensor Disconnected")
        #expect(alert.id < 0)
        #expect(alert.readAt == nil)
    }

    @Test("Synthetic disconnect alerts have unique IDs")
    @MainActor
    func syntheticAlertUniqueIds() {
        let alert1 = SensorConnectionService.makeDisconnectAlert()
        let alert2 = SensorConnectionService.makeDisconnectAlert()
        #expect(alert1.id != alert2.id)
    }
}


// MARK: - Offline alert delivery

/// Collects what the service hands to the out-of-band delivery hook.
private final class OfflineDeliveryRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var _alerts: [AlertSummary] = []
    var alerts: [AlertSummary] { lock.withLock { _alerts } }
    func record(_ alert: AlertSummary) { lock.withLock { _alerts.append(alert) } }
}

@MainActor
private func waitUntil(timeout: Duration = .seconds(3), _ condition: @MainActor () -> Bool) async {
    let deadline = ContinuousClock.now + timeout
    while !condition() && ContinuousClock.now < deadline {
        try? await Task.sleep(for: .milliseconds(20))
    }
}

@Suite("Offline alert out of band")
struct OfflineAlertOutOfBandTests {

    @Test("Never-connected outage is Medium and goes to Notification Center and the delivery hook")
    @MainActor
    func neverConnectedIsMedium() async {
        let client = MockSensorClient()
        client.shouldFail = true
        let appState = AppState()
        let notified = OfflineDeliveryRecorder()
        let delivered = OfflineDeliveryRecorder()
        appState.onAlertNotificationsRequested = { alerts in alerts.forEach(notified.record) }

        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: MockWSManager(),
            appState: appState,
            offlineAlertDelay: .milliseconds(50),
            offlineDelivery: { alert in delivered.record(alert) },
            onEvent: { _ in }
        )
        defer { service.disconnect() }

        await service.connect(baseURL: URL(string: "https://192.168.1.50:8443")!, certFingerprint: "sha256:test")
        #expect(service.state == .disconnected)

        await waitUntil { !delivered.alerts.isEmpty }

        let alert = appState.alerts.first { $0.alertType == "system.sensor_offline" }
        #expect(alert?.severity == "medium")
        #expect(notified.alerts.map(\.id) == [alert?.id])
        #expect(delivered.alerts.map(\.id) == [alert?.id])
    }

    @Test("Losing a live sensor is High")
    @MainActor
    func previouslyLiveIsHigh() async {
        let client = MockSensorClient()
        let wsManager = MockWSManager()
        wsManager.framesToDeliver = [.replayComplete(lastSeq: 0)]
        wsManager.finishStreamAfterFrames = true
        let appState = AppState()
        let delivered = OfflineDeliveryRecorder()

        let service = SensorConnectionService(
            sensorClient: client,
            webSocketManager: wsManager,
            appState: appState,
            offlineAlertDelay: .milliseconds(50),
            offlineDelivery: { alert in delivered.record(alert) },
            onEvent: { _ in }
        )
        defer { service.disconnect() }

        await service.connect(baseURL: URL(string: "https://192.168.1.50:8443")!, certFingerprint: "sha256:test")
        // The stream ends right after replay, which the listener treats as a lost connection.
        await waitUntil { !delivered.alerts.isEmpty }

        #expect(service.state == .disconnected)
        #expect(delivered.alerts.first?.severity == "high")
        #expect(appState.alerts.first { $0.alertType == "system.sensor_offline" }?.severity == "high")
    }

    @Test("A reconnect attempt in flight at the deadline still raises the alert")
    @MainActor
    func connectingAtDeadlineStillAlerts() async {
        // Reconnects run every 30 s and a health check can be mid-flight when the
        // five-minute timer fires. The old guard required exactly .disconnected
        // and silently dropped the alert for the rest of the outage.
        #expect(SensorConnectionService.isOffline(.connecting))
        #expect(SensorConnectionService.isOffline(.disconnected))
        #expect(!SensorConnectionService.isOffline(.live))
        #expect(!SensorConnectionService.isOffline(.authFailed))
        #expect(!SensorConnectionService.isOffline(.incompatible))
    }

    @Test("Synthetic alert severity follows prior connectivity")
    @MainActor
    func syntheticSeverity() {
        #expect(SensorConnectionService.makeDisconnectAlert(previouslyConnected: false).severity == "medium")
        #expect(SensorConnectionService.makeDisconnectAlert(previouslyConnected: true).severity == "high")
        #expect(SensorConnectionService.makeDisconnectAlert().severity == "medium")
    }
}
