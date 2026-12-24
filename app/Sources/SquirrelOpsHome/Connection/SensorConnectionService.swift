import Foundation

// MARK: - Protocol Abstractions

/// Protocol for SensorClient functionality needed by SensorConnectionService.
public protocol SensorClientProtocol: Sendable {
    func request<T: Decodable>(_ endpoint: Endpoint) async throws -> T
    func request(_ endpoint: Endpoint) async throws
}

extension SensorClient: SensorClientProtocol {}

/// Protocol for WebSocketManager functionality needed by SensorConnectionService.
public protocol WebSocketManagerProtocol: Sendable {
    var isConnected: Bool { get }
    var lastSeq: Int { get }
    func connect()
    func disconnect()
    func sendAuth(certFingerprint: String?, token: String?) async throws
    func requestReplay(sinceSeq: Int) async throws
    func receiveMessages() -> AsyncStream<WSFrame>
}

extension WebSocketManager: WebSocketManagerProtocol {}

// MARK: - SensorConnectionService

/// All public methods must be called from the main actor.
/// Full @MainActor isolation deferred to Phase 3 (protocol conformances cross actor boundaries).
@Observable
public final class SensorConnectionService: @unchecked Sendable {

    // MARK: - Public Properties

    public private(set) var state: ConnectionState = .disconnected
    public private(set) var lastError: String?

    // MARK: - Private Properties

    private let sensorClient: any SensorClientProtocol
    var remoteRoute: MacSensorRoute? { (sensorClient as? SensorClient)?.route }
    func shouldReturnToLAN() async -> Bool {
        guard let client = sensorClient as? SensorClient, let route = client.route else { return false }
        return await route.shouldReturnToLAN(session: client.session)
    }

    private var usingLAN: Bool {
        guard let route = remoteRoute else { return true }
        return route.current == route.lan
    }
    private let webSocketManager: any WebSocketManagerProtocol
    private let appState: AppState?
    private let localSensorProbe: @Sendable () async -> Bool
    private let onEvent: @Sendable (WSFrame) -> Void
    /// How long an outage lasts before the app raises its own alert.
    private let offlineAlertDelay: Duration
    /// Out-of-band delivery for the one alert the sensor cannot send about itself.
    private let offlineDelivery: @Sendable (AlertSummary) async -> Void
    /// Whether this session has ever reached `.live`. Losing a sensor that was
    /// working is High; never finding one is Medium.
    private var hasBeenLive = false
    private var reconnectTask: Task<Void, Never>?
    private var listenTask: Task<Void, Never>?
    private var learningPollTask: Task<Void, Never>?
    private var disconnectAlertTask: Task<Void, Never>?
    private var reconnectAttempts: Int = 0
    private var baseURL: URL?
    private var certFingerprint: String?

    // MARK: - Init

    public init(
        sensorClient: any SensorClientProtocol,
        webSocketManager: any WebSocketManagerProtocol,
        appState: AppState? = nil,
        localSensorProbe: @escaping @Sendable () async -> Bool = { false },
        offlineAlertDelay: Duration = .seconds(300),
        offlineDelivery: @escaping @Sendable (AlertSummary) async -> Void = { _ in },
        onEvent: @escaping @Sendable (WSFrame) -> Void
    ) {
        self.sensorClient = sensorClient
        self.webSocketManager = webSocketManager
        self.appState = appState
        self.localSensorProbe = localSensorProbe
        self.offlineAlertDelay = offlineAlertDelay
        self.offlineDelivery = offlineDelivery
        self.onEvent = onEvent
    }

    // MARK: - Disconnect Alert

    @MainActor private static var syntheticIdCounter: Int = -1

    /// Creates a synthetic "Sensor Disconnected" alert. It is local to the app
    /// (the sensor cannot report its own absence) and is also what the app
    /// hands to out-of-band delivery.
    @MainActor public static func makeDisconnectAlert(previouslyConnected: Bool = false) -> AlertSummary {
        let id = syntheticIdCounter
        syntheticIdCounter -= 1
        return AlertSummary(
            id: id,
            incidentId: nil,
            alertType: "system.sensor_offline",
            severity: previouslyConnected ? "high" : "medium",
            title: "Sensor Disconnected",
            sourceIp: nil,
            readAt: nil,
            actionedAt: nil,
            createdAt: ISO8601DateFormatter().string(from: Date()),
            alertCount: nil
        )
    }

    // MARK: - Connection Lifecycle

    public func connect(baseURL: URL, certFingerprint: String) async {
        guard !Task.isCancelled else { return }
        self.baseURL = baseURL
        self.certFingerprint = certFingerprint
        lastError = nil

        state = .connecting
        await syncStateAsync()
        guard !Task.isCancelled else { return }

        // Health check
        let health: HealthResponse
        var checkingLAN = true
        do {
            if let client = sensorClient as? SensorClient {
                try await client.route?.prepare(session: client.session)
                try Task.checkCancellation()
            }
            checkingLAN = usingLAN
            health = try await sensorClient.request(.health)
            try Task.checkCancellation()
        } catch {
            guard !Task.isCancelled else { return }
            if checkingLAN, let failure = error as? SensorClientError, failure.rejectsPairing {
                await pairingRejected()
                return
            }
            if SensorWaitStatus.isLocal(baseURL), await localSensorProbe() {
                // A sensor that starts listening between the failed request
                // and the probe answers the probe too. Ask again with the
                // pairing before deciding it does not match.
                do {
                    let retried: HealthResponse = try await sensorClient.request(.health)
                    try Task.checkCancellation()
                    await continueConnecting(health: retried, certFingerprint: certFingerprint)
                    return
                } catch {
                    guard !Task.isCancelled else { return }
                }
                state = .authFailed
                lastError = "Stored pairing does not match the local sensor"
                await syncStateAsync()
                return
            }
            state = .disconnected
            lastError = "Health check failed: \(error.localizedDescription)"
            await syncStateAsync()
            scheduleReconnect()
            return
        }
        await continueConnecting(health: health, certFingerprint: certFingerprint)
    }

    private func pairingRejected() async {
        guard !Task.isCancelled else { return }
        state = .authFailed
        lastError = "Pairing credentials rejected by sensor"
        await syncStateAsync()
    }

    /// The rest of `connect` once the paired health check has answered.
    private func continueConnecting(health: HealthResponse, certFingerprint: String) async {
        state = .connected
        await syncStateAsync()

        // Sync initial data
        state = .syncing
        await syncStateAsync()
        let status: StatusResponse
        let checkingLAN = usingLAN
        do {
            status = try await sensorClient.request(.status)
            try Task.checkCancellation()
        } catch let error as SensorClientError where checkingLAN && error.rejectsPairing {
            await pairingRejected()
            return
        } catch {
            guard !Task.isCancelled else { return }
            state = .disconnected
            lastError = "Initial sync failed: \(error.localizedDescription)"
            await syncStateAsync()
            scheduleReconnect()
            return
        }
        guard SensorAPICompatibility.supports(status.apiProtocolVersion) else {
            state = .incompatible
            lastError = SensorAPICompatibility.errorMessage(
                for: status.apiProtocolVersion
            )
            await syncStateAsync()
            return
        }

        // Apply authenticated version/status immediately. Bulk collections are
        // independent and must not keep Sensor Version blank (or disconnect the
        // app) when a large alert history is slow or one endpoint is degraded.
        let profile = await optionalRequest(
            .profile,
            as: ResourceProfileResponse.self
        )
        guard !Task.isCancelled else { return }
        await MainActor.run {
            guard !Task.isCancelled else { return }
            appState?.sensorInfo = HealthResponse(
                version: status.version ?? health.version,
                sensorId: health.sensorId,
                uptimeSeconds: health.uptimeSeconds
            )
            appState?.updateSystemStatus(status)
            if let profile {
                appState?.applyResourceProfile(profile)
            }
        }

        let learning = await optionalRequest(
            .learning,
            as: LearningStatusResponse.self
        )
        let decoys = await optionalRequest(
            .decoys,
            as: DecoyListResponse.self
        )
        let allDevices: [DeviceSummary]? = try? await fetchAllPages {
            [sensorClient] (offset: Int) -> PaginatedDevices in
            try await sensorClient.request(.devices(limit: 50, offset: offset))
        }
        // The status count communicates complete history. Load a bounded recent
        // page for the dashboard instead of blocking initial sync on thousands
        // of old alerts; export and clear operations still cover every row.
        let recentAlerts = await optionalRequest(
            .alerts(limit: 200, offset: 0),
            as: PaginatedAlerts.self
        )
        guard !Task.isCancelled else { return }
        await MainActor.run {
            guard !Task.isCancelled else { return }
            if let decoys {
                appState?.decoys = decoys.items
            }
            if let allDevices {
                appState?.devices = AppState.visibleDevices(
                    allDevices,
                    decoys: appState?.decoys ?? []
                )
            }
            if let recentAlerts {
                appState?.alerts = recentAlerts.items
            }
            if let learning {
                appState?.updateLearningStatus(learning)
            }
        }

        // Capture the stream's route before a disable can clear the saved
        // address and switch subsequent HTTP requests back to the LAN.
        guard !Task.isCancelled else { return }
        let streamWasRemote = !usingLAN
        do {
            webSocketManager.connect()
            try await webSocketManager.sendAuth(certFingerprint: certFingerprint, token: nil)
            try Task.checkCancellation()
            // A fresh app process has no in-memory WebSocket cursor. The
            // authenticated REST status response supplies a server high-water
            // mark captured before the collection snapshot, so replay covers
            // only concurrent changes instead of the complete event history.
            let replayCursor = status.eventSeq ?? webSocketManager.lastSeq
            try await webSocketManager.requestReplay(sinceSeq: replayCursor)
            try Task.checkCancellation()
        } catch {
            guard !Task.isCancelled else {
                webSocketManager.disconnect()
                return
            }
            state = .disconnected
            lastError = "WebSocket setup failed: \(error.localizedDescription)"
            await syncStateAsync()
            scheduleReconnect()
            return
        }

        // Go live
        state = .live
        hasBeenLive = true
        await syncStateAsync()
        disconnectAlertTask?.cancel()
        disconnectAlertTask = nil
        reconnectAttempts = 0
        guard !Task.isCancelled else { return }

        // Start learning progress polling if in learning mode
        if let learning = await MainActor.run(body: { appState?.learningStatus }),
           learning.enabled {
            startLearningPollIfNeeded()
        }

        listenTask = Task { [weak self] in
            guard let self else { return }
            let stream = self.webSocketManager.receiveMessages()
            for await frame in stream {
                guard !Task.isCancelled else { return }
                self.onEvent(frame)
            }
            // Stream ended — if we were still live, treat as disconnect
            if !Task.isCancelled && self.state == .live {
                self.state = .disconnected
                self.lastError = "WebSocket connection lost"
                self.syncState()
                self.scheduleReconnect(tryAlternate: streamWasRemote || self.remoteRoute?.saved != nil)
            }
        }
    }

    public func disconnect() {
        reconnectTask?.cancel()
        reconnectTask = nil
        listenTask?.cancel()
        listenTask = nil
        learningPollTask?.cancel()
        learningPollTask = nil
        disconnectAlertTask?.cancel()
        disconnectAlertTask = nil
        webSocketManager.disconnect()
        state = .disconnected
        lastError = nil
        reconnectAttempts = 0
        syncState()
    }

    // MARK: - Learning Poll

    private func startLearningPollIfNeeded() {
        learningPollTask?.cancel()
        learningPollTask = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(30))
                } catch { return }
                guard let self, self.state == .live else { return }
                do {
                    let learning: LearningStatusResponse = try await self.sensorClient.request(.learning)
                    guard !Task.isCancelled else { return }
                    await MainActor.run {
                        guard !Task.isCancelled else { return }
                        self.appState?.updateLearningStatus(learning)
                    }
                    if !learning.enabled {
                        return // Learning complete, stop polling
                    }
                } catch {
                    // Non-fatal — keep polling
                }
            }
        }
    }

    // MARK: - Pagination

    /// Best-effort collection fetch that still asks the generic client for the
    /// concrete wire model. Writing ``try? request`` directly into an optional
    /// local lets Swift infer ``T == Optional<Model>``, which strict clients
    /// cannot decode and which caused profile/learning/decoy state to vanish
    /// during an otherwise successful sync.
    private func optionalRequest<T: Decodable>(
        _ endpoint: Endpoint,
        as type: T.Type
    ) async -> T? {
        guard !Task.isCancelled else { return nil }
        do {
            let value: T = try await sensorClient.request(endpoint)
            return value
        } catch {
            return nil
        }
    }

    private func fetchAllPages<P: PaginatedResponse>(
        fetch: @Sendable (Int) async throws -> P
    ) async throws -> [P.Item] {
        var all: [P.Item] = []
        var offset = 0
        while true {
            try Task.checkCancellation()
            let page = try await fetch(offset)
            try Task.checkCancellation()
            all.append(contentsOf: page.pageItems)
            // A deletion between pages can leave the total ahead of the
            // returned items. An empty page cannot advance this cursor.
            if page.pageItems.isEmpty || offset + page.pageItems.count >= page.pageTotal {
                break
            }
            offset += page.pageItems.count
        }
        return all
    }

    // MARK: - State Sync

    /// Fire-and-forget variant for synchronous contexts (e.g. disconnect()).
    private func syncState() {
        guard let appState else { return }
        let currentState = state
        Task { @MainActor in
            appState.connectionState = currentState
        }
    }

    /// Awaitable variant for async contexts (e.g. connect()) — guarantees
    /// the MainActor write completes before returning.
    private func syncStateAsync() async {
        guard let appState, !Task.isCancelled else { return }
        let currentState = state
        await MainActor.run {
            guard !Task.isCancelled else { return }
            appState.connectionState = currentState
        }
    }

    // MARK: - Reconnection

    private func scheduleReconnect(tryAlternate: Bool = false) {
        guard let baseURL, let certFingerprint else { return }
        let delay = Self.reconnectDelaySeconds(for: baseURL, tryAlternate: tryAlternate)
        reconnectAttempts += 1
        reconnectTask = Task { [weak self, baseURL, certFingerprint] in
            do {
                try await Task.sleep(for: .seconds(delay))
            } catch { return }
            guard let self, !Task.isCancelled else { return }
            await self.connect(baseURL: baseURL, certFingerprint: certFingerprint)
        }

        // Start the outage timer if not already running. It is cancelled only
        // by going live or by an explicit disconnect, so one outage raises one
        // alert.
        if disconnectAlertTask == nil {
            disconnectAlertTask = Task { [weak self] in
                do {
                    try await self?.sleepForOfflineAlert()
                } catch { return }
                guard let self else { return }
                await self.raiseOfflineAlert()
            }
        }
    }

    private func sleepForOfflineAlert() async throws {
        try await Task.sleep(for: offlineAlertDelay)
    }

    /// States in which the sensor is not answering. A reconnect attempt that is
    /// mid-flight when the timer fires is still an outage; `authFailed` and
    /// `incompatible` mean the sensor answered and are not.
    static func isOffline(_ state: ConnectionState) -> Bool {
        switch state {
        case .disconnected, .connecting: return true
        case .connected, .syncing, .live, .authFailed, .incompatible: return false
        }
    }

    private func raiseOfflineAlert() async {
        guard Self.isOffline(state) else { return }
        let previouslyConnected = hasBeenLive
        let alert = await MainActor.run {
            let alert = SensorConnectionService.makeDisconnectAlert(previouslyConnected: previouslyConnected)
            self.appState?.addAlert(alert)
            // Same path WebSocket alerts take to Notification Center, so the
            // banner shows even when the window is closed.
            self.appState?.onAlertNotificationsRequested?([alert])
            return alert
        }
        await offlineDelivery(alert)
    }

    /// A lost live stream can have a working alternate path. Give it one
    /// early attempt. Failed connection attempts use the normal backoff.
    static func reconnectDelaySeconds(for baseURL: URL, tryAlternate: Bool = false) -> Int {
        if tryAlternate { return 1 }
        return SensorWaitStatus.isLocal(baseURL)
            ? Int(LocalSensorStartupPolicy.retryInterval.components.seconds)
            : 30
    }
}
