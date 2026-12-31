import Foundation

// MARK: - MenuBarStatus

public enum MenuBarStatus: Sendable, Equatable {
    case connected
    case alertsPresent
    case criticalAlert
    case disconnected
}

// MARK: - DashboardSection

public enum DashboardSection: String, CaseIterable, Identifiable, Sendable {
    case dashboard = "Dashboard"
    case devices = "Devices"
    case alerts = "Alerts"
    case decoys = "Decoys"
    case scouts = "Scouts"
    case settings = "Settings"

    public var id: Self { self }
}

// MARK: - SettingsAnchor

/// A Settings section another screen can open directly.
public enum SettingsAnchor: Hashable, Sendable {
    case routerGuard
}

// A save outlives the settings pane, but never transfers to another sensor.
// Only work submitted by an explicit edit enters this chain.
@MainActor
@Observable
final class SettingsWrites {
    var error: String?
    let ai = LLMConfigSaveCoordinator()
    private(set) var connection = UUID()

    func wentOffline() {
        connection = UUID()
    }

    @ObservationIgnored private var pending: Task<Void, Never>?

    @discardableResult
    func submit(_ operation: @escaping @MainActor () async -> Void) -> Task<Void, Never> {
        let previous = pending
        let task = Task { @MainActor in
            await previous?.value
            await operation()
        }
        pending = task
        return task
    }

    func waitForIdle() async {
        await ai.waitForIdle()
        await pending?.value
    }
}

// MARK: - AppState

@MainActor
@Observable
public final class AppState {

    public var connectionState: ConnectionState = .disconnected {
        didSet {
            if oldValue.isUsable && !connectionState.isUsable { settingsWrites.wentOffline() }
            updateSensorWait()
        }
    }
    /// When the current outage's first attempt failed; nil while the sensor
    /// answers or before any attempt failed. Reconnect attempts keep it.
    public private(set) var sensorWaitStartedAt: Date?
    /// Clock for `sensorWaitStartedAt`; replaced in tests.
    @ObservationIgnored
    var waitClock: () -> Date = { Date() }
    public var sensorInfo: HealthResponse?
    public var devices: [DeviceSummary] = []
    public var alerts: [AlertSummary] = [] {
        didSet {
            reconcileReviewedCriticalAlertRevisions()
        }
    }
    public var incidents: [IncidentDetail] = []
    public var decoys: [DecoySummary] = []
    public var systemStatus: StatusResponse?
    /// The router audit's latest report: the dashboard card's forwards, and
    /// the numbering every view uses to name internet connections.
    public var internetExposure: InternetExposureStatus?
    public var resourceProfile: ResourceProfileResponse?
    public var learningStatus: LearningStatusResponse?
    public var pairedSensor: PairingManager.PairedSensor?
    /// Per-decoy verification from `GET /system/self-test`.
    public var selfTestDetail: SelfTestDetail?
    /// How "Test from this Mac" binds its probe socket; replaced in tests.
    public var selfTestProbeSockets: any SelfTestProbeSocketFactory = BSDSelfTestProbeSocketFactory()
    /// True while a "Test from this Mac" run is in flight. One run at a time.
    public private(set) var isTestingFromThisMac = false
    // Reconnecting recreates the settings form. Keep only the tab selection,
    // never the previous form's credentials or unsaved changes.
    var settingsPage: SettingsPage = .general
    public var selectedDashboardSection: DashboardSection? = .dashboard {
        didSet { if selectedDashboardSection != .settings { settingsPage = .general } }
    }
    /// The Settings section to scroll to when Settings next appears.
    public private(set) var pendingSettingsAnchor: SettingsAnchor?

    /// Show Settings scrolled to the Router Guard section.
    public func openRouterGuardSettings() {
        pendingSettingsAnchor = .routerGuard
        selectedDashboardSection = .settings
    }

    /// The section Settings should reveal, cleared so it is revealed once.
    public func takePendingSettingsAnchor() -> SettingsAnchor? {
        defer { pendingSettingsAnchor = nil }
        return pendingSettingsAnchor
    }

    /// The active sensor client, set after connection. Views use this for actions.
    private(set) var clientGeneration = UUID()
    private(set) var settingsWrites = SettingsWrites()
    public var sensorClient: (any SensorClientProtocol)? {
        didSet {
            clientGeneration = UUID()
            settingsWrites = SettingsWrites()
        }
    }

    /// A persisted pairing can outlive readable Keychain credentials. Actions
    /// must fail normally in that state, while the repair banner stays usable.
    public func requireSensorClient() throws -> any SensorClientProtocol {
        guard let sensorClient else {
            throw SensorClientError.connectionFailed("Sensor is not connected. Check or repair pairing.")
        }
        return sensorClient
    }

    public var silenceUntil: Date?

    private struct CriticalAlertRevision: Hashable {
        let id: Int
        let createdAt: String
        let severity: String
        let title: String
        let sourceIp: String?
        let issueKey: String?
        let alertCount: Int?
        let deviceCount: Int?

        init(_ alert: AlertSummary) {
            id = alert.id
            createdAt = alert.createdAt
            severity = alert.severity
            title = alert.title
            sourceIp = alert.sourceIp
            issueKey = alert.issueKey
            alertCount = alert.alertCount
            deviceCount = alert.deviceCount
        }
    }

    /// Revisions the user chose to review without dismissing. A grouped alert
    /// that later changes count receives a new revision and can surface again.
    private var reviewedCriticalAlertRevisions: Set<CriticalAlertRevision> = []

    /// Per alert id, the sequence of the newest WebSocket alert event applied
    /// to `alerts`. `WSEventProcessor` skips an event at or below it: a
    /// replayed frame can arrive after a newer live one. Alert ids are never
    /// reused, so an entry holds until the history is cleared or the sensor
    /// session ends.
    /// An open alert card observes it to load the alert again.
    var appliedAlertEventSequences: [Int: Int] = [:]

    public var isSilenced: Bool {
        guard let until = silenceUntil else { return false }
        return until > Date()
    }

    public var isPaired: Bool { pairedSensor != nil }

    /// Closure called when the user requests re-pairing from the auth-failed banner.
    /// Set by App.swift to wire up credential cleanup and navigation.
    public var onRepairRequested: (() -> Void)?

    /// Called for newly inserted or materially revised live alerts. Initial
    /// REST synchronization intentionally does not call this hook.
    public var onAlertNotificationsRequested: (([AlertSummary]) -> Void)?

    /// True when the paired sensor runs on this Mac.
    public var isLocalSensor: Bool {
        pairedSensor.map { SensorWaitStatus.isLocal($0.baseURL) } ?? false
    }

    /// The waiting panel to show now, or nil when the sensor answered.
    public func sensorWaitStatus(now: Date) -> SensorWaitStatus? {
        SensorWaitStatus.make(
            state: connectionState,
            waitStartedAt: sensorWaitStartedAt,
            now: now,
            isLocalSensor: isLocalSensor
        )
    }

    private func updateSensorWait() {
        switch connectionState {
        case .disconnected:
            if sensorWaitStartedAt == nil {
                sensorWaitStartedAt = waitClock()
            }
        case .connecting:
            break
        case .connected, .syncing, .live, .authFailed, .incompatible:
            sensorWaitStartedAt = nil
        }
    }

    public var menuBarStatus: MenuBarStatus {
        switch connectionState {
        case .live, .connected, .syncing:
            if isSilenced { return .connected }
            if hasCriticalAlert { return .criticalAlert }
            else if hasUnreadAlerts { return .alertsPresent }
            else { return .connected }
        case .disconnected, .connecting, .authFailed, .incompatible:
            return .disconnected
        }
    }

    public var unreadAlertCounts: [String: Int] {
        var counts: [String: Int] = [:]
        for alert in alerts where alert.readAt == nil {
            counts[alert.severity, default: 0] += 1
        }
        return counts
    }

    public var hasUnreadAlerts: Bool {
        alerts.contains { $0.readAt == nil }
    }

    public var hasCriticalAlert: Bool {
        alerts.contains { $0.readAt == nil && ($0.severity == "critical" || $0.severity == "high") }
    }

    public var presentedCriticalAlerts: [AlertSummary] {
        guard !isSilenced else { return [] }
        return alerts.filter { alert in
            alert.readAt == nil
                && (alert.severity == "critical" || alert.severity == "high")
                && !reviewedCriticalAlertRevisions.contains(
                    CriticalAlertRevision(alert)
                )
        }
    }

    public var shouldPresentCriticalAlertModal: Bool {
        !presentedCriticalAlerts.isEmpty
    }

    public var firstCriticalAlert: AlertSummary? {
        presentedCriticalAlerts.first
    }

    /// Shared manual release check for Settings and the menu bar.
    public let updateChecker: UpdateChecker

    /// The Home distribution is the only version represented by ``home-v*``.
    public enum UpdatableComponent: String, Sendable, CaseIterable {
        case home
    }

    /// Whether the installed Home distribution is behind the newest Home release.
    public var outdatedComponents: [UpdatableComponent] {
        updateChecker.availableUpdate == nil ? [] : [.home]
    }

    /// The Home distribution release to offer when the installed package is behind.
    public var pendingUpdate: AvailableUpdate? {
        updateChecker.availableUpdate
    }

    /// One line for the menu bar.
    public var pendingUpdateSummary: String? {
        guard let pending = pendingUpdate else { return nil }
        return "Update SquirrelOps Home to v\(pending.version)"
    }

    public init(updateChecker: UpdateChecker = UpdateChecker()) {
        self.updateChecker = updateChecker
    }

    public static func decoyDeviceIPs(in decoys: [DecoySummary]) -> Set<String> {
        Set(decoys.compactMap { decoy in
            // isOperationalDeployment, not an inline status check. A degraded
            // mimic keeps its alias, so treating it as inactive would let a
            // fake host render as a real device in the user's inventory.
            guard decoy.isVirtualHostService, decoy.isOperationalDeployment else {
                return nil
            }
            guard !["", "0.0.0.0", "127.0.0.1", "::"].contains(decoy.bindAddress) else {
                return nil
            }
            return decoy.bindAddress
        })
    }

    /// Count deployed network identities, not the per-port rows used to model
    /// each virtual host's services.
    public static func activeDecoyDeploymentCount(
        in decoys: [DecoySummary]
    ) -> Int {
        DecoyDeploymentSummary.active(in: decoys).deploymentCount
    }

    public static func visibleDevices(
        _ devices: [DeviceSummary],
        decoys: [DecoySummary]
    ) -> [DeviceSummary] {
        let decoyIPs = decoyDeviceIPs(in: decoys)
        guard !decoyIPs.isEmpty else { return devices }
        return devices.filter { !decoyIPs.contains($0.ipAddress) }
    }

    // MARK: - Mutation Methods

    public func applySyncData(
        sensorInfo: HealthResponse,
        status: StatusResponse,
        devices: [DeviceSummary],
        alerts: [AlertSummary],
        decoys: DecoyListResponse
    ) {
        self.sensorInfo = HealthResponse(
            version: status.version ?? sensorInfo.version,
            sensorId: sensorInfo.sensorId,
            uptimeSeconds: sensorInfo.uptimeSeconds
        )
        self.systemStatus = status
        self.decoys = decoys.items
        self.devices = Self.visibleDevices(devices, decoys: decoys.items)
        self.alerts = alerts
    }

    public func updateDevice(_ device: DeviceSummary) {
        if Self.decoyDeviceIPs(in: decoys).contains(device.ipAddress) {
            devices.removeAll { $0.id == device.id || $0.ipAddress == device.ipAddress }
            return
        }

        if let index = devices.firstIndex(where: { $0.id == device.id }) {
            devices[index] = device
        } else {
            devices.append(device)
        }
    }

    public func setDeviceOnline(_ deviceId: Int, online: Bool) {
        if let index = devices.firstIndex(where: { $0.id == deviceId }) {
            var items = devices
            let old = items[index]
            items[index] = DeviceSummary(
                id: old.id, ipAddress: old.ipAddress, macAddress: old.macAddress,
                hostname: old.hostname, vendor: old.vendor, deviceType: old.deviceType,
                modelName: old.modelName, area: old.area, customName: old.customName,
                trustStatus: old.trustStatus, trustedScanner: old.trustedScanner,
                isOnline: online, firstSeen: old.firstSeen, lastSeen: old.lastSeen
            )
            devices = items
        }
    }

    public func addAlert(_ alert: AlertSummary) {
        alerts.insert(alert, at: 0)
    }

    private static let iso8601 = ISO8601DateFormatter()

    public func markAlertRead(_ alertId: Int) {
        if let index = alerts.firstIndex(where: { $0.id == alertId }) {
            let old = alerts[index]
            alerts[index] = AlertSummary(
                id: old.id, incidentId: old.incidentId, alertType: old.alertType,
                severity: old.severity, title: old.title, sourceIp: old.sourceIp,
                readAt: AppState.iso8601.string(from: Date()),
                actionedAt: old.actionedAt, createdAt: old.createdAt,
                alertCount: old.alertCount,
                connectionCount: old.connectionCount,
                ports: old.ports,
                serviceCounts: old.serviceCounts,
                deviceCount: old.deviceCount, issueKey: old.issueKey
            )
        }
    }

    /// Keep the current modal batch unread and take the user to its full list.
    ///
    /// Suppression is revision-based rather than ID-only so a later grouped
    /// update to the same alert can open the modal again.
    @discardableResult
    public func reviewPresentedCriticalAlerts() -> [Int] {
        let presented = presentedCriticalAlerts
        reviewedCriticalAlertRevisions.formUnion(
            presented.map(CriticalAlertRevision.init)
        )
        selectedDashboardSection = .alerts
        return presented.map(\.id)
    }

    /// Mark only the alerts represented by the current modal batch as read.
    @discardableResult
    public func clearPresentedCriticalAlerts() -> [Int] {
        let alertIds = presentedCriticalAlerts.map(\.id)
        for alertId in alertIds {
            markAlertRead(alertId)
        }
        return alertIds
    }

    /// Replace an existing alert in-place (used for grouped alert updates via WebSocket).
    public func updateAlert(_ alert: AlertSummary) {
        if let index = alerts.firstIndex(where: { $0.id == alert.id }) {
            alerts[index] = alert
        } else {
            // New alert we haven't seen — insert at top
            alerts.insert(alert, at: 0)
        }
    }

    /// Upsert a decoy: update existing or append if new (from auto-deploy WS events).
    public func updateDecoy(_ decoy: DecoySummary) {
        if decoy.status == "removed" {
            decoys.removeAll(where: { $0.id == decoy.id })
        } else if let index = decoys.firstIndex(where: { $0.id == decoy.id }) {
            decoys[index] = decoy
        } else {
            decoys.append(decoy)
        }
        devices = Self.visibleDevices(devices, decoys: decoys)
    }

    public func refreshDecoys() async {
        guard let client = sensorClient else { return }
        do {
            let response: DecoyListResponse = try await client.request(.decoys)
            self.decoys = response.items
            self.devices = Self.visibleDevices(devices, decoys: response.items)
        } catch {
            // Silently fail — stale data is better than no data
        }
    }

    // MARK: - Tripwire self-test

    public func refreshSelfTest() async throws {
        let client = try requireSensorClient()
        let detail: SelfTestDetail = try await client.request(.selfTest)
        selfTestDetail = detail
    }

    /// Probe every decoy now and send one labelled test event per alert method.
    public func runSelfTest() async throws -> SelfTestRunResult {
        let client = try requireSensorClient()
        let result: SelfTestRunResult = try await client.request(.runSelfTest)
        try? await refreshSystemStatus()
        try? await refreshSelfTest()
        return result
    }

    /// Prove the LAN path to one fake host: connect to it from this Mac,
    /// through proxy ARP and port forwarding, as a device on the network
    /// would.
    ///
    /// One run probes exactly one fake host, and the sensor draws it with a
    /// CSPRNG; the ticket request names only this Mac's source port.
    /// Connecting to every fake host in turn would show anyone watching the
    /// LAN which hosts are decoys. Coverage builds up over several runs and
    /// shows per host as its `lanVerifiedAt`. A second run while one is in
    /// flight is refused before it asks for a ticket.
    public func testFromThisMac() async throws -> SelfTestRunResult {
        guard !isTestingFromThisMac else { throw SelfTestProbeError.runInProgress }
        isTestingFromThisMac = true
        defer { isTestingFromThisMac = false }

        let client = try requireSensorClient()
        if selfTestDetail == nil {
            try await refreshSelfTest()
        }
        guard let detail = selfTestDetail, detail.lanTestAvailable else {
            throw SensorClientError.connectionFailed(
                "Test from this Mac needs the app on a different machine than the sensor."
            )
        }
        let socket = try selfTestProbeSockets.makeSocket()
        defer { socket.close() }
        let ticket: SelfTestTicket = try await client.request(
            .selfTestTicket(body: SelfTestTicketRequest(sourcePort: socket.localPort))
        )
        // A failed connection is the finding, reported by the sensor as
        // stage 1; it is not an error of the test itself.
        try? await socket.exchange(host: ticket.address, port: ticket.port)
        let result: SelfTestRunResult = try await client.request(
            .selfTestTicketResult(nonce: ticket.nonce)
        )
        try? await refreshSelfTest()
        return result
    }

    public func refreshSystemStatus() async throws {
        guard let client = sensorClient else {
            throw SensorClientError.connectionFailed("Sensor is not connected")
        }
        let generation = clientGeneration
        let status: StatusResponse = try await client.request(.status)
        try Task.checkCancellation()
        guard generation == clientGeneration else { throw CancellationError() }
        updateSystemStatus(status)
    }

    /// Explicit operator refresh: reload the list and its startup diagnostics.
    /// Unlike background refresh, failure is surfaced while retaining old data.
    public func refreshDecoyInventory() async throws {
        guard let client = sensorClient else {
            throw SensorClientError.connectionFailed("Sensor is not connected")
        }
        let response: DecoyListResponse = try await client.request(.decoys)
        decoys = response.items
        devices = Self.visibleDevices(devices, decoys: response.items)
        try await refreshSystemStatus()
    }

    /// Reload the router audit's report. On failure the last report is kept.
    public func refreshInternetExposure() async throws {
        let client = try requireSensorClient()
        let status: InternetExposureStatus = try await client.request(.internetExposure)
        internetExposure = status
    }

    public func refreshAlerts() async throws {
        guard let client = sensorClient else {
            throw SensorClientError.connectionFailed("Sensor is not connected")
        }

        var refreshed: [AlertSummary] = []
        var offset = 0
        while true {
            let page: PaginatedAlerts = try await client.request(.alerts(limit: 50, offset: offset))
            refreshed.append(contentsOf: page.items)
            if offset + page.items.count >= page.total || page.items.isEmpty {
                break
            }
            offset += page.items.count
        }
        alerts = refreshed
    }

    public func clearAlertHistory() async throws -> AlertHistoryClearResponse {
        guard let client = sensorClient else {
            throw SensorClientError.connectionFailed("Sensor is not connected")
        }

        let response: AlertHistoryClearResponse = try await client.request(.clearAlertHistory)
        applyAlertHistoryClear(response)

        // Confirm the post-delete state without turning a successful clear into
        // a reported failure if a follow-up refresh is temporarily unavailable.
        try? await refreshAlerts()
        try? await refreshSystemStatus()
        return response
    }

    public func applyAlertHistoryClear(_ response: AlertHistoryClearResponse) {
        applyAlertHistoryClearedEvent()
    }

    public func applyAlertHistoryClearedEvent(throughSequence: Int? = nil) {
        WSEventProcessor.discardPendingAlertUpdates(throughSequence: throughSequence, for: self)
        alerts.removeAll()
        appliedAlertEventSequences.removeAll()
        incidents.removeAll()
        reviewedCriticalAlertRevisions.removeAll()
        if let status = systemStatus {
            systemStatus = status.replacing(alertCount: 0)
        }
    }

    /// Forget the paired sensor and everything learned from it. Used when
    /// this Mac's pairing is reset, so no sensor data stays in memory.
    public func clearSensorSession() {
        WSEventProcessor.discardAllPending()
        pairedSensor = nil
        sensorClient = nil
        connectionState = .disconnected
        sensorInfo = nil
        systemStatus = nil
        internetExposure = nil
        resourceProfile = nil
        learningStatus = nil
        selfTestDetail = nil
        devices.removeAll()
        alerts.removeAll()
        appliedAlertEventSequences.removeAll()
        incidents.removeAll()
        decoys.removeAll()
        reviewedCriticalAlertRevisions.removeAll()
        silenceUntil = nil
        selectedDashboardSection = .dashboard
    }

    public func applyResourceProfile(_ profile: ResourceProfileResponse) {
        resourceProfile = profile
        if let status = systemStatus {
            systemStatus = status.replacing(profile: profile.profile)
        }
    }

    public func updateSystemStatus(_ status: StatusResponse) {
        self.systemStatus = status
        guard let version = status.version, let info = sensorInfo else { return }
        sensorInfo = HealthResponse(
            version: version,
            sensorId: info.sensorId,
            uptimeSeconds: info.uptimeSeconds
        )
    }

    public func updateLearningStatus(_ status: LearningStatusResponse) {
        self.learningStatus = status
    }

    public func addIncident(_ incident: IncidentDetail) {
        if let index = incidents.firstIndex(where: { $0.id == incident.id }) {
            incidents[index] = incident
        } else {
            incidents.append(incident)
        }
    }

    private func reconcileReviewedCriticalAlertRevisions() {
        let current = Set(alerts.map(CriticalAlertRevision.init))
        reviewedCriticalAlertRevisions.formIntersection(current)
    }
}
