import Foundation

/// Processes incoming WebSocket event frames and applies them to AppState.
///
/// ALL event types are batched over a short window (200ms) so that a burst
/// of WebSocket events from a scan completion results in a single atomic
/// mutation to AppState.  This prevents NSTableView reentrant delegate
/// warnings caused by multiple `@Observable` property mutations across
/// separate run-loop turns.
@MainActor
public enum WSEventProcessor {

    // MARK: - Pending Batches

    private struct SequencedAlert {
        let seq: Int
        let alert: AlertSummary
        /// The sensor retitled a device alert to its device's current name.
        /// Shown in place; never a notification, never a new row.
        var isRename = false
    }

    private enum DecoyMutation {
        case upsert(DecoySummary)
        case remove(id: Int)
        case updateConnectionCounts(
            id: Int,
            connectionCount: Int,
            credentialTripCount: Int?,
            updatedAt: String?
        )
        case updateHostname(
            hostId: Int?,
            bindAddress: String?,
            decoyIds: Set<Int>,
            hostname: String,
            updatedAt: String?
        )
    }

    private static var pendingDeviceUpdates: [DeviceSummary] = []
    private static var pendingOnlineChanges: [(id: Int, online: Bool)] = []
    private static var pendingAlerts: [SequencedAlert] = []
    private static var pendingAlertUpdates: [SequencedAlert] = []
    private static var pendingDecoys: [DecoyMutation] = []
    private static var pendingSystemStatus: StatusResponse?
    private static var flushTask: Task<Void, Never>?

    /// Process a single WebSocket frame, queuing changes for batched flush.
    public static func process(_ frame: WSFrame, into state: AppState) {
        guard case .event(let seq, let eventType, let payload) = frame else { return }

        switch eventType {
        case "device.new", "device.updated":
            if let device = decodeDevice(from: payload) {
                pendingDeviceUpdates.append(device)
                scheduleFlush(into: state)
            }

        case "device.online":
            if let deviceId = extractInt(payload, key: "device_id") {
                pendingOnlineChanges.append((id: deviceId, online: true))
                scheduleFlush(into: state)
            }

        case "device.offline":
            if let deviceId = extractInt(payload, key: "device_id") {
                pendingOnlineChanges.append((id: deviceId, online: false))
                scheduleFlush(into: state)
            }

        case "alert.new":
            if let alert = decodeAlert(from: payload) {
                pendingAlerts.append(SequencedAlert(seq: seq, alert: alert))
                scheduleFlush(into: state)
            }

        case "alert.updated":
            if let alert = decodeAlert(from: payload) {
                pendingAlertUpdates.append(SequencedAlert(
                    seq: seq,
                    alert: alert,
                    isRename: extractString(payload, key: "update_kind") == "renamed"
                ))
                scheduleFlush(into: state)
            }

        case "alerts.history_cleared":
            state.applyAlertHistoryClearedEvent(throughSequence: seq)

        case "decoy.status_changed":
            if case .string("removed") = payload["status"],
               let decoyId = extractInt(payload, key: "id") {
                pendingDecoys.append(.remove(id: decoyId))
                scheduleFlush(into: state)
            } else if let decoy = decodeDecoy(from: payload) {
                pendingDecoys.append(.upsert(decoy))
                scheduleFlush(into: state)
            }

        case "decoy.connection_count_changed":
            if let decoyId = extractInt(payload, key: "decoy_id")
                ?? extractInt(payload, key: "id"),
               let connectionCount = extractInt(payload, key: "connection_count") {
                pendingDecoys.append(
                    .updateConnectionCounts(
                        id: decoyId,
                        connectionCount: connectionCount,
                        credentialTripCount: extractInt(
                            payload,
                            key: "credential_trip_count"
                        ),
                        updatedAt: extractString(payload, key: "updated_at")
                    )
                )
                scheduleFlush(into: state)
            }

        case "decoy.hostname_changed":
            if let hostname = extractString(payload, key: "hostname") {
                pendingDecoys.append(
                    .updateHostname(
                        hostId: extractInt(payload, key: "host_id"),
                        bindAddress: extractString(payload, key: "bind_address"),
                        decoyIds: extractInts(payload, key: "decoy_ids"),
                        hostname: hostname,
                        updatedAt: extractString(payload, key: "updated_at")
                    )
                )
                scheduleFlush(into: state)
            }

        case "system.status_changed":
            if let status = decodeStatus(from: payload) {
                pendingSystemStatus = status
                scheduleFlush(into: state)
            }

        default:
            break
        }
    }

    /// Schedule a flush of all pending updates after a short delay.
    /// Multiple events within the window coalesce into a single state mutation.
    private static func scheduleFlush(into state: AppState) {
        guard flushTask == nil else { return }
        flushTask = Task { @MainActor in
            try? await Task.sleep(for: .milliseconds(200))
            flushAll(into: state)
        }
    }

    /// Immediately flush any pending updates. Used by tests.
    public static func flushPendingUpdates(into state: AppState) {
        flushTask?.cancel()
        flushAll(into: state)
    }

    /// Drop every queued event, for example when this Mac's pairing is reset
    /// and nothing from the old sensor session may reach the state again.
    public static func discardAllPending() {
        flushTask?.cancel()
        flushTask = nil
        pendingDeviceUpdates.removeAll()
        pendingOnlineChanges.removeAll()
        pendingAlerts.removeAll()
        pendingAlertUpdates.removeAll()
        pendingDecoys.removeAll()
        pendingSystemStatus = nil
    }

    /// Drop alert events covered by an authoritative history-clear marker.
    ///
    /// A nil sequence is used for a local REST clear, where all queued alert
    /// mutations are stale. A WebSocket marker clears only events at or before
    /// its sequence so an interleaved newer live event remains queued.
    public static func discardPendingAlertUpdates(throughSequence: Int? = nil) {
        guard let throughSequence else {
            pendingAlerts.removeAll()
            pendingAlertUpdates.removeAll()
            return
        }
        pendingAlerts.removeAll { $0.seq <= throughSequence }
        pendingAlertUpdates.removeAll { $0.seq <= throughSequence }
    }

    /// Apply ALL pending updates as a single synchronous batch.
    /// Because this runs in one synchronous MainActor block, SwiftUI
    /// coalesces the @Observable notifications into a single layout pass.
    private static func flushAll(into state: AppState) {
        let deviceUpdates = pendingDeviceUpdates
        let onlineChanges = pendingOnlineChanges
        let alerts = pendingAlerts.map(\.alert)
        let alertUpdates = pendingAlertUpdates.filter { !$0.isRename }.map(\.alert)
        let alertRenames = renamesToApply(
            pendingAlertUpdates,
            newer: pendingAlerts + pendingAlertUpdates.filter { !$0.isRename }
        )
        let decoys = pendingDecoys
        let systemStatus = pendingSystemStatus

        pendingDeviceUpdates.removeAll()
        pendingOnlineChanges.removeAll()
        pendingAlerts.removeAll()
        pendingAlertUpdates.removeAll()
        pendingDecoys.removeAll()
        pendingSystemStatus = nil
        flushTask = nil

        let hasDeviceChanges = !deviceUpdates.isEmpty || !onlineChanges.isEmpty
        let hasAlertChanges = !alerts.isEmpty || !alertUpdates.isEmpty || !alertRenames.isEmpty
        let hasAny = hasDeviceChanges || hasAlertChanges || !decoys.isEmpty || systemStatus != nil
        guard hasAny else { return }

        // -- Decoys --
        if !decoys.isEmpty {
            var current = state.decoys
            for mutation in decoys {
                switch mutation {
                case .remove(let id):
                    current.removeAll(where: { $0.id == id })
                case .upsert(let decoy):
                    if let index = current.firstIndex(where: { $0.id == decoy.id }) {
                        current[index] = decoy
                    } else {
                        current.append(decoy)
                    }
                case .updateConnectionCounts(
                    let id,
                    let connectionCount,
                    let credentialTripCount,
                    let updatedAt
                ):
                    guard let index = current.firstIndex(where: { $0.id == id }) else {
                        continue
                    }
                    current[index] = current[index].replacingConnectionCounts(
                        connectionCount: connectionCount,
                        credentialTripCount: credentialTripCount
                            ?? current[index].credentialTripCount,
                        updatedAt: updatedAt
                    )
                case .updateHostname(
                    let hostId,
                    let bindAddress,
                    let decoyIds,
                    let hostname,
                    let updatedAt
                ):
                    for index in current.indices where
                        decoyIds.contains(current[index].id)
                        || (hostId != nil && current[index].hostId == hostId)
                        || (
                            hostId == nil
                            && decoyIds.isEmpty
                            && bindAddress != nil
                            && current[index].bindAddress == bindAddress
                        ) {
                        current[index] = current[index].replacingHostname(
                            hostname,
                            updatedAt: updatedAt
                        )
                    }
                }
            }
            state.decoys = current
            state.devices = AppState.visibleDevices(state.devices, decoys: current)
        }

        // -- Devices --
        if hasDeviceChanges {
            var devices = state.devices

            for device in deviceUpdates {
                if AppState.decoyDeviceIPs(in: state.decoys).contains(device.ipAddress) {
                    devices.removeAll { $0.id == device.id || $0.ipAddress == device.ipAddress }
                } else if let index = devices.firstIndex(where: { $0.id == device.id }) {
                    devices[index] = device
                } else {
                    devices.append(device)
                }
            }

            for change in onlineChanges {
                if let index = devices.firstIndex(where: { $0.id == change.id }) {
                    let old = devices[index]
                    devices[index] = DeviceSummary(
                        id: old.id, ipAddress: old.ipAddress, macAddress: old.macAddress,
                        hostname: old.hostname, vendor: old.vendor, deviceType: old.deviceType,
                        modelName: old.modelName, area: old.area, customName: old.customName,
                        trustStatus: old.trustStatus, trustedScanner: old.trustedScanner,
                        isOnline: change.online, firstSeen: old.firstSeen, lastSeen: old.lastSeen
                    )
                }
            }

            state.devices = AppState.visibleDevices(devices, decoys: state.decoys)
        }

        // -- Alerts --
        if hasAlertChanges {
            var current = state.alerts
            var alertsNeedingNotification: [AlertSummary] = []

            func requestNotification(for alert: AlertSummary) {
                if let index = alertsNeedingNotification.firstIndex(
                    where: { $0.id == alert.id }
                ) {
                    alertsNeedingNotification[index] = alert
                } else {
                    alertsNeedingNotification.append(alert)
                }
            }

            // Apply updates (in-place replacement of existing alerts)
            for update in alertUpdates {
                if let index = current.firstIndex(where: { $0.id == update.id }) {
                    if isMaterialNotificationRevision(from: current[index], to: update) {
                        requestNotification(for: update)
                    }
                    current[index] = update
                } else {
                    // Updated alert we haven't seen — insert at top
                    current.insert(update, at: 0)
                    requestNotification(for: update)
                }
            }

            // Insert new alerts at top (de-duplicate: if ID already exists, update in place)
            for alert in alerts {
                if let index = current.firstIndex(where: { $0.id == alert.id }) {
                    if isMaterialNotificationRevision(from: current[index], to: alert) {
                        requestNotification(for: alert)
                    }
                    current[index] = alert
                } else {
                    current.insert(alert, at: 0)
                    requestNotification(for: alert)
                }
            }

            // Renames last, so one arriving with its alert's alert.new in the
            // same flush still lands. A notification already requested for
            // that alert carries the name; a rename never requests one.
            for rename in alertRenames {
                if let index = current.firstIndex(where: { $0.id == rename.id }) {
                    current[index] = rename
                }
                if let index = alertsNeedingNotification.firstIndex(where: { $0.id == rename.id }) {
                    alertsNeedingNotification[index] = rename
                }
            }

            state.alerts = current
            if !alertsNeedingNotification.isEmpty {
                state.onAlertNotificationsRequested?(alertsNeedingNotification)
            }
        }

        // -- System Status --
        if let systemStatus {
            state.systemStatus = systemStatus
        }
    }

    // MARK: - Private Helpers

    /// The latest rename of each alert, unless a later event for that alert
    /// is in the same flush: that event already carries the newer state.
    private static func renamesToApply(
        _ updates: [SequencedAlert],
        newer others: [SequencedAlert]
    ) -> [AlertSummary] {
        var latest: [Int: SequencedAlert] = [:]
        for update in updates where update.isRename {
            if let seen = latest[update.alert.id], seen.seq > update.seq { continue }
            latest[update.alert.id] = update
        }
        return latest.values
            .filter { rename in
                !others.contains { $0.alert.id == rename.alert.id && $0.seq > rename.seq }
            }
            .sorted { $0.seq < $1.seq }
            .map(\.alert)
    }

    private static let encoder = JSONEncoder()
    private static let decoder = JSONDecoder()

    private static func decodeDevice(from payload: [String: AnyCodableValue]) -> DeviceSummary? {
        guard let data = try? encoder.encode(payload) else { return nil }
        return try? decoder.decode(DeviceSummary.self, from: data)
    }

    private static func decodeAlert(from payload: [String: AnyCodableValue]) -> AlertSummary? {
        guard let data = try? encoder.encode(payload) else { return nil }
        return try? decoder.decode(AlertSummary.self, from: data)
    }

    private static func isMaterialNotificationRevision(
        from old: AlertSummary,
        to new: AlertSummary
    ) -> Bool {
        guard new.readAt == nil else { return false }
        return old.severity != new.severity
            || old.title != new.title
            || old.sourceIp != new.sourceIp
            || old.createdAt != new.createdAt
            || old.alertCount != new.alertCount
            || old.deviceCount != new.deviceCount
            || old.issueKey != new.issueKey
    }

    private static func decodeDecoy(from payload: [String: AnyCodableValue]) -> DecoySummary? {
        guard let data = try? encoder.encode(payload) else { return nil }
        return try? decoder.decode(DecoySummary.self, from: data)
    }

    private static func decodeStatus(from payload: [String: AnyCodableValue]) -> StatusResponse? {
        guard let data = try? encoder.encode(payload) else { return nil }
        return try? decoder.decode(StatusResponse.self, from: data)
    }

    private static func extractInt(_ payload: [String: AnyCodableValue], key: String) -> Int? {
        if case .int(let value) = payload[key] { return value }
        return nil
    }

    private static func extractString(
        _ payload: [String: AnyCodableValue],
        key: String
    ) -> String? {
        if case .string(let value) = payload[key] { return value }
        return nil
    }

    private static func extractInts(
        _ payload: [String: AnyCodableValue],
        key: String
    ) -> Set<Int> {
        guard case .array(let values) = payload[key] else { return [] }
        return Set(values.compactMap {
            if case .int(let value) = $0 { return value }
            return nil
        })
    }
}
