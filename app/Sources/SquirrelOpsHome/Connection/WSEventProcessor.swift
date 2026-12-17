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
    /// `alert.new` and `alert.updated` events in arrival order. Both are the
    /// alert's full state at their sequence, so they apply alike.
    private static var pendingAlertEvents: [SequencedAlert] = []
    private static var pendingDecoys: [DecoyMutation] = []
    private static var pendingSystemStatus: StatusResponse?
    private static weak var batchOwner: AppState?
    private static var flushTask: Task<Void, Never>?

    /// Process a single WebSocket frame, queuing changes for batched flush.
    public static func process(_ frame: WSFrame, into state: AppState) {
        guard case .event(let seq, let eventType, let payload) = frame else { return }

        if batchOwner !== state {
            discardAllPending()
            batchOwner = state
        }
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

        case "alert.new", "alert.updated":
            if let alert = decodeAlert(from: payload) {
                pendingAlertEvents.append(SequencedAlert(
                    seq: seq,
                    alert: alert,
                    isRename: eventType == "alert.updated"
                        && extractString(payload, key: "update_kind") == "renamed"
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
            guard !Task.isCancelled else { return }
            flushAll(into: state)
        }
    }

    /// Immediately flush any pending updates. Used by tests.
    public static func flushPendingUpdates(into state: AppState) {
        guard batchOwner === state else { return }
        flushTask?.cancel()
        flushAll(into: state)
    }

    /// Drop every queued event, for example when this Mac's pairing is reset
    /// and nothing from the old sensor session may reach the state again.
    public static func discardAllPending() {
        batchOwner = nil
        flushTask?.cancel()
        flushTask = nil
        pendingDeviceUpdates.removeAll()
        pendingOnlineChanges.removeAll()
        pendingAlertEvents.removeAll()
        pendingDecoys.removeAll()
        pendingSystemStatus = nil
    }

    /// Drop alert events covered by an authoritative history-clear marker.
    ///
    /// A nil sequence is used for a local REST clear, where all queued alert
    /// mutations are stale. A WebSocket marker clears only events at or before
    /// its sequence so an interleaved newer live event remains queued.
    public static func discardPendingAlertUpdates(throughSequence: Int? = nil, for state: AppState? = nil) {
        if let state, batchOwner !== state { return }
        guard let throughSequence else {
            pendingAlertEvents.removeAll()
            return
        }
        pendingAlertEvents.removeAll { $0.seq <= throughSequence }
    }

    /// Apply ALL pending updates as a single synchronous batch.
    /// Because this runs in one synchronous MainActor block, SwiftUI
    /// coalesces the @Observable notifications into a single layout pass.
    private static func flushAll(into state: AppState) {
        guard batchOwner === state else { return }
        let deviceUpdates = pendingDeviceUpdates
        let onlineChanges = pendingOnlineChanges
        let alertEvents = pendingAlertEvents
        let decoys = pendingDecoys
        let systemStatus = pendingSystemStatus

        pendingDeviceUpdates.removeAll()
        pendingOnlineChanges.removeAll()
        pendingAlertEvents.removeAll()
        pendingDecoys.removeAll()
        pendingSystemStatus = nil
        flushTask = nil

        let hasDeviceChanges = !deviceUpdates.isEmpty || !onlineChanges.isEmpty
        let hasAlertChanges = !alertEvents.isEmpty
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

            // Each event is the alert's state at its sequence. Replayed and
            // live frames can arrive out of order, so an event at or below
            // the last sequence applied for its alert is older than what is
            // shown: it changes neither the dashboard nor the notification.
            for event in alertEvents {
                let alert = event.alert
                if let applied = state.appliedAlertEventSequences[alert.id],
                   event.seq <= applied {
                    continue
                }
                if event.isRename {
                    // A rename of an alert not shown adds no row and leaves
                    // the sequence alone, so the alert's own event still
                    // applies if it arrives. A notification already asked
                    // for in this flush carries the name.
                    guard let index = current.firstIndex(where: { $0.id == alert.id }) else {
                        continue
                    }
                    state.appliedAlertEventSequences[alert.id] = event.seq
                    current[index] = alert
                    if let pending = alertsNeedingNotification.firstIndex(
                        where: { $0.id == alert.id }
                    ) {
                        alertsNeedingNotification[pending] = alert
                    }
                    continue
                }
                state.appliedAlertEventSequences[alert.id] = event.seq
                if let index = current.firstIndex(where: { $0.id == alert.id }) {
                    if isMaterialNotificationRevision(from: current[index], to: alert) {
                        requestNotification(for: alert)
                    }
                    current[index] = alert
                } else {
                    // An alert not shown yet: insert at top.
                    current.insert(alert, at: 0)
                    requestNotification(for: alert)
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
