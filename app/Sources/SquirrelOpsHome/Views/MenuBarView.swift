import SwiftUI

/// Content view displayed in the menu bar popover window.
public struct MenuBarView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.openWindow) private var openWindow

    let appState: AppState
    let lockController: AppLockController?

    init(appState: AppState, lockController: AppLockController? = nil) {
        self.appState = appState
        self.lockController = lockController
    }

    public var body: some View {
        if let lockController, !lockController.contentVisible {
            lockedBody(lockController)
        } else {
            unlockedBody
        }
    }

    /// While locked: a lock state and an Unlock action, nothing else.
    private func lockedBody(_ lock: AppLockController) -> some View {
        VStack(alignment: .leading, spacing: Spacing.sm) {
            HStack(spacing: Spacing.sm) {
                Image(systemName: LockedPresentation.menuBarIconName)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                Text(LockedPresentation.menuBarStatus(for: lock.state))
                    .font(Typography.body)
                    .foregroundStyle(Theme.textPrimary(colorScheme))
            }
            Divider()
            Button {
                WindowActivationController.present(.dashboard) {
                    openWindow(id: AppWindow.dashboard.rawValue)
                }
            } label: {
                HStack {
                    Image(systemName: "lock.open")
                    Text("Unlock")
                        .font(Typography.bodySmall)
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(Theme.textPrimary(colorScheme))
            .padding(.vertical, Spacing.xs)
        }
        .padding(Spacing.md)
        .frame(width: 240)
        .background(Theme.background(colorScheme))
    }

    private var unlockedBody: some View {
        let metrics = MenuBarLayoutMetrics(
            hasUnreadAlerts: !appState.unreadAlertCounts.isEmpty,
            severityCount: appState.unreadAlertCounts.count
        )
        return VStack(alignment: .leading, spacing: Spacing.sm) {
            statusLine
            Divider()
            alertCountsSection
            if metrics.reservesFlexibleAlertSpace {
                Spacer()
            }
            actionButtons
        }
        .padding(Spacing.md)
        .frame(width: CGFloat(metrics.preferredWidth))
        .fixedSize(horizontal: false, vertical: true)
        .background(Theme.background(colorScheme))
    }

    // MARK: - Status Line

    @ViewBuilder
    private var statusLine: some View {
        HStack(spacing: Spacing.sm) {
            statusDot
            Text(statusText)
                .font(Typography.body)
                .foregroundStyle(Theme.textPrimary(colorScheme))
        }
    }

    private var statusDot: some View {
        Circle()
            .fill(statusDotColor)
            .frame(width: 8, height: 8)
    }

    private var statusDotColor: Color {
        switch appState.menuBarStatus {
        case .connected:
            return Theme.statusSuccess(colorScheme)
        case .alertsPresent:
            return Theme.statusWarning(colorScheme)
        case .criticalAlert:
            return Theme.statusError(colorScheme)
        case .disconnected:
            return Theme.textTertiary(colorScheme)
        }
    }

    private var statusText: String {
        switch appState.menuBarStatus {
        case .connected:
            return "Monitoring Active"
        case .alertsPresent:
            let count = appState.alerts.filter { $0.readAt == nil }.count
            return "\(count) Unread Alert\(count == 1 ? "" : "s")"
        case .criticalAlert:
            return "Critical Alert Active"
        case .disconnected:
            return appState.sensorWaitStatus(now: Date())?.menuBarText ?? "Sensor Disconnected"
        }
    }

    // MARK: - Alert Counts

    @ViewBuilder
    private var alertCountsSection: some View {
        let counts = appState.unreadAlertCounts
        if !counts.isEmpty {
            VStack(alignment: .leading, spacing: Spacing.xs) {
                Text("UNREAD ALERTS")
                    .font(Typography.caption)
                    .foregroundStyle(Theme.textTertiary(colorScheme))
                    .textCase(.uppercase)

                ForEach(sortedSeverities(counts), id: \.key) { severity, count in
                    HStack {
                        Circle()
                            .fill(severityColor(severity))
                            .frame(width: 6, height: 6)
                        Text(severity.capitalized)
                            .font(Typography.bodySmall)
                            .foregroundStyle(Theme.textSecondary(colorScheme))
                        Spacer()
                        Text("\(count)")
                            .font(Typography.mono)
                            .foregroundStyle(Theme.textPrimary(colorScheme))
                    }
                }
            }
        }
    }

    private func sortedSeverities(_ counts: [String: Int]) -> [(key: String, value: Int)] {
        let order = ["critical", "high", "medium", "low"]
        return counts.sorted { a, b in
            let aIndex = order.firstIndex(of: a.key) ?? order.count
            let bIndex = order.firstIndex(of: b.key) ?? order.count
            return aIndex < bIndex
        }
    }

    private func severityColor(_ severity: String) -> Color {
        switch severity {
        case "critical":
            return Theme.statusError(colorScheme)
        case "high":
            return Color(red: 249.0 / 255.0, green: 115.0 / 255.0, blue: 22.0 / 255.0)
        case "medium":
            return Theme.statusWarning(colorScheme)
        case "low":
            return Theme.statusInfo(colorScheme)
        default:
            return Theme.textTertiary(colorScheme)
        }
    }

    // MARK: - Action Buttons

    private var actionButtons: some View {
        VStack(spacing: Spacing.xs) {
            if let summary = appState.pendingUpdateSummary,
               let update = appState.pendingUpdate {
                Divider()

                Link(destination: update.url) {
                    HStack {
                        Image(systemName: "arrow.down.circle.fill")
                        Text(summary)
                            .font(Typography.bodySmall)
                        Spacer()
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .foregroundStyle(Theme.statusWarning(colorScheme))
                .padding(.vertical, Spacing.xs)
            }

            Divider()

            Button {
                if appState.isSilenced {
                    appState.silenceUntil = nil
                } else {
                    appState.silenceUntil = Date().addingTimeInterval(3600)
                }
            } label: {
                HStack {
                    Image(systemName: appState.isSilenced ? "bell" : "bell.slash")
                    Text(appState.isSilenced ? "Resume Alerts" : "Silence for 1 Hour")
                        .font(Typography.bodySmall)
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(Theme.textPrimary(colorScheme))
            .padding(.vertical, Spacing.xs)

            Divider()

            Button {
                WindowActivationController.present(.dashboard) {
                    openWindow(id: AppWindow.dashboard.rawValue)
                }
            } label: {
                HStack {
                    Image(systemName: "macwindow")
                    Text("Open Dashboard")
                        .font(Typography.bodySmall)
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(Theme.textPrimary(colorScheme))
            .padding(.vertical, Spacing.xs)

            Divider()

            Button {
                NSApp.terminate(nil)
            } label: {
                HStack {
                    Image(systemName: "power")
                    Text("Quit SquirrelOps")
                        .font(Typography.bodySmall)
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .foregroundStyle(Theme.textSecondary(colorScheme))
            .padding(.vertical, Spacing.xs)
        }
    }
}
