import SwiftUI

struct SystemHealthView: View {
    @Environment(\.colorScheme) private var colorScheme
    let appState: AppState

    private static let appVersion: String = {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown"
    }()

    private var unreadAlertCount: Int {
        appState.alerts.filter { $0.readAt == nil }.count
    }

    private var deploymentSummary: DecoyDeploymentSummary {
        DecoyDeploymentSummary.active(in: appState.decoys)
    }

    private var decoyMetricValue: String {
        let activeCount = appState.decoys.isEmpty
            ? (appState.systemStatus?.decoyCount ?? 0)
            : deploymentSummary.deploymentCount
        return "\(activeCount)"
    }

    private var formattedUptime: String {
        guard let uptime = appState.sensorInfo?.uptimeSeconds else { return "--" }
        let totalSeconds = Int(uptime)
        let days = totalSeconds / 86400
        let hours = (totalSeconds % 86400) / 3600
        let minutes = (totalSeconds % 3600) / 60

        if days > 0 {
            return "\(days)d \(hours)h"
        } else {
            return "\(hours)h \(minutes)m"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.md) {
            // MARK: - Metrics Row
            HStack(spacing: Spacing.md) {
                metric("Devices", value: "\(appState.devices.count)", icon: "desktopcomputer", section: .devices)
                metric("Active deployments", value: decoyMetricValue, icon: "ant", section: .decoys)
                metric("Unread alerts", value: "\(unreadAlertCount)", icon: "bell.badge", section: .alerts)
            }

            if !appState.decoys.isEmpty {
                Text(deploymentSummary.breakdownLabel)
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
            }

            DetectionVerificationView(appState: appState)

            if let profile = appState.resourceProfile {
                Text(
                    "\(profile.profile.capitalized) profile ceiling: up to "
                    + "\(profile.maxMimicDecoys) fake hosts and "
                    + "\(profile.maxDecoys) host listeners. Eligible discovered "
                    + "services determine how many fake hosts can deploy."
                )
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
            }

            // MARK: - Learning Progress
            if appState.systemStatus?.learningMode == true {
                VStack(alignment: .leading, spacing: Spacing.sm) {
                    Text("LEARNING MODE")
                        .font(Typography.caption)
                        .tracking(Typography.captionTracking)
                        .foregroundStyle(Theme.textTertiary(colorScheme))

                    ProgressView(value: learningProgress, total: 1.0)
                        .tint(Theme.statusInfo(colorScheme))

                    Text(learningEstimateText)
                        .font(Typography.bodySmall)
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(Spacing.md)
                .background(Theme.backgroundSecondary(colorScheme))
                .cornerRadius(Spacing.radiusLg)
            }

            // MARK: - Sensor Info
            if appState.sensorInfo != nil {
                VStack(alignment: .leading, spacing: Spacing.sm) {
                    HStack(spacing: Spacing.lg) {
                        sensorDetail("App version", Self.appVersion)
                        Divider()
                        sensorDetail("Sensor version", appState.sensorInfo?.version ?? "--")
                        Divider()
                        sensorDetail("Uptime", formattedUptime)
                    }
                    .fixedSize(horizontal: false, vertical: true)

                    if let host = appState.systemStatus?.host {
                        Text("\(host.platform) · \(host.architecture)")
                        if let readiness = host.readiness {
                            Text("Host readiness · \(readiness.verdict) · \(readiness.connection)")
                        }
                        if let coverage = appState.systemStatus?.coverage {
                            Text(coverage.summary)
                        }
                        if host.firewallOK == false {
                            Text("The sensor cannot verify its firewall rules.")
                                .foregroundStyle(Theme.statusWarning(colorScheme))
                        } else if let repairs = host.firewallRepairs, repairs > 0 {
                            Text("Firewall rules restored \(repairs) time(s) since helper startup.")
                        }
                        if let command = host.upgradeCommand {
                            Text("To upgrade, download and verify the installer for this host, then run on the host")
                            Text(command).font(Typography.mono).textSelection(.enabled)
                        }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(Spacing.md)
                .background(Theme.backgroundSecondary(colorScheme))
                .cornerRadius(Spacing.radiusLg)
            }
        }
    }

    private func metric(_ title: String, value: String, icon: String, section: DashboardSection) -> some View {
        Button {
            appState.selectedDashboardSection = section
        } label: {
            MetricCard(title: title, value: value, icon: icon)
        }
        .buttonStyle(.plain)
        .help("Open \(section.rawValue)")
    }

    private func sensorDetail(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: Spacing.xs) {
            Text(title).font(.system(size: 12)).foregroundStyle(Theme.textSecondary(colorScheme))
            Text(value).font(Typography.mono).foregroundStyle(Theme.textPrimary(colorScheme))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    // MARK: - Learning Helpers

    private var learningProgress: Double {
        guard let learning = appState.learningStatus, learning.hoursTotal > 0 else {
            return 0.0
        }
        return min(learning.hoursElapsed / Double(learning.hoursTotal), 1.0)
    }

    private var learningEstimateText: String {
        guard let learning = appState.learningStatus else {
            return "Establishing network baseline..."
        }
        let remaining = max(Double(learning.hoursTotal) - learning.hoursElapsed, 0)
        if remaining < 1 {
            let minutes = Int(remaining * 60)
            return "\(minutes)m remaining"
        }
        return "\(Int(remaining))h remaining"
    }
}

struct SensorConnectionStatus: View {
    @Environment(\.colorScheme) private var colorScheme
    let appState: AppState

    private var connectionDotColor: Color {
        switch appState.connectionState {
        case .live:
            return Theme.statusSuccess(colorScheme)
        case .connected, .syncing:
            return Theme.statusWarning(colorScheme)
        case .connecting:
            return Theme.statusInfo(colorScheme)
        case .disconnected:
            return Theme.textTertiary(colorScheme)
        case .authFailed:
            return Theme.statusWarning(colorScheme)
        case .incompatible:
            return Theme.statusWarning(colorScheme)
        }
    }

    private var connectionLabel: String {
        switch appState.connectionState {
        case .live: return "Live"
        case .connected: return "Connected"
        case .syncing: return "Syncing"
        case .connecting: return "Connecting"
        case .disconnected: return "Disconnected"
        case .authFailed: return "Auth Failed"
        case .incompatible: return "Update Required"
        }
    }

    private var profileLabel: String {
        (appState.resourceProfile?.profile ?? appState.systemStatus?.profile)?.capitalized ?? "Unknown"
    }

    var body: some View {
        HStack(spacing: Spacing.sm) {
            Circle().fill(connectionDotColor).frame(width: 8, height: 8)
            Text(connectionLabel).foregroundStyle(Theme.textPrimary(colorScheme))
            Divider().frame(height: 14)
            Text("\(profileLabel) profile").foregroundStyle(Theme.textSecondary(colorScheme))
        }
        .font(.system(size: 13, weight: .medium))
        .accessibilityElement(children: .combine)
    }
}
