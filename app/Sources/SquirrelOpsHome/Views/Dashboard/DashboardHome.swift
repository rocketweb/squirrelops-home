import SwiftUI

struct DashboardHome: View {
    let appState: AppState
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        VStack(spacing: 0) {
            PageHeader(title: "Dashboard") {
                SensorConnectionStatus(appState: appState)
            }
            Divider()
            ScrollView {
                dashboardContent.padding(Spacing.lg)
            }
        }
        .background(Theme.background(colorScheme))
    }

    private var dashboardContent: some View {
        VStack(alignment: .leading, spacing: Spacing.lg) {
            VStack(spacing: 0) {
                DeliveryHealthBanner(appState: appState)
                RouterGuardFirstRunBanner(appState: appState)
                SystemHealthView(appState: appState)
            }

            InternetExposureCard(appState: appState)

            VStack(alignment: .leading, spacing: Spacing.sm) {
                Text("NETWORK MAP")
                    .font(Typography.caption)
                    .tracking(Typography.captionTracking)
                    .foregroundStyle(Theme.textTertiary(colorScheme))

                NetworkMapView(devices: appState.devices)
            }
        }
    }
}

/// Warns when the sensor has been failing to deliver alerts to a method for
/// more than ten minutes. The app itself always receives alerts; this is
/// about Slack, the webhook, Home Assistant, and push.
struct DeliveryHealthBanner: View {
    let appState: AppState
    @Environment(\.colorScheme) private var colorScheme

    private static let refreshInterval: UInt64 = 60

    var body: some View {
        let lines = DeliveryHealthPresentation.bannerLines(
            appState.systemStatus?.alertDelivery ?? []
        )
        VStack(alignment: .leading, spacing: Spacing.xs) {
            ForEach(lines, id: \.self) { line in
                HStack(alignment: .firstTextBaseline, spacing: Spacing.sm) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(Theme.statusWarning(colorScheme))
                    Text(line)
                        .font(Typography.bodySmall)
                        .foregroundStyle(Theme.textPrimary(colorScheme))
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            if !lines.isEmpty {
                Text("Alerts are kept and retried for 24 hours. Check the method in Settings.")
                    .font(Typography.caption)
                    .foregroundStyle(Theme.textTertiary(colorScheme))
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(lines.isEmpty ? 0 : Spacing.md)
        .background(lines.isEmpty ? Color.clear : Theme.backgroundSecondary(colorScheme))
        .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
        .padding(.bottom, lines.isEmpty ? 0 : Spacing.md)
        .task {
            // Status is otherwise fetched at connect; keep delivery health current
            // while the dashboard is on screen.
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: Self.refreshInterval * 1_000_000_000)
                guard !Task.isCancelled else { return }
                try? await appState.refreshSystemStatus()
            }
        }
    }
}

/// Asks the operator to check what Router Guard pinned on first use.
///
/// Shown while any pin is unconfirmed; it opens the Router Guard section of
/// Settings, where each pin is confirmed. It disappears once every pin is
/// confirmed there or accepted from an alert.
struct RouterGuardFirstRunBanner: View {
    let appState: AppState
    @State private var prompt: RouterGuardFirstRunPrompt?

    /// First-use pins appear after the sensor's first scan, which may come
    /// after the dashboard opens.
    private static let refreshInterval: UInt64 = 60

    private struct RefreshKey: Equatable {
        let connection: ConnectionState
        let alerts: Int
    }

    var body: some View {
        // A real container, not a Group: a Group with no content runs no task.
        VStack(spacing: 0) {
            if let prompt {
                RouterGuardFirstRunPromptCard(prompt: prompt) {
                    appState.openRouterGuardSettings()
                }
                .padding(.bottom, Spacing.md)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        // Reload on connecting, and when the alert list changes: accepting
        // from an alert changes it.
        .task(id: RefreshKey(connection: appState.connectionState, alerts: appState.alerts.count)) {
            while !Task.isCancelled {
                guard await load() else { return }
                try? await Task.sleep(nanoseconds: Self.refreshInterval * 1_000_000_000)
            }
        }
    }

    /// Refresh the prompt. False when there is no point asking again: the
    /// sensor has no Router Guard or the app is not connected.
    private func load() async -> Bool {
        guard let client = appState.sensorClient else {
            prompt = nil
            return false
        }
        do {
            let response: NetworkPinsResponse = try await client.request(.networkPins)
            prompt = RouterGuardFirstRunPrompt(pins: response.pins)
        } catch let error as SensorClientError where error.httpStatusCode == 404 {
            prompt = nil
            return false
        } catch {
            // Keep what was shown: a failed refresh says nothing about the pins.
        }
        return true
    }
}

/// The first-run prompt's card, in the dashboard banner style.
struct RouterGuardFirstRunPromptCard: View {
    let prompt: RouterGuardFirstRunPrompt
    let onReview: () -> Void
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.xs) {
            HStack(alignment: .firstTextBaseline, spacing: Spacing.sm) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(Theme.statusWarning(colorScheme))
                Text(prompt.title)
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textPrimary(colorScheme))
                Spacer()
                Button(prompt.actionTitle, action: onReview)
            }
            ForEach(prompt.lines, id: \.self) { line in
                Text(line)
                    .font(Typography.mono)
                    .tracking(Typography.monoTracking)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text(prompt.message)
                .font(Typography.caption)
                .foregroundStyle(Theme.textTertiary(colorScheme))
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Spacing.md)
        .background(Theme.backgroundSecondary(colorScheme))
        .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
    }
}
