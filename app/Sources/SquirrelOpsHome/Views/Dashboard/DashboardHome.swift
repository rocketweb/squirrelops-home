import SwiftUI

struct DashboardHome: View {
    let appState: AppState
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Spacing.xl) {
                DeliveryHealthBanner(appState: appState)
                SystemHealthView(appState: appState)

                InternetExposureCard(appState: appState)

                VStack(alignment: .leading, spacing: Spacing.sm) {
                    Text("NETWORK MAP")
                        .font(Typography.caption)
                        .tracking(Typography.captionTracking)
                        .foregroundStyle(Theme.textTertiary(colorScheme))

                    NetworkMapView(devices: appState.devices)
                }
            }
            .padding(Spacing.lg)
        }
        .background(Theme.background(colorScheme))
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
