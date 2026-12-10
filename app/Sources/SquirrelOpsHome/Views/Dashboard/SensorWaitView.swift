import SwiftUI

/// Shown in place of a dashboard section while the paired sensor does not
/// answer. Sections load from the sensor when they appear, so keeping them
/// out until it answers replaces their raw connection errors with one honest
/// account of what is happening and how long the app has waited.
struct SensorWaitView: View {
    @Environment(\.colorScheme) private var colorScheme
    let appState: AppState

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            if let status = appState.sensorWaitStatus(now: context.date) {
                content(for: status)
            }
        }
    }

    private func content(for status: SensorWaitStatus) -> some View {
        VStack(spacing: Spacing.md) {
            if status.kind == .localNotResponding {
                Image(systemName: "exclamationmark.triangle")
                    .font(.system(size: 32))
                    .foregroundStyle(Theme.statusWarning(colorScheme))
            } else {
                ProgressView()
                    .controlSize(.large)
            }
            Text(status.title)
                .font(Typography.pageTitle)
            Text(status.message(sensorName: appState.pairedSensor?.name ?? "the sensor"))
                .font(Typography.body)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .multilineTextAlignment(.center)
                .frame(maxWidth: 460)
            if let elapsed = status.elapsedText {
                Text(elapsed)
                    .font(Typography.mono)
                    .foregroundStyle(Theme.textTertiary(colorScheme))
            }
        }
        .padding(Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
    }
}

/// The one-line form of `SensorWaitView`, above Settings while it waits.
struct SensorWaitBanner: View {
    @Environment(\.colorScheme) private var colorScheme
    let appState: AppState

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            if let status = appState.sensorWaitStatus(now: context.date) {
                HStack(spacing: Spacing.sm) {
                    if status.kind == .localNotResponding {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(Theme.statusWarning(colorScheme))
                    } else {
                        ProgressView().controlSize(.small)
                    }
                    Text(status.title)
                        .font(Typography.bodySmall)
                    Spacer()
                    if let elapsed = status.elapsedText {
                        Text(elapsed)
                            .font(Typography.mono)
                            .foregroundStyle(Theme.textTertiary(colorScheme))
                    }
                }
                .padding(.horizontal, Spacing.lg)
                .padding(.vertical, Spacing.sm)
                .background(Theme.backgroundSecondary(colorScheme))
                .accessibilityElement(children: .combine)
            }
        }
    }
}
