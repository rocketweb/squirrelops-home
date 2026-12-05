import SwiftUI

/// "Detection last verified" with the self-test actions, and what is known
/// about the network path to the fake hosts.
///
/// The line re-evaluates every minute against this Mac's clock, so it turns
/// amber after 36 hours even when the sensor has stopped sending anything new.
struct DetectionVerificationView: View {
    @Environment(\.colorScheme) private var colorScheme
    let appState: AppState

    @State private var isRunning = false
    @State private var isTestingLAN = false
    @State private var outcome: String?
    @State private var outcomeIsFailure = false

    var body: some View {
        TimelineView(.periodic(from: .now, by: 60)) { context in
            if let presentation = TripwirePresentation.make(
                appState.systemStatus?.tripwire,
                now: context.date
            ) {
                content(presentation, now: context.date)
            }
        }
        .task {
            try? await appState.refreshSelfTest()
        }
    }

    private func content(_ presentation: TripwirePresentation, now: Date) -> some View {
        VStack(alignment: .leading, spacing: Spacing.sm) {
            Text("DETECTION")
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))

            HStack(alignment: .firstTextBaseline, spacing: Spacing.sm) {
                Image(systemName: icon(presentation.level))
                    .foregroundStyle(color(presentation.level))
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: Spacing.xs) {
                    Text(presentation.headline)
                        .font(Typography.body)
                        .foregroundStyle(
                            presentation.level == .verified
                                ? Theme.textPrimary(colorScheme)
                                : color(presentation.level)
                        )
                    if let detail = presentation.detail {
                        Text(detail)
                            .font(Typography.bodySmall)
                            .foregroundStyle(Theme.textSecondary(colorScheme))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer()
            }
            .accessibilityElement(children: .combine)

            if let network = NetworkPathPresentation.make(appState.selfTestDetail, now: now) {
                networkPath(network)
            }

            HStack(spacing: Spacing.md) {
                Button {
                    Task { await runSelfTest() }
                } label: {
                    if isRunning {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("Run self-test")
                    }
                }
                .disabled(isRunning || isTestingLAN)
                .help("Probe every decoy now and send one labelled test message to each alert method")

                if appState.selfTestDetail?.lanTestAvailable == true {
                    Button {
                        Task { await testFromThisMac() }
                    } label: {
                        if isTestingLAN {
                            ProgressView().controlSize(.small)
                        } else {
                            Text("Test from this Mac")
                        }
                    }
                    .disabled(isRunning || isTestingLAN || appState.isTestingFromThisMac)
                    .help("Connect to one fake host, chosen at random by the sensor, from this Mac across the network, as an intruder would")
                }
            }
            .font(Typography.bodySmall)

            if let outcome {
                Text(outcome)
                    .font(Typography.bodySmall)
                    .foregroundStyle(
                        outcomeIsFailure
                            ? Theme.statusError(colorScheme)
                            : Theme.textSecondary(colorScheme)
                    )
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(Spacing.md)
        .background(Theme.backgroundSecondary(colorScheme))
        .cornerRadius(Spacing.radiusLg)
    }

    private func runSelfTest() async {
        isRunning = true
        defer { isRunning = false }
        do {
            let result = try await appState.runSelfTest()
            outcome = SelfTestOutcomeText.local(result)
            outcomeIsFailure = result.result == "failed"
        } catch {
            outcome = "Could not run the self-test: \(error.localizedDescription)"
            outcomeIsFailure = true
        }
    }

    private func testFromThisMac() async {
        isTestingLAN = true
        defer { isTestingLAN = false }
        do {
            let result = try await appState.testFromThisMac()
            outcome = SelfTestOutcomeText.fromThisMac(result)
            outcomeIsFailure = result.result == "failed"
        } catch {
            outcome = "Could not test from this Mac: \(error.localizedDescription)"
            outcomeIsFailure = true
        }
    }

    private func networkPath(_ network: NetworkPathPresentation) -> some View {
        VStack(alignment: .leading, spacing: Spacing.xs) {
            if let summary = network.summary {
                Label(summary, systemImage: "network")
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                if let detail = network.detail {
                    Text(detail)
                        .font(Typography.caption)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            ForEach(network.hosts) { host in
                HStack(alignment: .firstTextBaseline, spacing: Spacing.sm) {
                    Image(systemName: host.isVerified ? "checkmark.circle" : "circle.dashed")
                        .foregroundStyle(
                            host.isVerified
                                ? Theme.statusSuccess(colorScheme)
                                : Theme.textTertiary(colorScheme)
                        )
                        .accessibilityHidden(true)
                    Text(host.name)
                        .font(Typography.caption)
                        .foregroundStyle(Theme.textPrimary(colorScheme))
                    Text(host.address)
                        .font(Typography.caption)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                    Spacer()
                    Text(host.text)
                        .font(Typography.caption)
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                }
                .accessibilityElement(children: .combine)
            }
        }
        .help("Each Test from this Mac run proves the network path to one fake host")
    }

    private func icon(_ level: TripwirePresentation.Level) -> String {
        switch level {
        case .verified: return "checkmark.shield"
        case .warning: return "exclamationmark.triangle"
        case .failing: return "xmark.shield"
        }
    }

    private func color(_ level: TripwirePresentation.Level) -> Color {
        switch level {
        case .verified: return Theme.statusSuccess(colorScheme)
        case .warning: return Theme.statusWarning(colorScheme)
        case .failing: return Theme.statusError(colorScheme)
        }
    }
}

/// One-line summaries of a run, for the dashboard.
enum SelfTestOutcomeText {
    static func local(_ result: SelfTestRunResult) -> String {
        let passed = result.decoys.filter { $0.status == "passed" }.count
        let total = result.decoys.count
        switch result.result {
        case "passed":
            let methods = result.delivery.map(\.method)
            let delivery = methods.isEmpty
                ? ""
                : " A test message went to \(methods.joined(separator: ", "))."
            return "All \(total) decoys raised alerts.\(delivery)"
        case "partial":
            return "\(passed) of \(total) decoys verified; the rest were restarting, "
                + "or an alert method is failing."
        case "skipped":
            return result.reason == "no active decoys"
                ? "No active decoys to test."
                : "Every decoy was restarting. Try again in a minute."
        default:
            let failing = result.failing.map(\.label).joined(separator: ", ")
            return "Self-test failed: \(failing)."
        }
    }

    /// One run proves one fake host, drawn by the sensor.
    static func fromThisMac(_ result: SelfTestRunResult) -> String {
        guard let decoy = result.decoys.first else { return "No decoys to test from this Mac." }
        if result.result != "failed" {
            return "Reached \(decoy.name) (\(decoy.address)) across the network, and it raised an alert."
        }
        return "\(decoy.name) (\(decoy.address)): stage \(decoy.failedStage ?? 1) failed"
            + (decoy.reason.map { " (\($0))" } ?? "")
    }
}
