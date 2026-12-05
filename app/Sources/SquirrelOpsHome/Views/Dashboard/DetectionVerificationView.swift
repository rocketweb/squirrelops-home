import SwiftUI

/// "Detection last verified" with the self-test actions.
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
                content(presentation)
            }
        }
        .task {
            try? await appState.refreshSelfTest()
        }
    }

    private func content(_ presentation: TripwirePresentation) -> some View {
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
                    .disabled(isRunning || isTestingLAN)
                    .help("Connect to each fake host from this Mac, across the network, as an intruder would")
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
            let results = try await appState.testFromThisMac()
            outcome = SelfTestOutcomeText.fromThisMac(results)
            outcomeIsFailure = results.contains { $0.result == "failed" }
        } catch {
            outcome = "Could not test from this Mac: \(error.localizedDescription)"
            outcomeIsFailure = true
        }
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

    static func fromThisMac(_ results: [SelfTestRunResult]) -> String {
        guard !results.isEmpty else { return "No decoys to test from this Mac." }
        let failed = results.filter { $0.result == "failed" }
        if failed.isEmpty {
            let hosts = results.flatMap(\.decoys).map(\.address)
            return "Reached \(hosts.joined(separator: ", ")) across the network, and each raised an alert."
        }
        return failed.flatMap(\.decoys).map { decoy in
            "\(decoy.address): stage \(decoy.failedStage ?? 1) failed"
                + (decoy.reason.map { " (\($0))" } ?? "")
        }.joined(separator: "; ")
    }
}
