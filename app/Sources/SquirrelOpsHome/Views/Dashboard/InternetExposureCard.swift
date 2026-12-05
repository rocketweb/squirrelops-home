import SwiftUI

/// Every port the router reports forwarding from the internet, on the dashboard.
///
/// Read-only: forwards are marked Expected from their alert, where the
/// operator sees why each one was raised. The card refreshes whenever the
/// alert list changes, which is when the audit has something new to show.
struct InternetExposureCard: View {
    let appState: AppState
    @Environment(\.colorScheme) private var colorScheme
    @State private var status: InternetExposureStatus?
    @State private var loadFailed = false

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.sm) {
            Text("INTERNET EXPOSURE")
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))

            VStack(alignment: .leading, spacing: Spacing.sm) {
                if let status {
                    content(status)
                } else if loadFailed {
                    note("The sensor did not report its router audit.")
                } else {
                    ProgressView()
                        .controlSize(.small)
                }
            }
            .padding(Spacing.md)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.backgroundSecondary(colorScheme))
            .cornerRadius(Spacing.radiusLg)
        }
        .task(id: appState.alerts.count) { await load() }
    }

    @ViewBuilder
    private func content(_ status: InternetExposureStatus) -> some View {
        let open = status.mappings.filter { $0.state == "active" }
        if let auditNote = status.auditNote {
            note(auditNote)
        }
        if open.isEmpty {
            if status.auditNote == nil {
                note("Your router reports no ports forwarded from the internet.")
            }
        } else {
            // Shown even when the last check could not reach the router: these
            // are the last forwards it reported, and none is closed on silence.
            Text("\(open.count) port\(open.count == 1 ? "" : "s") forwarded from the internet")
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textPrimary(colorScheme))
            let connections = PortMapping.connectionNames(open)
            ForEach(open) { mapping in
                HStack(spacing: Spacing.sm) {
                    SeverityDot(severity: mapping.acceptedAt == nil ? mapping.severity : "low")
                    Text("\(mapping.serviceName) to \(mapping.deviceName)")
                        .font(Typography.bodySmall)
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                        .lineLimit(1)
                    Spacer()
                    if mapping.acceptedAt != nil {
                        Text("Expected")
                            .font(Typography.caption)
                            .foregroundStyle(Theme.textTertiary(colorScheme))
                    }
                    if let connection = connections[mapping.mappingId] {
                        Text(connection)
                            .font(Typography.caption)
                            .foregroundStyle(Theme.textTertiary(colorScheme))
                    }
                    Text(mapping.forwardLabel)
                        .font(Typography.mono)
                        .tracking(Typography.monoTracking)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                }
            }
        }
        if status.natpmpEnabled == true {
            note("Your router also answers NAT-PMP or PCP. Ports opened that way are not listed, so this list may be incomplete.")
        }
        if status.lastReadComplete == false {
            note("The router's last answer was incomplete. Forwards it did not list are kept until a complete answer.")
        }
        note("This is what the router reports, not an outside scan. Forwards set by hand in the router appear only if the router lists them over UPnP.")
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(Typography.caption)
            .foregroundStyle(Theme.textTertiary(colorScheme))
            .fixedSize(horizontal: false, vertical: true)
    }

    private func load() async {
        guard let client = appState.sensorClient else { return }
        do {
            let fetched: InternetExposureStatus = try await client.request(.internetExposure)
            await MainActor.run {
                status = fetched
                loadFailed = false
            }
        } catch {
            await MainActor.run { loadFailed = status == nil }
        }
    }
}
