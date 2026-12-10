import SwiftUI

/// Settings card for Router Guard: what the sensor accepts as the network's
/// own router, DHCP server, DNS resolvers and IPv6 routers.
///
/// A value pinned on first use is shown as unconfirmed until the operator
/// confirms it. Trust on first use cannot detect an impersonation that was
/// already in place at install, so the operator is asked to check.
struct RouterGuardSettingsSection: View {
    @Environment(\.colorScheme) private var colorScheme
    let appState: AppState

    private enum LoadState: Equatable {
        case loading
        case waitingForSensor
        case loaded([NetworkPinPresentation])
        case unsupported
        case notRunning
        case failed(String)
    }

    @State private var state: LoadState = .loading
    @State private var confirming: NetworkPinPresentation?
    @State private var actionError: String?
    @State private var busyKind: String?

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            Text("ROUTER GUARD")
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))

            Text("The sensor alerts when the router, DHCP server, DNS resolvers or IPv6 routers change from what you accepted.")
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .fixedSize(horizontal: false, vertical: true)

            content

            if let actionError {
                Text(actionError)
                    .font(Typography.caption)
                    .foregroundStyle(Theme.statusError(colorScheme))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Spacing.md)
        .background(Theme.backgroundSecondary(colorScheme))
        .cornerRadius(Spacing.radiusLg)
        .task(id: appState.connectionState.isUsable) {
            guard appState.connectionState.isUsable else {
                state = .waitingForSensor
                return
            }
            await load()
        }
        .confirmationDialog(
            confirming?.confirmPrompt ?? "",
            isPresented: Binding(
                get: { confirming != nil },
                set: { if !$0 { confirming = nil } }
            ),
            titleVisibility: .visible,
            presenting: confirming
        ) { pin in
            Button("Yes, This Is Mine") {
                Task { await confirm(pin) }
            }
            Button("Cancel", role: .cancel) {}
        } message: { _ in
            Text("If you do not recognize it, do not confirm. Check the router's label or admin page first.")
        }
    }

    @ViewBuilder
    private var content: some View {
        switch state {
        case .loading:
            ProgressView().controlSize(.small)
        case .waitingForSensor:
            note("Router Guard's pins appear when the sensor answers.")
        case .unsupported:
            note("This sensor version does not include Router Guard.")
        case .notRunning:
            note("Router Guard is not running on this sensor.")
        case .failed(let message):
            note(message)
        case .loaded(let pins) where pins.isEmpty:
            note("Nothing pinned yet. The sensor pins what it sees after its next scan.")
        case .loaded(let pins):
            VStack(alignment: .leading, spacing: Spacing.s12) {
                ForEach(pins) { pin in
                    pinRow(pin)
                }
            }
        }
    }

    private func pinRow(_ pin: NetworkPinPresentation) -> some View {
        HStack(alignment: .top, spacing: Spacing.sm) {
            VStack(alignment: .leading, spacing: 2) {
                Text(pin.title)
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textPrimary(colorScheme))
                Text(pin.summary)
                    .font(Typography.mono)
                    .tracking(Typography.monoTracking)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                Text(pin.status)
                    .font(Typography.caption)
                    .foregroundStyle(
                        pin.needsConfirmation
                            ? Theme.statusWarning(colorScheme)
                            : Theme.textTertiary(colorScheme)
                    )
            }
            Spacer()
            if pin.needsConfirmation {
                Button("Confirm") { confirming = pin }
                    .disabled(busyKind != nil)
            }
        }
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(Typography.caption)
            .foregroundStyle(Theme.textTertiary(colorScheme))
            .fixedSize(horizontal: false, vertical: true)
    }

    private func load() async {
        guard let client = appState.sensorClient else {
            state = .failed("Connect to a sensor to see Router Guard.")
            return
        }
        do {
            let response: NetworkPinsResponse = try await client.request(.networkPins)
            let pins = response.pins.compactMap(NetworkPinPresentation.init)
            state = .loaded(NetworkIdentityKind.ordered.compactMap { kind in
                pins.first { $0.kind == kind }
            })
        } catch let error as SensorClientError {
            switch error.httpStatusCode {
            case 404: state = .unsupported
            case 503: state = .notRunning
            default: state = .failed("Could not load Router Guard: \(error.localizedDescription)")
            }
        } catch {
            state = .failed("Could not load Router Guard: \(error.localizedDescription)")
        }
    }

    private func confirm(_ pin: NetworkPinPresentation) async {
        guard let client = appState.sensorClient else { return }
        busyKind = pin.pin.kind
        actionError = nil
        defer { busyKind = nil }
        do {
            let _: NetworkPinAcceptResponse = try await client.request(
                .acceptNetworkPin(body: pin.confirmRequest)
            )
        } catch SensorClientError.badResponse(let status, let detail) where status == 409 {
            actionError = detail ?? "The network changed since this was pinned. Review the latest alert."
        } catch {
            actionError = "Could not confirm: \(error.localizedDescription)"
        }
        await load()
    }
}
