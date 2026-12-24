import SwiftUI

struct MacRemoteAccess: View {
    let client: SensorClient
    let route: MacSensorRoute
    let online: Bool
    @State private var info: TailnetStatus?
    @State private var working = false
    @State private var note: String?
    @State private var asking = false

    var body: some View {
        SettingsPanel("Remote access", symbol: "network") {
            LabeledContent("Current connection", value: online ? (route.current == route.lan ? "Local network" : "Tailscale") : "Offline")
            LabeledContent("Tailscale address", value: info?.address ?? route.saved?.address ?? "Unavailable")
            Text("Use the same tailnet on this Mac and the Linux sensor. Allow access to the sensor’s management port.")
                .font(.callout).foregroundStyle(.secondary)
            HStack {
                if info?.enabled == true || route.saved != nil {
                    Button("Test remote connection") { Task { await run(.test) } }
                    Button("Disable remote access", role: .destructive) { Task { await run(.disable) } }
                } else {
                    Button("Enable remote access") { asking = true }
                        .disabled(info?.address == nil || info?.remote == true)
                }
                if working { ProgressView().controlSize(.small) }
            }
            .disabled(working)
            if let note { Text(note).font(.callout).foregroundStyle(.secondary) }
        }
        .confirmationDialog("Allow this Mac to manage the sensor over Tailscale?", isPresented: $asking) {
            Button("Enable remote access") { Task { await run(.enable) } }
        }
        .task(id: online) { if online { await run(.check) } }
    }

    private enum Action { case check, enable, disable, test }
    private func run(_ action: Action) async {
        guard online, !working else { return }
        working = true
        defer { working = false }
        note = nil
        do {
            let endpoint: Endpoint = switch action {
            case .check, .test: .tailnet
            case .enable: .setTailnet(true)
            case .disable: .setTailnet(false)
            }
            let status: TailnetStatus = try await client.request(endpoint)
            try Task.checkCancellation()
            info = status
            if !status.enabled {
                if route.saved != nil { try route.disable() }
                if status.address == nil { note = "Sign in to Tailscale on the Linux sensor first." }
            } else if action != .check || route.saved == nil {
                try await route.test(status, session: client.session)
                note = "Verified this sensor over Tailscale."
            }
        } catch {
            note = info?.enabled == true
                ? "Access is enabled on the sensor. Connect Tailscale and test again to verify it."
                : "Check your connection. Remote access requires a native Linux 2.5 sensor."
        }
    }
}
