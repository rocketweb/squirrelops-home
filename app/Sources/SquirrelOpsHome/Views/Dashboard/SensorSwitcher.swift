import SwiftUI

struct SensorSwitcher: View {
    let lock: AppLockController
    let current: PairingManager.PairedSensor
    @State private var enrollment: Enrollment?
    @State private var failure: String?

    private struct Enrollment: Identifiable {
        let id = UUID()
        let manager: PairingManager
    }

    var body: some View {
        VStack(spacing: 0) {
            Divider()
            Menu {
                ForEach(lock.savedSensors, id: \.credentialIdentifier) { sensor in
                    Button {
                        perform { try lock.switchSensor(to: sensor) }
                    } label: {
                        Label(
                            "\(sensor.name) (\(location(sensor)))",
                            systemImage: sensor == current ? "checkmark" : icon(sensor)
                        )
                    }
                    .disabled(sensor == current)
                }
                Divider()
                Button {
                    perform { enrollment = Enrollment(manager: try lock.enrollmentManager()) }
                } label: {
                    Label("Add Sensor…", systemImage: "plus")
                }
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: icon(current))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(current.name).font(.headline)
                        Text(location(current)).font(.caption).foregroundStyle(.secondary)
                    }
                    .lineLimit(1)
                    .truncationMode(.middle)
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.up.chevron.down").font(.caption)
                }
                .contentShape(Rectangle())
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize(horizontal: false, vertical: true)
            .help("Switch sensors or add another sensor")
            .accessibilityLabel("Switch sensor, \(current.name), \(location(current))")
            .padding(12)
        }
        .sheet(item: $enrollment) { item in
            SetupFlow(pairingManager: item.manager) { _ in enrollment = nil }
                .frame(width: 680, height: 520)
                .overlay(alignment: .topTrailing) {
                    Button("Cancel") {
                        item.manager.cancelEnrollment()
                        enrollment = nil
                    }
                        .keyboardShortcut(.cancelAction)
                        .disabled(item.manager.isPairing)
                        .padding()
                }
                .interactiveDismissDisabled(item.manager.isPairing)
                .onDisappear { item.manager.cancelEnrollment() }
        }
        .alert("Couldn’t switch sensors", isPresented: Binding(
            get: { failure != nil }, set: { if !$0 { failure = nil } }
        )) {
            Button("OK") { failure = nil }
        } message: {
            Text(failure ?? "")
        }
    }

    private func perform(_ action: () throws -> Void) {
        do { try action() }
        catch { failure = "Check the saved pairing and Keychain access, then try again." }
    }

    private func icon(_ sensor: PairingManager.PairedSensor) -> String {
        SensorWaitStatus.isLocal(sensor.baseURL) ? "desktopcomputer" : "network"
    }

    private func location(_ sensor: PairingManager.PairedSensor) -> String {
        if SensorWaitStatus.isLocal(sensor.baseURL) { return "This Mac" }
        return (sensor.baseURL.host ?? sensor.name) + (sensor.baseURL.port.map { ":\($0)" } ?? "")
    }
}
