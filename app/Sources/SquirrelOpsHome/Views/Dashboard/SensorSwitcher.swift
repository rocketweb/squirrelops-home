import SwiftUI

struct SensorSwitcher: View {
    @Environment(\.colorScheme) private var colorScheme
    let lock: AppLockController
    let current: PairingManager.PairedSensor
    @State private var enrollment: Enrollment?
    @State private var failure: String?
    @State private var inviting = false
    @State private var editingAddress = false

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
                if SensorWaitStatus.isLocal(current.baseURL) {
                    Button("Pair another device…", systemImage: "qrcode") { inviting = true }
                }
                if current.supportsLANMove {
                    Button("Change local address…", systemImage: "network") { editingAddress = true }
                }
                Button {
                    perform { enrollment = Enrollment(manager: try lock.enrollmentManager()) }
                } label: {
                    Label("Add Sensor…", systemImage: "plus")
                }
            } label: {
                HStack(spacing: 8) {
                    Image(systemName: icon(current))
                        .foregroundStyle(Theme.accentText(colorScheme))
                        .frame(width: 28, height: 28)
                        .background(Theme.accentMuted(colorScheme), in: RoundedRectangle(cornerRadius: 7))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(location(current)).font(.system(size: 12, weight: .semibold))
                        Text(subtitle).font(.caption).foregroundStyle(Theme.textSecondary(colorScheme))
                    }
                    .lineLimit(1)
                    .truncationMode(.middle)
                    Spacer(minLength: 0)
                    Image(systemName: "chevron.up.chevron.down").font(.caption)
                }
                .foregroundStyle(Theme.textPrimary(colorScheme))
                .contentShape(Rectangle())
                .accessibilityElement(children: .ignore)
            }
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            .fixedSize(horizontal: false, vertical: true)
            .help("Switch sensors or add another sensor")
            .accessibilityLabel("Switch sensor, \(current.name), \(location(current))")
            .padding(.horizontal, 10)
            .padding(.vertical, 12)
        }
        .sheet(isPresented: $editingAddress) {
            LocalAddressSheet(lock: lock, sensor: current)
        }
        .sheet(isPresented: $inviting) {
            PairDeviceSheet(lock: lock)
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

    private var subtitle: String {
        if current.name != "SquirrelOps Home Sensor" { return current.name }
        return SensorWaitStatus.isLocal(current.baseURL) ? "Local sensor" : "Remote sensor"
    }

    private func icon(_ sensor: PairingManager.PairedSensor) -> String {
        SensorWaitStatus.isLocal(sensor.baseURL) ? "desktopcomputer" : "network"
    }

    private func location(_ sensor: PairingManager.PairedSensor) -> String {
        if SensorWaitStatus.isLocal(sensor.baseURL) { return "This Mac" }
        let host = sensor.baseURL.host ?? sensor.name
        guard let port = sensor.baseURL.port, port != 8443 else { return host }
        return "\(host):\(port)"
    }
}

private struct LocalAddressSheet: View {
    @Environment(\.dismiss) private var dismiss
    let lock: AppLockController
    let sensor: PairingManager.PairedSensor
    @State private var host = ""
    @State private var failed = false
    @State private var check: Task<Void, Never>?

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.md) {
            Text("Change local address").font(Typography.h3)
            Text("If your router assigned a new address, enter it here. SquirrelOps verifies the same Linux 2.5 sensor before saving. Your pairing and App Lock settings stay in place.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            LabeledContent("Current address", value: sensor.baseURL.host ?? sensor.name)
            LabeledContent("Port", value: String(sensor.baseURL.port ?? 8443))
            TextField("New local IPv4 address", text: $host)
                .disabled(check != nil)
                .onChange(of: host) { _, _ in failed = false }
            if failed {
                Text("Couldn’t verify this address. Check the local network and the sensor’s address. The saved address hasn’t changed.")
                    .foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if check != nil { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel") { check?.cancel(); dismiss() }.keyboardShortcut(.cancelAction)
                Button("Verify and save") {
                    failed = false
                    let input = host
                    check = Task {
                        defer { check = nil }
                        do {
                            try await lock.changeLocalAddress(input, for: sensor)
                            dismiss()
                        } catch is CancellationError { dismiss() }
                        catch { failed = true }
                    }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(check != nil || (try? sensor.movingToLANHost(host)) == nil)
            }
        }
        .padding(Spacing.xl).frame(width: 440)
        .onDisappear { check?.cancel() }
    }
}
