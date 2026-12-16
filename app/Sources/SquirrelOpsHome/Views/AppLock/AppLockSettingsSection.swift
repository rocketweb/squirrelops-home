import SwiftUI

/// Settings card for the optional app lock: the on/off control, Touch ID,
/// and enrolled security keys. Turning the lock off and adding or removing
/// a method ask for a fresh Touch ID or security-key confirmation first.
struct AppLockSettingsSection: View {
    @Environment(\.colorScheme) private var colorScheme
    let lock: AppLockController

    enum Change: Equatable {
        case enable
        case disable
        case setUpTouchID
        case removeTouchID
        case addSecurityKey(name: String)
        case removeSecurityKey(UUID)

        var isToggle: Bool { self == .enable || self == .disable }
    }

    /// The removal confirmation's message. It says only what the app does:
    /// it deletes this Mac's record of the method. It cannot see what a
    /// security key keeps, so it makes no claim about the key's storage.
    /// Plain text with no view state, so it is callable off the main actor.
    nonisolated static func removalMessage(for change: Change) -> String {
        switch change {
        case .removeTouchID:
            return "Touch ID will no longer unlock SquirrelOps Home on this Mac. You can set it up again later."
        case .removeSecurityKey:
            return "This key will no longer unlock SquirrelOps Home on this Mac. To use it again, add it again."
        case .enable, .disable, .setUpTouchID, .addSecurityKey:
            // Not removals; this dialog is never shown for them.
            return ""
        }
    }

    @State private var pendingConfirmation: Change?
    @State private var offeredConfirmation = false
    @State private var confirmPrompt = SecurityKeyPromptModel()
    @State private var enrolPrompt = SecurityKeyPromptModel()
    @State private var namingKey = false
    @State private var newKeyName = ""
    @State private var removing: Change?
    @State private var errorMessage: String?
    @State private var working = false

    private let touchID = TouchIDAuthenticator()

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            Text("APP LOCK")
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))

            Toggle(isOn: Binding(
                get: { lock.isLockEnabled },
                set: { request($0 ? .enable : .disable) }
            )) {
                Text("Require Touch ID or a security key to open SquirrelOps Home")
                    .font(Typography.body)
                    .foregroundStyle(Theme.textPrimary(colorScheme))
            }
            .toggleStyle(.switch)
            .disabled(working || !(lock.configuration?.hasEnrolledMethod ?? false))

            Text(lock.configuration?.hasEnrolledMethod == true
                ? "Locks at every launch, when this Mac sleeps, and when the screen locks. Monitoring and alerts continue while locked; notifications only say that an alert arrived."
                : "Set up Touch ID or add a security key below, then turn the lock on.")
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .fixedSize(horizontal: false, vertical: true)

            Divider()
            touchIDRow
            Divider()
            securityKeysList

            if enrolPrompt.isActive {
                SecurityKeyPromptView(model: enrolPrompt)
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(Typography.caption)
                    .foregroundStyle(Theme.statusError(colorScheme))
                    .fixedSize(horizontal: false, vertical: true)
            }

            Text("The lock is a privacy screen for this app on this Mac. It does not stop someone who knows this Mac's login password or has an administrator account, and it does not change what other paired Macs or alert channels receive.")
                .font(Typography.caption)
                .foregroundStyle(Theme.textTertiary(colorScheme))
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Spacing.md)
        .background(Theme.backgroundSecondary(colorScheme))
        .cornerRadius(Spacing.radiusLg)
        .sheet(isPresented: Binding(
            get: { pendingConfirmation != nil },
            set: { if !$0 { cancelConfirmation() } }
        )) {
            confirmationSheet
        }
        .onDisappear {
            confirmPrompt.cancel()
            enrolPrompt.cancel()
        }
        .sheet(isPresented: $namingKey) {
            nameKeySheet
        }
        .confirmationDialog(
            "Remove this unlock method?",
            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }),
            titleVisibility: .visible,
            presenting: removing
        ) { change in
            Button("Remove", role: .destructive) { request(change) }
            Button("Cancel", role: .cancel) {}
        } message: { change in
            Text(Self.removalMessage(for: change))
        }
    }

    // MARK: Rows

    @ViewBuilder
    private var touchIDRow: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 2) {
                Text("Touch ID")
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textPrimary(colorScheme))
                Text(touchIDStatus)
                    .font(Typography.caption)
                    .foregroundStyle(lock.touchIDInvalidated ? Theme.statusWarning(colorScheme) : Theme.textTertiary(colorScheme))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            if lock.configuration?.touchID != nil && !lock.touchIDInvalidated {
                Button("Remove") { removing = .removeTouchID }
                    .disabled(working)
            } else {
                Button(lock.touchIDInvalidated ? "Set Up Again" : "Set Up") { request(.setUpTouchID) }
                    .disabled(working || touchID.availability() != .available)
            }
        }
    }

    private var touchIDStatus: String {
        if lock.touchIDInvalidated {
            return "Fingerprints changed since setup, so Touch ID does not unlock. Set it up again."
        }
        if let enrolled = lock.configuration?.touchID {
            return "Set up \(enrolled.enrolledAt.formatted(date: .abbreviated, time: .omitted))."
        }
        switch touchID.availability() {
        case .available: return "Not set up."
        case .notEnrolled: return "Add a fingerprint in System Settings to use Touch ID."
        case .lockedOut: return "Touch ID is locked. Unlock this Mac with its password first."
        case .unavailable: return "This Mac has no Touch ID sensor available."
        }
    }

    @ViewBuilder
    private var securityKeysList: some View {
        VStack(alignment: .leading, spacing: Spacing.sm) {
            Text("Security keys")
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textPrimary(colorScheme))
            ForEach(lock.configuration?.securityKeys ?? []) { key in
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(key.name)
                            .font(Typography.bodySmall)
                            .foregroundStyle(Theme.textPrimary(colorScheme))
                        Text("Added \(key.enrolledAt.formatted(date: .abbreviated, time: .omitted))"
                            + (key.requiresUserVerification ? ", PIN required" : ""))
                            .font(Typography.caption)
                            .foregroundStyle(Theme.textTertiary(colorScheme))
                    }
                    Spacer()
                    Button("Remove") { removing = .removeSecurityKey(key.id) }
                        .disabled(working)
                }
            }
            Button("Add Security Key…") {
                newKeyName = ""
                namingKey = true
            }
            .disabled(working)
            Text("Use a FIDO2 security key plugged in over USB. Older U2F-only keys, NFC, and Bluetooth are not supported. If the key has a PIN, you enter it each time you unlock.")
                .font(Typography.caption)
                .foregroundStyle(Theme.textTertiary(colorScheme))
        }
    }

    // MARK: Sheets

    private var nameKeySheet: some View {
        VStack(alignment: .leading, spacing: Spacing.md) {
            Text("Add a security key")
                .font(Typography.h3)
            Text("Name it so you can tell your keys apart. You will touch the key twice: once to create its credential and once to prove it unlocks.")
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .fixedSize(horizontal: false, vertical: true)
            TextField("Key name", text: $newKeyName)
                .textFieldStyle(.roundedBorder)
            HStack {
                Button("Cancel", role: .cancel) { namingKey = false }
                Spacer()
                Button("Continue") {
                    namingKey = false
                    request(.addSecurityKey(name: newKeyName))
                }
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(Spacing.lg)
        .frame(width: 420)
    }

    private var confirmationSheet: some View {
        VStack(alignment: .leading, spacing: Spacing.md) {
            Text("Confirm it is you")
                .font(Typography.h3)
            Text("Changing the app lock needs Touch ID or one of your security keys.")
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
            if confirmPrompt.isActive {
                SecurityKeyPromptView(model: confirmPrompt)
            } else {
                HStack {
                    if lock.unlockMethods.contains(.touchID) {
                        Button {
                            Task { await confirm(with: .touchID) }
                        } label: {
                            Label("Use Touch ID", systemImage: "touchid")
                        }
                        .keyboardShortcut(.defaultAction)
                    }
                    if lock.unlockMethods.contains(.securityKey) {
                        Button {
                            confirmPrompt.run { model in await confirm(with: .securityKey, interaction: model) }
                        } label: {
                            Label("Use Security Key", systemImage: "key.horizontal")
                        }
                    }
                }
                Button("Cancel", role: .cancel) { cancelConfirmation() }
            }
            if let errorMessage {
                Text(errorMessage)
                    .font(Typography.caption)
                    .foregroundStyle(Theme.statusError(colorScheme))
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .padding(Spacing.lg)
        .frame(width: 440)
        .onAppear {
            guard !offeredConfirmation, let method = lock.singleMethod else { return }
            offeredConfirmation = true
            switch method {
            case .touchID:
                Task { await confirm(with: .touchID) }
            case .securityKey:
                confirmPrompt.run { model in await confirm(with: .securityKey, interaction: model) }
            }
        }
    }

    // MARK: Actions

    private func needsConfirmation(_ change: Change) -> Bool {
        change.isToggle ? !lock.hasFreshConfirmation && lock.configuration?.hasEnrolledMethod == true
            : lock.changeNeedsConfirmation
    }

    private func request(_ change: Change) {
        errorMessage = nil
        if needsConfirmation(change) {
            offeredConfirmation = false
            pendingConfirmation = change
        } else {
            perform(change)
        }
    }

    private func confirm(with method: AppLockMethod, interaction: (any SecurityKeyInteraction)? = nil) async {
        do {
            try await lock.confirmIdentity(with: method, interaction: interaction)
            let change = pendingConfirmation
            pendingConfirmation = nil
            errorMessage = nil
            if let change { perform(change) }
        } catch is CancellationError {
            return
        } catch BiometricError.cancelled {
            return
        } catch {
            errorMessage = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
    }

    private func cancelConfirmation() {
        confirmPrompt.cancel()
        pendingConfirmation = nil
    }

    private func perform(_ change: Change) {
        working = true
        switch change {
        case .addSecurityKey(let name):
            enrolPrompt.run { model in
                await apply { try await lock.addSecurityKey(name: name, interaction: model) }
            }
        default:
            Task {
                await apply {
                    switch change {
                    case .enable: try await lock.setEnabled(true)
                    case .disable: try await lock.setEnabled(false)
                    case .setUpTouchID: try await lock.enrollTouchID()
                    case .removeTouchID: try await lock.removeTouchID()
                    case .removeSecurityKey(let id): try await lock.removeSecurityKey(id: id)
                    case .addSecurityKey: break
                    }
                }
            }
        }
    }

    private func apply(_ action: () async throws -> Void) async {
        defer { working = false }
        do {
            try await action()
            errorMessage = nil
        } catch is CancellationError {
            errorMessage = nil
        } catch BiometricError.cancelled {
            errorMessage = nil
        } catch {
            errorMessage = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
        }
    }
}
