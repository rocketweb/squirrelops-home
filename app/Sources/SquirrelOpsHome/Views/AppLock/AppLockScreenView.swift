import SwiftUI

/// Everything the main window shows while sensor content is hidden: the
/// lock screen, the tamper screen, and the unreadable-Keychain screen.
/// It reads only lock state and whether a high or critical alert arrived;
/// no sensor data is rendered.
struct AppLockScreenView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.controlActiveState) private var activity
    let lock: AppLockController
    let appState: AppState

    @State private var prompt = SecurityKeyPromptModel()
    @State private var confirmingReset = false
    @State private var resetError: String?

    var body: some View {
        VStack(spacing: Spacing.lg) {
            Spacer(minLength: Spacing.lg)
            content
            Spacer(minLength: Spacing.lg)
            resetSection
        }
        .padding(Spacing.xl)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(Theme.background(colorScheme))
        .confirmationDialog(
            "Reset this Mac?",
            isPresented: $confirmingReset,
            titleVisibility: .visible
        ) {
            Button("Reset This Mac", role: .destructive) { reset() }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This deletes this Mac's pairing with the sensor and its app lock settings from the Keychain. Other saved sensors stay paired. To add this sensor again, you need its setup key unless it runs on this Mac. The sensor keeps monitoring, and other paired Macs and alert channels are not affected.")
        }
        .onChange(of: scenePhase == .active && activity == .key && lock.state == .locked,
                   initial: true) { _, active in
            guard !confirmingReset, !prompt.isActive,
                  let method = lock.takeAutomaticUnlock(isActive: active) else { return }
            unlock(with: method)
        }
        .onDisappear { prompt.cancel() }
    }

    @ViewBuilder
    private var content: some View {
        switch lock.state {
        case .tampered(let reason):
            message(
                icon: "lock.trianglebadge.exclamationmark",
                title: "SquirrelOps Home cannot verify its lock",
                detail: LockedPresentation.tamperExplanation(reason)
                    + " To protect your network data, this Mac does not connect to the sensor until it is reset and paired again."
            )
        case .unavailable(let detail):
            message(
                icon: "exclamationmark.lock",
                title: "SquirrelOps Home cannot read its settings",
                detail: detail
            )
            Button("Try Again") { lock.evaluate() }
        case .evaluating:
            ProgressView()
        default:
            lockedContent
        }
    }

    @ViewBuilder
    private var lockedContent: some View {
        Image(systemName: LockedPresentation.menuBarIconName)
            .font(.system(size: 44))
            .foregroundStyle(Theme.accentDefault(colorScheme))
            .accessibilityHidden(true)
        Text("SquirrelOps Home is locked")
            .font(Typography.h3)
            .tracking(Typography.h3Tracking)
            .foregroundStyle(Theme.textPrimary(colorScheme))
        Text("Monitoring continues in the background.")
            .font(Typography.bodySmall)
            .foregroundStyle(Theme.textSecondary(colorScheme))

        if let notice = LockedPresentation.criticalAlertNotice(for: appState) {
            Label(notice, systemImage: "bell.badge")
                .font(Typography.body)
                .foregroundStyle(Theme.statusWarning(colorScheme))
                .padding(Spacing.s12)
                .background(Theme.backgroundSecondary(colorScheme))
                .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
        }

        if lock.touchIDInvalidated {
            Text(AppLockControllerError.biometryChanged.errorDescription ?? "")
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.statusWarning(colorScheme))
                .multilineTextAlignment(.center)
                .frame(maxWidth: 420)
                .fixedSize(horizontal: false, vertical: true)
        }

        if prompt.isActive {
            SecurityKeyPromptView(model: prompt)
        } else {
            unlockButtons
        }

        if let error = lock.lastError {
            Text(error)
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.statusError(colorScheme))
                .multilineTextAlignment(.center)
                .frame(maxWidth: 420)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func unlock(with method: AppLockMethod) {
        switch method {
        case .touchID:
            Task { await lock.unlockWithTouchID() }
        case .securityKey:
            prompt.run { [lock] model in
                await lock.unlockWithSecurityKey(interaction: model)
            }
        }
    }

    @ViewBuilder
    private var unlockButtons: some View {
        let methods = lock.unlockMethods
        VStack(spacing: Spacing.s12) {
            if methods.contains(.touchID) {
                Button {
                    unlock(with: .touchID)
                } label: {
                    Label("Unlock with Touch ID", systemImage: "touchid")
                        .frame(minWidth: 220)
                }
                .controlSize(.large)
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
                .disabled(lock.isBusy)
            }
            if methods.contains(.securityKey) {
                Button {
                    unlock(with: .securityKey)
                } label: {
                    Label("Use security key", systemImage: "key.horizontal")
                        .frame(minWidth: 220)
                }
                .controlSize(.large)
                .disabled(lock.isBusy)
            }
            if methods.isEmpty {
                Text("No unlock method is available. Reset this Mac to pair again.")
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
            }
        }
    }

    @ViewBuilder
    private var resetSection: some View {
        VStack(spacing: Spacing.xs) {
            if let resetError {
                Text(resetError)
                    .font(Typography.caption)
                    .foregroundStyle(Theme.statusError(colorScheme))
            }
            if case .tampered = lock.state {
                Button("Reset This Mac…") { confirmingReset = true }
                    .controlSize(.large)
                    .buttonStyle(.borderedProminent)
            } else if lock.state != .evaluating {
                Button("Reset This Mac…") { confirmingReset = true }
                    .buttonStyle(.plain)
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
            }
        }
    }

    private func message(icon: String, title: String, detail: String) -> some View {
        VStack(spacing: Spacing.md) {
            Image(systemName: icon)
                .font(.system(size: 44))
                .foregroundStyle(Theme.statusWarning(colorScheme))
                .accessibilityHidden(true)
            Text(title)
                .font(Typography.h3)
                .tracking(Typography.h3Tracking)
                .foregroundStyle(Theme.textPrimary(colorScheme))
                .multilineTextAlignment(.center)
            Text(detail)
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .multilineTextAlignment(.center)
                .frame(maxWidth: 460)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func reset() {
        prompt.cancel()
        do {
            try lock.resetThisMac()
            resetError = nil
        } catch {
            resetError = error.localizedDescription
        }
    }
}
