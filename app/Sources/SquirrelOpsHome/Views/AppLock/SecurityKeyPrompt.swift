import SwiftUI

/// Drives one security-key operation in the UI: shows what the key needs
/// and collects the PIN when the key asks for one.
@MainActor
@Observable
final class SecurityKeyPromptModel: SecurityKeyInteraction {
    private(set) var isActive = false
    private(set) var status: SecurityKeyStatus?
    private(set) var pinRequest: SecurityKeyPINRequest?
    var pinEntry = ""

    @ObservationIgnored private var pinContinuation: CheckedContinuation<String, any Error>?
    @ObservationIgnored private var task: Task<Void, Never>?
    /// Identifies the current run, so a cancelled run that finishes
    /// unwinding later cannot reset a newer one.
    @ObservationIgnored private var runID = 0

    func update(_ status: SecurityKeyStatus) {
        guard isActive else { return }
        self.status = status
    }

    func requestPIN(_ request: SecurityKeyPINRequest) async throws -> String {
        pinContinuation?.resume(throwing: CancellationError())
        pinEntry = ""
        pinRequest = request
        return try await withCheckedThrowingContinuation { continuation in
            pinContinuation = continuation
        }
    }

    var canSubmitPIN: Bool {
        guard let pinRequest else { return false }
        return (try? PINPolicy.normalized(pinEntry, minimumLength: pinRequest.minimumLength)) != nil
    }

    func submitPIN() {
        guard canSubmitPIN, let continuation = pinContinuation else { return }
        let pin = pinEntry
        pinEntry = ""
        pinRequest = nil
        pinContinuation = nil
        continuation.resume(returning: pin)
    }

    /// Run an operation that talks to a key. Cancelling the task sends
    /// CTAPHID_CANCEL to the key.
    func run(_ operation: @escaping @MainActor (SecurityKeyPromptModel) async -> Void) {
        cancel()
        runID &+= 1
        let id = runID
        isActive = true
        status = nil
        task = Task { [weak self] in
            guard let self else { return }
            await operation(self)
            if self.runID == id {
                self.finish()
            }
        }
    }

    func cancel() {
        task?.cancel()
        task = nil
        runID &+= 1
        pinContinuation?.resume(throwing: CancellationError())
        finish()
    }

    private func finish() {
        pinContinuation = nil
        pinRequest = nil
        pinEntry = ""
        status = nil
        isActive = false
    }

    static func describe(_ status: SecurityKeyStatus?) -> String {
        switch status {
        case .waitingForKey: return "Insert your security key."
        case .choosingKey: return "Touch the security key you want to use."
        case .touchKey: return "Touch your security key."
        case .touchAgainToConfirm: return "Touch your security key again to confirm it works."
        case .working, nil: return "Talking to your security key."
        }
    }
}

/// Status and PIN entry for a running security-key operation.
struct SecurityKeyPromptView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Bindable var model: SecurityKeyPromptModel
    @FocusState private var pinFocused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            if let request = model.pinRequest {
                Text("Enter the PIN for your security key.")
                    .font(Typography.body)
                    .foregroundStyle(Theme.textPrimary(colorScheme))
                if request.previousAttemptWasWrong {
                    Text("That PIN was not accepted.")
                        .font(Typography.bodySmall)
                        .foregroundStyle(Theme.statusError(colorScheme))
                }
                if let attempts = request.attemptsRemaining {
                    Text(attempts == 1
                        ? "1 attempt left before the key locks its PIN."
                        : "\(attempts) attempts left before the key locks its PIN.")
                        .font(Typography.caption)
                        .foregroundStyle(attempts <= 3 ? Theme.statusWarning(colorScheme) : Theme.textTertiary(colorScheme))
                }
                SecureField("Security key PIN", text: $model.pinEntry)
                    .textFieldStyle(.roundedBorder)
                    .focused($pinFocused)
                    .onSubmit { model.submitPIN() }
                    .onAppear { pinFocused = true }
                HStack {
                    Button("Cancel", role: .cancel) { model.cancel() }
                    Spacer()
                    Button("Continue") { model.submitPIN() }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!model.canSubmitPIN)
                }
            } else {
                HStack(spacing: Spacing.sm) {
                    ProgressView().controlSize(.small)
                    Text(SecurityKeyPromptModel.describe(model.status))
                        .font(Typography.body)
                        .foregroundStyle(Theme.textPrimary(colorScheme))
                }
                Button("Cancel", role: .cancel) { model.cancel() }
            }
        }
        .padding(Spacing.md)
        .frame(maxWidth: 360, alignment: .leading)
        .background(Theme.backgroundSecondary(colorScheme))
        .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
    }
}
