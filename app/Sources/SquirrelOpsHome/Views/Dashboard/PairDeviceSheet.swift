import AppKit
import CoreImage.CIFilterBuiltins
import LocalAuthentication
import Security
import SquirrelOpsLocalEnrollment
import SwiftUI

enum PairingAuthorization {
    static func confirm() async throws {
        // Only an administrator may use their own biometrics. For a standard
        // account let macOS collect an administrator's credentials directly.
        var groups = [gid_t](repeating: 0, count: Int(NGROUPS_MAX))
        let n = getgroups(Int32(groups.count), &groups)
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        if n > 0, groups.prefix(Int(n)).contains(80),
           context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) {
            guard try await context.evaluatePolicy(.deviceOwnerAuthentication,
                localizedReason: "Show a one-time key for full control of this sensor") else {
                throw CancellationError()
            }
        } else {
            try await Task.detached {
                var authorization: AuthorizationRef?
                guard AuthorizationCreate(nil, nil, [], &authorization) == errAuthorizationSuccess,
                      let authorization else { throw CancellationError() }
                defer { AuthorizationFree(authorization, .destroyRights) }
                let status = "system.privilege.admin".withCString { name in
                    var item = AuthorizationItem(name: name, valueLength: 0, value: nil, flags: 0)
                    return withUnsafeMutablePointer(to: &item) { pointer in
                        var rights = AuthorizationRights(count: 1, items: pointer)
                        return AuthorizationCopyRights(authorization, &rights, nil,
                            [.interactionAllowed, .extendRights], nil)
                    }
                }
                guard status == errAuthorizationSuccess else { throw CancellationError() }
            }.value
        }
    }
}

struct PairDeviceSheet: View {
    let lock: AppLockController
    @Environment(\.dismiss) private var dismiss
    @State private var invitation: DeviceInvitation?
    @State private var failed = false

    var body: some View {
        VStack(spacing: 16) {
            Text("Pair another device").font(.title2.bold())
            if let value = invitation, lock.contentVisible {
                Text("On your iPhone, choose Connect to a sensor, then Scan a pairing QR code.")
                    .multilineTextAlignment(.center)
                if let image = qr(value) {
                    Image(nsImage: image).interpolation(.none).resizable()
                        .frame(width: 285, height: 285).padding(16).background(.white)
                        .accessibilityHidden(true)
                }
                Text(value.setup_key).font(.title3.monospaced().bold()).privacySensitive()
                Text("Anyone with this key can manage this sensor. Keep it private.")
                    .font(.callout).foregroundStyle(.secondary)
                TimelineView(.periodic(from: .now, by: 1)) { tick in
                    let seconds = max(0, value.expires_at - Int(tick.date.timeIntervalSince1970))
                    Text("Expires in \(seconds / 60)m \(seconds % 60)s • Hides after 90 seconds")
                        .font(.caption.monospacedDigit())
                }
            } else if failed {
                Text("Check that this Mac is running the 2.5 sensor and helper and is sharing a LAN address. Try again in a minute.")
            } else {
                ProgressView("Confirm your identity on this Mac…")
            }
            Button("Close") { invitation = nil; dismiss() }.keyboardShortcut(.cancelAction)
        }
        .padding(28).frame(width: 460)
        .task {
            do {
                let value = try await lock.localInvitation()
                guard !Task.isCancelled else { return }
                invitation = value
                let remaining = TimeInterval(value.expires_at) - Date().timeIntervalSince1970
                try await Task.sleep(for: .seconds(min(90, max(0, remaining))))
                invitation = nil
                dismiss()
            } catch is CancellationError { dismiss() }
            catch is LAError { dismiss() }
            catch { failed = true }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            if invitation != nil { invitation = nil; dismiss() }
        }
        .onDisappear { invitation = nil }
    }

    private func qr(_ item: DeviceInvitation) -> NSImage? {
        guard let raw = try? JSONEncoder().encode(item) else { return nil }
        let text = raw.base64EncodedString().replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(("squirrelops-pair:1:" + text).utf8)
        filter.correctionLevel = "M"
        guard let image = filter.outputImage,
              let cg = CIContext().createCGImage(image, from: image.extent) else { return nil }
        return NSImage(cgImage: cg, size: image.extent.size)
    }
}
