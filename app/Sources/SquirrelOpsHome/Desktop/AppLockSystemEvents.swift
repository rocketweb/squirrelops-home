import AppKit
import Foundation

/// Lock triggers from the system: the Mac going to sleep, the screen
/// locking, and the login session resigning active (fast user switching or
/// the login window).
@MainActor
final class AppLockSystemEvents {
    private var workspaceTokens: [NSObjectProtocol] = []
    private var distributedTokens: [NSObjectProtocol] = []

    /// `com.apple.screenIsLocked` is the distributed notification loginwindow
    /// posts when the screen locks; it is not a public constant.
    static let screenIsLocked = Notification.Name("com.apple.screenIsLocked")

    func start(_ handler: @escaping @MainActor (AppLockTrigger) -> Void) {
        guard workspaceTokens.isEmpty else { return }
        let workspace = NSWorkspace.shared.notificationCenter
        let pairs: [(Notification.Name, AppLockTrigger)] = [
            (NSWorkspace.willSleepNotification, .sleep),
            (NSWorkspace.sessionDidResignActiveNotification, .sessionResignedActive),
        ]
        for (name, trigger) in pairs {
            workspaceTokens.append(workspace.addObserver(forName: name, object: nil, queue: .main) { _ in
                MainActor.assumeIsolated { handler(trigger) }
            })
        }
        distributedTokens.append(DistributedNotificationCenter.default().addObserver(
            forName: Self.screenIsLocked, object: nil, queue: .main
        ) { _ in
            MainActor.assumeIsolated { handler(.screenLocked) }
        })
    }

    func stop() {
        workspaceTokens.forEach { NSWorkspace.shared.notificationCenter.removeObserver($0) }
        distributedTokens.forEach { DistributedNotificationCenter.default().removeObserver($0) }
        workspaceTokens.removeAll()
        distributedTokens.removeAll()
    }
}

/// Clears surfaces that can outlive the swap to the lock screen.
@MainActor
enum LockSurfaceSweeper {
    static func dismissTransientSurfaces() {
        // An app-modal panel (for example the alert export save panel).
        if NSApp.modalWindow != nil {
            NSApp.abortModal()
        }
        // Window-modal sheets. SwiftUI dismisses sheets whose presenting view
        // leaves the hierarchy, but AppKit sheets are ended explicitly.
        for window in NSApp.windows {
            if let sheet = window.attachedSheet {
                window.endSheet(sheet)
            }
        }
    }
}
