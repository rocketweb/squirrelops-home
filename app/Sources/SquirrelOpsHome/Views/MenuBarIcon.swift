import SwiftUI

/// Menu bar icon that changes based on the current monitoring status.
public struct MenuBarIcon: View {
    let status: MenuBarStatus
    let isLocked: Bool

    public init(status: MenuBarStatus, isLocked: Bool = false) {
        self.status = status
        self.isLocked = isLocked
    }

    public var body: some View {
        // While locked the icon must not reveal alert state either.
        if isLocked {
            Image(systemName: LockedPresentation.menuBarIconName)
        } else {
            statusIcon
        }
    }

    @ViewBuilder
    private var statusIcon: some View {
        switch status {
        case .connected:
            Image(systemName: "shield.checkered")
        case .alertsPresent:
            Image(systemName: "exclamationmark.shield")
        case .criticalAlert:
            Image(systemName: "exclamationmark.shield.fill")
        case .disconnected:
            Image(systemName: "shield.slash")
        }
    }
}
