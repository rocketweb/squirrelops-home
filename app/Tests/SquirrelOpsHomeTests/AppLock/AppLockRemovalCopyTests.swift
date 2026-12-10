import Foundation
import Testing

@testable import SquirrelOpsHome

/// The removal confirmation states only what the app itself does. The app
/// deletes its own record of a method; it cannot see what a security key
/// keeps, so it makes no claim about the key's storage.
@Suite("App lock removal copy")
struct AppLockRemovalCopyTests {
    @Test("Removing a security key says what changes on this Mac and claims nothing about the key")
    func securityKey() {
        let message = AppLockSettingsSection.removalMessage(for: .removeSecurityKey(UUID()))
        #expect(message.contains("no longer unlock SquirrelOps Home on this Mac"))
        #expect(message.contains("add it again"))
        #expect(!message.localizedCaseInsensitiveContains("stored on the key"))
        #expect(!message.localizedCaseInsensitiveContains("nothing to delete"))
    }

    @Test("Removing Touch ID says what changes on this Mac and does not mention a key")
    func touchID() {
        let message = AppLockSettingsSection.removalMessage(for: .removeTouchID)
        #expect(message.contains("Touch ID will no longer unlock SquirrelOps Home on this Mac"))
        #expect(!message.localizedCaseInsensitiveContains("key"))
    }
}
