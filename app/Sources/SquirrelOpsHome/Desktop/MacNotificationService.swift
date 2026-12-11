import AppKit
import Foundation
@preconcurrency import UserNotifications

enum MacNotificationPreferences {
    static let enabledKey = "macNotificationsEnabled"
    static let minimumSeverityKey = "macNotificationsMinimumSeverity"
}

enum MacNotificationPolicy {
    static func shouldNotify(
        _ alert: AlertSummary,
        enabled: Bool,
        minimumSeverity: String,
        isSilenced: Bool
    ) -> Bool {
        guard enabled, !isSilenced, alert.readAt == nil else { return false }
        return AlertSeverityRank.rank(alert.severity) >= AlertSeverityRank.rank(minimumSeverity)
    }
}

final class MacNotificationDelegate: NSObject, UNUserNotificationCenterDelegate,
    @unchecked Sendable
{
    var onOpenAlerts: (@MainActor @Sendable () -> Void)?

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler:
            @escaping @Sendable (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping @Sendable () -> Void
    ) {
        Task { @MainActor [weak self] in
            self?.onOpenAlerts?()
            completionHandler()
        }
    }
}

@MainActor
final class MacNotificationService {
    static let shared = MacNotificationService()

    private let center: UNUserNotificationCenter
    private let defaults: UserDefaults
    private let delegate = MacNotificationDelegate()

    var onOpenAlerts: (@MainActor @Sendable () -> Void)? {
        didSet { delegate.onOpenAlerts = onOpenAlerts }
    }

    init(
        center: UNUserNotificationCenter = .current(),
        defaults: UserDefaults = .standard
    ) {
        self.center = center
        self.defaults = defaults
        center.delegate = delegate
        defaults.register(defaults: [
            MacNotificationPreferences.enabledKey: true,
            MacNotificationPreferences.minimumSeverityKey: "low",
        ])
    }

    var isEnabled: Bool {
        defaults.bool(forKey: MacNotificationPreferences.enabledKey)
    }

    var minimumSeverity: String {
        defaults.string(forKey: MacNotificationPreferences.minimumSeverityKey) ?? "low"
    }

    func start() async {
        center.delegate = delegate
        guard isEnabled else { return }
        _ = try? await center.requestAuthorization(options: [.alert, .sound])
    }

    func updatePreferences(enabled: Bool, minimumSeverity: String) async {
        defaults.set(enabled, forKey: MacNotificationPreferences.enabledKey)
        defaults.set(
            minimumSeverity,
            forKey: MacNotificationPreferences.minimumSeverityKey
        )
        guard enabled else { return }
        _ = try? await center.requestAuthorization(options: [.alert, .sound])
    }

    /// Post one notification per new alert. While the app lock is engaged
    /// every notification carries only the fixed notice (see
    /// `MacNotificationContent`), and they share one identifier so a burst of
    /// alerts leaves a single notice rather than a count.
    ///
    /// `isLocked` is read for each alert, right before it is posted, and
    /// again afterwards: if the app locked while a detailed notification was
    /// being posted, the detailed ones are withdrawn.
    func deliver(_ alerts: [AlertSummary], isSilenced: Bool, isLocked: @MainActor () -> Bool) async {
        for alert in alerts where MacNotificationPolicy.shouldNotify(
            alert,
            enabled: isEnabled,
            minimumSeverity: minimumSeverity,
            isSilenced: isSilenced
        ) {
            let lockedNow = isLocked()
            let built = MacNotificationContent.make(for: alert, locked: lockedNow)
            let content = UNMutableNotificationContent()
            content.title = built.title
            content.subtitle = built.subtitle
            content.body = built.body
            content.sound = .default
            content.userInfo = built.userInfo

            let request = UNNotificationRequest(
                identifier: built.identifier,
                content: content,
                trigger: nil
            )
            try? await center.add(request)
            if !lockedNow && isLocked() {
                await removeDetailedAlertNotifications()
            }
        }
    }

    /// Withdraw delivered alert notifications that carry alert detail, so
    /// Notification Center does not keep showing them after the app locks.
    ///
    /// This uses the async form of the delivered-notifications query, which
    /// resumes on the main actor. The completion-handler form calls back on
    /// Notification Center's own queue, and a closure written here is
    /// main-actor isolated when built with Swift 6.0 (Xcode 16.2), so 2.3.0
    /// trapped in that callback.
    func removeDetailedAlertNotifications() async {
        let delivered = await Self.deliveredIdentifiers(in: center)
        let identifiers = MacNotificationContent.detailedIdentifiers(in: delivered)
        guard !identifiers.isEmpty else { return }
        center.removeDeliveredNotifications(withIdentifiers: identifiers)
    }

    private nonisolated static func deliveredIdentifiers(
        in center: UNUserNotificationCenter
    ) async -> [String] {
        await center.deliveredNotifications().map(\.request.identifier)
    }
}

/// What a macOS notification for one alert contains.
struct MacNotificationContent {
    static let detailedIdentifierPrefix = "squirrelops.alert."
    static let lockedIdentifier = "squirrelops.alert.locked"

    /// The delivered notifications that carry alert detail: every alert
    /// notification except the fixed locked notice.
    nonisolated static func detailedIdentifiers(in delivered: [String]) -> [String] {
        delivered.filter { $0.hasPrefix(detailedIdentifierPrefix) && $0 != lockedIdentifier }
    }

    let identifier: String
    let title: String
    let subtitle: String
    let body: String
    let userInfo: [String: Any]

    static func make(for alert: AlertSummary, locked: Bool) -> MacNotificationContent {
        if locked {
            // No title, device, address, severity, type, or alert ID.
            return MacNotificationContent(
                identifier: lockedIdentifier,
                title: "",
                subtitle: "",
                body: LockedPresentation.alertNotice,
                userInfo: [:]
            )
        }
        return MacNotificationContent(
            identifier: "\(detailedIdentifierPrefix)\(alert.id).\(alert.alertCount ?? 1)",
            title: "SquirrelOps \(alert.severity.capitalized) Alert",
            subtitle: "",
            body: detailedBody(for: alert),
            userInfo: ["alert_id": alert.id]
        )
    }

    private static func detailedBody(for alert: AlertSummary) -> String {
        if let activitySummary = alert.decoyActivitySummary {
            return "\(alert.title) • \(activitySummary)"
        }
        guard let sourceIp = alert.sourceIp, !sourceIp.isEmpty else {
            return alert.title
        }
        return "\(alert.title) • \(sourceIp)"
    }
}
