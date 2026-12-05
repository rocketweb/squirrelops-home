import Foundation

/// What the app says about alert delivery to Slack, the webhook, Home
/// Assistant, and push.
///
/// The sensor queues alerts per method and retries for 24 hours. A method
/// that keeps failing deserves a visible warning before anything is lost.
enum DeliveryHealthPresentation {
    /// A method failing for longer than this gets a dashboard banner.
    static let bannerAfter: TimeInterval = 10 * 60

    /// One line per method failing for longer than ``bannerAfter``, e.g.
    /// "Slack delivery failing since 02:10, 3 alerts queued".
    static func bannerLines(
        _ statuses: [AlertDeliveryStatus],
        now: Date = Date(),
        timeZone: TimeZone = .autoupdatingCurrent
    ) -> [String] {
        statuses.compactMap { status in
            guard let since = status.failingSince,
                  let sinceDate = TimestampPresentation.date(since),
                  now.timeIntervalSince(sinceDate) > bannerAfter else { return nil }
            var line = "\(status.label) delivery failing since "
                + TimestampPresentation.localTime(since, timeZone: timeZone)
            if status.pending > 0 {
                line += ", \(status.pending) alert\(status.pending == 1 ? "" : "s") queued"
            }
            let lost = status.expired24h + status.dropped24h
            if lost > 0 {
                line += ", \(lost) not delivered in the last 24 hours"
            }
            return line
        }
    }

    /// One method's delivery of one alert, e.g. "Delivered 2026-12-02 10:00:01".
    static func alertLine(
        _ entry: AlertDeliveryEntry,
        timeZone: TimeZone = .autoupdatingCurrent
    ) -> String {
        switch entry.state {
        case "delivered":
            let when = entry.deliveredAt.map { TimestampPresentation.local($0, timeZone: timeZone) }
            let late = entry.attempts > 1 ? " after \(entry.attempts) attempts" : ""
            return "Delivered\(late)" + (when.map { " \($0)" } ?? "")
        case "pending":
            if entry.attempts == 0 { return "Queued" }
            return "Retrying, \(entry.attempts) failed attempt\(entry.attempts == 1 ? "" : "s")"
        case "expired":
            return "Not delivered: gave up after 24 hours"
        case "dropped":
            return "Not delivered: queue was full"
        case "cancelled":
            return "Not sent: method turned off"
        default:
            return entry.state.capitalized
        }
    }
}
