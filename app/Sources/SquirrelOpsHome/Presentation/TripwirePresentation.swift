import Foundation

/// The dashboard's "Detection last verified" line.
///
/// Staleness is judged here, against this Mac's clock and the last value the
/// sensor sent, not against the sensor's own `stale` flag. A sensor that is
/// up but stuck keeps answering with an old `last_passed_at`, and the line
/// still turns amber.
public struct TripwirePresentation: Equatable, Sendable {
    public enum Level: Equatable, Sendable {
        /// Verified within the warning window.
        case verified
        /// Older than the warning window, or never verified yet.
        case warning
        /// The last run found something broken.
        case failing
    }

    public static let warnAfter: TimeInterval = 36 * 60 * 60
    public static let staleAfter: TimeInterval = 48 * 60 * 60

    public let level: Level
    public let headline: String
    public let detail: String?

    public static func make(
        _ status: TripwireStatus?,
        now: Date,
        timeZone: TimeZone = .autoupdatingCurrent
    ) -> TripwirePresentation? {
        guard let status else { return nil }
        let lastPassed = status.lastPassedAt.flatMap(parse)
        let verified = lastPassed.map {
            "Detection last verified: \(relative($0, now: now, timeZone: timeZone))"
        }

        if status.result == "failed" {
            let failing = status.failing.map(\.label)
            let detail = failing.isEmpty
                ? verified
                : "Failing: \(failing.joined(separator: ", "))" + (verified.map { ". \($0)" } ?? "")
            return TripwirePresentation(
                level: .failing,
                headline: "Detection self-test failed",
                detail: detail
            )
        }

        guard let lastPassed, let verified else {
            let detail = status.lastRunAt == nil
                ? "The first self-test runs a few minutes after the sensor starts."
                : "No self-test has passed yet."
            return TripwirePresentation(
                level: .warning,
                headline: "Detection not verified yet",
                detail: detail
            )
        }

        let age = now.timeIntervalSince(lastPassed)
        if age > staleAfter {
            return TripwirePresentation(
                level: .warning,
                headline: verified,
                detail: "Not verified for over 48 hours. Run the self-test to check detection."
            )
        }
        if age > warnAfter {
            return TripwirePresentation(
                level: .warning,
                headline: verified,
                detail: "Older than 36 hours. The daily self-test may not be running."
            )
        }
        return TripwirePresentation(
            level: .verified,
            headline: verified,
            detail: status.result == "partial"
                ? "Some decoys were skipped or an alert method is failing."
                : nil
        )
    }

    /// "today 04:12", "yesterday 23:40", or "Mon 30 Nov 04:12".
    public static func relative(
        _ date: Date,
        now: Date,
        timeZone: TimeZone = .autoupdatingCurrent
    ) -> String {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = timeZone
        let time = DateFormatter()
        time.calendar = calendar
        time.timeZone = timeZone
        time.locale = Locale(identifier: "en_US_POSIX")
        time.dateFormat = "HH:mm"
        let clock = time.string(from: date)
        if calendar.isDate(date, inSameDayAs: now) {
            return "today \(clock)"
        }
        if let yesterday = calendar.date(byAdding: .day, value: -1, to: now),
           calendar.isDate(date, inSameDayAs: yesterday) {
            return "yesterday \(clock)"
        }
        let day = DateFormatter()
        day.calendar = calendar
        day.timeZone = timeZone
        day.locale = Locale(identifier: "en_US_POSIX")
        day.dateFormat = "EEE d MMM HH:mm"
        return day.string(from: date)
    }

    static func parse(_ value: String) -> Date? {
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = fractional.date(from: value) { return date }
        let whole = ISO8601DateFormatter()
        whole.formatOptions = [.withInternetDateTime]
        return whole.date(from: value)
    }
}

/// A one-line verdict on a single decoy card.
public enum DecoyVerificationPresentation {
    public static func label(
        _ verification: SelfTestDecoyVerification?,
        now: Date,
        timeZone: TimeZone = .autoupdatingCurrent
    ) -> (text: String, isWarning: Bool)? {
        guard let verification else { return nil }
        if verification.lastResult == "failed" {
            let stage = verification.failedStage.map { " at stage \($0)" } ?? ""
            return ("Self-test failed\(stage)", true)
        }
        guard let raw = verification.lastVerifiedAt,
              let date = TripwirePresentation.parse(raw) else {
            return ("Not verified yet", true)
        }
        let text = "Verified \(TripwirePresentation.relative(date, now: now, timeZone: timeZone))"
        return (text, now.timeIntervalSince(date) > TripwirePresentation.warnAfter)
    }
}
