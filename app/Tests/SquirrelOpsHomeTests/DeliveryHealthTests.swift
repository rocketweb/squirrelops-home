import Foundation
import Testing
@testable import SquirrelOpsHome

@Suite("Alert delivery health")
struct DeliveryHealthTests {
    private static let utc = TimeZone(identifier: "UTC")!
    private static let now = ISO8601DateFormatter().date(from: "2026-12-02T02:30:00Z")!

    private static func status(
        failingSince: String?, pending: Int = 3, expired: Int = 0, dropped: Int = 0
    ) -> AlertDeliveryStatus {
        AlertDeliveryStatus(
            method: "slack", label: "Slack", pending: pending, failingSince: failingSince,
            expired24h: expired, dropped24h: dropped
        )
    }

    @Test("A method failing for more than ten minutes gets a banner line")
    func bannerAfterTenMinutes() {
        let lines = DeliveryHealthPresentation.bannerLines(
            [Self.status(failingSince: "2026-12-02T02:10:00.000000Z")],
            now: Self.now, timeZone: Self.utc
        )
        #expect(lines == ["Slack delivery failing since 02:10, 3 alerts queued"])
    }

    @Test("A brief failure or a healthy method shows nothing")
    func noBannerWhenRecentOrHealthy() {
        let lines = DeliveryHealthPresentation.bannerLines(
            [
                Self.status(failingSince: "2026-12-02T02:25:00Z"),
                Self.status(failingSince: nil),
            ],
            now: Self.now, timeZone: Self.utc
        )
        #expect(lines.isEmpty)
    }

    @Test("Lost alerts are counted in the banner")
    func bannerCountsLostAlerts() {
        let lines = DeliveryHealthPresentation.bannerLines(
            [Self.status(failingSince: "2026-12-02T01:00:00Z", pending: 1, expired: 2, dropped: 1)],
            now: Self.now, timeZone: Self.utc
        )
        #expect(lines == [
            "Slack delivery failing since 01:00, 1 alert queued, 3 not delivered in the last 24 hours",
        ])
    }

    @Test("Each delivery state reads plainly", arguments: [
        ("pending", 0, "Queued"),
        ("pending", 2, "Retrying, 2 failed attempts"),
        ("expired", 4, "Not delivered: gave up after 24 hours"),
        ("dropped", 1, "Not delivered: queue was full"),
        ("cancelled", 0, "Not sent: method turned off"),
    ])
    func alertLines(state: String, attempts: Int, expected: String) {
        let entry = AlertDeliveryEntry(
            method: "slack", label: "Slack", state: state, attempts: attempts,
            enqueuedAt: "2026-12-02T10:00:00Z"
        )
        #expect(DeliveryHealthPresentation.alertLine(entry, timeZone: Self.utc) == expected)
    }

    @Test("A late delivery says how many attempts it took")
    func deliveredLine() {
        let entry = AlertDeliveryEntry(
            method: "webhook", label: "Automation Webhook", state: "delivered", attempts: 3,
            enqueuedAt: "2026-12-02T10:00:00Z", deliveredAt: "2026-12-02T10:31:00Z"
        )
        #expect(
            DeliveryHealthPresentation.alertLine(entry, timeZone: Self.utc)
                == "Delivered after 3 attempts 2026-12-02 10:31:00"
        )
    }

    @Test("Alert detail shows a Delivery card only when the sensor reports deliveries")
    func alertDetailDeliveryCard() {
        func alert(_ deliveries: [AlertDeliveryEntry]?) -> AlertDetail {
            AlertDetail(
                id: 1, incidentId: nil, alertType: "decoy.trip", severity: "high",
                title: "Decoy tripped", detail: .object([:]), sourceIp: "192.0.2.5",
                sourceMac: nil, deviceId: nil, decoyId: nil, readAt: nil, actionedAt: nil,
                actionNote: nil, createdAt: "2026-12-02T10:00:00Z",
                remediation: "Isolate it.", deliveries: deliveries
            )
        }
        #expect(!AlertDetailPresentation(alert(nil)).sections.contains(.delivery))
        #expect(!AlertDetailPresentation(alert([])).sections.contains(.delivery))

        let presentation = AlertDetailPresentation(alert([
            AlertDeliveryEntry(
                method: "slack", label: "Slack", state: "pending", attempts: 1,
                lastError: "AlertDeliveryError", enqueuedAt: "2026-12-02T10:00:00Z"
            ),
        ]))
        #expect(Array(presentation.sections.suffix(2)) == [.delivery, .guidance])
        #expect(presentation.rows(.delivery) == [
            AlertDetailRow(label: "Slack", value: "Retrying, 1 failed attempt"),
        ])
    }

    @Test("Status and alert JSON decode delivery state, and older sensors omit it")
    func decoding() throws {
        let status = """
        {"profile": "standard", "learning_mode": false, "device_count": 1,
         "decoy_count": 1, "alert_count": 2,
         "alert_delivery": [{"method": "slack", "label": "Slack", "pending": 3,
           "failing_since": "2026-12-02T02:10:00Z", "last_delivered_at": null,
           "expired_24h": 0, "dropped_24h": 1}]}
        """
        let decoded = try JSONDecoder().decode(StatusResponse.self, from: Data(status.utf8))
        #expect(decoded.alertDelivery?.first?.dropped24h == 1)

        let older = """
        {"profile": "standard", "learning_mode": false, "device_count": 1,
         "decoy_count": 1, "alert_count": 2}
        """
        #expect(try JSONDecoder().decode(StatusResponse.self, from: Data(older.utf8)).alertDelivery == nil)
    }
}
