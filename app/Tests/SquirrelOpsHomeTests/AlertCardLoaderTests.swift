import Foundation
import Testing
@testable import SquirrelOpsHome

/// Loads of an open alert card that overlap, fail, and end out of order.
@Suite("Alert card loader")
@MainActor
struct AlertCardLoaderTests {
    /// Holds every request until the test answers it.
    @MainActor private final class Requests {
        private var waiting: [Int: CheckedContinuation<AlertDetail, any Error>] = [:]
        private(set) var count = 0

        func request() async throws -> AlertDetail {
            count += 1
            let number = count
            return try await withCheckedThrowingContinuation { waiting[number] = $0 }
        }

        func arrive(_ number: Int) async {
            let deadline = ContinuousClock.now + .seconds(10)
            while waiting[number] == nil, ContinuousClock.now < deadline {
                try? await Task.sleep(for: .milliseconds(2))
            }
        }

        func succeed(_ number: Int, title: String) async {
            await arrive(number)
            waiting.removeValue(forKey: number)?.resume(returning: AlertDetail(
                id: 1, incidentId: nil, alertType: "security.rogue_ipv6_router",
                severity: "high", title: title, detail: .object([:]),
                sourceIp: nil, sourceMac: nil, deviceId: nil, decoyId: nil,
                readAt: nil, actionedAt: nil, actionNote: nil,
                createdAt: "2026-12-01T10:00:00Z"
            ))
        }

        func fail(
            _ number: Int, with error: SensorClientError = .connectionFailed("offline")
        ) async {
            await arrive(number)
            waiting.removeValue(forKey: number)?.resume(throwing: error)
        }
    }

    private let loader = AlertCardLoader()
    private let requests = Requests()

    private func until(_ condition: () -> Bool) async -> Bool {
        let deadline = ContinuousClock.now + .seconds(10)
        while !condition(), ContinuousClock.now < deadline {
            try? await Task.sleep(for: .milliseconds(2))
        }
        return condition()
    }

    private func refresh(retryDelay: Duration = .milliseconds(1)) {
        loader.refresh(retryDelay: retryDelay, requests.request)
    }

    @Test("An older answer does not make a card current that a newer load could not")
    func olderSuccessAfterNewerFailure() async {
        let first = Task { await loader.load(requests.request) }
        await requests.arrive(1)
        refresh(retryDelay: .milliseconds(200))
        await requests.fail(2)
        #expect(await until { loader.isOutdated })

        await requests.succeed(1, title: "before")
        await first.value
        #expect(loader.detail?.title == "before")
        #expect(loader.isOutdated)

        await requests.succeed(3, title: "after")
        #expect(await until { !loader.isOutdated })
        #expect(loader.detail?.title == "after")
    }

    @Test("An older failure leaves a newer answer on screen")
    func olderFailureAfterNewerSuccess() async {
        let first = Task { await loader.load(requests.request) }
        await requests.arrive(1)
        refresh()
        await requests.succeed(2, title: "after")
        #expect(await until { loader.detail != nil })

        await requests.fail(1)
        await first.value
        #expect(loader.errorMessage == nil)
        #expect(!loader.isLoading)
        #expect(loader.detail?.title == "after")
    }

    @Test("An older answer does not replace a newer one")
    func olderSuccessAfterNewerSuccess() async {
        let first = Task { await loader.load(requests.request) }
        await requests.arrive(1)
        refresh()
        await requests.succeed(2, title: "after")
        #expect(await until { loader.detail != nil })
        await requests.succeed(1, title: "before")
        await first.value
        #expect(loader.detail?.title == "after")
        #expect(!loader.isOutdated)
    }

    @Test("A card is not current from the change until an answer that covers it")
    func currentOnlyWhenCovered() async {
        let first = Task { await loader.load(requests.request) }
        await requests.succeed(1, title: "original")
        await first.value
        #expect(loader.isCurrent)

        refresh()
        #expect(!loader.isCurrent)
        #expect(!loader.isOutdated)
        await requests.fail(2)
        #expect(await until { loader.isOutdated })

        // The retry is on its way when the alert changes once more.
        await requests.arrive(3)
        refresh()
        await requests.succeed(3, title: "intermediate")
        #expect(await until { loader.detail?.title == "intermediate" })
        #expect(!loader.isCurrent)
        await requests.succeed(4, title: "latest")
        #expect(await until { loader.isCurrent })
        #expect(loader.detail?.title == "latest")
        #expect(!loader.isOutdated)
    }

    @Test("A background failure after a newer answer changes nothing")
    func supersededBackgroundFailure() async {
        let first = Task { await loader.load(requests.request) }
        await requests.fail(1)
        await first.value
        refresh()
        await requests.arrive(2)
        let retry = Task { await loader.load(requests.request) }
        await requests.succeed(3, title: "latest")
        await retry.value
        #expect(loader.isCurrent)

        await requests.fail(2)
        try? await Task.sleep(for: .milliseconds(100))
        #expect(loader.isCurrent)
        #expect(!loader.isOutdated)
        #expect(loader.errorMessage == nil)
        #expect(requests.count == 3)
    }

    @Test("An alert that is gone from the sensor is said to be, once")
    func goneAlert() async {
        let first = Task { await loader.load(requests.request) }
        await requests.succeed(1, title: "original")
        await first.value
        refresh()
        await requests.fail(2, with: .badResponse(statusCode: 404))
        #expect(await until { loader.errorMessage != nil })
        #expect(loader.errorMessage == "This alert is no longer on the sensor.")
        try? await Task.sleep(for: .milliseconds(100))
        #expect(requests.count == 2)
    }

    @Test("An older answer does not bring back an alert that is gone", arguments: [true, false])
    func goneAlertStaysGone(olderSucceeds: Bool) async {
        let first = Task { await loader.load(requests.request) }
        await requests.arrive(1)
        refresh()
        await requests.fail(2, with: .badResponse(statusCode: 404))
        #expect(await until { loader.errorMessage != nil })

        if olderSucceeds {
            await requests.succeed(1, title: "before")
        } else {
            await requests.fail(1)
        }
        await first.value
        #expect(loader.errorMessage == "This alert is no longer on the sensor.")
        #expect(loader.detail == nil)
        #expect(!loader.isLoading)
    }

    @Test("Gone wins over an older answer that came first, and ends the refresh")
    func newerGoneAfterOlderAnswer() async {
        let first = Task { await loader.load(requests.request) }
        await requests.fail(1)
        await first.value
        refresh()
        await requests.arrive(2)
        let retry = Task { await loader.load(requests.request) }
        await requests.arrive(3)

        await requests.succeed(2, title: "older")
        #expect(await until { loader.detail != nil })
        await requests.fail(3, with: .badResponse(statusCode: 404))
        await retry.value
        #expect(loader.errorMessage == "This alert is no longer on the sensor.")
        #expect(!loader.isCurrent)
    }

    @Test("Gone ends a refresh that is still waiting for its answer", arguments: [true, false])
    func goneEndsRefresh(olderSucceeds: Bool) async throws {
        let first = Task { await loader.load(requests.request) }
        await requests.fail(1)
        await first.value
        refresh()
        await requests.arrive(2)
        let retry = Task { await loader.load(requests.request) }
        await requests.fail(3, with: .badResponse(statusCode: 404))
        await retry.value

        if olderSucceeds {
            await requests.succeed(2, title: "older")
        } else {
            await requests.fail(2)
        }
        refresh()
        try? await Task.sleep(for: .milliseconds(100))
        #expect(loader.errorMessage == "This alert is no longer on the sensor.")
        // Any further request would take the place of the one below.
        try #require(requests.count == 3)

        // Asked again by hand, the sensor has the last word.
        let again = Task { await loader.load(requests.request) }
        await requests.succeed(4, title: "back")
        await again.value
        #expect(loader.detail?.title == "back")
        #expect(loader.errorMessage == nil)
        #expect(loader.isCurrent)
    }

    @Test("Asking again for an alert that is gone always ends", arguments: [true, false])
    func askingAgainEnds(offline: Bool) async throws {
        let first = Task { await loader.load(requests.request) }
        await requests.fail(1, with: .badResponse(statusCode: 404))
        await first.value

        let again = Task { await loader.load(requests.request) }
        await requests.fail(
            2, with: offline ? .connectionFailed("offline") : .badResponse(statusCode: 404)
        )
        await again.value
        #expect(!loader.isLoading)
        let message = try #require(loader.errorMessage)
        #expect(message.contains(offline ? "Failed to load alert" : "no longer on the sensor"))

        // Being offline does not make the alert worth asking for on its own.
        refresh()
        try? await Task.sleep(for: .milliseconds(100))
        #expect(requests.count == 2)
    }

    @Test("Changes during a load are folded into one more")
    func changesAreFolded() async {
        refresh()
        await requests.arrive(1)
        for _ in 0..<5 { refresh() }
        await requests.succeed(1, title: "one")
        await requests.succeed(2, title: "two")
        #expect(await until { loader.detail?.title == "two" })
        try? await Task.sleep(for: .milliseconds(100))
        #expect(requests.count == 2)
    }

    @Test("A first load that fails shows the error, and a refresh clears it")
    func firstLoadFails() async {
        let first = Task { await loader.load(requests.request) }
        await requests.fail(1)
        await first.value
        #expect(loader.errorMessage?.contains("Failed to load alert") == true)
        #expect(!loader.isLoading)
        refresh()
        await requests.succeed(2, title: "after")
        #expect(await until { loader.detail != nil })
        #expect(loader.errorMessage == nil)
    }

    @Test("A closed card stops trying")
    func stops() async {
        refresh(retryDelay: .milliseconds(50))
        await requests.fail(1)
        #expect(await until { loader.isOutdated })
        loader.stopRefreshing()
        try? await Task.sleep(for: .milliseconds(200))
        #expect(requests.count == 1)
    }
}
