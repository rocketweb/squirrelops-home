import CryptoKit
import Foundation
import Testing
@testable import SquirrelOpsHome

@Suite("Interrupted Mac pairing")
struct PairingRollbackTests {
    private let sensor = PairingManager.PairedSensor(
        id: 9, name: "Fixture", baseURL: URL(string: "https://sensor.invalid:8443")!,
        certFingerprint: "sha256:fixture", credentialIdentifier: "test-rollback"
    )

    @Test("Late cancellation revokes before discarding the local identity")
    @MainActor func cancellation() async throws {
        let manager = PairingManager(client: MockPairingClient()) { _ in
            Issue.record("A cancelled pairing must never be persisted")
        }
        manager.cancelEnrollment()
        let events = Events()
        let task = Task { @MainActor in
            try await manager.finishEnrollment(sensor, revoke: { _ in
                try Task.checkCancellation()
                events.record("revoke")
            }, discard: { _ in events.record("discard") })
        }
        task.cancel()
        do {
            try await task.value
            Issue.record("Expected cancellation")
        } catch is CancellationError {}
        #expect(events.values == ["revoke", "discard"])
    }

    @Test("Unconfirmed remote cleanup is visible and local cleanup still runs")
    @MainActor func disconnected() async throws {
        let manager = PairingManager(client: MockPairingClient()) { _ in throw CancellationError() }
        let events = Events()
        do {
            try await manager.finishEnrollment(sensor, revoke: { _ in
                throw URLError(.notConnectedToInternet)
            }, discard: { _ in events.record("discard") })
            Issue.record("Expected cleanup warning")
        } catch PairingError.cleanupUnconfirmed {}
        #expect(events.values == ["discard"])
    }

    @Test("A rollback requires an authenticated matching manager and revision")
    func onlyOwnIdentity() async throws {
        let revision = PairingCrypto.hexEncode(Data(SHA256.hash(data: Data(sensor.certFingerprint.utf8))))
        for (id, current, tag) in [(8, true, revision), (9, false, revision), (9, true, "stale"), (9, true, revision)] {
            let allowed = id == sensor.id && current && tag == revision
            var deleted = false
            do {
                try await PairingManager.revokeNewPairing(sensor) { request in
                    if request.httpMethod == "GET" {
                        #expect(request.url?.path == "/pairing")
                        return try JSONSerialization.data(withJSONObject: [
                            ["id": id, "is_current": current, "revision": tag] as [String: Any]
                        ])
                    }
                    #expect(request.httpMethod == "DELETE")
                    #expect(request.url?.path == "/pairing/9")
                    #expect(request.value(forHTTPHeaderField: "If-Match") == "\"\(revision)\"")
                    deleted = true
                    return Data()
                }
                #expect(allowed)
            } catch PairingError.cleanupUnconfirmed { #expect(!allowed) }
            #expect(deleted == allowed)
        }
    }

    @Test("Only completed writes are rolled back on partial enrollment")
    func partialEnrollment() async throws {
        for count in 0...3 {
            let events = Events()
            do {
                _ = try await PairingManager.storeEnrollment { writes in
                    for step in 0..<count {
                        writes.undo.append {
                            events.record(String(step))
                            if step == 1 { throw URLError(.unknown) }
                        }
                    }
                    throw CancellationError()
                }
                Issue.record("Expected interrupted enrollment")
            } catch PairingError.cleanupUnconfirmed {
                #expect(count >= 2)
            } catch is CancellationError {
                #expect(count < 2)
            }
            #expect(events.values == (0..<count).reversed().map(String.init))
        }
        let kept = Events()
        _ = try await PairingManager.storeEnrollment { writes in
            writes.undo.append { kept.record("unexpected") }
            return sensor
        }
        #expect(kept.values.isEmpty)
    }

    @Test("A failed deletion does not skip subsequent credentials")
    func continueDeleting() throws {
        for failure in 0..<6 {
            var attempts = [Int]()
            let actions: [() throws -> Void] = (0..<6).map { index in
                {
                    attempts.append(index)
                    if index == failure { throw URLError(.unknown) }
                }
            }
            #expect(throws: URLError.self) { try KeychainStore.attemptAll(actions) }
            #expect(attempts == Array(0..<6))
        }
    }

    @Test("Local confirmation rolls back only interrupted or invalid replies")
    func localConfirmation() async throws {
        for outcome in ["lost", "cancelled", "wrong id", "pending", "active"] {
            let events = Events()
            do {
                let accepted = try await PairingManager.confirmCandidate(sensor, revoke: { _ in
                    events.record("revoke")
                }, discard: { _ in events.record("discard") }) {
                    if outcome == "lost" { throw URLError(.timedOut) }
                    if outcome == "cancelled" { throw CancellationError() }
                    return LocalEnrollmentConfirmResponse(
                        pairingID: outcome == "wrong id" ? 10 : sensor.id,
                        status: outcome == "pending" ? "pending" : "active"
                    )
                }
                #expect(outcome == "active")
                #expect(accepted.id == sensor.id)
            } catch is URLError {
                #expect(outcome == "lost")
            } catch is CancellationError {
                #expect(outcome == "cancelled")
            } catch LocalEnrollmentClientError.invalidResponse {
                #expect(outcome == "wrong id" || outcome == "pending")
            }
            #expect(events.values == (outcome == "active" ? [] : ["revoke", "discard"]))
        }
    }

    private final class Events: @unchecked Sendable {
        private let lock = NSLock()
        private var log = [String]()
        var values: [String] { lock.withLock { log } }
        func record(_ event: String) { lock.withLock { log.append(event) } }
    }
}
