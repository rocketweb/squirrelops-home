import Foundation
import Testing
@testable import SquirrelOpsHome

// MARK: - Helpers

private let utc = TimeZone(identifier: "UTC")!

private func date(_ iso: String) -> Date {
    let formatter = ISO8601DateFormatter()
    formatter.formatOptions = [.withInternetDateTime]
    return formatter.date(from: iso)!
}

/// Answers each endpoint path with canned JSON and records what was asked.
private final class ScriptedClient: SensorClientProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private var responses: [String: [String]]
    private(set) var requests: [Endpoint] = []

    init(_ responses: [String: [String]]) {
        self.responses = responses
    }

    func request<T: Decodable>(_ endpoint: Endpoint) async throws -> T {
        let body: String = lock.withLock {
            requests.append(endpoint)
            var queue = responses[endpoint.path] ?? []
            let next = queue.isEmpty ? "{}" : queue.removeFirst()
            if !queue.isEmpty { responses[endpoint.path] = queue }
            return next
        }
        return try JSONDecoder().decode(T.self, from: Data(body.utf8))
    }

    func request(_ endpoint: Endpoint) async throws {
        lock.withLock { requests.append(endpoint) }
    }
}

private final class FakeProbeSocket: SelfTestProbeSocket, @unchecked Sendable {
    let localPort: Int
    private let log: ProbeLog

    init(port: Int, log: ProbeLog) {
        localPort = port
        self.log = log
    }

    func exchange(host: String, port: Int) async throws {
        log.record("exchange \(localPort)->\(host):\(port)")
    }

    func close() {}
}

private final class ProbeLog: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [String] = []
    func record(_ item: String) { lock.withLock { items.append(item) } }
    var entries: [String] { lock.withLock { items } }
}

private struct FakeProbeFactory: SelfTestProbeSocketFactory {
    let log: ProbeLog
    let ports: [Int]
    let counter = Counter()

    final class Counter: @unchecked Sendable {
        private let lock = NSLock()
        private var value = 0
        func next() -> Int { lock.withLock { defer { value += 1 }; return value } }
    }

    func makeSocket() throws -> any SelfTestProbeSocket {
        FakeProbeSocket(port: ports[counter.next()], log: log)
    }
}

private let detailJSON = """
{
  "last_passed_at": "2026-12-02T04:12:01+00:00",
  "last_run_at": "2026-12-02T04:12:00+00:00",
  "result": "passed",
  "failing": [],
  "stale": false,
  "stale_after_hours": 48,
  "warn_after_hours": 36,
  "lan_test_available": true,
  "next_scheduled_at": "2026-12-03T04:12:00+00:00",
  "delivery": [],
  "last_run": null,
  "decoys": [
    {"decoy_id": 5, "name": "camera-a", "decoy_type": "mimic", "address": "192.0.2.200",
     "port": 80, "last_verified_at": "2026-12-02T04:12:01+00:00", "lan_verified_at": null,
     "last_result": "passed", "failed_stage": null, "reason": null},
    {"decoy_id": 6, "name": "camera-a", "decoy_type": "mimic", "address": "192.0.2.200",
     "port": 554, "last_verified_at": "2026-12-02T04:12:01+00:00", "lan_verified_at": null,
     "last_result": "passed", "failed_stage": null, "reason": null},
    {"decoy_id": 9, "name": "Studio Build Mac", "decoy_type": "deep", "address": "192.0.2.201",
     "port": 11434, "last_verified_at": null, "lan_verified_at": null,
     "last_result": null, "failed_stage": null, "reason": null},
    {"decoy_id": 2, "name": "Dev Server", "decoy_type": "dev_server", "address": "192.0.2.5",
     "port": 3000, "last_verified_at": "2026-12-01T04:12:01+00:00", "lan_verified_at": null,
     "last_result": "failed", "failed_stage": 3, "reason": "handler did not process it"}
  ]
}
"""

private func ticketJSON(nonce: String, decoyId: Int, address: String, port: Int) -> String {
    """
    {"nonce": "\(nonce)", "decoy_id": \(decoyId), "name": "x", "address": "\(address)",
     "port": \(port), "expires_at": "2026-12-02T04:12:10+00:00"}
    """
}

private func runJSON(result: String, decoyId: Int, address: String) -> String {
    """
    {"run_id": 1, "mode": "from_app", "result": "\(result)",
     "started_at": "2026-12-02T04:12:00+00:00", "finished_at": "2026-12-02T04:12:01+00:00",
     "reason": null, "delivery": [], "failing": [],
     "decoys": [{"decoy_id": \(decoyId), "name": "x", "decoy_type": "mimic",
                 "address": "\(address)", "port": 80, "status": "\(result)",
                 "last_stage_passed": 3, "failed_stage": null, "reason": null}]}
    """
}

// MARK: - Decoding

@Suite("Tripwire self-test models")
struct TripwireModelTests {
    @Test("Status carries the tripwire block")
    func statusDecodesTripwire() throws {
        let json = """
        {"profile": "standard", "learning_mode": false, "device_count": 1,
         "decoy_count": 2, "alert_count": 0,
         "tripwire": {"last_passed_at": null, "last_run_at": "2026-12-02T04:12:00+00:00",
                      "result": "failed", "stale": false,
                      "failing": [{"decoy_id": 2, "name": "Dev Server", "stage": 3,
                                   "stage_name": "alert path", "reason": "nope"}]}}
        """
        let status = try JSONDecoder().decode(StatusResponse.self, from: Data(json.utf8))
        #expect(status.tripwire?.result == "failed")
        #expect(status.tripwire?.failing.first?.label == "Dev Server (alert path)")
    }

    @Test("A sensor without the self-test has no tripwire block")
    func olderSensor() throws {
        let json = """
        {"profile": "standard", "learning_mode": false, "device_count": 1,
         "decoy_count": 2, "alert_count": 0}
        """
        let status = try JSONDecoder().decode(StatusResponse.self, from: Data(json.utf8))
        #expect(status.tripwire == nil)
        #expect(TripwirePresentation.make(status.tripwire, now: .now) == nil)
    }

    @Test("Detail decodes the summary, decoys, and LAN availability")
    func detailDecodes() throws {
        let detail = try JSONDecoder().decode(SelfTestDetail.self, from: Data(detailJSON.utf8))
        #expect(detail.summary.result == "passed")
        #expect(detail.lanTestAvailable)
        #expect(detail.decoys.count == 4)
        #expect(detail.decoys.filter(\.isFakeHost).map(\.decoyId) == [5, 6, 9])
    }

    @Test("A card is as verified as its weakest service")
    func verificationPicksTheWeakest() throws {
        let detail = try JSONDecoder().decode(SelfTestDetail.self, from: Data(detailJSON.utf8))
        #expect(detail.verification(forDecoyIDs: [5, 2])?.decoyId == 2)
        #expect(detail.verification(forDecoyIDs: [5, 9])?.decoyId == 9)
        #expect(detail.verification(forDecoyIDs: [5])?.decoyId == 5)
        #expect(detail.verification(forDecoyIDs: [404]) == nil)
    }

    @Test("Clearing alert history keeps the tripwire summary")
    @MainActor
    func historyClearKeepsTripwire() {
        let state = AppState()
        state.systemStatus = StatusResponse(
            profile: "standard", learningMode: false, deviceCount: 1, decoyCount: 1,
            alertCount: 3, tripwire: TripwireStatus(result: "passed")
        )
        state.applyAlertHistoryClearedEvent()
        #expect(state.systemStatus?.alertCount == 0)
        #expect(state.systemStatus?.tripwire?.result == "passed")
    }
}

// MARK: - Presentation

@Suite("Detection last verified line")
struct TripwirePresentationTests {
    let now = date("2026-12-02T10:00:00Z")

    @Test("Within 36 hours it reads as verified, with today or yesterday")
    func verified() {
        let today = TripwirePresentation.make(
            TripwireStatus(lastPassedAt: "2026-12-02T04:12:01+00:00", result: "passed"),
            now: now, timeZone: utc
        )
        #expect(today?.level == .verified)
        #expect(today?.headline == "Detection last verified: today 04:12")

        let yesterday = TripwirePresentation.make(
            TripwireStatus(lastPassedAt: "2026-12-01T04:12:01.123456+00:00", result: "passed"),
            now: now, timeZone: utc
        )
        #expect(yesterday?.headline == "Detection last verified: yesterday 04:12")
    }

    @Test("Older than 36 hours turns amber, judged by this Mac's clock")
    func amberAfter36Hours() {
        // The sensor still says not stale: it is up but stuck. The app decides.
        let status = TripwireStatus(
            lastPassedAt: "2026-11-30T21:00:00+00:00", result: "passed", stale: false
        )
        let line = TripwirePresentation.make(status, now: now, timeZone: utc)
        #expect(line?.level == .warning)
        #expect(line?.headline == "Detection last verified: Mon 30 Nov 21:00")
    }

    @Test("Older than 48 hours says it is not verified")
    func notVerifiedAfter48Hours() {
        let line = TripwirePresentation.make(
            TripwireStatus(lastPassedAt: "2026-11-30T04:00:00+00:00", result: "passed"),
            now: now, timeZone: utc
        )
        #expect(line?.level == .warning)
        #expect(line?.detail?.contains("48 hours") == true)
    }

    @Test("A failed run names what failed")
    func failed() {
        let line = TripwirePresentation.make(
            TripwireStatus(
                lastPassedAt: "2026-12-02T04:12:01+00:00",
                result: "failed",
                failing: [TripwireFailure(decoyId: 2, name: "Dev Server", stage: 3, stageName: "alert path")]
            ),
            now: now, timeZone: utc
        )
        #expect(line?.level == .failing)
        #expect(line?.headline == "Detection self-test failed")
        #expect(line?.detail == "Failing: Dev Server (alert path). Detection last verified: today 04:12")
    }

    @Test("Never verified is a warning, not a pass")
    func neverVerified() {
        let line = TripwirePresentation.make(TripwireStatus(), now: now, timeZone: utc)
        #expect(line?.level == .warning)
        #expect(line?.headline == "Detection not verified yet")
    }

    @Test("Decoy card label")
    func decoyLabel() {
        let verified = SelfTestDecoyVerification(
            decoyId: 1, name: "a", decoyType: "mimic", address: "192.0.2.200", port: 80,
            lastVerifiedAt: "2026-12-02T04:12:01+00:00", lastResult: "passed"
        )
        #expect(DecoyVerificationPresentation.label(verified, now: now, timeZone: utc)?.text
            == "Verified today 04:12")
        #expect(DecoyVerificationPresentation.label(verified, now: now, timeZone: utc)?.isWarning == false)

        let failed = SelfTestDecoyVerification(
            decoyId: 1, name: "a", decoyType: "mimic", address: "192.0.2.200", port: 80,
            lastResult: "failed", failedStage: 3
        )
        #expect(DecoyVerificationPresentation.label(failed, now: now)?.text == "Self-test failed at stage 3")
        #expect(DecoyVerificationPresentation.label(nil, now: now) == nil)
    }
}

// MARK: - Endpoints

@Suite("Self-test endpoints")
struct SelfTestEndpointTests {
    @Test("Paths, methods, and the ticket body")
    func endpoints() throws {
        #expect(Endpoint.selfTest.path == "/system/self-test")
        #expect(Endpoint.selfTest.method == "GET")
        #expect(Endpoint.runSelfTest.path == "/system/self-test")
        #expect(Endpoint.runSelfTest.method == "POST")
        #expect(Endpoint.runSelfTest.timeoutInterval == 300)
        #expect(Endpoint.selfTestTicketResult(nonce: "abc").path == "/system/self-test/ticket/abc/result")

        let ticket = Endpoint.selfTestTicket(body: SelfTestTicketRequest(sourcePort: 50123, decoyId: 5))
        #expect(ticket.path == "/system/self-test/ticket")
        #expect(ticket.method == "POST")
        let body = try JSONSerialization.jsonObject(with: ticket.body!) as? [String: Int]
        #expect(body == ["source_port": 50123, "decoy_id": 5])
    }
}

// MARK: - Test from this Mac

@Suite("Test from this Mac")
@MainActor
struct TestFromThisMacTests {
    @Test("Binds first, asks for a ticket naming that port, connects, then reads the result")
    func onePerFakeHost() async throws {
        let client = ScriptedClient([
            "/system/self-test": [detailJSON, detailJSON],
            "/system/self-test/ticket": [
                ticketJSON(nonce: "n1", decoyId: 5, address: "192.0.2.200", port: 80),
                ticketJSON(nonce: "n2", decoyId: 9, address: "192.0.2.201", port: 11434),
            ],
            "/system/self-test/ticket/n1/result": [runJSON(result: "passed", decoyId: 5, address: "192.0.2.200")],
            "/system/self-test/ticket/n2/result": [runJSON(result: "failed", decoyId: 9, address: "192.0.2.201")],
        ])
        let log = ProbeLog()
        let state = AppState()
        state.sensorClient = client
        state.selfTestProbeSockets = FakeProbeFactory(log: log, ports: [50001, 50002])

        let results = try await state.testFromThisMac()

        #expect(results.map(\.result) == ["passed", "failed"])
        // One service per fake host address; the classic listener is skipped.
        let ticketBodies = client.requests.compactMap { endpoint -> SelfTestTicketRequest? in
            if case .selfTestTicket(let body) = endpoint { return body }
            return nil
        }
        #expect(ticketBodies.map(\.sourcePort) == [50001, 50002])
        #expect(ticketBodies.map(\.decoyId) == [5, 9])
        #expect(log.entries == ["exchange 50001->192.0.2.200:80", "exchange 50002->192.0.2.201:11434"])
    }

    @Test("Refused when the sensor says this Mac is the sensor host")
    func sameHost() async throws {
        let sameHost = detailJSON.replacingOccurrences(
            of: "\"lan_test_available\": true", with: "\"lan_test_available\": false"
        )
        let client = ScriptedClient(["/system/self-test": [sameHost]])
        let state = AppState()
        state.sensorClient = client
        state.selfTestProbeSockets = FakeProbeFactory(log: ProbeLog(), ports: [50001])

        await #expect(throws: SensorClientError.self) {
            _ = try await state.testFromThisMac()
        }
        #expect(!client.requests.contains { if case .selfTestTicket = $0 { return true }; return false })
    }
}

// MARK: - Real socket

@Suite("BSD probe socket")
struct BSDProbeSocketTests {
    @Test("Binds an ephemeral port before connecting")
    func bindsEphemeralPort() throws {
        let socket = try BSDSelfTestProbeSocketFactory().makeSocket()
        defer { socket.close() }
        #expect(socket.localPort >= 1024)
    }

    @Test("Connects from the port it bound, and sends a plain GET")
    func connectsFromBoundPort() async throws {
        let listener = try LoopbackListener()
        let socket = try BSDSelfTestProbeSocketFactory().makeSocket()
        let boundPort = socket.localPort
        let accepted = Task.detached { try listener.acceptOne(reply: "HTTP/1.0 200 OK\r\n\r\nok") }

        try await socket.exchange(host: "127.0.0.1", port: listener.port)
        let (peerPort, request) = try await accepted.value

        #expect(peerPort == boundPort)
        #expect(request.hasPrefix("GET / HTTP/1.1\r\n"))
    }

    @Test("A refused connection is reported, not hung on")
    func refused() async throws {
        let socket = try BSDSelfTestProbeSocketFactory().makeSocket()
        await #expect(throws: SelfTestProbeError.self) {
            // Port 9 (discard) is closed on a developer Mac.
            try await socket.exchange(host: "127.0.0.1", port: 9)
        }
    }
}


/// A one-shot loopback TCP server for the socket test.
private final class LoopbackListener: @unchecked Sendable {
    let fd: Int32
    let port: Int

    init() throws {
        let listening = socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        address.sin_port = 0
        _ = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(listening, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        listen(listening, 1)
        var local = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &local) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(listening, $0, &length) }
        }
        fd = listening
        port = Int(UInt16(bigEndian: local.sin_port))
    }

    deinit { close(fd) }

    func acceptOne(reply: String) throws -> (Int, String) {
        var peer = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let client = withUnsafeMutablePointer(to: &peer) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { accept(fd, $0, &length) }
        }
        defer { close(client) }
        var buffer = [UInt8](repeating: 0, count: 1024)
        let count = buffer.withUnsafeMutableBytes { recv(client, $0.baseAddress, $0.count, 0) }
        let bytes = Array(reply.utf8)
        _ = bytes.withUnsafeBytes { send(client, $0.baseAddress, $0.count, 0) }
        let request = String(decoding: buffer.prefix(max(0, count)), as: UTF8.self)
        return (Int(UInt16(bigEndian: peer.sin_port)), request)
    }
}
