import Foundation
import Testing

@testable import SquirrelOpsHome

/// Thread-safe box for capturing values in @Sendable closures.
final class CapturedValue<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var _value: T?

    var value: T? {
        get { lock.withLock { _value } }
        set { lock.withLock { _value = newValue } }
    }
}

@Suite("SensorClient", .serialized)
struct SensorClientTests {

    let baseURL = URL(string: "https://192.168.1.50:8443")!

    @Test("A reopened settings pane waits for one pending save and sees its failure")
    @MainActor func settingsNavigation() async {
        let owner = AppState()
        let original = owner.settingsWrites
        var writes = 0
        original.submit {
            await Task.yield()
            writes += 1
            original.error = "Conflict"
        }
        let reopened = owner.settingsWrites
        await reopened.waitForIdle()
        #expect(writes == 1)
        #expect(reopened.error == "Conflict")
        owner.sensorClient = SensorClient(baseURL: baseURL, certFingerprint: nil, session: mockSession())
        #expect(owner.settingsWrites !== reopened)
        #expect(owner.settingsWrites.error == nil)
    }

    @Test("A fast reconnect invalidates pending edits even for the same sensor")
    @MainActor func settingsReconnect() {
        let owner = AppState()
        owner.connectionState = .live
        let original = owner.settingsWrites.connection
        owner.connectionState = .syncing
        #expect(owner.settingsWrites.connection == original)
        owner.connectionState = .disconnected
        owner.connectionState = .live
        #expect(owner.settingsWrites.connection != original)
    }

    @Test("Settings retain VPN guidance when offline")
    func offlineSettings() async throws {
        let client = SensorClient(baseURL: baseURL, certFingerprint: nil, session: mockSession())
        await setMockHandler { _ in throw URLError(.notConnectedToInternet) }
        do {
            _ = try await client.settings(.config)
            Issue.record("Expected offline settings request to fail")
        } catch let error as SensorClientError {
            #expect(error == .transport(URLError(.notConnectedToInternet)))
        }
    }

    @Test("Stale alert settings fail once without resending the destination")
    func conditionalAlertSettings() async throws {
        let client = SensorClient(baseURL: baseURL, certFingerprint: nil, session: mockSession())
        await setMockHandler { request in
            let read = request.httpMethod == "GET"
            if !read {
                #expect(request.value(forHTTPHeaderField: "If-Match") == "\"initial\"")
            }
            return (HTTPURLResponse(url: request.url!, statusCode: read ? 200 : 412,
                                    httpVersion: nil, headerFields: ["ETag": "\"initial\""])!,
                    Data("{}".utf8))
        }
        let original = try await client.settings(.config)
        #expect(original.tag == "\"initial\"")
        let endpoint = Endpoint.updateConfig(body: [
            "alert_methods": .object(["slack": .object(["min_severity": .string("high")])])
        ])
        let data = try #require(endpoint.urlRequest(baseURL: baseURL).httpBody)
        let patch = try JSONDecoder().decode([String: [String: [String: String]]].self, from: data)
        #expect(patch["alert_methods"]?["slack"] == ["min_severity": "high"])
        do {
            _ = try await client.settings(endpoint, matching: original.tag)
            Issue.record("A stale save was accepted")
        } catch let error as SensorClientError {
            #expect(error.httpStatusCode == 412)
        }
    }

    /// Create a URLSession configured to use MockURLProtocol.
    private func mockSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockURLProtocol.self]
        return URLSession(configuration: config)
    }

    /// Helper to set the mock handler.
    private func setMockHandler(
        _ handler: @Sendable @escaping (URLRequest) throws -> (HTTPURLResponse, Data)
    ) async {
        await MockURLProtocol.store.setHandler(handler)
    }

    /// Helper to create a successful JSON response.
    private func jsonResponse(
        for url: URL,
        json: String,
        statusCode: Int = 200
    ) -> (HTTPURLResponse, Data) {
        let response = HTTPURLResponse(
            url: url,
            statusCode: statusCode,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "application/json"]
        )!
        let data = json.data(using: .utf8)!
        return (response, data)
    }

    // MARK: - Decode HealthResponse

    @Test("Fetch health endpoint returns decoded HealthResponse")
    func fetchHealth() async throws {
        let session = mockSession()
        let client = SensorClient(baseURL: baseURL, session: session)

        await setMockHandler { request in
            let json = """
            {
                "version": "0.1.0",
                "sensor_id": "sensor-test-001",
                "uptime_seconds": 1234.5
            }
            """
            return self.jsonResponse(for: request.url!, json: json)
        }

        let health: HealthResponse = try await client.request(.health)

        #expect(health.version == "0.1.0")
        #expect(health.sensorId == "sensor-test-001")
        #expect(health.uptimeSeconds == 1234.5)
    }

    // MARK: - Decode PaginatedDevices

    @Test("Fetch devices endpoint returns decoded PaginatedDevices")
    func fetchDevices() async throws {
        let session = mockSession()
        let client = SensorClient(baseURL: baseURL, session: session)

        await setMockHandler { request in
            let json = """
            {
                "items": [
                    {
                        "id": 1,
                        "ip_address": "192.168.1.100",
                        "mac_address": "AA:BB:CC:DD:EE:01",
                        "hostname": "device-1",
                        "vendor": "Vendor-1",
                        "device_type": "unknown",
                        "custom_name": null,
                        "trust_status": "unknown",
                        "is_online": true,
                        "first_seen": "2026-02-20T00:00:00Z",
                        "last_seen": "2026-02-22T00:00:00Z"
                    }
                ],
                "total": 1,
                "limit": 50,
                "offset": 0
            }
            """
            return self.jsonResponse(for: request.url!, json: json)
        }

        let result: PaginatedDevices = try await client.request(.devices())

        #expect(result.items.count == 1)
        #expect(result.total == 1)
        #expect(result.items[0].ipAddress == "192.168.1.100")
        #expect(result.items[0].macAddress == "AA:BB:CC:DD:EE:01")
    }

    // MARK: - HTTP error responses

    @Test("401 response throws badResponse with statusCode 401")
    func unauthorizedThrowsBadResponse() async throws {
        let session = mockSession()
        let client = SensorClient(baseURL: baseURL, session: session)

        await setMockHandler { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 401,
                httpVersion: "HTTP/1.1",
                headerFields: nil
            )!
            return (response, Data())
        }

        await #expect(throws: SensorClientError.self) {
            let _: HealthResponse = try await client.request(.health)
        }

        do {
            let _: HealthResponse = try await client.request(.health)
            Issue.record("Expected SensorClientError.badResponse")
        } catch let error as SensorClientError {
            if case .badResponse(let statusCode, _) = error {
                #expect(statusCode == 401)
            } else {
                Issue.record("Expected badResponse, got \(error)")
            }
        }
    }

    @Test("500 response throws badResponse with statusCode 500")
    func serverErrorThrowsBadResponse() async throws {
        let session = mockSession()
        let client = SensorClient(baseURL: baseURL, session: session)

        await setMockHandler { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 500,
                httpVersion: "HTTP/1.1",
                headerFields: nil
            )!
            return (
                response,
                Data(#"{"detail":"Privileged helper is unavailable"}"#.utf8)
            )
        }

        do {
            let _: HealthResponse = try await client.request(.health)
            Issue.record("Expected SensorClientError.badResponse")
        } catch let error as SensorClientError {
            if case .badResponse(let statusCode, let detail) = error {
                #expect(statusCode == 500)
                #expect(detail == "Privileged helper is unavailable")
                #expect(error.localizedDescription == "Privileged helper is unavailable")
            } else {
                Issue.record("Expected badResponse, got \(error)")
            }
        }
    }

    // MARK: - Malformed JSON

    @Test("Malformed JSON throws decodingFailed")
    func malformedJsonThrowsDecodingFailed() async throws {
        let session = mockSession()
        let client = SensorClient(baseURL: baseURL, session: session)

        await setMockHandler { request in
            let json = "{ this is not valid json }"
            return self.jsonResponse(for: request.url!, json: json)
        }

        do {
            let _: HealthResponse = try await client.request(.health)
            Issue.record("Expected SensorClientError.decodingFailed")
        } catch let error as SensorClientError {
            if case .decodingFailed = error {
                // Expected
            } else {
                Issue.record("Expected decodingFailed, got \(error)")
            }
        }
    }

    // MARK: - URL construction

    @Test("Request builds correct URL from baseURL + endpoint")
    func requestBuildsCorrectURL() async throws {
        let session = mockSession()
        let client = SensorClient(baseURL: baseURL, session: session)

        let capturedURL = CapturedValue<URL>()

        await setMockHandler { request in
            capturedURL.value = request.url
            let json = """
            {
                "id": 42,
                "ip_address": "192.168.1.101",
                "mac_address": "AA:BB:CC:DD:EE:01",
                "hostname": "test",
                "vendor": "Test",
                "device_type": "unknown",
                "custom_name": null,
                "notes": null,
                "trust_status": "unknown",
                "trust_updated_at": null,
                "is_online": true,
                "first_seen": "2026-02-22T00:00:00Z",
                "last_seen": "2026-02-22T00:00:00Z",
                "latest_fingerprint": null
            }
            """
            return self.jsonResponse(for: request.url!, json: json)
        }

        let _: DeviceDetail = try await client.request(.device(id: 42))

        #expect(capturedURL.value?.absoluteString == "https://192.168.1.50:8443/devices/42")
    }

    // MARK: - Void response

    @Test("Void request succeeds on 200 without decoding")
    func voidRequestSucceeds() async throws {
        let session = mockSession()
        let client = SensorClient(baseURL: baseURL, session: session)

        await setMockHandler { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: nil
            )!
            return (response, Data())
        }

        try await client.request(.approveDevice(id: 1))
        // If we get here without throwing, the test passes
    }

    @Test("Void request throws on non-2xx status")
    func voidRequestThrowsOnError() async throws {
        let session = mockSession()
        let client = SensorClient(baseURL: baseURL, session: session)

        await setMockHandler { request in
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 403,
                httpVersion: "HTTP/1.1",
                headerFields: nil
            )!
            return (
                response,
                Data(#"{"detail":"Decoy could not be enabled"}"#.utf8)
            )
        }

        do {
            try await client.request(.readAlert(id: 1))
            Issue.record("Expected SensorClientError.badResponse")
        } catch let error as SensorClientError {
            if case .badResponse(let statusCode, let detail) = error {
                #expect(statusCode == 403)
                #expect(detail == "Decoy could not be enabled")
            } else {
                Issue.record("Expected badResponse, got \(error)")
            }
        }
    }

    // MARK: - Request method verification

    @Test("POST endpoint sends POST request")
    func postEndpointSendsPostMethod() async throws {
        let session = mockSession()
        let client = SensorClient(baseURL: baseURL, session: session)

        let capturedMethod = CapturedValue<String>()

        await setMockHandler { request in
            capturedMethod.value = request.httpMethod
            let response = HTTPURLResponse(
                url: request.url!,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: nil
            )!
            return (response, Data())
        }

        try await client.request(.approveDevice(id: 1))

        #expect(capturedMethod.value == "POST")
    }

    // MARK: - Client certificate auth

    @Test("Requests do not send spoofable client certificate header")
    func requestsDoNotSendClientCertHeader() async throws {
        let session = mockSession()
        let client = SensorClient(
            baseURL: baseURL, certFingerprint: "sha256:abc123", session: session
        )

        let capturedHeaders = CapturedValue<[String: String]>()

        await setMockHandler { request in
            capturedHeaders.value = request.allHTTPHeaderFields ?? [:]
            return self.jsonResponse(for: request.url!, json: """
                {"version":"0.1.0","sensor_id":"s1","uptime_seconds":0}
            """)
        }

        let _: HealthResponse = try await client.request(.health)

        #expect(capturedHeaders.value?["x-client-cert-fingerprint"] == nil)
    }

    @Test("Requests omit client certificate header when no fingerprint")
    func requestsOmitClientCertHeaderWhenNil() async throws {
        let session = mockSession()
        let client = SensorClient(baseURL: baseURL, session: session)

        let capturedHeaders = CapturedValue<[String: String]>()

        await setMockHandler { request in
            capturedHeaders.value = request.allHTTPHeaderFields ?? [:]
            return self.jsonResponse(for: request.url!, json: """
                {"version":"0.1.0","sensor_id":"s1","uptime_seconds":0}
            """)
        }

        let _: HealthResponse = try await client.request(.health)

        #expect(capturedHeaders.value?["x-client-cert-fingerprint"] == nil)
    }
}
