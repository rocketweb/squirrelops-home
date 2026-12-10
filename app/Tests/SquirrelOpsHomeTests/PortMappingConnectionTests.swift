import Foundation
import Testing
@testable import SquirrelOpsHome

@Suite("Port forwards on more than one internet connection")
struct PortMappingConnectionTests {
    static func mapping(_ id: Int, wan: String?, state: String = "active") -> PortMapping {
        PortMapping(
            mappingId: id,
            wanService: wan,
            externalPort: 8443,
            internalIp: "192.0.2.20",
            internalPort: 443,
            deviceName: "NAS",
            serviceName: "HTTPS",
            firstSeen: "2026-12-05T10:00:00Z",
            lastSeen: "2026-12-05T10:00:00Z",
            state: state
        )
    }

    @Test("The API's WAN service decodes")
    func decodesWanService() throws {
        let json = """
        {"mapping_id": 1, "wan_service": "WANIPConnection /ctl/IPConn", "protocol": "tcp",
         "external_port": 8443, "internal_ip": "192.0.2.20", "internal_port": 443,
         "device_name": "NAS", "service_name": "HTTPS", "severity": "medium", "flags": [],
         "first_seen": "x", "last_seen": "x", "state": "active", "can_mark_expected": true}
        """
        let decoded = try JSONDecoder().decode(PortMapping.self, from: Data(json.utf8))
        #expect(decoded.wanService == "WANIPConnection /ctl/IPConn")
    }

    @Test("One connection needs no label")
    func singleConnection() {
        let mappings = [Self.mapping(1, wan: "a"), Self.mapping(2, wan: "a")]
        let names = ConnectionNames(openMappings: mappings)
        #expect(mappings.allSatisfy { names.name(for: $0) == nil })
    }

    @Test("Two connections tell identical forwards apart")
    func twoConnections() {
        let first = Self.mapping(2, wan: "a")
        let second = Self.mapping(1, wan: "b")
        let unnamed = Self.mapping(3, wan: nil)
        let names = ConnectionNames(openMappings: [second, first, unnamed])
        #expect(names.name(for: first) == "Connection 1")
        #expect(names.name(for: second) == "Connection 2")
        #expect(names.name(for: unnamed) == nil)
    }

    @Test("The alert detail names a connection as the dashboard card does")
    func sameNameOnTheCardAndInTheAlert() {
        // Connections A, B, and C on the card; only B and C in the alert.
        let status = InternetExposureStatus(
            lastStatus: "ok",
            mappings: [Self.mapping(1, wan: "a"), Self.mapping(2, wan: "b"), Self.mapping(3, wan: "c")]
        )
        let card = status.connectionNames
        let alert = [Self.mapping(2, wan: "b"), Self.mapping(3, wan: "c")]
        let detail = card.including(alert)
        for mapping in alert {
            #expect(detail.name(for: mapping) == card.name(for: mapping))
        }
        #expect(detail.name(for: alert[0]) == "Connection 2")
        #expect(detail.name(for: alert[1]) == "Connection 3")
    }

    @Test("The card numbers only the forwards it shows")
    func numberedFromOpenForwards() {
        let status = InternetExposureStatus(
            lastStatus: "ok",
            mappings: [
                Self.mapping(1, wan: "a", state: "removed"),
                Self.mapping(2, wan: "b"),
                Self.mapping(3, wan: "c"),
            ]
        )
        #expect(status.openMappings.map(\.mappingId) == [2, 3])
        #expect(status.connectionNames.name(for: status.mappings[1]) == "Connection 1")
    }

    @Test("A connection with no open forward is numbered after the card's")
    func closedConnectionNumberedAfter() {
        let card = ConnectionNames(openMappings: [Self.mapping(1, wan: "b")])
        let closed = Self.mapping(9, wan: "a", state: "removed")
        let open = Self.mapping(1, wan: "b")
        let detail = card.including([open, closed])
        #expect(card.name(for: open) == nil)
        #expect(detail.name(for: open) == "Connection 1")
        #expect(detail.name(for: closed) == "Connection 2")
    }
}

@Suite("The router audit's report in app state")
@MainActor
struct InternetExposureStateTests {
    private final class ExposureClient: SensorClientProtocol, @unchecked Sendable {
        var status: InternetExposureStatus?

        func request<T: Decodable>(_ endpoint: Endpoint) async throws -> T {
            guard endpoint.path == "/exposure", let status else {
                throw SensorClientError.connectionFailed("unavailable")
            }
            return try JSONDecoder().decode(T.self, from: JSONEncoder().encode(status))
        }

        func request(_ endpoint: Endpoint) async throws {}
    }

    @Test("A refresh stores the report; a failed one keeps the last")
    func refreshKeepsTheLastReport() async throws {
        let client = ExposureClient()
        let state = AppState()
        state.sensorClient = client
        let report = InternetExposureStatus(
            lastStatus: "ok",
            mappings: [PortMappingConnectionTests.mapping(1, wan: "a"),
                       PortMappingConnectionTests.mapping(2, wan: "b")]
        )
        client.status = report
        try await state.refreshInternetExposure()
        #expect(state.internetExposure == report)

        client.status = nil
        await #expect(throws: SensorClientError.self) {
            try await state.refreshInternetExposure()
        }
        #expect(state.internetExposure == report)

        state.clearSensorSession()
        #expect(state.internetExposure == nil)
    }
}
