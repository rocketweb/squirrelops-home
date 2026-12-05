import Foundation
import Testing
@testable import SquirrelOpsHome

@Suite("Port forwards on more than one internet connection")
struct PortMappingConnectionTests {
    private static func mapping(_ id: Int, wan: String?) -> PortMapping {
        PortMapping(
            mappingId: id,
            wanService: wan,
            externalPort: 8443,
            internalIp: "192.0.2.20",
            internalPort: 443,
            deviceName: "NAS",
            serviceName: "HTTPS",
            firstSeen: "2026-12-05T10:00:00Z",
            lastSeen: "2026-12-05T10:00:00Z"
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
        let names = PortMapping.connectionNames([Self.mapping(1, wan: "a"), Self.mapping(2, wan: "a")])
        #expect(names.isEmpty)
    }

    @Test("Two connections tell identical forwards apart")
    func twoConnections() {
        let names = PortMapping.connectionNames([
            Self.mapping(1, wan: "b"), Self.mapping(2, wan: "a"), Self.mapping(3, wan: nil),
        ])
        #expect(names[2] == "Connection 1")
        #expect(names[1] == "Connection 2")
        #expect(names[3] == nil)
    }
}
