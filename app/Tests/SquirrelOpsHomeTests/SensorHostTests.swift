import Foundation
import Testing
@testable import SquirrelOpsHome

@Suite("Always-on sensor")
struct SensorHostTests {
    @Test("Status refresh preserves Linux capabilities and coverage")
    func linuxStatus() throws {
        let data = Data("""
        {"profile":"standard","learning_mode":false,"device_count":2,"alert_count":0,"decoy_count":1,
         "host":{"platform":"Linux","architecture":"aarch64","installation":"native",
                 "capabilities":["local_tripwire"],"firewall_ok":true,"firewall_repairs":1,
                 "readiness":{"verdict":"always-on","connection":"wired"}},
         "coverage":{"days":7,"sleep_seconds":22320,"gap_seconds":22320,"gap_count":1}}
        """.utf8)
        let status = try JSONDecoder().decode(StatusResponse.self, from: data).replacing(alertCount: 1)
        #expect(status.host?.upgradeCommand?.contains("apt install") == true)
        #expect(status.host?.firewallRepairs == 1)
        #expect(status.coverage?.summary.contains("6 h 12 m") == true)
    }
}
