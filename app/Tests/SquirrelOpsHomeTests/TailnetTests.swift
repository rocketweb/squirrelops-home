import Foundation
import Testing
@testable import SquirrelOpsHome

@Suite("Tailscale remote management")
struct TailnetTests {
    @Test func localNetworkPermissionGuidance() {
        let offline = SensorClientError.transport(URLError(.notConnectedToInternet))
        #expect(offline.localizedDescription.contains("Local Network"))
        let mismatch = URLError(.serverCertificateUntrusted)
        #expect(SensorClientError.transport(mismatch).localizedDescription == mismatch.localizedDescription)
    }

    @Test func manualSetupOnlyAcceptsLocalEndpoints() throws {
        typealias Target = PairingManager.DiscoveredSensor
        for ip in ["10.10.30.20", "172.31.15.22", "192.168.222.16"] {
            let result = try #require(Target.manual(address: ip, port: "18443"))
            #expect(result.host == ip && result.port == 18443)
            #expect(result.pairingLabel == "\(ip):18443")
        }
        for bad in ["", "127.0.0.1", "192.0.2.1", "172.32.0.1", "100.90.1.5", "10.01.0.1",
                    "10.0.0.1/path", "10.0.0.1:443", "10.0.0.1@x", "example.invalid", "10.1..2.3"] {
            #expect(Target.manual(address: bad, port: "8443") == nil)
        }
        for bad in ["", "0", "65536", "-1", "00443", "80/"] {
            #expect(Target.manual(address: "10.10.30.20", port: bad) == nil)
        }
    }

    @Test func identityAndRouteAreBound() throws {
        let status = TailnetStatus(sensor_id: "one", address: "100.80.90.100", port: 8443,
                                   enabled: true, remote: true)
        let url = try #require(status.candidate(port: 8443))
        #expect(status.confirms(url, sensorID: "one"))
        #expect(!status.confirms(url, sensorID: "other"))
        #expect(status.candidate(port: 8444) == nil)
        #expect(!TailnetStatus.unreachable(URLError(.serverCertificateUntrusted)))
        #expect(TailnetStatus.unreachable(URLError(.timedOut)))
        let request = Endpoint.setTailnet(true).urlRequest(baseURL: url)
        #expect(request.url?.path == "/system/tailscale")
        #expect(request.httpMethod == "PUT")
        #expect(request.timeoutInterval == 6)
        #expect(Endpoint.pairingChallenge.urlRequest(baseURL: url).timeoutInterval == 6)
        #expect(SensorClientError.transport(URLError(.timedOut)).localizedDescription.contains("address"))
        #expect(Endpoint.tailnet.method == "GET")
        #expect(MacSensorRoute.key("one") != MacSensorRoute.key("other"))
    }
}

#if DEBUG
private class RouteFixture: URLProtocol, @unchecked Sendable {
    var localReachable: Bool { false }
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        guard let url = request.url, request.httpMethod == "GET", url.path == "/system/tailscale"
        else { client?.urlProtocol(self, didFailWithError: URLError(.badURL)); return }
        let remote = url.host == "100.80.90.100"
        switch url.host {
        case "192.0.2.1" where !localReachable:
            client?.urlProtocol(self, didFailWithError: URLError(.timedOut))
            return
        case "192.0.2.2":
            client?.urlProtocol(self, didFailWithError: URLError(.serverCertificateUntrusted))
            return
        default: break
        }
        let code = ["192.0.2.4": 404, "192.0.2.5": 403][url.host ?? ""] ?? 200
        let response = HTTPURLResponse(url: url, statusCode: code, httpVersion: nil, headerFields: nil)!
        let status = TailnetStatus(sensor_id: "sensor", address: "100.80.90.100",
                                   port: 8443, enabled: true, remote: remote)
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: try! JSONEncoder().encode(status))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
}

private final class LocalAgainFixture: RouteFixture, @unchecked Sendable {
    override var localReachable: Bool { true }
}

extension TailnetTests {
    @Test func fallbackOnlyOnUnreachableLAN() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [RouteFixture.self]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let proof = TailnetStatus(sensor_id: "sensor", address: "100.80.90.100",
                                  port: 8443, enabled: true, remote: true)
        let localConfiguration = URLSessionConfiguration.ephemeral
        localConfiguration.protocolClasses = [LocalAgainFixture.self]
        let home = URLSession(configuration: localConfiguration)
        defer { home.invalidateAndCancel() }
        for number in [1, 2, 3, 4, 5] {
            let lan = try #require(URL(string: "https://192.0.2.\(number):8443"))
            let route = MacSensorRoute(lan: lan, verified: proof)
            do {
                try await route.prepare(session: session)
                #expect(number != 2 && number != 5)
            } catch {
                #expect(number == 2 || number == 5)
            }
            #expect(route.current == (number == 1 ? proof.candidate(port: 8443) : lan))
            let beforeProbe = route.current
            #expect(await route.shouldReturnToLAN(session: session) == false)
            #expect(await route.shouldReturnToLAN(session: home) == (number == 1))
            #expect(route.current == beforeProbe)
            if number == 1 {
                try await route.prepare(session: home)
                #expect(await route.shouldReturnToLAN(session: home) == false)
                #expect(route.current == lan)
                #expect(route.saved == proof)
            }
        }
        let wrong = TailnetStatus(sensor_id: "different", address: proof.address,
                                 port: 8443, enabled: true, remote: true)
        let lan = try #require(URL(string: "https://192.0.2.1:8443"))
        // Even a consistent pair of responses cannot replace the identity
        // originally established by a different pairing challenge.
        let bound = MacSensorRoute(lan: lan, verified: proof,
                                   credential: PairingManager.credentialIdentifier(for: "another"))
        await #expect(throws: URLError.self) { try await bound.prepare(session: session) }
        #expect(bound.current == lan)
        let route = MacSensorRoute(lan: lan, verified: wrong)
        await #expect(throws: URLError.self) { try await route.prepare(session: session) }
        #expect(route.current == lan)
    }
}
#endif
