import AppKit
import Foundation
import SwiftUI
import Testing
@testable import SquirrelOpsHome

/// Router Guard in the app: decoding, endpoints, the alert card, and the
/// Settings pins. Documentation addresses only.
@Suite("Router Guard")
struct RouterGuardTests {
    private static let routerMAC = "00:00:5E:00:53:01"
    private static let rogueMAC = "00:00:5E:00:53:66"

    private static func alert(
        type: String = "security.router_impersonation",
        detail: AnyCodableValue,
        deviceCount: Int? = 1
    ) -> AlertDetail {
        AlertDetail(
            id: 9, incidentId: nil, alertType: type, severity: "critical",
            title: "Gateway 192.0.2.1 now answers from unrecognized MAC 00:00:5E:00:53:66",
            detail: detail, sourceIp: "192.0.2.66", sourceMac: rogueMAC, deviceId: nil,
            decoyId: nil, readAt: nil, actionedAt: nil, actionNote: nil,
            createdAt: "2026-12-01T10:00:00Z", issueKey: "netid:gateway",
            deviceCount: deviceCount,
            riskDescription: "The default gateway is answering from another device.",
            remediation: "Choose This was me if you replaced your router."
        )
    }

    private static let gatewayChange: AnyCodableValue = .object([
        "kind": .string("gateway"),
        "pinned": .object(["ip": .string("192.0.2.1"), "mac": .string(routerMAC)]),
        "pinned_at": .string("2026-11-01T00:00:00Z"),
        "pinned_by_operator": .bool(false),
        "observed": .object(["ip": .string("192.0.2.1"), "mac": .string(rogueMAC)]),
        "acceptable": .bool(true),
        "pinned_device": .object([
            "device_id": .int(3), "display_name": .string("router"),
            "vendor": .string("Example Networks"), "ip_address": .string("192.0.2.1"),
            "mac_address": .string(routerMAC), "matched_on": .array([.string("ip"), .string("mac")]),
        ]),
        "claimants": .array([
            .object([
                "ip": .string("192.0.2.66"), "mac": .string(rogueMAC),
                "known_devices": .array([]),
            ]),
        ]),
    ])

    @Test("The four alert types decode as themselves, not as a new device")
    func alertTypesDecode() throws {
        for raw in ["security.router_impersonation", "security.rogue_dhcp",
                    "security.dns_changed", "security.rogue_ipv6_router"] {
            let decoded = try JSONDecoder().decode(AlertType.self, from: Data("\"\(raw)\"".utf8))
            #expect(decoded.rawValue == raw)
        }
    }

    @Test("Endpoints match the sensor routes")
    func endpoints() throws {
        #expect(Endpoint.networkPins.path == "/network/pins")
        #expect(Endpoint.networkPins.method == "GET")
        #expect(Endpoint.networkPins.body == nil)

        let accept = Endpoint.acceptNetworkPin(body: NetworkPinAcceptRequest(
            kind: "dns_resolver", value: .object(["resolvers": .array([.string("192.0.2.1")])])
        ))
        #expect(accept.path == "/network/pins/accept")
        #expect(accept.method == "POST")
        let json = try JSONSerialization.jsonObject(with: try #require(accept.body)) as! [String: Any]
        #expect(Set(json.keys) == ["kind", "value"])
        #expect(json["kind"] as? String == "dns_resolver")
        #expect((json["value"] as? [String: Any])?["resolvers"] as? [String] == ["192.0.2.1"])
    }

    @Test("The pins response decodes the sensor's shape")
    func decodePins() throws {
        let json = """
        {"pins": [{"kind": "gateway", "value": {"ip": "192.0.2.1", "mac": "\(Self.routerMAC)"},
                   "accepted_at": "2026-11-01T00:00:00.000000Z", "confirmed": false,
                   "device": {"device_id": 3, "display_name": "router", "vendor": "Example Networks",
                              "ip_address": "192.0.2.1", "mac_address": "\(Self.routerMAC)"}},
                  {"kind": "ipv6_router", "value": {"routers": []},
                   "accepted_at": "2026-11-01T00:00:00.000000Z", "confirmed": true, "device": null}]}
        """
        let response = try JSONDecoder().decode(NetworkPinsResponse.self, from: Data(json.utf8))
        let pins = response.pins.compactMap(NetworkPinPresentation.init)

        #expect(pins.count == 2)
        #expect(pins[0].title == "Router")
        #expect(pins[0].summary == "Example Networks · 192.0.2.1 · \(Self.routerMAC)")
        #expect(pins[0].needsConfirmation)
        #expect(pins[0].confirmRequest.value == response.pins[0].value)
        #expect(pins[0].confirmPrompt.contains("Example Networks"))
        #expect(pins[1].summary == "None on this network")
        #expect(!pins[1].needsConfirmation)
    }

    @Test("Unknown pin kinds are skipped")
    func unknownPinKind() {
        let pin = NetworkPin(kind: "printer", value: .object([:]), acceptedAt: "x", confirmed: true)
        #expect(NetworkPinPresentation(pin) == nil)
    }

    @Test("Gateway change card shows accepted and seen values and offers This was me")
    func gatewayCard() throws {
        let alert = Self.alert(detail: Self.gatewayChange)
        let routerGuard = try #require(RouterGuardAlertPresentation(alert))

        #expect(routerGuard.rows.map(\.label) == ["Accepted", "Router", "Pinned", "Seen Now"])
        #expect(routerGuard.rows[0].value == "192.0.2.1 · \(Self.routerMAC)")
        #expect(routerGuard.rows[1].value == "router · Example Networks")
        #expect(routerGuard.rows[3].value == "192.0.2.1 · \(Self.rogueMAC)")
        #expect(routerGuard.claimants.map(\.address) == ["192.0.2.66 · \(Self.rogueMAC)"])
        #expect(routerGuard.acceptRequest == NetworkPinAcceptRequest(
            kind: "gateway",
            value: .object(["ip": .string("192.0.2.1"), "mac": .string(Self.rogueMAC)])
        ))

        let presentation = AlertDetailPresentation(alert)
        #expect(presentation.sections == [.networkIdentity, .guidance])
    }

    @Test("A contested gateway cannot be accepted")
    func contestedGateway() throws {
        guard case .object(var fields) = Self.gatewayChange else { return }
        fields["observed"] = .object([
            "ip": .string("192.0.2.1"),
            "macs": .array([.string(Self.routerMAC), .string(Self.rogueMAC)]),
        ])
        fields["acceptable"] = .bool(false)
        let routerGuard = try #require(RouterGuardAlertPresentation(Self.alert(detail: .object(fields))))

        #expect(routerGuard.isContested)
        #expect(routerGuard.acceptRequest == nil)
        #expect(routerGuard.observedLines == [
            "192.0.2.1 · \(Self.routerMAC)", "192.0.2.1 · \(Self.rogueMAC)",
        ])
    }

    @Test("A resolved alert offers nothing to accept")
    func resolvedAlert() throws {
        guard case .object(var fields) = Self.gatewayChange else { return }
        fields["resolved_at"] = .string("2026-12-01T11:00:00Z")
        let routerGuard = try #require(
            RouterGuardAlertPresentation(Self.alert(detail: .object(fields), deviceCount: 0))
        )
        #expect(routerGuard.isResolved)
        #expect(routerGuard.acceptRequest == nil)
        #expect(routerGuard.rows.last?.label == "Seen Then")
    }

    @Test("Router Guard alerts name the claimant instead of a device count")
    func noGroupedCount() {
        let summary = AlertSummary(
            id: 1, alertType: "security.rogue_ipv6_router", severity: "high", title: "t",
            sourceIp: "fe80::66", readAt: nil, actionedAt: nil, createdAt: "2026-12-01T10:00:00Z",
            deviceCount: 1, issueKey: "netid:ipv6-router"
        )
        #expect(summary.groupedDeviceCount == nil)
    }

    @Test("Router Guard cards never render empty", arguments: [
        "security.router_impersonation", "security.rogue_dhcp",
        "security.dns_changed", "security.rogue_ipv6_router",
    ])
    func noEmptyCards(type: String) {
        for detail: AnyCodableValue in [.object([:]), .string(""), .null] {
            let presentation = AlertDetailPresentation(Self.alert(type: type, detail: detail))
            for section in presentation.sections {
                #expect(presentation.hasContent(section))
            }
            #expect(RouterGuardAlertPresentation(Self.alert(type: type, detail: detail))?.acceptRequest == nil)
        }
    }

    @Test("IPv6 and DNS values render one line per address")
    func valueLines() {
        #expect(NetworkIdentityKind.ipv6Router.lines(.object(["routers": .array([
            .object(["address": .string("fe80::1"), "mac": .null]),
            .object(["address": .string("fe80::66"), "mac": .string(Self.rogueMAC)]),
        ])])) == ["fe80::1", "fe80::66 · \(Self.rogueMAC)"])
        #expect(NetworkIdentityKind.dnsResolver.lines(.object(["resolvers": .array([
            .string("192.0.2.1"), .string("fe80::66"),
        ])])) == ["192.0.2.1", "fe80::66"])
        #expect(NetworkIdentityKind.dhcpServer.lines(.null) == [])
    }

    // MARK: - Smart-home hub hint

    private static let hubMAC = "00:00:5E:00:53:0A"

    /// A rogue_ipv6_router alert as the sensor sends it, with the hub hint.
    private static func hubAlertJSON(
        likely: Bool = true,
        withdrawn: String? = nil,
        resolvedAt: String? = nil,
        deviceCount: Int = 1
    ) -> Data {
        let withdrawnField = withdrawn.map { ", \"smart_home_hub_withdrawn\": \"\($0)\"" } ?? ""
        let resolvedField = resolvedAt.map { ", \"resolved_at\": \"\($0)\"" } ?? ""
        return Data("""
        {
            "id": 12, "incident_id": null, "alert_type": "security.rogue_ipv6_router",
            "severity": "high",
            "title": "IPv6 router fe80::53:a appeared on a network that had none",
            "detail": {
                "kind": "ipv6_router", "issue_key": "netid:ipv6-router",
                "pinned": {"routers": []}, "pinned_at": "2026-11-01T00:00:00.000000Z",
                "pinned_by_operator": true,
                "observed": {"routers": [{"address": "fe80::53:a", "mac": "\(hubMAC)"}]},
                "new_entries": ["fe80::53:a"],
                "claimants": [{"ip": "fe80::53:a", "mac": "\(hubMAC)", "known_devices": []}],
                "claimant_macs": ["\(hubMAC)"], "acceptable": true,
                "changed_at": "2026-12-01T10:00:00.000000Z",
                "likely_smart_home_hub": \(likely),
                "router_advertisements": [{
                    "address": "fe80::53:a",
                    "prefixes": ["fd00:db8:a::/64"],
                    "routes": ["fd00:db8:b::/64"],
                    "default_route": false, "rdnss": null,
                    "likely_smart_home_hub": true
                }]\(withdrawnField)\(resolvedField)
            },
            "source_ip": "fe80::53:a", "source_mac": "\(hubMAC)",
            "device_id": null, "decoy_id": null, "read_at": null, "actioned_at": null,
            "action_note": null, "created_at": "2026-12-01T10:00:00.000000Z",
            "issue_key": "netid:ipv6-router", "device_count": \(deviceCount),
            "risk_description": "A device you have not accepted is advertising itself as an IPv6 router.",
            "remediation": "If you enabled IPv6 or added a router, choose This was me."
        }
        """.utf8)
    }

    @Test("A likely smart-home hub is explained, and This was me still accepts only the router")
    func smartHomeHubHint() throws {
        let alert = try JSONDecoder().decode(AlertDetail.self, from: Self.hubAlertJSON())
        let routerGuard = try #require(RouterGuardAlertPresentation(alert))

        let note = try #require(routerGuard.smartHomeHubNote)
        #expect(note.kind == .likely)
        #expect(note.message.contains("smart-home hub (Matter/Thread border router)"))
        #expect(note.message.contains("Echo, Apple TV, HomePod or Nest hub"))
        #expect(note.message.contains("If you just added one, choose This was me."))
        #expect(!note.message.contains("\u{2014}"))

        let prefixes = try #require(routerGuard.rows.first { $0.label == "ULA Prefixes" })
        #expect(prefixes.value == "fd00:db8:a::/64 · on-link\nfd00:db8:b::/64 · route")
        #expect(prefixes.mono)

        #expect(routerGuard.acceptRequest == NetworkPinAcceptRequest(
            kind: "ipv6_router",
            value: .object(["routers": .array([
                .object(["address": .string("fe80::53:a"), "mac": .string(Self.hubMAC)]),
            ])])
        ))
        #expect(alert.severity == "high")
    }

    @Test("No hint when the sensor does not call it a hub")
    func noSmartHomeHubHint() throws {
        let alert = try JSONDecoder().decode(AlertDetail.self, from: Self.hubAlertJSON(likely: false))
        let routerGuard = try #require(RouterGuardAlertPresentation(alert))

        #expect(routerGuard.smartHomeHubNote == nil)
        #expect(!routerGuard.rows.contains { $0.label == "ULA Prefixes" })

        // Alerts from a sensor that predates the hint have neither field.
        let older = try #require(RouterGuardAlertPresentation(Self.alert(
            type: "security.rogue_ipv6_router", detail: Self.gatewayChange
        )))
        #expect(older.smartHomeHubNote == nil)
    }

    @Test("A withdrawn hint warns instead of reassuring")
    func withdrawnSmartHomeHubHint() throws {
        let alert = try JSONDecoder().decode(
            AlertDetail.self, from: Self.hubAlertJSON(likely: false, withdrawn: "dns_resolver")
        )
        let routerGuard = try #require(RouterGuardAlertPresentation(alert))

        let note = try #require(routerGuard.smartHomeHubNote)
        #expect(note.kind == .withdrawn)
        #expect(note.message.contains("DNS"))
        #expect(!note.message.contains("choose This was me"))
        #expect(!routerGuard.rows.contains { $0.label == "ULA Prefixes" })
    }

    @Test("A hint withdrawn because the router changed what it announces says so")
    func advertisementWithdrawnSmartHomeHubHint() throws {
        let alert = try JSONDecoder().decode(
            AlertDetail.self, from: Self.hubAlertJSON(likely: false, withdrawn: "advertisement")
        )
        let routerGuard = try #require(RouterGuardAlertPresentation(alert))

        let note = try #require(routerGuard.smartHomeHubNote)
        #expect(note.kind == .withdrawn)
        #expect(note.message.contains("announces"))
        #expect(!note.message.contains("DNS"))
        #expect(!note.message.contains("choose This was me"))
        #expect(!note.message.contains("\u{2014}"))
    }

    @Test("A hint withdrawn for a reason this app does not know still warns")
    func unknownWithdrawnSmartHomeHubHint() throws {
        let alert = try JSONDecoder().decode(
            AlertDetail.self, from: Self.hubAlertJSON(likely: false, withdrawn: "something_new")
        )
        let routerGuard = try #require(RouterGuardAlertPresentation(alert))

        let note = try #require(routerGuard.smartHomeHubNote)
        #expect(note.kind == .withdrawn)
        #expect(note.message.contains("no longer"))
        #expect(!note.message.contains("DNS"))
    }

    /// Answers every request with the alert it was last given, or fails.
    private final class AlertSource: SensorClientProtocol, @unchecked Sendable {
        private let lock = NSLock()
        private var data: Data?
        private var count = 0
        init(_ data: Data) { self.data = data }
        var requests: Int { lock.withLock { count } }
        func answer(with data: Data?) { lock.withLock { self.data = data } }
        func request<T: Decodable>(_ endpoint: Endpoint) async throws -> T {
            let data = lock.withLock { count += 1; return self.data }
            guard let data else { throw SensorClientError.connectionFailed("offline") }
            return try JSONDecoder().decode(T.self, from: data)
        }
        func request(_ endpoint: Endpoint) async throws {}
    }

    /// An alert card on screen, and the alert as the list shows it.
    @MainActor private final class OpenCard {
        let state = AppState()
        let source: AlertSource
        let summary: AlertSummary
        private let window: NSWindow
        private let view: NSView

        init(_ data: Data) throws {
            source = AlertSource(data)
            state.sensorClient = source
            summary = try JSONDecoder().decode(AlertSummary.self, from: data)
            state.addAlert(summary)
            view = NSHostingView(rootView: AlertDetailView(
                alertId: summary.id, appState: state, retryDelay: .milliseconds(50)
            ))
            view.frame = NSRect(x: 0, y: 0, width: 620, height: 900)
            window = NSWindow(
                contentRect: view.frame, styleMask: [.titled], backing: .buffered, defer: false
            )
            window.contentView = view
        }

        func close() { window.contentView = nil }

        /// The number of requests once it reaches `expected`, or when time is up.
        func requests(reach expected: Int, within seconds: Double = 10) async throws -> Int {
            let deadline = ContinuousClock.now + .seconds(seconds)
            while source.requests < expected, ContinuousClock.now < deadline {
                view.layoutSubtreeIfNeeded()
                try await Task.sleep(for: .milliseconds(20))
            }
            return source.requests
        }
    }

    @Test("An open card loads the alert again when it changes, and not when another does")
    @MainActor func openCardFollowsTheAlert() async throws {
        let card = try OpenCard(Self.hubAlertJSON())
        defer { card.close() }
        #expect(try await card.requests(reach: 1) == 1)

        card.state.markAlertRead(card.summary.id)
        card.state.appliedAlertEventSequences[card.summary.id + 1] = 7
        #expect(try await card.requests(reach: 2, within: 0.5) == 1)

        // An event that leaves the title and severity as they were.
        card.state.appliedAlertEventSequences[card.summary.id] = 8
        #expect(try await card.requests(reach: 2) == 2)

        // A list reloaded after a lost connection carries no sequence.
        card.state.updateAlert(AlertSummary(
            id: card.summary.id, alertType: card.summary.alertType,
            severity: card.summary.severity,
            title: card.summary.title + ": smart-home hub note withdrawn",
            createdAt: card.summary.createdAt
        ))
        #expect(try await card.requests(reach: 3) == 3)
        #expect(try await card.requests(reach: 4, within: 0.5) == 3)
    }

    @Test("An open card keeps trying to load a change until it succeeds")
    @MainActor func openCardRetries() async throws {
        let card = try OpenCard(Self.hubAlertJSON())
        defer { card.close() }
        #expect(try await card.requests(reach: 1) == 1)

        card.source.answer(with: nil)
        card.state.appliedAlertEventSequences[card.summary.id] = 8
        #expect(try await card.requests(reach: 4) >= 4)

        card.source.answer(with: Self.hubAlertJSON(likely: false, withdrawn: "dns_resolver"))
        let answered = try await card.requests(reach: card.source.requests + 1)
        #expect(try await card.requests(reach: answered + 1, within: 0.5) == answered)
    }

    @Test("A resolved alert drops the hint")
    func resolvedSmartHomeHubHint() throws {
        let alert = try JSONDecoder().decode(
            AlertDetail.self,
            from: Self.hubAlertJSON(resolvedAt: "2026-12-01T11:00:00Z", deviceCount: 0)
        )
        let routerGuard = try #require(RouterGuardAlertPresentation(alert))

        #expect(routerGuard.smartHomeHubNote == nil)
        #expect(routerGuard.rows.contains { $0.label == "ULA Prefixes" })
    }
}

/// The dashboard prompt that asks the operator to check what Router Guard
/// pinned on first use. Documentation addresses only.
@Suite("Router Guard first-run prompt")
@MainActor
struct RouterGuardFirstRunPromptTests {
    private static let routerMAC = "00:00:5E:00:53:01"

    private static func pin(
        _ kind: String,
        _ value: AnyCodableValue,
        confirmed: Bool,
        device: NetworkPinDevice? = nil
    ) -> NetworkPin {
        NetworkPin(
            kind: kind, value: value, acceptedAt: "2026-12-01T10:00:00.000000Z",
            confirmed: confirmed, device: device
        )
    }

    private static let gateway = pin(
        "gateway",
        .object(["ip": .string("192.0.2.1"), "mac": .string(routerMAC)]),
        confirmed: false,
        device: NetworkPinDevice(
            deviceId: 3, displayName: "router", vendor: "Example Networks",
            ipAddress: "192.0.2.1", macAddress: routerMAC
        )
    )
    private static let dns = pin(
        "dns_resolver", .object(["resolvers": .array([.string("192.0.2.1")])]), confirmed: false
    )
    private static let dhcp = pin(
        "dhcp_server", .object(["servers": .array([.string("192.0.2.1")])]), confirmed: true
    )

    @Test("Shown while any pin is unconfirmed, naming each unconfirmed pin in display order")
    func shownForUnconfirmedPins() throws {
        let prompt = try #require(RouterGuardFirstRunPrompt(pins: [Self.dns, Self.dhcp, Self.gateway]))

        #expect(prompt.unconfirmed.map(\.kind) == [.gateway, .dnsResolver])
        #expect(prompt.lines == [
            "Router: Example Networks · 192.0.2.1 · \(Self.routerMAC)",
            "DNS resolvers: 192.0.2.1",
        ])
        #expect(prompt.title.contains("Router Guard"))
        #expect(prompt.message.contains("check"))
        #expect(prompt.actionTitle == "Review in Settings")
    }

    @Test("Hidden once every pin is confirmed or accepted")
    func hiddenWhenAllConfirmed() {
        let confirmedGateway = Self.pin("gateway", Self.gateway.value, confirmed: true)
        #expect(RouterGuardFirstRunPrompt(pins: [confirmedGateway, Self.dhcp]) == nil)
    }

    @Test("Hidden before anything is pinned")
    func hiddenWithNoPins() {
        #expect(RouterGuardFirstRunPrompt(pins: []) == nil)
    }

    @Test("A pin kind this app does not know does not show the prompt")
    func unknownKindIgnored() {
        let printer = Self.pin("printer", .object([:]), confirmed: false)
        #expect(RouterGuardFirstRunPrompt(pins: [printer, Self.dhcp]) == nil)
    }

    @Test("Opening Router Guard selects Settings and asks it to scroll to the section once")
    func opensRouterGuardSettings() {
        let state = AppState()
        state.selectedDashboardSection = .dashboard

        state.openRouterGuardSettings()

        #expect(state.selectedDashboardSection == .settings)
        #expect(state.takePendingSettingsAnchor() == .routerGuard)
        #expect(state.takePendingSettingsAnchor() == nil)
    }
}

@Suite("Router Guard first-run prompt rendering")
struct RouterGuardFirstRunPromptRenderTests {
    @MainActor
    @Test("The prompt card renders its pins in light and dark mode")
    func promptCardRenders() throws {
        let prompt = try #require(RouterGuardFirstRunPrompt(pins: [
            NetworkPin(
                kind: "gateway",
                value: .object(["ip": .string("192.0.2.1"), "mac": .string("00:00:5E:00:53:01")]),
                acceptedAt: "2026-12-01T10:00:00.000000Z", confirmed: false,
                device: NetworkPinDevice(
                    deviceId: 3, displayName: "router", vendor: "Example Networks",
                    ipAddress: "192.0.2.1", macAddress: "00:00:5E:00:53:01"
                )
            ),
            NetworkPin(
                kind: "dns_resolver", value: .object(["resolvers": .array([.string("192.0.2.1")])]),
                acceptedAt: "2026-12-01T10:00:00.000000Z", confirmed: false
            ),
        ]))
        for scheme in [ColorScheme.light, .dark] {
            let size = NSSize(width: 720, height: 200)
            let host = NSHostingView(rootView: RouterGuardFirstRunPromptCard(prompt: prompt) {}
                .padding()
                .background(Theme.background(scheme))
                .environment(\.colorScheme, scheme)
                .frame(width: size.width, height: size.height))
            host.frame = NSRect(origin: .zero, size: size)
            host.layoutSubtreeIfNeeded()
            let bitmap = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
            host.cacheDisplay(in: host.bounds, to: bitmap)
            let png = try #require(bitmap.representation(using: .png, properties: [:]))
            #expect(png.count > 5_000)
            if let directory = ProcessInfo.processInfo.environment["SQUIRRELOPS_VISUAL_OUTPUT_DIR"] {
                try png.write(
                    to: URL(fileURLWithPath: directory).appendingPathComponent("router-guard-prompt-\(scheme).png"),
                    options: .atomic
                )
            }
        }
    }
}
