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
