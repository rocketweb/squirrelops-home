import Foundation

/// The four identities Router Guard pins.
enum NetworkIdentityKind: String, CaseIterable, Sendable {
    case gateway
    case dhcpServer = "dhcp_server"
    case dnsResolver = "dns_resolver"
    case ipv6Router = "ipv6_router"

    /// Display order in Settings.
    static let ordered: [NetworkIdentityKind] = [.gateway, .dhcpServer, .dnsResolver, .ipv6Router]

    var label: String {
        switch self {
        case .gateway: return "Router"
        case .dhcpServer: return "DHCP server"
        case .dnsResolver: return "DNS resolvers"
        case .ipv6Router: return "IPv6 routers"
        }
    }

    var alertTypeLabel: String {
        switch self {
        case .gateway: return "Router Impersonation"
        case .dhcpServer: return "Rogue DHCP Server"
        case .dnsResolver: return "DNS Changed"
        case .ipv6Router: return "Rogue IPv6 Router"
        }
    }

    init?(alertType: String) {
        switch alertType {
        case "security.router_impersonation": self = .gateway
        case "security.rogue_dhcp": self = .dhcpServer
        case "security.dns_changed": self = .dnsResolver
        case "security.rogue_ipv6_router": self = .ipv6Router
        default: return nil
        }
    }

    /// One line per address in a pinned or observed value.
    func lines(_ value: AnyCodableValue?) -> [String] {
        guard case .object(let fields)? = value else { return [] }
        func strings(_ key: String) -> [String] {
            guard case .array(let items)? = fields[key] else { return [] }
            return items.compactMap { if case .string(let s) = $0 { s } else { nil } }
        }
        func text(_ key: String) -> String? {
            if case .string(let s)? = fields[key] { s } else { nil }
        }
        switch self {
        case .gateway:
            guard let ip = text("ip") else { return [] }
            if let mac = text("mac") {
                return ["\(ip) · \(mac)"]
            }
            return strings("macs").map { "\(ip) · \($0)" }
        case .dhcpServer:
            return strings("servers").nilIfEmpty ?? ["None"]
        case .dnsResolver:
            return strings("resolvers").nilIfEmpty ?? ["None"]
        case .ipv6Router:
            guard case .array(let routers)? = fields["routers"] else { return [] }
            let lines: [String] = routers.compactMap { router in
                guard case .object(let r) = router, case .string(let address)? = r["address"] else {
                    return nil
                }
                if case .string(let mac)? = r["mac"] {
                    return "\(address) · \(mac)"
                }
                return address
            }
            return lines.nilIfEmpty ?? ["None on this network"]
        }
    }
}

private extension Array {
    var nilIfEmpty: Self? { isEmpty ? nil : self }
}

/// One pin as the Settings card shows it.
struct NetworkPinPresentation: Identifiable, Equatable {
    let pin: NetworkPin
    let kind: NetworkIdentityKind

    var id: String { pin.kind }

    init?(_ pin: NetworkPin) {
        guard let kind = NetworkIdentityKind(rawValue: pin.kind) else { return nil }
        self.pin = pin
        self.kind = kind
    }

    var title: String { kind.label }

    /// "Example Networks · 192.0.2.1 · 00:00:5E:00:53:01" for the router;
    /// the addresses for every other kind.
    var summary: String {
        let addresses = kind.lines(pin.value).joined(separator: ", ")
        guard kind == .gateway, let device = pin.device else { return addresses }
        let name = device.vendor ?? device.displayName
        return [name, addresses].compactMap { $0 }.joined(separator: " · ")
    }

    var pinnedOn: String {
        TimestampPresentation.local(pin.acceptedAt)
    }

    var status: String {
        pin.confirmed ? "Accepted \(pinnedOn)" : "Pinned on first use \(pinnedOn), not yet confirmed"
    }

    var needsConfirmation: Bool { !pin.confirmed }

    /// Confirming sends the pin's own value back.
    var confirmRequest: NetworkPinAcceptRequest {
        NetworkPinAcceptRequest(kind: pin.kind, value: pin.value)
    }

    var confirmPrompt: String {
        switch kind {
        case .gateway:
            let vendor = pin.device?.vendor.map { " made by \($0)" } ?? ""
            return "Is your router the device\(vendor) at \(summaryAddress)?"
        default:
            return "Are these your network's \(kind.label)?"
        }
    }

    private var summaryAddress: String {
        kind.lines(pin.value).first ?? "this address"
    }
}

/// The dashboard prompt shown while any Router Guard pin is unconfirmed.
///
/// The sensor pins the network's router, DHCP server, resolvers and IPv6
/// routers on first use. Trust on first use cannot detect an impersonation
/// that was already in place, so the operator is asked to check each value.
/// The prompt goes away once every pin is confirmed in Settings or accepted
/// from an alert.
struct RouterGuardFirstRunPrompt: Equatable {
    /// The unconfirmed pins, in Settings display order.
    let unconfirmed: [NetworkPinPresentation]

    /// Nil when nothing is pinned yet or every pin is confirmed.
    init?(pins: [NetworkPin]) {
        let presented = pins.compactMap(NetworkPinPresentation.init)
        let unconfirmed = NetworkIdentityKind.ordered.compactMap { kind in
            presented.first { $0.kind == kind && $0.needsConfirmation }
        }
        guard !unconfirmed.isEmpty else { return nil }
        self.unconfirmed = unconfirmed
    }

    var title: String { "Check what Router Guard pinned" }

    /// "Router: Example Networks · 192.0.2.1 · 00:00:5E:00:53:01".
    var lines: [String] {
        unconfirmed.map { "\($0.title): \($0.summary)" }
    }

    var message: String {
        "The sensor trusted these on first use. It cannot tell whether an impostor "
            + "was already answering when it started, so check each one against your "
            + "router's label or admin page, then confirm it."
    }

    var actionTitle: String { "Review in Settings" }
}

/// The Router Guard card on a security.router_impersonation, rogue_dhcp,
/// dns_changed or rogue_ipv6_router alert.
struct RouterGuardAlertPresentation {
    struct ClaimantEntry: Identifiable, Equatable {
        let id: Int
        let ip: String?
        let mac: String?
        let devices: [ARPConflictPresentation.KnownDevice]

        var address: String {
            [ip, mac].compactMap { $0 }.joined(separator: " · ")
        }
    }

    let alert: AlertDetail
    let kind: NetworkIdentityKind

    init?(_ alert: AlertDetail) {
        guard let kind = NetworkIdentityKind(alertType: alert.alertType) else { return nil }
        self.alert = alert
        self.kind = kind
    }

    private var fields: [String: AnyCodableValue] {
        if case .object(let fields) = alert.detail { fields } else { [:] }
    }

    var isResolved: Bool {
        if case .string? = fields["resolved_at"] { return true }
        return alert.deviceCount == 0
    }

    var acceptedLines: [String] {
        guard let pinned = fields["pinned"], pinned != .null else { return [] }
        return kind.lines(pinned)
    }

    var observedLines: [String] { kind.lines(fields["observed"]) }

    var rows: [AlertDetailRow] {
        var rows: [AlertDetailRow] = []
        if acceptedLines.isEmpty {
            if !observedLines.isEmpty {
                rows.append(AlertDetailRow(label: "Accepted", value: "Nothing pinned yet"))
            }
        } else {
            rows.append(AlertDetailRow(label: "Accepted", value: acceptedLines.joined(separator: "\n"), mono: true))
        }
        if let pinnedDevice = pinnedDeviceLabel {
            rows.append(AlertDetailRow(label: "Router", value: pinnedDevice))
        }
        if case .string(let pinnedAt)? = fields["pinned_at"] {
            let source: String
            if case .bool(true)? = fields["pinned_by_operator"] { source = "by you" } else { source = "on first use" }
            rows.append(AlertDetailRow(label: "Pinned", value: "\(TimestampPresentation.local(pinnedAt)) \(source)"))
        }
        if !observedLines.isEmpty {
            rows.append(AlertDetailRow(
                label: isResolved ? "Seen Then" : "Seen Now",
                value: observedLines.joined(separator: "\n"),
                mono: true
            ))
        }
        if !ulaPrefixLines.isEmpty {
            rows.append(AlertDetailRow(label: "ULA Prefixes", value: ulaPrefixLines.joined(separator: "\n"), mono: true))
        }
        return rows
    }

    // MARK: Smart-home hub hint

    /// What the card says about a new IPv6 router that advertises like a
    /// Matter/Thread border router. The sensor never lowers the alert for
    /// it: the note explains the alert, and an attacker can imitate a hub.
    struct SmartHomeHubNote: Equatable {
        enum Kind: Equatable {
            /// Every new router advertises like a hub.
            case likely
            /// It did, until the DNS resolvers changed or the router began to
            /// announce what a hub never does.
            case withdrawn
        }

        let kind: Kind
        let message: String
    }

    private var isLikelySmartHomeHub: Bool {
        kind == .ipv6Router && fields["likely_smart_home_hub"] == .bool(true)
    }

    /// Nil unless the alert is open and the sensor said something about a hub.
    var smartHomeHubNote: SmartHomeHubNote? {
        guard kind == .ipv6Router, !isResolved else { return nil }
        if case .string(let reason)? = fields["smart_home_hub_withdrawn"] {
            let cause: String
            switch reason {
            case "dns_resolver":
                cause = "but the sensor host's DNS resolvers then changed. A hub does not "
                    + "change them, and a rogue router does."
            case "advertisement":
                cause = "but it now announces more than a hub does, such as a default route, "
                    + "a name server or a public prefix."
            default:
                cause = "but it no longer does."
            }
            return SmartHomeHubNote(
                kind: .withdrawn,
                message: "This router first looked like a smart-home hub, \(cause) "
                    + "Treat it as a possible attack: find and disconnect the device."
            )
        }
        guard isLikelySmartHomeHub else { return nil }
        return SmartHomeHubNote(
            kind: .likely,
            message: "This looks like a smart-home hub (Matter/Thread border router), such as an "
                + "Echo, Apple TV, HomePod or Nest hub. It advertises only private (ULA) prefixes "
                + "and does not offer to route your other traffic. If you just added one, choose "
                + "This was me. A rogue device can advertise the same way, so if you did not add "
                + "one, find the device first."
        )
    }

    /// "fd00:db8:a::/64 · on-link" for each advertised prefix and
    /// "fd00:db8:b::/64 · route" for each route, when the router looks like a hub.
    var ulaPrefixLines: [String] {
        guard isLikelySmartHomeHub,
              case .array(let advertisements)? = fields["router_advertisements"] else { return [] }
        var lines: [String] = []
        for case .object(let advertisement) in advertisements {
            func strings(_ key: String) -> [String] {
                guard case .array(let items)? = advertisement[key] else { return [] }
                return items.compactMap { if case .string(let s) = $0 { s } else { nil } }
            }
            lines += strings("prefixes").map { "\($0) · on-link" }
            lines += strings("routes").map { "\($0) · route" }
        }
        return lines
    }

    private var pinnedDeviceLabel: String? {
        guard kind == .gateway, let raw = fields["pinned_device"],
              let device = ARPConflictPresentation.KnownDevice(raw) else { return nil }
        if let vendor = device.vendor, vendor != device.name {
            return "\(device.name) · \(vendor)"
        }
        return device.name
    }

    var claimants: [ClaimantEntry] {
        guard case .array(let raw)? = fields["claimants"] else { return [] }
        return raw.enumerated().compactMap { index, entry in
            guard case .object(let claimant) = entry else { return nil }
            let ip: String? = if case .string(let s)? = claimant["ip"] { s } else { nil }
            let mac: String? = if case .string(let s)? = claimant["mac"] { s } else { nil }
            guard ip != nil || mac != nil else { return nil }
            let devices: [ARPConflictPresentation.KnownDevice]
            if case .array(let known)? = claimant["known_devices"] {
                devices = known.compactMap(ARPConflictPresentation.KnownDevice.init)
            } else {
                devices = []
            }
            return ClaimantEntry(id: index, ip: ip, mac: mac, devices: devices)
        }
    }

    /// The sensor refuses to accept a contested gateway: two devices answer
    /// for one address and only one of them can be the router.
    var isContested: Bool {
        if case .bool(false)? = fields["acceptable"] { return true }
        return false
    }

    /// What "This was me" sends, or nil when there is nothing to accept.
    var acceptRequest: NetworkPinAcceptRequest? {
        guard !isResolved, !isContested,
              let observed = fields["observed"], case .object = observed else { return nil }
        return NetworkPinAcceptRequest(kind: kind.rawValue, value: observed)
    }

    var acceptPrompt: String {
        "Accept \(observedLines.joined(separator: ", ")) as your network's \(kind.label.lowercased())?"
    }

    var acceptConsequence: String {
        "The sensor records that you accepted this change and stops alerting on it. "
            + "Only do this if you replaced or reconfigured your router or network yourself."
    }

    var contestedExplanation: String {
        "Several devices are answering for the gateway address at once. Only one of them "
            + "can be your router, so this cannot be accepted. Disconnect the device you do "
            + "not recognize; the alert resolves when only your router answers."
    }
}
