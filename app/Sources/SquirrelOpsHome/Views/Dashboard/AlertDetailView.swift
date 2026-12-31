import SwiftUI

struct AlertDetailView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dismiss) private var dismiss
    let alertId: Int
    let appState: AppState
    @State private var alertDetail: AlertDetail?
    @State private var isLoading = true
    @State private var errorMessage: String?
    @State private var isConfirmingAccept = false
    @State private var isAccepting = false
    @State private var isAcceptingServices = false
    @State private var acceptError: String?
    @State private var acceptingMappingId: Int?
    @State private var mappingError: String?
    /// How long to wait before loading a changed alert again after a failure.
    var retryDelay: Duration = .seconds(5)
    /// The alert has changed and its latest detail could not be loaded yet.
    @State private var isOutdated = false
    @State private var needsRefresh = false
    @State private var refreshTask: Task<Void, Never>?
    @State private var loadsStarted = 0
    @State private var loadShown = 0

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if isLoading {
                ProgressView("Loading alert...")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if let error = errorMessage {
                VStack(spacing: Spacing.md) {
                    Image(systemName: "exclamationmark.triangle")
                        .font(.system(size: 32))
                        .foregroundStyle(Theme.statusWarning(colorScheme))
                    Text(error)
                        .font(Typography.body)
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                }
                .padding(Spacing.lg)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                HStack {
                    Button("Try Again") { Task { await fetchAlert() } }
                    Spacer()
                    Button("Close") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
                .padding(Spacing.md)
            } else if let alert = alertDetail {
                alertContent(alert)
            }
        }
        .frame(minWidth: 460, idealWidth: 520, minHeight: 400, idealHeight: 560)
        .background(Theme.background(colorScheme))
        .task { await fetchAlert() }
        // Load again when the sensor reports that this alert has changed, so
        // nobody decides on an outdated card.
        .onChange(of: revision) { refreshAlert() }
        .onDisappear { refreshTask?.cancel() }
    }

    /// Changes with every event about this alert. The title and severity also
    /// catch a change found by reloading the list after a lost connection.
    private struct Revision: Equatable {
        let sequence: Int?
        let severity: String?
        let title: String?
    }

    private var revision: Revision {
        let summary = appState.alerts.first { $0.id == alertId }
        return Revision(
            sequence: appState.appliedAlertEventSequences[alertId],
            severity: summary?.severity,
            title: summary?.title
        )
    }

    // MARK: - Content

    private func alertContent(_ alert: AlertDetail) -> some View {
        let presentation = AlertDetailPresentation(alert)
        return VStack(alignment: .leading, spacing: 0) {
            headerSection(alert)
            Divider()

            if isOutdated {
                Label(
                    "This alert has changed. Trying to load the latest details.",
                    systemImage: "exclamationmark.triangle"
                )
                .font(Typography.caption)
                .foregroundStyle(Theme.statusWarning(colorScheme))
                .padding(.horizontal, Spacing.lg)
                .padding(.vertical, Spacing.sm)
            }

            ScrollView {
                VStack(alignment: .leading, spacing: Spacing.lg) {
                    if presentation.sections.isEmpty {
                        Text("The sensor recorded no further detail for this alert.")
                            .font(Typography.bodySmall)
                            .foregroundStyle(Theme.textTertiary(colorScheme))
                    }
                    ForEach(presentation.sections, id: \.self) { section in
                        sectionView(section, presentation)
                    }
                }
                .padding(Spacing.lg)
            }
        }
    }

    @ViewBuilder
    private func sectionView(
        _ section: AlertDetailSection,
        _ presentation: AlertDetailPresentation
    ) -> some View {
        switch section {
        case .networkIdentity:
            if let routerGuard = RouterGuardAlertPresentation(presentation.alert) {
                networkIdentitySection(routerGuard)
            }
        case .arpConflicts:
            arpConflictSection(presentation)
        case .portRisk:
            portRiskSection(presentation)
        case .serviceDrift:
            serviceDriftSection(presentation)
        case .portForwards:
            portForwardsSection(presentation)
        case .connections:
            connectionTimelineSection(presentation)
        case .details:
            detailsSection(presentation)
        default:
            rowSection(Self.title(for: section), presentation.rows(section))
        }
    }

    private static func title(for section: AlertDetailSection) -> String {
        switch section {
        case .status: return "STATUS"
        case .networkIdentity: return "NETWORK IDENTITY"
        case .arpConflicts: return "CONFLICTS"
        case .portRisk: return "AFFECTED DEVICES"
        case .device: return "DEVICE"
        case .macChange: return "MAC ADDRESS CHANGE"
        case .serviceDrift: return "NEW SERVICES"
        case .portForwards: return "PORT FORWARDS"
        case .source: return "SOURCE"
        case .intrusion: return "INTRUSION DETAILS"
        case .connections: return "RECENT CONNECTIONS"
        case .credential: return "CREDENTIAL ACCESS"
        case .decoy: return "DECOY"
        case .details: return "DETAILS"
        case .delivery: return "DELIVERY"
        case .guidance: return "WHAT TO DO"
        }
    }

    private func rowSection(_ title: String, _ rows: [AlertDetailRow]) -> some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            sectionHeader(title)

            VStack(alignment: .leading, spacing: Spacing.sm) {
                ForEach(rows, id: \.self) { row in
                    detailRow(label: row.label, value: row.value, mono: row.mono)
                }
            }
            .sectionCard(colorScheme: colorScheme)
        }
    }

    private func detailsSection(_ presentation: AlertDetailPresentation) -> some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            sectionHeader(Self.title(for: .details))

            VStack(alignment: .leading, spacing: Spacing.sm) {
                if let text = presentation.detailsText {
                    Text(text)
                        .font(Typography.bodySmall)
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                        .fixedSize(horizontal: false, vertical: true)
                        .textSelection(.enabled)
                }
                ForEach(presentation.rows(.details), id: \.self) { row in
                    detailRow(label: row.label, value: row.value, mono: row.mono)
                }
            }
            .sectionCard(colorScheme: colorScheme)
        }
    }

    // MARK: - Router Guard Section

    private func networkIdentitySection(_ routerGuard: RouterGuardAlertPresentation) -> some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            sectionHeader(Self.title(for: .networkIdentity))

            VStack(alignment: .leading, spacing: Spacing.md) {
                ForEach(routerGuard.rows, id: \.self) { row in
                    detailRow(label: row.label, value: row.value, mono: row.mono)
                }

                let claimants = routerGuard.claimants
                if !claimants.isEmpty {
                    Divider()
                    Text(claimants.count == 1 ? "Claimant" : "Claimants")
                        .font(Typography.caption)
                        .tracking(Typography.captionTracking)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                    ForEach(claimants) { claimant in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(claimant.address)
                                .font(Typography.mono)
                                .tracking(Typography.monoTracking)
                                .foregroundStyle(Theme.textSecondary(colorScheme))
                                .textSelection(.enabled)
                            if claimant.devices.isEmpty {
                                Text("Not in device inventory")
                                    .font(Typography.caption)
                                    .foregroundStyle(Theme.textTertiary(colorScheme))
                            } else {
                                ForEach(claimant.devices) { device in
                                    Text("\(knownDeviceLabel(device)) · \(device.matchDescription)")
                                        .font(Typography.caption)
                                        .foregroundStyle(Theme.textPrimary(colorScheme))
                                        .fixedSize(horizontal: false, vertical: true)
                                }
                            }
                        }
                    }
                }

                if let note = routerGuard.smartHomeHubNote {
                    Divider()
                    Label {
                        Text(note.message)
                            .font(Typography.caption)
                            .foregroundStyle(Theme.textSecondary(colorScheme))
                            .fixedSize(horizontal: false, vertical: true)
                    } icon: {
                        Image(systemName: note.kind == .likely ? "homekit" : "exclamationmark.triangle")
                            .foregroundStyle(
                                note.kind == .likely
                                    ? Theme.textSecondary(colorScheme)
                                    : Theme.statusError(colorScheme)
                            )
                    }
                }

                if routerGuard.isContested && !routerGuard.isResolved {
                    Divider()
                    Text(routerGuard.contestedExplanation)
                        .font(Typography.caption)
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                        .fixedSize(horizontal: false, vertical: true)
                } else if let request = routerGuard.acceptRequest {
                    Divider()
                    HStack(spacing: Spacing.sm) {
                        Button("This was me") { isConfirmingAccept = true }
                            .disabled(isAccepting || isOutdated)
                        if isAccepting {
                            ProgressView().controlSize(.small)
                        }
                    }
                    .confirmationDialog(
                        routerGuard.acceptPrompt,
                        isPresented: $isConfirmingAccept,
                        titleVisibility: .visible
                    ) {
                        Button("Accept Change") {
                            Task { await accept(request) }
                        }
                        Button("Cancel", role: .cancel) {}
                    } message: {
                        Text(routerGuard.acceptConsequence)
                    }
                    if let acceptError {
                        Text(acceptError)
                            .font(Typography.caption)
                            .foregroundStyle(Theme.statusError(colorScheme))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .sectionCard(colorScheme: colorScheme)
        }
    }

    private func accept(_ request: NetworkPinAcceptRequest) async {
        isAccepting = true
        acceptError = nil
        defer { isAccepting = false }
        do {
            guard let client = appState.sensorClient else {
                throw SensorClientError.connectionFailed("Sensor is not connected")
            }
            let _: NetworkPinAcceptResponse = try await client.request(.acceptNetworkPin(body: request))
            await fetchAlert()
        } catch SensorClientError.badResponse(let status, let detail) where status == 409 {
            acceptError = detail ?? "The network changed again. Review the latest alert before accepting."
            await fetchAlert()
        } catch {
            acceptError = "Could not accept the change: \(error.localizedDescription)"
        }
    }

    // MARK: - ARP Conflict Section

    private func arpConflictSection(_ presentation: AlertDetailPresentation) -> some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            sectionHeader(
                presentation.arpConflictsAreHistorical
                    ? "CONFLICTS BEFORE RESOLUTION"
                    : Self.title(for: .arpConflicts)
            )

            VStack(alignment: .leading, spacing: Spacing.md) {
                ForEach(presentation.rows(.arpConflicts), id: \.self) { row in
                    detailRow(label: row.label, value: row.value, mono: row.mono)
                }

                ForEach(presentation.arpConflicts) { conflict in
                    Divider()
                    arpConflictEntry(conflict)
                }
            }
            .sectionCard(colorScheme: colorScheme)
        }
    }

    private func arpConflictEntry(_ conflict: ARPConflictPresentation) -> some View {
        VStack(alignment: .leading, spacing: Spacing.sm) {
            Text(conflict.headline)
                .font(Typography.body)
                .foregroundStyle(Theme.textPrimary(colorScheme))
                .textSelection(.enabled)
            Text(conflict.explanation)
                .font(Typography.caption)
                .foregroundStyle(Theme.textTertiary(colorScheme))
                .fixedSize(horizontal: false, vertical: true)

            VStack(alignment: .leading, spacing: Spacing.xs) {
                ForEach(conflict.addresses) { address in
                    arpAddressRow(address)
                }
            }
            .padding(.top, Spacing.xs)
        }
    }

    private func arpAddressRow(_ address: ARPConflictPresentation.Address) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Spacing.sm) {
            Text(address.kind == .ip ? "IP" : "MAC")
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))
                .frame(width: 32, alignment: .trailing)
            VStack(alignment: .leading, spacing: 2) {
                Text(address.value)
                    .font(Typography.mono)
                    .tracking(Typography.monoTracking)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .textSelection(.enabled)
                if address.devices.isEmpty {
                    Text("Not in device inventory")
                        .font(Typography.caption)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                } else {
                    ForEach(address.devices) { device in
                        Text("\(knownDeviceLabel(device)) · \(device.matchDescription)")
                            .font(Typography.caption)
                            .foregroundStyle(Theme.textPrimary(colorScheme))
                            .fixedSize(horizontal: false, vertical: true)
                            .textSelection(.enabled)
                    }
                }
            }
        }
    }

    private func knownDeviceLabel(_ device: ARPConflictPresentation.KnownDevice) -> String {
        var parts = [device.name]
        if let vendor = device.vendor, vendor != device.name {
            parts.append(vendor)
        }
        parts.append("#\(device.deviceId)")
        return parts.joined(separator: " · ")
    }

    // MARK: - Header

    private func headerSection(_ alert: AlertDetail) -> some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: Spacing.sm) {
                HStack(spacing: Spacing.sm) {
                    SeverityDot(severity: alert.severity)

                    Text(alert.title)
                        .font(Typography.h3)
                        .tracking(Typography.h3Tracking)
                        .foregroundStyle(Theme.textPrimary(colorScheme))
                }

                HStack(spacing: Spacing.s12) {
                    Text(friendlyAlertType(alert))
                        .font(Typography.bodySmall)
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                        .padding(.horizontal, Spacing.sm)
                        .padding(.vertical, 2)
                        .background(Theme.backgroundTertiary(colorScheme))
                        .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusSm))

                    Text(alert.severity.uppercased())
                        .font(Typography.caption)
                        .tracking(Typography.captionTracking)
                        .foregroundStyle(severityColor(alert.severity))
                }

                Text(TimestampPresentation.local(alert.createdAt))
                    .font(Typography.mono)
                    .tracking(Typography.monoTracking)
                    .foregroundStyle(Theme.textTertiary(colorScheme))
            }

            Spacer()

            Button("Done") {
                dismiss()
            }
            .keyboardShortcut(.cancelAction)
        }
        .padding(Spacing.lg)
    }

    // MARK: - Port Risk Section

    private func portRiskSection(_ presentation: AlertDetailPresentation) -> some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            sectionHeader(Self.title(for: .portRisk))

            VStack(alignment: .leading, spacing: Spacing.s12) {
                ForEach(presentation.rows(.portRisk), id: \.self) { row in
                    detailRow(label: row.label, value: row.value, mono: row.mono)
                }

                if let devices = presentation.alert.affectedDevices, !devices.isEmpty {
                    VStack(spacing: Spacing.xs) {
                        ForEach(devices) { device in
                            HStack(spacing: Spacing.sm) {
                                Text(device.displayName)
                                    .font(Typography.bodySmall)
                                    .foregroundStyle(Theme.textPrimary(colorScheme))
                                    .lineLimit(1)
                                Spacer()
                                Text(device.ipAddress)
                                    .font(Typography.mono)
                                    .tracking(Typography.monoTracking)
                                    .foregroundStyle(Theme.textSecondary(colorScheme))
                                    .textSelection(.enabled)
                            }
                        }
                    }
                    .padding(.top, Spacing.xs)
                }
            }
            .sectionCard(colorScheme: colorScheme)
        }
    }

    // MARK: - Known-Device Drift Section

    private func serviceDriftSection(_ presentation: AlertDetailPresentation) -> some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            sectionHeader(Self.title(for: .serviceDrift))

            VStack(alignment: .leading, spacing: Spacing.s12) {
                VStack(spacing: Spacing.xs) {
                    ForEach(presentation.driftServices) { service in
                        HStack(spacing: Spacing.sm) {
                            SeverityDot(severity: service.severity)
                            Text(service.serviceName)
                                .font(Typography.bodySmall)
                                .foregroundStyle(Theme.textPrimary(colorScheme))
                                .lineLimit(1)
                            Spacer()
                            Text("\(service.port)/\(service.protocolName)")
                                .font(Typography.mono)
                                .tracking(Typography.monoTracking)
                                .foregroundStyle(Theme.textSecondary(colorScheme))
                                .textSelection(.enabled)
                        }
                    }
                }

                ForEach(presentation.rows(.serviceDrift), id: \.self) { row in
                    detailRow(label: row.label, value: row.value, mono: row.mono)
                }

                let events = presentation.driftPortEvents
                if !events.isEmpty {
                    Divider()
                    Text("RECENT PORT CHANGES")
                        .font(Typography.caption)
                        .tracking(Typography.captionTracking)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                    ForEach(Array(events.enumerated()), id: \.offset) { _, event in
                        portEventRow(event)
                    }
                }

                if presentation.canMarkServicesExpected, let deviceId = presentation.alert.deviceId {
                    Divider()
                    Text("If a firmware update or a setting you changed explains these services, mark them expected. They become this device's baseline and the alert is resolved.")
                        .font(Typography.caption)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                        .fixedSize(horizontal: false, vertical: true)
                    HStack(spacing: Spacing.sm) {
                        Button {
                            Task { await markServicesExpected(deviceId: deviceId) }
                        } label: {
                            Text(isAcceptingServices ? "Saving..." : "Expected")
                        }
                        .disabled(isAcceptingServices)
                        if let acceptError {
                            Text(acceptError)
                                .font(Typography.caption)
                                .foregroundStyle(Theme.statusError(colorScheme))
                        }
                    }
                }
            }
            .sectionCard(colorScheme: colorScheme)
        }
    }

    private func portEventRow(_ event: DevicePortEvent) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Spacing.sm) {
            Text(TimestampPresentation.local(event.observedAt))
                .font(Typography.mono)
                .tracking(Typography.monoTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))
            Spacer()
            Text("\(event.changeLabel) \(event.serviceName ?? "port") :\(event.port)")
                .font(Typography.mono)
                .tracking(Typography.monoTracking)
                .foregroundStyle(Theme.textSecondary(colorScheme))
        }
    }

    // MARK: - Internet Exposure Section

    private func portForwardsSection(_ presentation: AlertDetailPresentation) -> some View {
        let mappings = presentation.exposureMappings
        // Numbered as the dashboard card numbers them, so a connection has
        // the same name in both.
        let connections = (
            appState.internetExposure?.connectionNames ?? ConnectionNames(openMappings: [])
        ).including(mappings)
        return VStack(alignment: .leading, spacing: Spacing.s12) {
            sectionHeader(Self.title(for: .portForwards))

            VStack(alignment: .leading, spacing: Spacing.s12) {
                ForEach(presentation.rows(.portForwards), id: \.self) { row in
                    detailRow(label: row.label, value: row.value, mono: row.mono)
                }

                ForEach(Array(mappings.enumerated()), id: \.element.id) { index, mapping in
                    if index > 0 { Divider() }
                    portForwardRow(
                        mapping,
                        canAccept: presentation.exposureIsOpen,
                        connection: connections.name(for: mapping)
                    )
                }

                if presentation.exposureIsOpen, mappings.contains(where: \.canMarkExpected) {
                    Divider()
                    Text("Mark a forward Expected if you set it up on purpose. It covers that device, protocol, and internal port on that internet connection, so a renewed lease or a new external port stays quiet.")
                        .font(Typography.caption)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                        .fixedSize(horizontal: false, vertical: true)
                }
                if let mappingError {
                    Text(mappingError)
                        .font(Typography.caption)
                        .foregroundStyle(Theme.statusError(colorScheme))
                }
            }
            .sectionCard(colorScheme: colorScheme)
        }
    }

    private func portForwardRow(
        _ mapping: PortMapping,
        canAccept: Bool,
        connection: String? = nil
    ) -> some View {
        HStack(alignment: .top, spacing: Spacing.sm) {
            SeverityDot(severity: mapping.severity)
            VStack(alignment: .leading, spacing: Spacing.xs) {
                Text(mapping.serviceName)
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textPrimary(colorScheme))
                Text("\(mapping.deviceName) \u{00B7} \(mapping.internalIp)")
                    .font(Typography.caption)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .textSelection(.enabled)
                ForEach(mapping.flagLabels, id: \.self) { label in
                    Text(label)
                        .font(Typography.caption)
                        .foregroundStyle(Theme.statusWarning(colorScheme))
                }
                if let note = mapping.mappingDescription {
                    Text("Router note: \(note)")
                        .font(Typography.caption)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                        .lineLimit(2)
                }
            }
            Spacer()
            VStack(alignment: .trailing, spacing: Spacing.xs) {
                Text(mapping.forwardLabel)
                    .font(Typography.mono)
                    .tracking(Typography.monoTracking)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .textSelection(.enabled)
                if let connection {
                    Text(connection)
                        .font(Typography.caption)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                }
                Text(mapping.stateLabel)
                    .font(Typography.caption)
                    .foregroundStyle(Theme.textTertiary(colorScheme))
                if canAccept && mapping.canMarkExpected {
                    Button {
                        Task { await markMappingExpected(mapping.mappingId) }
                    } label: {
                        Text(acceptingMappingId == mapping.mappingId ? "Saving..." : "Expected")
                    }
                    .disabled(acceptingMappingId != nil)
                }
            }
        }
    }

    // MARK: - Connection Timeline Section

    private func connectionTimelineSection(_ presentation: AlertDetailPresentation) -> some View {
        let connections = Array(presentation.recentConnections.reversed())
        return VStack(alignment: .leading, spacing: Spacing.s12) {
            sectionHeader(Self.title(for: .connections))

            VStack(alignment: .leading, spacing: Spacing.sm) {
                ForEach(Array(connections.enumerated()), id: \.offset) { index, item in
                    HStack(alignment: .top, spacing: Spacing.sm) {
                        Text(TimestampPresentation.local(item.timestamp))
                            .font(Typography.mono)
                            .tracking(Typography.monoTracking)
                            .foregroundStyle(Theme.textTertiary(colorScheme))
                        Spacer()
                        VStack(alignment: .trailing, spacing: Spacing.xs) {
                            Text("\(AlertSummary.decoyServiceName(item.port)) :\(item.port)")
                                .font(Typography.mono)
                                .tracking(Typography.monoTracking)
                            if let outcome = item.outcome {
                                Text(outcome)
                                    .font(Typography.caption)
                                    .multilineTextAlignment(.trailing)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                    }
                    if index < connections.count - 1 {
                        Divider()
                    }
                }
            }
            .sectionCard(colorScheme: colorScheme)
        }
    }

    // MARK: - Helpers

    private func sectionHeader(_ title: String) -> some View {
        Text(title)
            .font(Typography.caption)
            .tracking(Typography.captionTracking)
            .foregroundStyle(Theme.textTertiary(colorScheme))
    }

    private func detailRow(label: String, value: String, mono: Bool = false) -> some View {
        HStack(alignment: .top, spacing: Spacing.sm) {
            Text(label)
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))
                .frame(width: 100, alignment: .trailing)

            if mono {
                Text(value)
                    .font(Typography.mono)
                    .tracking(Typography.monoTracking)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .textSelection(.enabled)
            } else {
                Text(value)
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
            }
        }
    }

    private func friendlyAlertType(_ alert: AlertDetail) -> String {
        switch alert.alertType {
        case "decoy.trip":
            guard case .object(let detail) = alert.detail,
                  case .array(let ports) = detail["ports"] else {
                return "Decoy Activity"
            }
            return ports.count >= 2 ? "Port Scan Detected" : "Decoy Activity"
        case "decoy.credential_trip": return "Credential Accessed"
        case "decoy.bait_followed": return "Bait Followed"
        case "device.new": return "New Device"
        case "device.verification_needed": return "Device Verification"
        case "device.mac_changed": return "MAC Address Changed"
        case "device.service_opened": return "New Service on Known Device"
        case "security.internet_exposure": return "Internet Exposure"
        case "security.arp_conflict": return "ARP Identity Conflict"
        case "security.port_risk": return "Port Risk"
        case "security.vendor_advisory": return "Vendor Advisory"
        case "security.router_impersonation", "security.rogue_dhcp",
             "security.dns_changed", "security.rogue_ipv6_router":
            return NetworkIdentityKind(alertType: alert.alertType)?.alertTypeLabel ?? alert.alertType
        case "security.name_poisoning": return "Name Poisoning"
        case "system.sensor_offline": return "Sensor Offline"
        case "system.learning_complete": return "Learning Complete"
        case "system.delivery_failed": return "Alert Delivery Failed"
        case "system.tripwire_failed": return "Detection Self-Test"
        default: return alert.alertType
        }
    }

    private func severityColor(_ severity: String) -> Color {
        switch severity {
        case "critical", "high": return Theme.statusError(colorScheme)
        case "medium": return Theme.statusWarning(colorScheme)
        case "low": return Theme.statusInfo(colorScheme)
        default: return Theme.textTertiary(colorScheme)
        }
    }

    // MARK: - Network

    private func markServicesExpected(deviceId: Int) async {
        await MainActor.run {
            isAcceptingServices = true
            acceptError = nil
        }
        do {
            guard let client = appState.sensorClient else {
                throw SensorClientError.connectionFailed("Sensor is not connected")
            }
            let _: AcceptDevicePortsResponse = try await client.request(
                .acceptDevicePorts(id: deviceId)
            )
            await MainActor.run { isAcceptingServices = false }
            await fetchAlert()
        } catch {
            await MainActor.run {
                isAcceptingServices = false
                acceptError = "Could not save: \(error.localizedDescription)"
            }
        }
    }

    private func markMappingExpected(_ mappingId: Int) async {
        await MainActor.run {
            acceptingMappingId = mappingId
            mappingError = nil
        }
        do {
            guard let client = appState.sensorClient else {
                throw SensorClientError.connectionFailed("Sensor is not connected")
            }
            let _: MarkMappingExpectedResponse = try await client.request(
                .markMappingExpected(id: mappingId)
            )
            await MainActor.run { acceptingMappingId = nil }
            await fetchAlert()
        } catch {
            await MainActor.run {
                acceptingMappingId = nil
                mappingError = "Could not save: \(error.localizedDescription)"
            }
        }
    }

    private func fetchAlert() async {
        isLoading = true
        errorMessage = nil
        do {
            try await loadAlert()
        } catch {
            guard !Task.isCancelled else { return }
            errorMessage = "Failed to load alert: \(error.localizedDescription)"
        }
        isLoading = false
    }

    /// Bring an open card up to date after the alert changed, keeping what is
    /// on screen meanwhile. Changes during a load are folded into one more
    /// load, and a failed load is tried again for as long as the card is open.
    private func refreshAlert() {
        needsRefresh = true
        guard refreshTask == nil else { return }
        refreshTask = Task {
            while needsRefresh, !Task.isCancelled {
                needsRefresh = false
                do {
                    try await loadAlert()
                } catch {
                    guard !Task.isCancelled else { break }
                    needsRefresh = true
                    isOutdated = true
                    isConfirmingAccept = false
                    try? await Task.sleep(for: retryDelay)
                }
            }
            refreshTask = nil
        }
    }

    /// Request the alert and show the answer, unless a later request has
    /// already been answered.
    private func loadAlert() async throws {
        loadsStarted += 1
        let load = loadsStarted
        guard let client = appState.sensorClient else {
            throw SensorClientError.connectionFailed("Sensor is not connected")
        }
        let detail: AlertDetail = try await client.request(.alert(id: alertId))
        if !AlertDetailPresentation(detail).exposureMappings.isEmpty {
            // The card's numbering names this alert's connections; bring
            // it up to date, or keep the last one if the sensor does not
            // answer.
            try? await appState.refreshInternetExposure()
        }
        guard load > loadShown else { return }
        loadShown = load
        let shown = alertDetail.flatMap(RouterGuardAlertPresentation.init)
        let next = RouterGuardAlertPresentation(detail)
        if shown?.acceptRequest != next?.acceptRequest
            || shown?.smartHomeHubNote != next?.smartHomeHubNote {
            // The question on screen was about something else.
            isConfirmingAccept = false
        }
        alertDetail = detail
        errorMessage = nil
        isLoading = false
        isOutdated = false
    }
}

// MARK: - Section Card Modifier

private extension View {
    func sectionCard(colorScheme: ColorScheme) -> some View {
        self
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Spacing.md)
            .background(Theme.backgroundSecondary(colorScheme))
            .overlay(
                RoundedRectangle(cornerRadius: Spacing.radiusMd)
                    .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
    }
}
