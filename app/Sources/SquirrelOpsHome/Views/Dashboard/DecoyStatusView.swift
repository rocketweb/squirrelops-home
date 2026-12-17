import SwiftUI

/// Grid of decoy cards showing status, connection counts, and actions.
struct DecoyStatusView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let appState: AppState

    @State private var selectedDecoy: DecoySummary?
    @State private var actionError: String?
    @State private var editingMimicGroupID: String?
    @State private var hostnameDraft = ""
    @State private var isSavingHostname = false
    @State private var refreshFeedback = DecoyRefreshFeedback()
    @State private var refreshTask: Task<Void, Never>?

    private let columns = [GridItem(.adaptive(minimum: 280), spacing: Spacing.md)]

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            if let studio = appState.systemStatus?.deepDecoy, let note = studio.operationalNote {
                HStack(alignment: .top) {
                    Label(
                        note,
                        systemImage: studio.needsAttention ? "exclamationmark.triangle" : "info.circle"
                    )
                    Spacer()
                }
                .font(Typography.bodySmall)
                .padding(Spacing.md)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.backgroundSecondary(colorScheme))
            }
            if let actionError {
                Label(actionError, systemImage: "exclamationmark.triangle.fill")
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.statusError(colorScheme))
                    .padding(.horizontal, Spacing.lg)
                    .padding(.vertical, Spacing.sm)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Theme.statusError(colorScheme).opacity(0.08))
            }
            GeometryReader { viewport in
                PullToRefreshScrollView(
                    isRefreshing: refreshFeedback.isRefreshing,
                    showsRefreshConfirmation: refreshFeedback.confirmationID != nil,
                    refresh: requestRefresh
                ) {
                    if operationalInventory.decoys.isEmpty {
                        emptyState
                            .frame(maxWidth: .infinity, minHeight: viewport.size.height)
                    } else {
                        decoyGrid
                    }
                }
            }
        }
        .background(Theme.background(colorScheme))
        .focusedSceneValue(\.refreshDecoys, refreshFeedback.isRefreshing ? nil : requestRefresh)
        .sheet(item: $selectedDecoy) { decoy in
            DecoyDetailSheet(decoy: decoy, appState: appState)
        }
        .task {
            await appState.refreshDecoys()
            try? await appState.refreshSystemStatus()
            try? await appState.refreshSelfTest()
        }
        .task(id: refreshFeedback.confirmationID) {
            guard let id = refreshFeedback.confirmationID else { return }
            AccessibilityNotification.Announcement("Decoys updated").post()
            do {
                try await Task.sleep(for: DecoyRefreshFeedback.displayDuration)
                try Task.checkCancellation()
                withAnimation(reduceMotion ? nil : .easeOut(duration: 0.2)) {
                    refreshFeedback.dismissConfirmation(id)
                }
            } catch { /* A newer refresh or navigation cancels this dismissal. */ }
        }
        .onDisappear {
            refreshTask?.cancel()
            refreshFeedback.clearConfirmation()
        }
        .task(id: appState.systemStatus?.deepDecoy?.status) {
            guard appState.systemStatus?.deepDecoy?.status == "starting" else { return }
            while !Task.isCancelled {
                do {
                    try await Task.sleep(for: .seconds(3))
                    try await appState.refreshSystemStatus()
                } catch { return }
            }
        }
    }

    private func requestRefresh() {
        guard refreshTask == nil else { return }
        refreshTask = Task { @MainActor in
            defer { refreshTask = nil }
            do {
                try await refreshFeedback.refresh {
                    try await appState.refreshDecoyInventory()
                }
                actionError = nil
            } catch is CancellationError {
                // Leaving the screen is not a failed refresh.
            } catch {
                actionError = "Could not refresh decoys: \(error.localizedDescription)"
            }
        }
    }

    private var operationalInventory: OperationalDecoyInventory {
        OperationalDecoyInventory(appState.decoys)
    }

    private var deploymentSummary: DecoyDeploymentSummary {
        operationalInventory.summary
    }

    private var toolbar: some View {
        PageHeader(title: "Decoys") {
            Text(deploymentSummary.breakdownLabel)
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
        }
    }

    private var decoyGrid: some View {
        VStack(alignment: .leading, spacing: Spacing.md) {
            if !operationalInventory.hostListeners.isEmpty {
                Label(
                    "Host listeners use this sensor Mac's LAN address and the shown port. "
                    + "Fake hosts use a separate virtual network address.",
                    systemImage: "info.circle"
                )
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .padding(Spacing.s12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.backgroundSecondary(colorScheme))
                .overlay(
                    RoundedRectangle(cornerRadius: Spacing.radiusMd)
                        .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
            }

            if !operationalInventory.virtualHostGroups.isEmpty {
                mimicSection(
                    title: "Fake hosts",
                    description: "Services sharing a virtual IP belong to one fake host. Each port keeps its own behavior and evidence; lifecycle actions apply to the entire host.",
                    groups: operationalInventory.virtualHostGroups
                )
            }

            if !operationalInventory.hostListeners.isEmpty {
                decoySection(
                    title: "Host listeners",
                    decoys: operationalInventory.hostListeners
                )
            }
        }
        .padding(Spacing.lg)
    }

    @ViewBuilder
    private func decoySection(
        title: String,
        description: String? = nil,
        decoys: [DecoySummary]
    ) -> some View {
        VStack(alignment: .leading, spacing: Spacing.sm) {
            Text(title.uppercased())
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))

            if let description {
                Text(description)
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
            }

            LazyVGrid(columns: columns, spacing: Spacing.md) {
                ForEach(decoys) { decoy in
                    decoyCard(decoy)
                        .onTapGesture {
                            selectedDecoy = decoy
                        }
                }
            }
        }
    }

    @ViewBuilder
    private func mimicSection(
        title: String,
        description: String? = nil,
        groups: [DecoyHostGroup]
    ) -> some View {
        VStack(alignment: .leading, spacing: Spacing.sm) {
            Text(title.uppercased())
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))

            if let description {
                Text(description)
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
            }

            ForEach(groups) { group in
                mimicHostGroupCard(group)
            }
        }
    }

    private func mimicHostGroupCard(_ group: DecoyHostGroup) -> some View {
        let isEditableMimic = group.services.allSatisfy(\.isVirtualMimic)
        let isDeepHost = group.services.contains(where: \.isDeepDecoy)
        return VStack(alignment: .leading, spacing: Spacing.md) {
            HStack(alignment: .top, spacing: Spacing.sm) {
                Image(systemName: "network")
                    .font(.system(size: 20))
                    .foregroundStyle(Theme.textSecondary(colorScheme))

                VStack(alignment: .leading, spacing: Spacing.xs) {
                    if editingMimicGroupID == group.id {
                        TextField("hostname, hostname.local, or hostname.localdomain", text: $hostnameDraft)
                            .textFieldStyle(.roundedBorder)
                            .font(Typography.mono)
                            .onSubmit {
                                Task { await saveHostname(for: group) }
                            }

                        Text("Suffix is optional. .local and .localdomain are supported.")
                            .font(Typography.bodySmall)
                            .foregroundStyle(Theme.textTertiary(colorScheme))

                        HStack(spacing: Spacing.sm) {
                            Button("Cancel") {
                                editingMimicGroupID = nil
                            }
                            .buttonStyle(.plain)
                            .foregroundStyle(Theme.textSecondary(colorScheme))

                            Button {
                                Task { await saveHostname(for: group) }
                            } label: {
                                if isSavingHostname {
                                    ProgressView()
                                        .controlSize(.small)
                                } else {
                                    Text("Save hostname")
                                }
                            }
                            .buttonStyle(.plain)
                            .foregroundStyle(Theme.accentText(colorScheme))
                            .disabled(
                                isSavingHostname
                                || hostnameDraft.trimmingCharacters(
                                    in: .whitespacesAndNewlines
                                ).isEmpty
                            )
                        }
                        .font(Typography.bodySmall)
                    } else {
                        HStack(spacing: Spacing.xs) {
                            Text(mimicHostTitle(group))
                                .lineLimit(2)
                                .truncationMode(.middle)
                                .help(mimicHostTitle(group))
                                .font(Typography.h4)
                                .tracking(Typography.h4Tracking)
                                .foregroundStyle(Theme.textPrimary(colorScheme))

                            if isEditableMimic {
                                Button {
                                    beginEditingHostname(group)
                                } label: {
                                    Image(systemName: "pencil")
                                        .font(.system(size: 11))
                                }
                                .buttonStyle(.plain)
                                .foregroundStyle(Theme.accentText(colorScheme))
                                .help("Edit hostname for every service on this fake host")
                            }
                        }
                    }

                    Text(group.bindAddress)
                        .font(Typography.mono)
                        .tracking(Typography.monoTracking)
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                }

                Spacer()

                VStack(alignment: .trailing, spacing: Spacing.xs) {
                    Text(
                        "\(group.services.count) "
                        + (group.services.count == 1 ? "service" : "services")
                    )
                    Text("\(group.connectionCount) hits")
                }
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
            }

            if let representative = group.services.first {
                VStack(alignment: .leading, spacing: Spacing.xs) {
                    Text("HOST LIFECYCLE")
                        .font(Typography.caption)
                        .tracking(Typography.captionTracking)
                        .foregroundStyle(Theme.textTertiary(colorScheme))

                    if isDeepHost {
                        DecoyToggle(decoy: representative, appState: appState) { message in
                            actionError = message
                        }
                    } else {
                        HStack {
                            Text("Restart or remove this fake host in Scouts.")
                                .font(Typography.bodySmall)
                                .foregroundStyle(Theme.textSecondary(colorScheme))
                            Spacer()
                            Button("Open Scouts") {
                                selectedDecoy = nil
                                appState.selectedDashboardSection = .scouts
                            }
                            .buttonStyle(.plain)
                            .font(Typography.bodySmall)
                            .foregroundStyle(Theme.accentText(colorScheme))
                            .help(
                                "Open Scouts to manage every service on "
                                + representative.bindAddress
                            )
                        }
                    }
                }
            }

            LazyVGrid(columns: columns, spacing: Spacing.md) {
                ForEach(group.services) { decoy in
                    decoyCard(decoy)
                        .onTapGesture {
                            selectedDecoy = decoy
                        }
                }
            }
        }
        .padding(Spacing.md)
        .background(Theme.background(colorScheme))
        .overlay(
            RoundedRectangle(cornerRadius: Spacing.radiusLg)
                .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
        )
        .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusLg))
    }

    private func decoyCard(_ decoy: DecoySummary) -> some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            // Header
            HStack {
                Image(systemName: decoyIcon(decoy.decoyType))
                    .font(.system(size: 20))
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                Text(decoy.serviceLabel)
                    .font(Typography.h4)
                    .tracking(Typography.h4Tracking)
                    .foregroundStyle(Theme.textPrimary(colorScheme))
                Spacer()
                StatusBadge(
                    label: decoy.status,
                    style: decoyStatusStyle(decoy.status)
                )
            }

            // Keep long endpoints readable at the minimum card width.
            VStack(alignment: .leading, spacing: Spacing.xs) {
                Text(decoy.endpointLabel)
                    .font(Typography.mono)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .textSelection(.enabled)
                Text(decoy.deploymentScopeLabel)
                    .font(Typography.caption)
                    .foregroundStyle(Theme.textTertiary(colorScheme))
                if let verdict = DecoyVerificationPresentation.label(
                    appState.selfTestDetail?.verification(forDecoyIDs: [decoy.id]),
                    now: .now
                ) {
                    Label(
                        verdict.text,
                        systemImage: verdict.isWarning ? "exclamationmark.triangle" : "checkmark.shield"
                    )
                    .font(Typography.caption)
                    .foregroundStyle(
                        verdict.isWarning
                            ? Theme.statusWarning(colorScheme)
                            : Theme.textTertiary(colorScheme)
                    )
                    .help("When the detection self-test last proved this decoy raises alerts")
                }
            }

            // Shared-IP mimics have one lifecycle control on their host card.
            if !decoy.isVirtualHostService {
                DecoyToggle(decoy: decoy, appState: appState) { message in
                    actionError = message
                }
            }

            Divider()

            // Metrics
            HStack(spacing: Spacing.lg) {
                VStack(alignment: .leading) {
                    Text("\(decoy.connectionCount)")
                        .font(Typography.h4)
                        .tracking(Typography.h4Tracking)
                        .foregroundStyle(Theme.textPrimary(colorScheme))
                    Text("CONNECTIONS")
                        .font(Typography.caption)
                        .tracking(Typography.captionTracking)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                }
                VStack(alignment: .leading) {
                    Text("\(decoy.credentialTripCount)")
                        .font(Typography.h4)
                        .tracking(Typography.h4Tracking)
                        .foregroundStyle(decoy.credentialTripCount > 0
                            ? Theme.statusError(colorScheme)
                            : Theme.textPrimary(colorScheme))
                    Text("CREDENTIAL TRIPS")
                        .font(Typography.caption)
                        .tracking(Typography.captionTracking)
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                }
            }

            Button("View Details") {
                selectedDecoy = decoy
            }
            .buttonStyle(.link)
            .accessibilityLabel("View details for \(decoy.serviceLabel) at \(decoy.endpointLabel)")

            // Restart button for degraded
            if decoy.status == "degraded" && !decoy.isVirtualHostService {
                Button {
                    Task {
                        do {
                            guard let client = appState.sensorClient else {
                                throw SensorClientError.connectionFailed("Sensor is not connected")
                            }
                            try await client.request(.restartDecoy(id: decoy.id))
                            await appState.refreshDecoys()
                            actionError = nil
                        } catch {
                            actionError = "Could not restart \(decoy.name): \(error.localizedDescription)"
                        }
                    }
                } label: {
                    Text("Restart")
                        .font(Typography.bodySmall)
                        .foregroundStyle(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, Spacing.sm)
                        .background(Theme.accentDefault(colorScheme))
                        .cornerRadius(Spacing.radiusMd)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(Spacing.md)
        .background(Theme.backgroundSecondary(colorScheme))
        .overlay(
            RoundedRectangle(cornerRadius: Spacing.radiusLg)
                .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
        )
        .cornerRadius(Spacing.radiusLg)
    }

    private func decoyIcon(_ type: String) -> String {
        switch type {
        case "dev_server": return "chevron.left.forwardslash.chevron.right"
        case "home_assistant": return "house"
        case "file_share": return "folder"
        case "deep": return "desktopcomputer"
        default: return "ant"
        }
    }

    private func decoyStatusStyle(_ status: String) -> StatusBadge.Style {
        switch status {
        case "active": return .active
        case "degraded": return .degraded
        case "stopped": return .stopped
        default: return .offline
        }
    }

    private func mimicHostTitle(_ group: DecoyHostGroup) -> String {
        if let hostname = group.hostname, !hostname.isEmpty {
            return hostname
        }
        return group.services.first?.name ?? "Unnamed fake host"
    }

    private func beginEditingHostname(_ group: DecoyHostGroup) {
        hostnameDraft = group.hostname ?? ""
        editingMimicGroupID = group.id
        actionError = nil
    }

    private func saveHostname(for group: DecoyHostGroup) async {
        guard let client = appState.sensorClient,
              let representative = group.services.first else {
            actionError = "Sensor is not connected."
            return
        }

        let hostname = hostnameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !hostname.isEmpty else { return }

        isSavingHostname = true
        defer { isSavingHostname = false }

        do {
            let _: DecoyHostnameUpdateResponse = try await client.request(
                .updateDecoyHostname(id: representative.id, hostname: hostname)
            )
            editingMimicGroupID = nil
            actionError = nil
            await appState.refreshDecoys()
        } catch {
            actionError = "Could not update hostname: \(error.localizedDescription)"
        }
    }

    private var emptyState: some View {
        VStack(spacing: Spacing.md) {
            Spacer()
            Image(systemName: "ant")
                .font(.system(size: 48))
                .foregroundStyle(Theme.textTertiary(colorScheme))
            Text("No decoys deployed")
                .font(Typography.h3)
                .tracking(Typography.h3Tracking)
                .foregroundStyle(Theme.textSecondary(colorScheme))
            Text("Decoys will be deployed by the sensor based on your resource profile.")
                .font(Typography.body)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .multilineTextAlignment(.center)
                .frame(maxWidth: 300)
            Spacer()
        }
    }
}

// MARK: - DecoyToggle

private struct DecoyToggle: View {
    @Environment(\.colorScheme) private var colorScheme
    let decoy: DecoySummary
    let appState: AppState
    var scopeLabel: String?
    let onError: (String?) -> Void

    @State private var isToggling = false

    var isEnabled: Bool {
        decoy.status == "active" || decoy.status == "degraded"
    }

    var body: some View {
        HStack {
            Text(scopeLabel ?? (isEnabled ? "Enabled" : "Disabled"))
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
            Spacer()
            Toggle(decoy.enableControlLabel, isOn: Binding(
                get: { isEnabled },
                set: { newValue in
                    guard !isToggling else { return }
                    isToggling = true
                    Task {
                        do {
                            guard let client = appState.sensorClient else {
                                throw SensorClientError.connectionFailed("Sensor is not connected")
                            }
                            if newValue {
                                try await client.request(.enableDecoy(id: decoy.id))
                            } else {
                                try await client.request(.disableDecoy(id: decoy.id))
                            }
                            await appState.refreshDecoys()
                            onError(nil)
                        } catch {
                            let action = newValue ? "enable" : "disable"
                            onError(
                                "Could not \(action) \(decoy.name): \(error.localizedDescription)"
                            )
                        }
                        isToggling = false
                    }
                }
            ))
            .toggleStyle(.switch)
            .controlSize(.small)
            .labelsHidden()
            .disabled(isToggling)
        }
    }
}

// MARK: - DecoyDetailSheet

struct DecoyDetailSheet: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dismiss) private var dismiss
    let decoy: DecoySummary
    let appState: AppState

    @State private var detail: DecoyDetail?
    @State private var credentials: [DecoyCredentialEntry] = []
    @State private var connections: [DecoyConnectionEntry] = []
    @State private var connectionTotal: Int = 0
    @State private var isLoading = true
    @State private var isEditingConfig = false
    @State private var editedConfig: [String: String] = [:]
    @State private var isSaving = false
    @State private var configError: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            headerSection
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: Spacing.lg) {
                    infoSection
                    configSection
                    credentialSection
                    connectionSection
                }
                .padding(Spacing.lg)
            }
        }
        .frame(minWidth: 420, idealWidth: 480, minHeight: 500, idealHeight: 600)
        .background(Theme.background(colorScheme))
        .task {
            do {
                let d: DecoyDetail = try await appState.requireSensorClient().request(.decoy(id: decoy.id))
                detail = d
                let creds: [DecoyCredentialEntry] = try await appState.requireSensorClient().request(.decoyCredentials(id: decoy.id))
                credentials = creds
                let c: PaginatedDecoyConnections = try await appState.requireSensorClient().request(.decoyConnections(id: decoy.id))
                connections = c.items
                connectionTotal = c.total
            } catch {
                // Keep showing what we have
            }
            isLoading = false
        }
    }

    // MARK: - Header

    private var headerSection: some View {
        HStack(alignment: .top) {
            HStack(spacing: Spacing.s12) {
                Image(systemName: decoyIcon(decoy.decoyType))
                    .font(.system(size: 32))
                    .foregroundStyle(Theme.textSecondary(colorScheme))

                VStack(alignment: .leading, spacing: Spacing.xs) {
                    Text(decoy.name)
                        .font(Typography.h3)
                        .tracking(Typography.h3Tracking)
                        .foregroundStyle(Theme.textPrimary(colorScheme))

                    StatusBadge(
                        label: decoy.status,
                        style: decoyStatusStyle(decoy.status)
                    )
                }
            }

            Spacer()

            HStack(spacing: Spacing.sm) {
                if isEditingConfig {
                    Button("Cancel") {
                        isEditingConfig = false
                        configError = nil
                    }
                    Button("Save") {
                        saveConfig()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(Theme.accentDefault(colorScheme))
                    .disabled(isSaving)
                } else {
                    if detail != nil && !decoy.isVirtualHostService {
                        Button("Edit Config") {
                            startEditing()
                        }
                    }
                    Button("Done") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
            }
        }
        .padding(Spacing.lg)
    }

    // MARK: - Info

    private var infoSection: some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            Text("DECOY INFO")
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))

            VStack(spacing: Spacing.sm) {
                infoRow(label: "Type", value: decoy.decoyType.replacingOccurrences(of: "_", with: " ").capitalized)
                infoRow(label: "Scope", value: decoy.deploymentScopeLabel)
                infoRow(label: "Address", value: decoy.endpointLabel)
                infoRow(label: "Connections", value: "\(decoy.connectionCount)")
                infoRow(label: "Cred Trips", value: "\(decoy.credentialTripCount)")
                if let d = detail {
                    infoRow(label: "Failures", value: "\(d.failureCount)")
                    infoRow(
                        label: "Created",
                        value: TimestampPresentation.local(d.createdAt)
                    )
                    infoRow(
                        label: "Updated",
                        value: TimestampPresentation.local(d.updatedAt)
                    )
                }
            }
            .padding(Spacing.md)
            .background(Theme.backgroundSecondary(colorScheme))
            .overlay(
                RoundedRectangle(cornerRadius: Spacing.radiusMd)
                    .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
        }
    }

    // MARK: - Config

    private var configSection: some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            Text("CONFIGURATION")
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))

            if let d = detail {
                configContent(d.config)
            } else if isLoading {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(Spacing.md)
            } else {
                Text("No configuration data")
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .padding(Spacing.md)
            }
        }
    }

    @ViewBuilder
    private func configContent(_ config: AnyCodableValue) -> some View {
        if isEditingConfig {
            VStack(spacing: Spacing.sm) {
                ForEach(editedConfig.keys.sorted(), id: \.self) { key in
                    editableConfigRow(key: key)
                }
                if let configError {
                    Text(configError)
                        .font(Typography.bodySmall)
                        .foregroundStyle(Theme.statusError(colorScheme))
                }
            }
            .padding(Spacing.md)
            .background(Theme.backgroundSecondary(colorScheme))
            .overlay(
                RoundedRectangle(cornerRadius: Spacing.radiusMd)
                    .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
        } else if case .object(let dict) = config, !dict.isEmpty {
            VStack(spacing: Spacing.sm) {
                ForEach(dict.keys.sorted(), id: \.self) { key in
                    infoRow(label: key, value: configValueString(dict[key]!))
                }
            }
            .padding(Spacing.md)
            .background(Theme.backgroundSecondary(colorScheme))
            .overlay(
                RoundedRectangle(cornerRadius: Spacing.radiusMd)
                    .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
        } else {
            Text("No configuration set")
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .padding(Spacing.md)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.backgroundSecondary(colorScheme))
                .overlay(
                    RoundedRectangle(cornerRadius: Spacing.radiusMd)
                        .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
        }
    }

    private func editableConfigRow(key: String) -> some View {
        HStack {
            Text(key)
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .frame(width: 100, alignment: .leading)
            TextField(key, text: Binding(
                get: { editedConfig[key] ?? "" },
                set: { editedConfig[key] = $0 }
            ))
            .textFieldStyle(.roundedBorder)
            .font(Typography.mono)
        }
        .padding(.vertical, Spacing.xs)
    }

    private func startEditing() {
        guard let d = detail, case .object(let dict) = d.config else { return }
        var mapped: [String: String] = [:]
        for (key, value) in dict {
            mapped[key] = configValueString(value)
        }
        editedConfig = mapped
        configError = nil
        isEditingConfig = true
    }

    private func saveConfig() {
        isSaving = true
        configError = nil
        Task {
            do {
                var converted: [String: AnyCodableValue] = [:]
                for (key, value) in editedConfig {
                    converted[key] = parseConfigValue(value)
                }
                let updated: DecoyDetail = try await appState.requireSensorClient().request(
                    .updateDecoyConfig(id: decoy.id, config: converted)
                )
                detail = updated
                isEditingConfig = false
            } catch {
                configError = "Save failed: \(error.localizedDescription)"
            }
            isSaving = false
        }
    }

    private func parseConfigValue(_ value: String) -> AnyCodableValue {
        // Bool
        let lowered = value.lowercased()
        if lowered == "true" { return .bool(true) }
        if lowered == "false" { return .bool(false) }
        // Int
        if let intVal = Int(value) { return .int(intVal) }
        // Double
        if let doubleVal = Double(value), value.contains(".") { return .double(doubleVal) }
        // String
        return .string(value)
    }

    private func configValueString(_ value: AnyCodableValue) -> String {
        switch value {
        case .string(let s): return TimestampPresentation.localIfRecognized(s)
        case .int(let i): return "\(i)"
        case .double(let d): return "\(d)"
        case .bool(let b): return b ? "true" : "false"
        case .null: return "null"
        default: return "..."
        }
    }

    // MARK: - Credentials

    private var credentialSection: some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            Text("PLANTED CREDENTIALS")
                .font(Typography.caption)
                .tracking(Typography.captionTracking)
                .foregroundStyle(Theme.textTertiary(colorScheme))

            if credentials.isEmpty {
                Text("No credentials planted")
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(Spacing.md)
                    .background(Theme.backgroundSecondary(colorScheme))
                    .overlay(
                        RoundedRectangle(cornerRadius: Spacing.radiusMd)
                            .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
            } else {
                VStack(spacing: 0) {
                    ForEach(credentials) { cred in
                        HStack {
                            VStack(alignment: .leading, spacing: Spacing.xs) {
                                Text(cred.plantedLocation)
                                    .font(Typography.mono)
                                    .tracking(Typography.monoTracking)
                                    .foregroundStyle(Theme.textPrimary(colorScheme))
                                Text(cred.credentialType.replacingOccurrences(of: "_", with: " "))
                                    .font(Typography.bodySmall)
                                    .foregroundStyle(Theme.textSecondary(colorScheme))
                            }
                            Spacer()
                            if cred.tripped {
                                Text("TRIPPED")
                                    .font(Typography.caption)
                                    .tracking(Typography.captionTracking)
                                    .foregroundStyle(Theme.statusError(colorScheme))
                            }
                        }
                        .padding(.vertical, Spacing.sm)
                        .padding(.horizontal, Spacing.md)
                        if cred.id != credentials.last?.id {
                            Divider()
                        }
                    }
                }
                .background(Theme.backgroundSecondary(colorScheme))
                .overlay(
                    RoundedRectangle(cornerRadius: Spacing.radiusMd)
                        .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
            }
        }
    }

    // MARK: - Connections

    private var connectionSection: some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            HStack {
                Text("CONNECTION LOG")
                    .font(Typography.caption)
                    .tracking(Typography.captionTracking)
                    .foregroundStyle(Theme.textTertiary(colorScheme))
                Spacer()
                Text("\(connectionTotal) total")
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
            }

            if isLoading {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(Spacing.md)
            } else if connections.isEmpty {
                Text("No connections recorded")
                    .font(Typography.bodySmall)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(Spacing.md)
                    .background(Theme.backgroundSecondary(colorScheme))
                    .overlay(
                        RoundedRectangle(cornerRadius: Spacing.radiusMd)
                            .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
                    )
                    .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
            } else {
                VStack(spacing: 0) {
                    ForEach(connections) { conn in
                        connectionRow(conn)
                        if conn.id != connections.last?.id {
                            Divider()
                        }
                    }
                }
                .background(Theme.backgroundSecondary(colorScheme))
                .overlay(
                    RoundedRectangle(cornerRadius: Spacing.radiusMd)
                        .stroke(Theme.borderSubtle(colorScheme), lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
            }
        }
    }

    private func connectionRow(_ conn: DecoyConnectionEntry) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: Spacing.xs) {
                Text(conn.sourceIp)
                    .font(Typography.mono)
                    .tracking(Typography.monoTracking)
                    .foregroundStyle(Theme.textPrimary(colorScheme))
                if let path = conn.requestPath {
                    Text(path)
                        .font(Typography.bodySmall)
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                }
            }

            Spacer()

            VStack(alignment: .trailing, spacing: Spacing.xs) {
                Text(TimestampPresentation.local(conn.timestamp))
                    .font(Typography.mono)
                    .tracking(Typography.monoTracking)
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                    .lineLimit(1)
                if conn.credentialUsed != nil {
                    Text("CREDENTIAL")
                        .font(Typography.caption)
                        .tracking(Typography.captionTracking)
                        .foregroundStyle(Theme.statusError(colorScheme))
                }
            }
        }
        .padding(.vertical, Spacing.sm)
        .padding(.horizontal, Spacing.md)
    }

    // MARK: - Helpers

    private func infoRow(label: String, value: String) -> some View {
        HStack {
            Text(label)
                .font(Typography.bodySmall)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .frame(width: 100, alignment: .leading)
            Text(value)
                .font(Typography.mono)
                .tracking(Typography.monoTracking)
                .foregroundStyle(Theme.textPrimary(colorScheme))
                .lineLimit(1)
                .textSelection(.enabled)
            Spacer()
        }
        .padding(.vertical, Spacing.xs)
    }

    private func decoyIcon(_ type: String) -> String {
        switch type {
        case "dev_server": return "chevron.left.forwardslash.chevron.right"
        case "home_assistant": return "house"
        case "file_share": return "folder"
        case "deep": return "desktopcomputer"
        default: return "ant"
        }
    }

    private func decoyStatusStyle(_ status: String) -> StatusBadge.Style {
        switch status {
        case "active": return .active
        case "degraded": return .degraded
        case "stopped": return .stopped
        default: return .offline
        }
    }
}
