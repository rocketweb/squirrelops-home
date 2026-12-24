import SwiftUI

public enum AppearanceMode {
    public static func resolvedColorScheme(for mode: String) -> ColorScheme? {
        switch mode {
        case "light": return .light
        case "dark": return .dark
        default: return nil
        }
    }
}

/// Keep drafts and sensor configuration alive across category changes.
struct SettingsView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(AppLockController.self) private var lockController: AppLockController?
    @AppStorage("appearanceMode") private var appearanceMode: String = "system"
    let appState: AppState

    @State private var selectedProfile: String = "standard"
    @State private var profileDetails: ResourceProfileResponse?
    @State private var isUpdatingProfile = false
    @State private var profileSaveMessage: String?
    @AppStorage(MacNotificationPreferences.enabledKey)
    private var pushEnabled = true
    @State private var menuBarEnabled = true
    @State private var slackEnabled = false
    @State private var isLoading = true
    private let writes: SettingsWrites
    private var saveError: String? {
        get { writes.error }
        nonmutating set { writes.error = newValue }
    }
    @State private var slackWebhookURL: String = ""
    @AppStorage(MacNotificationPreferences.minimumSeverityKey)
    private var pushMinSeverity: String = "low"
    @State private var menuBarMinSeverity: String = "low"
    @State private var slackMinSeverity: String = "low"
    @State private var llmProvider: String = "none"
    @State private var llmEndpoint: String = ""
    @State private var llmModel: String = ""
    @State private var llmApiKey: String = ""
    private var llmSaveCoordinator: LLMConfigSaveCoordinator { writes.ai }
    @State private var aiConnection = AIConnectionState()
    @State private var aiProbeTask: Task<Void, Never>?
    @State private var llmSaveError: String?
    @State private var autoApproveThreshold: String = "0.75"
    @State private var slackIncludeDeviceInfo = false
    // Response contract: the operator's own automation endpoint and HA events.
    @State private var webhookEnabled = false
    @State private var webhookURL: String = ""
    @State private var webhookSigningSecret: String = ""
    @State private var webhookMinSeverity: String = "high"
    @State private var webhookIncludeDeviceInfo = true
    @State private var haEventsEnabled = false
    @State private var haEventsMinSeverity: String = "high"
    @State private var credentialFilename: String = "passwords.txt"
    @State private var namePoisoningEnabled = false

    // Home Assistant
    @State private var haEnabled = false
    @State private var haURL: String = ""
    @State private var haToken: String = ""
    @State private var haTestStatus: HATestStatus = .idle

    enum HATestStatus: Equatable {
        case idle, testing, success(deviceCount: Int), failed
    }

    @State private var page: SettingsPage
    @State private var edits: [Draft: Task<Void, Never>] = [:]
    @State private var configTag: String?
    @State private var configLoaded = false
    @State private var configEpoch = UUID()

    init(appState: AppState, initialPage: SettingsPage? = nil) {
        self.appState = appState
        self.writes = appState.settingsWrites
        _page = State(initialValue: initialPage ?? appState.settingsPage)
    }

    var body: some View {
        VStack(spacing: 0) {
            PageHeader(title: "Settings") {
                if isLoading {
                    ProgressView().controlSize(.small).accessibilityLabel("Loading settings")
                }
            }
            SettingsNavigation(selection: $page)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, Spacing.lg)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: Spacing.md) {
                    if let saveError {
                        settingsNotice(saveError, icon: "exclamationmark.triangle.fill",
                                       color: Theme.statusError(colorScheme))
                    }
                    settingsContent
                        .disabled(isUpdatingProfile || (isLoading && page != .alerts && page != .general))
                }
                .frame(maxWidth: 720)
                .padding(Spacing.lg)
                .frame(maxWidth: .infinity)
            }
            .id(page)
            .background(Theme.backgroundSecondary(colorScheme))
        }
        .background(Theme.background(colorScheme))
        .task(id: appState.connectionState.isUsable) {
            guard appState.connectionState.isUsable else {
                isLoading = false
                return
            }
            isLoading = true
            await writes.waitForIdle()
            guard !Task.isCancelled, writes === appState.settingsWrites else { return }
            await loadConfig()
        }
        .onChange(of: page) { _, next in
            if appState.selectedDashboardSection == .settings { appState.settingsPage = next }
        }
        .onChange(of: appState.pendingSettingsAnchor, initial: true) { _, anchor in
            if anchor == .routerGuard {
                _ = appState.takePendingSettingsAnchor()
                page = .protection
            }
        }
        .onDisappear {
            invalidateAIConnection()
            // A navigation change must not cancel a paste awaiting debounce.
            flushDrafts()
        }
        .onChange(of: appState.connectionState) { _, next in
            invalidateAIConnection()
            if !next.isUsable { configLoaded = false }
        }
    }

    @ViewBuilder
    private var settingsContent: some View {
        switch page {
        case .general:
            SettingsPanel("Appearance", symbol: "circle.lefthalf.filled") {
                AppearanceOptions(mode: $appearanceMode)
            }
            if let lockController {
                AppLockSettingsSection(lock: lockController)
            }
            updatesSection
        case .alerts:
            alertMethodsSection
        case .protection:
            RouterGuardSettingsSection(appState: appState)
            Group {
                fingerprintSection
                tripwireSection
                credentialSection
            }
            .disabled(!appState.connectionState.isUsable)
        case .integrations:
            Group {
                homeAssistantSection
                if selectedProfile == "standard" || selectedProfile == "full" {
                    llmConfigSection
                } else {
                    Text("Select Standard or Full under Sensor to configure AI classification.")
                        .foregroundStyle(Theme.textSecondary(colorScheme))
                }
            }
            .disabled(!appState.connectionState.isUsable)
        case .sensor:
            profileSection.disabled(!appState.connectionState.isUsable)
            if let client = appState.sensorClient as? SensorClient, let route = client.route {
                MacRemoteAccess(client: client, route: route, online: appState.connectionState.isUsable)
                    .id(appState.clientGeneration)
                    .disabled(!appState.connectionState.isUsable)
            }
            sensorSection
        }
    }

    // Only user edits start a save. Loading the redacted configuration or displaying
    // a tab must never re-submit a secret. Each destination has its own debounce.
    private enum Draft { case slack, webhook, signingSecret, filename, homeAssistant, homeAssistantToken }

    // Loading configuration changes the backing state directly. Only an edit
    // from a control can run a save or request notification permissions.
    private func onEdit<Value: Equatable>(
        _ value: Binding<Value>, perform action: @escaping (Value, Value) -> Void
    ) -> Binding<Value> {
        Binding(get: { value.wrappedValue }, set: { newValue in
            let oldValue = value.wrappedValue
            guard oldValue != newValue else { return }
            value.wrappedValue = newValue
            action(oldValue, newValue)
        })
    }

    private func editing(_ value: Binding<String>, _ draft: Draft) -> Binding<String> {
        onEdit(value) { _, _ in
            edits[draft]?.cancel()
            let connection = writes.connection
            edits[draft] = Task { @MainActor in
                do { try await Task.sleep(for: .seconds(1)) } catch { return }
                edits[draft] = nil
                guard connection == writes.connection else {
                    saveError = "The connection changed. Your edit wasn’t sent."
                    return
                }
                saveDraft(draft)
            }
        }
    }

    private func flushDrafts() {
        let pending = edits
        edits.removeAll()
        for (draft, task) in pending {
            task.cancel()
            saveDraft(draft)
        }
    }

    private func saveDraft(_ draft: Draft) {
        guard !isLoading, configLoaded, appState.connectionState.isUsable else {
            saveError = "The connection changed before your edit was sent. Check the settings and try again."
            return
        }
        switch draft {
        case .slack:
            guard slackEnabled else { return }
            saveAlertMethod("slack", config: ["webhook_url": .string(slackWebhookURL)])
        case .webhook:
            guard webhookEnabled else { return }
            saveAlertMethod("webhook", config: ["webhook_url": .string(webhookURL)])
        case .signingSecret:
            guard webhookEnabled else { return }
            saveAlertMethod("webhook", config: ["signing_secret": .string(webhookSigningSecret)])
        case .homeAssistant:
            guard haEnabled else { return }
            saveConfig(["home_assistant": .object(["url": .string(haURL)])])
        case .homeAssistantToken:
            guard haEnabled else { return }
            saveConfig(["home_assistant": .object(["token": .string(haToken)])])
        case .filename:
            guard !credentialFilename.isEmpty else { return }
            saveConfig(["credential_filename": .string(credentialFilename)])
        }
    }

    // MARK: - Resource profile

    private var selectedProfileInput: Binding<String> {
        onEdit($selectedProfile) { _, newValue in
            guard !isLoading, !isUpdatingProfile else { return }
            flushDrafts()
            isUpdatingProfile = true
            let connection = writes.connection
            let epoch = configEpoch
            writes.submit {
                guard epoch == configEpoch, connection == writes.connection,
                      writes === appState.settingsWrites, appState.connectionState.isUsable else {
                    isUpdatingProfile = false
                    saveError = "The settings changed. Check the profile before trying again."
                    return
                }
                await updateProfile(newValue)
            }
        }
    }

    private var profileSection: some View {
        SettingsPanel("Resource profile", symbol: "slider.horizontal.3") {
            Picker("Profile", selection: selectedProfileInput) {
                Text("Lite").tag("lite")
                Text("Standard").tag("standard")
                Text("Full").tag("full")
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .disabled(isLoading || isUpdatingProfile)

            profileDescription

            if let profileSaveMessage {
                Label(profileSaveMessage, systemImage: "checkmark.circle.fill")
                    .font(.system(size: 13))
                    .foregroundStyle(Theme.statusSuccess(colorScheme))
            }
        }
    }

    @ViewBuilder
    private var profileDescription: some View {
        if isUpdatingProfile {
            HStack(spacing: Spacing.sm) {
                ProgressView()
                    .controlSize(.small)
                Text("Applying \(selectedProfile.capitalized) profile...")
            }
            .font(.system(size: 13))
            .foregroundStyle(Theme.textSecondary(colorScheme))
        } else if let profileDetails, profileDetails.profile == selectedProfile {
            Text(profileDetails.userSummary)
                .font(.system(size: 13))
                .foregroundStyle(Theme.textSecondary(colorScheme))
        } else {
            Text(isLoading ? "Loading profile limits…" : "Profile limits unavailable.")
                .font(.system(size: 13))
                .foregroundStyle(Theme.textTertiary(colorScheme))
        }
    }

    // MARK: - Alert delivery

    private var haEventsEnabledInput: Binding<Bool> {
        onEdit($haEventsEnabled) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("home_assistant", config: ["enabled": .bool(newValue)])
        }
    }

    private var webhookIncludeDeviceInfoInput: Binding<Bool> {
        onEdit($webhookIncludeDeviceInfo) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("webhook", config: ["include_device_info": .bool(newValue)])
        }
    }

    private var webhookEnabledInput: Binding<Bool> {
        onEdit($webhookEnabled) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("webhook", config: ["enabled": .bool(newValue)])
        }
    }

    private var slackIncludeDeviceInfoInput: Binding<Bool> {
        onEdit($slackIncludeDeviceInfo) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("slack", config: ["include_device_info": .bool(newValue)])
        }
    }

    private var slackEnabledInput: Binding<Bool> {
        onEdit($slackEnabled) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("slack", config: ["enabled": .bool(newValue)])
        }
    }

    private var menuBarEnabledInput: Binding<Bool> {
        onEdit($menuBarEnabled) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("menu_bar", config: ["enabled": .bool(newValue)])
        }
    }

    private var pushEnabledInput: Binding<Bool> {
        onEdit($pushEnabled) { _, newValue in
            Task {
                await MacNotificationService.shared.updatePreferences(
                    enabled: newValue,
                    minimumSeverity: pushMinSeverity
                )
            }
        }
    }

    @ViewBuilder
    private var alertMethodsSection: some View {
        SettingsPanel("On this Mac", symbol: "bell") {
            Toggle("macOS Notifications", isOn: pushEnabledInput)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(Theme.textPrimary(colorScheme))

            if pushEnabled {
                severityPicker(
                    label: "macOS Severity",
                    selection: $pushMinSeverity,
                    method: "push",
                    enabled: pushEnabled
                )
                Text("Manage banners and sounds in System Settings → Notifications.")
                    .font(.system(size: 13))
                    .foregroundStyle(Theme.textTertiary(colorScheme))
            }

            Theme.borderDefault(colorScheme).frame(height: 1).accessibilityHidden(true)
            Toggle("Menu Bar Alerts", isOn: menuBarEnabledInput)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(Theme.textPrimary(colorScheme))
                .disabled(isLoading || !configLoaded || !appState.connectionState.isUsable)

            if menuBarEnabled {
                severityPicker(label: "Menu Bar Severity", selection: $menuBarMinSeverity, method: "menu_bar", enabled: menuBarEnabled)
            }
        }

        if appState.connectionState.isUsable, let client = appState.sensorClient {
            PhoneSettingsSection(appState: appState, client: client, generation: appState.clientGeneration)
                .id(appState.clientGeneration)
        }

        SettingsPanel("External delivery", symbol: "paperplane") {
            Toggle("Slack Webhook", isOn: slackEnabledInput)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(Theme.textPrimary(colorScheme))
                .disabled(isLoading)

            if slackEnabled {
                SecureField("Webhook URL", text: editing($slackWebhookURL, .slack))
                    .textFieldStyle(.roundedBorder)
                    .font(Typography.mono)

                severityPicker(
                    label: "Slack Severity",
                    selection: $slackMinSeverity,
                    method: "slack",
                    enabled: slackEnabled
                )

                VStack(alignment: .leading, spacing: Spacing.xs) {
                    Toggle("Include Device Identifiers", isOn: slackIncludeDeviceInfoInput)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(Theme.textPrimary(colorScheme))
                        .disabled(isLoading)

                    if slackIncludeDeviceInfo {
                        Text("MAC addresses and device IDs will be sent to your Slack webhook. This data will leave your local network.")
                            .font(.system(size: 13))
                            .foregroundStyle(Theme.statusWarning(colorScheme))
                    }
                }
            }

            Theme.borderDefault(colorScheme).frame(height: 1).accessibilityHidden(true)
            Toggle("Automation Webhook", isOn: webhookEnabledInput)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(Theme.textPrimary(colorScheme))
                .disabled(isLoading)

            if webhookEnabled {
                Text("Send one JSON event per alert to your endpoint. Set a signing secret to verify events. The sensor never blocks devices. See docs/ALERT_WEBHOOK.md for the event format.")
                    .font(.system(size: 13))
                    .foregroundStyle(Theme.textTertiary(colorScheme))
                SecureField("Endpoint URL", text: editing($webhookURL, .webhook))
                    .textFieldStyle(.roundedBorder)
                    .font(Typography.mono)
                SecureField("Signing Secret (optional)", text: editing($webhookSigningSecret, .signingSecret))
                    .textFieldStyle(.roundedBorder)
                    .font(Typography.mono)
                severityPicker(
                    label: "Webhook Severity",
                    selection: $webhookMinSeverity,
                    method: "webhook",
                    enabled: webhookEnabled
                )
                Toggle("Include Device Identifiers", isOn: webhookIncludeDeviceInfoInput)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(Theme.textPrimary(colorScheme))
                    .disabled(isLoading)
                Text("Controllers use the MAC address to block devices. Turn this off for endpoints outside your network.")
                    .font(.system(size: 13))
                    .foregroundStyle(Theme.textTertiary(colorScheme))
            }

            Theme.borderDefault(colorScheme).frame(height: 1).accessibilityHidden(true)
            Toggle("Home Assistant Events", isOn: haEventsEnabledInput)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(Theme.textPrimary(colorScheme))
                .disabled(isLoading)

            if haEventsEnabled {
                Text(haEnabled
                     ? "Fires a squirrelops_alert event in Home Assistant with the same payload as the automation webhook, using your settings in Integrations."
                     : "Requires Home Assistant in Integrations to be enabled with a URL and token. Nothing is sent until it is.")
                    .font(.system(size: 13))
                    .foregroundStyle(haEnabled ? Theme.textTertiary(colorScheme) : Theme.statusWarning(colorScheme))
                severityPicker(
                    label: "Home Assistant Severity",
                    selection: $haEventsMinSeverity,
                    method: "home_assistant",
                    enabled: haEventsEnabled
                )
            }
        }
        .disabled(!appState.connectionState.isUsable || !configLoaded || isLoading)
    }

    private var llmApiKeyInput: Binding<String> {
        onEdit($llmApiKey) { _, _ in
            guard !isLoading else { return }
            scheduleLLMConfigSave()
        }
    }

    private var llmModelInput: Binding<String> {
        onEdit($llmModel) { _, _ in
            guard !isLoading else { return }
            scheduleLLMConfigSave(clearModels: false)
        }
    }

    private var llmEndpointInput: Binding<String> {
        onEdit($llmEndpoint) { oldValue, newValue in
            guard !isLoading else { return }
            if llmProvider == "custom" && oldValue != newValue {
                // A custom endpoint is the credential boundary.
                // Require a new key when its recipient changes.
                llmApiKey = ""
            }
            scheduleLLMConfigSave()
        }
    }

    private var llmProviderInput: Binding<String> {
        onEdit($llmProvider) { oldValue, newValue in
            guard !isLoading else { return }
            updateLLMProvider(from: oldValue, to: newValue)
        }
    }

    private var llmConfigSection: some View {
        SettingsPanel("AI classification and decoy naming", symbol: "sparkles") {
            Text(llmProviderDescription)
                .font(.system(size: 13))
                .foregroundStyle(Theme.textSecondary(colorScheme))

            HStack {
                Text("Provider")
                    .font(.system(size: 13))
                    .foregroundStyle(Theme.textSecondary(colorScheme))

                Spacer()
                Picker("Provider", selection: llmProviderInput) {
                    Text("None").tag("none")
                    Text("LM Studio").tag("lmstudio")
                    Text("Ollama").tag("ollama")
                    Text("OpenRouter").tag("openrouter")
                    Text("Fireworks.ai").tag("fireworks")
                    Text("Custom OpenAI-compatible").tag("custom")
                }
                .labelsHidden()
                .pickerStyle(.menu)
                .disabled(isLoading)
            }

            if llmProvider != "none" {
                VStack(alignment: .leading, spacing: Spacing.sm) {
                    Text("Endpoint")
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.textSecondary(colorScheme))

                    TextField(llmEndpointPlaceholder, text: llmEndpointInput)
                        .textFieldStyle(.roundedBorder)
                        .font(Typography.mono)
                        .disabled(isLoading || isFixedCloudLLMProvider)
                }

                VStack(alignment: .leading, spacing: Spacing.sm) {
                    Text("Model ID (choose below or enter manually)")
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.textSecondary(colorScheme))

                    TextField(llmModelPlaceholder, text: llmModelInput)
                        .textFieldStyle(.roundedBorder)
                        .font(Typography.mono)
                        .accessibilityLabel("AI model ID, manual entry")
                        .disabled(isLoading)
                }

                VStack(alignment: .leading, spacing: Spacing.sm) {
                    Text("API Key")
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.textSecondary(colorScheme))

                    SecureField("Provider API key", text: llmApiKeyInput)
                        .textFieldStyle(.roundedBorder)
                        .font(Typography.mono)
                        .disabled(isLoading)

                    Text(
                        llmAPIKeyHelp
                    )
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.textTertiary(colorScheme))
                }
                AIConnectionControls(
                    state: aiConnection,
                    model: llmModelInput,
                    disabled: isLoading || appState.sensorClient == nil || !appState.connectionState.isUsable,
                    run: runAIProbe
                )
            }
        }
    }

    private var autoApproveThresholdInput: Binding<String> {
        onEdit($autoApproveThreshold) { _, newValue in
            guard !isLoading else { return }
            saveConfig(["fingerprint": .object(["auto_approve_threshold": .double(Double(newValue) ?? 0.75)])])
        }
    }

    private var fingerprintSection: some View {
        SettingsPanel("Device matching", symbol: "desktopcomputer") {
            Text("How strictly devices must match their fingerprint to be auto-approved.")
                .font(.system(size: 13))
                .foregroundStyle(Theme.textSecondary(colorScheme))

            Picker("Threshold", selection: autoApproveThresholdInput) {
                Text("Relaxed (0.60)").tag("0.60")
                Text("Standard (0.75)").tag("0.75")
                Text("Strict (0.90)").tag("0.90")
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .disabled(isLoading)
        }
    }

    private var credentialSection: some View {
        SettingsPanel("Credential decoys", symbol: "doc.text") {
            Text("New HTTP File Share decoys use this filename after a sensor restart. Existing decoys and Studio Build Mac files stay the same.")
                .font(.system(size: 13))
                .foregroundStyle(Theme.textSecondary(colorScheme))

            TextField("passwords.txt", text: editing($credentialFilename, .filename))
                .accessibilityLabel("Credential filename")
                .textFieldStyle(.roundedBorder)
                .font(Typography.mono)
                .disabled(isLoading)
        }
    }

    private var namePoisoningEnabledInput: Binding<Bool> {
        onEdit($namePoisoningEnabled) { _, newValue in
            guard !isLoading else { return }
            saveConfig(["tripwires": .object(["name_poisoning": .bool(newValue)])])
        }
    }

    private var tripwireSection: some View {
        SettingsPanel("Tripwires", symbol: "waveform.path.ecg") {
            Text("Alert when a device answers name lookups for another device. This adds a small amount of network traffic and is off by default.")
                .font(.system(size: 13))
                .foregroundStyle(Theme.textSecondary(colorScheme))

            Toggle("Detect name poisoning", isOn: namePoisoningEnabledInput)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(Theme.textPrimary(colorScheme))
                .disabled(isLoading)
        }
    }

    private var haEnabledInput: Binding<Bool> {
        onEdit($haEnabled) { _, _ in
            guard !isLoading else { return }
            saveConfig(["home_assistant": .object(["enabled": .bool(haEnabled)])])
        }
    }

    private var homeAssistantSection: some View {
        SettingsPanel("Home Assistant", symbol: "house") {
            Text("Use names, manufacturers, models and areas from your local Home Assistant instance.")
                .font(.system(size: 13))
                .foregroundStyle(Theme.textSecondary(colorScheme))

            Toggle("Enable Home Assistant", isOn: haEnabledInput)
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(Theme.textPrimary(colorScheme))
                .disabled(isLoading)

            if haEnabled {
                VStack(alignment: .leading, spacing: Spacing.sm) {
                    Text("URL")
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.textSecondary(colorScheme))

                    TextField("http://homeassistant.local:8123", text: editing($haURL, .homeAssistant))
                        .textFieldStyle(.roundedBorder)
                        .font(Typography.mono)
                        .disabled(isLoading)
                }

                VStack(alignment: .leading, spacing: Spacing.sm) {
                    Text("Long-Lived Access Token")
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.textSecondary(colorScheme))

                    SecureField("Paste token here", text: editing($haToken, .homeAssistantToken))
                        .textFieldStyle(.roundedBorder)
                        .font(Typography.mono)
                        .disabled(isLoading)
                }

                Button {
                    testHAConnection()
                } label: {
                    HStack(spacing: Spacing.sm) {
                        switch haTestStatus {
                        case .idle:
                            Text("Test Connection")
                        case .testing:
                            ProgressView()
                                .controlSize(.small)
                            Text("Testing...")
                        case .success(let count):
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(Theme.statusSuccess(colorScheme))
                            Text("Connected (\(count) devices)")
                        case .failed:
                            Image(systemName: "xmark.circle.fill")
                                .foregroundStyle(Theme.statusError(colorScheme))
                            Text("Connection Failed")
                        }
                    }
                }
                .disabled(haURL.isEmpty || haToken.isEmpty || haTestStatus == .testing)
            }
        }
    }

    private static let appVersion: String = {
        Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown"
    }()
    private static let distributionVersion: String = {
        Bundle.main.infoDictionary?["SquirrelOpsDistributionVersion"] as? String
            ?? appVersion
    }()

    private var sensorSection: some View {
        SettingsPanel("Sensor details", symbol: "server.rack") {
            infoRow("Home Distribution", value: Self.distributionVersion)
            infoRow("App Version", value: Self.appVersion)
            if let sensor = appState.pairedSensor {
                infoRow("Name", value: sensor.name)
                infoRow("URL", value: sensor.baseURL.absoluteString)
            }
            if let info = appState.sensorInfo {
                // Sensor releases use independent sensor-v tags. The Home
                // distribution feed cannot say whether this component is old.
                infoRow("Sensor Version", value: info.version ?? "Unknown")
                infoRow("Uptime", value: formatUptime(info.uptimeSeconds))
            }
        }
    }

    private func formatUptime(_ seconds: Double) -> String {
        let total = Int(seconds)
        let days = total / 86400
        let hours = (total % 86400) / 3600
        let mins = (total % 3600) / 60
        if days > 0 {
            return "\(days)d \(hours)h \(mins)m"
        } else if hours > 0 {
            return "\(hours)h \(mins)m"
        } else {
            return "\(mins)m"
        }
    }

    private var updatesSection: some View {
        SettingsPanel("Software updates", symbol: "arrow.triangle.2.circlepath") {
            HStack {
                Text("SquirrelOps Home")
                if Self.distributionVersion != "unknown" {
                    Text(Self.distributionVersion).foregroundStyle(Theme.textSecondary(colorScheme))
                }
                Spacer()
                Button {
                    Task { await appState.updateChecker.check(force: true) }
                } label: {
                    HStack {
                        if appState.updateChecker.isChecking {
                            ProgressView()
                                .controlSize(.small)
                        }
                        Text("Check for Updates")
                    }
                }
                .disabled(appState.updateChecker.isChecking)
            }

            switch appState.updateChecker.result {
            case .available(let update):
                VStack(alignment: .leading, spacing: Spacing.sm) {
                    Text("Update available: v\(update.version) (you have v\(Self.distributionVersion))")
                        .font(.system(size: 13))
                        .foregroundStyle(Theme.statusWarning(colorScheme))

                    Link(destination: update.url) {
                        HStack(spacing: Spacing.xs) {
                            Image(systemName: "arrow.down.circle")
                            Text("Download from GitHub")
                        }
                        .font(.system(size: 13))
                    }
                }
            case .upToDate(let current):
                Text("You're up to date (v\(current)).")
                    .font(.system(size: 13))
                    .foregroundStyle(Theme.textSecondary(colorScheme))
            case .failed(let message):
                Text(message)
                    .font(.system(size: 13))
                    .foregroundStyle(Theme.textSecondary(colorScheme))
            case .skipped, .none:
                EmptyView()
            }
        }
    }

    private func infoRow(_ label: String, value: String) -> some View {
        HStack {
            Text(label)
                .font(.system(size: 13))
                .foregroundStyle(Theme.textSecondary(colorScheme))
            Spacer()
            Text(value)
                .font(Typography.mono)
                .tracking(Typography.monoTracking)
                .foregroundStyle(Theme.textSecondary(colorScheme))
                .lineLimit(2)
                .truncationMode(.middle)
                .textSelection(.enabled)
                .help(value)
        }
    }

    private func settingsNotice(_ message: String, icon: String, color: Color) -> some View {
        Label(message, systemImage: icon)
            .font(.system(size: 13))
            .foregroundStyle(color)
            .padding(Spacing.s12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.backgroundSecondary(colorScheme))
            .overlay(
                RoundedRectangle(cornerRadius: Spacing.radiusMd)
                    .stroke(color.opacity(0.35), lineWidth: 1)
            )
            .clipShape(RoundedRectangle(cornerRadius: Spacing.radiusMd))
    }

    private func severityPicker(label: String, selection: Binding<String>, method: String, enabled: Bool) -> some View {
        let severity = onEdit(selection) { _, newValue in
            if method != "push" {
                guard !isLoading else { return }
                saveAlertMethod(method, config: ["min_severity": .string(newValue)])
            } else {
                Task {
                    await MacNotificationService.shared.updatePreferences(
                        enabled: enabled,
                        minimumSeverity: newValue
                    )
                }
            }
        }
        return HStack {
            Text("Minimum severity")
                .font(.system(size: 13))
                .foregroundStyle(Theme.textSecondary(colorScheme))

            Spacer()
            Picker(label, selection: severity) {
                Text("All").tag("low")
                Text("Medium+").tag("medium")
                Text("High+").tag("high")
                Text("Critical").tag("critical")
            }
            .pickerStyle(.menu)
            .labelsHidden()
            .frame(width: 142, alignment: .trailing)
            .disabled(!enabled || (method != "push" && (isLoading || !configLoaded || !appState.connectionState.isUsable)))
        }
    }

    private func loadConfig() async {
        let epoch = UUID()
        configEpoch = epoch
        if !edits.isEmpty {
            for task in edits.values { task.cancel() }
            edits.removeAll()
            saveError = "Settings reloaded before your edit was sent. Check the settings and try again."
        }
        configLoaded = false
        configTag = nil
        guard let client = appState.sensorClient else {
            saveError = "Sensor is not connected."
            isLoading = false
            return
        }

        let generation = appState.clientGeneration
        func current() -> Bool {
            !Task.isCancelled && epoch == configEpoch && generation == appState.clientGeneration
                && appState.connectionState.isUsable && writes === appState.settingsWrites
        }
        // Refresh sensor info (version, uptime) each time settings is opened
        if let health: HealthResponse = try? await client.request(.health) {
            guard current() else { return }
            appState.sensorInfo = HealthResponse(
                version: appState.sensorInfo?.version,
                sensorId: health.sensorId,
                uptimeSeconds: health.uptimeSeconds
            )
        }
        guard current() else { return }
        try? await appState.refreshSystemStatus()
        guard current() else { return }

        if let profile: ResourceProfileResponse = try? await client.request(.profile) {
            guard current() else { return }
            profileDetails = profile
            selectedProfile = profile.profile
            appState.applyResourceProfile(profile)
        }

        do {
            guard current() else { return }
            let config: [String: AnyCodableValue]
            if let transport = client as? SensorClient {
                let snapshot = try await transport.settings(.config)
                guard current() else { return }
                configTag = snapshot.tag
                config = snapshot.values
            } else {
                config = try await client.request(.config)
                guard current() else { return }
            }
            configLoaded = true

            if profileDetails == nil, case .string(let profile) = config["profile"] {
                selectedProfile = profile
            }

            // Notification permission and severity are local to this Mac.
            if case .object(let methods) = config["alert_methods"] {
                if case .object(let menuBar) = methods["menu_bar"] {
                    if case .bool(let enabled) = menuBar["enabled"] {
                        menuBarEnabled = enabled
                    }
                    if case .string(let severity) = menuBar["min_severity"] {
                        menuBarMinSeverity = severity
                    }
                }
                if case .object(let slack) = methods["slack"] {
                    // Non-secret fields refresh the offline-delivery cache; the
                    // redacted URL leaves the cached secret untouched.
                    Self.recordSlackDelivery(slack)
                    if case .bool(let enabled) = slack["enabled"] {
                        slackEnabled = enabled
                    }
                    if case .string(let url) = slack["webhook_url"] {
                        slackWebhookURL = url
                    }
                    if case .string(let severity) = slack["min_severity"] {
                        slackMinSeverity = severity
                    }
                    if case .bool(let includeInfo) = slack["include_device_info"] {
                        slackIncludeDeviceInfo = includeInfo
                    }
                }
                if case .object(let webhook) = methods["webhook"] {
                    if case .bool(let enabled) = webhook["enabled"] { webhookEnabled = enabled }
                    if case .string(let url) = webhook["webhook_url"] { webhookURL = url }
                    if case .string(let secret) = webhook["signing_secret"] { webhookSigningSecret = secret }
                    if case .string(let severity) = webhook["min_severity"] { webhookMinSeverity = severity }
                    if case .bool(let includeInfo) = webhook["include_device_info"] {
                        webhookIncludeDeviceInfo = includeInfo
                    }
                }
                if case .object(let haEvents) = methods["home_assistant"] {
                    if case .bool(let enabled) = haEvents["enabled"] { haEventsEnabled = enabled }
                    if case .string(let severity) = haEvents["min_severity"] { haEventsMinSeverity = severity }
                }
            }

            // LLM config: nested under "classifier", with top-level fallback for compat
            var loadedProvider = false
            if case .object(let cls) = config["classifier"] {
                if case .string(let provider) = cls["llm_provider"] {
                    let supported = Set([
                        "none", "lmstudio", "ollama",
                        "openrouter", "fireworks", "custom",
                    ])
                    let normalized = provider.lowercased()
                    llmProvider = supported.contains(normalized)
                        ? normalized
                        : "custom"
                    loadedProvider = !provider.isEmpty
                }
                if case .string(let endpoint) = cls["llm_endpoint"] {
                    llmEndpoint = endpoint
                }
                if case .string(let model) = cls["llm_model"] {
                    llmModel = model
                }
                if case .string(let apiKey) = cls["llm_api_key"] {
                    llmApiKey = apiKey
                }
            } else {
                if case .string(let endpoint) = config["llm_endpoint"] {
                    llmEndpoint = endpoint
                }
                if case .string(let model) = config["llm_model"] {
                    llmModel = model
                }
                if case .string(let apiKey) = config["llm_api_key"] {
                    llmApiKey = apiKey
                }
            }
            if !loadedProvider {
                llmProvider = inferredLLMProvider(for: llmEndpoint)
            }

            if case .object(let fingerprint) = config["fingerprint"],
               case .double(let threshold) = fingerprint["auto_approve_threshold"] {
                if threshold <= 0.67 {
                    autoApproveThreshold = "0.60"
                } else if threshold <= 0.82 {
                    autoApproveThreshold = "0.75"
                } else {
                    autoApproveThreshold = "0.90"
                }
            }

            if case .string(let filename) = config["credential_filename"] {
                credentialFilename = filename
            }

            if case .object(let tripwires) = config["tripwires"],
               case .bool(let enabled) = tripwires["name_poisoning"] {
                namePoisoningEnabled = enabled
            }

            if case .object(let ha) = config["home_assistant"] {
                if case .bool(let enabled) = ha["enabled"] {
                    haEnabled = enabled
                }
                if case .string(let url) = ha["url"] {
                    haURL = url
                }
                if case .string(let token) = ha["token"] {
                    haToken = token
                }
            }
        } catch {
            guard current() else { return }
            saveError = "Failed to load settings: \(error.localizedDescription)"
        }
        isLoading = false
    }

    private func updateProfile(_ newValue: String) async {
        saveError = nil
        profileSaveMessage = nil
        let previousProfile = profileDetails?.profile ?? appState.systemStatus?.profile ?? "standard"

        guard let client = appState.sensorClient else {
            selectedProfile = previousProfile
            saveError = "Sensor is not connected."
            isUpdatingProfile = false
            return
        }

        do {
            let updated: ResourceProfileResponse = try await client.request(
                .updateProfile(profile: newValue)
            )
            guard writes === appState.settingsWrites else { return }
            profileDetails = updated
            selectedProfile = updated.profile
            appState.applyResourceProfile(updated)
            try? await appState.refreshSystemStatus()
            await appState.refreshDecoys()
            profileSaveMessage = "\(updated.profile.capitalized) profile is active."
            isLoading = true
            await loadConfig()
        } catch {
            selectedProfile = previousProfile
            saveError = "Failed to change resource profile: \(error.localizedDescription)"
        }
        isUpdatingProfile = false
    }

    private func testHAConnection() {
        haTestStatus = .testing
        Task {
            do {
                let response: HAStatusResponse = try await appState.requireSensorClient().request(.haStatus)
                if response.connected {
                    haTestStatus = .success(deviceCount: response.deviceCount)
                } else {
                    haTestStatus = .failed
                }
            } catch {
                haTestStatus = .failed
            }
        }
    }

    private func invalidateAIConnection(clearModels: Bool = true) {
        aiProbeTask?.cancel()
        aiConnection.invalidate(clearModels: clearModels)
    }

    private func runAIProbe(discovery: Bool) {
        guard let client = appState.sensorClient, let token = aiConnection.begin() else { return }
        aiProbeTask = Task { @MainActor in
            await llmSaveCoordinator.waitForIdle()
            guard !Task.isCancelled, token == aiConnection.revision else { return }
            if let llmSaveError {
                aiConnection.fail(llmSaveError, token: token)
                return
            }
            do {
                let result: AIProbeResponse = try await client.request(discovery ? .aiModels : .aiTest)
                guard !Task.isCancelled else { return }
                aiConnection.finish(result, token: token, discovery: discovery)
            } catch {
                guard !Task.isCancelled else { return }
                let message: String
                if case SensorClientError.badResponse(statusCode: 404, detail: _) = error {
                    message = "AI checks require the updated 2.1 sensor as well as the app."
                } else {
                    message = "Could not check AI: \(error.localizedDescription)"
                }
                aiConnection.fail(message, token: token)
            }
        }
    }

    private func scheduleLLMConfigSave(clearModels: Bool = true) {
        invalidateAIConnection(clearModels: clearModels)
        llmSaveError = nil
        saveError = nil
        guard let client = appState.sensorClient else {
            llmSaveError = "Sensor is not connected. Save the AI settings after reconnecting."
            saveError = "Sensor is not connected."
            return
        }
        let classifierDict: [String: AnyCodableValue] = [
            "llm_provider": .string(llmProvider),
            "llm_endpoint": .string(llmEndpoint),
            "llm_model": .string(llmModel),
            "llm_api_key": llmApiKey.isEmpty
                ? .null
                : .string(llmApiKey),
        ]
        let body: [String: AnyCodableValue] = [
            "classifier": .object(classifierDict)
        ]

        let epoch = configEpoch
        let connection = writes.connection
        llmSaveCoordinator.submit {
            guard epoch == configEpoch, connection == writes.connection,
                  writes === appState.settingsWrites, !isUpdatingProfile else {
                llmSaveError = "Settings changed before the AI edit was sent. Review it before testing."
                saveError = llmSaveError
                return
            }
            await saveConfig(body).value
            guard epoch == configEpoch, saveError == nil else {
                llmSaveError = "Check the current AI settings before testing."
                return
            }
            guard !Task.isCancelled else { return }
            if let profile: ResourceProfileResponse = try? await client.request(.profile) {
                profileDetails = profile
                appState.applyResourceProfile(profile)
            }
            try? await appState.refreshSystemStatus()
        }
    }

    private var isCloudLLMProvider: Bool {
        llmProvider == "openrouter" || llmProvider == "fireworks"
    }

    private var isFixedCloudLLMProvider: Bool {
        isCloudLLMProvider
    }

    private var llmProviderDescription: String {
        switch llmProvider {
        case "lmstudio":
            return "Use LM Studio for fallback device classification and pattern-aware names for some new fake hosts."
        case "ollama":
            return "Use Ollama for fallback device classification and pattern-aware names for some new fake hosts."
        case "openrouter":
            return "Use OpenRouter for fallback device classification and pattern-aware decoy naming."
        case "fireworks":
            return "Use Fireworks.ai for fallback device classification and pattern-aware decoy naming."
        case "custom":
            return "Use another OpenAI-compatible endpoint for both optional AI features."
        default:
            return "With AI off, the sensor identifies devices using local signatures and names fake hosts using built-in patterns."
        }
    }

    private var llmEndpointPlaceholder: String {
        llmDefaultEndpoint(for: llmProvider) ?? "https://provider.example/v1"
    }

    private var llmModelPlaceholder: String {
        switch llmProvider {
        case "openrouter":
            return "provider/model"
        case "fireworks":
            return "accounts/account/models/model"
        default:
            return "Model identifier"
        }
    }

    private var llmAPIKeyHelp: String {
        switch llmProvider {
        case "openrouter", "fireworks":
            return "Required. The key is sent only to this provider's HTTPS API."
        case "custom":
            return "Required only if your endpoint uses bearer authentication."
        default:
            return "Not required for LM Studio or Ollama."
        }
    }

    private func llmDefaultEndpoint(for provider: String) -> String? {
        switch provider {
        case "lmstudio":
            return "http://localhost:1234/v1"
        case "ollama":
            return "http://localhost:11434/v1"
        case "openrouter":
            return "https://openrouter.ai/api/v1"
        case "fireworks":
            return "https://api.fireworks.ai/inference/v1"
        default:
            return nil
        }
    }

    private func inferredLLMProvider(for endpoint: String) -> String {
        let normalized = endpoint
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        if normalized.isEmpty {
            return "none"
        }
        for provider in ["lmstudio", "ollama", "openrouter", "fireworks"] {
            if let candidate = llmDefaultEndpoint(for: provider),
               normalized == candidate.lowercased() {
                return provider
            }
        }
        return "custom"
    }

    private func updateLLMProvider(from oldValue: String, to newValue: String) {
        if let preset = llmDefaultEndpoint(for: newValue) {
            llmEndpoint = preset
        } else if newValue == "custom" && oldValue != "custom" {
            llmEndpoint = ""
        }
        // Provider credentials are never portable. Clear them before the
        // provider update is persisted so an OpenRouter key cannot be sent to
        // Fireworks (or any custom endpoint), and vice versa.
        if oldValue != newValue {
            llmApiKey = ""
        }
        scheduleLLMConfigSave()
    }

    private static func recordSlackDelivery(_ config: [String: AnyCodableValue]) {
        var enabled = false
        if case .bool(let value) = config["enabled"] { enabled = value }
        var webhookURL: String?
        if case .string(let value) = config["webhook_url"] { webhookURL = value }
        var minimumSeverity: String?
        if case .string(let value) = config["min_severity"] { minimumSeverity = value }
        SlackDeliveryCache.shared.record(
            enabled: enabled,
            webhookURL: webhookURL,
            minimumSeverity: minimumSeverity
        )
    }

    private func saveAlertMethod(_ method: String, config: [String: AnyCodableValue]) {
        saveConfig(["alert_methods": .object([method: .object(config)])])
    }

    @discardableResult
    private func saveConfig(_ body: [String: AnyCodableValue]) -> Task<Void, Never> {
        guard writes === appState.settingsWrites, configLoaded, appState.connectionState.isUsable,
              let client = appState.sensorClient as? SensorClient else {
            saveError = "Settings weren’t sent. Reconnect and review them before trying again."
            return Task {}
        }
        let generation = appState.clientGeneration
        let epoch = configEpoch
        let connection = writes.connection
        saveError = nil
        return writes.submit {
            @MainActor func current() -> Bool {
                generation == appState.clientGeneration && epoch == configEpoch
                    && connection == writes.connection && appState.connectionState.isUsable
            }
            guard current() else {
                saveError = "The connection or settings changed. The pending edit wasn’t sent."
                return
            }
            do {
                let result = try await client.settings(.updateConfig(body: body), matching: configTag)
                guard current() else {
                    saveError = "The connection changed. Check whether the sensor saved your settings."
                    return
                }
                configTag = result.tag
                if case .object(let patch) = body["alert_methods"], case .object(let change) = patch["slack"],
                   case .object(let methods) = result.values["alert_methods"], case .object(var slack) = methods["slack"] {
                    if let url = change["webhook_url"] { slack["webhook_url"] = url }
                    Self.recordSlackDelivery(slack)
                }
            } catch {
                guard current() else {
                    saveError = "The connection changed. Check whether the sensor saved your settings."
                    return
                }
                let conflict = (error as? SensorClientError)?.httpStatusCode == 412
                isLoading = true
                await loadConfig()
                saveError = conflict
                    ? "Settings changed. Review the current settings before editing again."
                    : "Couldn’t confirm the save. Review the settings before trying again."
            }
        }
    }
}
