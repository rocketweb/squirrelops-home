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
    @State private var saveError: String?
    @State private var slackWebhookURL: String = ""
    @AppStorage(MacNotificationPreferences.minimumSeverityKey)
    private var pushMinSeverity: String = "low"
    @State private var menuBarMinSeverity: String = "low"
    @State private var slackMinSeverity: String = "low"
    @State private var llmProvider: String = "none"
    @State private var llmEndpoint: String = ""
    @State private var llmModel: String = ""
    @State private var llmApiKey: String = ""
    @State private var llmSaveCoordinator = LLMConfigSaveCoordinator()
    @State private var aiConnection = AIConnectionState()
    @State private var aiProbeTask: Task<Void, Never>?
    @State private var llmSaveError: String?
    @State private var llmSaveRevision = UUID()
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
    @State private var edits: [Draft: Int] = [:]

    init(appState: AppState, initialPage: SettingsPage = .general) {
        self.appState = appState
        _page = State(initialValue: initialPage)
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
            await loadConfig()
        }
        .onChange(of: appState.pendingSettingsAnchor, initial: true) { _, anchor in
            if anchor == .routerGuard {
                _ = appState.takePendingSettingsAnchor()
                page = .protection
            }
        }
        .onDisappear { invalidateAIConnection() }
        .onChange(of: appState.connectionState) { _, _ in invalidateAIConnection() }
        .task(id: edits[.slack]) { await saveDraft(.slack) }
        .task(id: edits[.webhook]) { await saveDraft(.webhook) }
        .task(id: edits[.filename]) { await saveDraft(.filename) }
        .task(id: edits[.homeAssistant]) { await saveDraft(.homeAssistant) }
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
            sensorSection
        }
    }

    // Only user edits start a save. Loading the redacted configuration or displaying
    // a tab must never re-submit a secret. Each destination has its own debounce.
    private enum Draft { case slack, webhook, filename, homeAssistant }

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
        onEdit(value) { _, _ in edits[draft, default: 0] += 1 }
    }

    private func saveDraft(_ draft: Draft) async {
        guard edits[draft] != nil else { return }
        do { try await Task.sleep(for: .seconds(1)) } catch { return }
        guard !isLoading, appState.connectionState.isUsable else { return }
        switch draft {
        case .slack:
            guard slackEnabled else { return }
            saveAlertMethod("slack", config: [
                "enabled": .bool(true),
                "webhook_url": .string(slackWebhookURL),
                "min_severity": .string(slackMinSeverity),
                "include_device_info": .bool(slackIncludeDeviceInfo),
            ])
        case .webhook:
            guard webhookEnabled else { return }
            saveAlertMethod("webhook", config: webhookConfig(enabled: true))
        case .homeAssistant:
            guard haEnabled else { return }
            saveHAConfig()
        case .filename:
            guard !credentialFilename.isEmpty else { return }
            saveError = nil
            do {
                try await appState.sensorClient?.request(.updateConfig(body: [
                    "credential_filename": .string(credentialFilename)
                ]))
            } catch {
                saveError = "Failed to save: \(error.localizedDescription)"
            }
        }
    }

    // MARK: - Resource profile

    private var selectedProfileInput: Binding<String> {
        onEdit($selectedProfile) { _, newValue in
            guard !isLoading, !isUpdatingProfile else { return }
            isUpdatingProfile = true
            Task {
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
            saveAlertMethod("home_assistant", config: [
                "enabled": .bool(newValue),
                "min_severity": .string(haEventsMinSeverity),
                "include_device_info": .bool(true),
            ])
        }
    }

    private var webhookIncludeDeviceInfoInput: Binding<Bool> {
        onEdit($webhookIncludeDeviceInfo) { _, _ in
            guard !isLoading else { return }
            saveAlertMethod("webhook", config: webhookConfig(enabled: webhookEnabled))
        }
    }

    private var webhookEnabledInput: Binding<Bool> {
        onEdit($webhookEnabled) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("webhook", config: webhookConfig(enabled: newValue))
        }
    }

    private var slackIncludeDeviceInfoInput: Binding<Bool> {
        onEdit($slackIncludeDeviceInfo) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("slack", config: [
                "enabled": .bool(slackEnabled),
                "webhook_url": .string(slackWebhookURL),
                "min_severity": .string(slackMinSeverity),
                "include_device_info": .bool(newValue),
            ])
        }
    }

    private var slackEnabledInput: Binding<Bool> {
        onEdit($slackEnabled) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("slack", config: [
                "enabled": .bool(newValue),
                "webhook_url": .string(slackWebhookURL),
                "min_severity": .string(slackMinSeverity),
                "include_device_info": .bool(slackIncludeDeviceInfo),
            ])
        }
    }

    private var menuBarEnabledInput: Binding<Bool> {
        onEdit($menuBarEnabled) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("menu_bar", config: ["enabled": .bool(newValue), "min_severity": .string(menuBarMinSeverity)])
        }
    }

    private var pushEnabledInput: Binding<Bool> {
        onEdit($pushEnabled) { _, newValue in
            guard !isLoading else { return }
            saveAlertMethod("push", config: ["enabled": .bool(newValue), "min_severity": .string(pushMinSeverity)])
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
                .disabled(isLoading)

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
                .disabled(isLoading)

            if menuBarEnabled {
                severityPicker(label: "Menu Bar Severity", selection: $menuBarMinSeverity, method: "menu_bar", enabled: menuBarEnabled)
            }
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
                    enabled: slackEnabled,
                    extraConfig: ["webhook_url": .string(slackWebhookURL), "include_device_info": .bool(slackIncludeDeviceInfo)]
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
                SecureField("Signing Secret (optional)", text: editing($webhookSigningSecret, .webhook))
                    .textFieldStyle(.roundedBorder)
                    .font(Typography.mono)
                severityPicker(
                    label: "Webhook Severity",
                    selection: $webhookMinSeverity,
                    method: "webhook",
                    enabled: webhookEnabled,
                    extraConfig: [
                        "webhook_url": .string(webhookURL),
                        "signing_secret": .string(webhookSigningSecret),
                        "include_device_info": .bool(webhookIncludeDeviceInfo),
                    ]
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
                    enabled: haEventsEnabled,
                    extraConfig: ["include_device_info": .bool(true)]
                )
            }
        }
        .disabled(!appState.connectionState.isUsable)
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
            saveError = nil
            Task {
                do {
                    let body: [String: AnyCodableValue] = [
                        "fingerprint": .object([
                            "auto_approve_threshold": .double(Double(newValue) ?? 0.75)
                        ])
                    ]
                    try await appState.sensorClient?.request(.updateConfig(body: body))
                } catch {
                    saveError = "Failed to save threshold: \(error.localizedDescription)"
                }
            }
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
            saveError = nil
            Task {
                do {
                    let body: [String: AnyCodableValue] = [
                        "tripwires": .object(["name_poisoning": .bool(newValue)])
                    ]
                    try await appState.sensorClient?.request(.updateConfig(body: body))
                } catch {
                    saveError = "Failed to save tripwire setting: \(error.localizedDescription)"
                }
            }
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
            saveHAConfig()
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

                    SecureField("Paste token here", text: editing($haToken, .homeAssistant))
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

    private func severityPicker(label: String, selection: Binding<String>, method: String, enabled: Bool, extraConfig: [String: AnyCodableValue] = [:]) -> some View {
        let severity = onEdit(selection) { _, newValue in
            guard !isLoading else { return }
            var config: [String: AnyCodableValue] = [
                "enabled": .bool(enabled),
                "min_severity": .string(newValue),
            ]
            for (key, value) in extraConfig {
                config[key] = value
            }
            saveAlertMethod(method, config: config)
            if method == "push" {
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
            .disabled(!enabled || isLoading)
        }
    }

    private func loadConfig() async {
        guard let client = appState.sensorClient else {
            saveError = "Sensor is not connected."
            isLoading = false
            return
        }

        // Refresh sensor info (version, uptime) each time settings is opened
        if let health: HealthResponse = try? await client.request(.health) {
            appState.sensorInfo = HealthResponse(
                version: appState.sensorInfo?.version,
                sensorId: health.sensorId,
                uptimeSeconds: health.uptimeSeconds
            )
        }
        try? await appState.refreshSystemStatus()

        if let profile: ResourceProfileResponse = try? await client.request(.profile) {
            profileDetails = profile
            selectedProfile = profile.profile
            appState.applyResourceProfile(profile)
        }

        do {
            let config: [String: AnyCodableValue] = try await client.request(.config)

            if profileDetails == nil, case .string(let profile) = config["profile"] {
                selectedProfile = profile
            }

            if case .object(let methods) = config["alert_methods"] {
                if case .object(let push) = methods["push"] {
                    if case .bool(let enabled) = push["enabled"] {
                        pushEnabled = enabled
                    }
                    if case .string(let severity) = push["min_severity"] {
                        pushMinSeverity = severity
                    }
                }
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
            profileDetails = updated
            selectedProfile = updated.profile
            appState.applyResourceProfile(updated)
            try? await appState.refreshSystemStatus()
            await appState.refreshDecoys()
            profileSaveMessage = "\(updated.profile.capitalized) profile is active."
        } catch {
            selectedProfile = previousProfile
            saveError = "Failed to change resource profile: \(error.localizedDescription)"
        }
        isUpdatingProfile = false
    }

    private func saveHAConfig() {
        saveError = nil
        Task {
            do {
                let body: [String: AnyCodableValue] = [
                    "home_assistant": .object([
                        "enabled": .bool(haEnabled),
                        "url": .string(haURL),
                        "token": .string(haToken),
                    ])
                ]
                try await appState.sensorClient?.request(.updateConfig(body: body))
            } catch {
                saveError = "Failed to save HA config: \(error.localizedDescription)"
            }
        }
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
        llmSaveRevision = UUID()
        let revision = llmSaveRevision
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

        llmSaveCoordinator.submit {
            do {
                try await client.request(.updateConfig(body: body))
                guard !Task.isCancelled else { return }
                if let profile: ResourceProfileResponse = try? await client.request(.profile) {
                    profileDetails = profile
                    appState.applyResourceProfile(profile)
                }
                try? await appState.refreshSystemStatus()
            } catch {
                guard !Task.isCancelled else { return }
                guard revision == llmSaveRevision else { return }
                llmSaveError = "Save the AI settings successfully before testing: \(error.localizedDescription)"
                saveError = "Failed to save AI configuration: \(error.localizedDescription)"
            }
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

    private func webhookConfig(enabled: Bool) -> [String: AnyCodableValue] {
        [
            "enabled": .bool(enabled),
            "webhook_url": .string(webhookURL),
            "signing_secret": .string(webhookSigningSecret),
            "min_severity": .string(webhookMinSeverity),
            "include_device_info": .bool(webhookIncludeDeviceInfo),
        ]
    }

    private func saveAlertMethod(_ method: String, config: [String: AnyCodableValue]) {
        saveError = nil
        if method == "slack" {
            // The sensor redacts the webhook on every read, so this save is the
            // only time the app holds the real URL. Cache it for the alert the
            // sensor can never send: that it has gone offline.
            Self.recordSlackDelivery(config)
        }
        Task {
            do {
                let body: [String: AnyCodableValue] = [method: .object(config)]
                try await appState.sensorClient?.request(.updateAlertMethods(body: body))
            } catch {
                saveError = "Failed to save: \(error.localizedDescription)"
            }
        }
    }
}
