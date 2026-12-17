import SwiftUI

extension DashboardSection {
    var icon: String {
        switch self {
        case .dashboard: return "square.grid.2x2"
        case .devices: return "desktopcomputer"
        case .alerts: return "bell"
        case .decoys: return "ant"
        case .scouts: return "binoculars"
        case .settings: return "gearshape"
        }
    }
}

struct DashboardView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(AppLockController.self) private var lock: AppLockController?
    @State private var confirmRepair = false
    @Bindable var appState: AppState

    var body: some View {
        VStack(spacing: 0) {
            if appState.connectionState == .authFailed {
                repairBanner
            }
            if appState.connectionState == .incompatible {
                compatibilityBanner
            }
            NavigationSplitView {
                sidebar
            } detail: {
                detailView
            }
        }
    }

    private var repairBanner: some View {
        HStack(spacing: Spacing.md) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.black)
            Text("Connection to \(appState.pairedSensor?.name ?? "sensor") lost. Sensor was reset or pairing expired.")
                .font(Typography.body)
                .foregroundStyle(.black)
            Spacer()
            Button("Re-pair…") { confirmRepair = true }
            .confirmationDialog(
                "Remove this pairing?", isPresented: $confirmRepair, titleVisibility: .visible
            ) {
                Button("Remove Pairing", role: .destructive) { appState.onRepairRequested?() }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This removes the selected sensor and its app lock from this Mac. If another sensor is saved, use Add Sensor to pair this one again.")
            }
            .buttonStyle(.borderedProminent)
            .tint(.black.opacity(0.2))
            .foregroundStyle(.black)
        }
        .padding(.horizontal, Spacing.lg)
        .padding(.vertical, Spacing.sm)
        .background(Color.orange)
    }

    private var compatibilityBanner: some View {
        HStack(spacing: Spacing.md) {
            Image(systemName: "arrow.triangle.2.circlepath.circle.fill")
                .foregroundStyle(.black)
            Text("This app and sensor use incompatible API protocols. Update the older component before reconnecting.")
                .font(Typography.body)
                .foregroundStyle(.black)
            Spacer()
        }
        .padding(.horizontal, Spacing.lg)
        .padding(.vertical, Spacing.sm)
        .background(Color.orange)
    }

    private var sidebar: some View {
        List(
            DashboardSection.allCases,
            id: \.self,
            selection: $appState.selectedDashboardSection
        ) { item in
            let selected = appState.selectedDashboardSection == item
            let count = badgeCount(for: item)
            HStack(spacing: Spacing.sm) {
                Image(systemName: item.icon)
                    .font(.system(size: 15, weight: .medium))
                    .frame(width: 20)
                    .accessibilityHidden(true)
                Text(item.rawValue)
                    .font(.system(size: 13, weight: selected ? .semibold : .regular))
                Spacer(minLength: 0)
                if count > 0 {
                    Text(count.formatted())
                        .font(.system(size: 11, weight: .semibold).monospacedDigit())
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(.primary.opacity(0.10), in: Capsule())
                        .accessibilityLabel("\(count) unread")
                }
            }
            .foregroundStyle(selected ? Color.white : Theme.textPrimary(colorScheme))
            .padding(.horizontal, Spacing.sm)
            .frame(height: 34)
            .background {
                if selected {
                    RoundedRectangle(cornerRadius: Spacing.radiusMd)
                        .fill(Theme.accentDefault(colorScheme))
                        .padding(.horizontal, -6)
                }
            }
            .contentShape(Rectangle())
            .accessibilityElement(children: .combine)
            .listRowInsets(EdgeInsets())
        }
        .listStyle(.sidebar)
        .safeAreaInset(edge: .bottom, spacing: 0) {
            if let lock, let current = appState.pairedSensor {
                SensorSwitcher(lock: lock, current: current)
            }
        }
        .navigationSplitViewColumnWidth(min: 180, ideal: 200, max: 240)
    }

    @ViewBuilder
    private var detailView: some View {
        switch appState.connectionState {
        case .disconnected, .connecting:
            // Sections load from the sensor when they appear; until it
            // answers, say what is happening instead of failing each load.
            // Settings stays open for its local sections (appearance, app
            // lock, macOS notifications) under a slim status banner.
            if appState.selectedDashboardSection == .settings {
                VStack(spacing: 0) {
                    SensorWaitBanner(appState: appState)
                    sectionView
                }
            } else {
                SensorWaitView(appState: appState)
            }
        case .connected, .syncing, .live, .authFailed, .incompatible:
            sectionView
        }
    }

    @ViewBuilder
    private var sectionView: some View {
        switch appState.selectedDashboardSection {
        case .dashboard:
            DashboardHome(appState: appState)
        case .devices:
            DeviceInventoryView(appState: appState)
        case .alerts:
            AlertFeedView(appState: appState)
        case .decoys:
            DecoyStatusView(appState: appState)
        case .scouts:
            SquirrelScoutsView(appState: appState)
        case .settings:
            SettingsView(appState: appState)
        case nil:
            DashboardHome(appState: appState)
        }
    }

    private func badgeCount(for item: DashboardSection) -> Int {
        switch item {
        case .alerts:
            return appState.alerts.filter { $0.readAt == nil }.count
        default:
            return 0
        }
    }
}
