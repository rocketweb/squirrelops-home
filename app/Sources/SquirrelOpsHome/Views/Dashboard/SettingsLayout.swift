import SwiftUI

enum SettingsPage: String, CaseIterable, Identifiable {
    case general = "General"
    case alerts = "Alerts"
    case protection = "Protection"
    case integrations = "Integrations"
    case sensor = "Sensor"

    var id: Self { self }

    var symbol: String {
        switch self {
        case .general: "gearshape"
        case .alerts: "bell"
        case .protection: "shield"
        case .integrations: "puzzlepiece.extension"
        case .sensor: "server.rack"
        }
    }
}

struct SettingsNavigation: View {
    @Environment(\.colorScheme) private var scheme
    @Binding var selection: SettingsPage

    var body: some View {
        ViewThatFits(in: .horizontal) {
            tabs(showIcons: true)
            tabs(showIcons: false)
            Picker("Settings", selection: $selection) {
                ForEach(SettingsPage.allCases) { Text($0.rawValue).tag($0) }
            }
            .labelsHidden()
            .padding(.vertical, Spacing.sm)
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Settings categories")
    }

    private func tabs(showIcons: Bool) -> some View {
        HStack(spacing: Spacing.md) {
            ForEach(SettingsPage.allCases) { page in
                let selected = selection == page
                Button {
                    selection = page
                } label: {
                    HStack(spacing: 6) {
                        if showIcons {
                            Image(systemName: page.symbol).accessibilityHidden(true)
                        }
                        Text(page.rawValue)
                    }
                    .fixedSize()
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(selected ? Theme.accentText(scheme) : Theme.textSecondary(scheme))
                    .padding(.horizontal, Spacing.xs)
                    .frame(height: 38)
                    .overlay(alignment: .bottom) {
                        if selected {
                            Capsule().fill(Theme.accentText(scheme)).frame(height: 2)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
        .fixedSize(horizontal: true, vertical: false)
    }
}

struct SettingsPanel<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    let title: String
    let symbol: String
    let content: Content

    init(_ title: String, symbol: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.symbol = symbol
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.s12) {
            HStack(spacing: Spacing.sm) {
                Image(systemName: symbol)
                    .font(.system(size: 15, weight: .medium))
                    .foregroundStyle(Theme.accentText(scheme))
                    .frame(width: 20)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(Theme.textPrimary(scheme))
                    .accessibilityAddTraits(.isHeader)
            }
            Theme.borderDefault(scheme).frame(height: 1).accessibilityHidden(true)
            content
        }
        .toggleStyle(SettingsSwitch())
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Spacing.s20)
        .background(Theme.backgroundElevated(scheme), in: RoundedRectangle(cornerRadius: Spacing.radiusLg))
        .overlay {
            RoundedRectangle(cornerRadius: Spacing.radiusLg)
                .strokeBorder(Theme.borderDefault(scheme))
                .allowsHitTesting(false)
        }
    }
}

struct SettingsSwitch: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        Toggle(isOn: configuration.$isOn) {
            configuration.label.frame(maxWidth: .infinity, alignment: .leading)
        }
        .toggleStyle(.switch)
        .controlSize(.small)
    }
}

struct AppearanceOptions: View {
    @Environment(\.colorScheme) private var scheme
    @Binding var mode: String

    var body: some View {
        HStack(spacing: Spacing.s12) {
            ForEach(["system", "light", "dark"], id: \.self) { option in
                let selected = mode == option
                Button {
                    mode = option
                } label: {
                    VStack(spacing: Spacing.sm) {
                        preview(option == "dark" ? .dark : .light)
                            .overlay {
                                if option == "system" {
                                    preview(.dark).mask {
                                        HStack(spacing: 0) { Color.clear; Color.black }
                                    }
                                }
                            }
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                            .padding(3)
                            .overlay {
                                RoundedRectangle(cornerRadius: 9)
                                    .strokeBorder(selected ? Theme.accentText(scheme) : Theme.borderDefault(scheme),
                                                  lineWidth: selected ? 2 : 1)
                            }
                            .accessibilityHidden(true)
                        HStack(spacing: Spacing.xs) {
                            Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                                .foregroundStyle(selected ? Theme.accentText(scheme) : Theme.textTertiary(scheme))
                            Text(option.capitalized).foregroundStyle(Theme.textPrimary(scheme))
                        }
                        .font(.system(size: 13, weight: .medium))
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(option == "system" ? "Match system appearance" : option.capitalized)
                .accessibilityAddTraits(selected ? .isSelected : [])
            }
        }
    }

    // Draw a small version of the app window using the actual light and dark palettes.
    private func preview(_ appearance: ColorScheme) -> some View {
        let ink = Theme.textPrimary(appearance)
        return HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 3) {
                    ForEach(0..<3, id: \.self) { _ in Circle().fill(ink.opacity(0.35)).frame(width: 4, height: 4) }
                }
                Capsule().fill(Theme.accentDefault(appearance)).frame(height: 6)
                Capsule().fill(ink.opacity(0.14)).frame(height: 4)
            }
            .padding(7)
            .frame(width: 46, height: 56)
            .background(Theme.backgroundTertiary(appearance))
            VStack(alignment: .leading, spacing: 6) {
                Capsule().fill(ink.opacity(0.7)).frame(width: 32, height: 4)
                Capsule().fill(ink.opacity(0.18)).frame(height: 4)
                Capsule().fill(ink.opacity(0.18)).frame(height: 4)
            }
            .padding(10)
        }
        .frame(maxWidth: .infinity)
        .background(Theme.background(appearance))
    }
}
