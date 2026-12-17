import SwiftUI

struct MetricCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let title: String
    let value: String
    let icon: String

    var body: some View {
        VStack(alignment: .leading, spacing: Spacing.sm) {
            HStack(alignment: .firstTextBaseline, spacing: Spacing.sm) {
                Image(systemName: icon)
                    .font(.system(size: 14))
                    .foregroundStyle(Theme.textSecondary(colorScheme))
                Text(title)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(Theme.textSecondary(colorScheme))
            }
            .frame(minHeight: 32, alignment: .top)
            Text(value)
                .font(Typography.h3.monospacedDigit())
                .foregroundStyle(Theme.textPrimary(colorScheme))
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(Spacing.md)
        .background(Theme.backgroundSecondary(colorScheme))
        .cornerRadius(Spacing.radiusLg)
        .overlay {
            RoundedRectangle(cornerRadius: Spacing.radiusLg)
                .strokeBorder(Theme.borderDefault(colorScheme))
        }
        .accessibilityElement(children: .combine)
    }
}
