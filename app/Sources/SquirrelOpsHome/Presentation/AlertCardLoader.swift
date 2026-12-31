import Foundation
import Observation

/// Loads the alert an open card shows, and loads it again when it changes.
///
/// Loads can overlap and end in any order. The answer to a later request
/// always wins, and only the latest request can say the card is up to date.
@MainActor
@Observable
final class AlertCardLoader {
    typealias Request = @MainActor () async throws -> AlertDetail

    private(set) var detail: AlertDetail?
    private(set) var isLoading = true
    private(set) var errorMessage: String?
    /// The alert has changed and its latest detail could not be loaded yet.
    private(set) var isOutdated = false

    @ObservationIgnored private var needsRefresh = false
    @ObservationIgnored private var refreshTask: Task<Void, Never>?
    @ObservationIgnored private var started = 0
    @ObservationIgnored private var shown = 0

    /// Load in the foreground: a spinner, then the alert or an error.
    func load(_ request: Request) async {
        isLoading = true
        errorMessage = nil
        let shownBefore = shown
        do {
            try await answer(request)
        } catch {
            // A later request may have been answered in the meantime.
            guard !Task.isCancelled, shown == shownBefore else { return }
            errorMessage = "Failed to load alert: \(error.localizedDescription)"
            isLoading = false
        }
    }

    /// Bring the card up to date after the alert changed, keeping what it
    /// shows meanwhile. Changes during a load are folded into one more load,
    /// and a failed load is tried again until `stopRefreshing`.
    func refresh(retryDelay: Duration, _ request: @escaping Request) {
        needsRefresh = true
        guard refreshTask == nil else { return }
        refreshTask = Task {
            while needsRefresh, !Task.isCancelled {
                needsRefresh = false
                do {
                    try await answer(request)
                } catch {
                    guard !Task.isCancelled else { break }
                    needsRefresh = true
                    isOutdated = true
                    try? await Task.sleep(for: retryDelay)
                }
            }
            refreshTask = nil
        }
    }

    func stopRefreshing() {
        refreshTask?.cancel()
    }

    private func answer(_ request: Request) async throws {
        started += 1
        let number = started
        let answer = try await request()
        guard number > shown else { return }
        shown = number
        detail = answer
        errorMessage = nil
        isLoading = false
        if number == started {
            isOutdated = false
        }
    }
}
