import Foundation
import Observation

/// Loads the alert an open card shows, and loads it again when it changes.
///
/// Loads can overlap and end in any order, so nothing is concluded from the
/// order they end in. The answer to a later request always wins, and the card
/// is current only once an answer covers every change it has been told about.
@MainActor
@Observable
final class AlertCardLoader {
    typealias Request = @MainActor () async throws -> AlertDetail

    private(set) var detail: AlertDetail?
    private(set) var isLoading = true
    private(set) var errorMessage: String?

    /// Whether what is shown includes every change reported so far.
    var isCurrent: Bool { covered == changes && !isGone }
    /// The alert has changed and its latest detail could not be loaded yet.
    var isOutdated: Bool { !isCurrent && lastRefreshFailed }

    private var changes = 0
    /// How many of `changes` had been reported when the request behind an
    /// answer was made.
    private var covered = 0
    private var lastRefreshFailed = false
    /// The sensor said that it no longer has the alert. An id is never used
    /// again, so only asking by hand can change that.
    private var isGone = false
    @ObservationIgnored private var refreshTask: Task<Void, Never>?
    @ObservationIgnored private var started = 0
    @ObservationIgnored private var shown = 0

    /// Load in the foreground: a spinner, then the alert or an error.
    func load(_ request: Request) async {
        isLoading = true
        errorMessage = nil
        let number = started + 1
        do {
            try await answer(request)
        } catch {
            // A later request may have been answered in the meantime.
            guard !Task.isCancelled, !isGone, shown < number else { return }
            errorMessage = "Failed to load alert: \(error.localizedDescription)"
            isLoading = false
        }
    }

    /// Bring the card up to date after the alert changed, keeping what it
    /// shows meanwhile. Changes during a load are folded into one more load,
    /// and a failed load is tried again until `stopRefreshing`, or until
    /// another load has covered the change or found the alert gone.
    func refresh(retryDelay: Duration, _ request: @escaping Request) {
        changes += 1
        guard refreshTask == nil else { return }
        refreshTask = Task {
            while !isCurrent, !isGone, !Task.isCancelled {
                do {
                    try await answer(request)
                } catch {
                    guard !Task.isCancelled, !isCurrent, !isGone else { break }
                    lastRefreshFailed = true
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
        let reported = changes
        let answer: AlertDetail
        do {
            answer = try await request()
        } catch SensorClientError.badResponse(statusCode: 404, let reason) {
            // Nothing asked for before this can bring the alert back.
            shown = started
            isGone = true
            errorMessage = "This alert is no longer on the sensor."
            isLoading = false
            throw SensorClientError.badResponse(statusCode: 404, detail: reason)
        }
        guard number > shown else { return }
        shown = number
        isGone = false
        covered = reported
        detail = answer
        errorMessage = nil
        isLoading = false
        if isCurrent {
            lastRefreshFailed = false
        }
    }
}
