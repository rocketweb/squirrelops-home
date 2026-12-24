import LocalAuthentication
import SwiftUI

struct PhoneSettingsSection: View {
    let appState: AppState
    let client: any SensorClientProtocol
    let generation: UUID

    private struct Recipient: Identifiable, Decodable {
        let id: PhoneIdentifier
        let name, state, minimum: String
        let manager_id: Int?
        let test_state, failure: String?
    }

    private struct Request: Identifiable, Decodable {
        let id: PhoneIdentifier
        let name: String
        let can_approve: Bool?
        let expires_at: Int
        let comparison, claim: String?
    }

    @State private var phones: [Recipient]?
    @State private var pending = [Request]()
    @State private var review: Request?
    @State private var removal: Recipient?
    @State private var busy = false
    @State private var message: String?
    @State private var loadID: UUID?
    @State private var loadError: String?
    @State private var unsupported = false

    private var connected: Bool {
        appState.clientGeneration == generation && appState.connectionState.isUsable
    }

    var body: some View {
        Group {
            if let phones {
                SettingsPanel("Phone alerts", symbol: "iphone") {
                    HStack {
                        Text("On iPhone, open SquirrelOps → Settings → iPhone notifications.")
                        Spacer()
                        Button("Refresh") { Task { await load() } }
                    }
                    if let message { Text(message).foregroundStyle(.secondary) }
                    if let loadError { Text(loadError).foregroundStyle(.secondary) }
                    if !pending.isEmpty {
                        Text("Pending phones").font(.headline)
                        ForEach(pending) { item in
                            HStack {
                                Text(item.name)
                                Spacer()
                                Button("Review") { inspect(item) }
                                Button("Cancel request") {
                                    act(.cancelPhone(item.id, requestID: UUID()), "Cancel this phone request")
                                }
                            }
                        }
                    }
                    if let review, let digits = review.comparison, let claim = review.claim {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("Compare with \(review.name). Approve only if the numbers match.")
                            Text(digits).font(.title.monospacedDigit()).privacySensitive()
                            Button("Approve phone") {
                                act(.confirmPhone(review.id, claim: claim, requestID: UUID()),
                                    "Approve encrypted alerts for another phone", expiry: review.expires_at)
                            }
                        }
                    }
                    ForEach(phones) { phone in
                        Divider()
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("\(phone.name) · \(phone.id.value.prefix(6))").fontWeight(.medium)
                                if phone.state == "cleanup" {
                                    Text("Relay cleanup pending. Run sudo squirrelops phones cleanup on Linux.")
                                } else {
                                    Text("\(phone.manager_id == nil ? "Alerts only" : "Paired client") • \(phone.minimum.capitalized) and above")
                                    if let test = phone.test_state {
                                        Text("Last test • \(test == "accepted" ? "Accepted by Apple" : test.capitalized)")
                                    }
                                    if phone.failure != nil { Text("Check delivery on the recipient phone.") }
                                }
                            }
                            Spacer()
                            if phone.state == "active" {
                                Button("Send test") {
                                    act(.testPhone(phone.id, requestID: UUID()), "Send a test alert to this phone")
                                }.disabled(phone.test_state == "pending")
                                Button("Remove…", role: .destructive) { removal = phone }
                            }
                        }
                    }
                }
                .font(.system(size: 13))
                .disabled(!connected || busy)
                .confirmationDialog("Remove phone alerts?", isPresented: Binding(
                    get: { removal != nil }, set: { if !$0 { removal = nil } }
                ), presenting: removal) { phone in
                    Button("Remove alerts", role: .destructive) {
                        act(.removePhone(phone.id, requestID: UUID()), "Remove phone alerts")
                    }
                } message: { phone in
                    Text("\(phone.name) · \(phone.id.value.prefix(6)) will stop receiving new alerts. Management access stays in place.")
                }
            } else if !unsupported {
                Color.clear.frame(height: 0)
            }
        }
        .task {
            while !Task.isCancelled && connected {
                await load()
                if unsupported { return }
                do { try await Task.sleep(for: .seconds(10)) } catch { return }
            }
        }
    }

    private func load() async {
        guard connected, !busy else { return }
        let id = UUID()
        loadID = id
        do {
            let recipients: [Recipient] = try await client.request(.phones)
            let requests: [Request] = try await client.request(.pendingPhones)
            guard connected, loadID == id, !Task.isCancelled else { return }
            loadError = nil
            phones = recipients
            pending = requests.filter { $0.can_approve == true }
            if let review, !pending.contains(where: { $0.id == review.id }) { self.review = nil }
        } catch {
            guard connected, loadID == id, !Task.isCancelled else { return }
            if phones == nil, let status = (error as? SensorClientError)?.httpStatusCode,
               [403, 404, 405, 503].contains(status) {
                unsupported = true
                return
            }
            review = nil
            pending = []
            phones = []
            loadError = "Couldn’t check phone alerts. Refresh to try again."
        }
    }

    private func inspect(_ item: Request) {
        guard connected, !busy else { return }
        loadID = nil
        busy = true
        review = nil
        Task {
            defer { busy = false }
            do {
                let detail: Request = try await client.request(.inspectPhone(item.id))
                guard connected, detail.id == item.id, let code = detail.comparison,
                      code.utf8.count == 6, code.utf8.allSatisfy({ (48...57).contains($0) }),
                      detail.claim?.utf8.count == 64 else {
                    message = "Wait for the phone to display six digits, then review again."
                    return
                }
                message = nil
                review = detail
            } catch { message = "Couldn’t verify this request. Refresh and review it again." }
        }
    }

    private func act(_ endpoint: Endpoint, _ reason: String, expiry: Int? = nil) {
        guard connected, !busy else { return }
        loadID = nil
        busy = true
        Task {
            defer { busy = false }
            do {
                guard try await LAContext().evaluatePolicy(.deviceOwnerAuthentication,
                    localizedReason: reason), connected else { return }
                if let expiry, expiry <= Int(Date.now.timeIntervalSince1970) {
                    review = nil
                    message = "The request expired. Start again on the iPhone."
                    return
                }
                try await client.request(endpoint)
                review = nil
                message = nil
                busy = false
                Task { await load() }
            } catch is LAError { return }
            catch { message = "Couldn’t confirm the change. Refresh before trying again." }
        }
    }
}
