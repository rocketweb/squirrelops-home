import Foundation

/// The credential key stays fixed across route changes. Only a verified
/// private endpoint can replace the URL used by both HTTP and live events.
final class MacSensorRoute: @unchecked Sendable {
    let lan: URL
    let account: String
    private let lock = NSLock()
    private var selected: URL
    private var stored: TailnetStatus?
    private var revision = UUID()
    private let pairedCredential: String?

    private func matchesPairing(_ sensorID: String) -> Bool {
        // Older, numeric credential labels predate sensor-based identifiers.
        // They still require the paired CA and matching LAN and remote IDs.
        guard let pairedCredential else { return true }
        return PairingManager.credentialIdentifier(for: sensorID) == pairedCredential
    }

    static func key(_ credential: String) -> String { "remote.tailscale." + credential }

    init(sensor: PairingManager.PairedSensor) {
        lan = sensor.baseURL
        selected = sensor.baseURL
        account = Self.key(sensor.credentialIdentifier)
        pairedCredential = sensor.credentialIdentifier == String(sensor.id) ? nil : sensor.credentialIdentifier
        if let json = try? KeychainStore.loadPassword(account: account),
           let value = try? JSONDecoder().decode(TailnetStatus.self, from: Data(json.utf8)),
           matchesPairing(value.sensor_id), value.enabled, value.remote, value.candidate(port: managementPort) != nil {
            stored = value
        }
    }

    #if DEBUG
    init(lan: URL, verified: TailnetStatus, credential: String? = nil) {
        pairedCredential = credential
        self.lan = lan
        selected = lan
        stored = verified
        account = "test.route." + UUID().uuidString
    }
    #endif

    var managementPort: Int { lan.port ?? 443 }
    var current: URL { lock.withLock { selected } }
    var saved: TailnetStatus? { lock.withLock { stored } }

    private func persist(_ value: TailnetStatus?, ifCurrent expected: UUID? = nil) throws {
        try lock.withLock {
            if let expected, expected != revision { throw CancellationError() }
            if let value {
                guard value.enabled, value.remote, value.candidate(port: managementPort) != nil else {
                    throw URLError(.badServerResponse)
                }
                try KeychainStore.storeData(JSONEncoder().encode(value), account: account)
            } else {
                try KeychainStore.deletePassword(account: account)
                selected = lan
            }
            stored = value
            revision = UUID()
        }
    }

    private enum ProbeError: Error { case unsupported }

    private func probe(_ url: URL, session: URLSession) async throws -> TailnetStatus {
        let request = Endpoint.tailnet.urlRequest(baseURL: url)
        let (data, response) = try await session.data(for: request)
        guard response.url == request.url, let http = response as? HTTPURLResponse else {
            throw URLError(.badServerResponse)
        }
        if http.statusCode == 404 { throw ProbeError.unsupported }
        if url == lan, [401, 403].contains(http.statusCode) {
            throw SensorClientError.badResponse(statusCode: http.statusCode)
        }
        guard http.statusCode == 200 else { throw URLError(.badServerResponse) }
        return try JSONDecoder().decode(TailnetStatus.self, from: data)
    }

    private func verify(_ info: TailnetStatus, session: URLSession) async throws -> TailnetStatus {
        guard info.enabled, matchesPairing(info.sensor_id),
              let url = info.candidate(port: managementPort, sensorID: saved?.sensor_id) else {
            throw URLError(.badServerResponse)
        }
        let proof = try await probe(url, session: session)
        guard proof.confirms(url, sensorID: info.sensor_id) else { throw URLError(.badServerResponse) }
        return proof
    }

    func test(_ info: TailnetStatus, session: URLSession) async throws {
        try await verifyAndSave(info, session: session, revision: lock.withLock { revision })
    }

    private func verifyAndSave(_ info: TailnetStatus, session: URLSession, revision: UUID) async throws {
        let verified = try await verify(info, session: session)
        try Task.checkCancellation()
        try persist(verified, ifCurrent: revision)
    }

    func disable() throws { try persist(nil) }

    // Leave a healthy live stream alone. A broken stream already reconnects
    // through prepare(), which checks both permitted routes.
    func shouldReturnToLAN(session: URLSession) async -> Bool {
        guard let prior = saved, current != lan else { return false }
        do {
            let info = try await probe(lan, session: session)
            return info.confirmsLAN(sensorID: prior.sensor_id, port: managementPort)
                && current != lan && saved?.sensor_id == prior.sensor_id
        } catch { return false }
    }

    func prepare(session: URLSession) async throws {
        let (snapshot, attempt) = lock.withLock { (stored, revision) }
        guard let prior = snapshot else { return }
        let local: TailnetStatus
        do {
            local = try await probe(lan, session: session)
        } catch ProbeError.unsupported {
            // An older sensor can still serve the pinned local API after a rollback.
            try Task.checkCancellation()
            lock.withLock { selected = lan }
            return
        } catch {
            // Only a rejection from the LAN identifies a broken pairing.
            // A denied private route can mean just its grant was removed.
            if SensorClientError.transport(error) == .clientCredentialRejected {
                throw SensorClientError.clientCredentialRejected
            }
            guard TailnetStatus.unreachable(error) else { throw error }
            let verified = try await verify(prior, session: session)
            try Task.checkCancellation()
            guard let remote = verified.candidate(port: managementPort) else { throw URLError(.badURL) }
            try lock.withLock {
                guard revision == attempt else { throw CancellationError() }
                selected = remote
            }
            return
        }
        try Task.checkCancellation()
        guard local.confirmsLAN(sensorID: prior.sensor_id, port: managementPort) else {
            throw URLError(.badServerResponse)
        }
        try lock.withLock {
            guard revision == attempt else { throw CancellationError() }
            selected = lan
        }
        if !local.enabled { try persist(nil, ifCurrent: attempt) }
        else if local.address != nil, local.address != prior.address {
            try? await verifyAndSave(local, session: session, revision: attempt)
        }
    }
}
