import Foundation
import Network

/// App-scoped ownership, independent of the main window's appearance cycle.
@MainActor
final class SensorConnectionOwner {
    private var service: SensorConnectionService?
    private var connectionTask: Task<Void, Never>?
    private var pathTask: Task<Void, Never>?
    private var recheckTask: Task<Void, Never>?
    private struct Identity: Equatable {
        let id: Int
        let baseURL: URL
        let fingerprint: String
        let credentialIdentifier: String
    }
    private var identity: Identity?

    func connect(
        to sensor: PairingManager.PairedSensor,
        makeService: () throws -> SensorConnectionService
    ) rethrows {
        let identity = Identity(id: sensor.id, baseURL: sensor.baseURL,
            fingerprint: sensor.certFingerprint, credentialIdentifier: sensor.credentialIdentifier)
        guard self.identity != identity || service == nil else { return }
        disconnect()
        let service = try makeService()
        self.service = service
        self.identity = identity
        if service.remoteRoute != nil {
            pathTask = Task { [weak self, weak service] in
                let monitor = NWPathMonitor()
                let changes = AsyncStream<Bool>(bufferingPolicy: .bufferingNewest(1)) { continuation in
                    monitor.pathUpdateHandler = { continuation.yield($0.status == .satisfied) }
                    monitor.start(queue: DispatchQueue(label: "io.squirrelops.mac.connectivity"))
                }
                defer { monitor.cancel() }
                // The initial callback describes the path connect() is already checking.
                for await available in changes.dropFirst() {
                    guard !Task.isCancelled, let self, let service, self.service === service else { return }
                    self.recheckTask?.cancel()
                    guard available, service.remoteRoute?.saved != nil else { continue }
                    self.recheckTask = Task { [weak self, weak service] in
                        do { try await Task.sleep(for: .seconds(1)) } catch { return }
                        while let service, service.state != .live {
                            guard self?.service === service, service.remoteRoute?.saved != nil,
                                  service.state != .authFailed, service.state != .incompatible else { return }
                            do { try await Task.sleep(for: .seconds(1)) } catch { return }
                        }
                        guard let service, await service.shouldReturnToLAN(), !Task.isCancelled,
                              let self, self.service === service, service.state == .live else { return }
                        self.connectionTask?.cancel()
                        service.disconnect()
                        self.connectionTask = Task {
                            await service.connect(baseURL: identity.baseURL, certFingerprint: identity.fingerprint)
                        }
                    }
                }
            }
        }
        connectionTask = Task {
            guard !Task.isCancelled else { return }
            await service.connect(baseURL: sensor.baseURL, certFingerprint: sensor.certFingerprint)
        }
    }

    func disconnect() {
        pathTask?.cancel()
        pathTask = nil
        recheckTask?.cancel()
        recheckTask = nil
        connectionTask?.cancel()
        connectionTask = nil
        service?.disconnect()
        service = nil
        identity = nil
    }
}
