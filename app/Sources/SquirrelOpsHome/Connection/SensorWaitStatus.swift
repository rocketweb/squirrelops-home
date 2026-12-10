import Foundation

/// What the app shows while a paired sensor is not answering: the first
/// connection attempt, a sensor on this Mac that is still starting (after an
/// update or a restart it migrates its database and restores its decoys and
/// fake hosts before it listens), one that has not answered for the startup
/// window, or a sensor on another Mac that cannot be reached.
///
/// The sensor publishes nothing until its API listens, so this reports what
/// the app knows: how long it has been waiting. It never estimates time left.
public struct SensorWaitStatus: Equatable, Sendable {
    public enum Kind: Equatable, Sendable {
        case connecting
        case localStarting
        case localNotResponding
        case remoteUnreachable
    }

    public let kind: Kind
    /// Seconds since the first failed attempt of this outage; nil before one.
    public let elapsedSeconds: Int?

    public init(kind: Kind, elapsedSeconds: Int?) {
        self.kind = kind
        self.elapsedSeconds = elapsedSeconds
    }

    /// The panel for a connection state, or nil when the sensor answered
    /// (usable) or answered with a terminal problem (re-pair, incompatible),
    /// which have their own banners.
    public static func make(
        state: ConnectionState,
        waitStartedAt: Date?,
        now: Date,
        isLocalSensor: Bool
    ) -> SensorWaitStatus? {
        switch state {
        case .connected, .syncing, .live, .authFailed, .incompatible:
            return nil
        case .disconnected, .connecting:
            break
        }
        guard let waitStartedAt else {
            return SensorWaitStatus(kind: .connecting, elapsedSeconds: nil)
        }
        let elapsed = max(0, Int(now.timeIntervalSince(waitStartedAt)))
        guard isLocalSensor else {
            return SensorWaitStatus(kind: .remoteUnreachable, elapsedSeconds: elapsed)
        }
        let kind: Kind = elapsed >= LocalSensorStartupPolicy.automaticRetryWindowSeconds
            ? .localNotResponding : .localStarting
        return SensorWaitStatus(kind: kind, elapsedSeconds: elapsed)
    }

    /// True when the pairing points at this Mac.
    public static func isLocal(_ baseURL: URL) -> Bool {
        guard let host = baseURL.host(percentEncoded: false)?.lowercased() else { return false }
        return ["127.0.0.1", "localhost", "::1", "[::1]"].contains(host)
    }

    public var title: String {
        switch kind {
        case .connecting: return "Connecting to the sensor"
        case .localStarting: return "The sensor is starting"
        case .localNotResponding: return "The sensor is not responding"
        case .remoteUnreachable: return "Waiting for the sensor"
        }
    }

    public var menuBarText: String {
        switch kind {
        case .connecting: return "Connecting to Sensor"
        case .localStarting: return "Sensor Starting"
        case .localNotResponding: return "Sensor Not Responding"
        case .remoteUnreachable: return "Sensor Disconnected"
        }
    }

    public func message(sensorName: String) -> String {
        switch kind {
        case .connecting:
            return "Checking that \(sensorName) is answering."
        case .localStarting:
            return "Before it accepts connections, the sensor finishes any database update and restores its decoys and fake hosts. After an update or a restart this can take several minutes, longer with many fake hosts or a long alert history. The app connects on its own as soon as the sensor is ready."
        case .localNotResponding:
            return "The sensor on this Mac has not accepted a connection for 20 minutes, so it may have stopped while starting. See Troubleshooting in Help. The app keeps trying."
        case .remoteUnreachable:
            return "The app cannot reach \(sensorName). If the sensor was just updated or restarted, it can take several minutes to come back. The app tries again every 30 seconds."
        }
    }

    /// "Waiting 3:12", or nil before the first failed attempt.
    public var elapsedText: String? {
        guard let elapsedSeconds else { return nil }
        return String(format: "Waiting %d:%02d", elapsedSeconds / 60, elapsedSeconds % 60)
    }
}
