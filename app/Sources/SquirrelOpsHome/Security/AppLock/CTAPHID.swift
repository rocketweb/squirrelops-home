import Foundation
import Security

// CTAPHID: the USB HID transport for CTAP2 (CTAP 2.1 section 11.2).
//
// Every report is 64 bytes. A message is one initialization packet
// (CID[4] CMD[1] BCNTH[1] BCNTL[1] DATA[57]) followed by up to 128
// continuation packets (CID[4] SEQ[1] DATA[59]), section 11.2.4, so the
// largest message is 64 - 7 + 128 * (64 - 5) = 7609 bytes.

enum CTAPHID {
    static let reportSize = 64
    static let initializationDataSize = reportSize - 7
    static let continuationDataSize = reportSize - 5
    static let maximumMessageSize = initializationDataSize + 128 * continuationDataSize

    /// Section 11.2.3: 0xffffffff is reserved for broadcast commands.
    static let broadcastChannel: UInt32 = 0xFFFF_FFFF

    /// HID usage page and usage for FIDO devices, section 11.2.8.2.
    static let usagePage = 0xF1D0
    static let usage = 0x01

    /// Section 11.2.9. Values are sent with bit 7 set in an initialization packet.
    enum Command: UInt8, Sendable {
        case ping = 0x01
        case msg = 0x03
        case lock = 0x04
        case initialize = 0x06
        case wink = 0x08
        case cbor = 0x10
        case cancel = 0x11
        case keepalive = 0x3B
        case error = 0x3F
    }

    /// Section 11.2.9.1.3: CTAPHID_INIT response capability flags.
    enum Capability {
        static let wink: UInt8 = 0x01
        static let cbor: UInt8 = 0x04
        static let noMsg: UInt8 = 0x08
    }

    /// Section 11.2.9.1.6: CTAPHID_ERROR codes.
    enum ErrorCode {
        static let invalidCommand: UInt8 = 0x01
        static let invalidParameter: UInt8 = 0x02
        static let invalidLength: UInt8 = 0x03
        static let invalidSequence: UInt8 = 0x04
        static let messageTimeout: UInt8 = 0x05
        static let channelBusy: UInt8 = 0x06
        static let lockRequired: UInt8 = 0x0A
        static let invalidChannel: UInt8 = 0x0B
        static let other: UInt8 = 0x7F
    }

    /// Split a message into 64-byte reports, zero padded.
    static func fragment(channel: UInt32, command: UInt8, payload: Data) throws -> [Data] {
        guard payload.count <= maximumMessageSize else { throw CTAPHIDError.messageTooLarge }
        let cid: [UInt8] = [
            UInt8(channel >> 24), UInt8((channel >> 16) & 0xFF),
            UInt8((channel >> 8) & 0xFF), UInt8(channel & 0xFF),
        ]
        let bytes = [UInt8](payload)
        var reports: [Data] = []

        var first = cid
        first.append(command | 0x80)
        first.append(UInt8(bytes.count >> 8))
        first.append(UInt8(bytes.count & 0xFF))
        let firstChunk = min(bytes.count, initializationDataSize)
        first.append(contentsOf: bytes[0..<firstChunk])
        first.append(contentsOf: [UInt8](repeating: 0, count: reportSize - first.count))
        reports.append(Data(first))

        var offset = firstChunk
        var sequence: UInt8 = 0
        while offset < bytes.count {
            var packet = cid
            packet.append(sequence)
            let chunk = min(bytes.count - offset, continuationDataSize)
            packet.append(contentsOf: bytes[offset..<(offset + chunk)])
            packet.append(contentsOf: [UInt8](repeating: 0, count: reportSize - packet.count))
            reports.append(Data(packet))
            offset += chunk
            sequence += 1
        }
        return reports
    }

    static func channel(of report: Data) -> UInt32 {
        let start = report.startIndex
        return UInt32(report[start]) << 24 | UInt32(report[start + 1]) << 16
            | UInt32(report[start + 2]) << 8 | UInt32(report[start + 3])
    }
}

struct CTAPHIDMessage: Equatable, Sendable {
    /// The command without bit 7.
    let command: UInt8
    let payload: Data
}

enum CTAPHIDError: Error, Equatable, Sendable {
    case malformedReport
    case messageTooLarge
    case unexpectedSequence
    case unexpectedContinuation
    case interruptedMessage
    case unexpectedCommand(UInt8)
    case device(code: UInt8)
    case cborNotSupported
    case notOpen
    case busy
    case timeout
}

enum FIDOTransportError: Error, Equatable, Sendable {
    case deviceRemoved
    case timeout
    case openFailed(Int32)
    case writeFailed(Int32)
}

/// Keepalive status bytes, CTAP 2.1 section 11.2.9.1.7.
enum CTAPHIDKeepaliveStatus: Equatable, Sendable {
    case processing
    case userPresenceNeeded
    case other(UInt8)

    init(_ byte: UInt8) {
        switch byte {
        case 1: self = .processing
        case 2: self = .userPresenceNeeded
        default: self = .other(byte)
        }
    }
}

/// Rebuild one message on one channel from a stream of input reports.
struct CTAPHIDReassembler {
    let channel: UInt32
    private var command: UInt8?
    private var expectedLength = 0
    private var buffer = Data()
    private var nextSequence: UInt8 = 0

    init(channel: UInt32) {
        self.channel = channel
    }

    /// Returns a complete message, or nil when more packets are needed or the
    /// report belongs to another channel.
    mutating func consume(_ report: Data) throws -> CTAPHIDMessage? {
        guard report.count == CTAPHID.reportSize else { throw CTAPHIDError.malformedReport }
        let bytes = [UInt8](report)
        guard CTAPHID.channel(of: report) == channel else { return nil }

        if bytes[4] & 0x80 != 0 {
            guard command == nil else { throw CTAPHIDError.interruptedMessage }
            let length = Int(bytes[5]) << 8 | Int(bytes[6])
            guard length <= CTAPHID.maximumMessageSize else { throw CTAPHIDError.messageTooLarge }
            let chunk = min(length, CTAPHID.initializationDataSize)
            let first = Data(bytes[7..<(7 + chunk)])
            if chunk == length {
                return CTAPHIDMessage(command: bytes[4] & 0x7F, payload: first)
            }
            command = bytes[4] & 0x7F
            expectedLength = length
            buffer = first
            nextSequence = 0
            return nil
        }

        guard let command else { throw CTAPHIDError.unexpectedContinuation }
        guard bytes[4] == nextSequence else { throw CTAPHIDError.unexpectedSequence }
        let chunk = min(expectedLength - buffer.count, CTAPHID.continuationDataSize)
        buffer.append(contentsOf: bytes[5..<(5 + chunk)])
        nextSequence += 1
        guard buffer.count == expectedLength else { return nil }
        let message = CTAPHIDMessage(command: command, payload: buffer)
        self.command = nil
        buffer = Data()
        return message
    }
}

/// One open FIDO HID device. Implementations must make `write` and `close`
/// safe to call from any thread, because CTAPHID_CANCEL is written from a
/// task-cancellation handler.
protocol FIDOHIDConnection: AnyObject, Sendable {
    func write(_ report: Data) throws
    func read(timeout: Duration) async throws -> Data
    func close()
}

/// Thread-safe buffer between a HID input-report callback and async readers.
final class HIDReportQueue: @unchecked Sendable {
    private static let capacity = 512

    private let lock = NSLock()
    private var buffered: [Data] = []
    private var failure: (any Error)?
    private var waiter: (id: UInt64, continuation: CheckedContinuation<Data, any Error>)?
    private var nextWaiterID: UInt64 = 0

    func push(_ report: Data) {
        let continuation: CheckedContinuation<Data, any Error>? = lock.withLock {
            guard failure == nil else { return nil }
            if let waiter {
                self.waiter = nil
                return waiter.continuation
            }
            if buffered.count < Self.capacity {
                buffered.append(report)
            }
            return nil
        }
        continuation?.resume(returning: report)
    }

    func fail(_ error: any Error) {
        let continuation: CheckedContinuation<Data, any Error>? = lock.withLock {
            if failure == nil { failure = error }
            buffered.removeAll()
            defer { waiter = nil }
            return waiter?.continuation
        }
        continuation?.resume(throwing: error)
    }

    /// Discard reports left over from an earlier exchange.
    func discardBuffered() {
        lock.withLock { buffered.removeAll() }
    }

    func next(timeout: Duration) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            enum Outcome {
                case ready(Result<Data, any Error>)
                case waiting(UInt64)
            }
            let outcome: Outcome = lock.withLock {
                if !buffered.isEmpty { return .ready(.success(buffered.removeFirst())) }
                if let failure { return .ready(.failure(failure)) }
                if waiter != nil { return .ready(.failure(CTAPHIDError.busy)) }
                nextWaiterID &+= 1
                waiter = (nextWaiterID, continuation)
                return .waiting(nextWaiterID)
            }
            switch outcome {
            case .ready(let result):
                continuation.resume(with: result)
            case .waiting(let id):
                Task { [weak self] in
                    try? await Task.sleep(for: timeout)
                    self?.expire(id)
                }
            }
        }
    }

    private func expire(_ id: UInt64) {
        let continuation: CheckedContinuation<Data, any Error>? = lock.withLock {
            guard let waiter, waiter.id == id else { return nil }
            self.waiter = nil
            return waiter.continuation
        }
        continuation?.resume(throwing: FIDOTransportError.timeout)
    }
}

struct CTAPHIDDeviceInfo: Equatable, Sendable {
    let channel: UInt32
    let protocolVersion: UInt8
    let majorVersion: UInt8
    let minorVersion: UInt8
    let buildVersion: UInt8
    let capabilities: UInt8

    var supportsCBOR: Bool { capabilities & CTAPHID.Capability.cbor != 0 }
    var supportsWink: Bool { capabilities & CTAPHID.Capability.wink != 0 }
}

/// A CTAPHID channel on one device: allocation, request/response, keepalive,
/// errors, timeouts, and cancellation.
actor CTAPHIDChannel {
    /// How long to wait for the authenticator's reply to CTAPHID_CANCEL.
    static let cancelDrainWindow: Duration = .milliseconds(500)
    /// Read slice, so cancellation and deadlines are noticed promptly.
    private static let pollSlice: Duration = .milliseconds(200)
    private static let channelBusyRetries = 5

    nonisolated let connection: any FIDOHIDConnection
    private(set) var info: CTAPHIDDeviceInfo?
    private var inTransaction = false

    init(connection: any FIDOHIDConnection) {
        self.connection = connection
    }

    /// CTAPHID_INIT on the broadcast channel, section 11.2.9.1.3.
    func open(timeout: Duration = .seconds(2)) async throws -> CTAPHIDDeviceInfo {
        guard !inTransaction else { throw CTAPHIDError.busy }
        inTransaction = true
        defer { inTransaction = false }

        discardBuffered()
        let nonce = try Self.randomBytes(8)
        for report in try CTAPHID.fragment(
            channel: CTAPHID.broadcastChannel,
            command: CTAPHID.Command.initialize.rawValue,
            payload: nonce
        ) {
            try connection.write(report)
        }

        let deadline = ContinuousClock.now + timeout
        var reassembler = CTAPHIDReassembler(channel: CTAPHID.broadcastChannel)
        while ContinuousClock.now < deadline {
            let report: Data
            do {
                report = try await connection.read(timeout: min(Self.pollSlice, deadline - .now))
            } catch FIDOTransportError.timeout {
                continue
            }
            let message: CTAPHIDMessage?
            do {
                message = try reassembler.consume(report)
            } catch {
                reassembler = CTAPHIDReassembler(channel: CTAPHID.broadcastChannel)
                continue
            }
            guard let message,
                  message.command == CTAPHID.Command.initialize.rawValue,
                  message.payload.count >= 17,
                  message.payload.prefix(8) == nonce else {
                continue
            }
            let payload = [UInt8](message.payload)
            let channel = UInt32(payload[8]) << 24 | UInt32(payload[9]) << 16
                | UInt32(payload[10]) << 8 | UInt32(payload[11])
            guard channel != 0, channel != CTAPHID.broadcastChannel else {
                throw CTAPHIDError.malformedReport
            }
            let deviceInfo = CTAPHIDDeviceInfo(
                channel: channel,
                protocolVersion: payload[12],
                majorVersion: payload[13],
                minorVersion: payload[14],
                buildVersion: payload[15],
                capabilities: payload[16]
            )
            guard deviceInfo.supportsCBOR else { throw CTAPHIDError.cborNotSupported }
            info = deviceInfo
            return deviceInfo
        }
        throw CTAPHIDError.timeout
    }

    /// Send one request and wait for its response.
    ///
    /// KEEPALIVE packets are reported to `onKeepalive` and do not end the
    /// transaction (section 11.2.9.1.7). On timeout or task cancellation the
    /// authenticator is sent CTAPHID_CANCEL (section 11.2.9.1.5); for
    /// cancellation the CTAP2_ERR_KEEPALIVE_CANCEL reply is drained before
    /// `CancellationError` is thrown.
    func transact(
        command: CTAPHID.Command,
        payload: Data,
        timeout: Duration,
        onKeepalive: @escaping @Sendable (CTAPHIDKeepaliveStatus) -> Void
    ) async throws -> Data {
        guard !inTransaction else { throw CTAPHIDError.busy }
        guard let info else { throw CTAPHIDError.notOpen }
        inTransaction = true
        defer { inTransaction = false }

        var busyRetries = 0
        while true {
            do {
                return try await exchange(
                    channel: info.channel,
                    command: command,
                    payload: payload,
                    timeout: timeout,
                    onKeepalive: onKeepalive
                )
            } catch CTAPHIDError.device(code: CTAPHID.ErrorCode.channelBusy)
                where busyRetries < Self.channelBusyRetries {
                busyRetries += 1
                try await Task.sleep(for: .milliseconds(100))
            }
        }
    }

    private func exchange(
        channel: UInt32,
        command: CTAPHID.Command,
        payload: Data,
        timeout: Duration,
        onKeepalive: @escaping @Sendable (CTAPHIDKeepaliveStatus) -> Void
    ) async throws -> Data {
        discardBuffered()
        let cancelReport = try CTAPHID.fragment(
            channel: channel,
            command: CTAPHID.Command.cancel.rawValue,
            payload: Data()
        )[0]
        let cancellation = CancellationMark()
        let connection = self.connection

        return try await withTaskCancellationHandler {
            // Already cancelled: do not start a request the key would then
            // wait on for a touch.
            if cancellation.instant != nil { throw CancellationError() }
            for report in try CTAPHID.fragment(channel: channel, command: command.rawValue, payload: payload) {
                try connection.write(report)
            }
            let deadline = ContinuousClock.now + timeout
            var reassembler = CTAPHIDReassembler(channel: channel)
            while true {
                let now = ContinuousClock.now
                if let cancelledAt = cancellation.instant,
                   now >= cancelledAt + Self.cancelDrainWindow {
                    throw CancellationError()
                }
                if cancellation.instant == nil, now >= deadline {
                    try? connection.write(cancelReport)
                    await drainCancelReply(channel: channel)
                    throw CTAPHIDError.timeout
                }
                let report: Data
                do {
                    report = try await connection.read(timeout: Self.pollSlice)
                } catch FIDOTransportError.timeout {
                    continue
                }
                guard let message = try reassembler.consume(report) else { continue }
                switch message.command {
                case CTAPHID.Command.keepalive.rawValue:
                    if cancellation.instant == nil, let status = message.payload.first {
                        onKeepalive(CTAPHIDKeepaliveStatus(status))
                    }
                case CTAPHID.Command.error.rawValue:
                    if cancellation.instant != nil { throw CancellationError() }
                    throw CTAPHIDError.device(code: message.payload.first ?? CTAPHID.ErrorCode.other)
                case command.rawValue:
                    if cancellation.instant != nil { throw CancellationError() }
                    return message.payload
                default:
                    throw CTAPHIDError.unexpectedCommand(message.command)
                }
            }
        } onCancel: {
            if cancellation.mark() {
                try? connection.write(cancelReport)
            }
        }
    }

    /// After a timeout-driven CANCEL, read until the authenticator answers so
    /// its reply cannot be mistaken for the next transaction's response.
    private func drainCancelReply(channel: UInt32) async {
        let deadline = ContinuousClock.now + Self.cancelDrainWindow
        var reassembler = CTAPHIDReassembler(channel: channel)
        while ContinuousClock.now < deadline {
            guard let report = try? await connection.read(timeout: min(Self.pollSlice, deadline - .now)) else {
                continue
            }
            guard let message = try? reassembler.consume(report) else {
                reassembler = CTAPHIDReassembler(channel: channel)
                continue
            }
            if message.command != CTAPHID.Command.keepalive.rawValue {
                return
            }
        }
    }

    private nonisolated func discardBuffered() {
        if let queued = connection as? any HIDReportQueueBacked {
            queued.reportQueue.discardBuffered()
        }
    }

    static func randomBytes(_ count: Int) throws -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else { throw FIDOTransportError.writeFailed(status) }
        return Data(bytes)
    }
}

/// Connections that buffer input through a `HIDReportQueue` expose it so a
/// new exchange can drop stale reports first.
protocol HIDReportQueueBacked {
    var reportQueue: HIDReportQueue { get }
}

/// Records the first cancellation instant; safe across threads.
private final class CancellationMark: @unchecked Sendable {
    private let lock = NSLock()
    private var _instant: ContinuousClock.Instant?

    var instant: ContinuousClock.Instant? { lock.withLock { _instant } }

    /// Returns true for the first caller only.
    func mark() -> Bool {
        lock.withLock {
            guard _instant == nil else { return false }
            _instant = .now
            return true
        }
    }
}
