import Foundation

@testable import SquirrelOpsHome

/// An in-memory CTAPHID authenticator for transport and client tests.
///
/// Host writes are reassembled into messages and handed to `respond`, which
/// returns the reports the device should send back (already framed). Helpers
/// build common framed responses so tests can also inject malformed traffic.
final class FakeFIDODevice: FIDOHIDConnection, HIDReportQueueBacked, @unchecked Sendable {
    struct HostMessage: Equatable {
        let channel: UInt32
        let command: UInt8
        let payload: Data
    }

    private let lock = NSLock()
    let reportQueue = HIDReportQueue()
    private var pendingInit: (channel: UInt32, command: UInt8, length: Int, data: Data, sequence: UInt8)?
    private var _writtenReports: [Data] = []
    private var _hostMessages: [HostMessage] = []
    private var _closed = false

    /// Return the reports to deliver for one complete host message.
    var respond: (HostMessage, FakeFIDODevice) -> [Data] = { _, _ in [] }

    var writtenReports: [Data] { lock.withLock { _writtenReports } }
    var hostMessages: [HostMessage] { lock.withLock { _hostMessages } }
    var isClosed: Bool { lock.withLock { _closed } }

    let assignedChannel: UInt32

    init(assignedChannel: UInt32 = 0x0102_0304) {
        self.assignedChannel = assignedChannel
    }

    // MARK: FIDOHIDConnection

    func write(_ report: Data) throws {
        precondition(report.count == CTAPHID.reportSize, "host wrote a short report")
        let message: HostMessage? = lock.withLock {
            _writtenReports.append(report)
            let bytes = [UInt8](report)
            let channel = UInt32(bytes[0]) << 24 | UInt32(bytes[1]) << 16 | UInt32(bytes[2]) << 8 | UInt32(bytes[3])
            if bytes[4] & 0x80 != 0 {
                let length = Int(bytes[5]) << 8 | Int(bytes[6])
                let data = Data(bytes[7..<min(64, 7 + length)])
                if data.count == length {
                    let complete = HostMessage(channel: channel, command: bytes[4] & 0x7F, payload: data)
                    _hostMessages.append(complete)
                    return complete
                }
                pendingInit = (channel, bytes[4] & 0x7F, length, data, 0)
                return nil
            }
            guard var pending = pendingInit, pending.channel == channel, bytes[4] == pending.sequence else {
                return nil
            }
            let needed = pending.length - pending.data.count
            pending.data.append(contentsOf: bytes[5..<(5 + min(59, needed))])
            pending.sequence += 1
            if pending.data.count == pending.length {
                pendingInit = nil
                let complete = HostMessage(channel: channel, command: pending.command, payload: pending.data)
                _hostMessages.append(complete)
                return complete
            }
            pendingInit = pending
            return nil
        }
        if let message {
            for report in respond(message, self) {
                reportQueue.push(report)
            }
        }
    }

    func read(timeout: Duration) async throws -> Data {
        try await reportQueue.next(timeout: timeout)
    }

    /// Closing a handle does not unplug the fake: the same device object is
    /// handed out again for the next session, as IOKit would reopen it.
    func close() {
        lock.withLock { _closed = true }
    }

    // MARK: Test controls

    func deliver(_ reports: [Data]) {
        for report in reports { reportQueue.push(report) }
    }

    func unplug() {
        reportQueue.fail(FIDOTransportError.deviceRemoved)
    }

    // MARK: Framing helpers

    static func frame(channel: UInt32, command: UInt8, payload: Data) -> [Data] {
        try! CTAPHID.fragment(channel: channel, command: command, payload: payload)
    }

    func initResponse(for message: HostMessage, capabilities: UInt8 = 0x05) -> [Data] {
        var payload = message.payload
        payload.append(contentsOf: [
            UInt8(assignedChannel >> 24), UInt8(assignedChannel >> 16 & 0xFF),
            UInt8(assignedChannel >> 8 & 0xFF), UInt8(assignedChannel & 0xFF),
        ])
        payload.append(contentsOf: [2, 5, 7, 1, capabilities])
        return Self.frame(channel: CTAPHID.broadcastChannel, command: CTAPHID.Command.initialize.rawValue, payload: payload)
    }

    func keepalive(_ status: UInt8) -> [Data] {
        Self.frame(channel: assignedChannel, command: CTAPHID.Command.keepalive.rawValue, payload: Data([status]))
    }

    func cborResponse(status: UInt8, body: Data = Data()) -> [Data] {
        Self.frame(channel: assignedChannel, command: CTAPHID.Command.cbor.rawValue, payload: Data([status]) + body)
    }

    func hidError(_ code: UInt8) -> [Data] {
        Self.frame(channel: assignedChannel, command: CTAPHID.Command.error.rawValue, payload: Data([code]))
    }

    /// Answer INIT on the broadcast channel automatically, then defer to `handler`.
    func answeringInit(_ handler: @escaping (HostMessage, FakeFIDODevice) -> [Data]) {
        respond = { message, device in
            if message.command == CTAPHID.Command.initialize.rawValue,
               message.channel == CTAPHID.broadcastChannel {
                return device.initResponse(for: message)
            }
            return handler(message, device)
        }
    }
}
