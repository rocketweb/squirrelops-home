import Foundation
import Testing

@testable import SquirrelOpsHome

/// CTAPHID framing per CTAP 2.1 section 11.2.4 and the channel behaviour of
/// sections 11.2.9.1.3 (INIT), 11.2.9.1.5 (CANCEL), 11.2.9.1.6 (ERROR), and
/// 11.2.9.1.7 (KEEPALIVE).
@Suite("CTAPHID transport")
struct CTAPHIDTests {
    private let channel: UInt32 = 0x0102_0304

    // MARK: Framing

    @Test("A short message fits one zero-padded initialization packet")
    func singlePacket() throws {
        let reports = try CTAPHID.fragment(channel: channel, command: 0x10, payload: Data([0x04]))
        #expect(reports.count == 1)
        let bytes = [UInt8](reports[0])
        #expect(bytes.count == 64)
        #expect(Array(bytes[0..<7]) == [0x01, 0x02, 0x03, 0x04, 0x90, 0x00, 0x01])
        #expect(bytes[7] == 0x04)
        #expect(bytes[8...].allSatisfy { $0 == 0 })
    }

    @Test("Payload boundaries split into continuation packets with increasing SEQ")
    func continuationPackets() throws {
        #expect(try CTAPHID.fragment(channel: channel, command: 0x10, payload: Data(count: 57)).count == 1)
        #expect(try CTAPHID.fragment(channel: channel, command: 0x10, payload: Data(count: 58)).count == 2)
        #expect(try CTAPHID.fragment(channel: channel, command: 0x10, payload: Data(count: 57 + 59)).count == 2)
        #expect(try CTAPHID.fragment(channel: channel, command: 0x10, payload: Data(count: 57 + 59 + 1)).count == 3)

        let payload = Data((0..<300).map { UInt8($0 & 0xFF) })
        let reports = try CTAPHID.fragment(channel: channel, command: 0x10, payload: payload)
        #expect(reports.count == 6)
        for (index, report) in reports.enumerated().dropFirst() {
            #expect(report[4] == UInt8(index - 1))
            #expect(report.prefix(4) == Data([0x01, 0x02, 0x03, 0x04]))
        }
        var reassembler = CTAPHIDReassembler(channel: channel)
        var result: CTAPHIDMessage?
        for report in reports {
            result = try reassembler.consume(report)
        }
        #expect(result == CTAPHIDMessage(command: 0x10, payload: payload))
    }

    @Test("The maximum message size is 7609 bytes")
    func maximumMessage() throws {
        #expect(CTAPHID.maximumMessageSize == 7609)
        let reports = try CTAPHID.fragment(channel: channel, command: 0x10, payload: Data(count: 7609))
        #expect(reports.count == 129)
        #expect(reports.last?[4] == 127)
        #expect(throws: CTAPHIDError.self) {
            _ = try CTAPHID.fragment(channel: channel, command: 0x10, payload: Data(count: 7610))
        }
    }

    @Test("Reassembly ignores other channels and rejects out-of-order sequence numbers")
    func reassemblyRules() throws {
        let payload = Data(repeating: 0xAA, count: 120)
        let reports = try CTAPHID.fragment(channel: channel, command: 0x10, payload: payload)
        let foreign = try CTAPHID.fragment(channel: 0x0909_0909, command: 0x10, payload: Data([1, 2]))

        var reassembler = CTAPHIDReassembler(channel: channel)
        #expect(try reassembler.consume(reports[0]) == nil)
        #expect(try reassembler.consume(foreign[0]) == nil)
        #expect(try reassembler.consume(reports[1]) == nil)
        #expect(try reassembler.consume(reports[2]) == CTAPHIDMessage(command: 0x10, payload: payload))

        var outOfOrder = CTAPHIDReassembler(channel: channel)
        _ = try outOfOrder.consume(reports[0])
        #expect(throws: CTAPHIDError.unexpectedSequence) {
            _ = try outOfOrder.consume(reports[2])
        }

        var orphan = CTAPHIDReassembler(channel: channel)
        #expect(throws: CTAPHIDError.unexpectedContinuation) {
            _ = try orphan.consume(reports[1])
        }

        var interrupted = CTAPHIDReassembler(channel: channel)
        _ = try interrupted.consume(reports[0])
        #expect(throws: CTAPHIDError.interruptedMessage) {
            _ = try interrupted.consume(reports[0])
        }
    }

    @Test("Reports of the wrong size and oversized declared lengths are rejected")
    func malformedReports() throws {
        var reassembler = CTAPHIDReassembler(channel: channel)
        #expect(throws: CTAPHIDError.malformedReport) {
            _ = try reassembler.consume(Data(count: 10))
        }
        var oversized = [UInt8](repeating: 0, count: 64)
        oversized[0...3] = [0x01, 0x02, 0x03, 0x04]
        oversized[4] = 0x90
        oversized[5] = 0x1D
        oversized[6] = 0xBA // 7610
        #expect(throws: CTAPHIDError.messageTooLarge) {
            _ = try reassembler.consume(Data(oversized))
        }
    }

    // MARK: Channel

    @Test("INIT adopts the channel from the response that echoes our nonce")
    func initAllocatesChannel() async throws {
        let device = FakeFIDODevice()
        device.respond = { message, device in
            // A stale INIT answer for someone else's nonce arrives first.
            var stale = FakeFIDODevice.HostMessage(
                channel: message.channel, command: message.command,
                payload: Data(repeating: 0xEE, count: 8)
            )
            let decoy = FakeFIDODevice(assignedChannel: 0x0BAD_0BAD).initResponse(for: stale)
            stale = message
            return decoy + device.initResponse(for: stale)
        }
        let hid = CTAPHIDChannel(connection: device)
        let info = try await hid.open()
        #expect(info.channel == 0x0102_0304)
        #expect(info.supportsCBOR)
        #expect(info.protocolVersion == 2)
        #expect(device.hostMessages.first?.channel == CTAPHID.broadcastChannel)
        #expect(device.hostMessages.first?.payload.count == 8)
    }

    @Test("A device without the CBOR capability is refused")
    func refusesU2FOnly() async throws {
        let device = FakeFIDODevice()
        device.respond = { message, device in device.initResponse(for: message, capabilities: 0x01) }
        let hid = CTAPHIDChannel(connection: device)
        await #expect(throws: CTAPHIDError.cborNotSupported) {
            _ = try await hid.open()
        }
    }

    @Test("Keepalives are surfaced while waiting and the fragmented response is returned")
    func keepaliveThenResponse() async throws {
        let device = FakeFIDODevice()
        let body = Data((0..<400).map { UInt8($0 % 251) })
        device.answeringInit { message, device in
            device.keepalive(1) + device.keepalive(2) + device.keepalive(2) + device.cborResponse(status: 0, body: body)
        }
        let hid = CTAPHIDChannel(connection: device)
        _ = try await hid.open()
        let statuses = StatusRecorder()
        let response = try await hid.transact(
            command: .cbor, payload: Data([0x02]), timeout: .seconds(2)
        ) { status in statuses.append(status) }
        #expect(response == Data([0]) + body)
        #expect(statuses.values == [.processing, .userPresenceNeeded, .userPresenceNeeded])
        #expect(device.hostMessages.last?.channel == 0x0102_0304)
        #expect(device.hostMessages.last?.command == CTAPHID.Command.cbor.rawValue)
    }

    @Test("A CTAPHID ERROR reply surfaces its code")
    func errorReply() async throws {
        let device = FakeFIDODevice()
        device.answeringInit { _, device in device.hidError(0x03) }
        let hid = CTAPHIDChannel(connection: device)
        _ = try await hid.open()
        await #expect(throws: CTAPHIDError.device(code: 0x03)) {
            _ = try await hid.transact(command: .cbor, payload: Data([0x04]), timeout: .seconds(1)) { _ in }
        }
    }

    @Test("CHANNEL_BUSY is retried after a short delay")
    func channelBusyRetry() async throws {
        let device = FakeFIDODevice()
        let attempts = StatusRecorder()
        device.answeringInit { _, device in
            attempts.append(.processing)
            if attempts.values.count < 3 {
                return device.hidError(0x06)
            }
            return device.cborResponse(status: 0, body: Data([0xA0]))
        }
        let hid = CTAPHIDChannel(connection: device)
        _ = try await hid.open()
        let response = try await hid.transact(command: .cbor, payload: Data([0x04]), timeout: .seconds(2)) { _ in }
        #expect(response == Data([0x00, 0xA0]))
        #expect(attempts.values.count == 3)
    }

    @Test("A response for another command is a protocol error")
    func mismatchedCommand() async throws {
        let device = FakeFIDODevice()
        device.answeringInit { _, device in
            FakeFIDODevice.frame(channel: device.assignedChannel, command: 0x01, payload: Data([1]))
        }
        let hid = CTAPHIDChannel(connection: device)
        _ = try await hid.open()
        await #expect(throws: CTAPHIDError.unexpectedCommand(0x01)) {
            _ = try await hid.transact(command: .cbor, payload: Data([0x04]), timeout: .seconds(1)) { _ in }
        }
    }

    @Test("A silent device times out and is sent CTAPHID_CANCEL")
    func timeoutSendsCancel() async throws {
        let device = FakeFIDODevice()
        device.answeringInit { _, device in device.keepalive(2) }
        let hid = CTAPHIDChannel(connection: device)
        _ = try await hid.open()
        await #expect(throws: CTAPHIDError.timeout) {
            _ = try await hid.transact(command: .cbor, payload: Data([0x02]), timeout: .milliseconds(150)) { _ in }
        }
        #expect(device.hostMessages.last?.command == CTAPHID.Command.cancel.rawValue)
        #expect(device.hostMessages.last?.channel == 0x0102_0304)
        #expect(device.hostMessages.last?.payload.isEmpty == true)
    }

    @Test("Task cancellation sends CTAPHID_CANCEL and drains the KEEPALIVE_CANCEL reply")
    func taskCancellation() async throws {
        let device = FakeFIDODevice()
        device.answeringInit { message, device in
            if message.command == CTAPHID.Command.cancel.rawValue {
                return device.cborResponse(status: 0x2D)
            }
            return device.keepalive(2)
        }
        let hid = CTAPHIDChannel(connection: device)
        _ = try await hid.open()
        let task = Task {
            try await hid.transact(command: .cbor, payload: Data([0x02]), timeout: .seconds(10)) { _ in }
        }
        try await Task.sleep(for: .milliseconds(100))
        task.cancel()
        await #expect(throws: CancellationError.self) {
            _ = try await task.value
        }
        #expect(device.hostMessages.contains { $0.command == CTAPHID.Command.cancel.rawValue })
    }

    @Test("Unplugging the key mid-transaction fails with deviceRemoved")
    func unplug() async throws {
        let device = FakeFIDODevice()
        device.answeringInit { _, device in device.keepalive(2) }
        let hid = CTAPHIDChannel(connection: device)
        _ = try await hid.open()
        let task = Task {
            try await hid.transact(command: .cbor, payload: Data([0x02]), timeout: .seconds(10)) { _ in }
        }
        try await Task.sleep(for: .milliseconds(50))
        device.unplug()
        await #expect(throws: FIDOTransportError.deviceRemoved) {
            _ = try await task.value
        }
    }

    @Test("Concurrent transactions on one channel are refused rather than interleaved")
    func refusesConcurrentUse() async throws {
        let device = FakeFIDODevice()
        device.answeringInit { _, device in device.keepalive(2) }
        let hid = CTAPHIDChannel(connection: device)
        _ = try await hid.open()
        let first = Task {
            try await hid.transact(command: .cbor, payload: Data([0x02]), timeout: .milliseconds(300)) { _ in }
        }
        try await Task.sleep(for: .milliseconds(30))
        await #expect(throws: CTAPHIDError.busy) {
            _ = try await hid.transact(command: .cbor, payload: Data([0x04]), timeout: .seconds(1)) { _ in }
        }
        _ = try? await first.value
    }
}

final class StatusRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var _values: [CTAPHIDKeepaliveStatus] = []
    func append(_ value: CTAPHIDKeepaliveStatus) { lock.withLock { _values.append(value) } }
    var values: [CTAPHIDKeepaliveStatus] { lock.withLock { _values } }
}
