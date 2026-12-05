import Foundation
import IOKit
import IOKit.hid

// Real FIDO HID devices through IOKit.
//
// Verified on macOS before this was written: an unsandboxed, ad-hoc or
// Developer ID signed app can open a security key's FIDO interface (usage
// page 0xF1D0, usage 0x01, CTAP 2.1 section 11.2.8.2) with IOHIDManager and
// exchange CTAPHID reports without an entitlement or a TCC prompt. Apple's
// AuthenticationServices security-key API is not used because it binds
// credentials to an associated web domain, which this local app has none of.

/// Enumerates FIDO HID interfaces on demand. Each enumeration uses a new
/// IOHIDManager, as libfido2 does: a manager that is never scheduled on a run
/// loop does not service device arrival and removal, so a long-lived one
/// would miss a key inserted after launch. Callers poll while they wait.
final class IOKitFIDODeviceSource: FIDODeviceSource, @unchecked Sendable {
    static let shared = IOKitFIDODeviceSource()

    private let lock = NSLock()
    private var known: [UInt64: IOHIDDevice] = [:]

    private static func makeManager() -> IOHIDManager {
        let manager = IOHIDManagerCreate(kCFAllocatorDefault, IOOptionBits(kIOHIDOptionsTypeNone))
        let matching: [String: Any] = [
            kIOHIDPrimaryUsagePageKey: CTAPHID.usagePage,
            kIOHIDPrimaryUsageKey: CTAPHID.usage,
        ]
        IOHIDManagerSetDeviceMatching(manager, matching as CFDictionary)
        return manager
    }

    func devices() -> [FIDODeviceDescriptor] {
        let manager = Self.makeManager()
        return lock.withLock {
            guard let set = IOHIDManagerCopyDevices(manager) as? Set<IOHIDDevice> else {
                known = [:]
                return []
            }
            var current: [UInt64: IOHIDDevice] = [:]
            var descriptors: [FIDODeviceDescriptor] = []
            for device in set {
                let service = IOHIDDeviceGetService(device)
                var entryID: UInt64 = 0
                guard service != IO_OBJECT_NULL,
                      IORegistryEntryGetRegistryEntryID(service, &entryID) == KERN_SUCCESS else {
                    continue
                }
                current[entryID] = device
                descriptors.append(FIDODeviceDescriptor(
                    id: entryID,
                    name: Self.property(device, kIOHIDProductKey) as? String,
                    vendorID: Self.property(device, kIOHIDVendorIDKey) as? Int,
                    productID: Self.property(device, kIOHIDProductIDKey) as? Int
                ))
            }
            known = current
            return descriptors.sorted { $0.id < $1.id }
        }
    }

    func open(_ descriptor: FIDODeviceDescriptor) throws -> any FIDOHIDConnection {
        let device: IOHIDDevice? = lock.withLock { known[descriptor.id] }
        guard let device else { throw FIDOTransportError.deviceRemoved }
        return try IOKitHIDConnection(device: device, thread: HIDRunLoopThread.shared)
    }

    private static func property(_ device: IOHIDDevice, _ key: String) -> Any? {
        IOHIDDeviceGetProperty(device, key as CFString)
    }
}

/// One opened FIDO HID interface. Input reports arrive on the shared HID
/// run loop thread and are queued for async readers.
final class IOKitHIDConnection: FIDOHIDConnection, HIDReportQueueBacked, @unchecked Sendable {
    let reportQueue = HIDReportQueue()

    private let device: IOHIDDevice
    private let thread: HIDRunLoopThread
    private let inputBuffer: UnsafeMutablePointer<UInt8>
    private let lock = NSLock()
    private var closed = false
    private var retainedSelf: Unmanaged<IOKitHIDConnection>?

    init(device: IOHIDDevice, thread: HIDRunLoopThread) throws {
        self.device = device
        self.thread = thread
        inputBuffer = .allocate(capacity: CTAPHID.reportSize)
        inputBuffer.initialize(repeating: 0, count: CTAPHID.reportSize)

        let status = IOHIDDeviceOpen(device, IOOptionBits(kIOHIDOptionsTypeNone))
        guard status == kIOReturnSuccess else {
            inputBuffer.deallocate()
            throw FIDOTransportError.openFailed(status)
        }

        // The callbacks hold an unretained context, so keep this object
        // alive until `close` has unscheduled them.
        let retained = Unmanaged.passRetained(self)
        retainedSelf = retained
        let context = retained.toOpaque()
        let buffer = inputBuffer
        thread.performAndWait {
            IOHIDDeviceRegisterInputReportCallback(
                device, buffer, CTAPHID.reportSize, ioKitInputReportCallback, context
            )
            IOHIDDeviceRegisterRemovalCallback(device, ioKitRemovalCallback, context)
            IOHIDDeviceScheduleWithRunLoop(device, CFRunLoopGetCurrent(), CFRunLoopMode.defaultMode.rawValue)
        }
    }

    deinit {
        inputBuffer.deallocate()
    }

    func write(_ report: Data) throws {
        guard report.count == CTAPHID.reportSize else { throw CTAPHIDError.malformedReport }
        guard !lock.withLock({ closed }) else { throw FIDOTransportError.deviceRemoved }
        // FIDO interfaces have no report IDs, so the report goes out as is
        // with report ID 0.
        let status = report.withUnsafeBytes { bytes in
            IOHIDDeviceSetReport(
                device, kIOHIDReportTypeOutput, 0,
                bytes.bindMemory(to: UInt8.self).baseAddress!, report.count
            )
        }
        guard status == kIOReturnSuccess else {
            if status == kIOReturnNotAttached || status == kIOReturnNoDevice {
                throw FIDOTransportError.deviceRemoved
            }
            throw FIDOTransportError.writeFailed(status)
        }
    }

    func read(timeout: Duration) async throws -> Data {
        try await reportQueue.next(timeout: timeout)
    }

    func close() {
        let retained: Unmanaged<IOKitHIDConnection>? = lock.withLock {
            guard !closed else { return nil }
            closed = true
            defer { retainedSelf = nil }
            return retainedSelf
        }
        guard let retained else { return }
        let device = self.device
        let buffer = inputBuffer
        thread.performAndWait {
            IOHIDDeviceUnscheduleFromRunLoop(device, CFRunLoopGetCurrent(), CFRunLoopMode.defaultMode.rawValue)
            IOHIDDeviceRegisterInputReportCallback(device, buffer, CTAPHID.reportSize, nil, nil)
            IOHIDDeviceRegisterRemovalCallback(device, nil, nil)
            IOHIDDeviceClose(device, IOOptionBits(kIOHIDOptionsTypeNone))
        }
        reportQueue.fail(FIDOTransportError.deviceRemoved)
        retained.release()
    }

    fileprivate func received(_ report: UnsafeMutablePointer<UInt8>, length: Int) {
        reportQueue.push(Data(bytes: report, count: length))
    }

    fileprivate func removed() {
        reportQueue.fail(FIDOTransportError.deviceRemoved)
    }
}

private func ioKitInputReportCallback(
    context: UnsafeMutableRawPointer?,
    result: IOReturn,
    sender: UnsafeMutableRawPointer?,
    type: IOHIDReportType,
    reportID: UInt32,
    report: UnsafeMutablePointer<UInt8>,
    reportLength: CFIndex
) {
    guard let context, result == kIOReturnSuccess else { return }
    Unmanaged<IOKitHIDConnection>.fromOpaque(context).takeUnretainedValue()
        .received(report, length: reportLength)
}

private func ioKitRemovalCallback(
    context: UnsafeMutableRawPointer?,
    result: IOReturn,
    sender: UnsafeMutableRawPointer?
) {
    guard let context else { return }
    Unmanaged<IOKitHIDConnection>.fromOpaque(context).takeUnretainedValue().removed()
}

/// A dedicated thread running a CFRunLoop for HID callbacks, so they never
/// depend on the main run loop (which can be busy with UI or modal panels).
final class HIDRunLoopThread: Thread, @unchecked Sendable {
    static let shared: HIDRunLoopThread = {
        let thread = HIDRunLoopThread()
        thread.name = "SquirrelOps FIDO HID"
        thread.qualityOfService = .userInitiated
        thread.start()
        thread.ready.wait()
        return thread
    }()

    private let ready = DispatchSemaphore(value: 0)
    private var runLoop: CFRunLoop?

    override func main() {
        runLoop = CFRunLoopGetCurrent()
        // A distant timer keeps the run loop alive when no device is scheduled.
        let keepAlive = CFRunLoopTimerCreateWithHandler(
            kCFAllocatorDefault, .greatestFiniteMagnitude, 0, 0, 0
        ) { _ in }
        CFRunLoopAddTimer(runLoop, keepAlive, .defaultMode)
        ready.signal()
        while !isCancelled {
            CFRunLoopRunInMode(.defaultMode, 60, false)
        }
    }

    /// Run `block` on the HID thread and wait for it.
    func performAndWait(_ block: @escaping () -> Void) {
        if Thread.current === self {
            block()
            return
        }
        guard let runLoop else { return }
        let done = DispatchSemaphore(value: 0)
        CFRunLoopPerformBlock(runLoop, CFRunLoopMode.defaultMode.rawValue) {
            block()
            done.signal()
        }
        CFRunLoopWakeUp(runLoop)
        done.wait()
    }
}
