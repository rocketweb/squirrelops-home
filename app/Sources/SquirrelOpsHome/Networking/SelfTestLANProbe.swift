import Darwin
import Foundation

/// A TCP socket bound to an ephemeral local port before it connects.
///
/// "Test from this Mac" asks the sensor for a probe ticket naming the source
/// port it will connect from, so the port has to exist before the ticket is
/// requested. The probe then behaves like any client: connect, send a plain
/// `GET /`, read whatever comes back, close. The decoy cannot tell it apart.
public protocol SelfTestProbeSocket: Sendable {
    var localPort: Int { get }
    /// Connect to the decoy and complete one exchange. Throws only when the
    /// connection could not be made; the sensor's stage 1 reports that too.
    func exchange(host: String, port: Int) async throws
    func close()
}

public protocol SelfTestProbeSocketFactory: Sendable {
    func makeSocket() throws -> any SelfTestProbeSocket
}

public enum SelfTestProbeError: Error, Equatable, LocalizedError {
    case system(String, Int32)
    case invalidAddress(String)
    case timedOut
    case runInProgress

    public var errorDescription: String? {
        switch self {
        case .runInProgress:
            return "A Test from this Mac run is already in progress"
        case .system(let call, let code):
            return "\(call) failed: \(String(cString: strerror(code)))"
        case .invalidAddress(let address):
            return "The decoy address \(address) is not an IPv4 address"
        case .timedOut:
            return "The connection to the decoy timed out"
        }
    }
}

public struct BSDSelfTestProbeSocketFactory: SelfTestProbeSocketFactory {
    public init() {}

    public func makeSocket() throws -> any SelfTestProbeSocket {
        try BSDSelfTestProbeSocket()
    }
}

final class BSDSelfTestProbeSocket: SelfTestProbeSocket, @unchecked Sendable {
    private let fd: Int32
    private let lock = NSLock()
    private var closed = false
    let localPort: Int

    // Wi-Fi connections can take over five seconds. Leave time for the
    // exchange and result request within the sensor's ten-second ticket.
    static let connectTimeoutMilliseconds: Int32 = 6_000
    static let readTimeoutMilliseconds: Int32 = 2_000
    static let maxReadBytes = 65_536

    init() throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw SelfTestProbeError.system("socket", errno) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = 0
        address.sin_addr = in_addr(s_addr: INADDR_ANY)
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            let code = errno
            Darwin.close(fd)
            throw SelfTestProbeError.system("bind", code)
        }
        var local = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &local) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &length)
            }
        }
        guard named == 0 else {
            let code = errno
            Darwin.close(fd)
            throw SelfTestProbeError.system("getsockname", code)
        }
        self.fd = fd
        self.localPort = Int(UInt16(bigEndian: local.sin_port))
    }

    deinit { close() }

    func close() {
        lock.lock()
        defer { lock.unlock() }
        guard !closed else { return }
        closed = true
        Darwin.close(fd)
    }

    func exchange(host: String, port: Int) async throws {
        try await Task.detached(priority: .userInitiated) { [self] in
            try self.blockingExchange(host: host, port: port)
        }.value
    }

    private func blockingExchange(host: String, port: Int) throws {
        defer { close() }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = in_port_t(UInt16(truncatingIfNeeded: port)).bigEndian
        guard inet_pton(AF_INET, host, &address.sin_addr) == 1 else {
            throw SelfTestProbeError.invalidAddress(host)
        }

        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        let started = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if started != 0 {
            guard errno == EINPROGRESS else { throw SelfTestProbeError.system("connect", errno) }
            guard try wait(for: Int16(POLLOUT), timeout: Self.connectTimeoutMilliseconds) else {
                throw SelfTestProbeError.timedOut
            }
            var socketError: Int32 = 0
            var length = socklen_t(MemoryLayout<Int32>.size)
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &length)
            guard socketError == 0 else { throw SelfTestProbeError.system("connect", socketError) }
        }

        let request = Array("GET / HTTP/1.1\r\nHost: \(host):\(port)\r\nConnection: close\r\n\r\n".utf8)
        var sent = 0
        while sent < request.count {
            let count = request[sent...].withUnsafeBytes {
                Darwin.send(fd, $0.baseAddress, $0.count, 0)
            }
            if count > 0 {
                sent += count
            } else if errno == EAGAIN {
                guard try wait(for: Int16(POLLOUT), timeout: Self.readTimeoutMilliseconds) else { break }
            } else {
                break
            }
        }

        var buffer = [UInt8](repeating: 0, count: 4_096)
        var received = 0
        while received < Self.maxReadBytes {
            guard (try? wait(for: Int16(POLLIN), timeout: Self.readTimeoutMilliseconds)) == true else { break }
            let count = buffer.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
            if count <= 0 { break }
            received += count
        }
    }

    private func wait(for events: Int16, timeout: Int32) throws -> Bool {
        var descriptor = pollfd(fd: fd, events: events, revents: 0)
        while true {
            let ready = poll(&descriptor, 1, timeout)
            if ready > 0 { return true }
            if ready == 0 { return false }
            if errno != EINTR { throw SelfTestProbeError.system("poll", errno) }
        }
    }
}
