import Darwin
import Foundation
import Testing
@testable import SquirrelOpsHelper

/// Set when the object a request handler left for later release is freed.
private final class ReleaseFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var released = false
    func set() { lock.withLock { released = true } }
    var isSet: Bool { lock.withLock { released } }
}

private final class Tracked: NSObject {
    private let flag: ReleaseFlag
    init(flag: ReleaseFlag) { self.flag = flag }
    deinit { flag.set() }
}

@Suite("Helper connection server")
struct ConnectionServerTests {
    private func pair() throws -> (server: Int32, client: Int32) {
        var sockets: [Int32] = [0, 0]
        try #require(socketpair(AF_UNIX, SOCK_STREAM, 0, &sockets) == 0)
        return (sockets[0], sockets[1])
    }

    private func send(_ line: String, on fd: Int32) throws {
        let bytes = Array(line.utf8)
        try #require(bytes.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) } == bytes.count)
    }

    /// Everything the server wrote before it closed its end. Returning at all
    /// shows the server closed it: the read ends only at end of file.
    private func readAll(_ fd: Int32) -> String {
        var collected = [UInt8]()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = chunk.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if count <= 0 { break }
            collected.append(contentsOf: chunk[..<count])
        }
        return String(decoding: collected, as: UTF8.self)
    }

    @Test("An authorized request is answered and the connection closed")
    func answersAndCloses() throws {
        let router = RPCRouter()
        router.handlers["echo"] = { params in ["said": params["say"] as? String ?? ""] }
        let (server, client) = try pair()
        defer { close(client) }
        try send(#"{"jsonrpc":"2.0","id":7,"method":"echo","params":{"say":"hello"}}"# + "\n", on: client)

        serveConnection(clientFd: server, router: router, timeoutSeconds: 2, isAuthorized: { _ in true })

        let reply = try #require(
            JSONSerialization.jsonObject(with: Data(readAll(client).utf8)) as? [String: Any]
        )
        #expect(reply["id"] as? Int == 7)
        #expect((reply["result"] as? [String: Any])?["said"] as? String == "hello")
    }

    @Test("An unauthorized peer is closed without a reply and nothing is dispatched")
    func refusesUnauthorizedPeer() throws {
        let router = RPCRouter()
        let called = ReleaseFlag()
        router.handlers["echo"] = { _ in called.set(); return [:] as [String: Any] }
        let (server, client) = try pair()
        defer { close(client) }
        try send(#"{"jsonrpc":"2.0","id":1,"method":"echo"}"# + "\n", on: client)

        serveConnection(clientFd: server, router: router, timeoutSeconds: 2, isAuthorized: { _ in false })

        #expect(readAll(client).isEmpty)
        #expect(!called.isSet)
    }

    @Test("A malformed request gets the invalid request error")
    func malformedRequest() throws {
        let (server, client) = try pair()
        defer { close(client) }
        try send("not json\n", on: client)

        serveConnection(clientFd: server, router: RPCRouter(), timeoutSeconds: 2, isAuthorized: { _ in true })

        let reply = try #require(
            JSONSerialization.jsonObject(with: Data(readAll(client).utf8)) as? [String: Any]
        )
        #expect((reply["error"] as? [String: Any])?["code"] as? Int == -32600)
    }

    @Test("What a request leaves for later release is released when its connection is done")
    func releasesPerConnection() throws {
        let router = RPCRouter()
        let flag = ReleaseFlag()
        router.handlers["work"] = { _ in
            // What Foundation does throughout a request, for example for
            // every child process a network scan starts: hand an object to the
            // thread's release pool.
            _ = Unmanaged.passRetained(Tracked(flag: flag)).autorelease()
            return ["ok": true]
        }
        let (server, client) = try pair()
        defer { close(client) }
        try send(#"{"jsonrpc":"2.0","id":1,"method":"work"}"# + "\n", on: client)

        serveConnection(clientFd: server, router: router, timeoutSeconds: 2, isAuthorized: { _ in true })

        #expect(readAll(client).contains("\"ok\":true"))
        #expect(flag.isSet, "the request's temporary objects outlived its connection")
    }
}
