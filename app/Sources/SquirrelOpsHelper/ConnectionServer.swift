import Foundation
#if canImport(Darwin)
import Darwin
#endif
import os

// Kept outside main.swift, with a logger of its own, for the reason given in
// HelperAuthorization.swift: code here must not capture top-level state from
// main.swift.
private let connectionLogger = Logger(subsystem: "com.squirrelops.helper", category: "main")

/// Serve one accepted connection and close it: authorize the peer, read one
/// request line, dispatch it, write the reply.
///
/// The helper's accept loop runs on the main thread for the life of the
/// process and never returns to a run loop, so nothing would ever release the
/// objects Foundation leaves for later release while a request runs. A
/// network scan alone starts one child process per address and leaves several
/// such objects for each. Every connection therefore gets a release pool of
/// its own, emptied before the next one is accepted.
func serveConnection(
    clientFd: Int32,
    router: RPCRouter,
    timeoutSeconds: Int = clientSocketTimeoutSeconds,
    isAuthorized: (uid_t) -> Bool = { isAuthorizedPeer($0) }
) {
    autoreleasepool {
        serveConnectionOnce(
            clientFd: clientFd,
            router: router,
            timeoutSeconds: timeoutSeconds,
            isAuthorized: isAuthorized
        )
    }
}

private func serveConnectionOnce(
    clientFd: Int32,
    router: RPCRouter,
    timeoutSeconds: Int,
    isAuthorized: (uid_t) -> Bool
) {
    defer { close(clientFd) }
    guard configureNoSigPipe(fd: clientFd) else {
        connectionLogger.warning(
            "Failed to protect client fd \(clientFd) from SIGPIPE: \(String(cString: strerror(errno)))"
        )
        return
    }

    // Only root and the dedicated sensor account may drive privileged network
    // operations. Desktop users are deliberately excluded because any process
    // in their login session could otherwise obtain the same authority.
    var peerUID: uid_t = 0
    var peerGID: gid_t = 0
    guard getpeereid(clientFd, &peerUID, &peerGID) == 0 else {
        connectionLogger.warning(
            "getpeereid() failed for client fd \(clientFd): \(String(cString: strerror(errno)))"
        )
        return
    }
    guard isAuthorized(peerUID) else {
        connectionLogger.warning("Rejected RPC connection from unauthorized UID \(peerUID)")
        return
    }

    // Bound both directions before handling the synchronous connection. The
    // absolute deadlines in readLineFromSocket/sendAll also stop a slow-drip
    // peer from extending this per-system-call timeout indefinitely.
    guard configureClientSocketTimeouts(fd: clientFd, timeoutSeconds: timeoutSeconds) else {
        connectionLogger.warning(
            "Failed to configure client socket timeouts for fd \(clientFd): \(String(cString: strerror(errno)))"
        )
        return
    }

    // Read one line directly from the fd (recv), so a read timeout surfaces as
    // a clean nil rather than a FileHandle exception.
    guard let data = readLineFromSocket(fd: clientFd, timeoutSeconds: TimeInterval(timeoutSeconds))
    else { return }

    let response: Data
    do {
        let request = try RPCRequest(from: data)
        connectionLogger.info("RPC: \(request.method) (id=\(request.id))")
        response = router.dispatch(request)
    } catch {
        response = rpcErrorResponse(id: nil, error: .invalidRequest)
    }

    if !sendAll(fd: clientFd, data: response, timeoutSeconds: TimeInterval(timeoutSeconds)) {
        connectionLogger.warning("Timed out or failed writing response to client fd \(clientFd)")
    }
}
