import Foundation
#if canImport(Darwin)
import Darwin
#endif
import os

let logger = Logger(subsystem: "com.squirrelops.helper", category: "main")

let socketPath = "/var/run/squirrelops-helper.sock"

// Set up router
let router = RPCRouter()
registerMethods(router: router)

// This narrowly scoped Mach service is the only desktop-app entry point. It
// validates the immutable XPC audit token against the release app signature
// and forwards a bounded CSR or a fixed local device invitation request.
// Neither operation grants access to the network RPC methods.
let localEnrollmentAppRequirement: String
do {
    localEnrollmentAppRequirement = try LocalEnrollmentCodeRequirementResolver()
        .resolve()
} catch {
    logger.fault(
        "Cannot establish the local enrollment app requirement: \(String(describing: error))"
    )
    exit(1)
}
let localEnrollmentXPCService = LocalEnrollmentXPCService(
    appCodeRequirement: localEnrollmentAppRequirement
)
localEnrollmentXPCService.resume()

// Remove stale socket file
unlink(socketPath)

// Create Unix domain socket
let serverFd = socket(AF_UNIX, SOCK_STREAM, 0)
guard serverFd >= 0 else {
    logger.error("Failed to create socket: \(String(cString: strerror(errno)))")
    exit(1)
}

var addr = sockaddr_un()
addr.sun_family = sa_family_t(AF_UNIX)
withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
    let pathPtr = UnsafeMutableRawPointer(ptr).bindMemory(to: CChar.self, capacity: 104)
    socketPath.withCString { src in
        _ = strlcpy(pathPtr, src, 104)
    }
}

let bindResult = withUnsafePointer(to: &addr) { ptr in
    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
        Darwin.bind(serverFd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
    }
}

guard bindResult == 0 else {
    logger.error("Failed to bind socket: \(String(cString: strerror(errno)))")
    exit(1)
}

// Fail closed if the dedicated service group is unavailable. A normal package
// install creates _squirrelops and restarts this helper before the sensor runs.
if let group = getgrnam(sensorServiceAccount) {
    let serviceGID = group.pointee.gr_gid
    guard chown(socketPath, 0, serviceGID) == 0, chmod(socketPath, 0o660) == 0 else {
        logger.error("Failed to secure helper socket: \(String(cString: strerror(errno)))")
        unlink(socketPath)
        exit(1)
    }
} else {
    logger.error("Service group _squirrelops is unavailable; helper socket is root-only")
    guard chown(socketPath, 0, 0) == 0, chmod(socketPath, 0o600) == 0 else {
        unlink(socketPath)
        exit(1)
    }
}

guard listen(serverFd, 5) == 0 else {
    logger.error("Failed to listen: \(String(cString: strerror(errno)))")
    exit(1)
}

logger.info("com.squirrelops.helper listening on \(socketPath)")

// Handle SIGTERM for graceful shutdown
signal(SIGTERM) { _ in
    unlink(socketPath)
    exit(0)
}

// Accept loop
while true {
    let clientFd = accept(serverFd, nil, nil)
    guard clientFd >= 0 else {
        logger.warning("accept() failed: \(String(cString: strerror(errno)))")
        continue
    }
    serveConnection(clientFd: clientFd, router: router)
}
