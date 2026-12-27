import CryptoKit
import Darwin
import Foundation
import Testing
@testable import SquirrelOpsDeceptionGuest

@Suite("Guest boot file digest", .serialized)
struct GuestManifestDigestTests {
    private static let chunk = 1024 * 1024

    /// A file of `megabytes` MiB written through one reused buffer, so that
    /// writing it leaves nothing behind for the measurement to count.
    private func makeFile(megabytes: Int) throws -> (URL, String) {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("digest-\(UUID().uuidString).bin", isDirectory: false)
        let descriptor = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
        try #require(descriptor >= 0)
        defer { close(descriptor) }
        var block = [UInt8](repeating: 0, count: Self.chunk)
        var hasher = SHA256()
        for index in 0..<megabytes {
            for offset in stride(from: 0, to: Self.chunk, by: 4096) {
                block[offset] = UInt8(truncatingIfNeeded: index &* 31 &+ offset / 4096)
            }
            let written = block.withUnsafeBytes { write(descriptor, $0.baseAddress, $0.count) }
            try #require(written == Self.chunk)
            block.withUnsafeBytes { hasher.update(bufferPointer: $0) }
        }
        let expected = hasher.finalize().map { String(format: "%02x", $0) }.joined()
        return (url, expected)
    }

    /// The process's physical footprint, the figure Activity Monitor shows.
    private func footprint() throws -> Int {
        var info = rusage_info_current()
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) {
                proc_pid_rusage(getpid(), RUSAGE_INFO_CURRENT, $0)
            }
        }
        try #require(result == 0)
        return Int(info.ri_phys_footprint)
    }

    @Test("The digest is the SHA-256 of the whole file, in lowercase hex")
    func digestValue() throws {
        let (url, expected) = try makeFile(megabytes: 3)
        defer { try? FileManager.default.removeItem(at: url) }
        #expect(try ValidatedGuestManifest.digest(url) == expected)

        let empty = FileManager.default.temporaryDirectory
            .appendingPathComponent("digest-\(UUID().uuidString).bin", isDirectory: false)
        try Data().write(to: empty)
        defer { try? FileManager.default.removeItem(at: empty) }
        #expect(
            try ValidatedGuestManifest.digest(empty)
                == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
    }

    @Test("A missing boot file is an error, not an empty digest")
    func missingFile() {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("digest-\(UUID().uuidString).bin", isDirectory: false)
        #expect(throws: (any Error).self) { try ValidatedGuestManifest.digest(url) }
    }

    @Test("Hashing a boot file holds one read buffer, not the file")
    func boundedMemory() throws {
        let megabytes = 128
        let (url, expected) = try makeFile(megabytes: megabytes)
        defer { try? FileManager.default.removeItem(at: url) }
        let before = try footprint()
        let value = try ValidatedGuestManifest.digest(url)
        let after = try footprint()
        #expect(value == expected)
        let grown = after - before
        #expect(
            grown < 32 * Self.chunk,
            "hashing \(megabytes) MiB left \(grown / Self.chunk) MiB behind"
        )
    }
}
