import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Constructs and parses ARP packets, sends via raw socket.
enum ARPScanner {

    /// Perform an ARP scan on the given subnet.
    /// Requires root for raw socket access.
    /// - Parameter subnet: CIDR string (e.g., "192.168.1.0/24")
    /// - Returns: Array of dictionaries with ip and mac keys.
    static func scan(
        subnet: String,
        interface: String
    ) throws -> [[String: String]] {
        _ = try parseCIDR(subnet)
        return try arpViaCLI(subnet: subnet, interface: interface)
    }

    /// Fallback: use the `arp` command to scan.
    /// Sends a ping sweep first to populate the ARP cache, then reads it.
    static func arpViaCLI(
        subnet: String,
        interface: String
    ) throws -> [[String: String]] {
        // Ping sweep to populate ARP table
        let (network, prefixLen) = try parseCIDR(subnet)
        let ips = generateIPs(network: network, prefixLen: prefixLen)

        // Keep a bounded number of child processes and reap every one. The old
        // implementation launched 254 fire-and-forget pings per allocation,
        // which could exhaust process resources when a full profile deployed
        // many mimics in sequence.
        for batchStart in stride(from: 0, to: ips.count, by: 32) {
            let batchEnd = min(batchStart + 32, ips.count)
            var processes: [Process] = []
            for ip in ips[batchStart..<batchEnd] {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/sbin/ping")
                process.arguments = [
                    "-n", "-b", interface, "-c", "1",
                    "-W", "100", ip,
                ]
                process.standardOutput = FileHandle.nullDevice
                process.standardError = FileHandle.nullDevice
                do {
                    try process.run()
                    processes.append(process)
                } catch {
                    // One failed probe does not invalidate the ARP table read;
                    // an entirely empty result still fails closed in Python.
                    continue
                }
            }
            for process in processes {
                process.waitUntilExit()
            }
        }

        // Use the shared command runner, which drains stdout and stderr
        // concurrently. Waiting on a piped child before draining can deadlock
        // once either pipe reaches its kernel buffer limit.
        let output = try readARPTable(interface: interface)
        return parseARPTable(
            output,
            subnet: subnet,
            interface: interface
        )
    }

    static func readARPTable(
        interface: String,
        using runner: AliasCommandRunner = { executable, arguments in
            try runCommand(executable: executable, arguments: arguments)
        }
    ) throws -> String {
        let result = try runner(
            "/usr/sbin/arp",
            ["-an", "-i", interface]
        )
        guard result.status == 0 else {
            throw RPCError.internalError(
                "Scoped ARP table read failed"
            )
        }
        return result.stdout
    }

    /// Parse CIDR notation into network address and prefix length.
    static func parseCIDR(_ cidr: String) throws -> (UInt32, Int) {
        let parts = cidr.split(
            separator: "/",
            omittingEmptySubsequences: false
        )
        guard parts.count == 2,
              let prefixLen = Int(parts[1]),
              prefixLen >= 0, prefixLen <= 32 else {
            throw RPCError.internalError("Invalid CIDR: \(cidr)")
        }

        guard isValidIPv4(String(parts[0])) else {
            throw RPCError.internalError("Invalid IP in CIDR: \(cidr)")
        }
        let octets = parts[0].split(separator: ".").compactMap { UInt32($0) }

        let network = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
        return (network, prefixLen)
    }

    /// Generate all host IPs in a subnet (excluding network and broadcast).
    static func generateIPs(network: UInt32, prefixLen: Int) -> [String] {
        let mask: UInt32 = prefixLen == 0 ? 0 : ~((1 << (32 - prefixLen)) - 1)
        let base = network & mask
        let hostBits = 32 - prefixLen
        guard hostBits > 1 else { return [] }

        let count = (1 << hostBits) - 2 // exclude network and broadcast
        var ips: [String] = []
        for i in 1...min(count, 254) { // Cap at 254 hosts
            let ip = base + UInt32(i)
            let a = (ip >> 24) & 0xFF
            let b = (ip >> 16) & 0xFF
            let c = (ip >> 8) & 0xFF
            let d = ip & 0xFF
            ips.append("\(a).\(b).\(c).\(d)")
        }
        return ips
    }

    /// Whether a MAC is a group address: broadcast (ff:ff:ff:ff:ff:ff) or
    /// multicast. The I/G bit, the low bit of the first octet, marks both.
    /// Accepts the unpadded octets `arp -an` prints. A string that is not a
    /// six-octet MAC is not judged here.
    static func isGroupMAC(_ mac: String) -> Bool {
        let octets = mac.split(separator: ":", omittingEmptySubsequences: false)
        guard octets.count == 6,
              octets.allSatisfy({ (1...2).contains($0.count) && UInt8($0, radix: 16) != nil }),
              let first = UInt8(octets[0], radix: 16) else {
            return false
        }
        return first & 0x01 == 0x01
    }

    /// Parse `arp -an` output, filtering to the target subnet.
    static func parseARPTable(
        _ output: String,
        subnet: String,
        interface: String? = nil
    ) -> [[String: String]] {
        // Lines look like: ? (192.168.1.1) at aa:bb:cc:dd:ee:ff on en0 ifscope [ethernet]
        var results: [[String: String]] = []

        let (network, prefixLen) = (try? parseCIDR(subnet)) ?? (0, 0)
        let mask: UInt32 = prefixLen == 0 ? 0 : ~((1 << (32 - prefixLen)) - 1)

        for line in output.split(separator: "\n") {
            let str = String(line)
            let fields = str.split(
                whereSeparator: \.isWhitespace
            ).map(String.init)
            if let interface {
                guard let onIndex = fields.firstIndex(of: "on"),
                      fields.indices.contains(onIndex + 1),
                      fields[onIndex + 1] == interface else {
                    continue
                }
            }
            // Extract IP from parentheses
            guard let ipStart = str.firstIndex(of: "("),
                  let ipEnd = str.firstIndex(of: ")"),
                  ipStart < ipEnd else { continue }

            let ip = String(str[str.index(after: ipStart)..<ipEnd])

            // Extract MAC after " at "
            guard let atRange = str.range(of: " at ") else { continue }
            let afterAt = str[atRange.upperBound...]
            let mac = String(afterAt.prefix(while: { $0 != " " }))

            // Skip incomplete entries
            if mac == "(incomplete)" { continue }

            // Skip the subnet broadcast and multicast group entries. They
            // are not hosts. The sensor applies the same rule where results
            // enter inventory; this keeps them out of the reply as well.
            if isGroupMAC(mac) { continue }

            // Check if IP is in subnet
            let octets = ip.split(separator: ".").compactMap { UInt32($0) }
            if octets.count == 4 {
                let ipNum = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
                if (ipNum & mask) == (network & mask) {
                    results.append(["ip": ip, "mac": mac])
                }
            }
        }

        return results
    }
}
