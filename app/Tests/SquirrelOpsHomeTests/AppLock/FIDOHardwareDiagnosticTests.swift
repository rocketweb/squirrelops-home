import Foundation
import Testing

@testable import SquirrelOpsHome

/// Opt-in hardware diagnostic. Lists attached FIDO HID devices and runs
/// CTAPHID_INIT and authenticatorGetInfo on each, which needs no touch:
///
///     SQUIRRELOPS_FIDO_DIAGNOSTIC=1 swift test --filter FIDOHardwareDiagnostic
///
/// It never creates credentials, asks for a PIN, or changes the key.
/// Skipped unless the variable is set, so CI and normal runs never touch
/// USB devices.
@Suite(
    "FIDO hardware diagnostic",
    .enabled(if: ProcessInfo.processInfo.environment["SQUIRRELOPS_FIDO_DIAGNOSTIC"] == "1")
)
struct FIDOHardwareDiagnosticTests {
    @Test("List FIDO HID devices and read authenticatorGetInfo")
    func listDevicesAndGetInfo() async throws {
        let source = IOKitFIDODeviceSource()
        let devices = source.devices()
        print("[fido-diagnostic] FIDO HID devices found: \(devices.count)")
        #expect(!devices.isEmpty, "Attach a security key to run this diagnostic")

        for descriptor in devices {
            print("[fido-diagnostic] device: \(descriptor.name ?? "unnamed") "
                + "vendor=\(descriptor.vendorID.map { String(format: "0x%04x", $0) } ?? "?") "
                + "product=\(descriptor.productID.map { String(format: "0x%04x", $0) } ?? "?")")
            let connection = try source.open(descriptor)
            defer { connection.close() }
            let channel = CTAPHIDChannel(connection: connection)
            let hid = try await channel.open()
            print("[fido-diagnostic]   CTAPHID protocol \(hid.protocolVersion), device version "
                + "\(hid.majorVersion).\(hid.minorVersion).\(hid.buildVersion), capabilities "
                + String(format: "0x%02x", hid.capabilities)
                + " (wink=\(hid.supportsWink) cbor=\(hid.supportsCBOR))")
            let client = CTAP2Client(transport: CTAPHIDCTAP2Transport(channel: channel))
            let info = try await client.getInfo()
            print("[fido-diagnostic]   versions: \(info.versions.joined(separator: ", "))")
            print("[fido-diagnostic]   extensions: \(info.extensions.joined(separator: ", "))")
            print("[fido-diagnostic]   aaguid: \(info.aaguid.map { String(format: "%02x", $0) }.joined())")
            print("[fido-diagnostic]   options: \(info.options.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: " "))")
            print("[fido-diagnostic]   pinUvAuthProtocols: \(info.pinUvAuthProtocols) preferred: \(info.preferredPinUvAuthProtocol.map(String.init) ?? "none")")
            print("[fido-diagnostic]   maxMsgSize: \(info.maxMessageSize.map(String.init) ?? "-") "
                + "maxCredentialCountInList: \(info.maxCredentialCountInList.map(String.init) ?? "-") "
                + "maxCredentialIdLength: \(info.maxCredentialIdLength.map(String.init) ?? "-")")
            print("[fido-diagnostic]   transports: \(info.transports) algorithms: \(info.algorithms.map { "\($0)" } ?? "absent (ES256 only)")")
            print("[fido-diagnostic]   minPINLength: \(info.minPINLength.map(String.init) ?? "-") firmwareVersion: \(info.firmwareVersion.map(String.init) ?? "-")")
            print("[fido-diagnostic]   PIN set: \(info.clientPinIsSet) selection command: \(info.supportsAuthenticatorSelection) ES256: \(info.supportsES256)")
            if info.clientPinIsSet, let version = info.preferredPinUvAuthProtocol {
                let retries = try await client.pinRetries(protocolVersion: version)
                print("[fido-diagnostic]   PIN retries remaining: \(retries.retries) power cycle required: \(retries.powerCycleRequired)")
            }
            #expect(info.supportsES256)
        }
    }
}
