import CryptoKit
import Foundation
import Security

let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "io.squirrelops.iphone.push-lab",
    kSecAttrAccount as String: "sandbox-sender",
    kSecAttrSynchronizable as String: false
]
func sender() throws -> P256.Signing.PrivateKey {
    var request = query
    request[kSecReturnData as String] = true
    var item: CFTypeRef?
    let status = SecItemCopyMatching(request as CFDictionary, &item)
    if status == errSecSuccess, let data = item as? Data {
        return try P256.Signing.PrivateKey(rawRepresentation: data)
    }
    guard status == errSecItemNotFound, CommandLine.arguments.last == "create" else { exit(1) }
    let key = P256.Signing.PrivateKey()
    var fields = query
    fields[kSecValueData as String] = key.rawRepresentation
    fields[kSecAttrLabel as String] = "SquirrelOps lab sensor signing key"
    guard SecItemAdd(fields as CFDictionary, nil) == errSecSuccess else { exit(2) }
    return key
}

let key = try sender()
switch CommandLine.arguments.last {
case "create", "public":
    FileHandle.standardOutput.write(key.publicKey.compressedRepresentation)
case "sign":
    let data = FileHandle.standardInput.readDataToEndOfFile()
    guard data.count <= 8192, ["squirrelops-relay-req/1\npush-sandbox.squirrelops.io\n",
        "squirrelops-push-msg/1", "squirrelops-beat/1"].contains(where: { data.starts(with: $0.utf8) })
    else { exit(3) }
    FileHandle.standardOutput.write(try key.signature(for: data).derRepresentation)
default: exit(4)
}
