import Foundation
import Security

/// URLSession delegate that pins TLS against a CA certificate stored in Keychain.
///
/// During pairing (no CA stored yet), accepts any server certificate (TOFU).
/// After pairing, validates the server certificate chain against the pinned CA.
public final class TLSPinningDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {

    public enum ServerTrustMode: Sendable {
        case pairingTOFU
        case pinnedCA(Data)
    }

    public func urlSession(_ session: URLSession, task: URLSessionTask,
                           willPerformHTTPRedirection response: HTTPURLResponse,
                           newRequest request: URLRequest) async -> URLRequest? { nil }

    private let serverTrustMode: ServerTrustMode
    private let clientIdentity: SecIdentity?

    /// Trust mode is explicit so a missing paired Keychain item cannot
    /// accidentally downgrade an authenticated connection into TOFU.
    public init(
        serverTrustMode: ServerTrustMode,
        clientIdentity: SecIdentity? = nil
    ) {
        self.serverTrustMode = serverTrustMode
        self.clientIdentity = clientIdentity
    }

    static func certificateDERData(from data: Data) -> Data? {
        guard let pem = String(data: data, encoding: .utf8),
              pem.contains("-----BEGIN CERTIFICATE-----") else {
            return data
        }
        let base64 = pem
            .replacingOccurrences(of: "-----BEGIN CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "-----END CERTIFICATE-----", with: "")
            .replacingOccurrences(of: "\n", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: " ", with: "")
        return Data(base64Encoded: base64)
    }

    public func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodClientCertificate {
            guard let clientIdentity else {
                completionHandler(.performDefaultHandling, nil)
                return
            }
            let credential = URLCredential(
                identity: clientIdentity,
                certificates: nil,
                persistence: .forSession
            )
            completionHandler(.useCredential, credential)
            return
        }

        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let serverTrust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        guard case .pinnedCA(let caCertData) = serverTrustMode else {
            // Explicit TOFU mode is used only inside the authenticated pairing
            // transcript, never as a fallback for missing paired credentials.
            completionHandler(.useCredential, URLCredential(trust: serverTrust))
            return
        }

        guard let der = Self.certificateDERData(from: caCertData),
              let anchor = SecCertificateCreateWithData(nil, der as CFData),
              Self.acceptsSensor(serverTrust, anchor: anchor) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: serverTrust))
    }

    // The same per-installation CA also signs client certificates. Check the
    // server role independently of the LAN or Tailscale address in the URL.
    static func acceptsSensor(_ trust: SecTrust, anchor: SecCertificate) -> Bool {
        guard SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, "localhost" as CFString)) == errSecSuccess
        else { return false }

        let validServer = SecTrustEvaluateWithError(trust, nil)
        if !validServer {
            // Older sensor leaves lack serverAuth and have ten-year validity.
            // Basic X.509 alone would also trust a paired manager's certificate.
            guard SecTrustSetPolicies(trust, SecPolicyCreateBasicX509()) == errSecSuccess,
                  SecTrustEvaluateWithError(trust, nil) else { return false }
        }
        guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              chain.count == 2, CFEqual(chain[1], anchor) else { return false }
        return validServer || legacyServer(chain[0])
    }

    private static func legacyServer(_ leaf: SecCertificate) -> Bool {
        var name: CFString?
        guard SecCertificateCopyCommonName(leaf, &name) == errSecSuccess,
              name as String? == "SquirrelOps Sensor" else { return false }

        // Walk complete DER fields in the authenticated leaf. A subject is
        // chosen by the client and must never be searched for extension bytes.
        let bytes = [UInt8](SecCertificateCopyData(leaf) as Data)
        var offset = 0
        func fieldEnd(_ tag: UInt8, within limit: Int) -> Int? {
            guard offset + 2 <= limit, bytes[offset] == tag else { return nil }
            var size = Int(bytes[offset + 1])
            offset += 2
            if size >= 128 {
                let width = size - 128
                guard (1...3).contains(width), offset + width <= limit,
                      bytes[offset] != 0 else { return nil }
                size = bytes[offset..<(offset + width)].reduce(0) { $0 * 256 + Int($1) }
                guard size >= 128 else { return nil }
                offset += width
            }
            return size <= limit - offset ? offset + size : nil
        }
        guard fieldEnd(0x30, within: bytes.count) == bytes.count,
              let signedEnd = fieldEnd(0x30, within: bytes.count) else { return false }
        // Skip version through SubjectPublicKeyInfo.
        for tag: UInt8 in [0xa0, 2, 0x30, 0x30, 0x30, 0x30, 0x30] {
            guard let end = fieldEnd(tag, within: signedEnd) else { return false }
            offset = end
        }
        // Only critical CA=false and SAN localhost / 127.0.0.1, in sensor order.
        let profile: [UInt8] = [
            0xa3, 44, 0x30, 42, 0x30, 12, 6, 3, 85, 29, 19, 1, 1, 255, 4, 2, 0x30, 0,
            0x30, 26, 6, 3, 85, 29, 17, 4, 19, 0x30, 17, 0x82, 9
        ] + Array("localhost".utf8) + [0x87, 4, 127, 0, 0, 1]
        return bytes[offset..<signedEnd].elementsEqual(profile)
    }
}
