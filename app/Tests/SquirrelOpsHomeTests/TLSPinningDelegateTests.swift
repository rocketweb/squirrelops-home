import Security
import Foundation
import Testing

@testable import SquirrelOpsHome

@Suite("TLS Pinning Delegate")
struct TLSPinningDelegateTests {
    @Test("Certificate data accepts DER bytes unchanged")
    func certificateDataAcceptsDER() {
        let der = Data([0x30, 0x03, 0x01, 0x02, 0x03])

        #expect(TLSPinningDelegate.certificateDERData(from: der) == der)
    }

    @Test("Certificate data converts PEM to DER")
    func certificateDataConvertsPEM() throws {
        let pem = """
        -----BEGIN CERTIFICATE-----
        AQIDBA==
        -----END CERTIFICATE-----
        """
        let data = try #require(pem.data(using: .utf8))

        #expect(TLSPinningDelegate.certificateDERData(from: data) == Data([1, 2, 3, 4]))
    }
    @Test("Only the paired sensor's server certificate is trusted")
    func restrictServerRole() throws {
        // Public test certificates only. The client has the same CN as the
        // server and shares the sensor CA. No private keys are in the fixture.
        func certificate(_ value: String) throws -> SecCertificate {
            let data = try #require(Data(base64Encoded: value))
            return try #require(SecCertificateCreateWithData(nil, data as CFData))
        }
        func accepted(_ leaf: SecCertificate, _ root: SecCertificate) throws -> Bool {
            var trust: SecTrust?
            let status = SecTrustCreateWithCertificates(leaf, SecPolicyCreateBasicX509(), &trust)
            try #require(status == errSecSuccess)
            let evaluated = try #require(trust)
            try #require(SecTrustSetVerifyDate(evaluated, Date(timeIntervalSince1970: 1800000000) as CFDate) == errSecSuccess)
            return TLSPinningDelegate.acceptsSensor(evaluated, anchor: root)
        }
        let ca = try certificate("MIIBdTCCARqgAwIBAgIUaOlAShwSjDO17jkp3NwyizmbZ0YwCgYIKoZIzj0EAwIwLjEsMCoGA1UEAwwjU3F1aXJyZWxPcHMgU2Vuc29yIENBIChUZXN0IHNlbnNvcikwHhcNMjYxMjIyMjAwMTU1WhcNMzYxMjE5MjAwMTU1WjAuMSwwKgYDVQQDDCNTcXVpcnJlbE9wcyBTZW5zb3IgQ0EgKFRlc3Qgc2Vuc29yKTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMK5L9nFkuvAYoGnpyp+U06QGFoDyMHbFG+PU35xw5ZuAPz/JekNS1H5YI+NrNZGGuyv5aKv0xu37S06nH+/BPajFjAUMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0EAwIDSQAwRgIhAMxfx0fwDekj5R3WoKdtmpbJY2affBCnbwmiuastjxqGAiEAxhsX6+7e0o8qJIelOOc8Q/S/xxTZJWg+1gpacblGbvI=")
        let server = try certificate("MIIBeTCCAR+gAwIBAgIUSjkZJygpH88XehLJstbmPkkx+gcwCgYIKoZIzj0EAwIwLjEsMCoGA1UEAwwjU3F1aXJyZWxPcHMgU2Vuc29yIENBIChUZXN0IHNlbnNvcikwHhcNMjYxMjIyMjAwMTU1WhcNMzYxMjE5MjAwMTU1WjAdMRswGQYDVQQDDBJTcXVpcnJlbE9wcyBTZW5zb3IwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAREKuo1D9usjjC9v99/CNXGvPoCOssUPk92tka1Ms4o1k8IpfE8bsirBqmv4JxR22uaXKxAl0y7K4f617/qAgc3oywwKjAMBgNVHRMBAf8EAjAAMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAKBggqhkjOPQQDAgNIADBFAiAUd3of850BWMagt6BuJn4AfdQrokul68LWy5apo6dltAIhAM+SU012WybTpmSHRq1rixlEWH/gGfBkwxBa1XkFq4Nw")
        let client = try certificate("MIIBcjCCARigAwIBAgIUBF4braizjmojh6o8LyxRUE7jgSswCgYIKoZIzj0EAwIwLjEsMCoGA1UEAwwjU3F1aXJyZWxPcHMgU2Vuc29yIENBIChUZXN0IHNlbnNvcikwHhcNMjYxMjIyMjAwMTU1WhcNMzYxMjE5MjAwMTU1WjAdMRswGQYDVQQDDBJTcXVpcnJlbE9wcyBTZW5zb3IwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASmlbP+gCtDzL2DbU2uCrUAG5J6JvVJfGM0PBHsizOAQ7PSEwz9Fzr9aoPRzoLmFUli1OfqnUv02/lWdgmW6GXioyUwIzAMBgNVHRMBAf8EAjAAMBMGA1UdJQQMMAoGCCsGAQUFBwMCMAoGCCqGSM49BAMCA0gAMEUCIQCIXhvqKYHZL8tB9C1mTZdakM/Mq8cdesjnrjqa4ChBBgIgNq2FgxAu2Ulmp4m24IC4pAyJYj1w1y3U/6qC+ks+/O0=")
        let other = try certificate("MIIBfjCCASSgAwIBAgIUArd/5p+b2mA/66MDiG1u1UCgL7kwCgYIKoZIzj0EAwIwMzExMC8GA1UEAwwoU3F1aXJyZWxPcHMgU2Vuc29yIENBIChEaWZmZXJlbnQgc2Vuc29yKTAeFw0yNjEyMjIyMDAxNTVaFw0zNjEyMTkyMDAxNTVaMDMxMTAvBgNVBAMMKFNxdWlycmVsT3BzIFNlbnNvciBDQSAoRGlmZmVyZW50IHNlbnNvcikwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAR2alpmxrBQLgpqGNiYPcpyXGcRvAD83GlBV2tSF/mXQJvXJN7qgo8pbPIeCnSRjI/50zUKktzjbEqvr5DFcBvkoxYwFDASBgNVHRMBAf8ECDAGAQH/AgEAMAoGCCqGSM49BAMCA0gAMEUCIQDgVjO0VooVbU6WelF4eddvLKZ6pMV2qAl76AKhYvLW+wIgNrKbUaSMAqmTun5NZf+R07CZv07hABVHplgdylGLDus=")
        let changed = try certificate("MIIBdjCCARygAwIBAgIUUiI/uaxYNDcsvqaxVIyDzCYSHe0wCgYIKoZIzj0EAwIwLjEsMCoGA1UEAwwjU3F1aXJyZWxPcHMgU2Vuc29yIENBIChUZXN0IHNlbnNvcikwHhcNMjYxMjIyMjAwMTU1WhcNMzYxMjE5MjAwMTU1WjAdMRswGQYDVQQDDBJTcXVpcnJlbE9wcyBTZW5zb3IwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAREKuo1D9usjjC9v99/CNXGvPoCOssUPk92tka1Ms4o1k8IpfE8bsirBqmv4JxR22uaXKxAl0y7K4f617/qAgc3oykwJzAMBgNVHRMBAf8EAjAAMBcGA1UdEQQQMA6CDHRlc3QuaW52YWxpZDAKBggqhkjOPQQDAgNIADBFAiEAtDH9E6T4lTQLKWfkls+fHeT4hjwhlXLAurbcZCCppZICIBjiaevRVob2bCAsGSIeMGsFxcvasazAVED5B+WrPpin")
        // A different CN forces the modern serverAuth path, without legacy fallback.
        let modernCA = try certificate("MIIBdTCCARqgAwIBAgIUM/N3HKAHD29RM59Qn7LsIp9UHd8wCgYIKoZIzj0EAwIwLjEsMCoGA1UEAwwjU3F1aXJyZWxPcHMgU2Vuc29yIENBIChUZXN0IHNlbnNvcikwHhcNMjYxMjIyMjA0MzIxWhcNMzYxMjE5MjA0MzIxWjAuMSwwKgYDVQQDDCNTcXVpcnJlbE9wcyBTZW5zb3IgQ0EgKFRlc3Qgc2Vuc29yKTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEyb7zmEYGE8lEsWPz2sj2Q886o3/7eWQ87oq0IEWsQGdiTVgKdbcgPb1p0uABeTBMQF4kwYWdPCp+eRpi1gzhKjFjAUMBIGA1UdEwEB/wQIMAYBAf8CAQAwCgYIKoZIzj0EAwIDSQAwRgIhANx+Pn1dxSRuoBTC0PAJl4wgSgc/T86Cgys8oiFUNkzUAiEApNsYpB8Nl9HEOHknFPJrjA461hYxQHQ0+V4tnkPb7lg=")
        let modern = try certificate("MIIBhzCCAS6gAwIBAgIUDDNHxYLhpNZrf/ZSbf09G4ar2ocwCgYIKoZIzj0EAwIwLjEsMCoGA1UEAwwjU3F1aXJyZWxPcHMgU2Vuc29yIENBIChUZXN0IHNlbnNvcikwHhcNMjYxMjIyMDAwMDAwWhcNMjcwMzAxMDAwMDAwWjAdMRswGQYDVQQDDBJNb2Rlcm4gdGVzdCBzZW5zb3IwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARRfVbYZRZDE4F9QW/kdRekpFNz3FeNyOLyxmqtNAxZL9ITlj0XPV8elrZpHtm9pzn6zyhcTu2rR/FIDQ7c3Q8PozswOTAMBgNVHRMBAf8EAjAAMBQGA1UdEQQNMAuCCWxvY2FsaG9zdDATBgNVHSUEDDAKBggrBgEFBQcDATAKBggqhkjOPQQDAgNHADBEAiBJONREGcnbYgE5QWQMCptm7H6JO1PQa/PMaZkT0lzHXwIgDrna5PZdR7kWJQg69Y6rCZISxP1y/tPv7LnqVgfUKHM=")
        #expect(try accepted(modern, modernCA))
        #expect(try accepted(server, ca))
        #expect(try !accepted(server, other))
        #expect(try !accepted(client, ca))
        #expect(try !accepted(changed, ca))
        #expect(try !accepted(ca, ca))
    }
}
