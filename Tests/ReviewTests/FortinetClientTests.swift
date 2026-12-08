import XCTest
import Darwin
import VPNHelperShared
@testable import VPNHelperCore
@testable import VPNApp

/// Fictitious gateway certificates (generated for these tests; never a real VPN).
enum FortinetFixtures {
    /// CN=vpn.example.invalid, P-256.
    static let certificate = Data(base64Encoded: "MIIBcTCCARagAwIBAgIUVqPr86OUYgtGFd3DiW+g/JOdGZQwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTdnBuLmV4YW1wbGUuaW52YWxpZDAeFw0yNjEyMDcyMDQ0NTRaFw0zNjEyMDQyMDQ0NTRaMB4xHDAaBgNVBAMME3Zwbi5leGFtcGxlLmludmFsaWQwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQxl4jLSIi44kA0P0idT1w4hcwEQPZjpLhmqTxEguv2WjS67+rqByNOGZUvVBI4u7l+cPRgahfq+NkZMp+O2QtCozIwMDAdBgNVHQ4EFgQU39RyUGP+RoJnJaOxD1J85extJMQwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEAhclli5dgGItQzeWk3txuMmlMJ4ErRtJUEbeT/LbzjlwCIQDFw2xPL2AUrCWCCgziJEHLERUHgxk1Zx6pPEk69wj/oA==")!
    /// `shasum -a 256` of the DER: what openfortivpn's trusted-cert (and the profile) hold.
    static let certificateSHA256 = "6b4da71b6de9e4574e03d759da6f1f4f48bd72c074fde3b0899befa4d5c89bf1"
    /// `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`.
    static let certificatePin = "Gh8A7J1c3Aabc7G/nUCrl2V8MOdhcRVqnVal2YDBTHY="
    /// CN=other.example.invalid, RSA 2048: another gateway's certificate.
    static let other = Data(base64Encoded: "MIIDADCCAeigAwIBAgIUPBD4kqGnjEKi9ePV/R0Sz5GIEQswDQYJKoZIhvcNAQELBQAwIDEeMBwGA1UEAwwVb3RoZXIuZXhhbXBsZS5pbnZhbGlkMB4XDTI2MTIwNzIwNDQ1NFoXDTM2MTIwNDIwNDQ1NFowIDEeMBwGA1UEAwwVb3RoZXIuZXhhbXBsZS5pbnZhbGlkMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAoOVPFdB/wOzBRjxZeWUDgQmPsmJVfQZ81YdCaFfylI/CQzoyTRVLlx492xPvLGRjjEI0K9E6CSlg1M/DYIObSMAEZHTsSA9hkhDlPKSjxziae2I8aZahry6qYO9hlnbsd/m+3c8xm+547484LgKOLgnRTIeywcyw/6MnlA2Z91v/eRk1ne1qMMoVVYD871Otlr9ODAVjWESY1hukVNkpWYnFJ+iaJmp0dsSLvJETjsrh7RNztCo/p0a+ndnoJZSMAfOgzaY3W0i0Vpzwi0lg0pRyFjzdBMzD+8ayslPvOz5hXLo8UrATDhaXqHyYOZVJ1x0iLJABbCCx6Qu13NmnsQIDAQABozIwMDAdBgNVHQ4EFgQUclQvz+426PpZA2GXw8rs3TwSO8wwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAnQ+XXKN2p3aszROos2QM4xiWnA349Yx0ZDrrtK6/VwGHNkDp11tfSGQLxlOXUA011Js7lE42LXiTqkwvV9D3/0E6Xz97+UvlgKbxpqkOVI2X+U49A2HLpy7sIOBudIpTFX/7fFSG1PPhaKZEJ186lqq0jEMlSIrA885M7fBDerbCJJgxjgvDcb9EMA81M3KcziZ0ZG+wZHrohOfPhTzuashDYPuhmYkFCnGdagjzk48zg1bl6r/vGCgcKwieE9MwkDFOwI3viZXrrPnlcO3bkeeIkm5zUrzuGbpn2PTmv/M551G7dWoTREOTg2qjdBt8x+8LH7xS95CqSRq89QD1rw==")!
    static let otherSHA256 = "9902e413fcae83735a63961c5289c1d44bdf6a1eb8d63daa13ba6a94de31e988"
    static let otherPin = "zLCusaUD1+Ri0YOZJExZJsafAYV/WPdQGyvqHx3eqr8="

    /// What openconnect 9.21 prints in the C locale for a gateway with split DNS (fictitious
    /// values, same shape as the lines seen on a real FortiGate).
    static let oneGroup = [
        "Got login realm ''",
        "WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)",
        "WARNING: Got split-DNS server 10.20.0.41 (not yet implemented)",
        "WARNING: Got split-DNS server 10.20.0.42 (not yet implemented)",
        "Got IPv4 DNS server 10.20.0.41",
        "Got IPv4 DNS server 10.20.0.42",
        "Got IPv4 route 10.20.0.0/255.255.0.0",
    ]
}

/// Resolvers by key, as the dynamic store would hold them.
final class RecordingSupplementalDNS: SupplementalDNS, @unchecked Sendable {
    private let lock = NSLock()
    private var values: [String: [String: Any]] = [:]
    var flushes = 0
    /// Keys whose writes fail (the store refuses them).
    var refused: Set<String> = []
    /// Called before each write (tests use it to make later writes fail).
    var onSet: ((String) -> Void)?
    func set(token: String, value: [String: Any]) -> Bool {
        onSet?(token)
        return lock.withLock {
            guard !refused.contains(token) else { return false }
            values[token] = value
            return true
        }
    }
    /// Keys whose removal fails (the store refuses it and the value stays).
    var refusedRemovals: Set<String> = []
    @discardableResult func remove(token: String) -> Bool {
        lock.withLock {
            guard !refusedRemovals.contains(token) else { return false }
            values.removeValue(forKey: token)
            return true
        }
    }
    func tokens() -> [String] { lock.withLock { Array(values.keys) } }
    func flush() { lock.withLock { flushes += 1 } }
    func value(token: String) -> [String: Any]? { lock.withLock { values[token] } }
    func value(_ key: String) -> [String: Any]? { value(token: key) }
    func domains(_ key: String) -> [String] { value(key)?["SupplementalMatchDomains"] as? [String] ?? [] }
    func servers(_ key: String) -> [String] { value(key)?["ServerAddresses"] as? [String] ?? [] }
}

/// Routes: `route get` answers through the tunnel for `tunnel` addresses (or after a host route
/// was added), through en0 otherwise; every command is recorded.
final class TunnelRouteHost: WireGuardHost, @unchecked Sendable {
    var tunnel: Set<String>
    var refuseRoutes = false
    var commands: [[String]] = []
    init(tunnel: Set<String> = []) { self.tunnel = tunnel }
    func run(_ tool: String, _ arguments: [String]) -> CommandResult {
        commands.append([tool] + arguments)
        if arguments.starts(with: ["-n", "get", "-inet"]), let target = arguments.last {
            return CommandResult(status: 0, output: "   route to: \(target)\n  interface: \(tunnel.contains(target) ? "utun7" : "en0")\n")
        }
        if arguments.starts(with: ["-q", "-n", "add", "-inet", "-host"]), !refuseRoutes { tunnel.insert(arguments[5]) }
        return CommandResult(status: 0, output: "")
    }
    func resolve(_ host: String, port: Int) -> [String] { [] }
    func uapi(interface: String, pid: pid_t, request: String) throws -> String { "" }
    func primaryService() -> String? { nil }
    func dnsSetup(service: String) -> [String: Any]? { nil }
    func setDNSSetup(service: String, value: [String: Any]?) -> Bool { true }
}

final class FortinetClientModelTests: XCTestCase {
    private func decode(_ json: String) throws -> Connection { try JSONDecoder().decode(Connection.self, from: Data(json.utf8)) }
    private let legacyJSON = #"{"id":"7D1F8A2C-0000-4000-8000-000000000001","name":"Escritório","server":"vpn.example.invalid","port":443,"username":"ana","authentication":"password","trustedCertificate":""}"#

    func testLegacyCadastroWithoutTheKeyKeepsOpenfortivpn() throws {
        let legacy = try decode(legacyJSON)
        XCTAssertEqual(legacy.kind, .fortinet)
        XCTAssertNil(legacy.fortinetClient)
        XCTAssertEqual(legacy.runtime, .openfortivpn)
        XCTAssertFalse(legacy.usesFortinetOpenConnect)
        // Editing another field and saving keeps it: no key is written, so it stays openfortivpn.
        var edited = legacy
        edited.name = "Escritório SP"
        let saved = try edited.validated()
        XCTAssertNil(saved.fortinetClient)
        let encoded = String(decoding: try JSONEncoder().encode(saved), as: UTF8.self)
        XCTAssertFalse(encoded.contains("fortinetClient"), encoded)
        XCTAssertEqual(try decode(encoded).runtime, .openfortivpn)
    }

    func testExplicitChoiceSurvivesSaveAndReopen() throws {
        for client in FortinetClient.allCases {
            var connection = try decode(legacyJSON)
            connection.fortinetClient = client
            let reopened = try decode(String(decoding: try JSONEncoder().encode(try connection.validated()), as: UTF8.self))
            XCTAssertEqual(reopened.fortinetClient, client)
            XCTAssertEqual(reopened.runtime, client.runtime)
        }
        XCTAssertEqual(FortinetClient.forNewConnections, .openconnect, "Novas conexões Fortinet começam pelo OpenConnect")
    }

    func testUnknownClientValueIsNotGuessed() throws {
        let future = try decode(legacyJSON.replacingOccurrences(of: #""trustedCertificate":"""#, with: #""trustedCertificate":"","fortinetClient":"forticlient""#))
        XCTAssertNil(future.fortinetClient)
        XCTAssertEqual(future.runtime, .openfortivpn)
    }

    func testOnlyFortinetKeepsAClientChoice() throws {
        var globalProtect = Connection(name: "GP", server: "gp.example.invalid", username: "ana", kind: .globalProtect)
        globalProtect.fortinetClient = .openconnect
        XCTAssertNil(try globalProtect.validated().fortinetClient)
        XCTAssertEqual(globalProtect.runtime, .openconnect)
        XCTAssertEqual(Connection(name: "CP", kind: .checkPoint).runtime, .snxrs)
        XCTAssertEqual(VPNProtocol.fortinet.runtimes, [.openconnect, .openfortivpn])
    }

    func testOpenConnectLimitationsKeepTheProfileData() throws {
        var saml = Connection(name: "SAML", server: "vpn.example.invalid", authentication: .saml)
        saml.fortinetClient = .openconnect
        XCTAssertNotNil(saml.fortinetOpenConnectLimitation)
        var certificate = Connection(name: "Cert", server: "vpn.example.invalid", username: "ana")
        certificate.clientCertificate = ClientCertificateReference(sha1: String(repeating: "ab", count: 20), name: "Meu certificado")
        certificate.fortinetClient = .openconnect
        XCTAssertNil(certificate.fortinetOpenConnectLimitation, "O certificado do cliente funciona pelo OpenConnect")
        XCTAssertEqual(try certificate.validated().clientCertificate?.name, "Meu certificado")
        // Switching back to openfortivpn changes nothing else: the certificate reference stays.
        certificate.fortinetClient = .openfortivpn
        let saved = try certificate.validated()
        XCTAssertEqual(saved.clientCertificate?.name, "Meu certificado")
        XCTAssertEqual(saved.runtime, .openfortivpn)
        XCTAssertNil(Connection(name: "Senha", server: "vpn.example.invalid", username: "ana").fortinetOpenConnectLimitation)
    }

    func testBackupRoundTripKeepsChoiceAndLegacyEntries() throws {
        var chosen = Connection(name: "Escolhida", server: "a.example.invalid", username: "ana")
        chosen.fortinetClient = .openconnect
        var forti = Connection(name: "Forti", server: "b.example.invalid", username: "ana")
        forti.fortinetClient = .openfortivpn
        let legacy = Connection(name: "Antiga", server: "c.example.invalid", username: "ana")
        let iterations = BackupCipher.acceptedIterations.lowerBound
        let payload = BackupPayload(connections: [.init(connection: chosen, password: "senha"), .init(connection: forti, password: "senha"),
                                                  .init(connection: legacy, password: "senha")])
        let sealed = try BackupCipher.seal(JSONEncoder().encode(payload), password: "correct horse", iterations: iterations)
        let opened = try ConfigBackup.open(sealed, password: "correct horse").connections.map(\.connection)
        XCTAssertEqual(opened.map(\.fortinetClient), [.openconnect, .openfortivpn, nil])
        XCTAssertEqual(opened.map(\.runtime), [.openconnect, .openfortivpn, .openfortivpn])

        // A backup written by an earlier version has no key at all.
        let old = #"{"format":"tunnelmac-backup","version":1,"createdAt":0,"appVersion":"1.3.2","connections":[{"connection":"#
            + legacyJSON + #","password":"senha"}]}"#
        let sealedOld = try BackupCipher.seal(Data(old.utf8), password: "correct horse", iterations: iterations)
        let restored = try ConfigBackup.open(sealedOld, password: "correct horse").connections[0].connection
        XCTAssertNil(restored.fortinetClient)
        XCTAssertEqual(restored.runtime, .openfortivpn)
    }

    func testFortinetProblemNamesTheFixAndTheOtherClient() {
        let summary = RuntimeSummary(id: "oc", version: "9.21", approvedAt: Date(), capabilities: RuntimeCapabilities(help: ""),
                                     sourcePath: "/opt/homebrew/bin/openconnect", sourceSHA256: "")
        var status = HelperStatus(protocolVersion: HelperConstants.protocolVersion, helperVersion: "x", runtime: nil, runtimeProblem: nil,
                                  userAuthorized: true, activeSessions: 0, stoppingConnections: [], openConnectRuntime: summary)
        XCTAssertNil(ServiceController.fortinetProblem(status), "Suporte ainda desconhecido não bloqueia")
        status.openConnectFortinet = true
        XCTAssertNil(ServiceController.fortinetProblem(status))
        status.openConnectFortinet = false
        let problem = ServiceController.fortinetProblem(status) ?? ""
        XCTAssertTrue(problem.contains("openfortivpn") && problem.contains("brew upgrade openconnect"), problem)
        // A helper of the previous protocol never sends the field.
        let older = try? JSONDecoder().decode(HelperStatus.self, from: Data(#"{"protocolVersion":10,"helperVersion":"1.3.2","userAuthorized":true,"activeSessions":0,"stoppingConnections":[]}"#.utf8))
        XCTAssertNotNil(older)
        XCTAssertNil(older?.openConnectFortinet)
    }
}

final class FortinetOpenConnectContractTests: XCTestCase {
    func testPinIsDerivedFromTheVerifiedCertificateOnly() throws {
        XCTAssertEqual(FortinetCertificatePin.certificateSHA256(FortinetFixtures.certificate), FortinetFixtures.certificateSHA256)
        XCTAssertEqual(try FortinetCertificatePin.pin(certificate: FortinetFixtures.certificate, trustedSHA256: FortinetFixtures.certificateSHA256),
                       FortinetFixtures.certificatePin)
        XCTAssertEqual(try FortinetCertificatePin.pin(certificate: FortinetFixtures.other, trustedSHA256: FortinetFixtures.otherSHA256.uppercased()),
                       FortinetFixtures.otherPin)
        // The two hashes are different things: the profile's digest is never the pin.
        XCTAssertNotEqual(Data(base64Encoded: FortinetFixtures.certificatePin)?.map { String(format: "%02x", $0) }.joined(), FortinetFixtures.certificateSHA256)
        // Another certificate (same or other key type) never yields a pin for the trusted digest.
        XCTAssertThrowsError(try FortinetCertificatePin.pin(certificate: FortinetFixtures.other, trustedSHA256: FortinetFixtures.certificateSHA256))
        XCTAssertThrowsError(try FortinetCertificatePin.pin(certificate: Data("not a certificate".utf8), trustedSHA256: FortinetFixtures.certificateSHA256))
        var truncated = FortinetFixtures.certificate
        truncated.removeLast(10)
        XCTAssertThrowsError(try FortinetCertificatePin.subjectPublicKeyInfo(truncated))
    }

    private func request(trusted: String, certificate: Data?, realm: String? = nil) -> FortinetOpenConnectRequest {
        FortinetOpenConnectRequest(connectionID: UUID(), host: "vpn.example.invalid", port: 10443, realm: realm, username: "ana",
                                   password: "senha-ficticia", trustedCertificate: trusted, gatewayCertificate: certificate)
    }

    func testHelperValidationBindsTheConnectionToTheTrustedCertificate() throws {
        let pinned = try request(trusted: FortinetFixtures.certificateSHA256, certificate: FortinetFixtures.certificate).validated()
        XCTAssertEqual(pinned.pin, FortinetFixtures.certificatePin)
        XCTAssertEqual(pinned.server, "vpn.example.invalid:10443")
        XCTAssertThrowsError(try request(trusted: FortinetFixtures.certificateSHA256, certificate: FortinetFixtures.other).validated())
        XCTAssertThrowsError(try request(trusted: FortinetFixtures.certificateSHA256, certificate: nil).validated())
        // Without a trusted digest the certificate macOS approved is pinned: the login is bound
        // to that key, never to openconnect's CA file. Without it, nothing starts.
        XCTAssertEqual(try request(trusted: "", certificate: FortinetFixtures.certificate).validated().pin, FortinetFixtures.certificatePin)
        XCTAssertNotEqual(try request(trusted: "", certificate: FortinetFixtures.other).validated().pin, FortinetFixtures.certificatePin)
        XCTAssertThrowsError(try request(trusted: "", certificate: nil).validated())
        XCTAssertThrowsError(try request(trusted: "", certificate: Data("not a certificate".utf8)).validated())
        XCTAssertEqual(try request(trusted: "", certificate: FortinetFixtures.certificate, realm: "vendas").validated().server,
                       "https://vpn.example.invalid:10443/remote/login?realm=vendas")
        XCTAssertThrowsError(try request(trusted: "", certificate: FortinetFixtures.certificate, realm: "a&b=c").validated())
        var empty = request(trusted: "", certificate: FortinetFixtures.certificate)
        empty.password = ""
        XCTAssertThrowsError(try empty.validated())
        empty.password = "linha\nquebrada"
        XCTAssertThrowsError(try empty.validated())
    }

    func testFinalConfigurationIsPinnedToTheApprovedKeyOnBothTrustPaths() throws {
        let script = "/var/db/tunnelmac/vpnc/script"
        // Profile with a trusted SHA-256 (openfortivpn's semantics) and profile approved by macOS.
        for (trusted, certificate) in [(FortinetFixtures.certificateSHA256, FortinetFixtures.certificate), ("", FortinetFixtures.certificate)] {
            let launch = try request(trusted: trusted, certificate: certificate).launchConfiguration(script: script)
            XCTAssertEqual(launch.content, """
                protocol=fortinet
                non-inter
                disable-ipv6
                no-system-trust
                user=ana
                servercert=pin-sha256:\(FortinetFixtures.certificatePin)
                script=\(script)

                """, "Caminho \(trusted.isEmpty ? "Keychain" : "fingerprint")")
            XCTAssertEqual(launch.server, "vpn.example.invalid:10443")
            XCTAssertEqual(launch.password, "senha-ficticia")
            XCTAssertFalse(launch.content.contains("senha-ficticia") || launch.content.contains("cafile"))
        }
        // No approved certificate, or one that is not the trusted one: no configuration at all.
        XCTAssertThrowsError(try request(trusted: "", certificate: nil).launchConfiguration(script: script))
        XCTAssertThrowsError(try request(trusted: FortinetFixtures.certificateSHA256, certificate: FortinetFixtures.other).launchConfiguration(script: script))
    }

    func testFortinetAndGlobalProtectArgumentsStayDistinct() throws {
        let fortinet = try OpenConnectConfigRenderer.renderFortinet(username: "ana", pin: FortinetFixtures.certificatePin, script: "/var/db/x/vpnc/script")
        let lines = fortinet.split(separator: "\n").map(String.init)
        XCTAssertEqual(lines.first, "protocol=fortinet")
        XCTAssertTrue(lines.contains("servercert=pin-sha256:\(FortinetFixtures.certificatePin)"))
        XCTAssertTrue(lines.contains("non-inter") && lines.contains("no-system-trust") && lines.contains("user=ana"))
        // The pin is the only source of trust: no CA file that would add trust anchors.
        XCTAssertFalse(lines.contains { $0.hasPrefix("cafile") || $0.hasPrefix("system-trust") })
        XCTAssertFalse(fortinet.contains("os=mac-intel") || fortinet.contains("usergroup") || fortinet.contains("protocol=gp"))
        XCTAssertFalse(fortinet.contains(FortinetFixtures.certificateSHA256), "O SHA-256 do certificado inteiro nunca vira pin")
        XCTAssertFalse(fortinet.contains("senha"), "A senha vai só pela entrada padrão")
        XCTAssertThrowsError(try OpenConnectConfigRenderer.renderFortinet(username: "ana", pin: "", script: "/s"), "Sem pin, não há lançamento")
        XCTAssertThrowsError(try OpenConnectConfigRenderer.renderFortinet(username: "ana", pin: "AAAA", script: "/s"))
        XCTAssertThrowsError(try OpenConnectConfigRenderer.renderFortinet(username: "ana", pin: FortinetFixtures.certificateSHA256, script: "/s"))
        XCTAssertThrowsError(try OpenConnectConfigRenderer.renderFortinet(username: "ana\nscript=/tmp/x", pin: FortinetFixtures.certificatePin, script: "/s"))

        let globalProtect = try OpenConnectConfigRenderer.render(username: "ana", cookieKind: .preloginCookie, trustedCertificate: "", script: "/s")
        XCTAssertTrue(globalProtect.hasPrefix("protocol=gp\nos=mac-intel\n"))
        XCTAssertTrue(globalProtect.contains("usergroup=gateway:prelogin-cookie"))
    }

    func testOpenConnectProtocolListFromVersion() {
        // Real `openconnect --version` output (9.21, Homebrew): the list is comma separated.
        let version = "OpenConnect version v9.21\nUsing GnuTLS 3.8.14. Features present: PKCS#11, RSA software token, HOTP software token, TOTP software token, Yubikey OATH, System keys, DTLS, ESP\nSupported protocols: anyconnect (default), nc, gp, pulse, f5, fortinet, array\nDefault vpnc-script (override with --script): /opt/homebrew/etc/vpnc/vpnc-script"
        XCTAssertEqual(RuntimeCapabilities.openConnectProtocols(version: version), ["anyconnect", "nc", "gp", "pulse", "f5", "fortinet", "array"])
        XCTAssertFalse(RuntimeCapabilities.openConnectProtocols(version: "OpenConnect version v8.10\nSupported protocols: anyconnect (default) nc gp pulse").contains("fortinet"))
        XCTAssertEqual(RuntimeCapabilities.openConnectProtocols(version: "Supported protocols: anyconnect (default) nc gp fortinet"), ["anyconnect", "nc", "gp", "fortinet"])
        XCTAssertTrue(RuntimeCapabilities.openConnectProtocols(version: "no list").isEmpty)
    }

    func testResolverKeysBelongToTheirSession() {
        let token = UUID().uuidString
        XCTAssertEqual(SupplementalDNSKey.owner(SupplementalDNSKey.group(token, 2)), token)
        XCTAssertEqual(SupplementalDNSKey.owner(token), token)
    }
}

final class FortinetSplitDNSTests: XCTestCase {
    private func parse(_ lines: [String]) -> FortinetSplitDNS {
        var split = FortinetSplitDNS()
        lines.forEach { split.feed($0) }
        return split
    }

    func testObservedShapeGivesOneGroupWithItsServers() {
        let split = parse(FortinetFixtures.oneGroup)
        XCTAssertEqual(split.groups, [.init(domains: ["corp.example.invalid"], servers: ["10.20.0.41", "10.20.0.42"])])
        XCTAssertEqual(split.tunnelServers, ["10.20.0.41", "10.20.0.42"])
        XCTAssertEqual(split.ignored, 0)
        XCTAssertFalse(split.usesTunnelServers)
    }

    func testTwoGroupsWithDifferentServersAreNeverMixed() {
        let split = parse([
            "WARNING: Got split-DNS domains corp.example.invalid,intra.example.invalid (not yet implemented)",
            "WARNING: Got split-DNS server 10.20.0.41 (not yet implemented)",
            "WARNING: Got split-DNS domains lab.example.invalid (not yet implemented)",
            "WARNING: Got split-DNS server 10.99.0.53 (not yet implemented)",
            "WARNING: Got split-DNS server 10.99.0.54 (not yet implemented)",
            "Got IPv4 DNS server 10.20.0.41",
        ])
        XCTAssertEqual(split.groups, [
            .init(domains: ["corp.example.invalid", "intra.example.invalid"], servers: ["10.20.0.41"]),
            .init(domains: ["lab.example.invalid"], servers: ["10.99.0.53", "10.99.0.54"]),
        ])
    }

    func testDuplicatedPartialAndUnknownLines() {
        let split = parse([
            "WARNING: Got split-DNS server 10.1.1.1 (not yet implemented)",            // no group yet
            "WARNING: Got split-DNS domains Corp.Example.Invalid. (not yet implemented)",
            "WARNING: Got split-DNS server 10.20.0.41 (not yet implemented)",
            "WARNING: Got split-DNS server 10.20.0.41 (not yet implemented)",          // repeated
            "WARNING: Got split-DNS server 10.20.0.4",                                // cut short
            "WARNING: Got split-DNS server 999.1.1.1 (not yet implemented)",            // invalid
            "WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)", // ipv6 section repeats it
            "WARNING: Got split-DNS server fd00::53 (not yet implemented)",            // IPv6: not routed
            "WARNING: Got split-DNS domains -bad-.invalid;ok.example.invalid (not yet implemented)",
            "WARNING: Got split-DNS server 10.30.0.1 (not yet implemented)",
            "AVISO: obtido split-DNS (traduzido)",
            "WARNING: Got split-DNS domains corp.example.invalid (implemented)",
        ])
        XCTAssertEqual(split.groups, [
            .init(domains: ["corp.example.invalid"], servers: ["10.20.0.41"]),
            .init(domains: ["ok.example.invalid"], servers: ["10.30.0.1"]),
        ])
        // orphan server, cut-short server, 999.1.1.1, fd00::53, -bad-.invalid, odd header
        XCTAssertEqual(split.ignored, 6)
    }

    func testServersAfterARejectedHeaderNeverJoinTheGroupBefore() {
        // An incomplete header between two groups: its servers are dropped, not added to "a".
        let incomplete = parse([
            "WARNING: Got split-DNS domains a.example.invalid (not yet implemented)",
            "WARNING: Got split-DNS server 10.1.0.1 (not yet implemented)",
            "WARNING: Got split-DNS domains b.example.invali",
            "WARNING: Got split-DNS server 10.66.0.66 (not yet implemented)",
            "WARNING: Got split-DNS domains c.example.invalid (not yet implemented)",
            "WARNING: Got split-DNS server 10.3.0.1 (not yet implemented)",
        ])
        XCTAssertEqual(incomplete.groups, [.init(domains: ["a.example.invalid"], servers: ["10.1.0.1"]),
                                           .init(domains: ["c.example.invalid"], servers: ["10.3.0.1"])])
        XCTAssertFalse(incomplete.groups.contains { $0.servers.contains("10.66.0.66") })

        // Past the limit, with repeated groups that are later merged: the last accepted group
        // keeps only its own server; the servers of the rejected headers go nowhere.
        var lines: [String] = []
        for index in 0..<(FortinetSplitDNS.maximumGroups * 2) {
            lines.append("WARNING: Got split-DNS domains g\(index % 4).example.invalid (not yet implemented)")
            lines.append("WARNING: Got split-DNS server 10.0.0.\(index % 4 + 1) (not yet implemented)")
        }
        for _ in 0..<3 {
            lines.append("WARNING: Got split-DNS domains extra.example.invalid (not yet implemented)")
            lines.append("WARNING: Got split-DNS server 10.66.0.66 (not yet implemented)")
        }
        let limited = parse(lines)
        XCTAssertEqual(limited.groups, (0..<4).map { .init(domains: ["g\($0).example.invalid"], servers: ["10.0.0.\($0 + 1)"]) })
        XCTAssertFalse(limited.groups.contains { $0.servers.contains("10.66.0.66") || $0.domains.contains("extra.example.invalid") })
        XCTAssertEqual(limited.ignored, 6) // three headers past the limit and their three servers
    }

    func testGroupWithoutServerUsesTheTunnelDNSOnlyForItsOwnDomains() {
        let split = parse([
            "WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)",
            "WARNING: Got split-DNS server 10.20.0.41 (not yet implemented)",
            "WARNING: Got split-DNS domains corp.example.invalid,files.example.invalid (not yet implemented)",
            "Got IPv4 DNS server 10.20.0.10",
        ])
        XCTAssertEqual(split.groups, [
            .init(domains: ["corp.example.invalid"], servers: ["10.20.0.41"]),
            .init(domains: ["files.example.invalid"], servers: ["10.20.0.10"]),
        ])
        XCTAssertTrue(split.usesTunnelServers)
    }

    func testNoSplitDNSGivesNothing() {
        let split = parse(["Got IPv4 DNS server 10.20.0.41", "Got IPv4 route 10.20.0.0/255.255.0.0", "Connected to HTTPS on vpn.example.invalid"])
        XCTAssertFalse(split.announced)
        XCTAssertTrue(split.groups.isEmpty)
    }
}

final class FortinetOpenConnectSessionTests: XCTestCase {
    private let ready = GlobalProtectRules.networkReady + "utun7."

    func testDNSReceivedBeforeTheTunnelIsAppliedOnlyWhenTheNetworkIsReady() {
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost(tunnel: ["10.20.0.41", "10.20.0.42"])
        let token = UUID().uuidString
        let session = FortinetOpenConnectSession(token: token, routes: "/nonexistent", dns: dns, host: host)
        var emitted: [String] = []
        session.emit = { emitted.append($0) }
        FortinetFixtures.oneGroup.forEach(session.clientOutput)
        XCTAssertTrue(dns.tokens().isEmpty, "Nada publicado antes de a interface e as rotas estarem prontas")
        session.clientOutput("[#] route add -net 10.20.0.0/16 -interface utun7")
        session.clientOutput(ready)
        let key = SupplementalDNSKey.group(token, 1)
        XCTAssertEqual(dns.tokens(), [key])
        XCTAssertEqual(dns.domains(key), ["corp.example.invalid"])
        XCTAssertEqual(dns.servers(key), ["10.20.0.41", "10.20.0.42"])
        // The Mac's default DNS stays: only per-domain resolvers, never the empty (catch-all) match.
        XCTAssertFalse(dns.tokens().contains { dns.domains($0).contains("") })
        XCTAssertTrue(emitted.contains { $0.contains("corp.example.invalid") })
        // Lines after the network is ready (a reconnect) do not republish anything.
        session.clientOutput("WARNING: Got split-DNS domains late.example.invalid (not yet implemented)")
        XCTAssertEqual(dns.tokens(), [key])
    }

    func testTwoGroupsGetTheirOwnResolversAndRoutesThroughTheTunnel() {
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost(tunnel: ["10.20.0.41"])
        let token = UUID().uuidString
        let session = FortinetOpenConnectSession(token: token, routes: "/nonexistent", dns: dns, host: host)
        for line in ["WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)",
                     "WARNING: Got split-DNS server 10.20.0.41 (not yet implemented)",
                     "WARNING: Got split-DNS domains lab.example.invalid (not yet implemented)",
                     "WARNING: Got split-DNS server 10.99.0.53 (not yet implemented)", ready] {
            session.clientOutput(line)
        }
        XCTAssertEqual(dns.servers(SupplementalDNSKey.group(token, 1)), ["10.20.0.41"])
        XCTAssertEqual(dns.domains(SupplementalDNSKey.group(token, 2)), ["lab.example.invalid"])
        XCTAssertEqual(dns.servers(SupplementalDNSKey.group(token, 2)), ["10.99.0.53"])
        // The second group's server was not covered by the gateway's routes: a host route on the tunnel.
        XCTAssertTrue(host.commands.contains { Array($0.dropFirst()) == ["-q", "-n", "add", "-inet", "-host", "10.99.0.53", "-interface", "utun7"] })
        XCTAssertFalse(host.commands.contains { $0.contains("10.20.0.41") && $0.contains("add") }, "Rota já coberta pelo gateway não é duplicada")
    }

    func testAServerOutsideTheTunnelIsNotPublished() {
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost()
        host.refuseRoutes = true
        let session = FortinetOpenConnectSession(token: UUID().uuidString, routes: "/nonexistent", dns: dns, host: host)
        var emitted: [String] = []
        session.emit = { emitted.append($0) }
        (FortinetFixtures.oneGroup + [ready]).forEach(session.clientOutput)
        XCTAssertTrue(dns.tokens().isEmpty, "Consultas internas nunca saem pela rede local")
        XCTAssertTrue(emitted.contains { $0.hasPrefix("[!]") })
    }

    func testWithoutSplitDNSTheDefaultDNSIsKeptAndSaidSo() {
        let dns = RecordingSupplementalDNS()
        let session = FortinetOpenConnectSession(token: UUID().uuidString, routes: "/nonexistent", dns: dns, host: TunnelRouteHost())
        var emitted: [String] = []
        session.emit = { emitted.append($0) }
        ["Got IPv4 DNS server 10.20.0.41", ready].forEach(session.clientOutput)
        XCTAssertTrue(dns.tokens().isEmpty)
        XCTAssertEqual(emitted.count, 1)
        XCTAssertTrue(emitted[0].hasPrefix("[!]"), emitted[0])
    }

    func testCleanupRemovesOnlyThisSessionsResolvers() {
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost(tunnel: ["10.20.0.41", "10.20.0.42"])
        let mine = UUID().uuidString, other = UUID().uuidString
        _ = dns.set(token: other, value: ["ServerAddresses": ["10.1.0.1"], "SupplementalMatchDomains": ["other.example.invalid"]])
        _ = dns.set(token: SupplementalDNSKey.group(other, 1), value: ["ServerAddresses": ["10.1.0.2"]])
        _ = dns.set(token: mine, value: ["ServerAddresses": ["10.20.0.41"]]) // the vpnc-script's own key
        let session = FortinetOpenConnectSession(token: mine, routes: "/nonexistent", dns: dns, host: host)
        (FortinetFixtures.oneGroup + [ready]).forEach(session.clientOutput)
        XCTAssertTrue(dns.tokens().contains(SupplementalDNSKey.group(mine, 1)))
        session.clientEnded()
        XCTAssertEqual(Set(dns.tokens()), [other, SupplementalDNSKey.group(other, 1)])
    }

    func testExplicitSplitDNSWinsOverTheSameSearchDomain() {
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost(tunnel: ["10.20.0.10", "10.99.0.53"])
        let token = UUID().uuidString
        let session = FortinetOpenConnectSession(token: token, routes: "/nonexistent", dns: dns, host: host)
        var emitted: [String] = []
        session.emit = { emitted.append($0) }
        // The gateway sends corp both as split DNS (own server) and as a search domain, plus a
        // search-only zone; the script publishes the tunnel's DNS for both search domains.
        let script: [String: Any] = ["ServerAddresses": ["10.20.0.10"], "SearchDomains": ["corp.example.invalid", "search.example.invalid"],
                                     "SupplementalMatchDomains": ["corp.example.invalid", "search.example.invalid"]]
        for line in ["WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)",
                     "WARNING: Got split-DNS server 10.99.0.53 (not yet implemented)",
                     "Got IPv4 DNS server 10.20.0.10"] { session.clientOutput(line) }
        _ = dns.set(token: token, value: script)
        session.clientOutput("[#] DNS da VPN ( 10.20.0.10 ) para corp.example.invalid search.example.invalid; os demais nomes seguem no DNS atual.")
        session.clientOutput(ready)
        let group = SupplementalDNSKey.group(token, 1)
        // One resolver per zone: corp only through its explicit server.
        XCTAssertEqual(dns.domains(group), ["corp.example.invalid"])
        XCTAssertEqual(dns.servers(group), ["10.99.0.53"])
        XCTAssertEqual(dns.domains(token), ["search.example.invalid"], "A zona só de busca segue no DNS geral do túnel")
        XCTAssertEqual(dns.servers(token), ["10.20.0.10"])
        XCTAssertEqual(dns.value(token)?["SearchDomains"] as? [String], ["corp.example.invalid", "search.example.invalid"], "Nomes curtos continuam")
        XCTAssertEqual(dns.tokens().filter { dns.domains($0).contains("corp.example.invalid") }, [group])
        XCTAssertTrue(emitted.contains { $0.hasPrefix("[i] corp.example.invalid") })

        // The script configures the network again ("connect", reported by networkReady): its
        // resolver comes back with both search domains, and corp is taken out again.
        _ = dns.set(token: token, value: script)
        session.clientOutput(ready)
        XCTAssertEqual(dns.domains(token), ["search.example.invalid"])

        // Disconnect: the group goes with the session; the script's key with the script's cleanup.
        session.clientEnded()
        XCTAssertFalse(dns.tokens().contains(group))
    }

    func testZonesAreComparedInCanonicalForm() {
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost(tunnel: ["10.99.0.53"])
        let token = UUID().uuidString
        let session = FortinetOpenConnectSession(token: token, routes: "/nonexistent", dns: dns, host: host)
        ["WARNING: Got split-DNS domains corp.example (not yet implemented)",
         "WARNING: Got split-DNS server 10.99.0.53 (not yet implemented)"].forEach(session.clientOutput)
        // The script kept the gateway's spelling: upper case and a trailing dot.
        _ = dns.set(token: token, value: ["ServerAddresses": ["10.20.0.10"], "SearchDomains": ["CORP.EXAMPLE.", "search.example"],
                                          "SupplementalMatchDomains": ["CORP.EXAMPLE.", "search.example"]])
        session.clientOutput(ready)
        XCTAssertEqual(dns.domains(token), ["search.example"])
        XCTAssertEqual(dns.tokens().filter { dns.domains($0).map(FortinetOpenConnectSession.canonical).contains("corp.example") },
                       [SupplementalDNSKey.group(token, 1)], "Um só resolver para a zona")
    }

    func testAFailedMoveKeepsTheScriptResolverAndSaysSo() {
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost(tunnel: ["10.99.0.53"])
        let token = UUID().uuidString
        let session = FortinetOpenConnectSession(token: token, routes: "/nonexistent", dns: dns, host: host)
        var emitted: [String] = []
        session.emit = { emitted.append($0) }
        ["WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)",
         "WARNING: Got split-DNS server 10.99.0.53 (not yet implemented)"].forEach(session.clientOutput)
        let script: [String: Any] = ["ServerAddresses": ["10.20.0.10"], "SearchDomains": ["corp.example.invalid"],
                                     "SupplementalMatchDomains": ["corp.example.invalid"]]
        _ = dns.set(token: token, value: script)
        // The group is published, then every later write to it fails: the search list cannot move.
        let group = SupplementalDNSKey.group(token, 1)
        session.clientOutput("[#] DNS da VPN ( 10.20.0.10 ) para corp.example.invalid; os demais nomes seguem no DNS atual.")
        dns.onSet = { key in if key == group, dns.value(group) != nil { dns.refused.insert(group) } }
        session.clientOutput(ready)
        XCTAssertEqual(dns.domains(token), ["corp.example.invalid"], "O resolver do script fica: nomes curtos continuam")
        XCTAssertEqual(dns.value(token)?["SearchDomains"] as? [String], ["corp.example.invalid"])
        XCTAssertNil(dns.value(group)?["SearchDomains"])
        XCTAssertTrue(emitted.contains { $0.hasPrefix("[!]") && $0.contains("corp.example.invalid") })
        XCTAssertFalse(emitted.contains { $0.hasPrefix("[i] corp.example.invalid") }, "Nenhuma mensagem de sucesso")

        // Same when the script's own resolver cannot be rewritten (a zone remains on it).
        let other = RecordingSupplementalDNS(), otherToken = UUID().uuidString
        let partial = FortinetOpenConnectSession(token: otherToken, routes: "/nonexistent", dns: other, host: TunnelRouteHost(tunnel: ["10.99.0.53"]))
        var said: [String] = []
        partial.emit = { said.append($0) }
        ["WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)",
         "WARNING: Got split-DNS server 10.99.0.53 (not yet implemented)"].forEach(partial.clientOutput)
        _ = other.set(token: otherToken, value: ["ServerAddresses": ["10.20.0.10"],
                                                 "SupplementalMatchDomains": ["corp.example.invalid", "search.example.invalid"]])
        other.refused.insert(otherToken)
        partial.clientOutput(ready)
        XCTAssertEqual(other.domains(otherToken), ["corp.example.invalid", "search.example.invalid"])
        XCTAssertTrue(said.contains { $0.hasPrefix("[!]") })
    }

    func testAPlainReconnectLeavesTheReconciledResolversAlone() {
        // openconnect keeps the tunnel and runs the script with "reconnect": it touches no
        // resolver and reports no networkReady, so the reconciled state simply stays.
        XCTAssertTrue(GlobalProtectNetwork.script.contains("\treconnect) ;;"))
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost(tunnel: ["10.99.0.53"])
        let token = UUID().uuidString
        let session = FortinetOpenConnectSession(token: token, routes: "/nonexistent", dns: dns, host: host)
        ["WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)",
         "WARNING: Got split-DNS server 10.99.0.53 (not yet implemented)"].forEach(session.clientOutput)
        _ = dns.set(token: token, value: ["ServerAddresses": ["10.20.0.10"], "SupplementalMatchDomains": ["corp.example.invalid", "search.example.invalid"]])
        session.clientOutput(ready)
        let before = dns.domains(token)
        ["Reconnected to HTTPS on vpn.example.invalid", "Established DTLS connection (using GnuTLS)."].forEach(session.clientOutput)
        XCTAssertEqual(dns.domains(token), before)
        XCTAssertEqual(before, ["search.example.invalid"])
    }

    /// The search list was moved to the group, but the store refuses to remove the script's
    /// resolver: it stays published (zones and short names keep resolving), the group goes back
    /// to its previous value, and the log warns instead of announcing success.
    func testARefusedRemovalKeepsTheScriptResolverAndSaysSo() {
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost(tunnel: ["10.99.0.53"])
        let token = UUID().uuidString
        let session = FortinetOpenConnectSession(token: token, routes: "/nonexistent", dns: dns, host: host)
        var emitted: [String] = []
        session.emit = { emitted.append($0) }
        ["WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)",
         "WARNING: Got split-DNS server 10.99.0.53 (not yet implemented)"].forEach(session.clientOutput)
        let script: [String: Any] = ["ServerAddresses": ["10.20.0.10"], "SearchDomains": ["corp.example.invalid"],
                                     "SupplementalMatchDomains": ["corp.example.invalid"]]
        _ = dns.set(token: token, value: script)
        dns.refusedRemovals = [token]
        session.clientOutput(ready)
        let group = SupplementalDNSKey.group(token, 1)
        XCTAssertEqual(dns.domains(token), ["corp.example.invalid"], "O resolver do script continua respondendo")
        XCTAssertEqual(dns.value(token)?["SearchDomains"] as? [String], ["corp.example.invalid"])
        XCTAssertEqual(dns.servers(group), ["10.99.0.53"], "O grupo explícito continua publicado")
        XCTAssertNil(dns.value(group)?["SearchDomains"], "O grupo volta ao valor anterior")
        XCTAssertTrue(emitted.contains { $0.hasPrefix("[!]") && $0.contains("corp.example.invalid") }, "\(emitted)")
        XCTAssertFalse(emitted.contains { $0.hasPrefix("[i] corp.example.invalid") }, "Nenhuma mensagem de sucesso")
        // Without the refusal the same sequence moves the list and removes the script's resolver.
        dns.refusedRemovals = []
        session.clientEnded()
        XCTAssertNil(dns.value(group))
    }

    func testWhenEveryScriptZoneIsExplicitItsSearchListMovesToTheGroup() {
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost(tunnel: ["10.99.0.53"])
        let token = UUID().uuidString
        let session = FortinetOpenConnectSession(token: token, routes: "/nonexistent", dns: dns, host: host)
        ["WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)",
         "WARNING: Got split-DNS server 10.99.0.53 (not yet implemented)"].forEach(session.clientOutput)
        _ = dns.set(token: token, value: ["ServerAddresses": ["10.20.0.10"], "SearchDomains": ["corp.example.invalid"],
                                          "SupplementalMatchDomains": ["corp.example.invalid"]])
        session.clientOutput(ready)
        let group = SupplementalDNSKey.group(token, 1)
        XCTAssertNil(dns.value(token), "Sem zona própria, o resolver do script sai")
        XCTAssertEqual(dns.servers(group), ["10.99.0.53"])
        XCTAssertEqual(dns.value(group)?["SearchDomains"] as? [String], ["corp.example.invalid"])
        session.clientEnded()
        XCTAssertTrue(dns.tokens().isEmpty)
    }

    func testFullTunnelResolverIsLeftAlone() {
        let dns = RecordingSupplementalDNS(), host = TunnelRouteHost(tunnel: ["10.99.0.53"])
        let token = UUID().uuidString
        let session = FortinetOpenConnectSession(token: token, routes: "/nonexistent", dns: dns, host: host)
        ["WARNING: Got split-DNS domains corp.example.invalid (not yet implemented)",
         "WARNING: Got split-DNS server 10.99.0.53 (not yet implemented)"].forEach(session.clientOutput)
        _ = dns.set(token: token, value: ["ServerAddresses": ["10.20.0.10"], "SupplementalMatchDomains": [""]])
        session.clientOutput(ready)
        XCTAssertEqual(dns.domains(token), [""], "Um domínio específico sempre vence o resolver de todos os nomes")
        XCTAssertEqual(dns.domains(SupplementalDNSKey.group(token, 1)), ["corp.example.invalid"])
    }

    func testIncompleteNetworkStopsTheSession() {
        let session = FortinetOpenConnectSession(token: UUID().uuidString, routes: "/nonexistent", dns: RecordingSupplementalDNS(), host: TunnelRouteHost())
        var stopped = false
        session.fail = { stopped = true }
        session.clientOutput(GlobalProtectRules.networkFailure + " 10.20.0.41.")
        XCTAssertTrue(stopped)
    }

    func testVPNCScriptLeavesTheFortinetDNSMessageToTheHelper() {
        XCTAssertTrue(GlobalProtectNetwork.script.contains(#"[ "$TUNNELMAC_PROTOCOL" = fortinet ] || echo "[!] O gateway não informou domínios"#))
    }
}

@MainActor
final class FortinetClientLaunchTests: XCTestCase {
    private final class Box { var fortinet: [FortinetOpenConnectRequest] = []; var openfortivpn: [ConnectionRequest] = [] }

    private func manager(probe: GatewayCertificateProbe, box: Box) -> VPNManager {
        let manager = VPNManager()
        var harness = VPNManager.LaunchHarness(help: "Usage: openfortivpn [-c <file>] [-v|-q] --config --trusted-cert openfortivpn") { session, request, _ in
            box.openfortivpn.append(request); session.state = .connecting
        }
        harness.fortinetOpenConnectLaunched = { session, request in box.fortinet.append(request); session.state = .connecting }
        harness.gatewayCertificate = { _, _ in probe }
        manager.harness = harness
        return manager
    }

    private func settle(_ session: Session) async {
        for _ in 0..<200 where session.state == .authorizing { try? await Task.sleep(nanoseconds: 5_000_000) }
    }

    func testTheChosenClientIsTheOneThatRuns() async {
        let box = Box()
        let manager = manager(probe: GatewayCertificateProbe(trusted: true, leaf: FortinetFixtures.certificate, error: nil), box: box)
        var chosen = Connection(name: "Nova", server: "vpn.example.invalid", port: 10443, username: "ana")
        chosen.fortinetClient = .openconnect
        manager.connect(chosen, password: "senha-ficticia")
        await settle(manager.session(chosen.id))
        XCTAssertEqual(box.fortinet.map(\.connectionID), [chosen.id])
        XCTAssertTrue(box.openfortivpn.isEmpty)
        // Without a trusted SHA-256, the certificate macOS approved travels and its key is pinned.
        XCTAssertEqual(box.fortinet.first?.gatewayCertificate, FortinetFixtures.certificate)
        XCTAssertEqual(try box.fortinet.first?.validated().pin, FortinetFixtures.certificatePin)

        let legacy = Connection(name: "Antiga", server: "vpn.example.invalid", port: 10443, username: "ana")
        manager.connect(legacy, password: "senha-ficticia")
        await settle(manager.session(legacy.id))
        XCTAssertEqual(box.openfortivpn.map(\.connectionID), [legacy.id])
        XCTAssertEqual(box.fortinet.count, 1)
    }

    func testTrustedCertificateTravelsForTheHelperToPin() async throws {
        let box = Box()
        let manager = manager(probe: GatewayCertificateProbe(trusted: false, leaf: FortinetFixtures.certificate, error: nil), box: box)
        var connection = Connection(name: "Fixado", server: "vpn.example.invalid", username: "ana", trustedCertificate: FortinetFixtures.certificateSHA256)
        connection.fortinetClient = .openconnect
        manager.connect(connection, password: "senha-ficticia")
        await settle(manager.session(connection.id))
        let request = try XCTUnwrap(box.fortinet.first)
        XCTAssertEqual(request.gatewayCertificate, FortinetFixtures.certificate)
        XCTAssertEqual(try request.validated().pin, FortinetFixtures.certificatePin)
    }

    func testDifferentCertificateFailsBeforeAnyCredentialLeaves() async {
        let box = Box()
        let manager = manager(probe: GatewayCertificateProbe(trusted: false, leaf: FortinetFixtures.other, error: nil), box: box)
        var connection = Connection(name: "Fixado", server: "vpn.example.invalid", username: "ana", trustedCertificate: FortinetFixtures.certificateSHA256)
        connection.fortinetClient = .openconnect
        manager.connect(connection, password: "senha-ficticia")
        let session = manager.session(connection.id)
        await settle(session)
        XCTAssertTrue(box.fortinet.isEmpty && box.openfortivpn.isEmpty, "Nenhum cliente recebeu a senha")
        XCTAssertEqual(session.state, .failed)
        XCTAssertTrue(session.certificateValidationFailed)
        XCTAssertEqual(session.suggestedCertificate, FortinetFixtures.otherSHA256)
        XCTAssertNil(session.retryDelay)

        // Untrusted chain and no pinned digest: same stop, offering the certificate seen.
        let unpinned = self.manager(probe: GatewayCertificateProbe(trusted: false, leaf: FortinetFixtures.other, error: nil), box: box)
        var plain = Connection(name: "Sem fixar", server: "vpn.example.invalid", username: "ana")
        plain.fortinetClient = .openconnect
        unpinned.connect(plain, password: "senha-ficticia")
        await settle(unpinned.session(plain.id))
        XCTAssertTrue(box.fortinet.isEmpty)
        XCTAssertEqual(unpinned.session(plain.id).suggestedCertificate, FortinetFixtures.otherSHA256)
    }

    func testMacOSTrustMustBeConclusiveAndBindsTheLoginToTheApprovedKey() async throws {
        // A corporate CA trusted in the Keychain but absent from openconnect's CA file: macOS
        // approves, the approved key is pinned, so the CA file no longer decides.
        let box = Box()
        let corporate = manager(probe: GatewayCertificateProbe(trusted: true, leaf: FortinetFixtures.other, error: nil), box: box)
        var plain = Connection(name: "CA corporativa", server: "vpn.example.invalid", username: "ana")
        plain.fortinetClient = .openconnect
        corporate.connect(plain, password: "senha-ficticia")
        await settle(corporate.session(plain.id))
        let request = try XCTUnwrap(box.fortinet.first)
        let pin = try request.validated().pin
        XCTAssertEqual(pin, try FortinetCertificatePin.pin(approvedCertificate: FortinetFixtures.other))
        let config = try OpenConnectConfigRenderer.renderFortinet(username: "ana", pin: pin, script: "/s")
        XCTAssertTrue(config.contains("servercert=pin-sha256:\(pin)"))

        // Inconclusive answers stop before any launch with credentials.
        for probe in [GatewayCertificateProbe(trusted: nil, leaf: nil, error: "tempo esgotado"),
                      GatewayCertificateProbe(trusted: true, leaf: nil, error: nil),
                      GatewayCertificateProbe(trusted: false, leaf: nil, error: nil)] {
            let stopped = Box()
            let manager = manager(probe: probe, box: stopped)
            var connection = Connection(name: "Sem resposta", server: "vpn.example.invalid", username: "ana")
            connection.fortinetClient = .openconnect
            manager.connect(connection, password: "senha-ficticia")
            await settle(manager.session(connection.id))
            XCTAssertTrue(stopped.fortinet.isEmpty && stopped.openfortivpn.isEmpty, "\(probe)")
            XCTAssertEqual(manager.session(connection.id).state, .failed)
        }

        // The key changes between the check and the login: openconnect 9.21 refuses the pin with
        // this exact line (main.c), and the session reports a certificate failure (no retry).
        let session = Session(id: UUID())
        session.begin(client: "OpenConnect")
        session.acceptFortinetOpenConnect("Server certificate verify failed: signer not found")
        XCTAssertFalse(session.certificateValidationFailed, "Só informação; a decisão é do pin")
        session.acceptFortinetOpenConnect("None of the 1 fingerprint(s) specified via --servercert match server's certificate: pin-sha256:Gh8A7J1c3Aabc7G/nUCrl2V8MOdhcRVqnVal2YDBTHY=")
        XCTAssertTrue(session.certificateValidationFailed && session.retryBlocked)
        // "signer not found" followed by the acceptance by the pin: nothing is refused.
        let accepted = Session(id: UUID())
        accepted.begin(client: "OpenConnect")
        for line in ["SSL negotiation with vpn.example.invalid", "Server certificate verify failed: signer not found",
                     "Connected to HTTPS on vpn.example.invalid with ciphersuite (TLS1.3)-(ECDHE-SECP384R1)-(RSA-PSS-RSAE-SHA256)-(AES-256-GCM)",
                     GlobalProtectRules.networkReady + "utun7."] {
            accepted.acceptFortinetOpenConnect(line)
        }
        XCTAssertFalse(accepted.certificateValidationFailed || accepted.retryBlocked)
        XCTAssertEqual(accepted.state, .connected)
    }

    func testCertificateProbeKeepsTheOriginIdentityOnly() async throws {
        XCTAssertTrue(NetworkCertificates.Capture.isOrigin(challengeHost: "VPN.example.invalid", challengePort: 10443,
                                                           host: "vpn.example.invalid", port: 10443))
        XCTAssertFalse(NetworkCertificates.Capture.isOrigin(challengeHost: "portal.example.invalid", challengePort: 10443,
                                                            host: "vpn.example.invalid", port: 10443), "302 para outra origem")
        XCTAssertFalse(NetworkCertificates.Capture.isOrigin(challengeHost: "vpn.example.invalid", challengePort: 443,
                                                            host: "vpn.example.invalid", port: 10443), "Outra porta é outra origem")
        XCTAssertTrue(NetworkCertificates.Capture.isOrigin(challengeHost: "fd00::1", challengePort: 443, host: "[fd00::1]", port: 443))
        // Redirects are refused: a 302 never reaches a portal with another certificate.
        let capture = NetworkCertificates.Capture(host: "vpn.example.invalid", port: 10443)
        let urlSession = URLSession(configuration: .ephemeral, delegate: capture, delegateQueue: nil)
        defer { urlSession.invalidateAndCancel() }
        let original = try XCTUnwrap(URL(string: "https://vpn.example.invalid:10443/"))
        let task = urlSession.dataTask(with: original)
        let response = try XCTUnwrap(HTTPURLResponse(url: original, statusCode: 302, httpVersion: "HTTP/1.1",
                                                     headerFields: ["Location": "https://portal.example.invalid/"]))
        var followed: URLRequest? = URLRequest(url: original)
        capture.urlSession(urlSession, task: task, willPerformHTTPRedirection: response,
                           newRequest: URLRequest(url: try XCTUnwrap(URL(string: "https://portal.example.invalid/")))) { followed = $0 }
        XCTAssertNil(followed)
        XCTAssertTrue(capture.chain.isEmpty)
    }

    func testUnsupportedCombinationNeverFallsBackToTheOtherClient() async {
        let box = Box()
        let manager = manager(probe: GatewayCertificateProbe(trusted: true, leaf: FortinetFixtures.certificate, error: nil), box: box)
        var saml = Connection(name: "SAML", server: "vpn.example.invalid", authentication: .saml)
        saml.fortinetClient = .openconnect
        manager.connect(saml, password: nil)
        await settle(manager.session(saml.id))
        XCTAssertTrue(box.fortinet.isEmpty && box.openfortivpn.isEmpty)
        XCTAssertEqual(manager.session(saml.id).state, .failed)
    }

    func testRefusedLoginOrSecondFactorBlocksRetries() {
        let session = Session(id: UUID())
        session.begin(client: "OpenConnect")
        session.acceptFortinetOpenConnect("User input required in non-interactive mode")
        XCTAssertTrue(session.authenticationRejected && session.retryBlocked)
        XCTAssertTrue(session.logs.last?.contains("openfortivpn") == true)
        let refused = Session(id: UUID())
        refused.begin(client: "OpenConnect")
        refused.acceptFortinetOpenConnect("Invalid credentials; try again.")
        refused.acceptFortinetOpenConnect("User input required in non-interactive mode")
        XCTAssertTrue(refused.authenticationRejected)
        XCTAssertEqual(refused.logs.filter { $0.contains("Confira") }.count, 1, "Uma só explicação")
        let certificate = Session(id: UUID())
        certificate.begin(client: "OpenConnect")
        certificate.probedCertificate = FortinetFixtures.otherSHA256
        // openconnect prints this before accepting the pinned key: not a failure by itself.
        certificate.acceptFortinetOpenConnect("Server certificate verify failed: signer not found")
        XCTAssertFalse(certificate.certificateValidationFailed || certificate.retryBlocked)
        certificate.acceptFortinetOpenConnect("Certificate from VPN server \"vpn.example.invalid\" failed verification.")
        XCTAssertTrue(certificate.certificateValidationFailed)
        XCTAssertEqual(certificate.suggestedCertificate, FortinetFixtures.otherSHA256)
        let up = Session(id: UUID())
        up.begin(client: "OpenConnect")
        up.acceptFortinetOpenConnect(GlobalProtectRules.networkReady + "utun7.")
        XCTAssertEqual(up.state, .connected)
        // FortiGate DTLS heartbeats: one explanation, no warning or hex dump lines.
        let before = up.logs.count
        for _ in 0..<3 {
            up.acceptFortinetOpenConnect("Unexpected pre-PPP packet header for encap 5.")
            up.acceptFortinetOpenConnect("< 0000:  00 13 47 46 74 79 70 65  00 68 65 61 72 74 62 65  |..GFtype.heartbe|")
            up.acceptFortinetOpenConnect("< 0010:  61 74 00                                          |at.|")
        }
        XCTAssertEqual(up.logs.count, before + 1)
        XCTAssertTrue(up.logs.last?.contains("heartbeat") == true)
        XCTAssertEqual(up.state, .connected)
    }
}
