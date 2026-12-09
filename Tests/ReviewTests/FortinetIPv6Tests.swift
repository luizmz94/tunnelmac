import XCTest
import VPNHelperShared
@testable import VPNHelperCore
@testable import VPNApp

/// A Fortinet gateway given as an IPv6 literal (documentation prefix 2001:db8::/32): the
/// certificate check, the SAML start and exchange URLs and openconnect's server argument all
/// point at the same host and port. Names, IPv4 and the default port keep their form.
@MainActor
final class FortinetIPv6Tests: XCTestCase {
    /// Host and port a URL (or openconnect's server argument read as one) points at.
    private func target(_ url: URL?) -> String? {
        guard let url, let host = url.host else { return nil }
        return "\(host)|\(url.port ?? 443)"
    }

    private func server(_ host: String, _ port: Int, realm: String = "") throws -> String {
        try FortinetOpenConnectRequest(connectionID: UUID(), host: host, port: port, realm: realm.isEmpty ? nil : realm,
                                       username: "ana", password: "senha-ficticia", trustedCertificate: "",
                                       gatewayCertificate: FortinetFixtures.certificate).validated().server
    }

    func testTheProfileKeepsTheBracketedAddress() throws {
        let parsed = try GatewayAddress.parse("[2001:db8::1]:10443")
        XCTAssertEqual(parsed.host, "[2001:db8::1]")
        XCTAssertEqual(parsed.port, 10443)
        var connection = Connection(name: "IPv6", server: parsed.host, port: parsed.port, username: "ana")
        connection.fortinetClient = .openconnect
        XCTAssertEqual(try connection.validated().server, "[2001:db8::1]")
        XCTAssertEqual(GatewayAddress.display(host: parsed.host, port: parsed.port, realm: ""), "[2001:db8::1]:10443")
    }

    /// [2001:db8::1] on 10443: the four addresses, exactly, and all on the same host and port.
    func testIPv6WithPortBuildsTheSameTargetEverywhere() throws {
        let host = "[2001:db8::1]", port = 10443
        let probe = GatewayCertificateProbe.url(host: host, port: port)
        let start = FortinetSAML.startURL(host: host, port: port, realm: "")
        let exchange = FortinetSAML.exchangeURL(host: host, port: port, id: "abc-1")
        let argument = try server(host, port)
        XCTAssertEqual(probe?.absoluteString, "https://[2001:db8::1]:10443/")
        XCTAssertEqual(start?.absoluteString, "https://[2001:db8::1]:10443/remote/saml/start?redirect=1")
        XCTAssertEqual(exchange?.absoluteString, "https://[2001:db8::1]:10443/remote/saml/auth_id?id=abc-1")
        XCTAssertEqual(argument, "[2001:db8::1]:10443", "openconnect lê o IPv6 entre colchetes e a porta depois do último ':'")
        let expected = "2001:db8::1|10443"
        XCTAssertEqual([target(probe), target(start), target(exchange), target(URL(string: "https://" + argument))],
                       [expected, expected, expected, expected])
        // With a realm, openconnect gets the login page URL with the bracketed address.
        XCTAssertEqual(try server(host, port, realm: "vendas"), "https://[2001:db8::1]:10443/remote/login?realm=vendas")
    }

    /// Saved with or without brackets on the default port: always bracketed in URLs and in the
    /// argument (without them openconnect would take ":1" as the port).
    func testIPv6OnTheDefaultPort() throws {
        for host in ["[2001:db8::1]", "2001:db8::1"] {
            XCTAssertEqual(GatewayCertificateProbe.url(host: host, port: 443)?.absoluteString, "https://[2001:db8::1]/", host)
            XCTAssertEqual(FortinetSAML.startURL(host: host, port: 443, realm: "")?.absoluteString,
                           "https://[2001:db8::1]:443/remote/saml/start?redirect=1", host)
            XCTAssertEqual(FortinetSAML.exchangeURL(host: host, port: 443, id: "abc-1")?.absoluteString,
                           "https://[2001:db8::1]:443/remote/saml/auth_id?id=abc-1", host)
            XCTAssertEqual(try server(host, 443), "[2001:db8::1]", host)
        }
    }

    /// Names and IPv4 keep exactly the form they had.
    func testNamesAndIPv4AreUnchanged() throws {
        XCTAssertEqual(GatewayCertificateProbe.url(host: "vpn.example.invalid", port: 443)?.absoluteString, "https://vpn.example.invalid/")
        XCTAssertEqual(GatewayCertificateProbe.url(host: "vpn.example.invalid", port: 10443)?.absoluteString, "https://vpn.example.invalid:10443/")
        XCTAssertEqual(GatewayCertificateProbe.url(host: "192.0.2.10", port: 10443)?.absoluteString, "https://192.0.2.10:10443/")
        XCTAssertEqual(FortinetSAML.startURL(host: "vpn.example.invalid", port: 443, realm: "")?.absoluteString,
                       "https://vpn.example.invalid:443/remote/saml/start?redirect=1")
        XCTAssertEqual(FortinetSAML.exchangeURL(host: "192.0.2.10", port: 10443, id: "abc-1")?.absoluteString,
                       "https://192.0.2.10:10443/remote/saml/auth_id?id=abc-1")
        XCTAssertEqual(try server("vpn.example.invalid", 443), "vpn.example.invalid")
        XCTAssertEqual(try server("vpn.example.invalid", 10443), "vpn.example.invalid:10443")
        XCTAssertEqual(try server("192.0.2.10", 10443), "192.0.2.10:10443")
        XCTAssertEqual(try server("vpn.example.invalid", 10443, realm: "vendas"), "https://vpn.example.invalid:10443/remote/login?realm=vendas")
        for (input, output) in [("[2001:db8::1]", "[2001:db8::1]"), ("2001:db8::1", "[2001:db8::1]"), ("vpn.example.invalid", "vpn.example.invalid"),
                                ("192.0.2.10", "192.0.2.10")] {
            XCTAssertEqual(ConnectionRules.urlHost(input), output)
        }
    }

    /// The app's own path for an IPv6 SAML profile: the certificate check, the browser login and
    /// the request to the helper all carry the same host and port.
    func testAppFlowKeepsHostAndPortForIPv6() async throws {
        var probed: [String] = []
        var logins: [Connection] = []
        var requests: [FortinetOpenConnectRequest] = []
        let manager = VPNManager()
        var harness = VPNManager.LaunchHarness(help: "openfortivpn --config --trusted-cert") { _, _, _ in }
        harness.gatewayCertificate = { host, port in
            probed.append("\(host)|\(port)")
            return GatewayCertificateProbe(trusted: true, leaf: FortinetFixtures.certificate, error: nil)
        }
        harness.fortinetSAMLLogin = { connection, _ in logins.append(connection); return FortinetSAMLFixtures.cookie }
        harness.fortinetOpenConnectLaunched = { session, request in requests.append(request); session.state = .connecting }
        manager.harness = harness
        let parsed = try GatewayAddress.parse("[2001:db8::1]:10443")
        var connection = Connection(name: "IPv6", server: parsed.host, port: parsed.port, authentication: .saml)
        connection.fortinetClient = .openconnect
        manager.connect(connection, password: nil)
        for _ in 0..<400 where requests.isEmpty { try await Task.sleep(nanoseconds: 5_000_000) }
        let request = try XCTUnwrap(requests.first)
        XCTAssertEqual(probed, ["[2001:db8::1]|10443"])
        let login = try XCTUnwrap(logins.first)
        XCTAssertEqual(FortinetSAML.startURL(host: login.server, port: login.port, realm: login.realm)?.absoluteString,
                       "https://[2001:db8::1]:10443/remote/saml/start?redirect=1")
        XCTAssertEqual(try request.validated().server, "[2001:db8::1]:10443")
    }
}

/// The argument the real helper and supervisor hand to the openconnect process (stand-in that
/// prints its argv), for the IPv6 profile on 10443, with a password and with a SAML session.
final class FortinetIPv6HelperTests: XCTestCase {
    typealias Fixture = FortinetClientCertificateHelperTests.Fixture

    func testOpenConnectProcessGetsTheBracketedAddress() throws {
        let fixture = try Fixture()
        defer { fixture.tearDown() }
        try fixture.installStandIn()
        let password = FortinetOpenConnectRequest(connectionID: UUID(), host: "[2001:db8::1]", port: 10443, realm: nil, username: "ana",
                                                  password: "senha-ficticia", trustedCertificate: "", gatewayCertificate: FortinetFixtures.certificate)
        let saml = FortinetOpenConnectRequest(connectionID: UUID(), host: "[2001:db8::1]", port: 10443, realm: nil, username: "",
                                              password: "", trustedCertificate: "", gatewayCertificate: FortinetFixtures.certificate,
                                              cookie: FortinetSAMLFixtures.cookie)
        for (request, mode) in [(password, "--passwd-on-stdin"), (saml, "--cookie-on-stdin")] {
            guard case .started(let token, _)? = fixture.send(.startFortinetOpenConnect(request)) else { return XCTFail("\(fixture.lines)") }
            XCTAssertTrue(fixture.wait { $0 == "ARGS:--config=/dev/fd/3 \(mode) [2001:db8::1]:10443" }, "\(fixture.lines)")
            _ = fixture.send(.stop(token: token))
            let stopped = Date().addingTimeInterval(10)
            while fixture.core.sessionCount > 0 && Date() < stopped { usleep(50_000) }
        }
    }
}

/// The editor shows GatewayAddress.display and saves what GatewayAddress.parse reads back: a
/// profile saved with an IPv6 literal without brackets keeps its address, port and realm.
final class FortinetIPv6EditorTests: XCTestCase {
    private func roundTrip(host: String, port: Int, realm: String) throws -> (shown: String, host: String, port: Int, realm: String) {
        let shown = GatewayAddress.display(host: host, port: port, realm: realm)
        let parsed = try GatewayAddress.parse(shown)
        return (shown, parsed.host, parsed.port, parsed.realm)
    }

    func testIPv6WithoutBracketsOnAnotherPortKeepsTheGateway() throws {
        let result = try roundTrip(host: "2001:db8::1", port: 10443, realm: "")
        XCTAssertEqual(result.shown, "[2001:db8::1]:10443")
        XCTAssertEqual(ConnectionRules.urlHost(result.host), "[2001:db8::1]", "O endereço continua o mesmo")
        XCTAssertEqual(result.port, 10443)
        XCTAssertEqual(result.realm, "")
    }

    func testIPv6WithoutBracketsWithRealmKeepsTheGateway() throws {
        let result = try roundTrip(host: "2001:db8::1", port: 443, realm: "vendas")
        XCTAssertEqual(result.shown, "[2001:db8::1]:443/vendas")
        XCTAssertEqual(ConnectionRules.urlHost(result.host), "[2001:db8::1]")
        XCTAssertEqual(result.port, 443)
        XCTAssertEqual(result.realm, "vendas")
    }

    /// The other forms round-trip exactly as before.
    func testOtherFormsRoundTripUnchanged() throws {
        for (host, port, realm, shown) in [("2001:db8::1", 443, "", "2001:db8::1"), ("[2001:db8::1]", 10443, "", "[2001:db8::1]:10443"),
                                           ("[2001:db8::1]", 443, "vendas", "[2001:db8::1]:443/vendas"),
                                           ("vpn.example.invalid", 443, "", "vpn.example.invalid"),
                                           ("vpn.example.invalid", 10443, "vendas", "vpn.example.invalid:10443/vendas"),
                                           ("192.0.2.10", 443, "vendas", "192.0.2.10:443/vendas")] {
            let result = try roundTrip(host: host, port: port, realm: realm)
            XCTAssertEqual(result.shown, shown)
            XCTAssertEqual([result.host, String(result.port), result.realm], [host, String(port), realm], shown)
        }
    }
}
