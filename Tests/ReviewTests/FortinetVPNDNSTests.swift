import XCTest
import Darwin
import VPNHelperShared
@testable import VPNHelperCore
@testable import VPNApp

/// "Usar o DNS da VPN" (Fortinet): the gateway's DNS servers answer every name while the
/// tunnel is up, and the previous DNS returns when it ends.
final class FortinetVPNDNSModelTests: XCTestCase {
    private func decode(_ json: String) throws -> Connection { try JSONDecoder().decode(Connection.self, from: Data(json.utf8)) }
    private let legacyJSON = #"{"id":"7D1F8A2C-0000-4000-8000-000000000001","name":"Escritório","server":"vpn.example.invalid","port":443,"username":"ana","authentication":"password","trustedCertificate":""}"#

    func testSavedConnectionsKeepTheirDNSAndTheChoiceSurvivesSaving() throws {
        let legacy = try decode(legacyJSON)
        XCTAssertNil(legacy.vpnDNS)
        XCTAssertFalse(legacy.usesVPNDNS, "Cadastro salvo antes da opção: DNS do Mac, como antes")
        let encoded = String(decoding: try JSONEncoder().encode(try legacy.validated()), as: UTF8.self)
        XCTAssertFalse(encoded.contains("vpnDNS"), encoded)
        for value in [true, false] {
            var connection = legacy
            connection.vpnDNS = value
            let reopened = try decode(String(decoding: try JSONEncoder().encode(try connection.validated()), as: UTF8.self))
            XCTAssertEqual(reopened.vpnDNS, value)
            XCTAssertEqual(reopened.usesVPNDNS, value)
        }
        let unexpected = try decode(legacyJSON.replacingOccurrences(of: #""trustedCertificate":"""#, with: #""trustedCertificate":"","vpnDNS":"sim""#))
        XCTAssertNil(unexpected.vpnDNS)
    }

    func testTheOptionBelongsToFortinetOnly() throws {
        var globalProtect = Connection(name: "GP", server: "vpn.example.invalid", username: "ana")
        globalProtect.kind = .globalProtect
        globalProtect.vpnDNS = true
        XCTAssertFalse(globalProtect.usesVPNDNS)
        XCTAssertNil(try globalProtect.validated().vpnDNS)
    }
}

/// `route get` answers through `interface` for `tunnel` addresses (or after a host route was
/// added on it), through en0 otherwise.
final class PPPRouteHost: WireGuardHost, @unchecked Sendable {
    var tunnel: Set<String>
    var refuseRoutes = false
    var added: [String] = []
    let interface: String
    init(interface: String = "ppp0", tunnel: Set<String> = []) { self.interface = interface; self.tunnel = tunnel }
    func run(_ tool: String, _ arguments: [String]) -> CommandResult {
        if arguments.starts(with: ["-n", "get", "-inet"]), let target = arguments.last {
            return CommandResult(status: 0, output: "   route to: \(target)\n  interface: \(tunnel.contains(target) ? interface : "en0")\n")
        }
        if arguments.starts(with: ["-q", "-n", "add", "-inet", "-host"]), arguments.last == interface {
            added.append(arguments[5])
            if !refuseRoutes { tunnel.insert(arguments[5]) }
        }
        return CommandResult(status: 0, output: "")
    }
    func resolve(_ host: String, port: Int) -> [String] { [] }
    func uapi(interface: String, pid: pid_t, request: String) throws -> String { "" }
    func primaryService() -> String? { nil }
    func dnsSetup(service: String) -> [String: Any]? { nil }
    func setDNSSetup(service: String, value: [String: Any]?) -> Bool { true }
}

/// Fictitious addresses only: 10.20.0.0/16 for the gateway's network, 192.0.2.53 (DNSHost) for
/// the Mac's DNS, 9.9.9.9 and 1.1.1.1 for DNS chosen by the user.
final class FortinetVPNDNSHelperTests: XCTestCase {
    private func temporary() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("tunnelmac-vpndns-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }
    /// The monitor's timer never fires during a test (DNSHost is not thread-safe): a cycle runs
    /// only through `monitorCycle()`, on the caller's thread.
    private func controller(_ host: DNSHost) throws -> InternetDNS {
        let dns = InternetDNS(host: host, recordPath: try temporary().appendingPathComponent("journal").path)
        dns.otherOwner = { false }
        dns.interval = 3600
        return dns
    }
    private func primary(_ host: DNSHost) -> [String] { WireGuardTunnel.servers(host.values["primary"]) }
    private let ready = GlobalProtectRules.networkReady + "utun9."
    /// The routes file as the network script leaves it after its last "connect".
    private func routesFile(_ text: String) throws -> String {
        let path = try temporary().appendingPathComponent("oc.test.routes").path
        try Data(text.utf8).write(to: URL(fileURLWithPath: path))
        chmod(path, 0o600)
        return path
    }

    func testOpenConnectUsesTheServersTheScriptConfiguredAndThePreviousDNSReturns() throws {
        let host = DNSHost(), dns = try controller(host)
        // What the script wrote in its last connect: routes through the router and the DNS it
        // configured (the second negotiation after a DTLS fallback replaced the first one).
        let routes = try routesFile("host 203.0.113.10 192.168.1.1\ndns 10.20.0.53\ndns 10.20.0.54\n")
        let hold = InternetDNSHold(token: "a", servers: ["9.9.9.9"], controller: dns, trigger: GlobalProtectRules.networkReady,
                                   tunnelDNS: OpenConnectTunnelDNS(routes: routes))
        var emitted: [String] = []
        hold.emit = { emitted.append($0) }
        // openconnect's own lines no longer decide: a server printed by an earlier attempt is not used.
        ["Got IPv4 DNS server 10.99.0.1", "Got IPv4 DNS server 10.20.0.53"].forEach(hold.clientOutput)
        XCTAssertEqual(primary(host), ["192.0.2.53"], "Nada muda antes de a rede do túnel estar pronta")
        hold.clientOutput(ready)
        XCTAssertEqual(primary(host), ["10.20.0.53", "10.20.0.54"], "O DNS da VPN vale para todos os nomes, não o DNS da internet")
        XCTAssertTrue(emitted.contains { $0.contains("10.20.0.53") && !$0.contains("9.9.9.9") }, "\(emitted)")
        hold.clientEnded()
        XCTAssertEqual(primary(host), ["192.0.2.53"], "Ao desconectar, volta o DNS anterior")
        XCTAssertFalse(dns.active)
    }

    func testConfiguredDNSLinesOfTheRoutesFile() throws {
        let path = try routesFile("net 10.0.0.0/8 192.168.1.1\ndns 10.20.0.53\ndns 10.20.0.53\ndns 0.0.0.0\ndns x;y\ndns 10.20.0.54 extra\n"
                                  + (1...5).map { "dns 10.20.1.\($0)" }.joined(separator: "\n"))
        XCTAssertEqual(GlobalProtectNetwork.configuredDNS(path), ["10.20.0.53", "10.20.1.1", "10.20.1.2", "10.20.1.3"])
        XCTAssertEqual(GlobalProtectNetwork.recordedRoutes("dns 10.20.0.53\nnet 10.0.0.0/8 192.168.1.1").count, 1, "A limpeza ignora as linhas de DNS")
        XCTAssertTrue(GlobalProtectNetwork.configuredDNS("/nonexistent/oc.routes").isEmpty)
        // The script records the servers after checking that each one leaves through the tunnel.
        let script = GlobalProtectNetwork.script
        let check = try XCTUnwrap(script.range(of: "\tincomplete\n\t# What was configured"))
        let record = try XCTUnwrap(script.range(of: #"echo "dns $server" >> "$TUNNELMAC_ROUTES""#))
        XCTAssertLessThan(check.lowerBound, record.lowerBound)
    }

    func testOpenfortivpnServersMustLeaveThroughThePPPInterface() throws {
        let host = DNSHost(), dns = try controller(host)
        let routes = PPPRouteHost(tunnel: ["10.20.0.53"])
        let hold = InternetDNSHold(token: "a", servers: nil, controller: dns, trigger: "Tunnel is up and running",
                                   tunnelDNS: OpenfortivpnTunnelDNS(host: routes))
        // Only the last address line counts.
        ["INFO:   Got addresses: [10.20.0.7], ns [10.99.0.1]",
         "INFO:   Got addresses: [10.20.0.7], ns [10.20.0.53, 10.20.0.54]",
         "INFO:   Interface ppp0 is UP."].forEach(hold.clientOutput)
        XCTAssertEqual(primary(host), ["192.0.2.53"])
        hold.clientOutput("INFO:   Tunnel is up and running.")
        XCTAssertEqual(routes.added, ["10.20.0.54"], "Servidor fora das rotas do gateway ganha rota pelo ppp0")
        XCTAssertEqual(primary(host), ["10.20.0.53", "10.20.0.54"])
        hold.clientEnded()
        XCTAssertEqual(primary(host), ["192.0.2.53"])
    }

    func testOpenfortivpnServerThatLeavesAnotherWayIsNotUsed() throws {
        let host = DNSHost(), dns = try controller(host)
        let routes = PPPRouteHost(tunnel: ["10.20.0.53"]); routes.refuseRoutes = true
        var emitted: [String] = []
        let hold = InternetDNSHold(token: "a", servers: nil, controller: dns, trigger: "Tunnel is up and running",
                                   tunnelDNS: OpenfortivpnTunnelDNS(host: routes))
        hold.emit = { emitted.append($0) }
        ["INFO:   Got addresses: [10.20.0.7], ns [10.20.0.53, 10.20.0.54]", "INFO:   Interface ppp0 is UP.",
         "INFO:   Tunnel is up and running."].forEach(hold.clientOutput)
        XCTAssertEqual(primary(host), ["10.20.0.53"])
        XCTAssertTrue(emitted.contains { $0.contains("10.20.0.54") && $0.hasPrefix("[!]") }, "\(emitted)")
        hold.clientEnded()

        // None leaves through the tunnel (or the interface is unknown): the current DNS stays.
        let none = PPPRouteHost(); none.refuseRoutes = true
        let writes = host.writes
        for (lines, routeHost) in [(["INFO:   Got addresses: [10.20.0.7], ns [10.20.0.54]", "INFO:   Interface ppp0 is UP."], none),
                                   (["INFO:   Got addresses: [10.20.0.7], ns [10.20.0.53]"], PPPRouteHost(tunnel: ["10.20.0.53"]))] {
            let hold = InternetDNSHold(token: "b", servers: nil, controller: dns, trigger: "Tunnel is up and running",
                                       tunnelDNS: OpenfortivpnTunnelDNS(host: routeHost))
            (lines + ["INFO:   Tunnel is up and running."]).forEach(hold.clientOutput)
            hold.clientEnded()
        }
        XCTAssertEqual(host.writes, writes)
        XCTAssertEqual(OpenfortivpnTunnelDNS.interface(in: "INFO:   Interface ppp12 is UP."), "ppp12")
        XCTAssertNil(OpenfortivpnTunnelDNS.interface(in: "INFO:   Interface en0 is UP."))
    }

    func testWithoutTunnelServersTheInternetDNSOrTheCurrentOneStays() throws {
        let host = DNSHost(), dns = try controller(host)
        let empty = try routesFile("")
        let fallback = InternetDNSHold(token: "a", servers: ["9.9.9.9"], controller: dns, trigger: GlobalProtectRules.networkReady,
                                       tunnelDNS: OpenConnectTunnelDNS(routes: empty))
        fallback.clientOutput(ready)
        XCTAssertEqual(primary(host), ["9.9.9.9"], "Sem servidores do gateway, vale o DNS da internet do TunnelMac")
        fallback.clientEnded()
        XCTAssertEqual(primary(host), ["192.0.2.53"])

        let none = InternetDNSHold(token: "b", servers: nil, controller: dns, trigger: GlobalProtectRules.networkReady,
                                   tunnelDNS: OpenConnectTunnelDNS(routes: empty))
        var emitted: [String] = []
        none.emit = { emitted.append($0) }
        let writes = host.writes
        none.clientOutput(ready)
        none.clientEnded()
        XCTAssertEqual(host.writes, writes, "Nada a aplicar nem a restaurar")
        XCTAssertEqual(emitted.count, 1)
    }

    func testVPNDNSTakesPrecedenceOverTheInternetDNSOfOtherConnections() throws {
        let host = DNSHost(), dns = try controller(host)
        _ = dns.acquire(token: "settings-1", servers: ["9.9.9.9"])
        XCTAssertEqual(primary(host), ["9.9.9.9"])
        _ = dns.acquire(token: "vpn", servers: ["10.20.0.53"], source: .vpn)
        XCTAssertEqual(primary(host), ["10.20.0.53"])
        // Another VPN connecting afterwards with the app's internet DNS does not take it over.
        let line = dns.acquire(token: "settings-2", servers: ["1.1.1.1"])
        XCTAssertEqual(primary(host), ["10.20.0.53"], line)
        XCTAssertFalse(line.contains("1.1.1.1"), line)
        // The VPN with its own DNS ends: the latest internet DNS choice applies again.
        XCTAssertNil(dns.release(token: "vpn"))
        XCTAssertEqual(primary(host), ["1.1.1.1"])
        _ = dns.release(token: "settings-2")
        _ = dns.release(token: "settings-1")
        XCTAssertEqual(primary(host), ["192.0.2.53"])
        XCTAssertFalse(dns.active)
    }

    func testADNSSetByTheUserDuringTheVPNIsTheOneRestored() throws {
        let host = DNSHost(), dns = try controller(host)
        _ = dns.acquire(token: "vpn", servers: ["10.20.0.53"], source: .vpn)
        // The user sets a DNS in System Settings (configd rewrites the service's value).
        host.configured = ["1.1.1.1"]
        host.values["primary"] = ["ServerAddresses": ["1.1.1.1"]]
        dns.monitorCycle()
        XCTAssertEqual(primary(host), ["10.20.0.53"], "Com a opção ligada, o DNS da VPN segue valendo durante a conexão")
        _ = dns.release(token: "vpn")
        XCTAssertEqual(primary(host), ["1.1.1.1"], "Ao desconectar, volta o DNS que o usuário definiu, não o de antes da VPN")
        XCTAssertFalse(dns.active)
    }

    /// From a manual DNS (192.0.2.53, saved in System Settings) through the VPN and back, with
    /// both cleanups: InternetDNS when the session ends, then DNSBaseline once none runs.
    private func userDNSCycle(change: (DNSHost) -> Void, monitorSeesIt: Bool) throws -> (host: DNSHost, outcome: DNSBaseline.Outcome?) {
        let host = DNSHost()
        host.configured = ["192.0.2.53"]
        let baseline = DNSBaseline(host: host, recordPath: try temporary().appendingPathComponent("baseline").path)
        baseline.capture()
        let dns = try controller(host)
        let hold = InternetDNSHold(token: "vpn", servers: nil, controller: dns, trigger: GlobalProtectRules.networkReady,
                                   tunnelDNS: OpenConnectTunnelDNS(routes: try routesFile("dns 10.20.0.53\n")))
        hold.clientOutput(ready)
        XCTAssertEqual(primary(host), ["10.20.0.53"])
        change(host)
        if monitorSeesIt { dns.monitorCycle() }
        hold.clientEnded()
        XCTAssertFalse(dns.active)
        return (host, baseline.settle())
    }

    func testAutomaticDNSChosenDuringTheVPNStaysAfterEveryCleanup() throws {
        for monitorSeesIt in [true, false] {
            let result = try userDNSCycle(change: { host in
                host.configured = []                       // "Automatic" saved in System Settings
                host.values["primary"] = nil               // configd drops the manual servers
            }, monitorSeesIt: monitorSeesIt)
            XCTAssertNil(result.host.values["primary"], "monitor: \(monitorSeesIt)")
            XCTAssertEqual(result.outcome, .keptUserChange(servers: []), "monitor: \(monitorSeesIt)")
        }
    }

    func testTheVPNsOwnAddressSavedAsManualDNSStaysAfterEveryCleanup() throws {
        // The effective value never changes (it is already the VPN's), so only the saved
        // preference tells the choice apart.
        let result = try userDNSCycle(change: { host in host.configured = ["10.20.0.53"] }, monitorSeesIt: true)
        XCTAssertEqual(primary(result.host), ["10.20.0.53"])
        XCTAssertEqual(result.outcome, .keptUserChange(servers: ["10.20.0.53"]))
    }

    func testWithoutAChangeInSystemSettingsTheOriginalDNSReturns() throws {
        let result = try userDNSCycle(change: { _ in }, monitorSeesIt: true)
        XCTAssertEqual(primary(result.host), ["192.0.2.53"])
        XCTAssertEqual(result.outcome, .unchanged)
    }

    func testANewConnectOfTheSameSessionReadsTheScriptsDNSAgain() throws {
        let host = DNSHost(), dns = try controller(host)
        let routes = try routesFile("dns 10.20.0.53\n")
        let hold = InternetDNSHold(token: "a", servers: ["9.9.9.9"], controller: dns, trigger: GlobalProtectRules.networkReady,
                                   tunnelDNS: OpenConnectTunnelDNS(routes: routes))
        hold.clientOutput(ready)
        XCTAssertEqual(primary(host), ["10.20.0.53"])
        // The tunnel was rebuilt: the script ran "connect" again with other servers.
        try Data("dns 10.20.0.63\n".utf8).write(to: URL(fileURLWithPath: routes))
        hold.clientOutput(ready)
        XCTAssertEqual(primary(host), ["10.20.0.63"])
        // A plain reconnect reports no networkReady: the DNS in use stays.
        try Data("dns 10.20.0.73\n".utf8).write(to: URL(fileURLWithPath: routes))
        ["Got IPv4 DNS server 10.20.0.73", "SSL negotiation with vpn.example.invalid"].forEach(hold.clientOutput)
        XCTAssertEqual(primary(host), ["10.20.0.63"])
        // A connect without usable servers keeps the DNS in use too.
        try Data("".utf8).write(to: URL(fileURLWithPath: routes))
        hold.clientOutput(ready)
        XCTAssertEqual(primary(host), ["10.20.0.63"])
        hold.clientEnded()
        XCTAssertEqual(primary(host), ["192.0.2.53"])
        XCTAssertFalse(dns.active)
    }

    func testAnOlderSessionReconfiguredDoesNotOvertakeANewerOne() throws {
        let host = DNSHost(), dns = try controller(host)
        let olderRoutes = try routesFile("dns 10.20.0.53\n")
        let older = InternetDNSHold(token: "older", servers: nil, controller: dns, trigger: GlobalProtectRules.networkReady,
                                    tunnelDNS: OpenConnectTunnelDNS(routes: olderRoutes))
        older.clientOutput(ready)
        let newer = InternetDNSHold(token: "newer", servers: nil, controller: dns, trigger: GlobalProtectRules.networkReady,
                                    tunnelDNS: OpenConnectTunnelDNS(routes: try routesFile("dns 10.30.0.53\n")))
        newer.clientOutput(ready)
        XCTAssertEqual(primary(host), ["10.30.0.53"])
        try Data("dns 10.20.0.63\n".utf8).write(to: URL(fileURLWithPath: olderRoutes))
        older.clientOutput(ready)
        XCTAssertEqual(primary(host), ["10.30.0.53"], "A sessão mais nova segue com prioridade")
        newer.clientEnded()
        XCTAssertEqual(primary(host), ["10.20.0.63"], "A mais antiga volta com o DNS do seu último connect")
        older.clientEnded()
        XCTAssertEqual(primary(host), ["192.0.2.53"])
        XCTAssertFalse(dns.active)
    }

    func testOpenfortivpnDomainResolverUsesOnlyTheServersCheckedThroughTheTunnel() throws {
        let addresses = "INFO:   Got addresses: [10.20.0.7], ns [10.20.0.53, 10.20.0.54], ns_suffix [corp.example.invalid]"
        // Partial: 10.20.0.53 still leaves through en0 after the host route attempt.
        let host = DNSHost(), dns = try controller(host), store = RecordingSupplementalDNS()
        let routes = PPPRouteHost(tunnel: ["10.20.0.54"]); routes.refuseRoutes = true
        let source = OpenfortivpnTunnelDNS(host: routes)
        let domain = FortinetDNS(token: "a", store: store, tunnelDNS: source)
        let hold = InternetDNSHold(token: "a", servers: nil, controller: dns, trigger: "Tunnel is up and running", tunnelDNS: source)
        let session = SessionObservers([domain, hold])   // same order as the helper
        [addresses, "INFO:   Interface ppp0 is UP.", "INFO:   Tunnel is up and running."].forEach(session.clientOutput)
        XCTAssertEqual(store.servers("a"), ["10.20.0.54"], "O servidor recusado não entra no resolver do domínio")
        XCTAssertEqual(store.domains("a"), ["corp.example.invalid"])
        XCTAssertEqual(primary(host), ["10.20.0.54"], "Os dois resolvers usam a mesma lista")
        XCTAssertEqual(routes.added, ["10.20.0.53"], "Uma só tentativa de rota por servidor")
        session.clientEnded()
        XCTAssertTrue(store.tokens().isEmpty)
        XCTAssertEqual(primary(host), ["192.0.2.53"])

        // All refused: nothing is published for the domain, and the default DNS stays.
        let none = PPPRouteHost(); none.refuseRoutes = true
        let noneSource = OpenfortivpnTunnelDNS(host: none), noneStore = RecordingSupplementalDNS()
        var emitted: [String] = []
        let noneDomain = FortinetDNS(token: "b", store: noneStore, tunnelDNS: noneSource)
        noneDomain.emit = { emitted.append($0) }
        let noneHold = InternetDNSHold(token: "b", servers: nil, controller: dns, trigger: "Tunnel is up and running", tunnelDNS: noneSource)
        let writes = host.writes
        [addresses, "INFO:   Interface ppp0 is UP.", "INFO:   Tunnel is up and running."].forEach(SessionObservers([noneDomain, noneHold]).clientOutput)
        XCTAssertTrue(noneStore.tokens().isEmpty)
        XCTAssertEqual(host.writes, writes)
        XCTAssertTrue(emitted.contains { $0.contains("corp.example.invalid") && $0.hasPrefix("[!]") }, "\(emitted)")
    }

    func testAFailedWriteNeverTurnsOurServersIntoTheBackup() throws {
        let host = DNSHost(), dns = try controller(host)
        _ = dns.acquire(token: "settings", servers: ["9.9.9.9"])
        host.failWrites = true
        _ = dns.acquire(token: "vpn", servers: ["10.20.0.53"], source: .vpn)
        XCTAssertEqual(primary(host), ["9.9.9.9"])
        host.failWrites = false
        _ = dns.acquire(token: "vpn", servers: ["10.20.0.53"], source: .vpn)
        XCTAssertEqual(primary(host), ["10.20.0.53"])
        _ = dns.release(token: "vpn")
        _ = dns.release(token: "settings")
        XCTAssertEqual(primary(host), ["192.0.2.53"], "O DNS de antes da VPN, não o 9.9.9.9 do TunnelMac")
    }

    func testRecoveryAfterACrashRestoresTheDNSBeforeTheVPN() throws {
        let host = DNSHost(), path = try temporary().appendingPathComponent("journal").path
        let crashed = InternetDNS(host: host, recordPath: path); crashed.otherOwner = { false }
        _ = crashed.acquire(token: "vpn", servers: ["10.20.0.53"], source: .vpn)
        XCTAssertEqual(primary(host), ["10.20.0.53"])
        let restarted = InternetDNS(host: host, recordPath: path); restarted.otherOwner = { false }
        restarted.recover()
        XCTAssertEqual(primary(host), ["192.0.2.53"])
        XCTAssertFalse(restarted.active)
    }

    func testNoDomainWarningOnlyWithoutTheOption() {
        for vpnDNS in [false, true] {
            let token = UUID().uuidString
            let session = FortinetOpenConnectSession(token: token, routes: "/nonexistent", dns: RecordingSupplementalDNS(),
                                                     host: TunnelRouteHost(), vpnDNS: vpnDNS)
            var emitted: [String] = []
            session.emit = { emitted.append($0) }
            ["Got IPv4 DNS server 10.20.0.53", ready].forEach(session.clientOutput)
            XCTAssertEqual(emitted.isEmpty, vpnDNS, "\(vpnDNS): \(emitted)")

            let forti = FortinetDNS(token: token, store: RecordingSupplementalDNS(),
                                    tunnelDNS: vpnDNS ? OpenfortivpnTunnelDNS(host: PPPRouteHost(tunnel: ["10.20.0.53"])) : nil)
            var fortiEmitted: [String] = []
            forti.emit = { fortiEmitted.append($0) }
            ["INFO:   Got addresses: [10.20.0.7], ns [10.20.0.53]", "INFO:   Tunnel is up and running."].forEach(forti.clientOutput)
            XCTAssertEqual(fortiEmitted.isEmpty, vpnDNS, "\(vpnDNS): \(fortiEmitted)")
        }
    }

    func testProtocolChangedForTheNewField() {
        XCTAssertEqual(HelperConstants.protocolVersion, 14, "Um helper anterior ignoraria vpnDNS: o protocolo mudou")
    }
}

@MainActor
final class FortinetVPNDNSLaunchTests: XCTestCase {
    private final class Box { var fortinet: [FortinetOpenConnectRequest] = []; var openfortivpn: [ConnectionRequest] = [] }

    private func manager(_ box: Box) -> VPNManager {
        let manager = VPNManager()
        var harness = VPNManager.LaunchHarness(help: "Usage: openfortivpn [-c <file>] [-v|-q] --config --trusted-cert openfortivpn") { session, request, _ in
            box.openfortivpn.append(request); session.state = .connecting
        }
        harness.fortinetOpenConnectLaunched = { session, request in box.fortinet.append(request); session.state = .connecting }
        harness.gatewayCertificate = { _, _ in GatewayCertificateProbe(trusted: true, leaf: FortinetFixtures.certificate, error: nil) }
        manager.harness = harness
        return manager
    }

    private func settle(_ session: Session) async {
        for _ in 0..<400 where [.authorizing, .authenticating].contains(session.state) { try? await Task.sleep(nanoseconds: 5_000_000) }
    }

    func testTheOptionTravelsWithBothClients() async {
        let box = Box(), manager = manager(box)
        for client in FortinetClient.allCases {
            for option in [true, false, nil] as [Bool?] {
                var connection = Connection(name: "Cliente", server: "vpn.example.invalid", port: 10443, username: "ana")
                connection.fortinetClient = client
                connection.vpnDNS = option
                manager.connect(connection, password: "senha-ficticia")
                await settle(manager.session(connection.id))
            }
        }
        XCTAssertEqual(box.fortinet.map(\.vpnDNS), [true, nil, nil])
        XCTAssertEqual(box.openfortivpn.map(\.vpnDNS), [true, nil, nil])
    }
}
