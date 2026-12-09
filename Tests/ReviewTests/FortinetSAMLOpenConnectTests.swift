import XCTest
import Darwin
import ProcessBridge
import VPNHelperShared
@testable import VPNHelperCore
@testable import VPNApp

/// Fortinet SAML through OpenConnect. Fictitious data only: the gateway is vpn.example.invalid
/// (or a local TLS server on 127.0.0.1) and the session values are made up.
enum FortinetSAMLFixtures {
    static let cookie = "SVPNCOOKIE=Zm9vYmFyZmljdGljaW8wMTIzNDU2Nzg5"
    static let bare = String(cookie.dropFirst(SAMLCookieRules.prefix.count))
}

final class FortinetSAMLContractTests: XCTestCase {
    private let script = "/var/db/tunnelmac/vpnc/script"

    private func request(cookie: String? = FortinetSAMLFixtures.cookie, password: String = "", username: String = "",
                         client: ClientCertificate? = nil) -> FortinetOpenConnectRequest {
        FortinetOpenConnectRequest(connectionID: UUID(), host: "vpn.example.invalid", port: 10443, realm: "vendas", username: username,
                                   password: password, trustedCertificate: FortinetFixtures.certificateSHA256,
                                   gatewayCertificate: FortinetFixtures.certificate, clientCertificate: client, cookie: cookie)
    }

    /// The configuration of a SAML session: no user name, the same pin as a password login, no CA
    /// file; the session is returned for stdin and the password stays empty.
    func testSAMLConfigurationHasNoUserAndKeepsThePin() throws {
        let launch = try request().launchConfiguration(script: script)
        XCTAssertEqual(launch.content, """
            protocol=fortinet
            non-inter
            disable-ipv6
            no-system-trust
            servercert=pin-sha256:\(FortinetFixtures.certificatePin)
            script=\(script)

            """)
        XCTAssertEqual(launch.cookie, FortinetSAMLFixtures.cookie)
        XCTAssertEqual(launch.password, "")
        XCTAssertEqual(launch.server, "https://vpn.example.invalid:10443/remote/login?realm=vendas")
        XCTAssertFalse(launch.content.contains(FortinetSAMLFixtures.bare), "A sessão nunca vai para a configuração")
        // A user name kept in the profile is not sent with SAML.
        XCTAssertFalse(try request(username: "ana").launchConfiguration(script: script).content.contains("user="))
    }

    func testSAMLWithClientCertificateKeepsTheSessionFiles() throws {
        let files = ClientCertificateFiles(certificatePath: "/c/t.crt", keyPath: "/c/t.key", passphrase: ClientCertificateFixtures.passphrase)
        let launch = try request(client: ClientCertificateFixtures.certificate).launchConfiguration(script: script) { _ in files }
        XCTAssertTrue(launch.content.contains("certificate=/c/t.crt\nsslkey=/c/t.key\nkey-password=\(ClientCertificateFixtures.passphrase)\n"))
        XCTAssertEqual(launch.certificate, files)
        XCTAssertEqual(launch.cookie, FortinetSAMLFixtures.cookie)
    }

    func testSessionAndPasswordNeverTravelTogetherAndTheFormatIsChecked() throws {
        XCTAssertThrowsError(try request(password: "senha-ficticia").validated(), "SAML não envia senha")
        for bad in ["", "SVPNCOOKIE=", "Zm9vYmFy", "SVPNCOOKIE=a;b", "SVPNCOOKIE=a b", "SVPNCOOKIE=a\nscript=/tmp/x",
                    "SVPNCOOKIE=" + String(repeating: "a", count: SAMLCookieRules.maximumLength)] {
            XCTAssertThrowsError(try request(cookie: bad).validated(), bad.debugDescription)
        }
        // A password login is unchanged: user name and password, no session.
        let password = try request(cookie: nil, password: "senha-ficticia", username: "ana").launchConfiguration(script: script)
        XCTAssertNil(password.cookie)
        XCTAssertTrue(password.content.contains("user=ana\n"))
        XCTAssertEqual(password.password, "senha-ficticia")
    }

    func testRequestShapeAndProtocolVersion() throws {
        let decoded = try JSONDecoder().decode(FortinetOpenConnectRequest.self, from: JSONEncoder().encode(request()))
        XCTAssertEqual(decoded.cookie, FortinetSAMLFixtures.cookie)
        XCTAssertGreaterThanOrEqual(HelperConstants.protocolVersion, 13, "Um helper anterior exigiria senha: o protocolo mudou")
    }
}

// MARK: Supervisor

extension ReviewTests {
    /// --openconnect-cookie: openconnect gets --cookie-on-stdin instead of --passwd-on-stdin and
    /// the session on stdin; anything that is not "SVPNCOOKIE=" plus visible ASCII is refused.
    func testSupervisorOpenConnectCookieModePassesTheSessionOnStdinOnly() throws {
        let root = try temporary()
        let script = root.appendingPathComponent("openconnect")
        try Data("#!/bin/sh\necho \"ARGS:$*\"\nIFS= read -r line\necho \"STDIN:$line\"\nread -r more && echo EXTRA || echo EOF\n".utf8).write(to: script)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)
        let supervisor = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent(".build/debug/VPNSupervisor").path
        func run(_ arguments: [String], secret: String) throws -> String {
            let config = try ProtectedDescriptor.anonymousFile(Data("protocol=fortinet\n".utf8), directory: root.path)
            defer { close(config) }
            let channel = try ProtectedDescriptor.pipe(Data(secret.utf8))
            defer { close(channel) }
            var argv = ([supervisor] + arguments).map { strdup($0) } + [nil]
            var env = [strdup("PATH=/usr/bin:/bin"), nil]
            defer { argv.forEach { free($0) }; env.forEach { free($0) } }
            var pid: pid_t = 0
            let control = argv.withUnsafeMutableBufferPointer { a in env.withUnsafeMutableBufferPointer { e in
                vpn_spawn_supervisor(supervisor, a.baseAddress, e.baseAddress, config, channel, &pid)
            } }
            guard control >= 0 else { return "" }
            defer { close(control) }
            var output = "", bytes = [UInt8](repeating: 0, count: 4096)
            let deadline = Date().addingTimeInterval(5)
            while !output.contains("__VPNGUI_EXIT__"), Date() < deadline {
                var descriptor = pollfd(fd: control, events: Int16(POLLIN), revents: 0)
                if poll(&descriptor, 1, 100) > 0 {
                    let count = read(control, &bytes, bytes.count)
                    if count <= 0 { break }
                    output += String(decoding: bytes.prefix(count), as: UTF8.self)
                }
            }
            var status: Int32 = 0
            waitpid(pid, &status, 0)
            return output
        }
        let output = try run(["--openconnect-cookie", script.path, "vpn.example.invalid"], secret: FortinetSAMLFixtures.cookie)
        XCTAssertTrue(output.contains("ARGS:--config=/dev/fd/3 --cookie-on-stdin vpn.example.invalid"), output)
        XCTAssertFalse(output.contains("--passwd-on-stdin"), output)
        XCTAssertTrue(output.contains("STDIN:\(FortinetSAMLFixtures.cookie)"), output)
        XCTAssertTrue(output.contains("EOF"), output)
        for bad in ["senha-ficticia", "SVPNCOOKIE=", "SVPNCOOKIE=a;b", "SVPNCOOKIE=a b", "SVPNCOOKIE=a\nb"] {
            XCTAssertTrue(try run(["--openconnect-cookie", script.path, "vpn.example.invalid"], secret: bad).contains("credencial em formato inesperado"), bad)
        }
        XCTAssertTrue(try run(["--openconnect-cookie", script.path, "--script=/tmp/x"], secret: FortinetSAMLFixtures.cookie).contains("argumentos inválidos"))
        // The password mode is unchanged.
        XCTAssertTrue(try run(["--openconnect", script.path, "vpn.example.invalid"], secret: "senha-ficticia")
            .contains("ARGS:--config=/dev/fd/3 --passwd-on-stdin vpn.example.invalid"))
    }
}

// MARK: Helper with the openconnect stand-in

final class FortinetSAMLHelperTests: XCTestCase {
    typealias Fixture = FortinetClientCertificateHelperTests.Fixture

    private func request(_ certificate: ClientCertificate? = nil) -> FortinetOpenConnectRequest {
        FortinetOpenConnectRequest(connectionID: UUID(), host: "vpn.example.invalid", port: 10443, realm: nil, username: "",
                                   password: "", trustedCertificate: "", gatewayCertificate: FortinetFixtures.certificate,
                                   clientCertificate: certificate, cookie: FortinetSAMLFixtures.cookie)
    }

    /// The real helper and supervisor: --cookie-on-stdin, the session on stdin (its length), no
    /// user name in the configuration, and the session never in the log, with or without its prefix.
    func testSAMLSessionReachesOpenConnectOnStdinOnly() throws {
        let fixture = try Fixture()
        defer { fixture.tearDown() }
        try fixture.installStandIn()
        guard case .started(let token, _)? = fixture.send(.startFortinetOpenConnect(request())) else {
            return XCTFail("Sessão não iniciou: \(fixture.lines)")
        }
        XCTAssertTrue(fixture.wait { $0.hasPrefix("STDIN-LENGTH:") }, "\(fixture.lines)")
        let lines = fixture.lines
        XCTAssertTrue(lines.contains("ARGS:--config=/dev/fd/3 --cookie-on-stdin vpn.example.invalid:10443"), "\(lines)")
        XCTAssertTrue(lines.contains("STDIN-LENGTH:\(FortinetSAMLFixtures.cookie.count)"), "\(lines)")
        XCTAssertTrue(lines.contains("CFG:servercert=pin-sha256:\(FortinetFixtures.certificatePin)"))
        XCTAssertTrue(lines.contains("CAFILE:0"))
        XCTAssertFalse(lines.contains { $0.hasPrefix("CFG:user=") }, "SAML não envia usuário")
        XCTAssertFalse(lines.contains { $0.contains(FortinetSAMLFixtures.bare) || $0.hasPrefix("STDIN:") }, "Sessão no log: \(lines)")
        _ = fixture.send(.stop(token: token))
    }

    /// With a client certificate, the session files are written and removed as for a password login.
    func testSAMLWithClientCertificateUsesAndRemovesTheSessionFiles() throws {
        let fixture = try Fixture()
        defer { fixture.tearDown() }
        try fixture.installStandIn()
        let store = fixture.core.stateStore
        guard case .started(let token, _)? = fixture.send(.startFortinetOpenConnect(request(ClientCertificateFixtures.certificate))) else {
            return XCTFail("\(fixture.lines)")
        }
        XCTAssertTrue(fixture.wait { $0.hasPrefix("STDIN-LENGTH:") }, "\(fixture.lines)")
        XCTAssertTrue(fixture.lines.contains("FILES-PRESENT 600 600"), "\(fixture.lines)")
        XCTAssertTrue(fixture.lines.contains("ARGS:--config=/dev/fd/3 --cookie-on-stdin vpn.example.invalid:10443"))
        _ = fixture.send(.stop(token: token))
        let stopped = Date().addingTimeInterval(10)
        while fixture.core.sessionCount > 0 && Date() < stopped { usleep(50_000) }
        XCTAssertTrue(((try? FileManager.default.contentsOfDirectory(atPath: store.clientCertificates)) ?? []).isEmpty)
    }

    func testRefusedSessionStartsNothing() throws {
        let fixture = try Fixture()
        defer { fixture.tearDown() }
        try fixture.installStandIn()
        var withPassword = request()
        withPassword.password = "senha-ficticia"
        var broken = request()
        broken.cookie = "SVPNCOOKIE=a;script=/tmp/x"
        for bad in [withPassword, broken] {
            guard case .failure? = fixture.send(.startFortinetOpenConnect(bad)) else { return XCTFail("Pedido inválido aceito") }
        }
        XCTAssertEqual(fixture.core.sessionCount, 0)
    }
}

// MARK: Browser login rules, callback listener and id exchange

final class FortinetSAMLRulesTests: XCTestCase {
    func testStartURLMatchesOpenFortiVPN() {
        XCTAssertEqual(FortinetSAML.startURL(host: "vpn.example.invalid", port: 10443, realm: "")?.absoluteString,
                       "https://vpn.example.invalid:10443/remote/saml/start?redirect=1")
        XCTAssertEqual(FortinetSAML.startURL(host: "vpn.example.invalid", port: 443, realm: "vendas")?.absoluteString,
                       "https://vpn.example.invalid:443/remote/saml/start?redirect=1&realm=vendas")
        XCTAssertEqual(FortinetSAML.startURL(host: "vpn.example.invalid", port: 443, realm: "a b&c")?.absoluteString,
                       "https://vpn.example.invalid:443/remote/saml/start?redirect=1&realm=a%20b%26c")
    }

    func testCallbackParsingMatchesOpenFortiVPN() {
        XCTAssertEqual(FortinetSAML.callback("GET /?id=abc-123 HTTP/1.1\r\nHost: 127.0.0.1:8020\r\n\r\n"), .id("abc-123"))
        XCTAssertEqual(FortinetSAML.callback("GET /?id=AbC9&other=1 HTTP/1.1\r\n\r\n"), .id("AbC9"))
        XCTAssertEqual(FortinetSAML.callback("GET /favicon.ico HTTP/1.1\r\n\r\n"), .unrelated)
        XCTAssertEqual(FortinetSAML.callback("POST /?id=abc HTTP/1.1\r\n\r\n"), .unrelated)
        XCTAssertEqual(FortinetSAML.callback("GET /other?id=abc HTTP/1.1\r\n\r\n"), .unrelated)
        for bad in ["GET /?id= HTTP/1.1\r\n", "GET /?id=a%2Fb HTTP/1.1\r\n", "GET /?id=a_b HTTP/1.1\r\n", "GET /?id=abc",
                    "GET /?id=\(String(repeating: "a", count: FortinetSAML.maximumID + 1)) HTTP/1.1\r\n"] {
            XCTAssertEqual(FortinetSAML.callback(bad), .invalid, bad)
        }
        XCTAssertNil(FortinetSAML.exchangeURL(host: "vpn.example.invalid", port: 443, id: "a/b"))
        XCTAssertEqual(FortinetSAML.exchangeURL(host: "vpn.example.invalid", port: 10443, id: "abc-1")?.absoluteString,
                       "https://vpn.example.invalid:10443/remote/saml/auth_id?id=abc-1")
    }

    func testSessionComesFromTheLastNonEmptySVPNCOOKIE() throws {
        let url = try XCTUnwrap(URL(string: "https://vpn.example.invalid/remote/saml/auth_id?id=a"))
        let headers = ["Set-Cookie": "SVPNCOOKIE=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT, SVPNCOOKIE=\(FortinetSAMLFixtures.bare); path=/; secure; HttpOnly"]
        XCTAssertEqual(FortinetSAML.session(fromHeaders: headers, url: url), FortinetSAMLFixtures.cookie)
        XCTAssertNil(FortinetSAML.session(fromHeaders: ["Set-Cookie": "SVPNCOOKIE=; path=/"], url: url))
        XCTAssertNil(FortinetSAML.session(fromHeaders: ["Set-Cookie": "OTHER=abc; path=/"], url: url))
        XCTAssertNil(FortinetSAML.session(fromHeaders: [:], url: url))
    }
}

@MainActor
final class FortinetSAMLCallbackTests: XCTestCase {
    /// A free local port for this run (8020 may be in use on the machine running the tests).
    nonisolated static func freePort() -> UInt16 {
        let socket = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        defer { close(socket) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { _ = Darwin.bind(socket, $0, length); return getsockname(socket, $0, &length) }
        }
        return UInt16(bigEndian: address.sin_port)
    }

    /// A connected client socket to 127.0.0.1:`port`, or -1.
    nonisolated static func open(_ port: UInt16) -> Int32 {
        let socket = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(socket, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        guard connected == 0 else { close(socket); return -1 }
        return socket
    }

    /// Sends one raw request to 127.0.0.1:`port` and returns the status line ("" = refused or no answer).
    nonisolated static func send(_ request: String, port: UInt16) -> String {
        let socket = open(port)
        guard socket >= 0 else { return "" }
        defer { close(socket) }
        _ = request.withCString { write(socket, $0, strlen($0)) }
        var response = Data(), buffer = [UInt8](repeating: 0, count: 4096)
        while true {
            let count = read(socket, &buffer, buffer.count)
            if count <= 0 { break }
            response.append(contentsOf: buffer.prefix(count))
        }
        return String(decoding: response, as: UTF8.self).components(separatedBy: "\r\n").first ?? ""
    }

    /// Whether something accepts connections on the port right now.
    nonisolated static func accepting(_ port: UInt16) -> Bool {
        let socket = open(port)
        if socket >= 0 { close(socket) }
        return socket >= 0
    }

    private final class Recorder: @unchecked Sendable {
        private let lock = NSLock()
        private var values: [String] = []
        func add(_ value: String) { lock.withLock { values.append(value) } }
        var all: [String] { lock.withLock { values } }
    }

    private func login(port: UInt16, browser: @escaping (URL) -> Bool = { _ in true },
                       exchange: ((String) async throws -> String)? = nil) -> FortinetSAMLLogin {
        let login = FortinetSAMLLogin()
        login.port = port
        login.openBrowser = browser
        login.closeReturnTabs = {}
        login.exchange = { _, _, id, _, _ in
            if let exchange { return try await exchange(id) }
            return FortinetSAMLFixtures.cookie
        }
        return login
    }

    private let connection = Connection(name: "SAML", server: "vpn.example.invalid", port: 10443, realm: "vendas", authentication: .saml)

    private func run(_ login: FortinetSAMLLogin, _ attempt: UUID) -> Task<String, Error> {
        Task { try await login.login(connection, attempt: attempt, approvedCertificate: FortinetFixtures.certificate, identity: nil) { _ in } }
    }

    private func waitUntil(_ condition: () -> Bool) async {
        for _ in 0..<400 where !condition() { try? await Task.sleep(nanoseconds: 5_000_000) }
    }

    /// The browser opens the gateway's start URL; unrelated requests (favicon) get 404 and the
    /// listener keeps waiting; the gateway's return gives the id, gets the closing page, the id
    /// goes to the exchange, and the port is already closed when the login returns.
    func testCallbackDeliversTheIdAndThePortIsClosedOnReturn() async throws {
        let port = Self.freePort()
        let statuses = Recorder(), exchanged = Recorder()
        var opened: [URL] = []
        let login = login(port: port, browser: { url in
            opened.append(url)
            DispatchQueue.global().async {
                statuses.add(Self.send("GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", port: port))
                statuses.add(Self.send("GET /?id=abc-123 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n", port: port))
            }
            return true
        }, exchange: { id in exchanged.add(id); return FortinetSAMLFixtures.cookie })
        let session = try await run(login, UUID()).value
        XCTAssertEqual(session, FortinetSAMLFixtures.cookie)
        XCTAssertEqual(exchanged.all, ["abc-123"])
        XCTAssertEqual(opened.map(\.absoluteString), ["https://vpn.example.invalid:10443/remote/saml/start?redirect=1&realm=vendas"])
        XCTAssertFalse(Self.accepting(port), "A porta já estava fechada quando o login voltou")
        await waitUntil { statuses.all.count == 2 }
        XCTAssertEqual(statuses.all, ["HTTP/1.1 404 Not Found", "HTTP/1.1 200 OK"])
        XCTAssertFalse(login.isBusy)
    }

    func testMalformedReturnEndsTheLogin() async {
        let port = Self.freePort()
        let login = login(port: port, browser: { _ in
            DispatchQueue.global().async { _ = Self.send("GET /?id=a%2Fb HTTP/1.1\r\n\r\n", port: port) }
            return true
        })
        do { _ = try await run(login, UUID()).value; XCTFail("Retorno inválido aceito") }
        catch { XCTAssertTrue(error.localizedDescription.contains("formato inesperado"), error.localizedDescription) }
        XCTAssertFalse(Self.accepting(port))
    }

    /// Cancel while a client sits on a partial request: the port is free when cancel returns and
    /// the next attempt of the same profile binds it at once, with no wait in between, and works.
    func testCancelWithPartialReadFreesThePortForTheNextAttemptAtOnce() async throws {
        let port = Self.freePort()
        let login = login(port: port)
        let first = UUID()
        let waiting = run(login, first)
        await waitUntil { login.isWaiting(first) }
        let stalled = Self.open(port)
        XCTAssertGreaterThanOrEqual(stalled, 0)
        defer { close(stalled) }
        _ = "GET /?id=ab".withCString { write(stalled, $0, strlen($0)) }
        login.cancel(first)
        XCTAssertFalse(Self.accepting(port), "Porta fechada antes de cancel voltar, mesmo com a leitura parcial")
        do { _ = try await waiting.value; XCTFail("Cancelamento ignorado") } catch { XCTAssertTrue(error is CancellationError, "\(error)") }

        let second = UUID()
        let next = self.login(port: port, browser: { _ in
            DispatchQueue.global().async { _ = Self.send("GET /?id=second-1 HTTP/1.1\r\n\r\n", port: port) }
            return true
        })
        let session = try await run(next, second).value
        XCTAssertEqual(session, FortinetSAMLFixtures.cookie, "Nova tentativa imediata do mesmo perfil funciona")
    }

    /// Cancel during the exchange: the exchange task is cancelled, the login ends at once, the
    /// next attempt of the same profile is not refused by any leftover marker.
    func testCancelDuringTheExchangeCancelsTheTaskAndLeavesNothingBehind() async throws {
        let port = Self.freePort()
        let started = Recorder(), cancelled = Recorder()
        let login = login(port: port, browser: { _ in
            DispatchQueue.global().async { _ = Self.send("GET /?id=slow-1 HTTP/1.1\r\n\r\n", port: port) }
            return true
        }, exchange: { id in
            started.add(id)
            do { try await Task.sleep(nanoseconds: 60_000_000_000) } catch { cancelled.add(id); throw error }
            return FortinetSAMLFixtures.cookie
        })
        let attempt = UUID()
        let running = run(login, attempt)
        await waitUntil { !started.all.isEmpty }
        XCTAssertFalse(login.isWaiting(attempt), "Já passou do navegador")
        login.cancel(attempt)
        do { _ = try await running.value; XCTFail("Troca cancelada devolveu sessão") } catch { XCTAssertTrue(error is CancellationError, "\(error)") }
        await waitUntil { !cancelled.all.isEmpty }
        XCTAssertEqual(cancelled.all, ["slow-1"], "A tarefa da troca foi cancelada")
        XCTAssertFalse(login.isBusy)

        login.exchange = { _, _, _, _, _ in FortinetSAMLFixtures.cookie }
        let again = run(login, UUID())
        await waitUntil { login.isBusy }
        DispatchQueue.global().async { _ = Self.send("GET /?id=again-1 HTTP/1.1\r\n\r\n", port: port) }
        let session = try await again.value
        XCTAssertEqual(session, FortinetSAMLFixtures.cookie)
    }

    /// Cancel while the previous exchange is still running and does not stop on cancellation:
    /// the same instance takes a new login of the same profile at once, without waiting for
    /// that task, and the old task's late result does not touch the new attempt.
    func testNewLoginRightAfterCancelWhileTheOldExchangeIsStillRunning() async throws {
        let port = Self.freePort()
        let started = Recorder()
        let gate = DispatchSemaphore(value: 0)
        let finished = Recorder()
        let login = login(port: port, browser: { _ in true }, exchange: { id in
            started.add(id)
            guard id == "first-1" else { return "SVPNCOOKIE=segunda0123456789" }
            // Ignores cancellation, like a request already on the wire.
            await withCheckedContinuation { (resume: CheckedContinuation<Void, Never>) in
                DispatchQueue.global().async { gate.wait(); resume.resume() }
            }
            finished.add(id)
            return "SVPNCOOKIE=primeira0123456789"
        })
        let first = UUID()
        let firstRun = run(login, first)
        await waitUntil { login.isWaiting(first) }
        DispatchQueue.global().async { _ = Self.send("GET /?id=first-1 HTTP/1.1\r\n\r\n", port: port) }
        await waitUntil { login.isExchanging(first) && started.all == ["first-1"] }
        XCTAssertTrue(login.isExchanging(first))

        login.cancel(first)
        XCTAssertFalse(login.isBusy, "Instância livre logo após cancel, com a troca anterior ainda rodando")
        let second = UUID()
        let secondRun = run(login, second)
        await waitUntil { login.isWaiting(second) }
        XCTAssertTrue(login.isWaiting(second), "Novo login do mesmo perfil aceito sem esperar a primeira tarefa")
        XCTAssertTrue(finished.all.isEmpty, "A primeira troca ainda não terminou")
        do { _ = try await firstRun.value; XCTFail("Tentativa cancelada devolveu sessão") } catch { XCTAssertTrue(error is CancellationError, "\(error)") }

        // The old exchange ends now, late, while the new attempt waits for its browser.
        gate.signal()
        await waitUntil { finished.all == ["first-1"] }
        XCTAssertEqual(finished.all, ["first-1"])
        XCTAssertTrue(login.isWaiting(second), "O resultado tardio não encerrou a nova tentativa")
        DispatchQueue.global().async { _ = Self.send("GET /?id=second-1 HTTP/1.1\r\n\r\n", port: port) }
        let session = try await secondRun.value
        XCTAssertEqual(session, "SVPNCOOKIE=segunda0123456789", "A nova tentativa recebe a própria sessão")
        XCTAssertEqual(started.all, ["first-1", "second-1"])
        XCTAssertFalse(login.isBusy)
    }

    /// A callback or timeout of an attempt that already ended never finishes the next one.
    func testLateDeliveryOfThePreviousAttemptIsIgnored() async throws {
        let port = Self.freePort()
        let login = login(port: port)
        let old = UUID()
        let first = run(login, old)
        await waitUntil { login.isWaiting(old) }
        login.cancel(old)
        _ = try? await first.value
        let new = UUID()
        let second = run(login, new)
        await waitUntil { login.isWaiting(new) }
        login.deliver(old, .success("late-1"))
        login.deliver(old, .failure(AppFailure("O login no navegador não retornou em 5 minutos.")))
        login.cancel(old)
        XCTAssertTrue(login.isWaiting(new), "A tentativa nova segue esperando")
        DispatchQueue.global().async { _ = Self.send("GET /?id=new-1 HTTP/1.1\r\n\r\n", port: port) }
        let session = try await second.value
        XCTAssertEqual(session, FortinetSAMLFixtures.cookie)
    }

    /// A client that trickles a partial request is dropped after the total deadline, and a
    /// return sent meanwhile by another client is served without waiting for it.
    func testStalledClientHasATotalDeadlineAndDoesNotBlockTheReturn() async throws {
        let port = Self.freePort()
        let login = login(port: port)
        let attempt = UUID()
        let running = run(login, attempt)
        await waitUntil { login.isWaiting(attempt) }
        let trickle = Self.open(port)
        defer { close(trickle) }
        let start = Date()
        let dropped = Recorder()
        DispatchQueue.global().async {
            // One byte every 0.5 s: a per-read limit would never end this client.
            for byte in "GET /?id=abcdefghij" {
                var value = UInt8(byte.asciiValue!)
                if write(trickle, &value, 1) <= 0 { break }
                var probe = pollfd(fd: trickle, events: Int16(POLLIN), revents: 0)
                if poll(&probe, 1, 500) > 0 { var b: UInt8 = 0; if read(trickle, &b, 1) == 0 { dropped.add(String(Date().timeIntervalSince(start))); return } }
            }
        }
        let served = Self.send("GET /?id=quick-1 HTTP/1.1\r\n\r\n", port: port)
        XCTAssertEqual(served, "HTTP/1.1 200 OK", "O retorno não esperou o cliente lento")
        XCTAssertLessThan(Date().timeIntervalSince(start), 2)
        _ = try await running.value
        // The second check: a listener holding only a trickling client drops it after the deadline.
        let other = self.login(port: port)
        let attempt2 = UUID()
        let waiting = run(other, attempt2)
        await waitUntil { other.isWaiting(attempt2) }
        let slow = Self.open(port)
        defer { close(slow) }
        let began = Date()
        var closedAfter: TimeInterval?
        for _ in 0..<12 {
            var value = UInt8(ascii: "G")
            _ = write(slow, &value, 1)
            var probe = pollfd(fd: slow, events: Int16(POLLIN), revents: 0)
            if poll(&probe, 1, 500) > 0 { var b: UInt8 = 0; if read(slow, &b, 1) <= 0 { closedAfter = Date().timeIntervalSince(began); break } }
        }
        let after = try XCTUnwrap(closedAfter, "Cliente lento nunca foi encerrado")
        XCTAssertGreaterThanOrEqual(after, FortinetSAMLCallbackListener.clientDeadline - 0.5)
        XCTAssertLessThan(after, FortinetSAMLCallbackListener.clientDeadline + 1.5)
        XCTAssertTrue(other.isWaiting(attempt2), "O login continua esperando o retorno real")
        other.cancel(attempt2)
        _ = try? await waiting.value
    }

    /// A socket bound to the port without listening: like a connection of another user in
    /// TIME_WAIT (openfortivpn runs as root), bind() refuses the port and connect() is refused.
    nonisolated static func holdWithoutListening(_ port: UInt16) -> Int32 {
        let holder = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        _ = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(holder, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        return holder
    }

    /// The port is still held by a closed connection right after an openfortivpn session: the
    /// login waits (saying so once), opens the browser as soon as the port is free, and works.
    func testPortHeldByClosedConnectionsIsWaitedFor() async throws {
        let port = Self.freePort()
        let holder = Self.holdWithoutListening(port)
        XCTAssertFalse(FortinetSAMLCallbackListener.someoneListens(on: port))
        DispatchQueue.global().asyncAfter(deadline: .now() + 1) { close(holder) }
        var openedAt: Date?
        let start = Date()
        let login = login(port: port, browser: { _ in
            openedAt = Date()
            DispatchQueue.global().async { _ = Self.send("GET /?id=after-wait HTTP/1.1\r\n\r\n", port: port) }
            return true
        })
        var logs: [String] = []
        let session = try await login.login(connection, attempt: UUID(), approvedCertificate: FortinetFixtures.certificate, identity: nil) { logs.append($0) }
        XCTAssertEqual(session, FortinetSAMLFixtures.cookie)
        let opened = try XCTUnwrap(openedAt)
        XCTAssertGreaterThanOrEqual(opened.timeIntervalSince(start), 0.9, "O navegador só abre com a porta livre")
        XCTAssertEqual(logs.filter { $0.contains("ainda está sendo liberada") }.count, 1, "\(logs)")
    }

    func testPortWaitRunsOutOrIsCancelled() async throws {
        let port = Self.freePort()
        let holder = Self.holdWithoutListening(port)
        defer { close(holder) }
        var opened = false
        let short = login(port: port, browser: { _ in opened = true; return true })
        short.portWait = 0.5
        do { _ = try await run(short, UUID()).value; XCTFail("Porta presa aceita") }
        catch { XCTAssertTrue(error.localizedDescription.contains("em uso"), error.localizedDescription) }
        XCTAssertFalse(opened)
        XCTAssertFalse(short.isBusy)
        // Cancel during the wait: the attempt ends and the instance takes the next one at once.
        let waiting = login(port: port, browser: { _ in opened = true; return true })
        let attempt = UUID()
        let task = run(waiting, attempt)
        await waitUntil { waiting.isBusy }
        try await Task.sleep(nanoseconds: 100_000_000)
        waiting.cancel(attempt)
        XCTAssertFalse(waiting.isBusy)
        do { _ = try await task.value; XCTFail() } catch { XCTAssertTrue(error is CancellationError, "\(error)") }
        XCTAssertFalse(opened)
    }

    func testBusyPortAndBrowserThatDoesNotOpen() async throws {
        let port = Self.freePort()
        // Another program holds the port: no browser opens.
        let holder = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        defer { close(holder) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        _ = withUnsafePointer(to: &address) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(holder, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
        listen(holder, 1)
        var opened = false
        let busy = login(port: port, browser: { _ in opened = true; return true })
        let began = Date()
        do { _ = try await run(busy, UUID()).value; XCTFail("Porta ocupada aceita") }
        catch { XCTAssertTrue(error.localizedDescription.contains("em uso"), error.localizedDescription) }
        XCTAssertFalse(opened)
        XCTAssertLessThan(Date().timeIntervalSince(began), 1, "Um programa escutando na porta falha na hora, sem espera")
        XCTAssertFalse(busy.isBusy)
        // The browser failing to open ends the login and closes the port.
        let freePort = Self.freePort()
        let closed = login(port: freePort, browser: { _ in false })
        do { _ = try await run(closed, UUID()).value; XCTFail() }
        catch { XCTAssertTrue(error.localizedDescription.contains("navegador"), error.localizedDescription) }
        XCTAssertFalse(Self.accepting(freePort))
    }
}

/// The id exchange against a real local TLS server (python3 and openssl from the system): only
/// the approved key gets the request, redirects are not followed, and a missing or refused
/// session is reported without a session value. Skipped where those tools are missing.
final class FortinetSAMLExchangeTests: XCTestCase {
    private var root: URL!
    private var server: Process?
    private var port = 0
    private var certificate = Data()

    static let script = """
    import http.server, ssl, sys
    cert, key, portfile, log = sys.argv[1:5]
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args): pass
        def answer(self, status, headers):
            self.send_response(status)
            for name, value in headers: self.send_header(name, value)
            self.send_header("Content-Length", "0")
            self.end_headers()
        def do_GET(self):
            with open(log, "a") as f: f.write(self.path + " UA=" + self.headers.get("User-Agent", "") + " COOKIE=" + self.headers.get("Cookie", "-") + "\\n")
            if self.path == "/remote/saml/auth_id?id=good-1":
                self.answer(200, [("Set-Cookie", "SVPNCOOKIE=; path=/; expires=Thu, 01 Jan 1970 00:00:00 GMT"),
                                  ("Set-Cookie", "SVPNCOOKIE=Zm9vYmFyZmljdGljaW8wMTIzNDU2Nzg5; path=/; secure; HttpOnly")])
            elif self.path == "/remote/saml/auth_id?id=redirect-1":
                self.answer(302, [("Location", "/remote/saml/auth_id?id=good-1")])
            elif self.path == "/remote/saml/auth_id?id=empty-1":
                self.answer(200, [("Set-Cookie", "SVPNCOOKIE=; path=/")])
            else:
                self.answer(403, [])
    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    with open(portfile, "w") as f: f.write(str(server.server_address[1]))
    server.serve_forever()
    """

    override func setUpWithError() throws {
        let python = "/usr/bin/python3", openssl = "/usr/bin/openssl"
        guard FileManager.default.isExecutableFile(atPath: python), FileManager.default.isExecutableFile(atPath: openssl) else {
            throw XCTSkip("python3/openssl do sistema ausentes")
        }
        root = FileManager.default.temporaryDirectory.appendingPathComponent("saml-exchange-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        func run(_ tool: String, _ arguments: [String]) throws {
            let process = Process()
            process.executableURL = URL(fileURLWithPath: tool)
            process.arguments = arguments
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            try process.run(); process.waitUntilExit()
            guard process.terminationStatus == 0 else { throw XCTSkip("\(tool) falhou") }
        }
        let cert = root.appendingPathComponent("server.crt").path, key = root.appendingPathComponent("server.key").path
        try run(openssl, ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
                          "-keyout", key, "-out", cert])
        try run(openssl, ["x509", "-in", cert, "-outform", "der", "-out", root.appendingPathComponent("server.der").path])
        certificate = try Data(contentsOf: root.appendingPathComponent("server.der"))
        let script = root.appendingPathComponent("server.py")
        try Data(Self.script.utf8).write(to: script)
        let portFile = root.appendingPathComponent("port")
        let process = Process()
        process.executableURL = URL(fileURLWithPath: python)
        process.arguments = ["-I", script.path, cert, key, portFile.path, root.appendingPathComponent("requests.log").path]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        server = process
        for _ in 0..<100 {
            if let text = try? String(contentsOf: portFile, encoding: .utf8), let value = Int(text) { port = value; break }
            usleep(50_000)
        }
        guard port > 0 else { throw XCTSkip("Servidor TLS local não subiu") }
    }

    override func tearDown() {
        server?.terminate()
        server?.waitUntilExit()
        if let root { try? FileManager.default.removeItem(at: root) }
    }

    private var requests: [String] {
        ((try? String(contentsOf: root.appendingPathComponent("requests.log"), encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
    }

    private func exchange(_ id: String, approved: Data? = nil) async throws -> String {
        try await FortinetSAMLLogin.exchange(host: "127.0.0.1", port: port, id: id, approvedCertificate: approved ?? certificate, identity: nil)
    }

    func testApprovedKeyGetsTheSession() async throws {
        let session = try await exchange("good-1")
        XCTAssertEqual(session, FortinetSAMLFixtures.cookie)
        XCTAssertEqual(requests, ["/remote/saml/auth_id?id=good-1 UA=\(FortinetSAML.userAgent) COOKIE=-"], "Um GET, sem cookie enviado")
    }

    func testAnotherKeyNeverGetsTheRequest() async {
        do { _ = try await exchange("good-1", approved: FortinetFixtures.other); XCTFail("Outro certificado aceito") }
        catch { XCTAssertTrue(error.localizedDescription.contains("outro certificado"), error.localizedDescription) }
        XCTAssertTrue(requests.isEmpty, "O id não chegou ao servidor: \(requests)")
    }

    func testRedirectRefusalAndMissingSession() async {
        for (id, expected) in [("redirect-1", "HTTP 302"), ("denied-1", "HTTP 403"), ("empty-1", "não devolveu a sessão")] {
            do { _ = try await exchange(id); XCTFail(id) }
            catch {
                XCTAssertTrue(error.localizedDescription.contains(expected), "\(id): \(error.localizedDescription)")
                XCTAssertFalse(error.localizedDescription.contains(FortinetSAMLFixtures.bare))
            }
        }
        XCTAssertEqual(requests.map { $0.components(separatedBy: " ").first ?? "" },
                       ["/remote/saml/auth_id?id=redirect-1", "/remote/saml/auth_id?id=denied-1", "/remote/saml/auth_id?id=empty-1"],
                       "O redirecionamento não foi seguido")
    }
}

// MARK: App flow

@MainActor
final class FortinetSAMLLaunchTests: XCTestCase {
    private final class Box {
        var fortinet: [FortinetOpenConnectRequest] = []
        var openfortivpn: [ConnectionRequest] = []
        var logins: [(Connection, Data)] = []
        var exported = 0
        var waiting: [UUID: CheckedContinuation<String, Error>] = [:]
    }

    private func manager(_ box: Box, suspend: Bool = false,
                         login: ((Connection, Data) async throws -> String)? = nil) -> VPNManager {
        let manager = VPNManager()
        var harness = VPNManager.LaunchHarness(help: "Usage: openfortivpn [-c <file>] [-v|-q] --config --trusted-cert --saml-login[=port] --cookie-on-stdin openfortivpn") { session, request, _ in
            box.openfortivpn.append(request); session.state = .connecting
        }
        harness.fortinetOpenConnectLaunched = { session, request in box.fortinet.append(request); session.state = .connecting }
        harness.gatewayCertificate = { _, _ in GatewayCertificateProbe(trusted: true, leaf: FortinetFixtures.certificate, error: nil) }
        harness.fortinetSAMLLogin = login ?? { connection, certificate in
            box.logins.append((connection, certificate))
            guard suspend else { return FortinetSAMLFixtures.cookie }
            return try await withCheckedThrowingContinuation { box.waiting[connection.id] = $0 }
        }
        manager.harness = harness
        manager.certificateExporter = { _ in box.exported += 1; return ClientCertificateFixtures.certificate }
        manager.certificateCheck = { _ in }
        return manager
    }

    private func wait(_ condition: () -> Bool) async {
        for _ in 0..<400 where !condition() { try? await Task.sleep(nanoseconds: 5_000_000) }
    }

    private func saml(_ name: String = "SAML") -> Connection {
        var connection = Connection(name: name, server: "vpn.example.invalid", port: 10443, realm: "vendas", username: "ana",
                                    authentication: .saml, trustedCertificate: FortinetFixtures.certificateSHA256)
        connection.fortinetClient = .openconnect
        return connection
    }

    /// The browser login runs after the gateway certificate was approved and receives that
    /// certificate; the request carries the session, no password and no user name, and the
    /// app filters the session from its own log.
    func testSAMLProfileConnectsWithTheBrowserSession() async throws {
        let box = Box()
        let manager = manager(box)
        let connection = saml()
        manager.connect(connection, password: nil)
        await wait { !box.fortinet.isEmpty }
        let request = try XCTUnwrap(box.fortinet.first)
        XCTAssertEqual(request.cookie, FortinetSAMLFixtures.cookie)
        XCTAssertEqual(request.password, "")
        XCTAssertEqual(request.username, "")
        XCTAssertEqual(request.realm, "vendas")
        XCTAssertEqual(request.gatewayCertificate, FortinetFixtures.certificate)
        XCTAssertNil(request.clientCertificate)
        XCTAssertEqual(box.logins.map { $0.1 }, [FortinetFixtures.certificate], "O login recebe o certificado aprovado")
        XCTAssertEqual(box.exported, 0)
        XCTAssertTrue(box.openfortivpn.isEmpty)
        let session = manager.session(connection.id)
        XCTAssertEqual(session.secret, FortinetSAMLFixtures.cookie)
        session.log("Got cookie \(FortinetSAMLFixtures.bare)")
        XCTAssertFalse(session.logs.contains { $0.contains(FortinetSAMLFixtures.bare) })
        XCTAssertTrue(session.logs.contains { $0.contains("Login SAML concluído") })
    }

    func testSAMLWithClientCertificateExportsItBeforeTheBrowser() async throws {
        let box = Box()
        var order: [String] = []
        let manager = manager(box) { _, _ in order.append("login:\(box.exported)"); return FortinetSAMLFixtures.cookie }
        var connection = saml()
        connection.clientCertificate = ClientCertificateFixtures.reference
        manager.connect(connection, password: nil)
        await wait { !box.fortinet.isEmpty }
        XCTAssertEqual(order, ["login:1"], "A identidade é conferida antes de abrir o navegador")
        XCTAssertEqual(box.fortinet.first?.clientCertificate, ClientCertificateFixtures.certificate)
        XCTAssertEqual(box.fortinet.first?.cookie, FortinetSAMLFixtures.cookie)
    }

    /// The fixed callback port admits one browser login at a time: a second SAML connection
    /// waits in the queue, and a disconnect during the login frees the queue without a request.
    func testQueueAndDisconnectDuringTheLogin() async throws {
        let box = Box()
        let manager = manager(box, suspend: true)
        let first = saml("Primeira"), second = saml("Segunda")
        manager.connect(first, password: nil)
        await wait { box.waiting[first.id] != nil }
        XCTAssertEqual(manager.session(first.id).state, .authenticating)
        manager.connect(second, password: nil)
        await wait { manager.session(second.id).state == .waitingForSAML }
        XCTAssertEqual(manager.session(second.id).state, .waitingForSAML)
        XCTAssertNil(box.waiting[second.id])

        manager.disconnect(first.id)
        XCTAssertEqual(manager.session(first.id).state, .disconnected)
        await wait { box.waiting[second.id] != nil }
        XCTAssertNotNil(box.waiting[second.id], "A fila passou para a segunda conexão")
        box.waiting[first.id]?.resume(returning: FortinetSAMLFixtures.cookie) // A late return is ignored.
        box.waiting[second.id]?.resume(returning: FortinetSAMLFixtures.cookie)
        await wait { box.fortinet.count == 1 }
        try await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(box.fortinet.map(\.connectionID), [second.id], "Nada é enviado pela conexão desconectada")
    }

    func testFailedLoginStopsWithoutRetryOrPassword() async {
        let box = Box()
        let manager = manager(box) { _, _ in throw AppFailure("O gateway não aceitou o retorno do login SAML (HTTP 403). Conecte de novo para abrir outro login.") }
        let connection = saml()
        manager.connect(connection, password: nil)
        let session = manager.session(connection.id)
        await wait { session.state == .failed }
        XCTAssertEqual(session.state, .failed)
        XCTAssertTrue(session.retryBlocked)
        XCTAssertFalse(session.authenticationRejected)
        XCTAssertTrue(box.fortinet.isEmpty && box.openfortivpn.isEmpty)
        XCTAssertTrue(session.logs.contains { $0.contains("HTTP 403") }, "\(session.logs.suffix(3))")
    }

    /// Switching only the client keeps the SAML profile as it is, and openfortivpn keeps its own
    /// SAML flow (no browser login in the app, no request through OpenConnect).
    func testSwitchingClientKeepsTheSAMLProfile() async throws {
        let box = Box()
        var connection = saml()
        connection = try JSONDecoder().decode(Connection.self, from: JSONEncoder().encode(try connection.validated()))
        XCTAssertEqual(connection.authentication, .saml)
        XCTAssertEqual([connection.realm, connection.trustedCertificate, String(connection.port)], ["vendas", FortinetFixtures.certificateSHA256, "10443"])
        connection.fortinetClient = .openfortivpn
        let manager = manager(box)
        manager.connect(try connection.validated(), password: nil)
        await wait { !box.openfortivpn.isEmpty }
        XCTAssertEqual(box.openfortivpn.first?.authentication, .saml)
        XCTAssertTrue(box.logins.isEmpty && box.fortinet.isEmpty)
    }

    func testPasswordProfileNeverOpensTheBrowserLogin() async {
        let box = Box()
        let manager = manager(box)
        var connection = Connection(name: "Senha", server: "vpn.example.invalid", username: "ana")
        connection.fortinetClient = .openconnect
        manager.connect(connection, password: "senha-ficticia")
        await wait { !box.fortinet.isEmpty }
        XCTAssertTrue(box.logins.isEmpty)
        XCTAssertNil(box.fortinet.first?.cookie)
        XCTAssertEqual(box.fortinet.first?.password, "senha-ficticia")
    }
}

@MainActor
final class FortinetSAMLLogTests: XCTestCase {
    /// openconnect 9.21 when the gateway refuses the session: the line is hidden (it names the
    /// session generically), the app explains it once and does not retry by itself.
    func testRefusedSessionIsExplainedAndNotRetried() {
        let session = Session(id: UUID())
        session.begin(client: "OpenConnect")
        session.acceptFortinetOpenConnect("Cookie was rejected by server; exiting.")
        session.acceptFortinetOpenConnect("Cookie was rejected by server; exiting.")
        XCTAssertTrue(session.retryBlocked)
        XCTAssertFalse(session.authenticationRejected)
        XCTAssertFalse(session.logs.contains { $0.contains("Cookie") })
        XCTAssertEqual(session.logs.filter { $0.contains("recusou a sessão do login SAML") }.count, 1)
    }
}
