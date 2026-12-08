import XCTest
import Darwin
import CryptoKit
import VPNHelperShared
@testable import VPNHelperCore
@testable import VPNApp

/// Client certificate through OpenConnect (Fortinet). Fictitious data only: the gateway is
/// vpn.example.invalid and the "exported key" is a structurally valid stand-in (only the
/// optional real-openconnect check uses a real key, generated for that run).
enum ClientCertificateFixtures {
    static let certificatePEM = PEM.encode(FortinetFixtures.certificate, label: "CERTIFICATE")
    static let keyPEM = PEM.encode(Data((0..<96).map { UInt8($0) }), label: "ENCRYPTED PRIVATE KEY")
    /// The random passphrase of one export (30 hex characters), never the login password.
    static let passphrase = "0123456789abcdef0123456789abcd"
    static let certificate = ClientCertificate(certificate: certificatePEM, key: keyPEM, passphrase: passphrase)
    static let reference = ClientCertificateReference(sha1: String(repeating: "ab", count: 20), name: "Identidade fictícia")
}

final class FortinetClientCertificateContractTests: XCTestCase {
    private let script = "/var/db/tunnelmac/vpnc/script"

    private func request(trusted: String = "", certificate: Data? = FortinetFixtures.certificate,
                         client: ClientCertificate? = ClientCertificateFixtures.certificate) -> FortinetOpenConnectRequest {
        FortinetOpenConnectRequest(connectionID: UUID(), host: "vpn.example.invalid", port: 10443, realm: "vendas", username: "ana",
                                   password: "senha-ficticia", trustedCertificate: trusted, gatewayCertificate: certificate,
                                   clientCertificate: client)
    }

    private func files(_ token: String) -> ClientCertificateFiles {
        ClientCertificateFiles(certificatePath: "/var/db/tunnelmac/client-cert/\(token).crt",
                               keyPath: "/var/db/tunnelmac/client-cert/\(token).key", passphrase: ClientCertificateFixtures.passphrase)
    }

    /// The configuration openconnect receives, with and without a client certificate, on both
    /// trust paths: the pin is always there, there is never a CA file, and the key's passphrase
    /// and the login password never meet (the password goes to stdin only).
    func testFinalConfigurationWithAndWithoutTheClientCertificate() throws {
        let token = "8A1C0E52-0000-4000-8000-0000000000C1"
        for trusted in [FortinetFixtures.certificateSHA256, ""] {
            var written: [ClientCertificate] = []
            let launch = try request(trusted: trusted).launchConfiguration(script: script) { certificate in
                written.append(certificate); return self.files(token)
            }
            XCTAssertEqual(launch.content, """
                protocol=fortinet
                non-inter
                disable-ipv6
                no-system-trust
                user=ana
                servercert=pin-sha256:\(FortinetFixtures.certificatePin)
                certificate=/var/db/tunnelmac/client-cert/\(token).crt
                sslkey=/var/db/tunnelmac/client-cert/\(token).key
                key-password=\(ClientCertificateFixtures.passphrase)
                script=\(script)

                """, "Caminho \(trusted.isEmpty ? "Keychain" : "fingerprint")")
            XCTAssertEqual(written, [try ClientCertificateFixtures.certificate.validated()], "Grava só o certificado validado, uma vez")
            XCTAssertEqual(launch.certificate, files(token))
            XCTAssertEqual(launch.password, "senha-ficticia")
            XCTAssertEqual(launch.server, "https://vpn.example.invalid:10443/remote/login?realm=vendas")
            XCTAssertFalse(launch.content.contains("senha-ficticia"), "A senha de login vai só pela entrada padrão")
            XCTAssertFalse(launch.content.contains("cafile"), "A cadeia do cliente nunca vira âncora de confiança no servidor")
            XCTAssertNotEqual(launch.password, ClientCertificateFixtures.passphrase)

            // Without a client certificate: the same configuration minus its three lines; no file.
            var called = false
            let plain = try request(trusted: trusted, client: nil).launchConfiguration(script: script) { _ in called = true; return self.files(token) }
            XCTAssertFalse(called)
            XCTAssertNil(plain.certificate)
            XCTAssertEqual(plain.content, """
                protocol=fortinet
                non-inter
                disable-ipv6
                no-system-trust
                user=ana
                servercert=pin-sha256:\(FortinetFixtures.certificatePin)
                script=\(script)

                """)
        }
    }

    /// A request with a certificate never yields a configuration without it, and nothing is
    /// written when any other check fails first.
    func testTheCertificateIsNeverDroppedAndNothingIsWrittenForARefusedRequest() throws {
        XCTAssertThrowsError(try request().launchConfiguration(script: script), "Sem quem grave os arquivos, não há configuração")
        var writes = 0
        let writer: (ClientCertificate) throws -> ClientCertificateFiles = { _ in writes += 1; return self.files(UUID().uuidString) }
        // A gateway certificate that is not the trusted one, a missing one, a bad password or a
        // malformed client certificate: refused before the files exist.
        XCTAssertThrowsError(try request(trusted: FortinetFixtures.certificateSHA256, certificate: FortinetFixtures.other).launchConfiguration(script: script, writeCertificate: writer))
        XCTAssertThrowsError(try request(certificate: nil).launchConfiguration(script: script, writeCertificate: writer))
        var badPassword = request()
        badPassword.password = "linha\nquebrada"
        XCTAssertThrowsError(try badPassword.launchConfiguration(script: script, writeCertificate: writer))
        for broken in [ClientCertificate(certificate: "x", key: ClientCertificateFixtures.keyPEM, passphrase: ClientCertificateFixtures.passphrase),
                       ClientCertificate(certificate: ClientCertificateFixtures.certificatePEM, key: PEM.encode(Data([1, 2, 3]), label: "PRIVATE KEY"),
                                         passphrase: ClientCertificateFixtures.passphrase),
                       ClientCertificate(certificate: ClientCertificateFixtures.certificatePEM, key: ClientCertificateFixtures.keyPEM, passphrase: "senha-ficticia"),
                       ClientCertificate(certificate: ClientCertificateFixtures.certificatePEM + "\nkey-password=x", key: ClientCertificateFixtures.keyPEM,
                                         passphrase: ClientCertificateFixtures.passphrase)] {
            XCTAssertThrowsError(try request(client: broken).launchConfiguration(script: script, writeCertificate: writer))
        }
        XCTAssertEqual(writes, 0)
        // A failing writer stops the launch too.
        XCTAssertThrowsError(try request().launchConfiguration(script: script) { _ in throw RuleViolation("disco cheio") })
    }

    /// The renderer only takes the helper's own absolute paths and a passphrase of one export.
    func testRendererRefusesAnythingButTheSessionFiles() throws {
        let pin = FortinetFixtures.certificatePin
        let good = files("8A1C0E52-0000-4000-8000-0000000000C1")
        XCTAssertNoThrow(try OpenConnectConfigRenderer.renderFortinet(username: "ana", pin: pin, script: script, clientCertificate: good))
        for broken in [ClientCertificateFiles(certificatePath: "relative.crt", keyPath: good.keyPath, passphrase: good.passphrase),
                       ClientCertificateFiles(certificatePath: good.certificatePath + "\ncafile=/tmp/ca.pem", keyPath: good.keyPath, passphrase: good.passphrase),
                       ClientCertificateFiles(certificatePath: good.certificatePath, keyPath: good.keyPath + " x", passphrase: good.passphrase),
                       ClientCertificateFiles(certificatePath: good.certificatePath, keyPath: good.certificatePath, passphrase: good.passphrase),
                       ClientCertificateFiles(certificatePath: good.certificatePath, keyPath: good.keyPath, passphrase: "senha-ficticia"),
                       ClientCertificateFiles(certificatePath: good.certificatePath, keyPath: good.keyPath, passphrase: good.passphrase + "\nscript=/tmp/x")] {
            XCTAssertThrowsError(try OpenConnectConfigRenderer.renderFortinet(username: "ana", pin: pin, script: script, clientCertificate: broken), "\(broken)")
        }
    }

    /// The certificate travels in the same authenticated message; a request without it (what
    /// an older app sends) decodes as before, and the protocol changed so that an older helper,
    /// which would drop the field and log in with the password alone, is refused at hello.
    func testRequestShapeAndProtocolVersion() throws {
        let original = request()
        let decoded = try JSONDecoder().decode(FortinetOpenConnectRequest.self, from: JSONEncoder().encode(original))
        XCTAssertEqual(decoded.clientCertificate, ClientCertificateFixtures.certificate)
        var object = try JSONSerialization.jsonObject(with: JSONEncoder().encode(original)) as! [String: Any]
        object.removeValue(forKey: "clientCertificate")
        let older = try JSONDecoder().decode(FortinetOpenConnectRequest.self, from: JSONSerialization.data(withJSONObject: object))
        XCTAssertNil(older.clientCertificate)
        XCTAssertEqual(HelperConstants.protocolVersion, 12)
    }
}

// MARK: Helper with an openconnect stand-in

final class FortinetClientCertificateHelperTests: XCTestCase {
    /// A real HelperCore in a temporary state directory with an openconnect stand-in: a script
    /// that answers --version like 9.21 and, when launched, reports what it received (the files
    /// it was pointed at, the lines that hold secrets) and waits to be stopped.
    final class Fixture {
        let root: String
        let core: HelperCore
        let client: HelperCore.Client
        private let output = LineBox()
        var lines: [String] { output.lines }

        init(supervisor: String? = nil) throws {
            let path = FileManager.default.temporaryDirectory.appendingPathComponent("oc-cert-\(UUID().uuidString)").path
            guard mkdir(path, 0o755) == 0, let real = realpath(path, nil) else { throw CocoaError(.fileWriteUnknown) }
            root = String(cString: real); free(real)
            let built = URL(fileURLWithPath: FileManager.default.currentDirectoryPath).appendingPathComponent(".build/debug/VPNSupervisor").path
            core = HelperCore(HelperCore.Configuration(stateDirectory: root + "/state", ownership: TrustedOwnership(owners: [getuid()], anchor: root),
                                                       supervisorSource: supervisor ?? built, supervisorRequirement: nil, helperVersion: "test",
                                                       probeIdentity: nil, authorizer: RefusingAuthorizer(), idleTimeout: 3600,
                                                       wireGuardHost: TunnelRouteHost(), supplementalDNS: RecordingSupplementalDNS(),
                                                       checkPointDNS: FakeCheckPointDNS()))
            client = core.connect(uid: getuid(), auditSession: 0) { [output] batch, acknowledged in
                for event in batch.events { if case .line(let line) = event.kind { output.append(line) } }
                acknowledged()
            }
            _ = send(.hello(HelloRequest(appVersion: "test")))
        }

        func send(_ request: HelperRequest) -> HelperResponse? {
            let done = DispatchSemaphore(value: 0)
            var response: HelperResponse?
            core.handle(MessageCodec.encode(request), from: client) { data in
                response = try? MessageCodec.decode(HelperResponse.self, from: data, limit: HelperConstants.maximumBatchSize)
                done.signal()
            }
            _ = done.wait(timeout: .now() + 30)
            return response
        }

        static let script = """
        #!/bin/sh
        if [ "$1" = "--version" ]; then
          echo "OpenConnect version v9.21"
          echo "Using GnuTLS 3.8.14. Features present: PKCS#11, RSA software token, HOTP software token, TOTP software token, Yubikey OATH, System keys, DTLS, ESP"
          echo "Supported protocols: anyconnect (default), nc, gp, pulse, f5, fortinet, array"
          exit 0
        fi
        echo "ARGS:$*"
        cfg=$(/bin/cat /dev/fd/3)
        printf '%s\\n' "$cfg" | /usr/bin/sed -En 's/^(user|servercert|certificate|sslkey|script)=(.*)$/CFG:\\1=\\2/p'
        printf '%s\\n' "$cfg" | /usr/bin/sed -n 's/^key-password=/KEYPASS:/p'
        echo "CAFILE:$(printf '%s\\n' "$cfg" | /usr/bin/grep -c '^cafile')"
        crt=$(printf '%s\\n' "$cfg" | /usr/bin/sed -n 's/^certificate=//p')
        key=$(printf '%s\\n' "$cfg" | /usr/bin/sed -n 's/^sslkey=//p')
        if [ -n "$crt" ] && [ -f "$crt" ] && [ -f "$key" ]; then
          echo "FILES-PRESENT $(/usr/bin/stat -f '%Lp' "$crt") $(/usr/bin/stat -f '%Lp' "$key")"
          /usr/bin/head -1 "$key" | /usr/bin/sed 's/^/KEYFILE:/'
        fi
        read -r login
        echo "STDIN:$login"
        echo "STDIN-LENGTH:${#login}"
        trap 'exit 0' TERM
        while :; do /bin/sleep 1 & wait $!; done
        """

        /// Writes an approved openconnect copy in the store's format.
        func installStandIn() throws {
            let store = core.stateStore
            try store.prepareDirectories()
            let id = "0123456789abcdef0123c0de"
            let base = store.runtimes + "/" + id
            for directory in [base, base + "/bin", base + "/lib", base + "/etc"] { mkdir(directory, 0o755) }
            func write(_ relative: String, _ data: Data, _ mode: Int) -> [String: Any] {
                let path = base + "/" + relative
                FileManager.default.createFile(atPath: path, contents: data)
                chmod(path, mode_t(mode))
                return ["path": relative, "sha256": CheckPointAuthority.digest(data), "mode": mode]
            }
            let files = [write("bin/openconnect", Data(Self.script.utf8), 0o555), write("etc/gnutls.config", Data("# vazio\n".utf8), 0o444)]
            let manifest: [String: Any] = [
                "format": 1, "id": id, "approvedAt": Date().timeIntervalSince1970, "approvedByUID": getuid(), "version": "9.21",
                "inventoryDigest": "fixture", "sourcePath": "/fixture/openconnect", "sourceSHA256": "0", "kind": "openconnect",
                "capabilities": ["cookieOnStdin": false, "captureCookie": false, "samlPort": false],
                "files": files, "sources": [], "systemLibraries": [], "notes": []]
            FileManager.default.createFile(atPath: base + "/manifest.json", contents: try JSONSerialization.data(withJSONObject: manifest))
            chmod(base + "/manifest.json", 0o444)
            let state: [String: Any] = ["format": 1, "activeOpenConnectRuntime": id, "authorizedUsers": [getuid()]]
            FileManager.default.createFile(atPath: store.statePath, contents: try JSONSerialization.data(withJSONObject: state))
            chmod(store.statePath, 0o644)
        }

        func wait(for line: (String) -> Bool, seconds: TimeInterval = 10) -> Bool {
            let deadline = Date().addingTimeInterval(seconds)
            while !lines.contains(where: line) && Date() < deadline { usleep(50_000) }
            return lines.contains(where: line)
        }

        func tearDown() {
            core.shutdown(timeout: 10)
            try? FileManager.default.removeItem(atPath: root)
        }
    }

    private func request(_ certificate: ClientCertificate? = ClientCertificateFixtures.certificate) -> FortinetOpenConnectRequest {
        FortinetOpenConnectRequest(connectionID: UUID(), host: "vpn.example.invalid", port: 10443, realm: nil, username: "ana",
                                   password: "senha-ficticia", trustedCertificate: "", gatewayCertificate: FortinetFixtures.certificate,
                                   clientCertificate: certificate)
    }

    private func entries(_ directory: String) -> Set<String> {
        Set((try? FileManager.default.contentsOfDirectory(atPath: directory)) ?? [])
    }

    /// Normal exit: the session's own files exist (0600) while openconnect runs, the config
    /// points at them, the passphrase and the password never reach the log, and stopping the
    /// session deletes them without touching another session's files.
    func testSessionFilesExistWhileRunningAndOnlyTheirsAreRemoved() throws {
        let fixture = try Fixture()
        defer { fixture.tearDown() }
        try fixture.installStandIn()
        let store = fixture.core.stateStore
        // Another session (for example an openfortivpn one) already has its files.
        let other = UUID().uuidString
        _ = try store.writeClientCertificate(try ClientCertificateFixtures.certificate.validated(), token: other)

        guard case .started(let token, _)? = fixture.send(.startFortinetOpenConnect(request())) else {
            return XCTFail("Sessão não iniciou: \(fixture.lines)")
        }
        XCTAssertTrue(fixture.wait { $0.hasPrefix("STDIN-LENGTH:") }, "\(fixture.lines)")
        let lines = fixture.lines
        XCTAssertTrue(lines.contains("ARGS:--config=/dev/fd/3 --passwd-on-stdin vpn.example.invalid:10443"), "\(lines)")
        XCTAssertTrue(lines.contains("CFG:certificate=\(store.clientCertificates)/\(token).crt"), "\(lines)")
        XCTAssertTrue(lines.contains("CFG:sslkey=\(store.clientCertificates)/\(token).key"), "\(lines)")
        XCTAssertTrue(lines.contains("CFG:servercert=pin-sha256:\(FortinetFixtures.certificatePin)"))
        XCTAssertTrue(lines.contains("CAFILE:0"))
        XCTAssertTrue(lines.contains("FILES-PRESENT 600 600"), "\(lines)")
        XCTAssertTrue(lines.contains("KEYFILE:-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        // The login password arrived on stdin (its length), and neither secret shows in the log.
        XCTAssertTrue(lines.contains("STDIN-LENGTH:\("senha-ficticia".count)"), "\(lines)")
        XCTAssertFalse(lines.contains { $0.contains(ClientCertificateFixtures.passphrase) || $0.hasPrefix("KEYPASS:") }, "Senha da chave no log")
        XCTAssertFalse(lines.contains { $0.contains("senha-ficticia") || $0.hasPrefix("STDIN:") }, "Senha de login no log")
        XCTAssertEqual(entries(store.clientCertificates), ["\(token).crt", "\(token).key", "\(other).crt", "\(other).key"])

        _ = fixture.send(.stop(token: token))
        let stopped = Date().addingTimeInterval(10)
        while fixture.core.sessionCount > 0 && Date() < stopped { usleep(50_000) }
        XCTAssertEqual(fixture.core.sessionCount, 0)
        XCTAssertEqual(entries(store.clientCertificates), ["\(other).crt", "\(other).key"], "Só os arquivos da sessão encerrada saem")
    }

    /// Without a certificate nothing is written and the config has no certificate lines.
    func testPasswordOnlySessionWritesNoFile() throws {
        let fixture = try Fixture()
        defer { fixture.tearDown() }
        try fixture.installStandIn()
        guard case .started(let token, _)? = fixture.send(.startFortinetOpenConnect(request(nil))) else { return XCTFail("\(fixture.lines)") }
        XCTAssertTrue(fixture.wait { $0.hasPrefix("STDIN-LENGTH:") }, "\(fixture.lines)")
        XCTAssertFalse(fixture.lines.contains { $0.hasPrefix("CFG:certificate") || $0.hasPrefix("CFG:sslkey") || $0.hasPrefix("FILES-PRESENT") })
        XCTAssertTrue(entries(fixture.core.stateStore.clientCertificates).isEmpty)
        _ = fixture.send(.stop(token: token))
    }

    /// Preparation or launch failures leave no file behind, and never touch another session's.
    func testFailuresLeaveNoFilesAndKeepOtherSessions() throws {
        // The supervisor cannot be prepared: the launch fails after the files were written.
        let fixture = try Fixture(supervisor: "/nonexistent/VPNSupervisor")
        defer { fixture.tearDown() }
        try fixture.installStandIn()
        let store = fixture.core.stateStore
        let other = UUID().uuidString
        _ = try store.writeClientCertificate(try ClientCertificateFixtures.certificate.validated(), token: other)
        guard case .failure? = fixture.send(.startFortinetOpenConnect(request())) else { return XCTFail("Lançamento sem supervisor aceito") }
        XCTAssertEqual(entries(store.clientCertificates), ["\(other).crt", "\(other).key"])
        // An invalid certificate (or any other refused field) fails before anything is written.
        let invalid = ClientCertificate(certificate: ClientCertificateFixtures.certificatePEM, key: ClientCertificateFixtures.keyPEM, passphrase: "curta")
        guard case .failure? = fixture.send(.startFortinetOpenConnect(request(invalid))) else { return XCTFail("Certificado inválido aceito") }
        var wrongGateway = request()
        wrongGateway.trustedCertificate = FortinetFixtures.otherSHA256
        guard case .failure? = fixture.send(.startFortinetOpenConnect(wrongGateway)) else { return XCTFail("Gateway diferente aceito") }
        XCTAssertEqual(entries(store.clientCertificates), ["\(other).crt", "\(other).key"])
    }

    /// Leftovers of sessions that are gone (helper restart) are swept; live sessions keep theirs.
    func testRestartSweepsOnlyFilesOfGoneSessions() throws {
        let fixture = try Fixture()
        defer { fixture.tearDown() }
        let store = fixture.core.stateStore
        let live = UUID().uuidString, gone = UUID().uuidString
        for token in [live, gone] { _ = try store.writeClientCertificate(try ClientCertificateFixtures.certificate.validated(), token: token) }
        store.sweepClientCertificates(keeping: [live])
        XCTAssertEqual(entries(store.clientCertificates), ["\(live).crt", "\(live).key"])
        store.removeClientCertificate(token: gone)
        XCTAssertEqual(entries(store.clientCertificates), ["\(live).crt", "\(live).key"], "Remover outra sessão não apaga estes")
    }
}

// MARK: App: editing and connecting

@MainActor
final class FortinetClientCertificateLaunchTests: XCTestCase {
    private final class Box {
        var fortinet: [FortinetOpenConnectRequest] = []
        var openfortivpn: [ConnectionRequest] = []
        var exported: [ClientCertificateReference] = []
        var checked = 0
    }

    private func manager(_ box: Box, export: ((ClientCertificateReference) throws -> ClientCertificate)? = nil,
                         check: ((ClientCertificate) throws -> Void)? = nil) -> VPNManager {
        let manager = VPNManager()
        var harness = VPNManager.LaunchHarness(help: "Usage: openfortivpn [-c <file>] [-v|-q] --config --trusted-cert openfortivpn") { session, request, _ in
            box.openfortivpn.append(request); session.state = .connecting
        }
        harness.fortinetOpenConnectLaunched = { session, request in box.fortinet.append(request); session.state = .connecting }
        harness.gatewayCertificate = { _, _ in GatewayCertificateProbe(trusted: true, leaf: FortinetFixtures.certificate, error: nil) }
        manager.harness = harness
        manager.certificateExporter = export ?? { reference in box.exported.append(reference); return ClientCertificateFixtures.certificate }
        manager.certificateCheck = check ?? { _ in box.checked += 1 }
        return manager
    }

    private func settle(_ manager: VPNManager, _ id: UUID) async {
        let session = manager.session(id)
        for _ in 0..<400 where session.state == .authorizing { try? await Task.sleep(nanoseconds: 5_000_000) }
    }

    /// A profile like the one that works today through openfortivpn with a Keychain identity,
    /// username and password, realm, port and trusted SHA-256: switching only the client keeps
    /// every field, the same identity reaches OpenConnect, and switching back still works.
    func testProfileSwitchesClientKeepingIdentityAndCredentials() async throws {
        var profile = Connection(name: "Filial", server: "vpn.example.invalid", port: 10443, realm: "vendas", username: "ana",
                                 trustedCertificate: FortinetFixtures.certificateSHA256)
        profile.clientCertificate = ClientCertificateFixtures.reference
        XCTAssertNil(profile.fortinetClient, "Perfil salvo antes da escolha: openfortivpn")

        let box = Box()
        let first = manager(box)
        first.connect(profile, password: "senha-ficticia")
        await settle(first, profile.id)
        let legacy = try XCTUnwrap(box.openfortivpn.first)
        XCTAssertEqual(legacy.clientCertificate, ClientCertificateFixtures.certificate)
        XCTAssertEqual(legacy.password, "senha-ficticia")
        XCTAssertEqual(box.checked, 0, "O caminho do openfortivpn não muda")
        first.disconnect(profile.id)

        // The editor's switch changes only the client; save and reopen keep everything.
        var switched = profile
        switched.fortinetClient = .openconnect
        XCTAssertNil(switched.fortinetOpenConnectLimitation, "Certificado do cliente funciona pelo OpenConnect")
        switched = try JSONDecoder().decode(Connection.self, from: JSONEncoder().encode(try switched.validated()))
        XCTAssertEqual(switched.clientCertificate, ClientCertificateFixtures.reference)
        XCTAssertEqual([switched.username, switched.realm, switched.trustedCertificate, String(switched.port)],
                       ["ana", "vendas", FortinetFixtures.certificateSHA256, "10443"])
        let second = manager(box)
        second.connect(switched, password: "senha-ficticia")
        await settle(second, switched.id)
        let request = try XCTUnwrap(box.fortinet.first)
        XCTAssertEqual(request.clientCertificate, ClientCertificateFixtures.certificate, "A mesma identidade, sem reimportar")
        XCTAssertEqual(box.exported.map(\.sha1), [ClientCertificateFixtures.reference.sha1, ClientCertificateFixtures.reference.sha1])
        XCTAssertEqual(box.checked, 1, "A chave exportada é conferida antes do pedido")
        XCTAssertEqual(request.username, "ana")
        XCTAssertEqual(request.password, "senha-ficticia", "Usuário e senha seguem junto com o certificado")
        XCTAssertEqual(request.realm, "vendas")
        XCTAssertEqual(request.port, 10443)
        XCTAssertEqual(request.trustedCertificate, FortinetFixtures.certificateSHA256)
        XCTAssertNotEqual(request.clientCertificate?.passphrase, request.password, "Senha da chave e senha da VPN são coisas distintas")
        let launch = try request.launchConfiguration(script: "/s") { _ in
            ClientCertificateFiles(certificatePath: "/c/t.crt", keyPath: "/c/t.key", passphrase: ClientCertificateFixtures.passphrase)
        }
        XCTAssertTrue(launch.content.contains("certificate=/c/t.crt\nsslkey=/c/t.key\nkey-password="))
        second.disconnect(switched.id)

        // Back to openfortivpn: same identity, no other change.
        var back = switched
        back.fortinetClient = .openfortivpn
        let third = manager(box)
        third.connect(try back.validated(), password: "senha-ficticia")
        await settle(third, back.id)
        XCTAssertEqual(box.openfortivpn.count, 2)
        XCTAssertEqual(box.openfortivpn.last?.clientCertificate, ClientCertificateFixtures.certificate)
    }

    func testPasswordOnlyOpenConnectNeverTouchesTheKeychain() async throws {
        let box = Box()
        let manager = manager(box)
        var connection = Connection(name: "Senha", server: "vpn.example.invalid", username: "ana")
        connection.fortinetClient = .openconnect
        manager.connect(connection, password: "senha-ficticia")
        await settle(manager, connection.id)
        XCTAssertNil(try XCTUnwrap(box.fortinet.first).clientCertificate)
        XCTAssertTrue(box.exported.isEmpty)
        XCTAssertEqual(box.checked, 0)
    }

    /// Missing identity, denied access, a key that cannot be exported or that does not open:
    /// each one ends the attempt with its message, before any login and without retrying.
    func testKeychainFailuresStopBeforeAnyLogin() async {
        let failures: [(String, ((ClientCertificateReference) throws -> ClientCertificate)?, ((ClientCertificate) throws -> Void)?)] = [
            ("não foi encontrado", { _ in throw AppFailure("O certificado do cliente \"Identidade fictícia\" não foi encontrado no Keychain. Edite a conexão e escolha-o de novo.") }, nil),
            ("acesso à chave negado", { _ in throw AppFailure("Não foi possível ler a chave do certificado: acesso à chave negado no Keychain.") }, nil),
            ("Não foi possível usar a chave", { _ in throw AppFailure("Não foi possível usar a chave do certificado \"Identidade fictícia\" (não exportável).") }, nil),
            ("exportada para esta conexão não abriu", nil, { _ in throw AppFailure("A cópia da chave do certificado do cliente exportada para esta conexão não abriu; nada foi enviado ao gateway. Conecte de novo; se repetir, importe o certificado outra vez.") }),
        ]
        for (expected, export, check) in failures {
            let box = Box()
            let manager = manager(box, export: export, check: check)
            var connection = Connection(name: "Cert", server: "vpn.example.invalid", username: "ana")
            connection.fortinetClient = .openconnect
            connection.clientCertificate = ClientCertificateFixtures.reference
            manager.connect(connection, password: "senha-ficticia")
            await settle(manager, connection.id)
            let session = manager.session(connection.id)
            XCTAssertTrue(box.fortinet.isEmpty && box.openfortivpn.isEmpty, "Nenhum login iniciado: \(expected)")
            XCTAssertEqual(session.state, .failed, expected)
            XCTAssertTrue(session.retryBlocked, expected)
            XCTAssertFalse(session.authenticationRejected, "Não é recusa da senha: \(expected)")
            XCTAssertTrue(session.logs.contains { $0.contains(expected) }, "\(expected): \(session.logs.suffix(3))")
        }
    }

    func testSAMLThroughOpenConnectStaysBlocked() async {
        var saml = Connection(name: "SAML", server: "vpn.example.invalid", authentication: .saml)
        saml.fortinetClient = .openconnect
        saml.clientCertificate = ClientCertificateFixtures.reference
        XCTAssertNotNil(saml.fortinetOpenConnectLimitation)
        let box = Box()
        let manager = manager(box)
        manager.connect(saml, password: nil)
        await settle(manager, saml.id)
        XCTAssertTrue(box.fortinet.isEmpty && box.openfortivpn.isEmpty && box.exported.isEmpty)
        XCTAssertEqual(manager.session(saml.id).state, .failed)
    }
}

// MARK: Log: local certificate failures against a gateway refusal

@MainActor
final class FortinetClientCertificateLogTests: XCTestCase {
    private func session(_ lines: [String]) -> Session {
        let session = Session(id: UUID())
        session.begin(client: "OpenConnect")
        lines.forEach(session.acceptFortinetOpenConnect)
        return session
    }

    /// The key did not open with key-password (exact 9.21 output, local run): a local failure,
    /// not a refused password, even though openconnect ends with "User input required".
    func testKeyThatDoesNotOpenIsALocalFailure() {
        let s = session(["GET https://vpn.example.invalid/", "Connected to vpn.example.invalid:443",
                         "Failed to decrypt PKCS#8 certificate file", "Failed to decrypt PKCS#8 certificate file",
                         "Enter PEM pass phrase:", "***", "User input required in non-interactive mode",
                         "Loading certificate failed. Aborting.", "Failed to open HTTPS connection to vpn.example.invalid",
                         "Failed to complete authentication"])
        XCTAssertTrue(s.clientCertificateFailed && s.retryBlocked)
        XCTAssertFalse(s.authenticationRejected, "A senha da VPN não foi recusada")
        XCTAssertEqual(s.logs.filter { $0.contains("não conseguiu usar o certificado do cliente") }.count, 1)
        XCTAssertFalse(s.logs.contains { $0.contains("recusou usuário ou senha") || $0.contains("segundo fator") })
    }

    func testMissingFileIsALocalFailure() {
        let s = session(["Failed to open key/certificate file /var/db/tunnelmac/client-cert/x.crt: No such file or directory",
                         "Loading certificate failed. Aborting.", "Failed to complete authentication"])
        XCTAssertTrue(s.clientCertificateFailed && s.retryBlocked)
        XCTAssertFalse(s.authenticationRejected)
        for line in ["Failed to load private key as PKCS#8: Base64 decoding error.", "No SSL certificate found to match private key",
                     "Error signing test data with private key: x", "Failed to determine type of private key /x.key"] {
            XCTAssertTrue(Session.fortinetClientCertificateLocalFailure(line), line)
        }
        XCTAssertFalse(Session.fortinetClientCertificateLocalFailure("Using client certificate 'x'"))
        XCTAssertFalse(Session.fortinetClientCertificateLocalFailure("Client certificate expires soon at: Thu, 07 Jan 2027 14:42:41 UTC"))
    }

    /// A TLS alert right after the certificate was offered (what a server that refuses it
    /// produced locally): only a hint, never a refused password, never a blocked retry.
    func testTLSAlertAfterTheCertificateIsOnlyAHint() {
        let lines = ["Using client certificate 'tunnelmac-tls-fixture-client'", "SSL negotiation with vpn.example.invalid",
                     "Server certificate verify failed: signer not found",
                     "Connected to HTTPS on vpn.example.invalid with ciphersuite (TLS1.3)-(ECDHE-X25519)-(ECDSA-SECP256R1-SHA256)-(AES-256-GCM)",
                     "Failed to read from TLS/DTLS socket: A TLS fatal alert has been received.",
                     "Error reading HTTP response: Input/output error", "Failed to complete authentication"]
        let s = session(lines)
        XCTAssertFalse(s.authenticationRejected || s.clientCertificateFailed || s.certificateValidationFailed)
        XCTAssertEqual(s.logs.filter { $0.contains("logo depois de receber o certificado do cliente") }.count, 1)
        XCTAssertFalse(s.logs.contains { $0.contains("senha errada") && !$0.contains("não indica senha errada") })
        // Same alert without a client certificate: no certificate hint.
        let plain = session(Array(lines.dropFirst()))
        XCTAssertFalse(plain.logs.contains { $0.contains("certificado do cliente") })
    }

    func testAcceptedCertificateConnectsNormally() {
        let s = session(["Client certificate expires soon at: Thu, 07 Jan 2027 14:42:41 UTC",
                         "Using client certificate 'tunnelmac-tls-fixture-client'", "SSL negotiation with vpn.example.invalid",
                         "Server certificate verify failed: signer not found",
                         "Connected to HTTPS on vpn.example.invalid with ciphersuite (TLS1.3)-(ECDHE-X25519)-(ECDSA-SECP256R1-SHA256)-(AES-256-GCM)",
                         GlobalProtectRules.networkReady + "utun7."])
        XCTAssertEqual(s.state, .connected)
        XCTAssertFalse(s.retryBlocked || s.clientCertificateFailed || s.authenticationRejected)
    }
}

// MARK: Optional: the installed openconnect against a local TLS server that requires a certificate

/// Runs only with TUNNELMAC_OPENCONNECT_TLS_DIR pointing at a directory prepared by the review
/// script (fictitious CA, server and client, the client key exported by macOS as encrypted
/// PKCS#8 like ClientIdentities.export, and tlsserver.py). The configuration comes from
/// launchConfiguration, the same function the helper uses; the server reports the SHA-256 of
/// the certificate it received.
final class FortinetRealOpenConnectCertificateTests: XCTestCase {
    func testInstalledOpenConnectPresentsTheExportedIdentity() throws {
        guard let directory = ProcessInfo.processInfo.environment["TUNNELMAC_OPENCONNECT_TLS_DIR"] else {
            throw XCTSkip("Defina TUNNELMAC_OPENCONNECT_TLS_DIR para o ensaio com o OpenConnect instalado.")
        }
        let openconnect = ProcessInfo.processInfo.environment["TUNNELMAC_OPENCONNECT"] ?? "/opt/homebrew/bin/openconnect"
        func read(_ name: String) throws -> String { try String(contentsOfFile: directory + "/" + name, encoding: .utf8) }
        let serverDER = try PEM.blocks(try read("server.crt"), label: "CERTIFICATE")[0]
        let chain = try read("chain.pem")
        let leaf = try PEM.blocks(chain, label: "CERTIFICATE")[0]
        let exported = ClientCertificate(certificate: chain, key: try read("exported.key"),
                                         passphrase: try read("exported.pass").trimmingCharacters(in: .whitespacesAndNewlines))
        let request = FortinetOpenConnectRequest(connectionID: UUID(), host: "127.0.0.1", port: 18445, realm: nil, username: "fixture-user",
                                                 password: "fixture-login-password", trustedCertificate: FortinetCertificatePin.certificateSHA256(serverDER),
                                                 gatewayCertificate: serverDER, clientCertificate: exported)
        let session = directory + "/session-\(UUID().uuidString)"
        XCTAssertEqual(mkdir(session, 0o700), 0)
        defer { try? FileManager.default.removeItem(atPath: session) }
        // Same files the helper writes (validated, canonical PEM), in a private directory.
        let launch = try request.launchConfiguration(script: "/usr/bin/true") { certificate in
            let files = ClientCertificateFiles(certificatePath: session + "/t.crt", keyPath: session + "/t.key", passphrase: certificate.passphrase)
            FileManager.default.createFile(atPath: files.certificatePath, contents: Data(certificate.certificate.utf8), attributes: [.posixPermissions: 0o600])
            FileManager.default.createFile(atPath: files.keyPath, contents: Data(certificate.key.utf8), attributes: [.posixPermissions: 0o600])
            return files
        }
        let config = session + "/config"
        FileManager.default.createFile(atPath: config, contents: Data(launch.content.utf8), attributes: [.posixPermissions: 0o600])

        let server = Process()
        server.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        server.arguments = ["python3", "-I", directory + "/tlsserver.py", "18445", directory + "/server.crt", directory + "/server.key", directory + "/clientca.crt"]
        let serverOutput = Pipe()
        server.standardOutput = serverOutput
        server.standardError = serverOutput
        try server.run()
        defer { if server.isRunning { server.terminate() } }
        usleep(800_000)

        let client = Process()
        client.executableURL = URL(fileURLWithPath: openconnect)
        client.arguments = ["--config=" + config, "--passwd-on-stdin", launch.server]
        client.environment = ["LC_ALL": "C", "PATH": "/usr/bin:/bin"]
        let input = Pipe(), clientOutput = Pipe()
        client.standardInput = input
        client.standardOutput = clientOutput
        client.standardError = clientOutput
        try client.run()
        input.fileHandleForWriting.write(Data((launch.password + "\n").utf8))
        try input.fileHandleForWriting.close()
        let deadline = Date().addingTimeInterval(20)
        while client.isRunning && Date() < deadline { usleep(100_000) }
        if client.isRunning { client.terminate() }
        server.terminate()
        server.waitUntilExit()
        let clientText = String(decoding: clientOutput.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        let serverText = String(decoding: serverOutput.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        print("--- openconnect\n\(clientText)--- servidor\n\(serverText)")
        let expected = SHA256.hash(data: leaf).map { String(format: "%02x", $0) }.joined()
        XCTAssertTrue(serverText.contains("CLIENT-CERT CN=tunnelmac-tls-fixture-client SHA256=\(expected)"), "O servidor não confirmou a identidade")
        XCTAssertTrue(serverText.contains("REQUEST POST /remote/logincheck"), "O login não chegou ao servidor")
        XCTAssertTrue(clientText.contains("Using client certificate 'tunnelmac-tls-fixture-client'"))
        XCTAssertFalse(clientText.contains("Failed to decrypt") || clientText.contains("Enter PEM pass phrase"), "A chave abriu com key-password")
        XCTAssertFalse(clientText.contains(exported.passphrase) || clientText.contains(launch.password))
    }
}
