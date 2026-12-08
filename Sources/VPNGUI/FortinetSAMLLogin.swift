import Foundation
import AppKit
import Darwin
import Security
import VPNHelperShared

// Fortinet SAML for the OpenConnect client. openconnect 9.21 has no Fortinet SAML login: it only
// takes an SVPNCOOKIE (--cookie-on-stdin). The app performs the same browser login openfortivpn
// does (read in openfortivpn master, http_server.c and http.c, December 2026):
// - the browser opens https://<gateway>:<port>/remote/saml/start?redirect=1, plus "&realm=<realm>"
//   (URL-encoded) when the profile has a realm;
// - after the identity provider, the gateway sends the browser to the fixed local callback
//   http://127.0.0.1:8020/?id=<id>; openfortivpn listens on IPv4 loopback only, accepts a request
//   that starts with "GET /?id=", ends the id at the first of " &\r\n" and allows only ASCII
//   letters, digits and '-';
// - the id is exchanged with GET /remote/saml/auth_id?id=<id> (no body, no realm); a 200 answer
//   carries "Set-Cookie: SVPNCOOKIE=<value>", and an empty value means no session.
// The exchange accepts only the gateway key the app already approved for this attempt (the same
// key openconnect is pinned to) and presents the profile's client certificate when the gateway
// asks for one. The session stays in memory and goes to the helper like a password.

/// Pure rules of the Fortinet SAML login (no network, no browser).
enum FortinetSAML {
    static let callbackPort = UInt16(HelperConstants.samlPort)
    /// openfortivpn reads the callback request into 1024 bytes, so a real id is shorter.
    static let maximumID = 1024
    /// Largest request head the listener reads from the browser.
    static let maximumRequest = 8192
    static let userAgent = "Mozilla/5.0 SV1"

    /// Where the browser starts the login.
    static func startURL(host: String, port: Int, realm: String) -> URL? {
        var components = URLComponents()
        components.scheme = "https"
        components.host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        components.port = port
        components.path = "/remote/saml/start"
        var query = "redirect=1"
        if !realm.isEmpty {
            guard let encoded = realm.addingPercentEncoding(withAllowedCharacters: .alphanumerics) else { return nil }
            query += "&realm=" + encoded
        }
        components.percentEncodedQuery = query
        return components.url
    }

    /// The id exchange request (GET, no body).
    static func exchangeURL(host: String, port: Int, id: String) -> URL? {
        guard isValidID(id) else { return nil }
        var components = URLComponents()
        components.scheme = "https"
        components.host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        components.port = port
        components.path = "/remote/saml/auth_id"
        components.percentEncodedQuery = "id=" + id
        return components.url
    }

    static func isValidID(_ id: String) -> Bool {
        !id.isEmpty && id.utf8.count <= maximumID && id.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x41 && $0 <= 0x5a) || ($0 >= 0x61 && $0 <= 0x7a) || $0 == 0x2d }
    }

    enum Callback: Equatable {
        /// The gateway's return with a well-formed id.
        case id(String)
        /// "GET /?id=" with an empty, oversized or malformed id: the login cannot finish.
        case invalid
        /// Anything else (favicon, another path, another method): answered 404 and ignored.
        case unrelated
    }

    /// The browser's request head, parsed like openfortivpn's process_request.
    static func callback(_ head: String) -> Callback {
        let prefix = "GET /?id="
        guard head.hasPrefix(prefix) else { return .unrelated }
        let rest = head.dropFirst(prefix.count)
        guard let end = rest.firstIndex(where: { " &\r\n".contains($0) }) else { return .invalid }
        let id = String(rest[..<end])
        return isValidID(id) ? .id(id) : .invalid
    }

    /// The session from the exchange's Set-Cookie headers: the last non-empty SVPNCOOKIE (a
    /// gateway may clear an old one first), as "SVPNCOOKIE=<value>"; nil when there is none or it
    /// is not transport-safe.
    static func session(fromHeaders headers: [String: String], url: URL) -> String? {
        let cookies = HTTPCookie.cookies(withResponseHeaderFields: headers, for: url)
        guard let value = cookies.last(where: { $0.name == "SVPNCOOKIE" && !$0.value.isEmpty })?.value else { return nil }
        let session = SAMLCookieRules.prefix + value
        return SAMLCookieRules.isValid(session) ? session : nil
    }

    /// The fixed page the browser shows after the callback (never data from the request).
    static func page(status: String, message: String) -> Data {
        let body = "<!doctype html><html><head><meta charset=\"utf-8\"><title>TunnelMac</title></head>"
            + "<body style=\"font-family:-apple-system,sans-serif;margin:3em\"><p>\(message)</p></body></html>"
        let bytes = Data(body.utf8)
        var response = "HTTP/1.1 \(status)\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: \(bytes.count)\r\n"
        response += "Cache-Control: no-store\r\nConnection: close\r\n\r\n"
        return Data(response.utf8) + bytes
    }
}

/// The local callback of the browser login: IPv4 loopback only, one id, then closed.
/// A private thread polls the listening socket, the clients and a wake pipe, so `stop()` returns
/// only once every socket is closed and the port can be bound again, even while a client sits on
/// a partial request. Each client has a fixed total deadline, not a per-read one. `onCallback`
/// runs on that thread, after the listening socket was closed.
final class FortinetSAMLCallbackListener: @unchecked Sendable {
    /// Total time a client has to send its request head.
    static let clientDeadline: TimeInterval = 3
    static let maximumClients = 8
    private let onCallback: (FortinetSAML.Callback) -> Void
    private var listening: Int32 = -1
    private var wake: [Int32] = [-1, -1]
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var running = false
    private var stopped = false

    init(onCallback: @escaping (FortinetSAML.Callback) -> Void) { self.onCallback = onCallback }

    /// bind() refused the port (EADDRINUSE).
    struct PortInUse: Error {}

    /// Whether some program accepts connections on 127.0.0.1:`port` right now (answer within
    /// 300 ms). A port that only has closed connections, or a socket bound without listening,
    /// refuses or never answers: nobody listens there.
    static func someoneListens(on port: UInt16) -> Bool {
        let socket = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard socket >= 0 else { return false }
        defer { close(socket) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        _ = fcntl(socket, F_SETFL, fcntl(socket, F_GETFL) | O_NONBLOCK)
        let started = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(socket, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        if started == 0 { return true }
        guard errno == EINPROGRESS else { return false }
        var descriptor = pollfd(fd: socket, events: Int16(POLLOUT), revents: 0)
        guard poll(&descriptor, 1, 300) > 0 else { return false }
        var failure: Int32 = 0
        var length = socklen_t(MemoryLayout<Int32>.size)
        return getsockopt(socket, SOL_SOCKET, SO_ERROR, &failure, &length) == 0 && failure == 0
    }

    /// Binds 127.0.0.1:`port` and starts serving. Throws PortInUse when bind() finds the port
    /// taken (a listener, or connections of another user still in TIME_WAIT).
    func start(port: UInt16) throws {
        let socket = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard socket >= 0 else { throw AppFailure(String(localized: "Não foi possível abrir a porta local do retorno SAML.")) }
        var yes: Int32 = 1
        setsockopt(socket, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(socket, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        address.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(socket, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        let failure = errno
        guard bound == 0 else {
            close(socket)
            if failure == EADDRINUSE { throw PortInUse() }
            throw AppFailure(String(localized: "Não foi possível abrir a porta local do retorno SAML."))
        }
        guard listen(socket, 8) == 0 else {
            close(socket)
            throw AppFailure(String(localized: "Não foi possível abrir a porta local do retorno SAML."))
        }
        guard pipe(&wake) == 0 else {
            close(socket)
            throw AppFailure(String(localized: "Não foi possível abrir a porta local do retorno SAML."))
        }
        for descriptor in [socket, wake[0], wake[1]] { _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK) }
        listening = socket
        lock.withLock { running = true }
        let thread = Thread { [self] in serve() }
        thread.name = "TunnelMac.FortinetSAML.callback"
        thread.start()
    }

    /// Stops serving and returns once the listening socket and every client are closed.
    func stop() {
        let wait: Bool = lock.withLock {
            guard !stopped else { return false }
            stopped = true
            return running
        }
        if wait {
            var byte: UInt8 = 1
            _ = write(wake[1], &byte, 1)
            done.wait()
        }
        for index in wake.indices where wake[index] >= 0 { close(wake[index]); wake[index] = -1 }
    }

    private struct Client {
        let descriptor: Int32
        let deadline: Date
        var head = Data()
    }

    private func serve() {
        var clients: [Client] = []
        defer {
            clients.forEach { close($0.descriptor) }
            if listening >= 0 { close(listening); listening = -1 }
            lock.withLock { running = false }
            done.signal()
        }
        while true {
            var descriptors = [pollfd(fd: wake[0], events: Int16(POLLIN), revents: 0)]
            if clients.count < Self.maximumClients { descriptors.append(pollfd(fd: listening, events: Int16(POLLIN), revents: 0)) }
            descriptors += clients.map { pollfd(fd: $0.descriptor, events: Int16(POLLIN), revents: 0) }
            let now = Date()
            let timeout = clients.map { max(0, Int32($0.deadline.timeIntervalSince(now) * 1000) + 1) }.min() ?? -1
            let ready = poll(&descriptors, nfds_t(descriptors.count), timeout)
            if ready < 0 && errno != EINTR { return }
            if descriptors[0].revents != 0 || lock.withLock({ stopped }) { return }
            // Clients past their total deadline are dropped without an answer.
            let late = Date()
            clients.removeAll { client in
                guard client.deadline <= late else { return false }
                close(client.descriptor)
                return true
            }
            for entry in descriptors.dropFirst() where entry.revents != 0 {
                if entry.fd == listening {
                    let client = accept(listening, nil, nil)
                    guard client >= 0 else { continue }
                    var yes: Int32 = 1
                    setsockopt(client, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
                    _ = fcntl(client, F_SETFL, fcntl(client, F_GETFL) | O_NONBLOCK)
                    clients.append(Client(descriptor: client, deadline: Date().addingTimeInterval(Self.clientDeadline)))
                    continue
                }
                guard let index = clients.firstIndex(where: { $0.descriptor == entry.fd }) else { continue }
                var buffer = [UInt8](repeating: 0, count: 2048)
                let count = read(entry.fd, &buffer, buffer.count)
                if count > 0 { clients[index].head.append(contentsOf: buffer.prefix(count)) }
                let head = clients[index].head
                let complete = head.range(of: Data("\r\n\r\n".utf8)) != nil || head.count >= FortinetSAML.maximumRequest
                guard complete || count == 0 || (count < 0 && errno != EAGAIN && errno != EINTR) else { continue }
                clients.remove(at: index)
                let callback = FortinetSAML.callback(String(decoding: head.prefix(FortinetSAML.maximumRequest), as: UTF8.self))
                reply(callback, to: entry.fd)
                close(entry.fd)
                guard callback != .unrelated else { continue }
                // One return per login: the port closes before anyone hears about it.
                clients.forEach { close($0.descriptor) }
                clients.removeAll()
                close(listening); listening = -1
                onCallback(callback)
                return
            }
        }
    }

    /// The fixed page; a small answer that fits the socket buffer, written without waiting.
    private func reply(_ callback: FortinetSAML.Callback, to client: Int32) {
        let reply: Data
        switch callback {
        case .id:
            reply = FortinetSAML.page(status: "200 OK", message: String(localized: "Login SAML recebido pelo TunnelMac. Pode fechar esta aba."))
        case .invalid:
            reply = FortinetSAML.page(status: "400 Bad Request", message: String(localized: "O retorno do login SAML veio em formato inesperado. Volte ao TunnelMac."))
        case .unrelated:
            reply = FortinetSAML.page(status: "404 Not Found", message: "TunnelMac")
        }
        reply.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let count = write(client, raw.baseAddress! + sent, raw.count - sent)
                if count <= 0 { break }
                sent += count
            }
        }
    }
}

/// The browser login of one Fortinet connection through OpenConnect, then the id exchange.
/// One login at a time (the callback port is fixed); VPNManager's SAML queue serializes them.
/// Every attempt has its own identity: a callback, timeout or cancellation of another attempt
/// never finishes this one, and nothing is remembered per profile once an attempt ends.
@MainActor
final class FortinetSAMLLogin {
    static let shared = FortinetSAMLLogin()
    static let timeout: TimeInterval = 300

    /// Replaced by local checks.
    var openBrowser: (URL) -> Bool = { NSWorkspace.shared.open($0) }
    var port = FortinetSAML.callbackPort
    var closeReturnTabs: () -> Void = {
        GlobalProtectLogin.closeReturnTabs(prefix: "http://127.0.0.1:\(HelperConstants.samlPort)/")
    }
    /// How long a port held only by closed connections (TIME_WAIT) is waited for. openfortivpn
    /// runs as root and closes the browser's connection on 8020 itself: macOS keeps that
    /// connection in TIME_WAIT for 2 × MSL (30 s by default), and while it lasts bind() refuses
    /// the port to another user, SO_REUSEADDR or not. A real listener fails at once.
    var portWait: TimeInterval = 40
    var exchange: (_ host: String, _ port: Int, _ id: String, _ approved: Data, _ identity: SecIdentity?) async throws -> String = {
        try await FortinetSAMLLogin.exchange(host: $0, port: $1, id: $2, approvedCertificate: $3, identity: $4)
    }

    private struct Attempt {
        let id: UUID
        var listener: FortinetSAMLCallbackListener?
        var timeout: DispatchWorkItem?
        var continuation: CheckedContinuation<String, Error>?
        var exchange: Task<String, Error>?
        /// The login waiting for the exchange; resumed by its result or by cancel, whichever is first.
        var exchangeContinuation: CheckedContinuation<String, Error>?
    }
    private var current: Attempt?

    /// Whether `attempt` is waiting for the browser (its callback port is open).
    func isWaiting(_ attempt: UUID) -> Bool { current?.id == attempt && current?.continuation != nil }
    /// Whether `attempt` is waiting for the id exchange.
    func isExchanging(_ attempt: UUID) -> Bool { current?.id == attempt && current?.exchangeContinuation != nil }
    /// Whether any attempt is running (browser or exchange).
    var isBusy: Bool { current != nil }

    /// Cancels `attempt` wherever it is and frees this instance before returning: its callback
    /// port is closed, its exchange task is cancelled without waiting for it to end, and its
    /// login resumes with CancellationError. A new login (same profile or not) can start right
    /// away. A request already sent to the gateway cannot be taken back; its late answer finds
    /// another (or no) attempt and is discarded. Another attempt is never touched.
    func cancel(_ attempt: UUID) {
        guard var ended = current, ended.id == attempt else { return }
        current = nil
        ended.timeout?.cancel()
        ended.listener?.stop()
        ended.exchange?.cancel()
        ended.continuation?.resume(throwing: CancellationError())
        ended.exchangeContinuation?.resume(throwing: CancellationError())
        ended.continuation = nil; ended.exchangeContinuation = nil
    }

    /// The whole login: browser, callback, then the id exchanged for the session.
    func login(_ connection: Connection, attempt: UUID, approvedCertificate: Data, identity: SecIdentity?,
               log: @escaping (String) -> Void) async throws -> String {
        guard current == nil else { throw AppFailure(String(localized: "Outro login SAML está aguardando o navegador.")) }
        current = Attempt(id: attempt)
        defer { if current?.id == attempt { current = nil } }
        let id = try await waitForCallback(connection, attempt: attempt, log: log)
        guard current?.id == attempt else { throw CancellationError() }
        log(String(localized: "Retorno do login recebido; concluindo a sessão com o gateway."))
        let exchange = self.exchange
        let host = connection.server, port = connection.port
        return try await withCheckedThrowingContinuation { continuation in
            current?.exchangeContinuation = continuation
            let task = Task.detached { try await exchange(host, port, id, approvedCertificate, identity) }
            current?.exchange = task
            Task { [weak self] in
                let result = await task.result
                self?.finishExchange(attempt, result)
            }
        }
    }

    /// The exchange of `attempt` ended; ignored when that attempt was cancelled meanwhile.
    private func finishExchange(_ attempt: UUID, _ result: Result<String, Error>) {
        guard current?.id == attempt, let continuation = current?.exchangeContinuation else { return }
        current?.exchangeContinuation = nil
        current?.exchange = nil
        continuation.resume(with: result)
    }

    /// Opens the browser and waits for the gateway's id on the local callback port.
    func waitForCallback(_ connection: Connection, attempt: UUID, log: @escaping (String) -> Void) async throws -> String {
        guard current?.id == attempt, current?.continuation == nil else { throw CancellationError() }
        guard let url = FortinetSAML.startURL(host: connection.server, port: connection.port, realm: connection.realm) else {
            throw AppFailure(String(localized: "Servidor inválido."))
        }
        let listener = try await openPort(attempt: attempt, log: log)
        return try await withCheckedThrowingContinuation { continuation in
            guard current?.id == attempt else { listener.stop(); continuation.resume(throwing: CancellationError()); return }
            let timeout = DispatchWorkItem { [weak self] in
                self?.deliver(attempt, .failure(AppFailure(String(localized: "O login no navegador não retornou em 5 minutos."))))
            }
            current?.listener = listener
            current?.timeout = timeout
            current?.continuation = continuation
            DispatchQueue.main.asyncAfter(deadline: .now() + Self.timeout, execute: timeout)
            if openBrowser(url) {
                log(String(localized: "Navegador aberto. Conclua o login; aguardando o retorno local na porta \(String(port))."))
            } else {
                deliver(attempt, .failure(AppFailure(String(localized: "Não foi possível abrir o navegador padrão."))))
            }
        }
    }

    /// Opens the callback port for `attempt`. While the port is held only by closed connections
    /// (nobody listens), waits up to `portWait` for it, saying so once; a program listening on
    /// it, or the wait running out, ends the attempt. Cancel stops the wait.
    private func openPort(attempt: UUID, log: @escaping (String) -> Void) async throws -> FortinetSAMLCallbackListener {
        let deadline = Date().addingTimeInterval(portWait)
        var said = false
        while true {
            let listener = FortinetSAMLCallbackListener { [weak self] callback in
                Task { @MainActor in
                    switch callback {
                    case .id(let id): self?.deliver(attempt, .success(id))
                    default:
                        self?.deliver(attempt, .failure(AppFailure(String(localized: "O gateway devolveu ao navegador um retorno SAML em formato inesperado. Conecte de novo; se repetir, use o openfortivpn nesta conexão."))))
                    }
                }
            }
            do {
                try listener.start(port: port)
                return listener
            } catch is FortinetSAMLCallbackListener.PortInUse {
                let busy = AppFailure(String(localized: "A porta local \(String(port)) do retorno SAML está em uso por outro programa (outro login SAML ou VPN). Feche-o e conecte de novo."))
                if FortinetSAMLCallbackListener.someoneListens(on: port) || Date() >= deadline { throw busy }
                if !said {
                    said = true
                    log(String(localized: "A porta local \(String(port)) ainda está sendo liberada pela conexão anterior; aguardando até \(String(Int(portWait))) segundos."))
                }
                try? await Task.sleep(nanoseconds: 250_000_000)
                guard current?.id == attempt else { throw CancellationError() }
            }
        }
    }

    /// Ends the browser wait of `attempt` only: a late callback or timeout of an attempt that
    /// already ended finds another (or no) attempt and does nothing. The port is closed before
    /// the waiting code resumes.
    func deliver(_ attempt: UUID, _ result: Result<String, Error>) {
        guard current?.id == attempt, let continuation = current?.continuation else { return }
        current?.continuation = nil
        current?.timeout?.cancel(); current?.timeout = nil
        current?.listener?.stop(); current?.listener = nil
        if case .success = result { closeReturnTabs() }
        continuation.resume(with: result)
    }

    /// GET /remote/saml/auth_id?id=<id>. Only the approved key is accepted (no system trust, as
    /// openconnect's pin); no redirect is followed and nothing is stored.
    nonisolated static func exchange(host: String, port: Int, id: String, approvedCertificate: Data,
                                     identity: SecIdentity?) async throws -> String {
        guard let url = FortinetSAML.exchangeURL(host: host, port: port, id: id) else {
            throw AppFailure(String(localized: "O gateway devolveu ao navegador um retorno SAML em formato inesperado. Conecte de novo; se repetir, use o openfortivpn nesta conexão."))
        }
        let approved: Data
        do { approved = try FortinetCertificatePin.subjectPublicKeyInfo(approvedCertificate) }
        catch { throw AppFailure(String(localized: "Certificado do gateway em formato inesperado.")) }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        request.httpMethod = "GET"
        request.setValue(FortinetSAML.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("*/*", forHTTPHeaderField: "Accept")
        request.httpShouldHandleCookies = false
        let configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        let delegate = ApprovedGateway(key: approved, identity: identity)
        let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let response: URLResponse
        do { (_, response) = try await session.data(for: request) }
        catch {
            if delegate.refusedKey {
                throw AppFailure(String(localized: "O gateway apresentou outro certificado ao concluir o login SAML; nada foi enviado ao OpenConnect. Confira com o administrador da VPN."))
            }
            if (error as? URLError)?.code == .cancelled, Task.isCancelled { throw CancellationError() }
            throw failure(String((error as? URLError)?.code.rawValue ?? 0))
        }
        guard let http = response as? HTTPURLResponse else { throw failure("0") }
        guard http.statusCode == 200 else {
            throw AppFailure(String(localized: "O gateway não aceitou o retorno do login SAML (HTTP \(String(http.statusCode))). Conecte de novo para abrir outro login."))
        }
        var headers: [String: String] = [:]
        for (key, value) in http.allHeaderFields { if let key = key as? String, let value = value as? String { headers[key] = value } }
        guard let value = FortinetSAML.session(fromHeaders: headers, url: url) else {
            throw AppFailure(String(localized: "O gateway não devolveu a sessão depois do login SAML. Conecte de novo; se repetir, use o openfortivpn nesta conexão."))
        }
        return value
    }

    /// Network or TLS failure of the exchange; `code` is the URLError code as text (no grouping).
    nonisolated private static func failure(_ code: String) -> AppFailure {
        AppFailure(String(localized: "Não foi possível concluir o login SAML com o gateway (\(code))."))
    }

    /// Accepts the gateway only with the approved key; answers a client certificate request with
    /// the profile's identity; follows no redirect.
    final class ApprovedGateway: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
        let key: Data
        let identity: SecIdentity?
        private let lock = NSLock()
        private var refused = false
        var refusedKey: Bool { lock.withLock { refused } }
        init(key: Data, identity: SecIdentity?) { self.key = key; self.identity = identity }

        func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
            let space = challenge.protectionSpace
            switch space.authenticationMethod {
            case NSURLAuthenticationMethodServerTrust:
                guard let trust = space.serverTrust,
                      let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first,
                      let presented = try? FortinetCertificatePin.subjectPublicKeyInfo(SecCertificateCopyData(leaf) as Data),
                      presented == key else {
                    lock.withLock { refused = true }
                    completionHandler(.cancelAuthenticationChallenge, nil)
                    return
                }
                completionHandler(.useCredential, URLCredential(trust: trust))
            case NSURLAuthenticationMethodClientCertificate:
                if let identity {
                    completionHandler(.useCredential, URLCredential(identity: identity, certificates: nil, persistence: .forSession))
                } else { completionHandler(.performDefaultHandling, nil) }
            default:
                completionHandler(.cancelAuthenticationChallenge, nil)
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }
}
