import Foundation
import Darwin
import Security
import CryptoKit

// Fortinet SSL VPN through OpenConnect (--protocol=fortinet), next to openfortivpn: the profile
// chooses the client. openconnect stays responsible for the login, TLS, tunnel and logout; the
// helper's vpnc-script (the GlobalProtect one) configures addresses, routes and the tunnel's DNS,
// and the helper publishes the split DNS that openconnect only reports.
//
// Read in OpenConnect's fortinet.c, script.c and library.c (master, December 2026; 9.21 behaves
// the same for these paths):
// - the realm is a form field of POST /remote/logincheck, taken from "?realm=" of the login URL;
// - a second factor (tokeninfo) asks for a "Code:" field; with --non-inter and nothing more on
//   stdin openconnect prints "User input required in non-interactive mode";
// - a wrong password is "Invalid credentials; try again." (HTTP 405), then the same prompt;
// - each <split-dns domains=… dnsserver1=… dnsserver2=…/> prints, during the configuration fetch
//   and before the tunnel exists, "WARNING: Got split-DNS domains <list> (not yet implemented)"
//   and one "WARNING: Got split-DNS server <ip> (not yet implemented)" per dnsserverN, in order;
//   the values never reach the vpnc-script (CISCO_SPLIT_DNS stays unset);
// - <dns ip=…> becomes INTERNAL_IP4_DNS ("Got IPv4 DNS server <ip>"), <dns domain=…> the search
//   domain (CISCO_DEF_DOMAIN);
// - --servercert sha256:/pin-sha256: hash the public key (SPKI), never the whole certificate.
//
// Client certificate (gnutls.c and main.c in 9.21, checked with the installed 9.21 against a
// local TLS server that requires one): "certificate=" takes the PEM chain (leaf first),
// "sslkey=" the "-----BEGIN ENCRYPTED PRIVATE KEY-----" file and "key-password=" its
// passphrase, all three read from the configuration on fd 3. When the key does not open with
// that passphrase, openconnect prints "Failed to decrypt PKCS#8 certificate file" and asks
// "Enter PEM pass phrase:", a password form that --passwd-on-stdin answers with the login
// password (main.c fills the first password field with it). The app therefore checks that the
// exported key opens with its passphrase before sending the request, so that prompt never
// comes up. The chain only identifies the client: it is never a trust anchor for the server.
//
// SAML (fortinet.c and main.c in 9.21): openconnect has no Fortinet SAML login of its own. With
// --cookie-on-stdin it reads one line, "SVPNCOOKIE=<value>", skips the login entirely
// (openconnect_obtain_cookie runs only without a cookie) and fortinet_configure splits it into
// the SVPNCOOKIE cookie for /remote/fortisslvpn_xml and the tunnel. A refused session ends with
// "Cookie was rejected by server; exiting." (exit 2). The app performs the browser login, as
// openfortivpn does (local callback on 127.0.0.1:8020, then GET /remote/saml/auth_id?id=…),
// and the helper hands the resulting session to openconnect on stdin; no user name is sent.

/// A Fortinet session through openconnect: username and password, or the session of a SAML
/// login the app completed in the browser; either one optionally with a client certificate from
/// the user's Keychain (the gateway may ask for it).
public struct FortinetOpenConnectRequest: Codable, Equatable, Sendable {
    public var connectionID: UUID
    public var host: String
    public var port: Int
    /// FortiGate realm; nil or empty when the gateway has none.
    public var realm: String?
    public var username: String
    public var password: String
    /// SHA-256 of the whole gateway certificate the profile trusts (openfortivpn's trusted-cert);
    /// empty = the certificate macOS trusted for this host when the app checked it.
    public var trustedCertificate: String
    /// The certificate the gateway presented to the app (DER), checked before any credential:
    /// it hashes to `trustedCertificate`, or macOS trusted it. Always required; the helper
    /// pins its key, so the login only proceeds with the key that was approved.
    public var gatewayCertificate: Data?
    /// "DNS da internet" chosen in the app; nil = leave the system DNS alone.
    public var internetDNS: [String]?
    /// Client certificate exported from the Keychain for this attempt (chain, encrypted key and
    /// the random passphrase of that export), same contract as openfortivpn's. Its passphrase is
    /// not the login password: that one travels in `password` and reaches openconnect on stdin.
    /// Added in protocol 12; an older helper would ignore it, so the protocol check stops that pair.
    public var clientCertificate: ClientCertificate?
    /// SAML: "SVPNCOOKIE=<value>" from the browser login the app completed (memory only, never
    /// saved), handed to openconnect on stdin with --cookie-on-stdin. A SAML request carries an
    /// empty password and sends no user name. Added in protocol 13; an older helper would demand
    /// a password, and the protocol check stops that pair before the browser opens.
    public var cookie: String?
    /// "Usar o DNS da VPN": the tunnel's DNS servers answer every name while it is up (the
    /// previous DNS returns when it ends). nil or false = only the gateway's domains use them.
    /// Added in protocol 14.
    public var vpnDNS: Bool?
    public init(connectionID: UUID, host: String, port: Int, realm: String?, username: String, password: String,
                trustedCertificate: String, gatewayCertificate: Data?, internetDNS: [String]? = nil,
                clientCertificate: ClientCertificate? = nil, cookie: String? = nil, vpnDNS: Bool? = nil) {
        self.connectionID = connectionID; self.host = host; self.port = port; self.realm = realm
        self.username = username; self.password = password; self.trustedCertificate = trustedCertificate
        self.gatewayCertificate = gatewayCertificate; self.internetDNS = internetDNS
        self.clientCertificate = clientCertificate; self.cookie = cookie; self.vpnDNS = vpnDNS
    }

    /// Validation run by the helper. Returns openconnect's server argument, its user name (empty
    /// for SAML), the password it reads on stdin (empty for SAML), the SAML session (nil for a
    /// password login), the SPKI pin of the approved certificate and the client certificate in
    /// canonical PEM (nil when the profile has none).
    public func validated() throws -> (server: String, username: String, password: String, cookie: String?, pin: String,
                                       clientCertificate: ClientCertificate?) {
        let server = try OpenConnectConfigRenderer.fortinetServer(host: host, port: port, realm: realm ?? "")
        let user: String
        if let cookie {
            guard password.isEmpty else { throw RuleViolation(ServiceLanguage.text("Perfil SAML não envia senha.")) }
            guard SAMLCookieRules.isValid(cookie) else { throw RuleViolation(ServiceLanguage.text("Sessão SAML em formato inesperado.")) }
            user = ""
        } else {
            guard !username.isEmpty else { throw RuleViolation(ServiceLanguage.text("Perfil por senha exige usuário e senha.")) }
            try ConnectionRules.checkConfigValue(username, label: ServiceLanguage.text("Usuário"))
            guard GlobalProtectRules.isValidPassword(password) else {
                throw RuleViolation(ServiceLanguage.text("Perfil por senha exige usuário e senha."))
            }
            user = username
        }
        if let internetDNS { _ = try ConnectionRules.internetDNS(internetDNS) }
        let trusted = try ConnectionRules.normalizedCertificate(trustedCertificate)
        guard let gatewayCertificate else {
            throw RuleViolation(ServiceLanguage.text("O certificado do gateway não foi conferido antes da conexão."))
        }
        let pin = trusted.isEmpty ? try FortinetCertificatePin.pin(approvedCertificate: gatewayCertificate)
                                  : try FortinetCertificatePin.pin(certificate: gatewayCertificate, trustedSHA256: trusted)
        let certificate = try clientCertificate?.validated()
        return (server, user, cookie == nil ? password : "", cookie, pin, certificate)
    }
}

extension FortinetOpenConnectRequest {
    /// What the helper hands to openconnect, exactly: the server argument, the password or the
    /// SAML session for stdin (one of the two is empty/nil), the configuration written to fd 3
    /// (pinned to the approved key, no CA file, no user name for SAML) and the client certificate
    /// files, if any. `writeCertificate` stores the validated certificate in
    /// the session's protected files and returns their paths; it runs only after every other
    /// check passed and only when the request carries a certificate, so a request with one never
    /// produces a configuration without it.
    public func launchConfiguration(script: String,
                                    writeCertificate: (ClientCertificate) throws -> ClientCertificateFiles = { _ in
                                        throw RuleViolation(ServiceLanguage.text("Arquivos do certificado do cliente inválidos."))
                                    }) throws -> (server: String, password: String, cookie: String?, content: String,
                                                  certificate: ClientCertificateFiles?) {
        let login = try validated()
        let files = try login.clientCertificate.map(writeCertificate)
        let content = try OpenConnectConfigRenderer.renderFortinet(username: login.cookie == nil ? login.username : nil, pin: login.pin,
                                                                    script: script, clientCertificate: files)
        return (login.server, login.password, login.cookie, content, files)
    }
}

/// The profile's trusted SHA-256 is openfortivpn's: the digest of the whole certificate (DER).
/// openconnect pins the public key instead. The pin is derived only from a certificate whose
/// whole-certificate digest is the trusted one, so the connection stays bound to it.
public enum FortinetCertificatePin {
    public static let maximumCertificate = 64 * 1024

    /// Lowercase hex SHA-256 of the whole certificate.
    public static func certificateSHA256(_ der: Data) -> String {
        SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    }

    /// "pin-sha256" value (base64 SHA-256 of the SubjectPublicKeyInfo) of `der`, after checking
    /// that `der` is a certificate whose whole digest is `trustedSHA256`.
    public static func pin(certificate der: Data, trustedSHA256: String) throws -> String {
        let trusted = try ConnectionRules.normalizedCertificate(trustedSHA256)
        guard !trusted.isEmpty else { throw RuleViolation(ServiceLanguage.text("Certificado do gateway em formato inesperado.")) }
        try checkFormat(der)
        guard certificateSHA256(der) == trusted else {
            throw RuleViolation(ServiceLanguage.text("O certificado apresentado pelo gateway não é o confiado neste perfil; nada foi enviado ao gateway."))
        }
        return Data(SHA256.hash(data: try subjectPublicKeyInfo(der))).base64EncodedString()
    }

    /// "pin-sha256" value of the certificate macOS trusted for the gateway when the app checked
    /// it (profiles without a trusted SHA-256): openconnect then accepts that key only, whatever
    /// its own CA file holds, and a different key at login is refused.
    public static func pin(approvedCertificate der: Data) throws -> String {
        try checkFormat(der)
        return Data(SHA256.hash(data: try subjectPublicKeyInfo(der))).base64EncodedString()
    }

    private static func checkFormat(_ der: Data) throws {
        guard !der.isEmpty, der.count <= maximumCertificate, SecCertificateCreateWithData(nil, der as CFData) != nil else {
            throw RuleViolation(ServiceLanguage.text("Certificado do gateway em formato inesperado."))
        }
    }

    /// The SubjectPublicKeyInfo element of a DER X.509 certificate, exactly as encoded.
    /// TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer,
    /// validity, subject, subjectPublicKeyInfo, … }
    public static func subjectPublicKeyInfo(_ der: Data) throws -> Data {
        let bytes = [UInt8](der)
        let invalid = RuleViolation(ServiceLanguage.text("Certificado do gateway em formato inesperado."))
        func element(at offset: Int, limit: Int) throws -> (tag: UInt8, content: Int, end: Int) {
            guard offset + 2 <= limit else { throw invalid }
            let tag = bytes[offset]
            var length = Int(bytes[offset + 1]), header = 2
            if length & 0x80 != 0 {
                let count = length & 0x7f
                guard (1...4).contains(count), offset + 2 + count <= limit else { throw invalid }
                length = 0
                for index in 0..<count { length = length << 8 | Int(bytes[offset + 2 + index]) }
                header += count
            }
            guard length >= 0, offset + header + length <= limit else { throw invalid }
            return (tag, offset + header, offset + header + length)
        }
        let certificate = try element(at: 0, limit: bytes.count)
        guard certificate.tag == 0x30, certificate.end == bytes.count else { throw invalid }
        let tbs = try element(at: certificate.content, limit: certificate.end)
        guard tbs.tag == 0x30 else { throw invalid }
        var cursor = tbs.content
        var field = try element(at: cursor, limit: tbs.end)
        if field.tag == 0xa0 { cursor = field.end; field = try element(at: cursor, limit: tbs.end) }
        // serialNumber, signature, issuer, validity, subject.
        for expected: UInt8 in [0x02, 0x30, 0x30, 0x30, 0x30] {
            guard field.tag == expected else { throw invalid }
            cursor = field.end
            field = try element(at: cursor, limit: tbs.end)
        }
        guard field.tag == 0x30 else { throw invalid }
        return Data(bytes[cursor..<field.end])
    }
}

/// Split DNS that openconnect reports for a Fortinet gateway, grouped as the gateway sent it:
/// each "domains" line opens a group and the "server" lines after it belong to that group.
/// Values come from the gateway: only plain domain names and literal IPv4 addresses pass.
/// The output is read in the C locale (the helper sets LC_ALL=C), so the texts are fixed.
public struct FortinetSplitDNS: Equatable, Sendable {
    public struct Group: Equatable, Sendable {
        public var domains: [String]
        public var servers: [String]
        public init(domains: [String], servers: [String]) { self.domains = domains; self.servers = servers }
    }
    public static let maximumGroups = 16
    public static let maximumDomains = 16
    /// macOS resolvers use the first three; the fourth is kept as a spare like the vpnc-script.
    public static let maximumServers = 4

    private struct Pending: Equatable, Sendable {
        var domains: [String]
        var servers: [String] = []
        /// Server lines seen for this group, valid or not.
        var serverLines = 0
    }
    private var pending: [Pending] = []
    /// Group the next server lines belong to. nil after a rejected header (limit reached or an
    /// incomplete line): its servers are dropped until the next valid header, so they never
    /// extend the group accepted before it.
    private var current: Int?
    /// "Got IPv4 DNS server": the tunnel's own DNS (INTERNAL_IP4_DNS).
    public private(set) var tunnelServers: [String] = []
    /// Values that failed validation, server lines without a group, groups past the limits.
    public private(set) var ignored = 0

    public init() {}

    static let domainsPattern = #"^WARNING: Got split-DNS domains (.+) \(not yet implemented\)$"#
    static let serverPattern = #"^WARNING: Got split-DNS server (\S+) \(not yet implemented\)$"#
    static let domainsPrefix = "WARNING: Got split-DNS domains"
    static let serverPrefix = "WARNING: Got split-DNS server"
    static let tunnelServerPattern = #"^Got IPv4 DNS server (\S+)$"#

    /// Whether openconnect reported any split DNS at all.
    public var announced: Bool { !pending.isEmpty }

    public mutating func feed(_ line: String) {
        let line = line.trimmingCharacters(in: CharacterSet(charactersIn: "\r"))
        if let list = Self.capture(Self.domainsPattern, in: line) {
            guard pending.count < Self.maximumGroups * 2 else { current = nil; ignored += 1; return }
            var domains: [String] = []
            for raw in list.components(separatedBy: CharacterSet(charactersIn: ",; ")) where !raw.isEmpty {
                let domain = raw.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
                guard Self.validDomain(domain) else { ignored += 1; continue }
                if !domains.contains(domain) && domains.count < Self.maximumDomains { domains.append(domain) }
            }
            pending.append(Pending(domains: domains))
            current = pending.count - 1
        } else if line.hasPrefix(Self.domainsPrefix) {
            // A header in an unexpected shape still opens a new group: one that is rejected.
            current = nil
            ignored += 1
        } else if let value = Self.capture(Self.serverPattern, in: line) {
            // A server line belongs to the group of the last accepted domains line; after none,
            // or after a rejected one, it is unusable.
            guard let index = current else { ignored += 1; return }
            pending[index].serverLines += 1
            guard let server = Self.ipv4(value) else { ignored += 1; return }
            if !pending[index].servers.contains(server) && pending[index].servers.count < Self.maximumServers {
                pending[index].servers.append(server)
            }
        } else if line.hasPrefix(Self.serverPrefix) {
            // The gateway named a server for this group, unreadable: the group must not fall
            // back to the tunnel's DNS as if it had none.
            if let index = current { pending[index].serverLines += 1 }
            ignored += 1
        } else if let value = Self.capture(Self.tunnelServerPattern, in: line), let server = Self.ipv4(value) {
            if !tunnelServers.contains(server) && tunnelServers.count < Self.maximumServers { tunnelServers.append(server) }
        }
    }

    /// The resolvers to publish, one per group, in the gateway's order:
    /// - a group whose server lines were all invalid (an IPv6 copy of an IPv4 group) is dropped;
    /// - identical groups (the ipv4 and ipv6 sections repeat them) count once;
    /// - a domain already answered by an earlier group stays with that group;
    /// - a group without any server line uses the tunnel's DNS (FortiOS: "use the tunnel DNS"),
    ///   only for domains no group with its own servers announced.
    public var groups: [Group] {
        var result: [Group] = []
        var claimed = Set<String>()
        let explicitDomains = Set(pending.filter { !$0.servers.isEmpty }.flatMap(\.domains))
        for group in pending where !group.domains.isEmpty {
            let servers: [String]
            if !group.servers.isEmpty { servers = group.servers }
            else if group.serverLines == 0, !tunnelServers.isEmpty { servers = tunnelServers }
            else { continue }
            let domains = group.domains.filter { domain in
                !claimed.contains(domain) && (!group.servers.isEmpty || !explicitDomains.contains(domain))
            }
            guard !domains.isEmpty else { continue }
            if let index = result.firstIndex(where: { $0.servers == servers }) {
                result[index].domains += domains.filter { !result[index].domains.contains($0) }
            } else if result.count < Self.maximumGroups {
                result.append(Group(domains: domains, servers: servers))
            } else { continue }
            claimed.formUnion(domains)
        }
        return result
    }

    /// Groups that used the tunnel's DNS because the gateway named no server for them.
    public var usesTunnelServers: Bool {
        pending.contains { !$0.domains.isEmpty && $0.serverLines == 0 } && !tunnelServers.isEmpty
    }

    static func capture(_ pattern: String, in line: String) -> String? {
        guard line.utf8.count <= 4096,
              let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
              let range = Range(match.range(at: 1), in: line) else { return nil }
        return String(line[range])
    }

    /// Canonical dotted IPv4, never 0.0.0.0, multicast or broadcast.
    public static func ipv4(_ value: String) -> String? {
        var address = in_addr()
        guard inet_pton(AF_INET, value, &address) == 1 else { return nil }
        let host = UInt32(bigEndian: address.s_addr)
        guard host != 0, host >> 28 != 0xe, host != .max else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &address, &buffer, socklen_t(buffer.count))
        let canonical = String(cString: buffer)
        return canonical == value ? canonical : nil
    }

    public static func validDomain(_ value: String) -> Bool {
        guard !value.isEmpty, value.count <= 253 else { return false }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        return labels.allSatisfy { label in
            !label.isEmpty && label.count <= 63 && !label.hasPrefix("-") && !label.hasSuffix("-")
                && label.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
        }
    }
}

/// Per-group resolver keys of a session: "<token>_<n>" next to the vpnc-script's "<token>".
public enum SupplementalDNSKey {
    public static func group(_ token: String, _ index: Int) -> String { "\(token)_\(index)" }
    /// The session a resolver key belongs to (session tokens are UUIDs, without "_").
    public static func owner(_ key: String) -> String { key.split(separator: "_", maxSplits: 1).first.map(String.init) ?? key }
}

extension OpenConnectConfigRenderer {
    /// Positional server argument of a Fortinet session: host or host:port (443 omitted), and the
    /// login page with "?realm=" when the gateway uses a realm (openconnect reads it from there).
    /// An IPv6 literal is always bracketed ("[2001:db8::1]:10443"), as openconnect's URL parser expects.
    public static func fortinetServer(host: String, port: Int, realm: String) throws -> String {
        let server = try self.server(host: ConnectionRules.urlHost(try ConnectionRules.normalizedHost(host)), port: port)
        try ConnectionRules.checkRealm(realm)
        return realm.isEmpty ? server : "https://\(server)/remote/login?realm=\(realm)"
    }

    /// openconnect configuration of a Fortinet session (fd 3). The password, or the SAML session,
    /// goes on stdin only. `username` nil = SAML: openconnect skips the login and no "user=" is sent.
    /// `pin` is the SPKI pin of the certificate the app approved (by the profile's digest or by
    /// macOS), never the profile's digest itself, and it is the only source of trust: system
    /// trust is off and no CA file is given, so GnuTLS always rejects the chain and openconnect
    /// accepts the server only when its key matches the pin (its peer-certificate callback,
    /// main.c in 9.21). A CA file would add trust anchors and a second way to accept the server.
    ///
    /// `clientCertificate` points at the session's own files, written by the helper: the chain
    /// ("certificate=", the client's identity only), the encrypted key ("sslkey=") and the
    /// passphrase of that export ("key-password="). The login password never goes here.
    public static func renderFortinet(username: String?, pin: String, script: String,
                                      clientCertificate: ClientCertificateFiles? = nil) throws -> String {
        if let username {
            try ConnectionRules.checkConfigValue(username, label: ServiceLanguage.text("Usuário"))
            guard !username.isEmpty else { throw RuleViolation(ServiceLanguage.text("Informe o usuário.")) }
        }
        guard script.hasPrefix("/"), script.range(of: #"^[A-Za-z0-9/._-]+$"#, options: .regularExpression) != nil else {
            throw RuleViolation(ServiceLanguage.text("Script de rede inválido."))
        }
        guard let raw = Data(base64Encoded: pin), raw.count == 32, raw.base64EncodedString() == pin else {
            throw RuleViolation(ServiceLanguage.text("Certificado do gateway em formato inesperado."))
        }
        var content = "protocol=fortinet\nnon-inter\ndisable-ipv6\nno-system-trust\n"
        if let username { content += "user=\(username)\n" }
        content += "servercert=pin-sha256:\(pin)\n"
        if let files = clientCertificate {
            let path = #"^/[A-Za-z0-9/._-]+$"#
            guard files.certificatePath.range(of: path, options: .regularExpression) != nil,
                  files.keyPath.range(of: path, options: .regularExpression) != nil, files.certificatePath != files.keyPath,
                  files.passphrase.count == ClientCertificate.passphraseLength,
                  files.passphrase.allSatisfy({ $0.isASCII && $0.isHexDigit }) else {
                throw RuleViolation(ServiceLanguage.text("Arquivos do certificado do cliente inválidos."))
            }
            content += "certificate=\(files.certificatePath)\nsslkey=\(files.keyPath)\nkey-password=\(files.passphrase)\n"
        }
        content += "script=\(script)\n"
        return content
    }
}

extension RuntimeCapabilities {
    /// Protocols listed by `openconnect --version` ("Supported protocols: anyconnect (default) nc gp …").
    public static func openConnectProtocols(version: String) -> [String] {
        guard let line = version.split(separator: "\n").first(where: { $0.hasPrefix("Supported protocols:") }) else { return [] }
        return line.dropFirst("Supported protocols:".count).split(whereSeparator: { $0 == " " || $0 == "," }).map(String.init).filter { !$0.hasPrefix("(") }
    }
}
