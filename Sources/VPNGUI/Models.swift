import Foundation
 
/// The single "Servidor" field of a Fortinet connection, written like FortiClient's
/// remote gateway: host, host:port or host:port/realm (port 443 when omitted).
enum GatewayAddress {
    static let defaultPort = 443

    static func parse(_ input: String) throws -> (host: String, port: Int, realm: String) {
        var value = input.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.lowercased().hasPrefix("https://") { value = String(value.dropFirst("https://".count)) }
        var realm = ""
        if let slash = value.firstIndex(of: "/") {
            realm = String(value[value.index(after: slash)...])
            if realm.hasSuffix("/") { realm.removeLast() }
            value = String(value[..<slash])
        }
        var host = value, port = defaultPort
        if let split = HostPortInput.split(value) {
            host = split.host; port = split.port
        } else if value.filter({ $0 == ":" }).count == 1 {
            throw AppFailure(String(localized: "Porta inválida. Use vpn.exemplo.com ou vpn.exemplo.com:10443."))
        }
        do { host = try ConnectionRules.normalizedHost(host) } catch {
            throw AppFailure(String(localized: "Informe o servidor como vpn.exemplo.com ou vpn.exemplo.com:10443."))
        }
        do { try ConnectionRules.checkRealm(realm) } catch let violation as RuleViolation { throw AppFailure(violation.message) }
        return (host, port, realm)
    }

    /// Text shown in the field and in lists: the port only when it is not 443.
    static func display(host: String, port: Int, realm: String) -> String {
        guard !host.isEmpty else { return "" }
        var text = host
        if port != defaultPort { text += ":\(port)" }
        if !realm.isEmpty { text += (port == defaultPort ? ":\(port)" : "") + "/\(realm)" }
        return text
    }
}

enum HostPortInput {
    static func split(_ input: String) -> (host: String, port: Int)? {
        let value = input.trimmingCharacters(in: .whitespacesAndNewlines)
        let pattern = #"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]+):([0-9]{1,5})$"#
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)),
              let hostRange = Range(match.range(at: 1), in: value),
              let portRange = Range(match.range(at: 2), in: value),
              let port = Int(value[portRange]), (1...65535).contains(port) else { return nil }
        return (String(value[hostRange]), port)
    }
}
import Security
import Darwin
import VPNHelperShared
import CryptoKit

struct AppFailure: LocalizedError {
    let message: String
    /// A journaled write stopped halfway; the data stays read-only until the app restarts.
    var pendingRecovery = false
    init(_ message: String, pendingRecovery: Bool = false) { self.message = message; self.pendingRecovery = pendingRecovery }
    var errorDescription: String? { message }
    static func isPendingRecovery(_ error: Error) -> Bool {
        (error as? AppFailure)?.pendingRecovery == true || (error as? BackupImportFailure)?.pendingRecovery == true
    }
}

extension Authentication {
    var title: String { self == .password ? String(localized: "Senha") : String(localized: "SAML (navegador)") }
}

/// VPN protocol of a saved connection. Existing cadastros (no key) are Fortinet.
enum VPNProtocol: String, Codable, CaseIterable, Identifiable {
    case fortinet, openvpn, wireguard, globalProtect, checkPoint
    var id: String { rawValue }
    /// Clients that can run this type (Fortinet: either, chosen in the profile).
    var runtimes: [RuntimeKind] { self == .fortinet ? FortinetClient.allCases.map(\.runtime) : [runtime] }
    var title: String {
        switch self {
        case .fortinet: return "Fortinet SSL VPN"
        case .openvpn: return "OpenVPN"
        case .wireguard: return "WireGuard"
        case .globalProtect: return "GlobalProtect"
        case .checkPoint: return "Check Point"
        }
    }
    /// The client of the type; Fortinet connections choose theirs (`Connection.runtime`).
    var runtime: RuntimeKind {
        switch self {
        case .fortinet: return .openfortivpn
        case .openvpn: return .openvpn
        case .wireguard: return .wireguard
        case .globalProtect: return .openconnect
        case .checkPoint: return .snxrs
        }
    }
}

/// Client that runs a Fortinet SSL VPN connection. Cadastros saved before the choice existed
/// (no key in connections.json or in the backup) keep openfortivpn; new ones start with OpenConnect.
enum FortinetClient: String, Codable, CaseIterable, Identifiable {
    case openconnect, openfortivpn
    var id: String { rawValue }
    static let forNewConnections: FortinetClient = .openconnect
    var runtime: RuntimeKind { self == .openconnect ? .openconnect : .openfortivpn }
    var title: String { runtime.title }
    var other: FortinetClient { self == .openconnect ? .openfortivpn : .openconnect }
}

/// Check Point connection settings. The password lives in the Keychain; nothing here is secret
/// (the authority is the gateway's public internal CA).
struct CheckPointSettings: Codable, Equatable {
    /// Login type id (vpn, vpn_Username_Password…), from the gateway query or typed.
    var loginType = ""
    /// nil: the system's validation of the gateway certificate.
    var authority: CheckPointAuthority?
}

/// The Check Point internal CA (ICA) the user chose to trust after comparing its fingerprint.
struct CheckPointAuthority: Codable, Equatable {
    var der: Data
    /// Lowercase hex SHA-256 of `der`.
    var sha256: String
    var subject: String
    var notAfter: Date?
    /// "Internal CA fingerprint" words the gateway showed, for display and comparison.
    var fingerprintWords: String?

    static func digest(_ der: Data) -> String { SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined() }
}

/// Original files that other macOS users can still read (they may hold private keys).
enum ExposedFiles {
    static func stillExposed(_ paths: [String]?) -> [String] {
        (paths ?? []).filter { path in
            guard let attributes = try? FileManager.default.attributesOfItem(atPath: path),
                  let mode = (attributes[.posixPermissions] as? NSNumber)?.intValue else { return false }
            return mode & 0o077 != 0
        }
    }
}

/// What the app shows about an imported WireGuard profile. The profile itself (with the
/// private key) lives in the WireGuard profile store, never in connections.json.
struct WireGuardSummary: Codable, Equatable {
    var endpoints: [String]
    var addresses: [String]
    var dns: [String]
    var allowedIPs: [String]
    var fullTunnel: Bool
    /// Derived from the private key; the value the server administrator registers.
    var publicKey: String
    var warnings: [String] = []
    var source: String = ""
    var importedAt = Date()
    var exposedOriginals: [String]?
    var stillExposed: [String] { ExposedFiles.stillExposed(exposedOriginals) }
    /// "Todo o tráfego" or the routed networks.
    var routesDescription: String {
        if fullTunnel {
            let defaults = allowedIPs.filter { $0.hasSuffix("/0") }.joined(separator: ", ")
            return String(localized: "Todo o tráfego (\(defaults))")
        }
        return allowedIPs.isEmpty ? String(localized: "Nenhuma rota") : allowedIPs.joined(separator: ", ")
    }
}

/// What the app shows about an imported OpenVPN profile. The profile itself (with its
/// inline certificates and keys) lives in the OpenVPN ProfileStore, never in connections.json.
struct OpenVPNSummary: Codable, Equatable {
    var remotes: [OpenVPNRemote]
    var requiresCredentials: Bool
    var warnings: [String] = []
    var source: String = ""
    var importedAt = Date()
    /// Compatibility option this profile offers (auth RSA-SHAx → SHAx), applied or not.
    var compatibility: OpenVPNCompatibility.DigestFix?
    /// Original key files that other macOS users could read at import time (full paths).
    var exposedOriginals: [String]?

    /// Those originals that still exist and are still readable by others.
    var stillExposed: [String] { ExposedFiles.stillExposed(exposedOriginals) }
}

struct Connection: Codable, Identifiable, Equatable {
    var id = UUID()
    var name = ""
    /// Fortinet gateway. Empty for OpenVPN (servers come from the profile), so an older
    /// app version reading this file can never try such a cadastro with openfortivpn.
    var server = ""
    var port = 443
    /// FortiGate realm ("/realm" in the gateway address), empty when none.
    var realm = ""
    var username = ""
    var authentication: Authentication = .password
    var trustedCertificate = ""
    /// Fortinet only: Keychain identity sent as the client certificate.
    var clientCertificate: ClientCertificateReference?
    var kind: VPNProtocol = .fortinet
    var openVPN: OpenVPNSummary?
    var wireGuard: WireGuardSummary?
    /// GlobalProtect only: networks routed through the tunnel (nil = the default list).
    var internalNetworks: [String]?
    /// GlobalProtect: follow the gateway's routing, which usually sends all traffic.
    /// Check Point: the default route through the tunnel (otherwise the gateway's routes).
    var allTraffic = false
    /// Check Point only.
    var checkPoint: CheckPointSettings?
    /// Fortinet only: the chosen client. nil = saved before the choice existed (openfortivpn).
    var fortinetClient: FortinetClient?
    var routedNetworks: [String] { internalNetworks ?? GlobalProtectRules.defaultInternalNetworks }

    var isOpenVPN: Bool { kind == .openvpn }
    var isWireGuard: Bool { kind == .wireguard }
    var isGlobalProtect: Bool { kind == .globalProtect }
    var isCheckPoint: Bool { kind == .checkPoint }
    /// The Fortinet client this connection runs (openfortivpn when none was chosen).
    var effectiveFortinetClient: FortinetClient { fortinetClient ?? .openfortivpn }
    /// Fortinet connection run by OpenConnect (--protocol=fortinet).
    var usesFortinetOpenConnect: Bool { kind == .fortinet && effectiveFortinetClient == .openconnect }
    /// The VPN client the service runs for this connection.
    var runtime: RuntimeKind { kind == .fortinet ? effectiveFortinetClient.runtime : kind.runtime }
    /// What this Fortinet profile uses that the OpenConnect client of TunnelMac does not do yet;
    /// nil when OpenConnect can run it. The profile and its Keychain items stay as they are.
    var fortinetOpenConnectLimitation: String? {
        guard kind == .fortinet else { return nil }
        if authentication == .saml {
            return String(localized: "O login SAML pelo navegador ainda não funciona com o OpenConnect no TunnelMac. Use o openfortivpn para esta conexão.")
        }
        if clientCertificate != nil {
            return String(localized: "O certificado do cliente ainda não funciona com o OpenConnect no TunnelMac. Use o openfortivpn ou remova o certificado.")
        }
        return nil
    }
    /// OpenVPN and WireGuard connections come from an imported profile file.
    var usesProfile: Bool { kind == .openvpn || kind == .wireguard }
    /// Whether connecting needs the password saved in the Keychain.
    var usesPassword: Bool {
        switch kind {
        case .fortinet, .globalProtect: return authentication == .password
        case .openvpn: return openVPN?.requiresCredentials ?? false
        case .wireguard: return false
        case .checkPoint: return true
        }
    }
    /// "host:port" for Fortinet, the first remote/endpoint (and how many more) for the others.
    var endpoint: String {
        let servers: [String]
        switch kind {
        case .fortinet, .globalProtect, .checkPoint:
            let address = GatewayAddress.display(host: server, port: port, realm: realm)
            return address.isEmpty ? kind.title : address
        case .openvpn: servers = (openVPN?.remotes ?? []).map(\.display)
        case .wireguard: servers = wireGuard?.endpoints ?? []
        }
        guard let first = servers.first else { return kind.title }
        return servers.count > 1 ? "\(first) +\(servers.count - 1)" : first
    }

    func validated() throws -> Connection {
        // Same rules the helper applies again to every request.
        var value = self
        value.name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.name.isEmpty else { throw AppFailure(String(localized: "Informe um nome.")) }
        if isWireGuard {
            guard wireGuard != nil else { throw AppFailure(String(localized: "Perfil WireGuard ausente; importe-o novamente.")) }
            value.server = ""
            value.trustedCertificate = ""
            value.clientCertificate = nil
            value.realm = ""
            value.authentication = .password
            value.username = ""
            value.openVPN = nil
            return value
        }
        if isOpenVPN {
            guard let summary = openVPN else { throw AppFailure(String(localized: "Perfil OpenVPN ausente; importe-o novamente.")) }
            value.server = ""
            value.trustedCertificate = ""
            value.clientCertificate = nil
            value.realm = ""
            value.authentication = .password
            value.username = username.trimmingCharacters(in: .whitespacesAndNewlines)
            if summary.requiresCredentials {
                guard !value.username.isEmpty else { throw AppFailure(String(localized: "Informe o usuário.")) }
                do { try OpenVPNRules.checkCredential(value.username, label: String(localized: "Usuário")) }
                catch let violation as RuleViolation { throw AppFailure(violation.message) }
            } else { value.username = "" }
            return value
        }
        if isGlobalProtect {
            if let networks = internalNetworks {
                do { value.internalNetworks = try GlobalProtectRules.internalNetworks(networks) }
                catch let violation as RuleViolation { throw AppFailure(violation.message) }
            }
            value.realm = ""
            value.clientCertificate = nil
            value.openVPN = nil
            value.wireGuard = nil
            value.username = username.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if isCheckPoint {
            guard realm.isEmpty else { throw AppFailure(String(localized: "Informe o servidor como vpn.exemplo.com ou vpn.exemplo.com:4443.")) }
            value.authentication = .password
            value.clientCertificate = nil
            value.openVPN = nil
            value.wireGuard = nil
            value.trustedCertificate = ""
            value.username = username.trimmingCharacters(in: .whitespacesAndNewlines)
            var settings = checkPoint ?? CheckPointSettings()
            settings.loginType = settings.loginType.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !settings.loginType.isEmpty else { throw AppFailure(String(localized: "Informe o tipo de login (consulte o gateway).")) }
            guard CheckPointRules.isValidLoginType(settings.loginType) else {
                throw AppFailure(String(localized: "Tipo de login inválido: use letras, números, ponto, hífen ou sublinhado."))
            }
            if let authority = settings.authority {
                guard authority.der.count <= CheckPointRules.maximumAuthorityDER,
                      SecCertificateCreateWithData(nil, authority.der as CFData) != nil,
                      CheckPointAuthority.digest(authority.der) == authority.sha256.lowercased() else {
                    throw AppFailure(String(localized: "A autoridade confiada deste gateway é inválida; consulte o gateway de novo."))
                }
            }
            value.checkPoint = settings
        } else { value.checkPoint = nil }
        if !isGlobalProtect { value.internalNetworks = nil }
        if !isGlobalProtect && !isCheckPoint { value.allTraffic = false }
        // The choice belongs to Fortinet; a missing one stays missing (openfortivpn, as before).
        if kind != .fortinet { value.fortinetClient = nil }
        do {
            value.server = try ConnectionRules.normalizedHost(server)
            try ConnectionRules.checkPort(port)
            try ConnectionRules.checkRealm(realm)
            try ConnectionRules.checkConfigValue(value.username, label: String(localized: "Usuário"))
            value.trustedCertificate = try ConnectionRules.normalizedCertificate(value.trustedCertificate)
        } catch let violation as RuleViolation { throw AppFailure(violation.message) }
        guard authentication != .password || !username.isEmpty else { throw AppFailure(String(localized: "Informe o usuário.")) }
        if let reference = clientCertificate, !ClientCertificateReference.isValidHash(reference.sha1) {
            throw AppFailure(String(localized: "Certificado do cliente inválido; escolha-o de novo."))
        }
        return value
    }

    static func checkConfigValue(_ text: String, label: String) throws {
        do { try ConnectionRules.checkConfigValue(text, label: label) }
        catch let violation as RuleViolation { throw AppFailure(violation.message) }
    }
}

extension Connection {
    enum CodingKeys: String, CodingKey {
        case id, name, server, port, realm, username, authentication, trustedCertificate, clientCertificate, kind, openVPN, wireGuard
        case internalNetworks, allTraffic, checkPoint, fortinetClient
    }
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(UUID.self, forKey: .id)
        name = try values.decode(String.self, forKey: .name)
        server = try values.decode(String.self, forKey: .server)
        port = try values.decode(Int.self, forKey: .port)
        realm = try values.decodeIfPresent(String.self, forKey: .realm) ?? ""
        username = try values.decode(String.self, forKey: .username)
        authentication = try values.decode(Authentication.self, forKey: .authentication)
        trustedCertificate = try values.decode(String.self, forKey: .trustedCertificate)
        clientCertificate = try values.decodeIfPresent(ClientCertificateReference.self, forKey: .clientCertificate)
        kind = try values.decodeIfPresent(VPNProtocol.self, forKey: .kind) ?? .fortinet
        openVPN = try values.decodeIfPresent(OpenVPNSummary.self, forKey: .openVPN)
        wireGuard = try values.decodeIfPresent(WireGuardSummary.self, forKey: .wireGuard)
        internalNetworks = try values.decodeIfPresent([String].self, forKey: .internalNetworks)
        allTraffic = try values.decodeIfPresent(Bool.self, forKey: .allTraffic) ?? false
        checkPoint = try values.decodeIfPresent(CheckPointSettings.self, forKey: .checkPoint)
        // An unknown value (a newer client) is not guessed: the cadastro keeps openfortivpn.
        fortinetClient = (try? values.decodeIfPresent(FortinetClient.self, forKey: .fortinetClient)) ?? nil
    }
}

struct SavedData: Codable {
    var connections: [Connection] = []
}
