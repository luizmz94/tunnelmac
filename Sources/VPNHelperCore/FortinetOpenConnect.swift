import Foundation
import Darwin
import VPNHelperShared

/// Network work of a Fortinet session through openconnect, on top of the helper's vpnc-script
/// (addresses, the gateway's routes and the tunnel's DNS, removed by GlobalProtectCleanup).
///
/// openconnect reports the gateway's split DNS only as log lines, before the tunnel exists. The
/// helper keeps each group with its own servers and publishes them, once the script confirmed
/// the interface and routes, as one per-domain resolver per group
/// (State:/Network/Service/TunnelMac-<token>_<n>/DNS). The Mac's default DNS is never replaced
/// here: without split DNS nothing is published and the log says so. Each group's servers must
/// be reached through the tunnel; a host route on the tunnel interface is added when the
/// gateway's routes do not cover one (it disappears with the interface). A group whose servers
/// would leave through another interface is not published.
///
/// The script may also publish the tunnel's DNS for the gateway's search domains (session key
/// "<token>"). A zone announced both ways goes to the explicit group only: it is taken out of
/// the script's match domains (the script's resolver keeps the other zones and the search
/// list for short names), so macOS never sees two resolvers for it. Done again whenever the
/// script configures the network again ("connect"); a normal reconnect leaves resolvers alone.
final class FortinetOpenConnectSession: SessionObserver {
    private let token: String
    private let dns: SupplementalDNS
    private let host: WireGuardHost
    private let cleanup: GlobalProtectCleanup
    private var split = FortinetSplitDNS()
    private var published: [String] = []
    /// Values of the published group resolvers, by key.
    private var publishedValues: [String: [String: Any]] = [:]
    /// Domains answered by a published group.
    private var explicitDomains: [String] = []
    private var applied = false
    /// The script published the tunnel's DNS itself (full tunnel or a search domain).
    private var scriptDNS = false
    /// "Usar o DNS da VPN": the tunnel's DNS answers every name (InternetDNSHold), so a gateway
    /// without domains needs no warning here.
    private let vpnDNS: Bool
    var emit: (String) -> Void = { _ in }
    /// Stops the session (set by the helper once the runner exists).
    var fail: () -> Void {
        get { cleanup.fail }
        set { cleanup.fail = newValue }
    }

    init(token: String, routes: String, dns: SupplementalDNS, host: WireGuardHost, vpnDNS: Bool = false) {
        self.token = token; self.dns = dns; self.host = host; self.vpnDNS = vpnDNS
        cleanup = GlobalProtectCleanup(token: token, routes: routes, dns: dns, host: host)
    }

    func clientStarted(pid: pid_t) {}

    func clientOutput(_ line: String) {
        cleanup.clientOutput(line)
        if line.hasPrefix("[#] DNS da VPN (") { scriptDNS = true }
        if applied {
            // The script configured the network again ("connect" after the tunnel was rebuilt):
            // its resolver came back with every search domain. A plain "reconnect" reports
            // nothing here and changes no resolver.
            if line.hasPrefix(GlobalProtectRules.networkReady) { reconcileScriptDNS() }
            return
        }
        split.feed(line)
        if line.hasPrefix(GlobalProtectRules.networkReady) {
            let interface = String(line.dropFirst(GlobalProtectRules.networkReady.count)).trimmingCharacters(in: CharacterSet(charactersIn: ". "))
            applied = true
            apply(interface: interface)
            reconcileScriptDNS()
        }
    }

    func clientEnded() {
        if !published.isEmpty {
            published.forEach { dns.remove(token: $0) }
            published.removeAll()
            publishedValues.removeAll()
            dns.flush()
        }
        cleanup.clientEnded()
    }

    private func apply(interface: String) {
        guard interface.range(of: #"^utun[0-9]{1,3}$"#, options: .regularExpression) != nil else { return }
        let groups = split.groups
        if split.ignored > 0 {
            emit(ServiceLanguage.text("[i] \(split.ignored) informação(ões) de split DNS do gateway ignorada(s) por formato inesperado ou sem domínio."))
        }
        guard !groups.isEmpty else {
            if !scriptDNS && !vpnDNS {
                emit(ServiceLanguage.text("[!] O gateway não anunciou domínios de DNS; o DNS padrão do Mac foi mantido e nomes internos só resolvem pelo IP."))
            }
            return
        }
        if split.usesTunnelServers {
            emit(ServiceLanguage.text("[i] O gateway não indicou servidor para parte do split DNS; esses domínios usam o DNS do túnel."))
        }
        for (index, group) in groups.enumerated() {
            let servers = group.servers.filter { reachable($0, through: interface) }
            let names = group.domains.joined(separator: ", ")
            guard servers.count == group.servers.count else {
                emit(ServiceLanguage.text("[!] DNS da VPN para \(names) não registrado: o servidor não é alcançado pelo túnel."))
                continue
            }
            let key = SupplementalDNSKey.group(token, index + 1)
            let value: [String: Any] = ["ServerAddresses": servers, "SupplementalMatchDomains": group.domains]
            if dns.set(token: key, value: value) {
                published.append(key)
                publishedValues[key] = value
                explicitDomains += group.domains
                let list = servers.joined(separator: ", ")
                emit(ServiceLanguage.text("[#] DNS da VPN (\(list)) para \(names); os demais nomes seguem no DNS atual."))
            } else {
                emit(ServiceLanguage.text("[!] Não foi possível registrar o DNS da VPN no sistema; nomes internos podem não resolver nos apps."))
            }
        }
        if !published.isEmpty { dns.flush() }
    }

    /// Takes the zones of the published groups out of the script's resolver. Names are compared
    /// in canonical form on both sides (lowercase, no trailing dot). When no zone is left, the
    /// script's search list is first written to the first group and read back; only then is the
    /// script's resolver removed, so short names never stop working. The removal is checked too:
    /// if the script's resolver is still there, the group goes back to its previous value (the
    /// script's resolver still answers for every zone and short name) and the log says so, with
    /// no success message. A full tunnel ("" matches every name) needs nothing: a more specific
    /// domain always wins over it.
    ///
    /// Runs when the script configures the network ("connect", which reports networkReady). On a
    /// normal reconnect openconnect keeps the tunnel and runs the script with "reconnect", which
    /// changes no resolver: what was reconciled stays as it was.
    private func reconcileScriptDNS() {
        guard !explicitDomains.isEmpty, var script = dns.value(token: token),
              let match = script["SupplementalMatchDomains"] as? [String], !match.contains("") else { return }
        let explicit = Set(explicitDomains.map(Self.canonical))
        let overlap = match.filter { explicit.contains(Self.canonical($0)) }
        guard !overlap.isEmpty else { return }
        let remaining = match.filter { !explicit.contains(Self.canonical($0)) }
        let names = overlap.map(Self.canonical).joined(separator: ", ")
        let notPrioritized = ServiceLanguage.text("[!] Não foi possível dar prioridade ao DNS do split DNS para \(names); o DNS geral do túnel também responde por esses domínios.")
        if remaining.isEmpty {
            var moved: (key: String, previous: [String: Any])?
            if let search = script["SearchDomains"] as? [String], !search.isEmpty {
                guard let first = published.first, let previous = publishedValues[first] else { return }
                var value = previous
                value["SearchDomains"] = search
                guard dns.set(token: first, value: value),
                      (dns.value(token: first)?["SearchDomains"] as? [String]) == search else {
                    // The group keeps its own value; the script's resolver stays as it was.
                    _ = dns.set(token: first, value: previous)
                    emit(notPrioritized)
                    return
                }
                publishedValues[first] = value
                moved = (first, previous)
            }
            guard dns.remove(token: token), dns.value(token: token) == nil else {
                // The script's resolver is still published: it keeps answering for these zones and
                // for short names, so the group goes back to what it was before the move.
                if let moved, dns.set(token: moved.key, value: moved.previous) { publishedValues[moved.key] = moved.previous }
                dns.flush()
                emit(notPrioritized)
                return
            }
        } else {
            script["SupplementalMatchDomains"] = remaining
            guard dns.set(token: token, value: script) else {
                emit(notPrioritized)
                return
            }
        }
        dns.flush()
        emit(ServiceLanguage.text("[i] \(names) usa o DNS indicado no split DNS do gateway; o DNS geral do túnel fica para os demais domínios."))
    }

    /// Lowercase, without the trailing dot (the script accepts "CORP.EXAMPLE."; the parser
    /// already stores "corp.example").
    static func canonical(_ domain: String) -> String {
        domain.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
    }

    /// Whether `server` leaves through the tunnel, adding a host route on it when needed.
    private func reachable(_ server: String, through interface: String) -> Bool {
        TunnelRoute.reaches(server, through: interface, host: host)
    }

    static func interface(_ routeGet: String) -> String? { TunnelRoute.interface(routeGet) }
}

/// Routes of a DNS server through a tunnel interface (utun of openconnect, ppp of openfortivpn).
enum TunnelRoute {
    /// Whether `server` leaves through `interface`, adding a host route on it when needed (the
    /// route disappears with the interface).
    static func reaches(_ server: String, through interface: String, host: WireGuardHost) -> Bool {
        if Self.interface(host.run(WireGuardTools.route, ["-n", "get", "-inet", server]).output) == interface { return true }
        _ = host.run(WireGuardTools.route, ["-q", "-n", "add", "-inet", "-host", server, "-interface", interface])
        return Self.interface(host.run(WireGuardTools.route, ["-n", "get", "-inet", server]).output) == interface
    }

    static func interface(_ routeGet: String) -> String? {
        for line in routeGet.split(separator: "\n") {
            let fields = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
            if fields.count == 2, fields[0] == "interface" { return fields[1] }
        }
        return nil
    }
}
