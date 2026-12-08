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
final class FortinetOpenConnectSession: SessionObserver {
    private let token: String
    private let dns: SupplementalDNS
    private let host: WireGuardHost
    private let cleanup: GlobalProtectCleanup
    private var split = FortinetSplitDNS()
    private var published: [String] = []
    private var applied = false
    /// The script published the tunnel's DNS itself (full tunnel or a search domain).
    private var scriptDNS = false
    var emit: (String) -> Void = { _ in }
    /// Stops the session (set by the helper once the runner exists).
    var fail: () -> Void {
        get { cleanup.fail }
        set { cleanup.fail = newValue }
    }

    init(token: String, routes: String, dns: SupplementalDNS, host: WireGuardHost) {
        self.token = token; self.dns = dns; self.host = host
        cleanup = GlobalProtectCleanup(token: token, routes: routes, dns: dns, host: host)
    }

    func clientStarted(pid: pid_t) {}

    func clientOutput(_ line: String) {
        cleanup.clientOutput(line)
        if line.hasPrefix("[#] DNS da VPN (") { scriptDNS = true }
        guard !applied else { return }
        split.feed(line)
        if line.hasPrefix(GlobalProtectRules.networkReady) {
            let interface = String(line.dropFirst(GlobalProtectRules.networkReady.count)).trimmingCharacters(in: CharacterSet(charactersIn: ". "))
            applied = true
            apply(interface: interface)
        }
    }

    func clientEnded() {
        if !published.isEmpty {
            published.forEach(dns.remove(token:))
            published.removeAll()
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
            if !scriptDNS {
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
            if dns.set(token: key, value: ["ServerAddresses": servers, "SupplementalMatchDomains": group.domains]) {
                published.append(key)
                let list = servers.joined(separator: ", ")
                emit(ServiceLanguage.text("[#] DNS da VPN (\(list)) para \(names); os demais nomes seguem no DNS atual."))
            } else {
                emit(ServiceLanguage.text("[!] Não foi possível registrar o DNS da VPN no sistema; nomes internos podem não resolver nos apps."))
            }
        }
        if !published.isEmpty { dns.flush() }
    }

    /// Whether `server` leaves through the tunnel, adding a host route on it when needed.
    private func reachable(_ server: String, through interface: String) -> Bool {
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
