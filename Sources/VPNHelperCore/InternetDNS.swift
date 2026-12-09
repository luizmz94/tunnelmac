import Foundation
import Darwin
import VPNHelperShared

/// "DNS da internet" chosen in the app: while at least one VPN that leaves the system DNS
/// alone is connected, the primary network service uses these servers; the previous value
/// comes back when the last of them ends. Names of the VPNs' own domains keep resolving
/// through their per-domain resolvers (Fortinet), which take precedence for those names.
///
/// Same mechanism as wg-quick/WireGuardTunnel (Setup:/Network/Service/<primary>/DNS in the
/// dynamic store, not persistent across reboots), recorded first in a root-only file so a
/// helper crash is undone by the next start. A WireGuard profile with its own DNS owns the
/// system DNS while it runs; this controller then stays out of the way.
///
/// A Fortinet connection with "Usar o DNS da VPN" holds it with the tunnel's own servers
/// (`.vpn`). Such a holder takes precedence over the app's choice (`.settings`): while it is
/// connected every name goes to the VPN's DNS; between several, the latest one wins.
public final class InternetDNS {
    public enum Source: Equatable { case settings, vpn }

    struct Record: Codable, Equatable {
        var service: String
        /// Binary property list of the previous Setup: dictionary; nil when there was none.
        var original: Data?
        var servers: [String]
        /// The service's DNS saved in System Settings when the backup was taken; nil when it
        /// could not be read (or a journal from an earlier version).
        var configured: [String]? = nil
    }

    private let host: WireGuardHost
    private let recordPath: String
    private let queue = DispatchQueue(label: "com.luiz.vpngui.helper.internet-dns")
    private var holders: [(token: String, servers: [String], source: Source)] = []
    private var record: Record?
    private var unreadableRecovery = false
    private var timer: DispatchSourceTimer?
    public var interval: TimeInterval = 3
    /// True while another component (a WireGuard profile with DNS) owns the system DNS.
    public var otherOwner: () -> Bool = { WireGuardTunnel.dnsOwned }

    public init(host: WireGuardHost, recordPath: String) { self.host = host; self.recordPath = recordPath }

    /// Session `token` wants `servers` as the internet DNS. Returns the log line for it.
    public func acquire(token: String, servers: [String], source: Source = .settings) -> String {
        queue.sync {
            holders.removeAll { $0.token == token }
            holders.append((token, servers, source))
            startMonitor()
            if otherOwner() {
                return source == .vpn
                    ? ServiceLanguage.text("[!] Um perfil WireGuard com DNS próprio controla o DNS do sistema; o DNS da VPN fica para depois.")
                    : ServiceLanguage.text("[!] Um perfil WireGuard com DNS próprio controla o DNS do sistema; o DNS da internet do TunnelMac fica para depois.")
            }
            let list = servers.joined(separator: ", ")
            guard let wanted = preferred(), wanted.token == token else {
                // Another connection with "Usar o DNS da VPN" keeps the system DNS.
                return ServiceLanguage.text("[i] O DNS de outra VPN responde por todos os nomes enquanto ela estiver conectada.")
            }
            guard apply(servers) else {
                return source == .vpn
                    ? ServiceLanguage.text("[!] Não foi possível usar o DNS da VPN para todos os nomes; nomes internos só resolvem pelo IP.")
                    : ServiceLanguage.text("[!] Não foi possível definir o DNS da internet; a VPN segue com o DNS atual.")
            }
            startMonitor()
            return source == .vpn
                ? ServiceLanguage.text("[#] DNS da VPN para todos os nomes: \(list); o anterior volta ao desconectar.")
                : ServiceLanguage.text("[#] DNS da internet: \(list) (Configurações do TunnelMac); o anterior volta ao desconectar.")
        }
    }

    /// Session `token`'s tunnel was configured again with other servers ("Usar o DNS da VPN"
    /// after a new connect of the same session). Its place among the holders is kept, so an
    /// older session never overtakes a newer one. Returns the log line when the system DNS
    /// changed; nil when it did not (same servers, or another holder takes precedence).
    public func update(token: String, servers: [String], source: Source) -> String? {
        queue.sync {
            guard let index = holders.firstIndex(where: { $0.token == token }) else { return nil }
            guard holders[index].servers != servers || holders[index].source != source else { return nil }
            holders[index] = (token, servers, source)
            guard preferred()?.token == token, !otherOwner() else { return nil }
            guard apply(servers) else {
                return ServiceLanguage.text("[!] Não foi possível usar o DNS da VPN para todos os nomes; nomes internos só resolvem pelo IP.")
            }
            let list = servers.joined(separator: ", ")
            return source == .vpn
                ? ServiceLanguage.text("[#] DNS da VPN para todos os nomes: \(list); o anterior volta ao desconectar.")
                : ServiceLanguage.text("[#] DNS da internet: \(list) (Configurações do TunnelMac); o anterior volta ao desconectar.")
        }
    }

    /// One monitor cycle, synchronously (tests: no timer racing the simulated host).
    func monitorCycle() { queue.sync { tick() } }

    /// The holder whose servers the system uses: the latest VPN DNS, otherwise the latest choice.
    private func preferred() -> (token: String, servers: [String], source: Source)? {
        holders.last { $0.source == .vpn } ?? holders.last
    }

    /// Session `token` ended. Returns a log line when this restored the previous DNS.
    @discardableResult
    public func release(token: String) -> String? {
        queue.sync {
            let before = holders.count
            holders.removeAll { $0.token == token }
            guard holders.count != before else { return nil }
            if let latest = preferred() {
                if record != nil, record?.servers != latest.servers, !otherOwner() { _ = apply(latest.servers) }
                return nil
            }
            // A WireGuard profile still owns the DNS: it restores our value when it ends, so
            // ours is undone afterwards by the monitor.
            if otherOwner() && record != nil { return nil }
            let restored = restore()
            if record == nil { stopMonitor() }
            return restored ? ServiceLanguage.text("[#] DNS da internet anterior restaurado.") : nil
        }
    }

    /// Undoes a change left by an earlier helper process (no session can hold it any more).
    public func recover() {
        queue.sync {
            guard let (data, _) = try? SecureFile.read(recordPath, limit: 256 * 1024),
                  let saved = try? JSONDecoder().decode(Record.self, from: data) else {
                unreadableRecovery = FileManager.default.fileExists(atPath: recordPath)
                return
            }
            unreadableRecovery = false
            record = saved
            _ = restore()
            if record != nil { startMonitor() }
        }
    }

    public var active: Bool { queue.sync { record != nil } }
    public var cleanupPending: Bool { queue.sync { unreadableRecovery || (holders.isEmpty && record != nil && !otherOwner()) } }

    // MARK: Internals (on `queue`)

    private func apply(_ servers: [String]) -> Bool {
        guard let service = host.primaryService(), WireGuardTunnel.validService(service) else { return false }
        if let record, record.service != service {
            _ = restore()
            guard self.record == nil else { return false }
        }
        let current = host.dnsSetup(service: service)
        // The backup is what was there before the TunnelMac changed it, never our own value.
        // While our servers are still in place it stays; a different value found there was put
        // by someone else (the user in System Settings or networksetup, configd for the
        // network) and becomes the backup, so disconnecting brings that one back.
        let original: Data?, configured: [String]?
        if let record, record.service == service, WireGuardTunnel.servers(current) == record.servers {
            original = record.original; configured = record.configured
        } else {
            original = current.flatMap { try? PropertyListSerialization.data(fromPropertyList: $0, format: .binary, options: 0) }
            configured = host.configuredDNSServers(service: service)
        }
        var value = current ?? [:]
        value["ServerAddresses"] = servers
        let previous = record
        record = Record(service: service, original: original, servers: servers, configured: configured)
        // Fail closed before touching the network if the durable journal cannot be saved.
        do { try save() } catch { record = previous; return false }
        guard host.setDNSSetup(service: service, value: value) else {
            // Nothing changed: the record goes back to what is really there (its backup kept),
            // so the next attempt never takes our own servers for someone else's.
            record = previous
            if previous == nil { unlink(recordPath) } else { try? save() }
            return false
        }
        flush()
        return true
    }

    /// Puts the previous value back while the service still has our servers; when the user
    /// changed the DNS meanwhile, their value is kept.
    private func restore() -> Bool {
        guard let change = record else { return false }
        guard WireGuardTunnel.servers(host.dnsSetup(service: change.service)) == change.servers else {
            record = nil; unlink(recordPath); return true // Externally replaced, no longer ours.
        }
        var original = change.original.flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String: Any] }
        // A choice saved in System Settings while ours was applied wins over the backup, even
        // when it left the effective value unchanged (the same servers as ours, or automatic).
        if let saved = change.configured, let now = host.configuredDNSServers(service: change.service), now != saved {
            original = UserDNSPreference.value(base: original, configured: now)
        }
        guard host.setDNSSetup(service: change.service, value: original) else { return false }
        flush()
        record = nil
        unlink(recordPath)
        return true
    }

    private func flush() { _ = host.run(WireGuardTools.dscacheutil, ["-flushcache"]) }

    private func save() throws {
        guard let record else { return }
        try SecureFile.replace(recordPath, data: try JSONEncoder().encode(record), mode: 0o600)
    }

    /// Network changes (another primary service, configd rewriting its Setup: keys, a
    /// WireGuard profile releasing the DNS) apply the chosen servers again.
    private func startMonitor() {
        guard timer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + interval, repeating: interval)
        timer.setEventHandler { [weak self] in self?.tick() }
        self.timer = timer
        timer.resume()
    }

    private func stopMonitor() { timer?.cancel(); timer = nil }

    private func tick() {
        guard !otherOwner() else { return }
        guard let wanted = preferred()?.servers else {
            _ = restore()
            if record == nil { stopMonitor() }
            return
        }
        let primary = host.primaryService()
        if let record, primary == record.service,
           WireGuardTunnel.servers(host.dnsSetup(service: record.service)) == wanted { return }
        _ = apply(wanted)
    }
}

/// Where a session with "Usar o DNS da VPN" takes the tunnel's DNS servers from.
protocol TunnelDNSSource: AnyObject {
    /// Every client output line before the tunnel is up.
    func observe(_ line: String)
    /// Called once, when the tunnel is up: the servers that leave through it, and the ones the
    /// gateway sent that do not (they are not used).
    func servers() -> (usable: [String], unreachable: [String])
}

/// OpenConnect: the servers the network script configured in its last "connect" (what
/// openconnect really negotiated, after a DTLS fallback or a new configuration), each one
/// already checked by the script to leave through the tunnel.
final class OpenConnectTunnelDNS: TunnelDNSSource {
    private let routes: String
    init(routes: String) { self.routes = routes }
    func observe(_ line: String) {}
    func servers() -> (usable: [String], unreachable: [String]) { (GlobalProtectNetwork.configuredDNS(routes), []) }
}

/// openfortivpn: the servers of its last "Got addresses" line. openfortivpn sets only the
/// gateway's routes, so each server must leave through its ppp interface: a host route on it
/// is added when the routes do not cover one (it disappears with the interface), and a server
/// that still leaves another way is not used. The answer is kept until the servers or the
/// interface change, so the per-domain resolver (FortinetDNS) and the default DNS
/// (InternetDNSHold) use the same checked list.
final class OpenfortivpnTunnelDNS: TunnelDNSSource {
    private let host: WireGuardHost
    private var announced: [String] = []
    private var interface: String?
    private var checked: (usable: [String], unreachable: [String])?
    init(host: WireGuardHost) { self.host = host }

    func observe(_ line: String) {
        if let parsed = FortinetDNS.parse(line) {
            let servers = Array(parsed.servers.prefix(FortinetSplitDNS.maximumServers))
            if servers != announced { announced = servers; checked = nil }
        }
        if let name = Self.interface(in: line), name != interface { interface = name; checked = nil }
    }

    func servers() -> (usable: [String], unreachable: [String]) {
        if let checked { return checked }
        guard let interface else { return ([], announced) }
        let usable = announced.filter { TunnelRoute.reaches($0, through: interface, host: host) }
        let result = (usable: usable, unreachable: announced.filter { !usable.contains($0) })
        checked = result
        return result
    }

    /// `INFO:   Interface ppp0 is UP.`
    static func interface(in line: String) -> String? {
        guard let range = line.range(of: #"Interface (ppp[0-9]{1,3}) is UP"#, options: .regularExpression) else { return nil }
        return String(line[range].dropFirst("Interface ".count).dropLast(" is UP".count))
    }
}

/// Holds the internet DNS for one session: from "tunnel up" until the client exits.
///
/// With a `tunnelDNS` source ("Usar o DNS da VPN"), the tunnel's servers answer every name once
/// it is up; `servers` (the app's choice, when there is one) is used only if there are none.
/// Each new confirmation that the tunnel is up (openconnect's script ran "connect" again)
/// reads the servers again and updates this session's DNS in place; a reconnect that does
/// not configure the network again keeps the DNS in use.
final class InternetDNSHold: SessionObserver {
    private let token: String
    private let servers: [String]?
    private let controller: InternetDNS
    private let trigger: String?
    private let tunnelDNS: TunnelDNSSource?
    var cleanupFailure: String? { !held && controller.cleanupPending ? ServiceLanguage.text("Restauração do DNS da internet pendente.") : nil }
    private var held = false
    /// The servers and source this session holds (nil before the tunnel is up or when none).
    private var holding: (servers: [String], source: InternetDNS.Source)?
    var emit: (String) -> Void = { _ in }

    /// `trigger`: output line that marks the tunnel as up; nil = call `tunnelUp()` directly.
    init(token: String, servers: [String]?, controller: InternetDNS, trigger: String?, tunnelDNS: TunnelDNSSource? = nil) {
        self.token = token; self.servers = servers; self.controller = controller; self.trigger = trigger
        self.tunnelDNS = tunnelDNS
    }

    func tunnelUp() {
        var wanted: (servers: [String], source: InternetDNS.Source)?
        if let tunnelDNS {
            let found = tunnelDNS.servers()
            if !found.unreachable.isEmpty {
                let list = found.unreachable.joined(separator: ", ")
                emit(ServiceLanguage.text("[!] DNS da VPN \(list) não usado: o servidor não é alcançado pelo túnel."))
            }
            if !found.usable.isEmpty {
                wanted = (found.usable, .vpn)
            } else if holding != nil {
                return // A new connect without usable servers keeps the DNS in use.
            } else if found.unreachable.isEmpty {
                emit(servers == nil
                     ? ServiceLanguage.text("[!] O gateway não enviou servidores de DNS; o DNS atual do Mac foi mantido.")
                     : ServiceLanguage.text("[!] O gateway não enviou servidores de DNS; vale o DNS da internet do TunnelMac."))
            }
        }
        if wanted == nil, let servers { wanted = (servers, .settings) }
        guard let wanted else { return }
        if let holding {
            guard holding.servers != wanted.servers || holding.source != wanted.source else { return }
            self.holding = wanted
            if let line = controller.update(token: token, servers: wanted.servers, source: wanted.source) { emit(line) }
            return
        }
        held = true
        holding = wanted
        emit(controller.acquire(token: token, servers: wanted.servers, source: wanted.source))
    }

    func clientStarted(pid: pid_t) {}
    func clientOutput(_ line: String) {
        tunnelDNS?.observe(line)
        if let trigger, line.contains(trigger) { tunnelUp() }
    }
    func clientEnded() {
        guard held else { return }
        held = false
        holding = nil
        if let line = controller.release(token: token) { emit(line) }
    }
}
