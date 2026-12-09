import Foundation
import Darwin
import VPNHelperShared

/// The user's own DNS, saved before the first VPN starts and checked after the last one ends.
///
/// Every client changes the same key, Setup:/Network/Service/<primary>/DNS: WireGuard
/// profiles with DNS, the internet DNS and OpenVPN's dns-updown. Each one undoes its own
/// change, but a client that dies midway (or a dns-updown that fails) can leave a VPN's
/// servers behind. Once no session runs, the key is compared with the saved value and the
/// saved value comes back, unless the current one is what the user configured in System
/// Settings meanwhile (or the saved settings cannot be read). Sessions that start while others run share the first snapshot, so
/// a VPN's own servers are never taken for the user's. Recorded in a root-only file: a
/// helper crash is settled by the next start.
public final class DNSBaseline {
    struct Record: Codable, Equatable {
        var service: String
        /// Binary property list of the Setup: dictionary; nil when there was none (DHCP).
        var original: Data?
        /// The DNS saved in System Settings at capture time (empty = automatic); nil when it
        /// could not be read (or a record from an earlier version).
        var configured: [String]? = nil
    }

    enum Outcome: Equatable {
        case unchanged
        case restored(servers: [String])
        case keptUserChange(servers: [String])
        case failed
    }

    private let host: WireGuardHost
    private let recordPath: String
    private(set) var record: Record?

    public init(host: WireGuardHost, recordPath: String) { self.host = host; self.recordPath = recordPath }

    /// Before a session starts while no other one runs. A snapshot not yet settled (earlier
    /// helper, or a check still waiting for a client's cleanup) is kept: it predates every VPN.
    func capture() {
        if record == nil { record = load() }
        guard record == nil, let service = host.primaryService(), WireGuardTunnel.validService(service) else { return }
        let original = host.dnsSetup(service: service).flatMap {
            try? PropertyListSerialization.data(fromPropertyList: $0, format: .binary, options: 0)
        }
        record = Record(service: service, original: original, configured: host.configuredDNSServers(service: service))
        // Without the file only a helper crash goes unchecked; the session itself is not refused.
        try? SecureFile.replace(recordPath, data: try JSONEncoder().encode(record), mode: 0o600)
    }

    /// After the last session ended and every client undid its own change. nil: nothing saved.
    func settle() -> Outcome? {
        if record == nil { record = load() }
        guard let record else { return nil }
        let current = host.dnsSetup(service: record.service)
        let original = record.original.flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String: Any] }
        if Self.same(current, original) { clear(); return .unchanged }
        let servers = WireGuardTunnel.servers(current)
        // Without the saved settings a network change (configd rewriting the key with the
        // user's configuration) cannot be told from a leftover: leave it.
        guard let configured = host.configuredDNSServers(service: record.service) else { clear(); return .unchanged }
        // The user saved another DNS in System Settings during the VPN (automatic included):
        // that choice is what must be in effect now, never the snapshot.
        if let saved = record.configured, configured != saved {
            if servers != configured {
                guard host.setDNSSetup(service: record.service, value: UserDNSPreference.value(base: current ?? original, configured: configured)) else { return .failed }
                _ = host.run(WireGuardTools.dscacheutil, ["-flushcache"])
            }
            clear()
            return .keptUserChange(servers: configured)
        }
        if configured == servers, !servers.isEmpty {
            clear()
            return .keptUserChange(servers: servers)
        }
        guard host.setDNSSetup(service: record.service, value: original) else { return .failed }
        _ = host.run(WireGuardTools.dscacheutil, ["-flushcache"])
        clear()
        return .restored(servers: WireGuardTunnel.servers(original))
    }

    /// Log line for the last session's log; nil when there is nothing to tell.
    static func message(_ outcome: Outcome?) -> String? {
        switch outcome {
        case .restored(let servers):
            let value = servers.isEmpty ? ServiceLanguage.text("automático (da rede)") : servers.joined(separator: ", ")
            return ServiceLanguage.text("[#] DNS de antes da VPN restaurado: \(value).")
        case .keptUserChange:
            return ServiceLanguage.text("[i] O DNS foi alterado nos Ajustes do Sistema durante a VPN; a nova configuração foi mantida.")
        case .failed:
            return ServiceLanguage.text("[!] Não foi possível restaurar o DNS de antes da VPN; o serviço tenta novamente.")
        case .unchanged, nil:
            return nil
        }
    }

    private func load() -> Record? {
        guard let (data, _) = try? SecureFile.read(recordPath, limit: 256 * 1024) else { return nil }
        return try? JSONDecoder().decode(Record.self, from: data)
    }

    private func clear() { record = nil; unlink(recordPath) }

    private static func same(_ a: [String: Any]?, _ b: [String: Any]?) -> Bool {
        switch (a, b) {
        case (nil, nil): return true
        case let (a?, b?): return NSDictionary(dictionary: a).isEqual(to: b)
        default: return false
        }
    }
}

/// The service's Setup: DNS that matches what the user saved in System Settings.
enum UserDNSPreference {
    /// `base` with `configured` as its servers; automatic (empty) removes them, and a value
    /// left with nothing else is no value at all.
    static func value(base: [String: Any]?, configured: [String]) -> [String: Any]? {
        var value = base ?? [:]
        if configured.isEmpty { value.removeValue(forKey: "ServerAddresses") } else { value["ServerAddresses"] = configured }
        return value.isEmpty ? nil : value
    }
}
