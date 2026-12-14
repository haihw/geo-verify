import CFNetwork
import Foundation
import Network

/// Device-side network heuristics (protocol §6 `network`).
///
/// Collected: connection type, a VPN heuristic, and whether a proxy is configured.
/// **Not** collected here: public IP (the backend uses the connection's source address), Wi-Fi SSID/BSSID,
/// cell identifiers. `carrier_country_iso` is always `null` on iOS. The connected access point's BSSID is sent in
/// the separate `radio` section (`RadioCollector`), only when the policy asks for it; SSIDs are never sent.
protocol NetworkCollecting: Sendable {
    func collect() async -> NetworkEvidence
}

struct ProxyFindings: Sendable, Equatable {
    /// `nil` when the system settings could not be read (unknown, not negative).
    var vpnActive: Bool?
    var proxyConfigured: Bool?
}

/// Interprets the dictionary returned by `CFNetworkCopySystemProxySettings`.
enum ProxySettingsInterpreter {
    /// Interface-name prefixes of tunnels under `__SCOPED__`.
    static let vpnInterfacePrefixes = ["tap", "tun", "ppp", "ipsec", "utun"]

    static func interpret(_ settings: [String: Any]?) -> ProxyFindings {
        guard let settings else { return ProxyFindings(vpnActive: nil, proxyConfigured: nil) }
        let scoped = (settings["__SCOPED__"] as? [String: Any]) ?? [:]
        let vpn = scoped.keys.contains { name in
            let lowered = name.lowercased()
            return vpnInterfacePrefixes.contains(where: lowered.hasPrefix)
        }
        let pacURL = (settings["ProxyAutoConfigURLString"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let proxy = isEnabled(settings["HTTPEnable"])
            || isEnabled(settings["HTTPSEnable"])
            || isEnabled(settings["ProxyAutoConfigEnable"])
            || !pacURL.isEmpty
        return ProxyFindings(vpnActive: vpn, proxyConfigured: proxy)
    }

    private static func isEnabled(_ value: Any?) -> Bool {
        switch value {
        case let number as NSNumber: number.intValue != 0
        case let string as String: string == "1" || string.lowercased() == "true"
        default: false
        }
    }
}

/// Maps network path facts to `connection_type`.
enum ConnectionClassifier {
    struct PathFacts: Sendable, Equatable {
        var satisfied: Bool
        var wifi = false
        var cellular = false
        var wiredEthernet = false
        var other = false
        var loopback = false
    }

    static func classify(_ facts: PathFacts) -> ConnectionType {
        guard facts.satisfied else { return .none }
        if facts.wifi { return .wifi }
        if facts.cellular { return .cellular }
        if facts.wiredEthernet { return .ethernet }
        if facts.other || facts.loopback { return .other }
        return .unknown
    }

    static func classify(_ path: NWPath) -> ConnectionType {
        classify(PathFacts(
            satisfied: path.status == .satisfied,
            wifi: path.usesInterfaceType(.wifi),
            cellular: path.usesInterfaceType(.cellular),
            wiredEthernet: path.usesInterfaceType(.wiredEthernet),
            other: path.usesInterfaceType(.other),
            loopback: path.usesInterfaceType(.loopback)
        ))
    }
}

/// One-shot `NWPathMonitor`: takes the first path update, then cancels the monitor.
enum PathMonitorProbe {
    static func currentConnectionType(timeout: TimeInterval = 1) async -> ConnectionType {
        let monitor = NWPathMonitor()
        let queue = DispatchQueue(label: "com.geoverify.sdk.path-monitor")
        let type = try? await withCancellableContinuation { (resume: @escaping @Sendable (Result<ConnectionType, Error>) -> Void) in
            monitor.pathUpdateHandler = { path in
                resume(.success(ConnectionClassifier.classify(path)))
            }
            monitor.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                resume(.success(.unknown))
            }
        }
        monitor.cancel()
        return type ?? .unknown
    }
}

enum SystemProxySettings {
    static func read() -> ProxyFindings {
        guard let unmanaged = CFNetworkCopySystemProxySettings() else {
            return ProxyFindings(vpnActive: nil, proxyConfigured: nil)
        }
        let settings = unmanaged.takeRetainedValue() as NSDictionary as? [String: Any]
        return ProxySettingsInterpreter.interpret(settings)
    }
}

struct LiveNetworkCollector: NetworkCollecting {
    var connectionType: @Sendable () async -> ConnectionType = { await PathMonitorProbe.currentConnectionType() }
    var proxyFindings: @Sendable () -> ProxyFindings = { SystemProxySettings.read() }

    func collect() async -> NetworkEvidence {
        async let type = connectionType()
        let findings = await runOffMain(proxyFindings)
        return .collected(
            connectionType: await type,
            vpnActive: findings.vpnActive,
            proxyConfigured: findings.proxyConfigured
        )
    }
}
