import Foundation

/// The Wi-Fi network the device is associated with, as `NEHotspotNetwork.fetchCurrent` reports it.
///
/// The SSID is read only to honour the owner's `_nomap` opt-out. It never leaves `RadioCollector`: it is not part
/// of the evidence, and `description`, `debugDescription` and reflection redact it so it cannot reach a log.
struct CurrentWiFiNetwork: Sendable, Equatable {
    var ssid: String
    /// As the OS reports it; iOS can omit leading zeros (`a:2b:…`).
    var bssid: String
}

extension CurrentWiFiNetwork: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    var description: String { "CurrentWiFiNetwork(ssid: <redacted>, bssid: \(bssid))" }
    var debugDescription: String { description }
    var customMirror: Mirror {
        Mirror(self, children: ["ssid": "<redacted>", "bssid": bssid], displayStyle: .struct)
    }
}

/// `NEHotspotNetwork.fetchCurrent`, behind a protocol so tests can fake it.
protocol CurrentWiFiNetworkProviding: Sendable {
    /// False where `NEHotspotNetwork` does not exist (the macOS test host).
    var isSupported: Bool { get }
    /// The network the device is associated with, or `nil` when it is not on Wi-Fi or the app may not read it
    /// (no precise location authorization, or no Access Wi-Fi Information entitlement). Must throw
    /// `CancellationError` promptly when the task is cancelled, even if the underlying call cannot be cancelled.
    func fetchCurrent() async throws -> CurrentWiFiNetwork?
}

/// Turns what the OS reports into a `radio.wifi[]` item, or leaves it out (protocol §6.4).
enum WiFiAccessPointFilter {
    /// Lowercase, two hex digits per octet: `a:2B:3c:4d:5e:6f` → `0a:2b:3c:4d:5e:6f`. Anything other than exactly
    /// six `:`-separated octets of one or two ASCII hex digits is `nil`.
    static func normalizeBSSID(_ raw: String) -> String? {
        let parts = raw.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 6 else { return nil }
        var octets: [String] = []
        octets.reserveCapacity(6)
        for part in parts {
            guard (1...2).contains(part.unicodeScalars.count),
                  part.unicodeScalars.allSatisfy(isASCIIHexDigit)
            else { return nil }
            let lowered = part.lowercased()
            octets.append(lowered.count == 1 ? "0" + lowered : lowered)
        }
        return octets.joined(separator: ":")
    }

    /// The owner opted the network out of location databases: its SSID ends in `_nomap` (any case).
    static func isOptedOut(ssid: String) -> Bool {
        ssid.lowercased().hasSuffix("_nomap")
    }

    /// Addresses that do not identify a fixed access point: locally administered or multicast (randomized
    /// addresses and phone hotspots, which move; first octet `& 0x03 != 0`), and the all-zero and
    /// `02:00:00:00:00:00` placeholders. `bssid` must already be normalized.
    static func isExcluded(normalizedBSSID bssid: String) -> Bool {
        if bssid == "00:00:00:00:00:00" || bssid == "02:00:00:00:00:00" { return true }
        guard let first = UInt8(bssid.prefix(2), radix: 16) else { return true }
        return first & 0x03 != 0
    }

    /// The connected network as an evidence item, or `nil` when it must be left out. The SSID is only inspected.
    static func accessPoint(from network: CurrentWiFiNetwork) -> WifiAccessPoint? {
        guard !isOptedOut(ssid: network.ssid),
              let bssid = normalizeBSSID(network.bssid),
              !isExcluded(normalizedBSSID: bssid)
        else { return nil }
        return .connected(bssid: bssid)
    }

    private static func isASCIIHexDigit(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar {
        case "0"..."9", "a"..."f", "A"..."F": true
        default: false
        }
    }
}

/// Collects the `radio` evidence section (schema 1.2), only when the challenge policy asks for it.
///
/// On iOS the only Wi-Fi information an app can read is the access point it is connected to
/// (`NEHotspotNetwork.fetchCurrent`), and only with precise location authorization and the app's
/// `com.apple.developer.networking.wifi-info` entitlement. No API exposes cell identity, so `cells` is always empty.
///
/// - Policy off → `not_requested`; `NEHotspotNetwork` is not touched.
/// - `NEHotspotNetwork` unavailable (macOS test host) → `unavailable/unsupported`.
/// - Location permission not `precise` → `unavailable/permission_denied`, without asking.
/// - `fetchCurrent` returns `nil` (not on Wi-Fi, or the app lacks the entitlement, which cannot be read reliably at
///   run time) → `collected` with `wifi: []`.
/// - A network → one item with the normalized BSSID, `connected: true` and `null` signal, frequency and age; or
///   `wifi: []` when the network is left out (`_nomap` SSID, a locally administered, multicast or placeholder
///   BSSID, or a BSSID that does not parse).
/// - No answer within `timeout` → `unavailable/timeout`; any thrown error → `unavailable/error`.
/// - Task cancellation (the caller, or the overall `VerificationOptions.timeout`) ends it at once; a late callback
///   is ignored.
///
/// The SSID is never put in the evidence and never logged. Collection runs concurrently with the other collectors,
/// so it adds time only when `fetchCurrent` is still pending after they are done, and never more than `timeout`.
struct RadioCollector: Sendable {
    let provider: any CurrentWiFiNetworkProviding
    /// Upper bound for the whole collection, in real time (like the overall bound, independent of the injected clock).
    var timeout: TimeInterval = 2

    func collect(policy: RadioPolicy, permission: LocationPermission) async -> RadioEvidence {
        guard policy.enabled else { return .notRequested }
        guard provider.isSupported else { return .unavailable(.unsupported) }
        guard permission == .precise else { return .unavailable(.permissionDenied) }
        if Task.isCancelled { return .unavailable(.error) }

        enum Outcome: Sendable {
            case network(CurrentWiFiNetwork?)
            case failed
            case timedOut
            case cancelled
        }

        let provider = self.provider
        let timeout = self.timeout
        let outcome = await withTaskGroup(of: Outcome.self) { group -> Outcome in
            group.addTask {
                do {
                    return .network(try await provider.fetchCurrent())
                } catch {
                    return Task.isCancelled ? .cancelled : .failed
                }
            }
            group.addTask {
                do {
                    try await Task.sleep(nanoseconds: Nanoseconds.from(seconds: timeout))
                    return .timedOut
                } catch {
                    return .cancelled
                }
            }
            var result = Outcome.cancelled
            race: while let next = await group.next() {
                switch next {
                case .cancelled:
                    continue race
                case .network, .failed, .timedOut:
                    result = next
                    break race
                }
            }
            // Cancels the loser; the group then waits for it, and a pending fetchCurrent returns at once.
            group.cancelAll()
            return result
        }

        switch outcome {
        case .network(let network):
            let items = network.flatMap(WiFiAccessPointFilter.accessPoint(from:)).map { [$0] } ?? []
            return .collected(wifi: Array(items.prefix(policy.maxWifi)))
        case .failed:
            return .unavailable(.error)
        case .timedOut:
            return .unavailable(.timeout)
        case .cancelled:
            // The verification was cancelled; this section is discarded with the rest of the evidence.
            return .unavailable(.error)
        }
    }
}
