import Foundation
#if os(iOS) && canImport(NetworkExtension)
import NetworkExtension
#endif

/// Production `CurrentWiFiNetworkProviding` over `NEHotspotNetwork.fetchCurrent` (iOS 14+).
///
/// `fetchCurrent` answers with `nil` unless the app has precise location authorization and the
/// `com.apple.developer.networking.wifi-info` entitlement (Access Wi-Fi Information), and when the device is not on
/// Wi-Fi. It cannot be cancelled; it is raced against task cancellation so a cancelled or timed-out collection
/// returns promptly (a late callback is ignored). `NEHotspotNetwork` does not exist on macOS, where this provider
/// reports itself unsupported.
struct HotspotNetworkProvider: CurrentWiFiNetworkProviding {
    var isSupported: Bool {
        #if os(iOS) && canImport(NetworkExtension)
        true
        #else
        false
        #endif
    }

    func fetchCurrent() async throws -> CurrentWiFiNetwork? {
        #if os(iOS) && canImport(NetworkExtension)
        try await withCancellableContinuation { resume in
            // The handler runs on the main queue. Only the two strings leave it; the SSID is used for the `_nomap`
            // opt-out and dropped by `RadioCollector`.
            NEHotspotNetwork.fetchCurrent { network in
                resume(.success(network.map { CurrentWiFiNetwork(ssid: $0.ssid, bssid: $0.bssid) }))
            }
        }
        #else
        nil
        #endif
    }
}
