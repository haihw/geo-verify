import CoreLocation
import Foundation

/// Reads location services state and authorisation from Core Location.
struct CoreLocationAuthority: LocationAuthorityProviding {
    func servicesEnabled() async -> Bool {
        // Apple warns this class method can block; never call it on the main thread.
        await runOffMain { CLLocationManager.locationServicesEnabled() }
    }

    func authorization() async -> LocationAuthorizationSnapshot {
        await MainActor.run {
            let manager = CLLocationManager()
            return Self.snapshot(status: manager.authorizationStatus, accuracy: manager.accuracyAuthorization)
        }
    }

    static func snapshot(status: CLAuthorizationStatus, accuracy: CLAccuracyAuthorization) -> LocationAuthorizationSnapshot {
        let mapped: LocationAuthorizationSnapshot.Status
        switch status {
        case .notDetermined: mapped = .notDetermined
        case .restricted: mapped = .restricted
        case .denied: mapped = .denied
        case .authorizedAlways, .authorizedWhenInUse: mapped = .authorized
        @unknown default: mapped = .notDetermined
        }
        return LocationAuthorizationSnapshot(status: mapped, reducedAccuracy: accuracy == .reducedAccuracy)
    }
}

/// Maps a `CLLocation` to an evidence fix (protocol §6). Invalid values become `nil`;
/// a negative horizontal accuracy is kept here and the fix is dropped by `FixSanitizer`.
enum CoreLocationFixMapper {
    static func fix(from location: CLLocation) -> LocationFix {
        let verticalValid = location.verticalAccuracy >= 0
        let source = location.sourceInformation
        return LocationFix(
            latitude: location.coordinate.latitude,
            longitude: location.coordinate.longitude,
            horizontalAccuracyM: location.horizontalAccuracy,
            altitudeM: verticalValid ? location.altitude : nil,
            verticalAccuracyM: verticalValid ? location.verticalAccuracy : nil,
            speedMps: location.speed >= 0 ? location.speed : nil,
            speedAccuracyMps: location.speedAccuracy >= 0 ? location.speedAccuracy : nil,
            courseDeg: location.course >= 0 ? location.course : nil,
            courseAccuracyDeg: location.courseAccuracy >= 0 ? location.courseAccuracy : nil,
            timestampMs: location.timestamp.epochMilliseconds,
            ageMs: nil,
            provider: "core_location",
            // nil when the OS does not say (protocol: "null when the OS does not say").
            simulated: source?.isSimulatedBySoftware,
            fromAccessory: source?.isProducedByAccessory
        )
    }
}

/// Production `LocationUpdateSource`: a `CLLocationManager` created and driven on the main actor.
struct CoreLocationUpdateSource: LocationUpdateSource {
    func start(_ handler: @escaping @Sendable (LocationEvent) -> Void) async -> any LocationUpdateHandle {
        await MainActor.run {
            let session = CoreLocationUpdateSession(handler: handler)
            session.start()
            return CoreLocationUpdateHandle(session: session)
        }
    }
}

struct CoreLocationUpdateHandle: LocationUpdateHandle {
    let session: CoreLocationUpdateSession

    func stop() async {
        await session.stop()
    }
}

/// Owns one `CLLocationManager` for one collection. Created on the main actor so that delegate
/// callbacks arrive on the main run loop. The SDK never requests authorisation.
@MainActor
final class CoreLocationUpdateSession: NSObject, CLLocationManagerDelegate {
    private let manager = CLLocationManager()
    nonisolated private let handler: @Sendable (LocationEvent) -> Void
    private var running = false

    init(handler: @escaping @Sendable (LocationEvent) -> Void) {
        self.handler = handler
        super.init()
        manager.delegate = self
        manager.desiredAccuracy = kCLLocationAccuracyBest
        manager.distanceFilter = kCLDistanceFilterNone
    }

    func start() {
        guard !running else { return }
        running = true
        manager.startUpdatingLocation()
    }

    func stop() {
        guard running else { return }
        running = false
        manager.stopUpdatingLocation()
        manager.delegate = nil
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        handler(.fixes(locations.map(CoreLocationFixMapper.fix(from:))))
    }

    nonisolated func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        if let error = error as? CLError, error.code == .denied {
            handler(.denied)
        } else {
            handler(.failed)
        }
    }

    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        switch manager.authorizationStatus {
        case .denied, .restricted: handler(.denied)
        default: break
        }
    }
}
