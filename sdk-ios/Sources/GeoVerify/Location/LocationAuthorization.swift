import Foundation

/// Location authorisation as the SDK sees it. The SDK reads it; it never requests it.
struct LocationAuthorizationSnapshot: Sendable, Equatable {
    enum Status: Sendable, Equatable {
        case notDetermined
        case restricted
        case denied
        case authorized
    }

    var status: Status
    /// `accuracyAuthorization == .reducedAccuracy` (user turned off Precise Location).
    var reducedAccuracy: Bool

    static let precise = LocationAuthorizationSnapshot(status: .authorized, reducedAccuracy: false)
    static let approximate = LocationAuthorizationSnapshot(status: .authorized, reducedAccuracy: true)

    var allowsCollection: Bool { status == .authorized }

    /// `location.permission` evidence value.
    var evidencePermission: LocationPermission {
        switch status {
        case .notDetermined: .notDetermined
        case .restricted: .restricted
        case .denied: .denied
        case .authorized: reducedAccuracy ? .approximate : .precise
        }
    }
}

/// Reads location services state and authorisation.
protocol LocationAuthorityProviding: Sendable {
    /// Whether location services are on device-wide. Implementations must not block the main thread.
    func servicesEnabled() async -> Bool
    func authorization() async -> LocationAuthorizationSnapshot
}
