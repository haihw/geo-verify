import Foundation

// Evidence document, schema 1.2 (protocol §6, schema/evidence-v1.schema.json). 1.1 added the optional
// `device_check` section and 1.2 the optional `radio` section (protocol §11: a minor bump only adds optional
// fields). The iOS SDK always sends both, as `not_requested` when the challenge policy leaves them off.
//
// Encoding rules:
// - keys are snake_case;
// - unknown values are encoded as explicit `null` (never `false`), matching the samples in
//   test-vectors/evidence/;
// - a section that is `unavailable` carries only `status` and `reason` (location also carries
//   `permission` and an empty `fixes`); a `not_requested` section carries only `status`.

enum SectionStatus: String, Codable, Sendable, Equatable {
    case collected
    case unavailable
    case notRequested = "not_requested"
}

/// Why a section is `unavailable`. Unavailable is never negative evidence.
enum EvidenceReason: String, Codable, Sendable, Equatable {
    case permissionDenied = "permission_denied"
    case servicesDisabled = "services_disabled"
    case timeout
    case unsupported
    case restricted
    case error
}

enum LocationPermission: String, Codable, Sendable, Equatable {
    case precise
    case approximate
    case denied
    case notDetermined = "not_determined"
    case restricted
    case unknown
}

/// One location fix (`location.fixes[]`).
struct LocationFix: Codable, Sendable, Equatable {
    var latitude: Double
    var longitude: Double
    var horizontalAccuracyM: Double
    var altitudeM: Double?
    var verticalAccuracyM: Double?
    var speedMps: Double?
    var speedAccuracyMps: Double?
    var courseDeg: Double?
    var courseAccuracyDeg: Double?
    /// The fix's own wall-clock timestamp.
    var timestampMs: Int64
    /// Age at `collected_at_ms`; filled in when the document is assembled.
    var ageMs: Int64?
    var provider: String = "core_location"
    var simulated: Bool?
    var fromAccessory: Bool?

    enum CodingKeys: String, CodingKey {
        case latitude, longitude
        case horizontalAccuracyM = "horizontal_accuracy_m"
        case altitudeM = "altitude_m"
        case verticalAccuracyM = "vertical_accuracy_m"
        case speedMps = "speed_mps"
        case speedAccuracyMps = "speed_accuracy_mps"
        case courseDeg = "course_deg"
        case courseAccuracyDeg = "course_accuracy_deg"
        case timestampMs = "timestamp_ms"
        case ageMs = "age_ms"
        case provider, simulated
        case fromAccessory = "from_accessory"
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(latitude, forKey: .latitude)
        try c.encode(longitude, forKey: .longitude)
        try c.encode(horizontalAccuracyM, forKey: .horizontalAccuracyM)
        try c.encode(altitudeM, forKey: .altitudeM)
        try c.encode(verticalAccuracyM, forKey: .verticalAccuracyM)
        try c.encode(speedMps, forKey: .speedMps)
        try c.encode(speedAccuracyMps, forKey: .speedAccuracyMps)
        try c.encode(courseDeg, forKey: .courseDeg)
        try c.encode(courseAccuracyDeg, forKey: .courseAccuracyDeg)
        try c.encode(timestampMs, forKey: .timestampMs)
        try c.encode(ageMs, forKey: .ageMs)
        try c.encode(provider, forKey: .provider)
        try c.encode(simulated, forKey: .simulated)
        try c.encode(fromAccessory, forKey: .fromAccessory)
    }
}

struct LocationEvidence: Encodable, Sendable, Equatable {
    var status: SectionStatus
    var reason: EvidenceReason?
    var permission: LocationPermission
    var fixes: [LocationFix]
    var localAnomalies: [String]

    enum CodingKeys: String, CodingKey {
        case status, reason, permission, fixes
        case localAnomalies = "local_anomalies"
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(status, forKey: .status)
        switch status {
        case .collected:
            try c.encode(permission, forKey: .permission)
            try c.encode(fixes, forKey: .fixes)
            try c.encode(localAnomalies, forKey: .localAnomalies)
        case .unavailable:
            try c.encode(reason, forKey: .reason)
            try c.encode(permission, forKey: .permission)
            try c.encode([LocationFix](), forKey: .fixes)
        case .notRequested:
            break
        }
    }
}

struct IntegrityEvidence: Encodable, Sendable, Equatable {
    var status: SectionStatus
    var reason: EvidenceReason?
    var indicators: [String]

    static let notRequested = IntegrityEvidence(status: .notRequested, reason: nil, indicators: [])
    static func unavailable(_ reason: EvidenceReason) -> IntegrityEvidence {
        IntegrityEvidence(status: .unavailable, reason: reason, indicators: [])
    }
    static func collected(_ indicators: [String]) -> IntegrityEvidence {
        IntegrityEvidence(status: .collected, reason: nil, indicators: Array(indicators.prefix(50)))
    }

    enum CodingKeys: String, CodingKey {
        case status, reason, indicators
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(status, forKey: .status)
        switch status {
        case .collected: try c.encode(indicators, forKey: .indicators)
        case .unavailable: try c.encode(reason, forKey: .reason)
        case .notRequested: break
        }
    }
}

enum ConnectionType: String, Codable, Sendable, Equatable {
    case wifi, cellular, ethernet, none, other, unknown
}

struct NetworkEvidence: Encodable, Sendable, Equatable {
    var status: SectionStatus
    var reason: EvidenceReason?
    var connectionType: ConnectionType
    var vpnActive: Bool?
    var proxyConfigured: Bool?
    /// Always `nil` on iOS: there is no reliable API (protocol §6).
    var carrierCountryISO: String?

    static let notRequested = NetworkEvidence(status: .notRequested, reason: nil, connectionType: .unknown)
    static func unavailable(_ reason: EvidenceReason) -> NetworkEvidence {
        NetworkEvidence(status: .unavailable, reason: reason, connectionType: .unknown)
    }
    static func collected(connectionType: ConnectionType, vpnActive: Bool?, proxyConfigured: Bool?) -> NetworkEvidence {
        NetworkEvidence(
            status: .collected, reason: nil, connectionType: connectionType,
            vpnActive: vpnActive, proxyConfigured: proxyConfigured, carrierCountryISO: nil
        )
    }

    enum CodingKeys: String, CodingKey {
        case status, reason
        case connectionType = "connection_type"
        case vpnActive = "vpn_active"
        case proxyConfigured = "proxy_configured"
        case carrierCountryISO = "carrier_country_iso"
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(status, forKey: .status)
        switch status {
        case .collected:
            try c.encode(connectionType, forKey: .connectionType)
            try c.encode(vpnActive, forKey: .vpnActive)
            try c.encode(proxyConfigured, forKey: .proxyConfigured)
            try c.encode(carrierCountryISO, forKey: .carrierCountryISO)
        case .unavailable:
            try c.encode(reason, forKey: .reason)
        case .notRequested:
            break
        }
    }
}

struct MotionEvidence: Encodable, Sendable, Equatable {
    var status: SectionStatus
    var reason: EvidenceReason?
    var windowMs: Int = 0
    var sampleCount: Int = 0
    var accelMagnitudeMean: Double?
    var accelMagnitudeStddev: Double?
    var gyroMagnitudeMean: Double?
    var gyroMagnitudeStddev: Double?

    static let notRequested = MotionEvidence(status: .notRequested, reason: nil)
    static func unavailable(_ reason: EvidenceReason) -> MotionEvidence {
        MotionEvidence(status: .unavailable, reason: reason)
    }

    enum CodingKeys: String, CodingKey {
        case status, reason
        case windowMs = "window_ms"
        case sampleCount = "sample_count"
        case accelMagnitudeMean = "accel_magnitude_mean"
        case accelMagnitudeStddev = "accel_magnitude_stddev"
        case gyroMagnitudeMean = "gyro_magnitude_mean"
        case gyroMagnitudeStddev = "gyro_magnitude_stddev"
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(status, forKey: .status)
        switch status {
        case .collected:
            try c.encode(windowMs, forKey: .windowMs)
            try c.encode(sampleCount, forKey: .sampleCount)
            try c.encode(accelMagnitudeMean, forKey: .accelMagnitudeMean)
            try c.encode(accelMagnitudeStddev, forKey: .accelMagnitudeStddev)
            try c.encode(gyroMagnitudeMean, forKey: .gyroMagnitudeMean)
            try c.encode(gyroMagnitudeStddev, forKey: .gyroMagnitudeStddev)
        case .unavailable:
            try c.encode(reason, forKey: .reason)
        case .notRequested:
            break
        }
    }
}

/// `device_check` (schema 1.1): a fresh DeviceCheck device token (`DCDevice.generateToken`), sent only when the
/// challenge policy asks for it. The backend forwards it to Apple to read and set the device's two DeviceCheck
/// bits. It is opaque and Apple-encrypted, not an identifier the backend can read.
///
/// The token is encoded as standard base64 (`Data.base64EncodedString()`), not base64url. It is never logged:
/// `description`, `debugDescription` and reflection redact it.
struct DeviceCheckEvidence: Encodable, Sendable, Equatable {
    var status: SectionStatus
    var reason: EvidenceReason?
    /// The raw token. Empty unless `status` is `collected`.
    var token = Data()

    static let notRequested = DeviceCheckEvidence(status: .notRequested, reason: nil)
    static func unavailable(_ reason: EvidenceReason) -> DeviceCheckEvidence {
        DeviceCheckEvidence(status: .unavailable, reason: reason)
    }
    static func collected(_ token: Data) -> DeviceCheckEvidence {
        DeviceCheckEvidence(status: .collected, reason: nil, token: token)
    }

    enum CodingKeys: String, CodingKey {
        case status, reason, token
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(status, forKey: .status)
        switch status {
        case .collected: try c.encode(token.base64EncodedString(), forKey: .token)
        case .unavailable: try c.encode(reason, forKey: .reason)
        case .notRequested: break
        }
    }
}

extension DeviceCheckEvidence: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    var description: String {
        switch status {
        case .collected: "device_check(collected, token: <redacted, \(token.count) bytes>)"
        case .unavailable: "device_check(unavailable, reason: \(reason?.rawValue ?? "nil"))"
        case .notRequested: "device_check(not_requested)"
        }
    }

    var debugDescription: String { description }

    /// Keeps `dump` and other reflection-based output from printing the token's bytes.
    var customMirror: Mirror {
        Mirror(self, children: ["status": status, "reason": reason as Any, "token": "<redacted>"], displayStyle: .struct)
    }
}

/// One Wi-Fi access point (`radio.wifi[]`, schema 1.2). Unknown values are explicit `null`.
///
/// On iOS only the connected access point is known, and only its BSSID: `rssi_dbm`, `frequency_mhz` and `age_ms`
/// are always `null`. There is deliberately no SSID field: network names are never sent.
struct WifiAccessPoint: Encodable, Sendable, Equatable {
    /// Lowercase, two hex digits per octet (`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`).
    var bssid: String
    var rssiDbm: Int?
    var frequencyMhz: Int?
    var connected: Bool
    var ageMs: Int64?

    /// The access point the device is associated with, as `NEHotspotNetwork` reports it.
    static func connected(bssid: String) -> WifiAccessPoint {
        WifiAccessPoint(bssid: bssid, rssiDbm: nil, frequencyMhz: nil, connected: true, ageMs: nil)
    }

    enum CodingKeys: String, CodingKey {
        case bssid
        case rssiDbm = "rssi_dbm"
        case frequencyMhz = "frequency_mhz"
        case connected
        case ageMs = "age_ms"
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(bssid, forKey: .bssid)
        try c.encode(rssiDbm, forKey: .rssiDbm)
        try c.encode(frequencyMhz, forKey: .frequencyMhz)
        try c.encode(connected, forKey: .connected)
        try c.encode(ageMs, forKey: .ageMs)
    }
}

/// `radio` (schema 1.2): the Wi-Fi access points and cell towers the device can see, which the backend compares
/// with the GPS fix (protocol §6.4). Sent as `collected` only when the challenge policy asks for it.
///
/// `cells` is always empty on iOS: no public API exposes cell identity. An empty `wifi` list (not on Wi-Fi, or the
/// app lacks the Wi-Fi information entitlement) is never negative evidence.
struct RadioEvidence: Encodable, Sendable, Equatable {
    /// `radio.wifi` holds at most 50 items.
    static let maxWifiItems = 50

    var status: SectionStatus
    var reason: EvidenceReason?
    /// Empty unless `status` is `collected`.
    var wifi: [WifiAccessPoint] = []

    static let notRequested = RadioEvidence(status: .notRequested, reason: nil)
    static func unavailable(_ reason: EvidenceReason) -> RadioEvidence {
        RadioEvidence(status: .unavailable, reason: reason)
    }
    static func collected(wifi: [WifiAccessPoint]) -> RadioEvidence {
        RadioEvidence(status: .collected, reason: nil, wifi: Array(wifi.prefix(maxWifiItems)))
    }

    enum CodingKeys: String, CodingKey {
        case status, reason, wifi, cells
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(status, forKey: .status)
        switch status {
        case .collected:
            try c.encode(wifi, forKey: .wifi)
            // No cell identity on iOS: always an empty list.
            try c.encode([WifiAccessPoint](), forKey: .cells)
        case .unavailable:
            try c.encode(reason, forKey: .reason)
        case .notRequested:
            break
        }
    }
}

struct SDKDescriptor: Encodable, Sendable, Equatable {
    var name: String
    var version: String
}

struct AppDescriptor: Encodable, Sendable, Equatable {
    var appId: String
    var appVersion: String?

    enum CodingKeys: String, CodingKey {
        case appId = "app_id"
        case appVersion = "app_version"
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(appId, forKey: .appId)
        try c.encode(appVersion, forKey: .appVersion)
    }
}

struct DeviceDescriptor: Encodable, Sendable, Equatable {
    var installId: String
    var osName: String
    var osVersion: String
    var model: String?
    var utcOffsetMinutes: Int?

    enum CodingKeys: String, CodingKey {
        case installId = "install_id"
        case osName = "os_name"
        case osVersion = "os_version"
        case model
        case utcOffsetMinutes = "utc_offset_minutes"
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(installId, forKey: .installId)
        try c.encode(osName, forKey: .osName)
        try c.encode(osVersion, forKey: .osVersion)
        try c.encode(model, forKey: .model)
        try c.encode(utcOffsetMinutes, forKey: .utcOffsetMinutes)
    }
}

/// The evidence document. Serialised exactly once per attempt; those bytes are hashed and sent.
struct EvidenceDocument: Encodable, Sendable, Equatable {
    var schemaVersion: String = SDKInfo.schemaVersion
    var challengeId: String
    var platform: String = SDKInfo.platform
    var sdk = SDKDescriptor(name: SDKInfo.name, version: SDKInfo.version)
    var app: AppDescriptor
    var device: DeviceDescriptor
    var collectedAtMs: Int64
    var collectionDurationMs: Int64?
    var location: LocationEvidence
    var integrity: IntegrityEvidence
    var network: NetworkEvidence
    var motion: MotionEvidence
    var deviceCheck: DeviceCheckEvidence
    var radio: RadioEvidence

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case challengeId = "challenge_id"
        case platform, sdk, app, device
        case collectedAtMs = "collected_at_ms"
        case collectionDurationMs = "collection_duration_ms"
        case location, integrity, network, motion
        case deviceCheck = "device_check"
        case radio
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaVersion, forKey: .schemaVersion)
        try c.encode(challengeId, forKey: .challengeId)
        try c.encode(platform, forKey: .platform)
        try c.encode(sdk, forKey: .sdk)
        try c.encode(app, forKey: .app)
        try c.encode(device, forKey: .device)
        try c.encode(collectedAtMs, forKey: .collectedAtMs)
        try c.encode(collectionDurationMs, forKey: .collectionDurationMs)
        try c.encode(location, forKey: .location)
        try c.encode(integrity, forKey: .integrity)
        try c.encode(network, forKey: .network)
        try c.encode(motion, forKey: .motion)
        try c.encode(deviceCheck, forKey: .deviceCheck)
        try c.encode(radio, forKey: .radio)
    }
}
