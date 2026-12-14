import Foundation

/// How the SDK treats App Attest for one verification (challenge `policy.attestation`).
enum AttestationMode: String, Sendable, Equatable {
    case required
    case preferred
    case disabled
}

struct LocationPolicy: Sendable, Equatable {
    var desiredAccuracyM: Double = 100
    var timeoutMs: Int = 8000
    var maxFixAgeMs: Int = 30_000
    var maxFixes: Int = 3
}

struct MotionPolicy: Sendable, Equatable {
    var enabled: Bool = true
    var windowMs: Int = 1000
    var sampleRateHz: Int = 50
}

/// `policy.radio` (evidence schema 1.2): whether to send the `radio` section, and at most how many access points
/// and cells. Off unless the backend asks for it.
struct RadioPolicy: Sendable, Equatable {
    static let wifiLimit = 1...50
    static let cellLimit = 1...16

    var enabled = false
    var maxWifi = RadioPolicy.wifiLimit.upperBound
    var maxCells = RadioPolicy.cellLimit.upperBound

    static let disabled = RadioPolicy()

    init() {}

    /// Clamps the limits to the ranges the protocol allows (§4).
    init(enabled: Bool, maxWifi: Int, maxCells: Int) {
        self.enabled = enabled
        self.maxWifi = min(max(maxWifi, Self.wifiLimit.lowerBound), Self.wifiLimit.upperBound)
        self.maxCells = min(max(maxCells, Self.cellLimit.lowerBound), Self.cellLimit.upperBound)
    }

    /// On only for a well-formed object: `enabled` exactly `true`, and `max_wifi` and `max_cells` both integers
    /// (clamped to 1–50 and 1–16). Anything else (absent, `null`, not an object, a missing, mistyped or fractional
    /// field) leaves radio off: the SDK collects access points only when the backend clearly asks for them.
    init(wire: PolicyWire.Radio?) {
        self.init()
        guard let wire, wire.enabled == true,
              let maxWifi = Self.clampedInt(wire.maxWifi, to: Self.wifiLimit),
              let maxCells = Self.clampedInt(wire.maxCells, to: Self.cellLimit)
        else { return }
        self.init(enabled: true, maxWifi: maxWifi, maxCells: maxCells)
    }

    private static func clampedInt(_ value: Double?, to range: ClosedRange<Int>) -> Int? {
        guard let value, value.isFinite, value == value.rounded() else { return nil }
        let clamped = min(max(value, Double(range.lowerBound)), Double(range.upperBound))
        return Int(clamped)
    }
}

/// The remote configuration delivered with each challenge (protocol §4). It replaces the
/// SDK's local defaults for that verification, so operators can tighten collection without
/// an app release. Missing or invalid fields fall back to the defaults; values are clamped to
/// the ranges the evidence schema allows.
struct VerificationPolicy: Sendable, Equatable {
    var verificationLevel: String?
    var attestation: AttestationMode = .preferred
    var location = LocationPolicy()
    var motion = MotionPolicy()
    var networkEnabled = true
    var integrityEnabled = true
    /// `policy.device_check.enabled`: send a DeviceCheck device token (evidence schema 1.1). Off unless the
    /// backend asks for it; an absent or malformed `device_check` object leaves it off.
    var deviceCheckEnabled = false
    /// `policy.radio`: send nearby Wi-Fi access points (evidence schema 1.2). Off unless the backend asks for it;
    /// an absent or malformed `radio` object leaves it off.
    var radio = RadioPolicy.disabled

    static let defaults = VerificationPolicy()

    init() {}

    init(wire: PolicyWire?) {
        self.init()
        guard let wire else { return }
        verificationLevel = wire.verificationLevel
        if let raw = wire.attestation {
            // An unknown mode must not silently disable attestation: treat it as "preferred".
            attestation = AttestationMode(rawValue: raw) ?? .preferred
        }
        if let loc = wire.location {
            if let value = loc.desiredAccuracyM, value.isFinite, value > 0 {
                location.desiredAccuracyM = min(value, 1_000_000)
            }
            if let value = Self.int(loc.timeoutMs), value >= 0 {
                location.timeoutMs = min(value, 60_000)
            }
            if let value = Self.int(loc.maxFixAgeMs), value >= 0 {
                location.maxFixAgeMs = min(value, 86_400_000)
            }
            if let value = Self.int(loc.maxFixes) {
                location.maxFixes = min(max(value, 1), 20)
            }
        }
        if let mot = wire.motion {
            if let enabled = mot.enabled { motion.enabled = enabled }
            if let value = Self.int(mot.windowMs), value >= 0 {
                motion.windowMs = min(value, 60_000)
            }
            if let value = Self.int(mot.sampleRateHz) {
                motion.sampleRateHz = min(max(value, 1), 100)
            }
        }
        if let enabled = wire.network?.enabled { networkEnabled = enabled }
        if let enabled = wire.integrityChecks?.enabled { integrityEnabled = enabled }
        if let enabled = wire.deviceCheck?.enabled { deviceCheckEnabled = enabled }
        radio = RadioPolicy(wire: wire.radio)
    }

    private static func int(_ value: Double?) -> Int? {
        guard let value, value.isFinite, abs(value) < 1e12 else { return nil }
        return Int(value.rounded())
    }
}
