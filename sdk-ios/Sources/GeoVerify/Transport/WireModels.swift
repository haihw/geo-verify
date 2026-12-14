import Foundation

// Request and response bodies of protocol v1. Receivers ignore unknown fields (protocol conventions),
// so every decoder here is lenient about extra keys.

enum ChallengePurpose: String, Sendable {
    case verification
    case appAttestRegistration = "app_attest_registration"
}

/// `POST /v1/challenges` body (protocol §4).
struct ChallengeRequestBody: Encodable, Sendable, Equatable {
    var purpose: String
    var platform: String
    var appId: String
    var installId: String
    var sdkVersion: String
    var verificationLevel: String
    /// The customer's one-time session value (`VerificationOptions.context`), echoed as the `ctx` claim.
    /// Verification challenges only; the key is omitted when `nil`.
    var context: String? = nil
    /// The customer's opaque account handle (`VerificationOptions.subject`), echoed as the `subj` claim.
    /// Verification challenges only; the key is omitted when `nil`.
    var subject: String? = nil

    enum CodingKeys: String, CodingKey {
        case purpose, platform
        case appId = "app_id"
        case installId = "install_id"
        case sdkVersion = "sdk_version"
        case verificationLevel = "verification_level"
        case context, subject
    }
}

/// `POST /v1/challenges` → `201` body.
struct ChallengeResponseBody: Decodable, Sendable {
    var challengeId: String
    var nonce: String
    var issuedAtMs: Double?
    var expiresAtMs: Double?
    var policy: PolicyWire?

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case nonce
        case issuedAtMs = "issued_at_ms"
        case expiresAtMs = "expires_at_ms"
        case policy
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        challengeId = try c.decode(String.self, forKey: .challengeId)
        nonce = try c.decode(String.self, forKey: .nonce)
        issuedAtMs = try? c.decodeIfPresent(Double.self, forKey: .issuedAtMs)
        expiresAtMs = try? c.decodeIfPresent(Double.self, forKey: .expiresAtMs)
        // A malformed policy must not fail the verification: fall back to local defaults.
        policy = try? c.decodeIfPresent(PolicyWire.self, forKey: .policy)
    }
}

/// `policy` object of a challenge. Every field is optional and type-tolerant.
struct PolicyWire: Decodable, Sendable {
    struct Location: Decodable, Sendable {
        var desiredAccuracyM: Double?
        var timeoutMs: Double?
        var maxFixAgeMs: Double?
        var maxFixes: Double?

        enum CodingKeys: String, CodingKey {
            case desiredAccuracyM = "desired_accuracy_m"
            case timeoutMs = "timeout_ms"
            case maxFixAgeMs = "max_fix_age_ms"
            case maxFixes = "max_fixes"
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            desiredAccuracyM = try? c.decodeIfPresent(Double.self, forKey: .desiredAccuracyM)
            timeoutMs = try? c.decodeIfPresent(Double.self, forKey: .timeoutMs)
            maxFixAgeMs = try? c.decodeIfPresent(Double.self, forKey: .maxFixAgeMs)
            maxFixes = try? c.decodeIfPresent(Double.self, forKey: .maxFixes)
        }
    }

    struct Motion: Decodable, Sendable {
        var enabled: Bool?
        var windowMs: Double?
        var sampleRateHz: Double?

        enum CodingKeys: String, CodingKey {
            case enabled
            case windowMs = "window_ms"
            case sampleRateHz = "sample_rate_hz"
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            enabled = try? c.decodeIfPresent(Bool.self, forKey: .enabled)
            windowMs = try? c.decodeIfPresent(Double.self, forKey: .windowMs)
            sampleRateHz = try? c.decodeIfPresent(Double.self, forKey: .sampleRateHz)
        }
    }

    struct Toggle: Decodable, Sendable {
        var enabled: Bool?

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: AnyKey.self)
            enabled = try? c.decodeIfPresent(Bool.self, forKey: AnyKey("enabled"))
        }
    }

    /// `policy.radio` (schema 1.2): `{ "enabled": bool, "max_wifi": 1–50, "max_cells": 1–16 }`. A field of the
    /// wrong type decodes as `nil`; `VerificationPolicy` then leaves radio collection off.
    struct Radio: Decodable, Sendable {
        var enabled: Bool?
        var maxWifi: Double?
        var maxCells: Double?

        enum CodingKeys: String, CodingKey {
            case enabled
            case maxWifi = "max_wifi"
            case maxCells = "max_cells"
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            enabled = try? c.decodeIfPresent(Bool.self, forKey: .enabled)
            maxWifi = try? c.decodeIfPresent(Double.self, forKey: .maxWifi)
            maxCells = try? c.decodeIfPresent(Double.self, forKey: .maxCells)
        }
    }

    var verificationLevel: String?
    var attestation: String?
    var location: Location?
    var motion: Motion?
    var network: Toggle?
    var integrityChecks: Toggle?
    var deviceCheck: Toggle?
    var radio: Radio?

    enum CodingKeys: String, CodingKey {
        case verificationLevel = "verification_level"
        case attestation, location, motion, network
        case integrityChecks = "integrity_checks"
        case deviceCheck = "device_check"
        case radio
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        verificationLevel = try? c.decodeIfPresent(String.self, forKey: .verificationLevel)
        attestation = try? c.decodeIfPresent(String.self, forKey: .attestation)
        location = try? c.decodeIfPresent(Location.self, forKey: .location)
        motion = try? c.decodeIfPresent(Motion.self, forKey: .motion)
        network = try? c.decodeIfPresent(Toggle.self, forKey: .network)
        integrityChecks = try? c.decodeIfPresent(Toggle.self, forKey: .integrityChecks)
        deviceCheck = try? c.decodeIfPresent(Toggle.self, forKey: .deviceCheck)
        radio = try? c.decodeIfPresent(Radio.self, forKey: .radio)
    }
}

struct AnyKey: CodingKey {
    var stringValue: String
    var intValue: Int? { nil }
    init(_ string: String) { stringValue = string }
    init?(stringValue: String) { self.stringValue = stringValue }
    init?(intValue: Int) { nil }
}

/// `POST /v1/attestations/apple` body (protocol §5).
struct AppAttestRegistrationBody: Encodable, Sendable {
    var challengeId: String
    var keyId: String
    var attestationObject: String

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case keyId = "key_id"
        case attestationObject = "attestation_object"
    }
}

/// `attestation` object of a verification submission (protocol §7).
struct AttestationWire: Codable, Sendable, Equatable {
    var provider: String
    var keyId: String?
    var assertion: String?
    var unavailableReason: String?

    enum CodingKeys: String, CodingKey {
        case provider
        case keyId = "key_id"
        case assertion
        case unavailableReason = "unavailable_reason"
    }
}

/// `POST /v1/verifications` body (protocol §7).
struct VerificationSubmissionBody: Encodable, Sendable {
    var challengeId: String
    /// base64url of the exact evidence bytes that were hashed into `request_hash`.
    var evidence: String
    var attestation: AttestationWire

    enum CodingKeys: String, CodingKey {
        case challengeId = "challenge_id"
        case evidence, attestation
    }
}

/// `POST /v1/verifications` → `200` body.
struct VerificationResponseBody: Decodable, Sendable {
    struct Location: Decodable, Sendable {
        var latitude: Double
        var longitude: Double
        var horizontalAccuracyM: Double
        var timestampMs: Double

        enum CodingKeys: String, CodingKey {
            case latitude, longitude
            case horizontalAccuracyM = "horizontal_accuracy_m"
            case timestampMs = "timestamp_ms"
        }
    }

    var verificationId: String
    var challengeId: String?
    var decision: String
    var reasons: [String]
    var assurance: String?
    var location: Location?
    var decisionToken: String
    /// `false` only when the App Attest key in the assertion is not registered with the backend (§7).
    var attestationKeyRegistered: Bool?

    enum CodingKeys: String, CodingKey {
        case verificationId = "verification_id"
        case challengeId = "challenge_id"
        case decision, reasons, assurance, location
        case decisionToken = "decision_token"
        case attestationKeyRegistered = "attestation_key_registered"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        verificationId = try c.decode(String.self, forKey: .verificationId)
        challengeId = try? c.decodeIfPresent(String.self, forKey: .challengeId)
        decision = try c.decode(String.self, forKey: .decision)
        reasons = try c.decodeIfPresent([String].self, forKey: .reasons) ?? []
        assurance = try? c.decodeIfPresent(String.self, forKey: .assurance)
        location = try? c.decodeIfPresent(Location.self, forKey: .location)
        decisionToken = try c.decode(String.self, forKey: .decisionToken)
        attestationKeyRegistered = try? c.decodeIfPresent(Bool.self, forKey: .attestationKeyRegistered)
    }
}

/// `{ "error": { "code": "…", "message": "…" } }`.
struct ErrorEnvelope: Decodable, Sendable {
    struct Body: Decodable, Sendable {
        var code: String?
    }

    var error: Body?
}

enum WireJSON {
    /// Deterministic output: sorted keys, unescaped slashes.
    static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
}
