import Foundation

/// A machine-readable reason attached to a ``VerificationResult``.
///
/// Reasons form an **open set**: the backend may add codes in any release, and
/// the SDK keeps a code it does not know as-is instead of failing. Compare
/// against the named constants, and treat any other code as "unknown, handle
/// generically" rather than as an error.
///
/// Codes produced by the backend come from protocol v1 §8 and are listed in
/// server order, most severe first. The SDK-local codes
/// (``sdkNotInitialized``, ``configurationInvalid``, ``networkUnavailable``,
/// ``timeout``, ``serviceUnavailable``, ``rateLimited``, ``cancelled``,
/// ``internalError``, and ``locationPermissionDenied`` /
/// ``locationServicesDisabled`` when detected on the device) appear only in
/// ``VerificationResult/unableToVerify(_:)`` results, which then have no
/// ``VerificationReceipt``.
///
/// - Important: A reason explains a decision; it is not a decision by itself.
///   Gate business actions on your own backend after it has verified the
///   ``VerificationReceipt/decisionToken``.
///
/// ```swift
/// if case .suspicious(let suspicious) = result,
///    suspicious.reasons.contains(.anonymizingNetwork) {
///     showVPNHint()
/// }
/// ```
public struct VerificationReason: Sendable, Hashable, CustomStringConvertible {
    /// The raw reason code, for example `"LOCATION_SIMULATED"`. Unknown codes are preserved exactly.
    public let code: String

    /// Creates a reason from a raw code.
    ///
    /// - Parameter code: The raw code. It is stored unchanged, so new server codes keep working.
    public init(code: String) {
        self.code = code
    }

    /// The raw ``code``.
    public var description: String { code }

    // MARK: Server decision reasons (protocol §8)

    /// The operating system flagged a fix as simulated or mocked. Typically `rejected`.
    public static let locationSimulated = VerificationReason(code: "LOCATION_SIMULATED")
    /// Fixes jump, repeat exactly, or carry implausible values. Typically `suspicious`.
    public static let locationInconsistent = VerificationReason(code: "LOCATION_INCONSISTENT")
    /// Movement since this device's previous verification is physically implausible. Typically `suspicious`.
    public static let impossibleTravel = VerificationReason(code: "IMPOSSIBLE_TRAVEL")
    /// IP geolocation is far from the reported location. Typically `suspicious`.
    public static let networkLocationMismatch = VerificationReason(code: "NETWORK_LOCATION_MISMATCH")
    /// A VPN, proxy, Tor or hosting network was detected. Typically `suspicious`.
    public static let anonymizingNetwork = VerificationReason(code: "ANONYMIZING_NETWORK")
    /// Jailbreak, emulator or hooking indicators, or a failed device verdict. `suspicious` or `rejected`.
    public static let deviceIntegrityCompromised = VerificationReason(code: "DEVICE_INTEGRITY_COMPROMISED")
    /// Apple-sourced device reputation: the device was flagged after an earlier hard-fraud rejection, or it has
    /// created unusually many App Attest keys. Typically `suspicious`.
    public static let deviceReputationRisk = VerificationReason(code: "DEVICE_REPUTATION_RISK")
    /// Attestation was invalid, or the app is not recognised. Typically `rejected`.
    public static let appIntegrityFailed = VerificationReason(code: "APP_INTEGRITY_FAILED")
    /// Device and fix clocks disagree with each other or with the server. Typically `suspicious`.
    public static let clockInconsistent = VerificationReason(code: "CLOCK_INCONSISTENT")
    /// Motion data contradicts the location timeline or looks synthetic. Typically `suspicious`.
    public static let sensorInconsistent = VerificationReason(code: "SENSOR_INCONSISTENT")
    /// The challenge is unknown or belongs to another tenant, app or platform. Typically `rejected`.
    public static let challengeInvalid = VerificationReason(code: "CHALLENGE_INVALID")
    /// The challenge expired before submission. The SDK restarts the flow once before returning this.
    public static let challengeExpired = VerificationReason(code: "CHALLENGE_EXPIRED")
    /// The challenge or attestation was already used. Typically `rejected`.
    public static let replayDetected = VerificationReason(code: "REPLAY_DETECTED")
    /// The evidence failed schema validation or its request binding. Typically `rejected`.
    public static let malformedEvidence = VerificationReason(code: "MALFORMED_EVIDENCE")
    /// Policy requires attestation and the device could not provide it. `unableToVerify`.
    public static let attestationUnavailable = VerificationReason(code: "ATTESTATION_UNAVAILABLE")
    /// No usable location fix. `unableToVerify`.
    public static let locationUnavailable = VerificationReason(code: "LOCATION_UNAVAILABLE")
    /// The user denied location access (or has not decided yet). `unableToVerify`; may be produced locally.
    public static let locationPermissionDenied = VerificationReason(code: "LOCATION_PERMISSION_DENIED")
    /// Location services are switched off on the device. `unableToVerify`; may be produced locally.
    public static let locationServicesDisabled = VerificationReason(code: "LOCATION_SERVICES_DISABLED")
    /// Only approximate location was granted and it is not accurate enough. `unableToVerify`.
    public static let preciseLocationRequired = VerificationReason(code: "PRECISE_LOCATION_REQUIRED")
    /// The best fix is less accurate than the policy allows. `unableToVerify`.
    public static let locationAccuracyInsufficient = VerificationReason(code: "LOCATION_ACCURACY_INSUFFICIENT")
    /// The newest fix is older than the policy allows. `unableToVerify`.
    public static let locationStale = VerificationReason(code: "LOCATION_STALE")

    // MARK: SDK-local reasons (no server decision, no receipt)

    /// ``GeoVerify/initialize(configuration:)`` has not been called.
    public static let sdkNotInitialized = VerificationReason(code: "SDK_NOT_INITIALIZED")
    /// The configuration is invalid (blank or secret client key, `http` URL for a non-loopback host,
    /// missing bundle identifier), or the backend refused the client key or app (HTTP 401/403).
    public static let configurationInvalid = VerificationReason(code: "CONFIGURATION_INVALID")
    /// The backend could not be reached after the bounded retries.
    public static let networkUnavailable = VerificationReason(code: "NETWORK_UNAVAILABLE")
    /// The call did not finish within ``VerificationOptions/timeout``.
    public static let timeout = VerificationReason(code: "TIMEOUT")
    /// The backend kept answering with server errors (HTTP 5xx) after the bounded retries.
    public static let serviceUnavailable = VerificationReason(code: "SERVICE_UNAVAILABLE")
    /// The backend rate-limited this app or device (HTTP 429). The SDK does not retry.
    public static let rateLimited = VerificationReason(code: "RATE_LIMITED")
    /// The verification was cancelled by the caller.
    public static let cancelled = VerificationReason(code: "CANCELLED")
    /// An unexpected failure, such as an undecodable backend response or an unknown decision.
    public static let internalError = VerificationReason(code: "INTERNAL_ERROR")
}
