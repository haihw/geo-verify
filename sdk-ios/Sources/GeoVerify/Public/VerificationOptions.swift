import Foundation

/// Per-call options for ``GeoVerify/verifyLocation(options:)``.
///
/// ```swift
/// let result = await GeoVerify.verifyLocation(options: VerificationOptions(timeout: 20))
/// ```
public struct VerificationOptions: Sendable, Equatable {
    /// The upper bound, in seconds, for the whole call: challenge, evidence collection,
    /// attestation, submission, retries and the one automatic restart after an expired challenge.
    ///
    /// When it elapses the call returns ``VerificationResult/unableToVerify(_:)`` with
    /// ``VerificationReason/timeout`` and stops all sensors. Zero or a negative value times
    /// out immediately; a non-finite value uses the default of 15 seconds.
    public let timeout: TimeInterval

    /// Creates options.
    ///
    /// - Parameter timeout: The bound for the whole call, in seconds. Defaults to 15.
    public init(timeout: TimeInterval = 15) {
        self.timeout = timeout
    }

    /// The timeout actually applied: NaN or infinity → 15 s, capped at one hour.
    var effectiveTimeout: TimeInterval {
        guard timeout.isFinite else { return 15 }
        return min(max(timeout, 0), 3600)
    }
}
