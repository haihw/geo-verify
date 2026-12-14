import Foundation

/// The outcome of ``GeoVerify/verifyLocation(options:)``.
///
/// Every outcome, including failures such as a missing permission or no network,
/// is a `VerificationResult`; the SDK never throws for an expected failure.
///
/// The decision shown to the app is a **convenience**. A modified app can show
/// itself any result it likes, but it cannot forge the signed
/// ``VerificationReceipt/decisionToken``. Forward ``receipt`` to your backend and
/// gate business actions there.
///
/// - Important: ``verified(_:)`` means the backend found sufficient, consistent
///   evidence under the effective policy. It is **not** proof that the device is
///   physically at the reported coordinates; nothing running on a phone can prove that.
///
/// ```swift
/// switch await GeoVerify.verifyLocation() {
/// case .verified(let location):
///     try await myBackend.confirm(token: location.receipt.decisionToken)
/// case .suspicious(let suspicious):
///     askForAdditionalVerification(suspicious.reasons)
/// case .rejected(let rejected):
///     showBlocked(rejected.reason)
/// case .unableToVerify(let unable):
///     applyOfflinePolicy(unable.reason)   // not a fraud verdict
/// }
/// ```
public enum VerificationResult: Sendable {
    /// The backend found sufficient, consistent evidence. Carries the location the decision applies to.
    case verified(VerifiedLocation)
    /// The evidence conflicts. Ask for more verification, or let your backend decide.
    case suspicious(SuspiciousVerification)
    /// A hard security failure or strong manipulation evidence.
    case rejected(RejectedVerification)
    /// Not enough evidence, unsupported device, no network, or the service is down.
    /// **Not** a fraud verdict: apply your own offline policy.
    case unableToVerify(UnableToVerify)

    /// The receipt to forward to your backend.
    ///
    /// `nil` only for results the SDK produced locally without a server decision
    /// (for example ``VerificationReason/networkUnavailable`` or ``VerificationReason/cancelled``).
    public var receipt: VerificationReceipt? {
        switch self {
        case .verified(let value): value.receipt
        case .suspicious(let value): value.receipt
        case .rejected(let value): value.receipt
        case .unableToVerify(let value): value.receipt
        }
    }
}

/// Proof of a server-side decision, to be checked by **your** backend.
///
/// Send ``decisionToken`` to your backend and verify it there: check the
/// Ed25519 signature against the JWKS at `GET /v1/keys`, then `aud`, `exp`,
/// and that `jti` has not been seen before. Alternatively, call
/// `GET /v1/verifications/{verificationId}` with your secret key.
///
/// - Important: Never unlock value on the device's word alone, and never put
///   your secret key (`sk_…`) in the app to verify the token on the device.
///
/// The decision token is a bearer credential (valid for 10 minutes), so it is
/// **redacted** from `description`, `debugDescription` and the reflection mirror:
/// `print(result)`, string interpolation, `dump(_:)` and crash reporters show
/// `decisionToken: <redacted>`. Read ``decisionToken`` explicitly to send it.
///
/// ```swift
/// if let receipt = result.receipt {
///     try await api.post("/checkin", body: ["decision_token": receipt.decisionToken])
/// }
/// ```
public struct VerificationReceipt: Sendable, Hashable {
    /// The backend's verification identifier (`ver_…`).
    public let verificationId: String
    /// The signed decision token (compact JWS, EdDSA). Opaque to the app.
    ///
    /// A bearer credential: send it to your backend and nowhere else. It is
    /// redacted from the receipt's descriptions and mirror, so printing or
    /// dumping a receipt or a ``VerificationResult`` never shows it.
    public let decisionToken: String

    /// Creates a receipt.
    ///
    /// - Parameters:
    ///   - verificationId: The backend's verification identifier.
    ///   - decisionToken: The signed decision token.
    public init(verificationId: String, decisionToken: String) {
        self.verificationId = verificationId
        self.decisionToken = decisionToken
    }
}

extension VerificationReceipt: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    /// `VerificationReceipt(verificationId: ver_…, decisionToken: <redacted>)`: never contains the token.
    public var description: String {
        "VerificationReceipt(verificationId: \(verificationId), decisionToken: <redacted>)"
    }

    /// Same as ``description``. Nested printing (for example `print(result)`) uses this, so it is redacted too.
    public var debugDescription: String { description }

    /// Keeps `dump` and other reflection-based output (crash reporters, debuggers) from showing the token.
    public var customMirror: Mirror {
        Mirror(self, children: ["verificationId": verificationId, "decisionToken": "<redacted>"], displayStyle: .struct)
    }
}

/// The payload of ``VerificationResult/verified(_:)``: the fix the decision applies to.
///
/// - Important: These are the coordinates the device reported and the backend accepted
///   under its policy. They are not independently proven to be the device's physical position.
public struct VerifiedLocation: Sendable, Equatable {
    /// Latitude in degrees (WGS 84).
    public let latitude: Double
    /// Longitude in degrees (WGS 84).
    public let longitude: Double
    /// Horizontal accuracy radius in metres.
    public let horizontalAccuracy: Double
    /// When the fix was taken (the fix's own timestamp).
    public let timestamp: Date
    /// The receipt to forward to your backend.
    public let receipt: VerificationReceipt

    init(latitude: Double, longitude: Double, horizontalAccuracy: Double, timestamp: Date, receipt: VerificationReceipt) {
        self.latitude = latitude
        self.longitude = longitude
        self.horizontalAccuracy = horizontalAccuracy
        self.timestamp = timestamp
        self.receipt = receipt
    }
}

/// A location the backend reports alongside a non-verified decision.
public struct ReportedLocation: Sendable, Equatable {
    /// Latitude in degrees (WGS 84).
    public let latitude: Double
    /// Longitude in degrees (WGS 84).
    public let longitude: Double
    /// Horizontal accuracy radius in metres.
    public let horizontalAccuracy: Double
    /// When the fix was taken (the fix's own timestamp).
    public let timestamp: Date

    init(latitude: Double, longitude: Double, horizontalAccuracy: Double, timestamp: Date) {
        self.latitude = latitude
        self.longitude = longitude
        self.horizontalAccuracy = horizontalAccuracy
        self.timestamp = timestamp
    }
}

/// The payload of ``VerificationResult/suspicious(_:)``.
public struct SuspiciousVerification: Sendable, Equatable {
    /// Reasons in server order, most severe first. May contain codes this SDK version does not know.
    public let reasons: [VerificationReason]
    /// The fix the decision applies to, if the backend reported one.
    public let location: ReportedLocation?
    /// The receipt to forward to your backend.
    public let receipt: VerificationReceipt

    init(reasons: [VerificationReason], location: ReportedLocation?, receipt: VerificationReceipt) {
        self.reasons = reasons
        self.location = location
        self.receipt = receipt
    }
}

/// The payload of ``VerificationResult/rejected(_:)``.
public struct RejectedVerification: Sendable, Equatable {
    /// The primary reason: the first of ``reasons``.
    public let reason: VerificationReason
    /// All reasons in server order, most severe first.
    public let reasons: [VerificationReason]
    /// The receipt to forward to your backend.
    public let receipt: VerificationReceipt

    init(reason: VerificationReason, reasons: [VerificationReason], receipt: VerificationReceipt) {
        self.reason = reason
        self.reasons = reasons
        self.receipt = receipt
    }
}

/// The payload of ``VerificationResult/unableToVerify(_:)``.
///
/// Missing evidence, an unsupported device or an unreachable service is never a fraud verdict.
public struct UnableToVerify: Sendable, Equatable {
    /// The primary reason: the first of ``reasons``.
    public let reason: VerificationReason
    /// All reasons. For results produced locally this is `[reason]`.
    public let reasons: [VerificationReason]
    /// The receipt, or `nil` when the SDK produced the result locally without a server decision.
    public let receipt: VerificationReceipt?

    init(reason: VerificationReason, reasons: [VerificationReason], receipt: VerificationReceipt?) {
        self.reason = reason
        self.reasons = reasons
        self.receipt = receipt
    }
}

extension VerificationResult {
    /// An `unableToVerify` result produced on the device, without a server decision.
    static func local(_ reason: VerificationReason) -> VerificationResult {
        .unableToVerify(UnableToVerify(reason: reason, reasons: [reason], receipt: nil))
    }
}
