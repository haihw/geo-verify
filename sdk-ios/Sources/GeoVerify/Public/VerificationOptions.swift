import Foundation

/// Per-call options for ``GeoVerify/verifyLocation(options:)``.
///
/// ```swift
/// let result = await GeoVerify.verifyLocation(options: VerificationOptions(timeout: 20))
/// ```
///
/// ## Binding the verification to your user
///
/// Without ``context`` and ``subject`` a decision token proves only that *some* device passed, so a token
/// produced by someone at the location could be handed to another account. Ask your backend for both
/// values before verifying and pass them here. The backend echoes them in the signed decision token as
/// the claims `ctx` and `subj`; your backend then accepts the token only if `ctx` is the one-time value it
/// issued for this session (and marks it used) and `subj` is the logged-in user's handle.
///
/// ```swift
/// let binding = try await myBackend.verificationBinding()   // issued for the logged-in session
/// let result = await GeoVerify.verifyLocation(options: VerificationOptions(
///     context: binding.context,
///     subject: binding.subject
/// ))
/// ```
///
/// Each value, when set, must be 1 to 128 ASCII characters from `A–Z a–z 0–9 . _ ~ : -`. Any other value
/// makes the call return ``VerificationResult/unableToVerify(_:)`` with
/// ``VerificationReason/configurationInvalid`` without contacting the backend.
///
/// The result on the device stays display-only: the binding is checked on your backend, never in the app.
public struct VerificationOptions: Sendable, Equatable {
    /// The upper bound, in seconds, for the whole call: challenge, evidence collection,
    /// attestation, submission, retries and the one automatic restart after an expired challenge.
    ///
    /// When it elapses the call returns ``VerificationResult/unableToVerify(_:)`` with
    /// ``VerificationReason/timeout`` and stops all sensors. Zero or a negative value times
    /// out immediately; a non-finite value uses the default of 15 seconds.
    public let timeout: TimeInterval

    /// A one-time value from your backend, bound to the user's session, or `nil`.
    ///
    /// Sent with the challenge request and echoed in the signed decision token as the `ctx` claim. Your
    /// backend accepts the token only if `ctx` equals the value it issued for this session, then marks
    /// that value used, so a token cannot be replayed or moved to another session. Issue a fresh value
    /// for every verification.
    ///
    /// 1 to 128 ASCII characters from `A–Z a–z 0–9 . _ ~ : -`; anything else yields
    /// ``VerificationReason/configurationInvalid`` without a network call. If your tenant requires a
    /// context and this is `nil`, the call also returns ``VerificationReason/configurationInvalid``.
    public let context: String?

    /// An opaque, stable handle for the user's account, or `nil`.
    ///
    /// Echoed in the signed decision token as the `subj` claim, which your backend compares with the
    /// logged-in user's handle, and used by the backend for account-level history. Derive it on your
    /// backend, for example as the base64url of an HMAC-SHA256 of the user ID under a key only your
    /// backend knows. **Never pass a raw user ID or an email address.**
    ///
    /// 1 to 128 ASCII characters from `A–Z a–z 0–9 . _ ~ : -`; anything else yields
    /// ``VerificationReason/configurationInvalid`` without a network call.
    public let subject: String?

    /// Creates options.
    ///
    /// - Parameters:
    ///   - timeout: The bound for the whole call, in seconds. Defaults to 15.
    ///   - context: The one-time value your backend issued for this user's session (``context``).
    ///     Defaults to `nil`.
    ///   - subject: The opaque handle of the user's account (``subject``). Defaults to `nil`.
    public init(timeout: TimeInterval = 15, context: String? = nil, subject: String? = nil) {
        self.timeout = timeout
        self.context = context
        self.subject = subject
    }

    /// The timeout actually applied: NaN or infinity → 15 s, capped at one hour.
    var effectiveTimeout: TimeInterval {
        guard timeout.isFinite else { return 15 }
        return min(max(timeout, 0), 3600)
    }

    /// `context` and `subject` once both are valid (or absent); `nil` when either is malformed.
    var userBinding: UserBinding? {
        guard UserBinding.isValid(context), UserBinding.isValid(subject) else { return nil }
        return UserBinding(context: context, subject: subject)
    }
}

/// The customer's user binding sent with a verification challenge (`context`, `subject`), already validated.
struct UserBinding: Sendable, Equatable {
    var context: String?
    var subject: String?

    /// `nil`, or `^[A-Za-z0-9._~:-]{1,128}$` over ASCII. Checked on UTF-8 bytes, so every non-ASCII
    /// character (a byte ≥ 0x80) is rejected, including letters and digits of other scripts.
    static func isValid(_ value: String?) -> Bool {
        guard let value else { return true }
        let bytes = value.utf8
        guard (1...128).contains(bytes.count) else { return false }
        return bytes.allSatisfy(isAllowed)
    }

    private static func isAllowed(_ byte: UInt8) -> Bool {
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"),
             UInt8(ascii: "a")...UInt8(ascii: "z"),
             UInt8(ascii: "0")...UInt8(ascii: "9"),
             UInt8(ascii: "."), UInt8(ascii: "_"), UInt8(ascii: "~"), UInt8(ascii: ":"), UInt8(ascii: "-"):
            true
        default:
            false
        }
    }
}
