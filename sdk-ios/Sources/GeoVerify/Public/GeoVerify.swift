import Foundation

/// The GeoVerify SDK entry point.
///
/// GeoVerify collects location, device-integrity, network and motion evidence,
/// binds it to a short-lived server challenge with Apple App Attest where
/// available, and asks the GeoVerify backend for a decision. **The backend makes
/// the decision; the SDK never decides on the device.**
///
/// ## Setup
///
/// 1. Add `NSLocationWhenInUseUsageDescription` to your Info.plist and request
///    location authorisation yourself. The SDK never shows a permission prompt.
/// 2. Enable the App Attest capability
///    (`com.apple.developer.devicecheck.appattest-environment`). Without it the SDK
///    sends unattested evidence, which the backend may treat with reduced assurance.
/// 3. Call ``initialize(configuration:)`` once, early (for example in
///    `application(_:didFinishLaunchingWithOptions:)`).
///
/// ## Verifying
///
/// ```swift
/// GeoVerify.initialize(
///     configuration: GeoVerifyConfiguration(clientKey: "pk_live_…", environment: .production)
/// )
///
/// let result = await GeoVerify.verifyLocation()
/// if let token = result.receipt?.decisionToken {
///     try await myBackend.submit(decisionToken: token)   // gate the action there
/// }
/// ```
///
/// ## Security
///
/// - A verified result is not proof of physical location. GPS can be spoofed,
///   and App Attest proves only that a genuine instance of your app on a genuine
///   Apple device signed the request.
/// - Jailbreak and hooking checks are supplementary; a capable attacker can hide them.
/// - Always verify ``VerificationReceipt/decisionToken`` on your backend.
///
/// ## Threading and resources
///
/// No SDK work runs on the main thread except delivering completion handlers.
/// Location updates and sensors run only during a verification and are always
/// stopped when it finishes, fails, times out or is cancelled. Concurrent calls
/// are allowed; each runs its own flow.
public enum GeoVerify {
    /// Configures the SDK for later verifications.
    ///
    /// Does not throw, does not touch the network, and does no I/O beyond reading or
    /// creating the SDK's random install identifier (a UUID kept in the
    /// `com.geoverify.sdk` user-defaults suite; not a hardware identifier).
    /// Calling it again replaces the configuration for verifications started
    /// afterwards; verifications already running keep the configuration they started with.
    ///
    /// An invalid configuration is not an exception: every later
    /// ``verifyLocation(options:)`` returns ``VerificationResult/unableToVerify(_:)``
    /// with ``VerificationReason/configurationInvalid``.
    ///
    /// - Parameter configuration: Client key, environment and verification level.
    ///
    /// ```swift
    /// GeoVerify.initialize(
    ///     configuration: GeoVerifyConfiguration(
    ///         clientKey: "pk_live_…",
    ///         environment: .production,
    ///         verificationLevel: .high
    ///     )
    /// )
    /// ```
    public static func initialize(configuration: GeoVerifyConfiguration) {
        SDKRuntime.shared.initialize(configuration)
    }

    /// Verifies the device's location with the backend (Swift concurrency).
    ///
    /// The flow: request a challenge, collect evidence in parallel under the
    /// challenge's policy, bind the evidence to the challenge with an App Attest
    /// assertion, submit it, and map the backend's decision. If location
    /// permission is missing or location services are off, the call returns at
    /// once without contacting the backend.
    ///
    /// - Parameter options: Per-call options: the overall ``VerificationOptions/timeout``, and the
    ///   ``VerificationOptions/context`` and ``VerificationOptions/subject`` that bind the decision
    ///   token to your user's session and account.
    /// - Returns: The decision. Never throws: failures such as
    ///   ``VerificationReason/networkUnavailable``, ``VerificationReason/timeout`` or
    ///   ``VerificationReason/locationPermissionDenied`` are
    ///   ``VerificationResult/unableToVerify(_:)`` results. If the calling `Task` is
    ///   cancelled, returns ``VerificationResult/unableToVerify(_:)`` with
    ///   ``VerificationReason/cancelled`` after stopping all sensors.
    ///
    /// - Permissions: Requires When-In-Use (or Always) location authorisation, which
    ///   the app must request. With only approximate accuracy the backend usually returns
    ///   ``VerificationReason/preciseLocationRequired``. Motion sensors need no prompt.
    /// - Platform limitations: The SDK targets iOS 15+. In the iOS Simulator App Attest
    ///   is unsupported and the evidence carries an `emulator.simulator` indicator.
    ///   On macOS (supported only for running tests) motion, integrity checks and
    ///   App Attest report "unsupported".
    /// - Security: The result is a convenience for the UI. Forward
    ///   ``VerificationResult/receipt`` to your backend and verify the token there.
    ///
    /// ```swift
    /// let task = Task {
    ///     let result = await GeoVerify.verifyLocation(options: VerificationOptions(timeout: 15))
    ///     handle(result)
    /// }
    /// // task.cancel() stops the verification and yields CANCELLED.
    /// ```
    public static func verifyLocation(
        options: VerificationOptions = VerificationOptions()
    ) async -> VerificationResult {
        await SDKRuntime.shared.verify(options: options)
    }

    /// Verifies the device's location with the backend (completion handler).
    ///
    /// Behaves like ``verifyLocation(options:)``. The completion handler is called
    /// **exactly once, on the main queue**, including after ``GeoVerifyCancellable/cancel()``
    /// (then with ``VerificationReason/cancelled``).
    ///
    /// - Parameters:
    ///   - options: Per-call options: the overall ``VerificationOptions/timeout``, and the
    ///     ``VerificationOptions/context`` and ``VerificationOptions/subject`` that bind the decision
    ///     token to your user's session and account.
    ///   - completion: Receives the result on the main queue.
    /// - Returns: A handle that cancels the verification. Discarding it does not cancel.
    ///
    /// - Permissions: Same as ``verifyLocation(options:)``.
    /// - Security: Same as ``verifyLocation(options:)``: gate actions on your backend.
    ///
    /// ```swift
    /// let handle = GeoVerify.verifyLocation { result in
    ///     switch result {
    ///     case .verified(let location): self.confirm(location.receipt)
    ///     case .suspicious, .rejected, .unableToVerify: self.showFallback(result)
    ///     }
    /// }
    /// // handle.cancel()
    /// ```
    @discardableResult
    public static func verifyLocation(
        options: VerificationOptions = VerificationOptions(),
        completion: @escaping @MainActor @Sendable (VerificationResult) -> Void
    ) -> any GeoVerifyCancellable {
        SDKRuntime.shared.verify(options: options, completion: completion)
    }
}
