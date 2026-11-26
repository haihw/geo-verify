import Foundation

/// A handle to a verification started with
/// ``GeoVerify/verifyLocation(options:completion:)``.
///
/// Calling ``cancel()`` stops the verification: location updates and motion
/// sensors are stopped and the completion handler runs once, on the main queue,
/// with ``VerificationResult/unableToVerify(_:)`` and
/// ``VerificationReason/cancelled``. Cancelling after the completion handler has
/// run does nothing. Releasing the handle without calling `cancel()` does
/// **not** cancel the verification.
///
/// ```swift
/// let handle = GeoVerify.verifyLocation { result in render(result) }
/// // Later, for example when the screen goes away:
/// handle.cancel()
/// ```
public protocol GeoVerifyCancellable: Sendable {
    /// Cancels the verification if it is still running. Safe to call more than once, from any thread.
    func cancel()
}
