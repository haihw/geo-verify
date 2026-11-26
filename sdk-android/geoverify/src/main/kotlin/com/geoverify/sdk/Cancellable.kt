package com.geoverify.sdk

/**
 * Handle returned by the callback form of [GeoVerify.verifyLocation].
 *
 * Calling [cancel] stops the verification: location updates and sensor listeners are released and any network
 * request in flight is aborted. If the callback has not run yet, it runs exactly once, on the main thread, with
 * `UnableToVerify(CANCELLED)`. If it already ran, [cancel] does nothing. [cancel] is idempotent and thread-safe.
 *
 * Example:
 * ```kotlin
 * private var verification: Cancellable? = null
 *
 * override fun onStart() {
 *     super.onStart()
 *     verification = GeoVerify.verifyLocation { result -> render(result) }
 * }
 *
 * override fun onStop() {
 *     verification?.cancel()
 *     super.onStop()
 * }
 * ```
 */
public fun interface Cancellable {
    /** Cancels the operation. Safe to call more than once and from any thread. */
    public fun cancel()
}
