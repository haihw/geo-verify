package com.geoverify.sdk

import android.content.Context
import com.geoverify.sdk.internal.core.AndroidDependencies
import com.geoverify.sdk.internal.core.AndroidMainExecutor
import com.geoverify.sdk.internal.core.CallbackBridge
import com.geoverify.sdk.internal.core.Dependencies
import com.geoverify.sdk.internal.core.ResultMapper
import com.geoverify.sdk.internal.core.SdkRuntime

/**
 * Entry point of the GeoVerify location-verification SDK.
 *
 * The SDK collects evidence about the device's reported location (location fixes, supplementary device
 * integrity indicators, network type and VPN/proxy hints, motion sensor aggregates), binds it to a short-lived
 * server challenge, attests it with Play Integrity when configured, and asks the GeoVerify backend for a decision.
 *
 * Typical use:
 * ```kotlin
 * // Application.onCreate
 * GeoVerify.initialize(
 *     this,
 *     GeoVerifyConfiguration(
 *         clientKey = "pk_live_…",
 *         environment = Environment.PRODUCTION,
 *         verificationLevel = VerificationLevel.HIGH,
 *         playIntegrityCloudProjectNumber = 123456789012L,
 *     ),
 * )
 *
 * // In a coroutine, after the app obtained location permission
 * when (val result = GeoVerify.verifyLocation()) {
 *     is VerificationResult.Verified -> myBackend.confirm(result.receipt.decisionToken)
 *     is VerificationResult.Suspicious -> askForMoreVerification(result.reasons)
 *     is VerificationResult.Rejected -> showRejected(result.reason)
 *     is VerificationResult.UnableToVerify -> showRetry(result.reason)
 * }
 * ```
 *
 * Permissions: the app declares and requests `ACCESS_FINE_LOCATION` (and `ACCESS_COARSE_LOCATION`). The SDK
 * declares only `INTERNET` and `ACCESS_NETWORK_STATE` and never shows a prompt.
 *
 * Platform limitations: on devices without Google Play services the SDK uses the platform LocationManager and
 * cannot attest (reduced assurance); tenants at the high level typically get `UnableToVerify(ATTESTATION_UNAVAILABLE)`
 * there. Location and sensors are used only while a verification runs; there is no background collection.
 *
 * Security: no client-side signal proves physical location. `Verified` means the backend found sufficient,
 * consistent evidence, nothing more. Play Integrity attests app and device integrity, not location;
 * `Location.isMock()` is easily bypassed on its own; root and emulator checks are supplementary. Always gate
 * business actions on your backend after verifying the signed decision token from [VerificationResult.receipt].
 */
public object GeoVerify {

    @Volatile private var runtime: SdkRuntime? = null

    /**
     * Initialises the SDK, or replaces the configuration for later verifications if called again. Call it once
     * from `Application.onCreate` (any thread).
     *
     * Does not throw and does no blocking I/O on the calling thread. The install ID is read and, when
     * [GeoVerifyConfiguration.playIntegrityCloudProjectNumber] is set, the Play Integrity Standard API token
     * provider is prepared in the background, so the first verification does not pay for it. Verifications already
     * running keep the configuration they started with.
     *
     * An invalid configuration (blank or secret client key, non-HTTPS custom URL other than loopback `http`,
     * non-positive project number) is not an exception: every later [verifyLocation] returns
     * `UnableToVerify(CONFIGURATION_INVALID)`.
     *
     * Example:
     * ```kotlin
     * class App : Application() {
     *     override fun onCreate() {
     *         super.onCreate()
     *         GeoVerify.initialize(this, GeoVerifyConfiguration(clientKey = "pk_live_…"))
     *     }
     * }
     * ```
     *
     * @param context Any context; the SDK keeps only the application context.
     * @param configuration Client key, environment, verification level and optional Play Integrity project number.
     */
    @JvmStatic
    public fun initialize(context: Context, configuration: GeoVerifyConfiguration) {
        val appContext = context.applicationContext ?: context
        install(configuration, AndroidDependencies.create(appContext, configuration))
    }

    /**
     * Verifies the device's location with the backend and returns the outcome. Suspends until the verification
     * finishes, at most [VerificationOptions.timeoutMillis] (default 15 s).
     *
     * Runs off the main thread internally, so it is safe to call from `Dispatchers.Main`. Every expected outcome is a
     * [VerificationResult]; nothing is thrown for failures. Local results without a server decision:
     * `SDK_NOT_INITIALIZED`, `CONFIGURATION_INVALID`, `LOCATION_PERMISSION_DENIED`, `LOCATION_SERVICES_DISABLED`
     * (both detected before contacting the backend), `NETWORK_UNAVAILABLE`, `SERVICE_UNAVAILABLE`, `RATE_LIMITED`,
     * `TIMEOUT`, `INTERNAL_ERROR`.
     *
     * Cancellation: cancelling the calling coroutine cancels the verification, releases location and sensor
     * listeners, aborts network requests and throws [kotlin.coroutines.cancellation.CancellationException], per
     * Kotlin convention. Do not catch and ignore it.
     *
     * Concurrent calls are allowed; each runs its own flow with its own challenge.
     *
     * Permissions: `ACCESS_FINE_LOCATION` (precise) or `ACCESS_COARSE_LOCATION` (approximate; often not accurate
     * enough, leading to `PRECISE_LOCATION_REQUIRED`) must be granted by the app beforehand.
     *
     * Example:
     * ```kotlin
     * lifecycleScope.launch {
     *     val result = GeoVerify.verifyLocation(VerificationOptions(timeoutMillis = 15_000))
     *     result.receipt?.let { myBackend.confirm(it.verificationId, it.decisionToken) }
     * }
     * ```
     *
     * @param options Per-call options (overall timeout; optional `context` and `subject` binding the decision
     *   token to your user, see [VerificationOptions]).
     * @return The verification outcome. Forward its receipt's decision token to your backend before acting on it.
     */
    public suspend fun verifyLocation(options: VerificationOptions = VerificationOptions()): VerificationResult {
        val current = runtime ?: return ResultMapper.local(VerificationReason.SDK_NOT_INITIALIZED)
        return current.verify(options)
    }

    /**
     * Callback form of [verifyLocation] for code that does not use coroutines (including Java).
     *
     * [callback] is called **exactly once, on the main thread**, with the outcome. If [Cancellable.cancel] is
     * called first, it is called once with `UnableToVerify(CANCELLED)` and the verification stops (listeners are
     * released, requests aborted). The SDK holds [callback] until it has run, so cancel the handle when the screen
     * that owns it goes away.
     *
     * Example:
     * ```kotlin
     * val handle = GeoVerify.verifyLocation { result ->
     *     if (result is VerificationResult.Verified) sendToBackend(result.receipt.decisionToken)
     * }
     * // later, e.g. in onStop()
     * handle.cancel()
     * ```
     *
     * @param options Per-call options (overall timeout; optional `context` and `subject` binding the decision
     *   token to your user, see [VerificationOptions]).
     * @param callback Receives the result on the main thread.
     * @return A handle to cancel the verification.
     */
    @JvmStatic
    @JvmOverloads
    public fun verifyLocation(
        options: VerificationOptions = VerificationOptions(),
        callback: (VerificationResult) -> Unit,
    ): Cancellable {
        val current = runtime
        return current?.verify(options, callback)
            ?: CallbackBridge.launch(
                AndroidDependencies.processScope,
                AndroidMainExecutor,
                { ResultMapper.local(VerificationReason.SDK_NOT_INITIALIZED) },
                callback,
            )
    }

    /** Installs a runtime with the given dependencies (production wiring or test fakes). */
    internal fun install(configuration: GeoVerifyConfiguration, dependencies: Dependencies) {
        val next = SdkRuntime(configuration, dependencies)
        runtime = next
        next.start()
    }

    /** Test hook: back to the not-initialised state. */
    internal fun resetForTesting() {
        runtime = null
    }
}
