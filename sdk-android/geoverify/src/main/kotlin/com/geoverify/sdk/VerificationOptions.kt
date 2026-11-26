package com.geoverify.sdk

/**
 * Per-call options for [GeoVerify.verifyLocation].
 *
 * The timeout bounds the **whole** verification: the challenge request, evidence collection (location fixes,
 * motion window, attestation) and the submission, including retries and a challenge restart. When it elapses the
 * result is `UnableToVerify(TIMEOUT)` and all location and sensor listeners are released.
 *
 * Example:
 * ```kotlin
 * val result = GeoVerify.verifyLocation(VerificationOptions(timeoutMillis = 20_000))
 * ```
 *
 * @property timeoutMillis Overall time budget in milliseconds. Defaults to 15 000. Must be positive; a zero or
 *   negative value yields `UnableToVerify(CONFIGURATION_INVALID)`. The backend's location collection policy
 *   (typically up to 8 s for fixes) runs inside this budget, so values much below 10 s can end in `TIMEOUT` on
 *   devices that need a while to get a fix.
 */
public data class VerificationOptions(
    public val timeoutMillis: Long = 15_000,
)
