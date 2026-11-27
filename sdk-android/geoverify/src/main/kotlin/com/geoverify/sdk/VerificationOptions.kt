package com.geoverify.sdk

/**
 * Per-call options for [GeoVerify.verifyLocation].
 *
 * The timeout bounds the **whole** verification: the challenge request, evidence collection (location fixes,
 * motion window, attestation) and the submission, including retries and a challenge restart. When it elapses the
 * result is `UnableToVerify(TIMEOUT)` and all location and sensor listeners are released.
 *
 * Binding to your user: pass a [context] your backend issued for the signed-in session and the account's
 * [subject]. The backend echoes them in the signed decision token (claims `ctx` and `subj`), so your backend can
 * refuse a token that was produced for another session or account (for example handed over by someone who is
 * physically at the location). Both are sent with the challenge request; neither changes what the device shows.
 * The decision on the device stays display-only: your backend checks `ctx` and `subj` in the token.
 *
 * Each value, when set, must match `[A-Za-z0-9._~:-]{1,128}` (URL-safe, e.g. base64url or hex). Otherwise the
 * verification returns `UnableToVerify(CONFIGURATION_INVALID)` without contacting the backend.
 *
 * Example:
 * ```kotlin
 * val binding = myBackend.startLocationCheck() // one-time value + account handle for this session
 * val result = GeoVerify.verifyLocation(
 *     VerificationOptions(timeoutMillis = 20_000, context = binding.context, subject = binding.subject),
 * )
 * ```
 *
 * @property timeoutMillis Overall time budget in milliseconds. Defaults to 15 000. Must be positive; a zero or
 *   negative value yields `UnableToVerify(CONFIGURATION_INVALID)`. The backend's location collection policy
 *   (typically up to 8 s for fixes) runs inside this budget, so values much below 10 s can end in `TIMEOUT` on
 *   devices that need a while to get a fix.
 * @property context One-time value from **your backend**, bound to the user's session (a fresh random nonce per
 *   verification attempt). Echoed in the decision token as `ctx`; your backend accepts the token only if `ctx`
 *   equals the value it issued for that session, then marks the value used. Null (the default) sends none; a
 *   tenant that requires a context then answers `UnableToVerify(CONFIGURATION_INVALID)`.
 * @property subject Opaque, stable handle of the signed-in account, such as an HMAC of your user ID computed on
 *   your backend. Never a raw user ID, email address or phone number. Echoed in the decision token as `subj`
 *   and used by the backend to keep verification history per account, not only per install. Null (the default)
 *   sends none.
 */
public data class VerificationOptions @JvmOverloads public constructor(
    public val timeoutMillis: Long = 15_000,
    public val context: String? = null,
    public val subject: String? = null,
)
