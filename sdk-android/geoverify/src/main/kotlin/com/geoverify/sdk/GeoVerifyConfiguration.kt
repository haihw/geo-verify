package com.geoverify.sdk

/**
 * SDK configuration passed to [GeoVerify.initialize].
 *
 * The configuration is validated by [GeoVerify.initialize] without throwing. If it is invalid (blank
 * [clientKey], a secret `sk_…` key, a non-positive [playIntegrityCloudProjectNumber], or an [Environment.Custom]
 * URL that is not `https` or loopback `http`), every later verification returns
 * `UnableToVerify(CONFIGURATION_INVALID)`.
 *
 * Security: [clientKey] is a **public** identifier (`pk_…`) of your tenant and app, not a secret; it is safe to
 * ship in the app. Never put a secret key (`sk_…`) in an app: the SDK refuses it. Secret keys belong on your
 * backend only.
 *
 * Example:
 * ```kotlin
 * val configuration = GeoVerifyConfiguration(
 *     clientKey = "pk_live_…",
 *     environment = Environment.PRODUCTION,
 *     verificationLevel = VerificationLevel.HIGH,
 *     playIntegrityCloudProjectNumber = 123456789012L,
 * )
 * ```
 *
 * @property clientKey Public client key (`pk_live_…` or `pk_test_…`) from the GeoVerify dashboard. Sent as the
 *   `X-GeoVerify-Client-Key` header on every SDK call.
 * @property environment Backend to use. Defaults to [Environment.PRODUCTION].
 * @property verificationLevel Requested assurance level. Can only raise the tenant's minimum. Defaults to
 *   [VerificationLevel.STANDARD].
 * @property playIntegrityCloudProjectNumber Google Cloud project number linked to the app in the Play Console
 *   (Play Integrity API). When set, the SDK warms up a Play Integrity Standard API token provider in the
 *   background and binds every verification to a Play Integrity token. When null, verifications are sent
 *   without attestation (`unavailable_reason: not_configured`), which tenants at the high level typically
 *   reject as `UnableToVerify(ATTESTATION_UNAVAILABLE)`.
 */
public data class GeoVerifyConfiguration(
    public val clientKey: String,
    public val environment: Environment = Environment.PRODUCTION,
    public val verificationLevel: VerificationLevel = VerificationLevel.STANDARD,
    public val playIntegrityCloudProjectNumber: Long? = null,
)
