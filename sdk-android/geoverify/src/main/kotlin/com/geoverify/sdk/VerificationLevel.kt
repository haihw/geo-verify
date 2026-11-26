package com.geoverify.sdk

/**
 * The assurance level the app asks the backend to apply.
 *
 * The level an app requests can only **raise** the tenant's configured minimum: the backend applies
 * `max(requested, tenant minimum)`. A tampered app therefore cannot lower the level below what the tenant
 * configured.
 *
 * Example:
 * ```kotlin
 * GeoVerifyConfiguration(clientKey = "pk_live_…", verificationLevel = VerificationLevel.HIGH)
 * ```
 */
public enum class VerificationLevel {
    /**
     * Default level. Attestation is preferred; a device that cannot attest (for example a device without
     * Google Play services) can still be verified with reduced assurance.
     */
    STANDARD,

    /**
     * Stricter level. Typically requires successful platform attestation (Play Integrity on Android) and a
     * stronger device verdict; devices that cannot attest get `UnableToVerify(ATTESTATION_UNAVAILABLE)`.
     */
    HIGH,
}
