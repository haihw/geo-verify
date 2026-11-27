package com.geoverify.sdk

/**
 * A public reason code explaining a [VerificationResult].
 *
 * This is an **open** set: the backend may add codes within a major protocol version, and an app built against
 * an older SDK keeps the raw [code] of a reason it does not know instead of failing. Compare against the named
 * constants, and handle unknown codes with a default branch.
 *
 * Two reasons are equal when their codes are equal.
 *
 * Codes produced by the backend come with a [VerificationReceipt]. The SDK-only codes ([SDK_NOT_INITIALIZED],
 * [CONFIGURATION_INVALID], [NETWORK_UNAVAILABLE], [TIMEOUT], [SERVICE_UNAVAILABLE], [RATE_LIMITED], [CANCELLED],
 * [INTERNAL_ERROR]) are produced on the device without a server decision, so their result has no receipt.
 * [LOCATION_PERMISSION_DENIED] and [LOCATION_SERVICES_DISABLED] may be produced either way.
 *
 * Security: reasons are an explanation for the user experience, not an authorisation. Gate business actions on
 * your backend after verifying the decision token.
 *
 * Example:
 * ```kotlin
 * when (result.reason) {
 *     VerificationReason.LOCATION_PERMISSION_DENIED -> askForLocationPermission()
 *     VerificationReason.LOCATION_SERVICES_DISABLED -> openLocationSettings()
 *     VerificationReason.NETWORK_UNAVAILABLE, VerificationReason.TIMEOUT -> offerRetry()
 *     else -> showGenericFailure(result.reason.code)
 * }
 * ```
 *
 * @param code Raw reason code exactly as defined by the protocol or sent by the backend, for example
 *   `"LOCATION_SIMULATED"`.
 */
public class VerificationReason(code: String) {

    /** The raw reason code, preserved exactly even when this SDK version does not know it. */
    public val code: String = code

    /** Equality is by [code]. */
    override fun equals(other: Any?): Boolean = other is VerificationReason && other.code == code

    /** Hash of [code]. */
    override fun hashCode(): Int = code.hashCode()

    /** Returns [code]. */
    override fun toString(): String = code

    /** Named constants for every code of protocol v1 (§8). */
    public companion object {
        // ---- Backend decision reasons ----

        /** Typically REJECTED: the OS flagged the location as mock or simulated. */
        @JvmField public val LOCATION_SIMULATED: VerificationReason = VerificationReason("LOCATION_SIMULATED")

        /** Typically SUSPICIOUS: fixes jump, repeat exactly, or carry implausible values. */
        @JvmField public val LOCATION_INCONSISTENT: VerificationReason = VerificationReason("LOCATION_INCONSISTENT")

        /** Typically SUSPICIOUS: movement since this device's previous verification is physically implausible. */
        @JvmField public val IMPOSSIBLE_TRAVEL: VerificationReason = VerificationReason("IMPOSSIBLE_TRAVEL")

        /** Typically SUSPICIOUS: IP geolocation is far from the reported location. */
        @JvmField public val NETWORK_LOCATION_MISMATCH: VerificationReason = VerificationReason("NETWORK_LOCATION_MISMATCH")

        /** Typically SUSPICIOUS: VPN, proxy, Tor or hosting network. */
        @JvmField public val ANONYMIZING_NETWORK: VerificationReason = VerificationReason("ANONYMIZING_NETWORK")

        /**
         * SUSPICIOUS or REJECTED: root, emulator or hooking indicators, or a failed Play Integrity device verdict.
         */
        @JvmField public val DEVICE_INTEGRITY_COMPROMISED: VerificationReason = VerificationReason("DEVICE_INTEGRITY_COMPROMISED")

        /** Typically REJECTED: attestation invalid, or the app is not recognised. */
        @JvmField public val APP_INTEGRITY_FAILED: VerificationReason = VerificationReason("APP_INTEGRITY_FAILED")

        /** Typically SUSPICIOUS: device and fix clocks disagree with each other or with the server. */
        @JvmField public val CLOCK_INCONSISTENT: VerificationReason = VerificationReason("CLOCK_INCONSISTENT")

        /** Typically SUSPICIOUS: motion data contradicts the location timeline or looks synthetic. */
        @JvmField public val SENSOR_INCONSISTENT: VerificationReason = VerificationReason("SENSOR_INCONSISTENT")

        /** REJECTED: unknown challenge, or it belongs to another tenant, app or platform. */
        @JvmField public val CHALLENGE_INVALID: VerificationReason = VerificationReason("CHALLENGE_INVALID")

        /**
         * REJECTED: the challenge expired before submission. The SDK restarts the flow once with a new
         * challenge before reporting this.
         */
        @JvmField public val CHALLENGE_EXPIRED: VerificationReason = VerificationReason("CHALLENGE_EXPIRED")

        /** REJECTED: the challenge or attestation was already used. */
        @JvmField public val REPLAY_DETECTED: VerificationReason = VerificationReason("REPLAY_DETECTED")

        /** REJECTED: the evidence failed schema validation or its request binding. */
        @JvmField public val MALFORMED_EVIDENCE: VerificationReason = VerificationReason("MALFORMED_EVIDENCE")

        /** UNABLE_TO_VERIFY: policy requires attestation and the device could not provide it. */
        @JvmField public val ATTESTATION_UNAVAILABLE: VerificationReason = VerificationReason("ATTESTATION_UNAVAILABLE")

        /** UNABLE_TO_VERIFY: no usable location fix. */
        @JvmField public val LOCATION_UNAVAILABLE: VerificationReason = VerificationReason("LOCATION_UNAVAILABLE")

        /**
         * UNABLE_TO_VERIFY: the user denied location access. Produced locally, without contacting the backend,
         * when neither `ACCESS_FINE_LOCATION` nor `ACCESS_COARSE_LOCATION` is granted.
         */
        @JvmField public val LOCATION_PERMISSION_DENIED: VerificationReason = VerificationReason("LOCATION_PERMISSION_DENIED")

        /**
         * UNABLE_TO_VERIFY: location services are off. Produced locally, without contacting the backend, when the
         * device location setting is disabled.
         */
        @JvmField public val LOCATION_SERVICES_DISABLED: VerificationReason = VerificationReason("LOCATION_SERVICES_DISABLED")

        /** UNABLE_TO_VERIFY: only approximate location was granted, and it is not accurate enough. */
        @JvmField public val PRECISE_LOCATION_REQUIRED: VerificationReason = VerificationReason("PRECISE_LOCATION_REQUIRED")

        /** UNABLE_TO_VERIFY: the best fix is less accurate than the policy allows. */
        @JvmField public val LOCATION_ACCURACY_INSUFFICIENT: VerificationReason = VerificationReason("LOCATION_ACCURACY_INSUFFICIENT")

        /** UNABLE_TO_VERIFY: the newest fix is older than the policy allows. */
        @JvmField public val LOCATION_STALE: VerificationReason = VerificationReason("LOCATION_STALE")

        /**
         * Typically SUSPICIOUS: Apple-sourced device reputation (iOS only today): the device was flagged after an
         * earlier hard-fraud rejection, or it has created unusually many App Attest keys. Part of the shared public
         * set so both platforms handle the same codes.
         */
        @JvmField public val DEVICE_REPUTATION_RISK: VerificationReason = VerificationReason("DEVICE_REPUTATION_RISK")

        // ---- SDK-only reasons (no server decision, no receipt) ----

        /** [GeoVerify.initialize] has not been called in this process. */
        @JvmField public val SDK_NOT_INITIALIZED: VerificationReason = VerificationReason("SDK_NOT_INITIALIZED")

        /**
         * The configuration or options are invalid (blank or secret client key, non-HTTPS custom URL, non-positive
         * project number or timeout, malformed [VerificationOptions.context] or [VerificationOptions.subject]), the
         * backend refused the client key or app, or your tenant requires a [VerificationOptions.context] and none
         * was passed.
         */
        @JvmField public val CONFIGURATION_INVALID: VerificationReason = VerificationReason("CONFIGURATION_INVALID")

        /** The backend could not be reached (no connectivity, DNS or TLS failure) after the bounded retries. */
        @JvmField public val NETWORK_UNAVAILABLE: VerificationReason = VerificationReason("NETWORK_UNAVAILABLE")

        /** The verification did not finish within [VerificationOptions.timeoutMillis]. */
        @JvmField public val TIMEOUT: VerificationReason = VerificationReason("TIMEOUT")

        /** The backend kept answering with server errors (5xx) after the bounded retries. */
        @JvmField public val SERVICE_UNAVAILABLE: VerificationReason = VerificationReason("SERVICE_UNAVAILABLE")

        /** The backend rate-limited this app or device (HTTP 429). The SDK does not retry automatically. */
        @JvmField public val RATE_LIMITED: VerificationReason = VerificationReason("RATE_LIMITED")

        /** The verification was cancelled through [Cancellable.cancel]. */
        @JvmField public val CANCELLED: VerificationReason = VerificationReason("CANCELLED")

        /** An unexpected SDK error, or a backend response the SDK could not decode. */
        @JvmField public val INTERNAL_ERROR: VerificationReason = VerificationReason("INTERNAL_ERROR")
    }
}
