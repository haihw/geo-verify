package com.geoverify.sdk

/**
 * Outcome of [GeoVerify.verifyLocation]. Every expected outcome, including failures, is a result: the SDK does
 * not throw for them.
 *
 * What a result means:
 * - [Verified]: the backend found sufficient, consistent evidence under the effective policy. It is **not** proof
 *   that the device is physically at the location; nothing on a phone can prove that.
 * - [Suspicious]: evidence conflicts. Ask for more verification or let your backend decide.
 * - [Rejected]: a hard security failure or strong evidence of manipulation.
 * - [UnableToVerify]: not enough evidence, unsupported device, no network, or the service is down. This is
 *   **not** a fraud verdict; apply your own offline or fallback policy.
 *
 * Security: gate business actions on your backend after verifying [receipt]'s decision token. The decision the
 * device sees can be faked by a tampered app; the signed token cannot.
 *
 * Example:
 * ```kotlin
 * when (val result = GeoVerify.verifyLocation()) {
 *     is VerificationResult.Verified -> showCheckIn(result.location)
 *     is VerificationResult.Suspicious -> askForAdditionalVerification(result.reasons)
 *     is VerificationResult.Rejected -> showRejected(result.reason)
 *     is VerificationResult.UnableToVerify -> showRetry(result.reason)
 * }
 * result.receipt?.let { myBackend.confirm(it.decisionToken) }
 * ```
 */
public sealed class VerificationResult {

    /**
     * Receipt of the server decision, or null when the SDK produced the result locally (for example
     * [VerificationReason.NETWORK_UNAVAILABLE] or [VerificationReason.LOCATION_PERMISSION_DENIED] detected on the
     * device).
     */
    public abstract val receipt: VerificationReceipt?

    /**
     * The backend verified the location under the effective policy.
     *
     * @property location The fix the decision applies to (the newest usable fix), as echoed by the backend.
     * @property receipt Server receipt; forward its decision token to your backend.
     */
    public data class Verified(
        public val location: VerifiedLocation,
        override val receipt: VerificationReceipt,
    ) : VerificationResult()

    /**
     * The evidence conflicts (for example a VPN together with an IP location far from the fix).
     *
     * @property reasons Public reason codes, most severe first, exactly in the order the backend sent them.
     *   Unknown codes are preserved.
     * @property location The fix the decision applies to, or null when the backend did not select one.
     * @property receipt Server receipt.
     */
    public data class Suspicious(
        public val reasons: List<VerificationReason>,
        public val location: ReportedLocation?,
        override val receipt: VerificationReceipt,
    ) : VerificationResult()

    /**
     * A hard security failure or strong evidence of manipulation (for example a mock location, invalid
     * attestation or a replayed challenge).
     *
     * @property reason Primary reason: the first of [reasons]. If the backend sent no reason at all,
     *   [VerificationReason.INTERNAL_ERROR].
     * @property reasons All public reason codes in server order. Unknown codes are preserved.
     * @property receipt Server receipt.
     */
    public data class Rejected(
        public val reason: VerificationReason,
        public val reasons: List<VerificationReason>,
        override val receipt: VerificationReceipt,
    ) : VerificationResult()

    /**
     * Verification could not be completed. Not a fraud verdict.
     *
     * Produced by the backend (with a [receipt]), for example [VerificationReason.ATTESTATION_UNAVAILABLE] or
     * [VerificationReason.LOCATION_UNAVAILABLE], or locally by the SDK (without a receipt), for example
     * [VerificationReason.NETWORK_UNAVAILABLE], [VerificationReason.TIMEOUT] or [VerificationReason.CANCELLED].
     *
     * @property reason Primary reason. For server results the first of [reasons] (or
     *   [VerificationReason.INTERNAL_ERROR] when the decision was not understood or carried no reason); for local
     *   results the single local reason.
     * @property reasons All reasons; for local results a single-element list containing [reason].
     * @property receipt Server receipt, or null when the SDK produced the result locally.
     */
    public data class UnableToVerify(
        public val reason: VerificationReason,
        public val reasons: List<VerificationReason>,
        override val receipt: VerificationReceipt?,
    ) : VerificationResult()
}

/**
 * The location a [VerificationResult.Verified] decision applies to, as echoed by the backend.
 *
 * Privacy: this is the device's location. Handle it according to your privacy policy.
 *
 * @property latitude Degrees, WGS 84.
 * @property longitude Degrees, WGS 84.
 * @property horizontalAccuracyMeters Radius of 68 % confidence reported by the device, in metres.
 * @property timestampMillis The fix's wall-clock time, milliseconds since the Unix epoch.
 */
public data class VerifiedLocation(
    public val latitude: Double,
    public val longitude: Double,
    public val horizontalAccuracyMeters: Double,
    public val timestampMillis: Long,
)

/**
 * The location a [VerificationResult.Suspicious] decision applies to, as echoed by the backend. Not verified.
 *
 * @property latitude Degrees, WGS 84.
 * @property longitude Degrees, WGS 84.
 * @property horizontalAccuracyMeters Radius of 68 % confidence reported by the device, in metres.
 * @property timestampMillis The fix's wall-clock time, milliseconds since the Unix epoch.
 */
public data class ReportedLocation(
    public val latitude: Double,
    public val longitude: Double,
    public val horizontalAccuracyMeters: Double,
    public val timestampMillis: Long,
)
