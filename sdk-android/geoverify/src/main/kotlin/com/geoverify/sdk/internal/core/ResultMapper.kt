package com.geoverify.sdk.internal.core

import com.geoverify.sdk.ReportedLocation
import com.geoverify.sdk.VerificationReason
import com.geoverify.sdk.VerificationReceipt
import com.geoverify.sdk.VerificationResult
import com.geoverify.sdk.VerifiedLocation
import com.geoverify.sdk.internal.transport.VerificationResponse

/** Maps a backend decision to the public [VerificationResult] (sdk-api.md "Results"). */
internal object ResultMapper {

    /** An SDK-local result: no server decision, no receipt. */
    fun local(reason: VerificationReason): VerificationResult.UnableToVerify =
        VerificationResult.UnableToVerify(reason, listOf(reason), receipt = null)

    /**
     * - `decision` selects the subclass; reasons keep the server order (most severe first) and unknown codes;
     *   the primary reason is the first one.
     * - An unknown decision, or `VERIFIED` without a location, is reported as `UnableToVerify(INTERNAL_ERROR)` with
     *   the receipt, so the app can still forward the token to its backend.
     * - `REJECTED`/`UNABLE_TO_VERIFY` without any reason get [VerificationReason.INTERNAL_ERROR] as primary reason.
     */
    fun map(response: VerificationResponse): VerificationResult {
        val receipt = VerificationReceipt(response.verificationId, response.decisionToken)
        val reasons = response.reasons.map(::VerificationReason)
        val primary = reasons.firstOrNull() ?: VerificationReason.INTERNAL_ERROR
        return when (response.decision) {
            "VERIFIED" -> {
                val loc = response.location
                    ?: return VerificationResult.UnableToVerify(VerificationReason.INTERNAL_ERROR, reasons, receipt)
                VerificationResult.Verified(
                    VerifiedLocation(loc.latitude, loc.longitude, loc.horizontalAccuracyM, loc.timestampMs),
                    receipt,
                )
            }
            "SUSPICIOUS" -> VerificationResult.Suspicious(
                reasons,
                response.location?.let { ReportedLocation(it.latitude, it.longitude, it.horizontalAccuracyM, it.timestampMs) },
                receipt,
            )
            "REJECTED" -> VerificationResult.Rejected(primary, reasons, receipt)
            "UNABLE_TO_VERIFY" -> VerificationResult.UnableToVerify(primary, reasons, receipt)
            else -> VerificationResult.UnableToVerify(VerificationReason.INTERNAL_ERROR, reasons, receipt)
        }
    }
}
