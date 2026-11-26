package com.geoverify.sdk.internal.core

import com.geoverify.sdk.ReportedLocation
import com.geoverify.sdk.VerificationReason
import com.geoverify.sdk.VerificationReceipt
import com.geoverify.sdk.VerificationResult
import com.geoverify.sdk.VerifiedLocation
import com.geoverify.sdk.internal.transport.ResponseLocation
import com.geoverify.sdk.internal.transport.VerificationResponse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ResultMapperTest {

    private val location = ResponseLocation(21.0, 105.0, 8.0, 1795700002100)
    private val receipt = VerificationReceipt("ver_1", "tok")

    private fun response(decision: String, reasons: List<String> = emptyList(), loc: ResponseLocation? = location) =
        VerificationResponse("ver_1", "chl_x", decision, reasons, "attested", loc, "tok")

    @Test
    fun verified() {
        assertEquals(
            VerificationResult.Verified(VerifiedLocation(21.0, 105.0, 8.0, 1795700002100), receipt),
            ResultMapper.map(response("VERIFIED")),
        )
    }

    @Test
    fun suspiciousKeepsServerOrderAndUnknownCodes() {
        val result = ResultMapper.map(response("SUSPICIOUS", listOf("BRAND_NEW_CODE", "ANONYMIZING_NETWORK"))) as VerificationResult.Suspicious
        assertEquals(listOf("BRAND_NEW_CODE", "ANONYMIZING_NETWORK"), result.reasons.map { it.code })
        assertEquals(VerificationReason.ANONYMIZING_NETWORK, result.reasons[1])
        assertEquals(ReportedLocation(21.0, 105.0, 8.0, 1795700002100), result.location)
        assertEquals(receipt, result.receipt)
    }

    @Test
    fun rejectedPrimaryReasonIsTheFirst() {
        val result = ResultMapper.map(response("REJECTED", listOf("LOCATION_SIMULATED", "DEVICE_INTEGRITY_COMPROMISED"))) as VerificationResult.Rejected
        assertEquals(VerificationReason.LOCATION_SIMULATED, result.reason)
        assertEquals(2, result.reasons.size)
    }

    @Test
    fun unableToVerifyFromServerHasReceipt() {
        val result = ResultMapper.map(response("UNABLE_TO_VERIFY", listOf("ATTESTATION_UNAVAILABLE"), loc = null)) as VerificationResult.UnableToVerify
        assertEquals(VerificationReason.ATTESTATION_UNAVAILABLE, result.reason)
        assertEquals(receipt, result.receipt)
    }

    @Test
    fun unknownDecisionIsInternalErrorWithReceipt() {
        val result = ResultMapper.map(response("MAYBE", listOf("X"))) as VerificationResult.UnableToVerify
        assertEquals(VerificationReason.INTERNAL_ERROR, result.reason)
        assertEquals(listOf(VerificationReason("X")), result.reasons)
        assertEquals(receipt, result.receipt)
    }

    @Test
    fun verifiedWithoutLocationIsInternalErrorWithReceipt() {
        val result = ResultMapper.map(response("VERIFIED", loc = null)) as VerificationResult.UnableToVerify
        assertEquals(VerificationReason.INTERNAL_ERROR, result.reason)
        assertEquals(receipt, result.receipt)
    }

    @Test
    fun localResultsHaveNoReceipt() {
        val result = ResultMapper.local(VerificationReason.TIMEOUT)
        assertEquals(VerificationReason.TIMEOUT, result.reason)
        assertEquals(listOf(VerificationReason.TIMEOUT), result.reasons)
        assertEquals(null, result.receipt)
    }

    @Test
    fun reasonEqualityIsByCode() {
        assertEquals(VerificationReason("CANCELLED"), VerificationReason.CANCELLED)
        assertEquals(VerificationReason("CANCELLED").hashCode(), VerificationReason.CANCELLED.hashCode())
        assertEquals("CANCELLED", VerificationReason.CANCELLED.toString())
        assertFalse(VerificationReason("cancelled") == VerificationReason.CANCELLED)
    }

    @Test
    fun receiptToStringRedactsTheToken() {
        val text = VerificationReceipt("ver_1", "secret.token.value").toString()
        assertTrue(text.contains("ver_1"))
        assertFalse(text.contains("secret.token.value"))
    }
}
