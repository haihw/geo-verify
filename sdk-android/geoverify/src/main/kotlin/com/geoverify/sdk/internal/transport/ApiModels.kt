package com.geoverify.sdk.internal.transport

import com.geoverify.sdk.VerificationLevel
import com.geoverify.sdk.internal.attestation.AttestationPayload
import com.geoverify.sdk.internal.configuration.VerificationPolicy
import com.geoverify.sdk.internal.core.Base64Url
import com.geoverify.sdk.internal.core.SdkInfo
import com.geoverify.sdk.internal.core.json.JsonObject
import com.geoverify.sdk.internal.core.json.JsonReader
import com.geoverify.sdk.internal.core.json.jsonObject

/**
 * Body of `POST /v1/challenges` (protocol §4). [context] and [subject] (already validated) bind the decision
 * token to the customer's session and account (`ctx`, `subj`); each key is omitted when null.
 */
internal data class ChallengeRequest(
    val appId: String,
    val installId: String,
    val verificationLevel: VerificationLevel,
    val context: String? = null,
    val subject: String? = null,
) {
    fun toJsonBytes(): ByteArray = jsonObject {
        put("purpose", "verification")
        put("platform", SdkInfo.PLATFORM)
        put("app_id", appId)
        put("install_id", installId)
        put("sdk_version", SdkInfo.VERSION)
        put("verification_level", verificationLevel.name.lowercase())
        context?.let { put("context", it) }
        subject?.let { put("subject", it) }
    }.toJsonBytes()
}

/** `201 Created` of `POST /v1/challenges`. */
internal class Challenge(
    val challengeId: String,
    val nonceBytes: ByteArray,
    val expiresAtMs: Long?,
    val policy: VerificationPolicy,
) {
    companion object {
        /** @throws IllegalArgumentException (or a JSON parse error) when the body is not a usable challenge. */
        fun parse(body: ByteArray): Challenge {
            val json = JsonReader.parse(body).asObject() ?: throw IllegalArgumentException("Challenge is not an object")
            val id = json.string("challenge_id")?.takeIf { it.isNotBlank() }
                ?: throw IllegalArgumentException("Missing challenge_id")
            val nonce = Base64Url.decode(json.string("nonce") ?: throw IllegalArgumentException("Missing nonce"))
            require(nonce.size >= 16) { "Nonce too short" }
            return Challenge(id, nonce, json.long("expires_at_ms"), VerificationPolicy.parse(json.obj("policy")))
        }
    }
}

/** Body of `POST /v1/verifications` (protocol §7). Serialised once; retries resend these exact bytes. */
internal object VerificationRequest {
    fun toJsonBytes(challengeId: String, evidenceBytes: ByteArray, attestation: AttestationPayload): ByteArray = jsonObject {
        put("challenge_id", challengeId)
        put("evidence", Base64Url.encode(evidenceBytes))
        put("attestation", attestation.toJson())
    }.toJsonBytes()
}

internal data class ResponseLocation(
    val latitude: Double,
    val longitude: Double,
    val horizontalAccuracyM: Double,
    val timestampMs: Long,
)

/** `200 OK` of `POST /v1/verifications`. Unknown fields are ignored. */
internal data class VerificationResponse(
    val verificationId: String,
    val challengeId: String?,
    val decision: String,
    val reasons: List<String>,
    val assurance: String?,
    val location: ResponseLocation?,
    val decisionToken: String,
) {
    companion object {
        /** @throws IllegalArgumentException (or a JSON parse error) when required fields are missing. */
        fun parse(body: ByteArray): VerificationResponse {
            val json = JsonReader.parse(body).asObject() ?: throw IllegalArgumentException("Response is not an object")
            val verificationId = json.string("verification_id")?.takeIf { it.isNotBlank() }
                ?: throw IllegalArgumentException("Missing verification_id")
            val decision = json.string("decision") ?: throw IllegalArgumentException("Missing decision")
            val token = json.string("decision_token")?.takeIf { it.isNotBlank() }
                ?: throw IllegalArgumentException("Missing decision_token")
            val reasons = json.array("reasons")?.items?.mapNotNull { it.asString() } ?: emptyList()
            return VerificationResponse(
                verificationId = verificationId,
                challengeId = json.string("challenge_id"),
                decision = decision,
                reasons = reasons,
                assurance = json.string("assurance"),
                location = json.obj("location")?.let { parseLocation(it) },
                decisionToken = token,
            )
        }

        private fun parseLocation(o: JsonObject): ResponseLocation? {
            val lat = o.double("latitude") ?: return null
            val lon = o.double("longitude") ?: return null
            val acc = o.double("horizontal_accuracy_m") ?: return null
            val ts = o.long("timestamp_ms") ?: return null
            return ResponseLocation(lat, lon, acc, ts)
        }
    }
}

/** `{ "error": { "code": "…" } }` (protocol §7), or null. */
internal fun parseErrorCode(body: ByteArray): String? = try {
    JsonReader.parse(body).asObject()?.obj("error")?.string("code")
} catch (e: Exception) {
    null
}
