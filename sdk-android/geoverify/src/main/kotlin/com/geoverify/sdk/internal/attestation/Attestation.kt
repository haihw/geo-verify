package com.geoverify.sdk.internal.attestation

import com.geoverify.sdk.internal.core.json.JsonObject
import com.geoverify.sdk.internal.core.json.jsonObject

/** `attestation.unavailable_reason` values (protocol §7). */
internal enum class AttestationUnavailableReason(val wire: String) {
    UNSUPPORTED("unsupported"),
    NOT_CONFIGURED("not_configured"),
    DISABLED_BY_POLICY("disabled_by_policy"),
    PLAY_SERVICES_UNAVAILABLE("play_services_unavailable"),
    ERROR("error"),
}

/** The `attestation` member of the verification submission. */
internal sealed class AttestationPayload {
    abstract fun toJson(): JsonObject

    /** A Play Integrity Standard API token, exactly as returned by Google Play. Verified only by the backend. */
    data class PlayIntegrity(val token: String) : AttestationPayload() {
        override fun toJson(): JsonObject = jsonObject {
            put("provider", "play_integrity")
            put("token", token)
        }

        override fun toString(): String = "PlayIntegrity(token=<${token.length} chars>)"
    }

    /** No attestation, with the honest reason. Never a fabricated verdict. */
    data class None(val reason: AttestationUnavailableReason) : AttestationPayload() {
        override fun toJson(): JsonObject = jsonObject {
            put("provider", "none")
            put("unavailable_reason", reason.wire)
        }
    }
}

internal interface AttestationProvider {
    /** Prepares the provider ahead of the first verification. Must not throw. */
    suspend fun warmUp()

    /**
     * Returns an attestation bound to [requestHash] (32 raw bytes, protocol §3), or [AttestationPayload.None]
     * with the reason. Must not throw except for cancellation of the caller.
     */
    suspend fun attest(requestHash: ByteArray): AttestationPayload
}
