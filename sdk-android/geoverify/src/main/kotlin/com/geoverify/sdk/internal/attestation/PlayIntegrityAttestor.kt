package com.geoverify.sdk.internal.attestation

import com.geoverify.sdk.internal.core.Base64Url
import com.geoverify.sdk.internal.core.PlayServicesAvailability
import com.geoverify.sdk.internal.core.catchingFailures
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withTimeoutOrNull

/** Why a Play Integrity call failed, reduced to what the SDK acts on. */
internal enum class IntegrityFailureKind {
    /** Play Store / Play services missing, too old, or not bindable. */
    PLAY_SERVICES_UNAVAILABLE,

    /** The cloud project number is not valid for this app. */
    NOT_CONFIGURED,

    /** The prepared token provider expired; prepare a new one. */
    PROVIDER_INVALID,

    /** Anything else (network, transient, Google server, internal). */
    OTHER,
}

internal class IntegrityClientException(
    val kind: IntegrityFailureKind,
    val errorCode: Int?,
    cause: Throwable? = null,
) : Exception("Play Integrity failure ${kind.name} (code=$errorCode)", cause)

/** A prepared Standard API token provider. */
internal fun interface IntegrityTokenProvider {
    /** @param requestHash base64url(request_hash), 43 characters. @return the integrity token as returned. */
    suspend fun request(requestHash: String): String
}

/** Thin seam over `StandardIntegrityManager` so the attestation logic is testable on the JVM. */
internal fun interface StandardIntegrityClient {
    /** `prepareIntegrityToken(cloudProjectNumber)`. Throws [IntegrityClientException]. */
    suspend fun prepare(cloudProjectNumber: Long): IntegrityTokenProvider
}

/**
 * Play Integrity **Standard** API attestation (protocol §3, §7).
 *
 * - No cloud project number → `none/not_configured`. Google Play services unavailable (for example devices
 *   without GMS) → `none/play_services_unavailable`. Any other failure → `none/error`. The SDK never invents a
 *   verdict: the token is passed to the backend exactly as Google Play returned it, and only the backend
 *   decrypts and evaluates it.
 * - [warmUp] prepares the token provider in the background after initialisation. If that failed (or has not
 *   run), [attest] prepares once more, lazily. If a request reports the provider as invalid, a new provider is
 *   prepared once and the request retried once.
 * - The token carries `requestHash = base64url(request_hash)`, binding it to this challenge and these exact
 *   evidence bytes.
 *
 * Security: a valid token establishes app and device integrity properties. It does **not** prove the device is
 * at the reported location.
 */
internal class PlayIntegrityAttestor(
    private val cloudProjectNumber: Long?,
    private val playServices: PlayServicesAvailability,
    private val client: StandardIntegrityClient,
    private val attestTimeoutMs: Long = ATTEST_TIMEOUT_MS,
) : AttestationProvider {

    companion object {
        /** Keeps a slow Play Integrity call from consuming the whole verification budget. */
        const val ATTEST_TIMEOUT_MS: Long = 5_000

        fun reasonFor(kind: IntegrityFailureKind): AttestationUnavailableReason = when (kind) {
            IntegrityFailureKind.PLAY_SERVICES_UNAVAILABLE -> AttestationUnavailableReason.PLAY_SERVICES_UNAVAILABLE
            IntegrityFailureKind.NOT_CONFIGURED -> AttestationUnavailableReason.NOT_CONFIGURED
            IntegrityFailureKind.PROVIDER_INVALID, IntegrityFailureKind.OTHER -> AttestationUnavailableReason.ERROR
        }
    }

    private val mutex = Mutex()

    @Volatile private var provider: IntegrityTokenProvider? = null

    @Volatile private var lastFailure: AttestationUnavailableReason? = null

    override suspend fun warmUp() {
        val number = cloudProjectNumber ?: return
        catchingFailures({ }) {
            if (!playServices.isAvailable()) return
            mutex.withLock { if (provider == null) prepareLocked(number) }
        }
    }

    override suspend fun attest(requestHash: ByteArray): AttestationPayload {
        val number = cloudProjectNumber ?: return AttestationPayload.None(AttestationUnavailableReason.NOT_CONFIGURED)
        return catchingFailures({ AttestationPayload.None(AttestationUnavailableReason.ERROR) }) {
            if (!playServices.isAvailable()) return AttestationPayload.None(AttestationUnavailableReason.PLAY_SERVICES_UNAVAILABLE)
            val hash = Base64Url.encode(requestHash)
            withTimeoutOrNull(attestTimeoutMs) { attestWith(number, hash) }
                ?: AttestationPayload.None(AttestationUnavailableReason.ERROR)
        }
    }

    private suspend fun attestWith(number: Long, hash: String): AttestationPayload {
        val first = obtainProvider(number, stale = null) ?: return none()
        try {
            return AttestationPayload.PlayIntegrity(first.request(hash))
        } catch (e: IntegrityClientException) {
            if (e.kind != IntegrityFailureKind.PROVIDER_INVALID) return AttestationPayload.None(reasonFor(e.kind))
        }
        val second = obtainProvider(number, stale = first) ?: return none()
        return try {
            AttestationPayload.PlayIntegrity(second.request(hash))
        } catch (e: IntegrityClientException) {
            AttestationPayload.None(reasonFor(e.kind))
        }
    }

    private fun none() = AttestationPayload.None(lastFailure ?: AttestationUnavailableReason.ERROR)

    /** The current provider, or a newly prepared one when there is none or the current one is [stale]. */
    private suspend fun obtainProvider(number: Long, stale: IntegrityTokenProvider?): IntegrityTokenProvider? =
        mutex.withLock {
            val current = provider
            if (current != null && current !== stale) current else prepareLocked(number)
        }

    private suspend fun prepareLocked(number: Long): IntegrityTokenProvider? = try {
        client.prepare(number).also {
            provider = it
            lastFailure = null
        }
    } catch (e: IntegrityClientException) {
        provider = null
        lastFailure = reasonFor(e.kind)
        null
    }
}
