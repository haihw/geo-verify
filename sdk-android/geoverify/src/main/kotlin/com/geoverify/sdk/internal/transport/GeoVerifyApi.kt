package com.geoverify.sdk.internal.transport

import com.geoverify.sdk.VerificationReason
import com.geoverify.sdk.internal.core.SdkInfo
import com.geoverify.sdk.internal.core.catchingFailures
import java.io.IOException

/** Result of an API call: a decoded value, or the SDK-local reason to report. */
internal sealed class ApiResult<out T> {
    data class Success<T>(val value: T) : ApiResult<T>()
    data class Failure(val reason: VerificationReason) : ApiResult<Nothing>()
}

/** Suspends for a backoff interval. Injected so tests run without real delays. */
internal fun interface Backoff {
    suspend fun sleep(millis: Long)
}

/**
 * The two SDK calls of protocol v1 with the transport rules of §10:
 * - headers `X-GeoVerify-Client-Key`, `X-GeoVerify-SDK: android/<version>`, `User-Agent: GeoVerify-Android/<version>`;
 * - up to 2 retries on connection error, timeout or 5xx, with 500 ms then 1000 ms backoff; the verification
 *   submission resends the **identical** body bytes (the challenge makes it idempotent);
 * - 429 is not retried → `RATE_LIMITED`;
 * - exhausted connection errors → `NETWORK_UNAVAILABLE`, exhausted 5xx → `SERVICE_UNAVAILABLE`;
 * - an undecodable success body → `INTERNAL_ERROR`; 401/403 (client key or app not accepted) →
 *   `CONFIGURATION_INVALID`; a challenge `400 context_required` (the tenant requires a `context` and none
 *   was sent), `400 subject_mismatch` (the context was registered with another subject) or
 *   `409 context_already_used` (another install claimed the registered context) → `CONFIGURATION_INVALID`;
 *   any other 4xx → `INTERNAL_ERROR`.
 */
internal class GeoVerifyApi(
    private val baseUrl: String,
    private val clientKey: String,
    private val transport: HttpTransport,
    private val backoff: Backoff,
) {
    companion object {
        const val CHALLENGES_PATH: String = "/v1/challenges"
        const val VERIFICATIONS_PATH: String = "/v1/verifications"
        val RETRY_BACKOFF_MS: List<Long> = listOf(500, 1_000)

        /** `error.code` of a challenge `400` when the tenant requires a `context` and the request had none. */
        const val CONTEXT_REQUIRED_ERROR: String = "context_required"
        const val SUBJECT_MISMATCH_ERROR: String = "subject_mismatch"
        const val CONTEXT_ALREADY_USED_ERROR: String = "context_already_used"
    }

    suspend fun createChallenge(request: ChallengeRequest): ApiResult<Challenge> =
        call(CHALLENGES_PATH, request.toJsonBytes(), ::challengeClientError) { Challenge.parse(it) }

    /** [body] is sent unchanged on every attempt. */
    suspend fun submitVerification(body: ByteArray): ApiResult<VerificationResponse> =
        call(VERIFICATIONS_PATH, body) { VerificationResponse.parse(it) }

    /**
     * A missing required context, or a context registered for another subject or claimed by another
     * install, is an integration error, like a refused client key, not an SDK bug.
     */
    private fun challengeClientError(response: HttpResponse): VerificationReason? {
        val code = parseErrorCode(response.body)
        val binding = (response.status == 400 && (code == CONTEXT_REQUIRED_ERROR || code == SUBJECT_MISMATCH_ERROR)) ||
            (response.status == 409 && code == CONTEXT_ALREADY_USED_ERROR)
        return if (binding) VerificationReason.CONFIGURATION_INVALID else null
    }

    /**
     * [clientError] may map a 4xx (other than 401/403/429) to a specific reason; null keeps `INTERNAL_ERROR`.
     */
    private suspend fun <T> call(
        path: String,
        body: ByteArray,
        clientError: (HttpResponse) -> VerificationReason? = { null },
        decode: (ByteArray) -> T,
    ): ApiResult<T> {
        val request = HttpRequest(url = baseUrl + path, headers = headers(), body = body)
        var attempt = 0
        while (true) {
            val outcome: Attempt = catchingFailures({ e -> if (e is IOException) Attempt.ConnectionError else Attempt.Fatal }) {
                Attempt.Response(transport.execute(request))
            }
            val retryable = when (outcome) {
                Attempt.ConnectionError -> true
                is Attempt.Response -> outcome.response.status in 500..599
                Attempt.Fatal -> false
            }
            if (retryable && attempt < RETRY_BACKOFF_MS.size) {
                backoff.sleep(RETRY_BACKOFF_MS[attempt])
                attempt++
                continue
            }
            return when (outcome) {
                Attempt.ConnectionError -> ApiResult.Failure(VerificationReason.NETWORK_UNAVAILABLE)
                Attempt.Fatal -> ApiResult.Failure(VerificationReason.INTERNAL_ERROR)
                is Attempt.Response -> interpret(outcome.response, clientError, decode)
            }
        }
    }

    private suspend fun <T> interpret(
        response: HttpResponse,
        clientError: (HttpResponse) -> VerificationReason?,
        decode: (ByteArray) -> T,
    ): ApiResult<T> =
        when (response.status) {
            in 200..299 -> catchingFailures({ ApiResult.Failure(VerificationReason.INTERNAL_ERROR) }) {
                ApiResult.Success(decode(response.body))
            }
            429 -> ApiResult.Failure(VerificationReason.RATE_LIMITED)
            401, 403 -> ApiResult.Failure(VerificationReason.CONFIGURATION_INVALID)
            in 500..599 -> ApiResult.Failure(VerificationReason.SERVICE_UNAVAILABLE)
            else -> ApiResult.Failure(clientError(response) ?: VerificationReason.INTERNAL_ERROR)
        }

    private fun headers(): Map<String, String> = linkedMapOf(
        "Content-Type" to "application/json",
        "Accept" to "application/json",
        "X-GeoVerify-Client-Key" to clientKey,
        "X-GeoVerify-SDK" to SdkInfo.SDK_HEADER,
        "User-Agent" to SdkInfo.USER_AGENT,
    )

    private sealed class Attempt {
        object ConnectionError : Attempt()
        object Fatal : Attempt()
        class Response(val response: HttpResponse) : Attempt()
    }
}
