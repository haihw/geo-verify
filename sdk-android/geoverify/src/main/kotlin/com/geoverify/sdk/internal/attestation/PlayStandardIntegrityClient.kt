package com.geoverify.sdk.internal.attestation

import android.content.Context
import com.google.android.play.core.integrity.IntegrityManagerFactory
import com.google.android.play.core.integrity.StandardIntegrityException
import com.google.android.play.core.integrity.StandardIntegrityManager
import com.google.android.play.core.integrity.StandardIntegrityManager.PrepareIntegrityTokenRequest
import com.google.android.play.core.integrity.StandardIntegrityManager.StandardIntegrityTokenRequest
import com.google.android.play.core.integrity.model.StandardIntegrityErrorCode
import kotlinx.coroutines.tasks.await
import kotlin.coroutines.cancellation.CancellationException

/** [StandardIntegrityClient] backed by Google Play's `StandardIntegrityManager` (Play Integrity 1.3.0). */
internal class PlayStandardIntegrityClient(private val context: Context) : StandardIntegrityClient {

    private val manager: StandardIntegrityManager by lazy { IntegrityManagerFactory.createStandard(context) }

    override suspend fun prepare(cloudProjectNumber: Long): IntegrityTokenProvider {
        val tokenProvider = translate {
            manager.prepareIntegrityToken(
                PrepareIntegrityTokenRequest.builder().setCloudProjectNumber(cloudProjectNumber).build(),
            ).await()
        }
        return IntegrityTokenProvider { requestHash ->
            translate {
                tokenProvider.request(
                    StandardIntegrityTokenRequest.builder().setRequestHash(requestHash).build(),
                ).await().token()
            }
        }
    }

    private suspend inline fun <T> translate(block: () -> T): T = try {
        block()
    } catch (e: CancellationException) {
        throw e // the caller's cancellation, or a cancelled Task (handled by catchingFailures upstream)
    } catch (e: StandardIntegrityException) {
        throw IntegrityClientException(kindFor(e.errorCode), e.errorCode, e)
    } catch (e: Exception) {
        throw IntegrityClientException(IntegrityFailureKind.OTHER, null, e)
    }

    private fun kindFor(code: Int): IntegrityFailureKind = when (code) {
        StandardIntegrityErrorCode.API_NOT_AVAILABLE,
        StandardIntegrityErrorCode.PLAY_STORE_NOT_FOUND,
        StandardIntegrityErrorCode.PLAY_SERVICES_NOT_FOUND,
        StandardIntegrityErrorCode.PLAY_STORE_VERSION_OUTDATED,
        StandardIntegrityErrorCode.PLAY_SERVICES_VERSION_OUTDATED,
        StandardIntegrityErrorCode.CANNOT_BIND_TO_SERVICE,
        -> IntegrityFailureKind.PLAY_SERVICES_UNAVAILABLE
        StandardIntegrityErrorCode.CLOUD_PROJECT_NUMBER_IS_INVALID -> IntegrityFailureKind.NOT_CONFIGURED
        StandardIntegrityErrorCode.INTEGRITY_TOKEN_PROVIDER_INVALID -> IntegrityFailureKind.PROVIDER_INVALID
        else -> IntegrityFailureKind.OTHER
    }
}
