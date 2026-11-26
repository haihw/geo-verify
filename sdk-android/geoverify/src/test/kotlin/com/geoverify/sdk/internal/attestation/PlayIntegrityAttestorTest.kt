package com.geoverify.sdk.internal.attestation

import com.geoverify.sdk.internal.core.Base64Url
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Test
import java.util.Collections
import java.util.concurrent.atomic.AtomicInteger

class PlayIntegrityAttestorTest {

    private val hash = ByteArray(32) { (it * 7).toByte() }

    private class FakeClient(
        private val prepareFailures: ArrayDeque<IntegrityFailureKind> = ArrayDeque(),
        private val requestFailures: ArrayDeque<IntegrityFailureKind> = ArrayDeque(),
        private val hangOnRequest: Boolean = false,
    ) : StandardIntegrityClient {
        val prepares = AtomicInteger()
        val projectNumbers: MutableList<Long> = Collections.synchronizedList(ArrayList())
        val requestedHashes: MutableList<String> = Collections.synchronizedList(ArrayList())

        override suspend fun prepare(cloudProjectNumber: Long): IntegrityTokenProvider {
            val n = prepares.incrementAndGet()
            projectNumbers += cloudProjectNumber
            prepareFailures.removeFirstOrNull()?.let { throw IntegrityClientException(it, -1) }
            return IntegrityTokenProvider { requestHash ->
                requestedHashes += requestHash
                if (hangOnRequest) awaitCancellation()
                requestFailures.removeFirstOrNull()?.let { throw IntegrityClientException(it, -19) }
                "token-from-provider-$n"
            }
        }
    }

    private fun attestor(client: FakeClient, project: Long? = 42L, gms: Boolean = true, timeoutMs: Long = 5_000) =
        PlayIntegrityAttestor(project, { gms }, client, timeoutMs)

    @Test
    fun bindsTheTokenToBase64UrlOfTheRequestHash() = runBlocking {
        val client = FakeClient()
        val a = attestor(client)
        a.warmUp()
        assertEquals(AttestationPayload.PlayIntegrity("token-from-provider-1"), a.attest(hash))
        assertEquals(listOf(Base64Url.encode(hash)), client.requestedHashes)
        assertEquals(43, client.requestedHashes.single().length)
        assertEquals(listOf(42L), client.projectNumbers)
        assertEquals("warm-up provider reused", 1, client.prepares.get())
    }

    @Test
    fun notConfiguredWithoutProjectNumber() = runBlocking {
        val client = FakeClient()
        val a = attestor(client, project = null)
        a.warmUp()
        assertEquals(AttestationPayload.None(AttestationUnavailableReason.NOT_CONFIGURED), a.attest(hash))
        assertEquals(0, client.prepares.get())
    }

    @Test
    fun playServicesUnavailable() = runBlocking {
        val client = FakeClient()
        val a = attestor(client, gms = false)
        a.warmUp()
        assertEquals(AttestationPayload.None(AttestationUnavailableReason.PLAY_SERVICES_UNAVAILABLE), a.attest(hash))
        assertEquals(0, client.prepares.get())
    }

    @Test
    fun failedWarmUpIsRetriedOnceLazily() = runBlocking {
        val client = FakeClient(prepareFailures = ArrayDeque(listOf(IntegrityFailureKind.OTHER)))
        val a = attestor(client)
        a.warmUp()
        assertEquals(1, client.prepares.get())
        assertEquals(AttestationPayload.PlayIntegrity("token-from-provider-2"), a.attest(hash))
        assertEquals(2, client.prepares.get())
    }

    @Test
    fun lazyRetryFailureReportsTheReason() = runBlocking {
        val client = FakeClient(
            prepareFailures = ArrayDeque(listOf(IntegrityFailureKind.PLAY_SERVICES_UNAVAILABLE, IntegrityFailureKind.PLAY_SERVICES_UNAVAILABLE)),
        )
        val a = attestor(client)
        a.warmUp()
        assertEquals(AttestationPayload.None(AttestationUnavailableReason.PLAY_SERVICES_UNAVAILABLE), a.attest(hash))
        assertEquals("one warm-up plus one lazy retry", 2, client.prepares.get())
    }

    @Test
    fun invalidProviderIsPreparedAgainAndTheRequestRetriedOnce() = runBlocking {
        val client = FakeClient(requestFailures = ArrayDeque(listOf(IntegrityFailureKind.PROVIDER_INVALID)))
        val a = attestor(client)
        a.warmUp()
        assertEquals(AttestationPayload.PlayIntegrity("token-from-provider-2"), a.attest(hash))
        assertEquals(2, client.prepares.get())
    }

    @Test
    fun otherRequestFailuresAreReportedAsError() = runBlocking {
        val client = FakeClient(requestFailures = ArrayDeque(listOf(IntegrityFailureKind.OTHER)))
        assertEquals(AttestationPayload.None(AttestationUnavailableReason.ERROR), attestor(client).attest(hash))
        val notConfigured = FakeClient(prepareFailures = ArrayDeque(listOf(IntegrityFailureKind.NOT_CONFIGURED)))
        assertEquals(AttestationPayload.None(AttestationUnavailableReason.NOT_CONFIGURED), attestor(notConfigured).attest(hash))
    }

    @Test
    fun slowAttestationTimesOutAsError() = runBlocking {
        val a = attestor(FakeClient(hangOnRequest = true), timeoutMs = 100)
        assertEquals(AttestationPayload.None(AttestationUnavailableReason.ERROR), a.attest(hash))
    }

    @Test
    fun payloadJsonShapes() {
        assertEquals("""{"provider":"play_integrity","token":"t"}""", AttestationPayload.PlayIntegrity("t").toJson().toJsonString())
        assertEquals(
            """{"provider":"none","unavailable_reason":"disabled_by_policy"}""",
            AttestationPayload.None(AttestationUnavailableReason.DISABLED_BY_POLICY).toJson().toJsonString(),
        )
    }
}
