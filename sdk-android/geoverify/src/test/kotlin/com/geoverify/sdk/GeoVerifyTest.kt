package com.geoverify.sdk

import com.geoverify.sdk.internal.core.ResultMapper
import com.geoverify.sdk.internal.transport.GeoVerifyApi
import com.geoverify.sdk.testing.TestEnvironment
import com.geoverify.sdk.testing.challengeBody
import com.geoverify.sdk.testing.decisionBody
import com.geoverify.sdk.testing.jsonResponse
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** The public facade, wired to fakes through the internal install hook. */
class GeoVerifyTest {

    private val env = TestEnvironment()
    private val config = GeoVerifyConfiguration(clientKey = "pk_test_abc", environment = Environment.SANDBOX)

    @After
    fun reset() = GeoVerify.resetForTesting()

    private fun backend() {
        env.transport.always(GeoVerifyApi.CHALLENGES_PATH) { jsonResponse(201, challengeBody()) }
        env.transport.always(GeoVerifyApi.VERIFICATIONS_PATH) { jsonResponse(200, decisionBody()) }
    }

    /** A single-thread executor standing in for the main thread, so delivery thread and count can be checked. */
    private class MainThread : Executor {
        val executor = Executors.newSingleThreadExecutor { r -> Thread(r, "fake-main") }
        override fun execute(command: Runnable) = executor.execute(command)
    }

    @Test
    fun notInitialised() = runBlocking {
        GeoVerify.resetForTesting()
        assertEquals(ResultMapper.local(VerificationReason.SDK_NOT_INITIALIZED), GeoVerify.verifyLocation())
    }

    @Test
    fun invalidConfigurationIsReportedOnEveryCallWithoutNetwork() = runBlocking {
        backend()
        GeoVerify.install(config.copy(clientKey = " "), env.dependencies())
        assertEquals(ResultMapper.local(VerificationReason.CONFIGURATION_INVALID), GeoVerify.verifyLocation())
        GeoVerify.install(config.copy(environment = Environment.Custom("http://geo.example.com")), env.dependencies())
        assertEquals(ResultMapper.local(VerificationReason.CONFIGURATION_INVALID), GeoVerify.verifyLocation())
        GeoVerify.install(config.copy(clientKey = "sk_live_secret"), env.dependencies())
        assertEquals(ResultMapper.local(VerificationReason.CONFIGURATION_INVALID), GeoVerify.verifyLocation())
        assertTrue(env.transport.requests.isEmpty())
        assertEquals("no warm-up for an invalid configuration", 0, env.attestation.warmUps.get())
    }

    @Test
    fun initialiseWarmsUpInTheBackground() {
        GeoVerify.install(config, env.dependencies())
        val deadline = System.currentTimeMillis() + 5_000
        while (env.attestation.warmUps.get() == 0 && System.currentTimeMillis() < deadline) Thread.sleep(10)
        assertEquals(1, env.attestation.warmUps.get())
    }

    @Test
    fun suspendApiReturnsTheDecision() = runBlocking {
        backend()
        GeoVerify.install(config, env.dependencies())
        assertTrue(GeoVerify.verifyLocation(VerificationOptions(10_000)) is VerificationResult.Verified)
    }

    @Test
    fun concurrentCallsEachRunTheirOwnFlow() = runBlocking {
        backend()
        GeoVerify.install(config, env.dependencies())
        val results = List(4) { async { GeoVerify.verifyLocation() } }.awaitAll()
        assertTrue(results.all { it is VerificationResult.Verified })
        assertEquals(4, env.transport.requestsTo(GeoVerifyApi.CHALLENGES_PATH).size)
    }

    @Test
    fun callbackIsDeliveredExactlyOnceOnTheMainExecutor() {
        backend()
        val main = MainThread()
        env.mainExecutor = main
        GeoVerify.install(config, env.dependencies())
        val results = Collections.synchronizedList(ArrayList<Pair<VerificationResult, String>>())
        val done = CountDownLatch(1)
        val handle = GeoVerify.verifyLocation { result ->
            results += result to Thread.currentThread().name
            done.countDown()
        }
        assertTrue(done.await(10, TimeUnit.SECONDS))
        handle.cancel() // after delivery: no effect
        main.executor.shutdown()
        assertTrue(main.executor.awaitTermination(5, TimeUnit.SECONDS))
        assertEquals(1, results.size)
        assertTrue(results[0].first is VerificationResult.Verified)
        assertEquals("fake-main", results[0].second)
    }

    @Test
    fun callbackCancelDeliversCancelledOnceAndReleasesCollectors() {
        backend()
        env.location.hang = true
        val main = MainThread()
        env.mainExecutor = main
        GeoVerify.install(config, env.dependencies())
        val results = Collections.synchronizedList(ArrayList<VerificationResult>())
        val handle = GeoVerify.verifyLocation(VerificationOptions(60_000)) { results += it }

        runBlocking { kotlinx.coroutines.withTimeout(5_000) { env.location.started.await() } }
        handle.cancel()
        handle.cancel()
        runBlocking { kotlinx.coroutines.withTimeout(5_000) { env.location.released.await() } }
        Thread.sleep(200) // let any (incorrect) second delivery arrive
        main.executor.shutdown()
        assertTrue(main.executor.awaitTermination(5, TimeUnit.SECONDS))

        assertEquals(listOf<VerificationResult>(ResultMapper.local(VerificationReason.CANCELLED)), results.toList())
        assertTrue(env.transport.requestsTo(GeoVerifyApi.VERIFICATIONS_PATH).isEmpty())
    }
}
