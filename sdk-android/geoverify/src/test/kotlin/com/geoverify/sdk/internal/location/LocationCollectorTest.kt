package com.geoverify.sdk.internal.location

import com.geoverify.sdk.internal.configuration.LocationPolicy
import com.geoverify.sdk.internal.evidence.LocationPermission
import com.geoverify.sdk.internal.evidence.UnavailableReason
import com.geoverify.sdk.testing.FakeClock
import com.geoverify.sdk.testing.NOW_ELAPSED_NS
import com.geoverify.sdk.testing.NOW_MS
import com.geoverify.sdk.testing.rawFix
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.atomic.AtomicInteger
import kotlin.system.measureTimeMillis

class LocationCollectorTest {

    private val clock = FakeClock()
    private val policy = LocationPolicy(desiredAccuracyM = 100.0, timeoutMs = 2_000, maxFixAgeMs = 30_000, maxFixes = 3)

    /** Emits [fixes] synchronously on start, then optionally an error. Counts stops. */
    private class ScriptedSource(
        private val fixes: List<RawFix> = emptyList(),
        private val error: UnavailableReason? = null,
        private val throwOnStart: Exception? = null,
    ) : FixSource {
        val starts = AtomicInteger()
        val stops = AtomicInteger()
        val started = CompletableDeferred<FixRequest>()
        override fun start(request: FixRequest, sink: FixSink): FixRegistration {
            starts.incrementAndGet()
            throwOnStart?.let { throw it }
            started.complete(request)
            fixes.forEach(sink::onFix)
            error?.let(sink::onError)
            return FixRegistration { stops.incrementAndGet() }
        }
    }

    private fun collector(vararg sources: FixSource, graceMs: Long = 3_000) =
        GatheringLocationCollector({ sources.toList() }, clock, graceMs)

    private fun fixAt(i: Int, accuracy: Double = 10.0) =
        rawFix(accuracy = accuracy, timeMs = NOW_MS - 3_000 + i * 1_000, elapsedNanos = NOW_ELAPSED_NS - 3_000_000_000L + i * 1_000_000_000L)

    @Test
    fun stopsAfterTwoAccurateFixes() = runBlocking {
        val source = ScriptedSource(listOf(fixAt(0), fixAt(1), fixAt(2)))
        val outcome = collector(source).collect(policy, LocationPermission.PRECISE)
        assertEquals(2, outcome.fixes.size)
        assertNull(outcome.unavailableReason)
        assertEquals(1, source.stops.get())
        assertEquals(true, source.started.await().precise)
    }

    @Test
    fun stopsAtMaxFixesWhenNoneIsAccurateEnough() = runBlocking {
        val source = ScriptedSource(List(5) { fixAt(it, accuracy = 500.0) })
        val outcome = collector(source).collect(policy, LocationPermission.APPROXIMATE)
        assertEquals(3, outcome.fixes.size)
        assertEquals(false, source.started.await().precise)
        assertEquals(1, source.stops.get())
    }

    @Test
    fun singleAccurateFixIsEnoughAfterTheGracePeriod() = runBlocking {
        val source = ScriptedSource(listOf(fixAt(0)))
        var outcome: LocationOutcome? = null
        val took = measureTimeMillis { outcome = collector(source, graceMs = 150).collect(policy, LocationPermission.PRECISE) }
        assertEquals(1, outcome!!.fixes.size)
        assertTrue("waited for the grace period, not the timeout: $took ms", took in 100..1_500)
        assertEquals(1, source.stops.get())
    }

    @Test
    fun noFixesWithinTimeoutIsUnavailableTimeout() = runBlocking {
        val source = ScriptedSource()
        val outcome = collector(source).collect(policy.copy(timeoutMs = 100), LocationPermission.PRECISE)
        assertEquals(emptyList<RawFix>(), outcome.fixes)
        assertEquals(UnavailableReason.TIMEOUT, outcome.unavailableReason)
        assertEquals(1, source.stops.get())
    }

    @Test
    fun dropsStaleAndInvalidFixes() = runBlocking {
        val stale = rawFix(elapsedNanos = NOW_ELAPSED_NS - 31_000_000_000L)
        val noAccuracy = rawFix(accuracy = null)
        val zeroAccuracy = rawFix(accuracy = 0.0)
        val badLatitude = rawFix(lat = 91.0)
        val nan = rawFix(lon = Double.NaN)
        val good = fixAt(2)
        val source = ScriptedSource(listOf(stale, noAccuracy, zeroAccuracy, badLatitude, nan, good))
        val outcome = collector(source, graceMs = 50).collect(policy, LocationPermission.PRECISE)
        assertEquals(listOf(good), outcome.fixes)
    }

    @Test
    fun ordersFixesByMonotonicTime() = runBlocking {
        val source = ScriptedSource(listOf(fixAt(2, 500.0), fixAt(0, 500.0), fixAt(1, 500.0)))
        val outcome = collector(source).collect(policy, LocationPermission.PRECISE)
        assertEquals(listOf(fixAt(0, 500.0), fixAt(1, 500.0), fixAt(2, 500.0)), outcome.fixes)
    }

    @Test
    fun fallsBackToTheNextSourceWhenThePreferredOneFails() = runBlocking {
        val fused = ScriptedSource(error = UnavailableReason.ERROR)
        val platform = ScriptedSource(listOf(fixAt(0), fixAt(1)))
        val outcome = collector(fused, platform).collect(policy, LocationPermission.PRECISE)
        assertEquals(2, outcome.fixes.size)
        assertEquals(1, fused.stops.get())
        assertEquals(1, platform.stops.get())
    }

    @Test
    fun fallsBackWhenThePreferredSourceThrowsOnStart() = runBlocking {
        val fused = ScriptedSource(throwOnStart = IllegalStateException("no client"))
        val platform = ScriptedSource(listOf(fixAt(0), fixAt(1)))
        assertEquals(2, collector(fused, platform).collect(policy, LocationPermission.PRECISE).fixes.size)
        assertEquals(1, platform.stops.get())
    }

    @Test
    fun revokedPermissionIsReportedWithoutTryingOtherSources() = runBlocking {
        val fused = ScriptedSource(throwOnStart = SecurityException("revoked"))
        val platform = ScriptedSource(listOf(fixAt(0)))
        val outcome = collector(fused, platform).collect(policy, LocationPermission.PRECISE)
        assertEquals(UnavailableReason.PERMISSION_DENIED, outcome.unavailableReason)
        assertEquals(0, platform.starts.get())
    }

    @Test
    fun allSourcesFailingReportsTheLastReason() = runBlocking {
        val outcome = collector(ScriptedSource(error = UnavailableReason.ERROR), ScriptedSource(error = UnavailableReason.SERVICES_DISABLED))
            .collect(policy, LocationPermission.PRECISE)
        assertEquals(UnavailableReason.SERVICES_DISABLED, outcome.unavailableReason)
    }

    @Test
    fun cancellationRemovesLocationUpdates() = runBlocking {
        val source = ScriptedSource()
        val job = async(Dispatchers.Default) { collector(source).collect(policy.copy(timeoutMs = 60_000), LocationPermission.PRECISE) }
        withTimeout(5_000) { source.started.await() }
        job.cancel()
        runCatching { job.await() }
        assertTrue(job.isCancelled)
        assertEquals(1, source.stops.get())
    }
}

class FixMapperTest {

    @Test
    fun mapsFieldsPerProtocol() {
        val raw = rawFix(speed = null, bearing = 360.0, provider = "gps", simulated = true)
        val e = FixMapper.toEvidence(raw, NOW_ELAPSED_NS, NOW_MS)
        assertEquals(200L, e.ageMs) // from elapsedRealtimeNanos
        assertNull(e.speedMps)
        assertEquals(0.0, e.courseDeg!!, 0.0)
        assertEquals("gps", e.provider)
        assertEquals(true, e.simulated)
        assertNull("Android never knows", e.fromAccessory)
    }

    @Test
    fun ageFallsBackToWallClockWithoutMonotonicTime() {
        val raw = rawFix(timeMs = NOW_MS - 1_234, elapsedNanos = 0)
        assertEquals(1_234L, FixMapper.ageMillis(raw, NOW_ELAPSED_NS, NOW_MS))
    }

    @Test
    fun outOfRangeOptionalsBecomeNull() {
        val raw = rawFix().copy(altitudeM = 200_000.0, verticalAccuracyM = -1.0, speedMps = -3.0, bearingDeg = -10.0, bearingAccuracyDeg = Double.NaN)
        val e = FixMapper.toEvidence(raw, NOW_ELAPSED_NS, NOW_MS)
        assertNull(e.altitudeM)
        assertNull(e.verticalAccuracyM)
        assertNull(e.speedMps)
        assertNull(e.courseDeg)
        assertNull(e.courseAccuracyDeg)
    }

    @Test
    fun providerCodes() {
        assertEquals("fused", FixMapper.providerCode("fused"))
        assertEquals("network", FixMapper.providerCode("network"))
        assertEquals("passive", FixMapper.providerCode("passive"))
        assertEquals("unknown", FixMapper.providerCode("my-mock-app"))
        assertEquals("unknown", FixMapper.providerCode(null))
    }
}
