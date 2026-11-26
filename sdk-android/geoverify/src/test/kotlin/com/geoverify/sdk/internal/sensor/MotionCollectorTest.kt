package com.geoverify.sdk.internal.sensor

import com.geoverify.sdk.internal.configuration.MotionPolicy
import com.geoverify.sdk.internal.evidence.SectionStatus
import com.geoverify.sdk.internal.evidence.UnavailableReason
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
import kotlin.math.sqrt

class MotionCollectorTest {

    @Test
    fun meanAndPopulationStddevOfMagnitudes() {
        val stats = MagnitudeStats()
        listOf(1.0, 2.0, 3.0, 4.0).forEach(stats::addMagnitude)
        val s = stats.snapshot()
        assertEquals(4L, s.count)
        assertEquals(2.5, s.mean!!, 1e-12)
        assertEquals(sqrt(1.25), s.stddev!!, 1e-12)
    }

    @Test
    fun magnitudeIncludesAllAxes() {
        assertEquals(5.0, MagnitudeStats.magnitude(3f, 4f, 0f), 1e-9)
        val stats = MagnitudeStats()
        repeat(50) { stats.add(0f, 0f, 9.80665f) }
        val s = stats.snapshot()
        assertEquals(9.80665, s.mean!!, 1e-5)
        assertEquals(0.0, s.stddev!!, 1e-9)
    }

    @Test
    fun emptyAndNonFiniteInput() {
        val stats = MagnitudeStats()
        stats.addMagnitude(Double.NaN)
        val s = stats.snapshot()
        assertEquals(0L, s.count)
        assertNull(s.mean)
        assertNull(s.stddev)
        assertEquals(SectionStatus.UNAVAILABLE, SamplingMotionCollector.summarise(1000, s, null).status)
    }

    private class FakeSensors(
        override val hasAccelerometer: Boolean = true,
        override val hasGyroscope: Boolean = true,
    ) : MotionSensorSource {
        val stops = AtomicInteger()
        val started = CompletableDeferred<Int>()
        override fun start(samplingPeriodMicros: Int, sink: MotionSink): SensorRegistration {
            repeat(50) {
                sink.onAccelerometer(0f, 0f, if (it % 2 == 0) 9.7f else 9.9f)
                if (hasGyroscope) sink.onGyroscope(0.01f, 0f, 0f)
            }
            started.complete(samplingPeriodMicros)
            return SensorRegistration { stops.incrementAndGet() }
        }
    }

    @Test
    fun collectsAggregatesAndUnregisters() = runBlocking {
        val sensors = FakeSensors()
        val section = SamplingMotionCollector(sensors).collect(MotionPolicy(enabled = true, windowMs = 20, sampleRateHz = 50))
        assertEquals(SectionStatus.COLLECTED, section.status)
        assertEquals(20L, section.windowMs)
        assertEquals(50L, section.sampleCount)
        assertEquals(9.8, section.accelMagnitudeMean!!, 1e-5)
        assertEquals(0.1, section.accelMagnitudeStddev!!, 1e-5)
        assertEquals(0.01, section.gyroMagnitudeMean!!, 1e-6)
        assertEquals(20_000, sensors.started.await())
        assertEquals(1, sensors.stops.get())
    }

    @Test
    fun missingGyroscopeStillCollectsAccelerometer() = runBlocking {
        val section = SamplingMotionCollector(FakeSensors(hasGyroscope = false)).collect(MotionPolicy(true, 10, 50))
        assertEquals(SectionStatus.COLLECTED, section.status)
        assertNull(section.gyroMagnitudeMean)
        assertNull(section.gyroMagnitudeStddev)
    }

    @Test
    fun missingAccelerometerIsUnsupported() = runBlocking {
        val sensors = FakeSensors(hasAccelerometer = false)
        val section = SamplingMotionCollector(sensors).collect(MotionPolicy(true, 10, 50))
        assertEquals(SectionStatus.UNAVAILABLE, section.status)
        assertEquals(UnavailableReason.UNSUPPORTED, section.reason)
        assertEquals(0, sensors.stops.get())
    }

    @Test
    fun disabledByPolicyIsNotRequested() = runBlocking {
        val section = SamplingMotionCollector(FakeSensors()).collect(MotionPolicy(false, 1000, 50))
        assertEquals(SectionStatus.NOT_REQUESTED, section.status)
    }

    @Test
    fun cancellationUnregistersSensors() = runBlocking {
        val sensors = FakeSensors()
        val job = async(Dispatchers.Default) { SamplingMotionCollector(sensors).collect(MotionPolicy(true, 60_000, 50)) }
        withTimeout(5_000) { sensors.started.await() }
        job.cancel()
        runCatching { job.await() }
        assertTrue(job.isCancelled)
        assertEquals(1, sensors.stops.get())
    }
}
