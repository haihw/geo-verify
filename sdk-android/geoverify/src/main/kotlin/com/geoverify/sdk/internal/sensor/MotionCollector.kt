package com.geoverify.sdk.internal.sensor

import com.geoverify.sdk.internal.configuration.MotionPolicy
import com.geoverify.sdk.internal.core.catchingFailures
import com.geoverify.sdk.internal.evidence.MotionSection
import com.geoverify.sdk.internal.evidence.SectionStatus
import com.geoverify.sdk.internal.evidence.UnavailableReason
import kotlinx.coroutines.delay
import kotlin.math.sqrt

/** Running mean and population standard deviation of vector magnitudes (Welford). Thread-safe. */
internal class MagnitudeStats {
    private var count = 0L
    private var mean = 0.0
    private var m2 = 0.0

    @Synchronized
    fun add(x: Float, y: Float, z: Float) {
        addMagnitude(magnitude(x, y, z))
    }

    @Synchronized
    fun addMagnitude(value: Double) {
        if (!value.isFinite()) return
        count++
        val delta = value - mean
        mean += delta / count
        m2 += delta * (value - mean)
    }

    @Synchronized
    fun snapshot(): Summary = Summary(count, if (count > 0) mean else null, if (count > 0) sqrt(m2 / count) else null)

    data class Summary(val count: Long, val mean: Double?, val stddev: Double?)

    companion object {
        fun magnitude(x: Float, y: Float, z: Float): Double {
            val dx = x.toDouble(); val dy = y.toDouble(); val dz = z.toDouble()
            return sqrt(dx * dx + dy * dy + dz * dz)
        }
    }
}

/** Receives raw sensor samples. Called on the sensor thread. */
internal interface MotionSink {
    fun onAccelerometer(x: Float, y: Float, z: Float)
    fun onGyroscope(x: Float, y: Float, z: Float)
}

internal fun interface SensorRegistration {
    fun stop()
}

/** Platform motion sensors (accelerometer including gravity, m/s²; gyroscope, rad/s). */
internal interface MotionSensorSource {
    val hasAccelerometer: Boolean
    val hasGyroscope: Boolean
    fun start(samplingPeriodMicros: Int, sink: MotionSink): SensorRegistration
}

internal interface MotionCollector {
    suspend fun collect(policy: MotionPolicy): MotionSection
}

/**
 * Samples the accelerometer and gyroscope for `window_ms` at `sample_rate_hz` and reports aggregates only
 * (magnitude mean and population standard deviation): no raw samples leave the device.
 *
 * Missing accelerometer → `unavailable/unsupported`. A missing gyroscope (common on low-end devices) still yields
 * a collected section with null gyroscope fields. Listeners are always unregistered, also on cancellation.
 *
 * Security: sensor streams can be synthesised too; this is consistency evidence for the backend, never proof.
 */
internal class SamplingMotionCollector(private val source: MotionSensorSource) : MotionCollector {

    override suspend fun collect(policy: MotionPolicy): MotionSection {
        if (!policy.enabled) return MotionSection.NOT_REQUESTED
        return catchingFailures({ MotionSection.unavailable(UnavailableReason.ERROR) }) {
            if (!source.hasAccelerometer) return MotionSection.unavailable(UnavailableReason.UNSUPPORTED)
            val accel = MagnitudeStats()
            val gyro = MagnitudeStats()
            val periodMicros = (1_000_000 / policy.sampleRateHz).coerceAtLeast(1)
            val registration = source.start(periodMicros, object : MotionSink {
                override fun onAccelerometer(x: Float, y: Float, z: Float) = accel.add(x, y, z)
                override fun onGyroscope(x: Float, y: Float, z: Float) = gyro.add(x, y, z)
            })
            try {
                delay(policy.windowMs)
            } finally {
                registration.stop()
            }
            summarise(policy.windowMs, accel.snapshot(), if (source.hasGyroscope) gyro.snapshot() else null)
        }
    }

    companion object {
        fun summarise(windowMs: Long, accel: MagnitudeStats.Summary, gyro: MagnitudeStats.Summary?): MotionSection {
            if (accel.count == 0L) return MotionSection.unavailable(UnavailableReason.TIMEOUT)
            return MotionSection(
                status = SectionStatus.COLLECTED,
                windowMs = windowMs,
                sampleCount = accel.count,
                accelMagnitudeMean = accel.mean,
                accelMagnitudeStddev = accel.stddev,
                gyroMagnitudeMean = gyro?.mean,
                gyroMagnitudeStddev = gyro?.stddev,
            )
        }
    }
}
