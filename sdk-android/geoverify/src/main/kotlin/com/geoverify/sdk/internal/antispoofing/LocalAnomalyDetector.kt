package com.geoverify.sdk.internal.antispoofing

import com.geoverify.sdk.internal.evidence.FixEvidence
import kotlin.math.asin
import kotlin.math.cos
import kotlin.math.min
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Local anomaly detection over the fixes of one verification (protocol §6.1). Pure and deterministic.
 *
 * The codes are supplementary findings sent in `location.local_anomalies`; the backend recomputes everything it
 * relies on, so this never decides an outcome on the device.
 */
internal object LocalAnomalyDetector {
    const val FIX_TIME_REGRESSION: String = "fix_time_regression"
    const val FIX_JUMP: String = "fix_jump"
    const val FUTURE_FIX: String = "future_fix"
    const val DUPLICATE_FIXES: String = "duplicate_fixes"

    /** Speed of sound at sea level; faster than any ordinary mobile device moves. */
    const val MAX_PLAUSIBLE_SPEED_MPS: Double = 340.0
    const val FUTURE_TOLERANCE_MS: Long = 5_000
    const val DUPLICATE_THRESHOLD: Int = 3

    private const val EARTH_RADIUS_M = 6_371_008.8

    /**
     * @param fixes Fixes in the order they are sent (oldest first).
     * @param collectedAtMs `collected_at_ms` of the evidence document.
     * @return Codes in a fixed order: fix_time_regression, fix_jump, future_fix, duplicate_fixes.
     */
    fun detect(fixes: List<FixEvidence>, collectedAtMs: Long): List<String> {
        val codes = ArrayList<String>(4)
        if (fixes.zipWithNext().any { (a, b) -> b.timestampMs < a.timestampMs }) codes += FIX_TIME_REGRESSION
        if (fixes.zipWithNext().any { (a, b) -> isJump(a, b) }) codes += FIX_JUMP
        if (fixes.any { it.timestampMs > collectedAtMs + FUTURE_TOLERANCE_MS }) codes += FUTURE_FIX
        if (hasDuplicates(fixes)) codes += DUPLICATE_FIXES
        return codes
    }

    /**
     * Consecutive fixes imply more than [MAX_PLAUSIBLE_SPEED_MPS] once both accuracy radii are subtracted from
     * the great-circle distance. Simultaneous (or time-reversed) fixes are a jump when they are farther apart
     * than their accuracy radii allow at all.
     */
    fun isJump(a: FixEvidence, b: FixEvidence): Boolean {
        val distance = haversineMeters(a.latitude, a.longitude, b.latitude, b.longitude)
        val excess = distance - a.horizontalAccuracyM - b.horizontalAccuracyM
        if (excess <= 0.0) return false
        val seconds = (b.timestampMs - a.timestampMs) / 1000.0
        if (seconds <= 0.0) return true
        return excess / seconds > MAX_PLAUSIBLE_SPEED_MPS
    }

    /** At least [DUPLICATE_THRESHOLD] fixes with bit-identical latitude, longitude and horizontal accuracy. */
    fun hasDuplicates(fixes: List<FixEvidence>): Boolean =
        fixes.groupingBy { Triple(it.latitude.toRawBits(), it.longitude.toRawBits(), it.horizontalAccuracyM.toRawBits()) }
            .eachCount().values.any { it >= DUPLICATE_THRESHOLD }

    /** Great-circle distance in metres (haversine, mean Earth radius). */
    fun haversineMeters(lat1: Double, lon1: Double, lat2: Double, lon2: Double): Double {
        val p1 = Math.toRadians(lat1)
        val p2 = Math.toRadians(lat2)
        val dp = p2 - p1
        val dl = Math.toRadians(lon2 - lon1)
        val h = sin(dp / 2) * sin(dp / 2) + cos(p1) * cos(p2) * sin(dl / 2) * sin(dl / 2)
        return 2 * EARTH_RADIUS_M * asin(min(1.0, sqrt(h)))
    }
}
