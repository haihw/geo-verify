package com.geoverify.sdk.internal.location

import com.geoverify.sdk.internal.evidence.FixEvidence

/**
 * A location fix as read from the platform, before validation. Platform adapters fill each optional field only
 * when the OS says it is valid (`hasSpeed()`, `hasBearing()`, `has*Accuracy()`, …), so null means unknown.
 */
internal data class RawFix(
    val latitude: Double,
    val longitude: Double,
    val horizontalAccuracyM: Double?,
    val altitudeM: Double?,
    val verticalAccuracyM: Double?,
    val speedMps: Double?,
    val speedAccuracyMps: Double?,
    val bearingDeg: Double?,
    val bearingAccuracyDeg: Double?,
    /** The fix's own wall-clock time (`Location.getTime`). */
    val timeMillis: Long,
    /** Monotonic time of the fix (`Location.getElapsedRealtimeNanos`); 0 when unknown. */
    val elapsedRealtimeNanos: Long,
    /** Wire provider code: `fused`, `gps`, `network`, `passive` or `unknown`. */
    val provider: String,
    /** `isMock` (API 31+) or `isFromMockProvider`; null when the OS does not say. */
    val simulated: Boolean?,
)

/** Validation and mapping of raw fixes to evidence (protocol §6 "Fields"). Pure functions. */
internal object FixMapper {
    private const val NANOS_PER_MILLI = 1_000_000L
    private const val MAX_ABS_AGE_MS = 86_400_000L
    private val PROVIDERS = setOf("fused", "gps", "network", "passive")

    /** Maps a platform provider name to its wire code. */
    fun providerCode(provider: String?): String = provider?.lowercase()?.takeIf { it in PROVIDERS } ?: "unknown"

    /**
     * True when the fix can be sent at all: finite coordinates in range, a positive horizontal accuracy and a
     * plausible timestamp. Fixes failing this are dropped, not sent (schema requires these fields).
     */
    fun isUsable(fix: RawFix): Boolean {
        val acc = fix.horizontalAccuracyM ?: return false
        return fix.latitude.isFinite() && fix.latitude in -90.0..90.0 &&
            fix.longitude.isFinite() && fix.longitude in -180.0..180.0 &&
            acc.isFinite() && acc > 0.0 && acc <= 1_000_000.0 &&
            fix.timeMillis > 0
    }

    /**
     * Age of [fix] in milliseconds at the moment described by ([nowElapsedNanos], [nowWallMillis]). Uses the
     * monotonic clock, which a user cannot change; falls back to wall time only when the fix has no monotonic
     * timestamp.
     */
    fun ageMillis(fix: RawFix, nowElapsedNanos: Long, nowWallMillis: Long): Long =
        if (fix.elapsedRealtimeNanos > 0) (nowElapsedNanos - fix.elapsedRealtimeNanos) / NANOS_PER_MILLI
        else nowWallMillis - fix.timeMillis

    /** Maps a usable fix to evidence. Out-of-range optional values become null rather than invalid evidence. */
    fun toEvidence(fix: RawFix, nowElapsedNanos: Long, nowWallMillis: Long): FixEvidence {
        val age = ageMillis(fix, nowElapsedNanos, nowWallMillis)
        return FixEvidence(
            latitude = fix.latitude,
            longitude = fix.longitude,
            horizontalAccuracyM = fix.horizontalAccuracyM!!,
            altitudeM = fix.altitudeM.inRange(-12_000.0, 100_000.0),
            verticalAccuracyM = fix.verticalAccuracyM.inRange(0.0, 100_000.0),
            speedMps = fix.speedMps.inRange(0.0, 2_000.0),
            speedAccuracyMps = fix.speedAccuracyMps.inRange(0.0, 2_000.0),
            courseDeg = normaliseCourse(fix.bearingDeg),
            courseAccuracyDeg = fix.bearingAccuracyDeg.inRange(0.0, 360.0),
            timestampMs = fix.timeMillis,
            ageMs = age.takeIf { it in -MAX_ABS_AGE_MS..MAX_ABS_AGE_MS },
            provider = providerCode(fix.provider),
            simulated = fix.simulated,
            fromAccessory = null,
        )
    }

    /** Course must be in [0, 360). Android bearings are already in range; 360 wraps to 0, negatives are invalid. */
    fun normaliseCourse(bearing: Double?): Double? {
        if (bearing == null || !bearing.isFinite() || bearing < 0.0 || bearing > 360.0) return null
        return if (bearing == 360.0) 0.0 else bearing
    }

    private fun Double?.inRange(min: Double, max: Double): Double? =
        this?.takeIf { it.isFinite() && it >= min && it <= max }
}
