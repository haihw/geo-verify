package com.geoverify.sdk.internal.location

import com.geoverify.sdk.internal.evidence.UnavailableReason

/** What the collector asks a platform source for. */
internal data class FixRequest(
    /** True when FINE permission is granted (high-accuracy priority, GPS provider allowed). */
    val precise: Boolean,
    val intervalMs: Long,
    /** Lets the platform hand back a recent cached fix no older than this. */
    val maxFixAgeMs: Long,
    /** Upper bound after which the platform may stop updates on its own (a safety net; the SDK stops first). */
    val durationMs: Long,
)

/** Receives fixes and errors from a [FixSource]. Called on arbitrary threads; implementations must be thread-safe. */
internal interface FixSink {
    fun onFix(fix: RawFix)
    fun onError(reason: UnavailableReason)
}

/** Stops the updates started by [FixSource.start]. Idempotent. */
internal fun interface FixRegistration {
    fun stop()
}

/**
 * A platform location stream (Fused Location Provider or LocationManager). [start] must not block; it may throw
 * [SecurityException] when the permission was revoked.
 */
internal interface FixSource {
    fun start(request: FixRequest, sink: FixSink): FixRegistration
}

/** Picks location sources in order of preference (Fused first when Google Play services are available). */
internal fun interface FixSourceSelector {
    suspend fun sources(): List<FixSource>
}
