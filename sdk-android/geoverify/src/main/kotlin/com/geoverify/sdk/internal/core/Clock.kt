package com.geoverify.sdk.internal.core

import java.util.TimeZone

/**
 * Time sources used for evidence. Injected so the orchestrator and collectors are deterministic in tests.
 *
 * The wall clock is only reported as evidence; the backend never trusts it for freshness (the challenge is
 * the freshness proof). Fix ages come from the monotonic clock.
 */
internal interface Clock {
    /** Wall-clock time, milliseconds since the Unix epoch (`System.currentTimeMillis`). */
    fun wallMillis(): Long

    /** Monotonic time since boot including deep sleep (`SystemClock.elapsedRealtimeNanos` on Android). */
    fun elapsedRealtimeNanos(): Long

    /** Local UTC offset at [atWallMillis], in minutes. */
    fun utcOffsetMinutes(atWallMillis: Long): Int = TimeZone.getDefault().getOffset(atWallMillis) / 60_000
}
