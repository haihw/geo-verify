package com.geoverify.sdk.internal.location

import com.geoverify.sdk.internal.configuration.LocationPolicy
import com.geoverify.sdk.internal.core.Clock
import com.geoverify.sdk.internal.evidence.LocationPermission
import com.geoverify.sdk.internal.evidence.UnavailableReason
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.time.TimeSource

/** Result of a location collection: usable fixes oldest first, or none with the reason. */
internal data class LocationOutcome(
    val fixes: List<RawFix>,
    /** Non-null exactly when [fixes] is empty. */
    val unavailableReason: UnavailableReason?,
)

internal interface LocationCollector {
    /**
     * Collects fixes per [policy]. Must release every platform listener before returning, including when the
     * calling coroutine is cancelled.
     */
    suspend fun collect(policy: LocationPolicy, permission: LocationPermission): LocationOutcome
}

/**
 * Gathers fixes from the preferred platform source until one of (sdk brief, protocol §4 `policy.location`):
 * - `max_fixes` usable fixes were received;
 * - the newest fix is within `desired_accuracy_m` and at least 2 fixes were received, or at least 1 after
 *   [singleFixGraceMs] (3 s);
 * - `timeout_ms` elapsed.
 *
 * Fixes without a valid accuracy or coordinates, and fixes older than `max_fix_age_ms` (monotonic clock), are
 * dropped. If the preferred source fails before producing any fix (for example Fused Location reports an error),
 * the next source (platform LocationManager) is tried. Zero fixes yields `unavailable` with the reason
 * (`timeout` when nothing arrived in time).
 *
 * Listener release: the current registration is stopped in a `finally` block, which runs on normal completion,
 * on failure and when the coroutine is cancelled (including by the overall verification timeout).
 */
internal class GatheringLocationCollector(
    private val selector: FixSourceSelector,
    private val clock: Clock,
    private val singleFixGraceMs: Long = SINGLE_FIX_GRACE_MS,
) : LocationCollector {

    companion object {
        const val SINGLE_FIX_GRACE_MS: Long = 3_000
        const val UPDATE_INTERVAL_MS: Long = 1_000
    }

    private sealed class Event(val generation: Int) {
        class Fix(generation: Int, val fix: RawFix) : Event(generation)
        class Failure(generation: Int, val reason: UnavailableReason) : Event(generation)
    }

    override suspend fun collect(policy: LocationPolicy, permission: LocationPermission): LocationOutcome {
        val sources = selector.sources()
        if (sources.isEmpty()) return LocationOutcome(emptyList(), UnavailableReason.UNSUPPORTED)

        val request = FixRequest(
            precise = permission == LocationPermission.PRECISE,
            intervalMs = UPDATE_INTERVAL_MS,
            maxFixAgeMs = policy.maxFixAgeMs,
            durationMs = policy.timeoutMs + UPDATE_INTERVAL_MS,
        )
        val events = Channel<Event>(Channel.UNLIMITED)
        val fixes = ArrayList<RawFix>()
        var registration: FixRegistration? = null
        var generation = 0
        var sourceIndex = 0
        var failure: UnavailableReason? = null

        // Starts sources from sourceIndex until one starts; false when none could.
        fun startNextSource(): Boolean {
            while (sourceIndex < sources.size) {
                val gen = ++generation
                val sink = object : FixSink {
                    override fun onFix(fix: RawFix) { events.trySend(Event.Fix(gen, fix)) }
                    override fun onError(reason: UnavailableReason) { events.trySend(Event.Failure(gen, reason)) }
                }
                try {
                    registration = sources[sourceIndex].start(request, sink)
                    return true
                } catch (e: SecurityException) {
                    failure = UnavailableReason.PERMISSION_DENIED
                    return false // another source would fail the same way
                } catch (e: Exception) {
                    failure = UnavailableReason.ERROR
                    sourceIndex++
                }
            }
            return false
        }

        try {
            if (!startNextSource()) return LocationOutcome(emptyList(), failure ?: UnavailableReason.ERROR)
            val started = TimeSource.Monotonic.markNow()

            while (fixes.size < policy.maxFixes) {
                val elapsed = started.elapsedNow().inWholeMilliseconds
                val remaining = policy.timeoutMs - elapsed
                if (remaining <= 0) break
                val newestIsAccurate = fixes.isNotEmpty() && fixes.last().horizontalAccuracyM!! <= policy.desiredAccuracyM
                if (newestIsAccurate && fixes.size >= 2) break
                val wait = if (newestIsAccurate) {
                    val graceLeft = singleFixGraceMs - elapsed
                    if (graceLeft <= 0) break
                    minOf(graceLeft, remaining)
                } else {
                    remaining
                }

                val result = withTimeoutOrNull(wait) { events.receiveCatching() } ?: continue
                val event = result.getOrNull() ?: break
                when (event) {
                    is Event.Fix -> if (accept(event.fix, policy)) fixes += event.fix
                    is Event.Failure -> {
                        if (event.generation != generation) continue // a source we already left
                        if (fixes.isNotEmpty()) break
                        failure = event.reason
                        if (event.reason == UnavailableReason.PERMISSION_DENIED) break
                        registration?.stop()
                        registration = null
                        sourceIndex++
                        if (!startNextSource()) break
                    }
                }
            }
        } finally {
            registration?.stop()
            events.close()
        }

        if (fixes.isEmpty()) return LocationOutcome(emptyList(), failure ?: UnavailableReason.TIMEOUT)
        // Oldest first by the monotonic clock (two platform providers can deliver slightly out of order). Wall
        // timestamps are left untouched, so a wall/monotonic disagreement still shows up as fix_time_regression.
        val ordered = if (fixes.all { it.elapsedRealtimeNanos > 0 }) fixes.sortedBy { it.elapsedRealtimeNanos } else fixes
        return LocationOutcome(ordered, null)
    }

    private fun accept(fix: RawFix, policy: LocationPolicy): Boolean {
        if (!FixMapper.isUsable(fix)) return false
        val age = FixMapper.ageMillis(fix, clock.elapsedRealtimeNanos(), clock.wallMillis())
        return age <= policy.maxFixAgeMs
    }
}
