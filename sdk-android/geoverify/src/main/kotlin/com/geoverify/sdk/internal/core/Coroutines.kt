package com.geoverify.sdk.internal.core

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlin.coroutines.cancellation.CancellationException

/**
 * Runs [block] and turns any failure into [onFailure], **except** cancellation of the calling coroutine, which
 * always propagates (Kotlin convention; also required so that `withTimeout` and `Job.cancel` work).
 *
 * A [CancellationException] that is *not* caused by our own cancellation (for example a cancelled Play
 * services `Task` surfacing through `await()`) is treated as an ordinary failure.
 */
internal suspend inline fun <T> catchingFailures(onFailure: (Throwable) -> T, block: () -> T): T =
    try {
        block()
    } catch (e: CancellationException) {
        currentCoroutineContext().ensureActive()
        onFailure(e)
    } catch (e: Exception) {
        onFailure(e)
    }
