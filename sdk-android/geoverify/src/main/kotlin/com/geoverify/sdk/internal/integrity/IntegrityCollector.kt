package com.geoverify.sdk.internal.integrity

import com.geoverify.sdk.internal.core.catchingFailures
import com.geoverify.sdk.internal.evidence.IntegritySection
import com.geoverify.sdk.internal.evidence.SectionStatus
import com.geoverify.sdk.internal.evidence.UnavailableReason
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.withContext

internal interface IntegrityCollector {
    suspend fun collect(): IntegritySection
}

/** Runs the [IntegrityDetector] on the IO dispatcher (file probes) and wraps the codes in an evidence section. */
internal class DefaultIntegrityCollector(
    private val detector: IntegrityDetector,
    private val ioDispatcher: CoroutineDispatcher,
) : IntegrityCollector {
    override suspend fun collect(): IntegritySection = catchingFailures({ IntegritySection.unavailable(UnavailableReason.ERROR) }) {
        val indicators = withContext(ioDispatcher) { detector.detect() }
        IntegritySection(SectionStatus.COLLECTED, indicators = indicators)
    }
}
