package com.geoverify.sdk.internal.network

import com.geoverify.sdk.internal.configuration.RadioPolicy
import com.geoverify.sdk.internal.core.Clock
import com.geoverify.sdk.internal.core.catchingFailures
import com.geoverify.sdk.internal.evidence.CellType
import com.geoverify.sdk.internal.evidence.LocationPermission
import com.geoverify.sdk.internal.evidence.UnavailableReason
import com.geoverify.sdk.internal.location.LocationAccess
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.async
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull

/**
 * A Wi-Fi access point as the platform reports it: a `ScanResult`, or the `WifiInfo` of the current connection.
 * A plain class rather than a data class so that [ssid] never shows up in a generated `toString`.
 */
internal class RawWifiAp(
    val bssid: String?,
    /**
     * Network name, read **only** so that [RadioEvidenceMapper] can honour the owner's `_nomap` opt-out. It is
     * never copied into the evidence, never logged and left out of [toString].
     */
    val ssid: String?,
    /** `ScanResult.level` / `WifiInfo.getRssi()`, dBm. */
    val rssiDbm: Int,
    /** `ScanResult.frequency` / `WifiInfo.getFrequency()`, MHz. */
    val frequencyMhz: Int,
    /** `ScanResult.timestamp`: microseconds since boot (elapsedRealtime). Null for the connection info. */
    val timestampMicros: Long?,
) {
    override fun toString(): String =
        "RawWifiAp(bssid=$bssid, rssiDbm=$rssiDbm, frequencyMhz=$frequencyMhz, timestampMicros=$timestampMicros)"
}

/** The system's cached scan results and the access point the device is associated with (if any). */
internal data class WifiSnapshot(
    val scanResults: List<RawWifiAp>,
    val connected: RawWifiAp?,
)

/**
 * A cell as the platform reports it, before validation. Int fields carry [RadioEvidenceMapper.UNAVAILABLE]
 * (`CellInfo.UNAVAILABLE`) when unknown or not applicable to the technology; [cellId] carries
 * [RadioEvidenceMapper.UNAVAILABLE_LONG] (see [RadioEvidenceMapper.widenCellId]).
 */
internal data class RawCell(
    val type: CellType,
    /** `getMccString()` (API 28+) or [RadioEvidenceMapper.legacyMcc]. */
    val mcc: String?,
    /** `getMncString()` (API 28+) or [RadioEvidenceMapper.legacyMnc]. */
    val mnc: String?,
    /** LAC (GSM, WCDMA, TD-SCDMA) or TAC (LTE, NR). */
    val areaCode: Int,
    /** CID, UTRAN CI, LTE ECI or NR NCI. */
    val cellId: Long,
    /** LTE/NR PCI, WCDMA PSC or TD-SCDMA CPID. */
    val pci: Int,
    val signalDbm: Int,
    val timingAdvance: Int,
    val registered: Boolean,
    /** `CellInfo.getTimestampMillis()` (API 30+, elapsedRealtime ms), else null. */
    val timestampMillis: Long?,
    /** `CellInfo.getTimeStamp()` (elapsedRealtime ns). */
    val timestampNanos: Long?,
)

/** Thin platform layer (WifiManager, TelephonyManager); faked in tests. */
internal interface RadioProbe {
    /** Cached scan results (never starts a scan) and the connection info. Blocking binder calls. */
    fun wifi(): WifiSnapshot

    /** Whether the device has a cellular radio. */
    fun hasTelephony(): Boolean

    /**
     * Freshly requested cell info (`requestCellInfoUpdate`, API 29+). Null when the API level does not support it
     * or the platform reports an error; the caller then falls back to [cachedCells]. Suspends until the platform
     * answers: the caller bounds it. Throws `SecurityException` without location permission and
     * `UnsupportedOperationException` without a radio.
     */
    suspend fun freshCells(): List<RawCell>?

    /** `getAllCellInfo()`, the cached cell info. Blocking. Same exceptions as [freshCells]. */
    fun cachedCells(): List<RawCell>
}

/** A validated access point, timed on the monotonic clock; its age is computed at `collected_at_ms`. */
internal data class WifiObservation(
    val bssid: String,
    val rssiDbm: Int?,
    val frequencyMhz: Int?,
    val connected: Boolean,
    /** elapsedRealtime (ns) when the platform saw it, or null when unknown. */
    val observedAtElapsedNanos: Long?,
)

/** A validated cell, timed on the monotonic clock; its age is computed at `collected_at_ms`. */
internal data class CellObservation(
    val type: CellType,
    val mcc: String?,
    val mnc: String?,
    val areaCode: Int?,
    val cellId: Long?,
    val pci: Int?,
    val signalDbm: Int?,
    val timingAdvance: Int?,
    val registered: Boolean,
    val observedAtElapsedNanos: Long?,
)

/** What the radio collector produced. The orchestrator turns it into the `radio` section with [RadioEvidenceMapper.toSection]. */
internal sealed class RadioCapture {
    data object NotRequested : RadioCapture()
    data class Unavailable(val reason: UnavailableReason) : RadioCapture()

    /** Already filtered, ordered and capped. */
    data class Collected(val wifi: List<WifiObservation>, val cells: List<CellObservation>) : RadioCapture()
}

internal interface RadioCollector {
    /** Never throws, except to propagate cancellation of the caller. Bounded by its own timeout. */
    suspend fun collect(policy: RadioPolicy): RadioCapture
}

/**
 * Collects the radio environment (protocol §6.4): the system's cached Wi-Fi scan results plus the connected
 * access point, and the cell info (fresh on API 29+, bounded to [cellUpdateTimeoutMs], else cached), concurrently.
 *
 * - ACCESS_FINE_LOCATION not granted, or a `SecurityException` → `unavailable` / `permission_denied`.
 * - Location services off → `unavailable` / `services_disabled`.
 * - No cellular radio → `cells: []`, still `collected`.
 * - Anything else that fails → `unavailable` / `error`.
 * - Not done within [timeoutMs] (2 s) → `unavailable` / `timeout`.
 *
 * Cached Wi-Fi scan entries and neighbour cells older than [RadioEvidenceMapper.MAX_OBSERVATION_AGE_MS] when read
 * are dropped on the device, before the policy limits are applied (the connected access point and registered cells
 * are kept).
 *
 * Blocking platform calls run on [ioDispatcher] and are awaited cancellably, so a hung binder call cannot hold the
 * verification beyond [timeoutMs] or delay cancellation; its late result is discarded. Nothing is registered with
 * the platform beyond one cell-info request, so there is nothing to release.
 */
internal class DefaultRadioCollector(
    private val probe: RadioProbe,
    private val access: LocationAccess,
    private val clock: Clock,
    ioDispatcher: CoroutineDispatcher,
    private val timeoutMs: Long = TIMEOUT_MS,
    private val cellUpdateTimeoutMs: Long = CELL_UPDATE_TIMEOUT_MS,
) : RadioCollector {

    companion object {
        const val TIMEOUT_MS: Long = 2_000
        const val CELL_UPDATE_TIMEOUT_MS: Long = 1_500
    }

    private val ioExecutor = ioDispatcher.asExecutor()

    override suspend fun collect(policy: RadioPolicy): RadioCapture {
        if (!policy.enabled) return RadioCapture.NotRequested
        return catchingFailures({ e ->
            RadioCapture.Unavailable(if (e is SecurityException) UnavailableReason.PERMISSION_DENIED else UnavailableReason.ERROR)
        }) {
            withTimeoutOrNull(timeoutMs) { collectBounded(policy) } ?: RadioCapture.Unavailable(UnavailableReason.TIMEOUT)
        }
    }

    private suspend fun collectBounded(policy: RadioPolicy): RadioCapture {
        offload { preconditionFailure() }?.let { return RadioCapture.Unavailable(it) }
        return coroutineScope {
            val wifi = async {
                val snapshot = offload { probe.wifi() }
                RadioEvidenceMapper.wifi(snapshot, clock.elapsedRealtimeNanos(), policy.maxWifi)
            }
            val cells = async {
                val raw = readCells()
                RadioEvidenceMapper.cells(raw, clock.elapsedRealtimeNanos(), policy.maxCells)
            }
            RadioCapture.Collected(wifi.await(), cells.await())
        }
    }

    private fun preconditionFailure(): UnavailableReason? = when {
        access.permission() != LocationPermission.PRECISE -> UnavailableReason.PERMISSION_DENIED
        !access.isLocationEnabled() -> UnavailableReason.SERVICES_DISABLED
        else -> null
    }

    private suspend fun readCells(): List<RawCell> {
        if (!offload { probe.hasTelephony() }) return emptyList()
        return try {
            withTimeoutOrNull(cellUpdateTimeoutMs) { probe.freshCells() } ?: offload { probe.cachedCells() }
        } catch (e: UnsupportedOperationException) {
            emptyList() // API 33+: no FEATURE_TELEPHONY_RADIO_ACCESS despite the feature check
        }
    }

    /**
     * Runs a blocking platform call on the IO executor and waits for it cancellably: if the caller is cancelled or
     * times out first, it stops waiting and the call's eventual result is dropped.
     */
    private suspend fun <T> offload(block: () -> T): T = suspendCancellableCoroutine { continuation ->
        ioExecutor.execute { continuation.resumeWith(runCatching(block)) }
    }
}
