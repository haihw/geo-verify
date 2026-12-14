package com.geoverify.sdk.internal.network

import com.geoverify.sdk.internal.configuration.RadioPolicy
import com.geoverify.sdk.internal.evidence.CellEvidence
import com.geoverify.sdk.internal.evidence.RadioSection
import com.geoverify.sdk.internal.evidence.SectionStatus
import com.geoverify.sdk.internal.evidence.WifiEvidence
import java.util.Locale

/**
 * Pure validation, filtering and ordering of the radio environment (protocol §6.4, schema `$defs.radio`).
 *
 * Every value that leaves this object is within its schema range or null, and every BSSID matches the schema
 * pattern: the backend rejects the whole evidence document as malformed for a single out-of-range value, so a
 * value the platform reports as unavailable, or any value outside the range, becomes null (or, for a bad
 * BSSID, the access point is left out).
 */
internal object RadioEvidenceMapper {

    /** `android.telephony.CellInfo.UNAVAILABLE`, repeated here so the mapper runs on the JVM. */
    const val UNAVAILABLE: Int = Int.MAX_VALUE

    /** `android.telephony.CellInfo.UNAVAILABLE_LONG`. */
    const val UNAVAILABLE_LONG: Long = Long.MAX_VALUE

    /** `WifiInfo.INVALID_RSSI` (a system API): no RSSI measured yet for the connection. */
    const val WIFI_INFO_INVALID_RSSI: Int = -127

    /** Schema bound for `age_ms` (24 h). */
    const val MAX_AGE_MS: Long = 86_400_000

    /**
     * Oldest observation sent (2 min), applied on the device. `getScanResults()` returns the system's cache, which
     * can hold access points (and neighbour cells) last seen hours ago, for example at the user's home: sending them
     * would reveal where the user was earlier. The backend ignores observations older than its freshness window
     * (60 s strict, 120 s standard), so anything older than the widest window is dropped before it leaves the
     * device. The connected access point and registered (serving) cells are kept whatever their age: they
     * describe where the device is now. Observations of unknown age are kept (sent with `age_ms: null`).
     */
    const val MAX_OBSERVATION_AGE_MS: Long = 120_000

    // Schema ranges.
    private val RSSI_DBM = -127..0
    private val FREQUENCY_MHZ = 2_000..8_000
    private val AREA_CODE = 0..16_777_215
    private val CELL_ID = 0L..68_719_476_735L
    private val PCI = 0..1_007
    private val SIGNAL_DBM = -160..0
    private val TIMING_ADVANCE = 0..4_000

    private val BSSID = Regex("^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
    private val MCC = Regex("^[0-9]{3}$")
    private val MNC = Regex("^[0-9]{2,3}$")
    private const val NOMAP_SUFFIX = "_nomap"
    private val EXCLUDED_BSSIDS = setOf("00:00:00:00:00:00", "02:00:00:00:00:00")

    private val WIFI_ORDER: Comparator<WifiObservation> =
        compareBy<WifiObservation> { !it.connected }.thenBy(nullsLast(reverseOrder())) { it.rssiDbm }
    private val CELL_ORDER: Comparator<CellObservation> =
        compareBy<CellObservation> { !it.registered }.thenBy(nullsLast(reverseOrder())) { it.signalDbm }

    // ---- Wi-Fi ----

    /**
     * Lowercase BSSID, or null when the access point must be left out: not six two-digit hex octets separated
     * by colons; all zeros; Android's placeholder `02:00:00:00:00:00` (returned without location permission);
     * locally administered or multicast (first octet `& 0x03 != 0`: randomised addresses and phone hotspots,
     * which move with their owner).
     */
    fun normaliseBssid(raw: String?): String? {
        val bssid = raw?.lowercase(Locale.ROOT) ?: return null
        if (!BSSID.matches(bssid) || bssid in EXCLUDED_BSSIDS) return null
        if (bssid.substring(0, 2).toInt(16) and 0x03 != 0) return null
        return bssid
    }

    /**
     * Whether the owner opted the network out of location databases (SSID ending in `_nomap`, any case).
     * `WifiInfo.getSSID()` wraps UTF-8 names in double quotes; they are stripped first.
     */
    fun isOptedOut(ssid: String?): Boolean =
        ssid != null && ssid.removeSurrounding("\"").endsWith(NOMAP_SUFFIX, ignoreCase = true)

    /**
     * The access points to report: valid BSSIDs only, opted-out networks left out, cached scan entries older than
     * [MAX_OBSERVATION_AGE_MS] at [readAtElapsedNanos] left out unless connected, the connected one marked (and
     * added from the connection info, observed at [readAtElapsedNanos], when the scan cache does not list it);
     * connected first, then strongest first (unknown strength last); one entry per BSSID; at most [max].
     */
    fun wifi(snapshot: WifiSnapshot, readAtElapsedNanos: Long, max: Int): List<WifiObservation> {
        val connection = snapshot.connected
        val connectedBssid = connection?.let { normaliseBssid(it.bssid) }
        val optedOut = HashSet<String>()
        // A hidden network's scan result has an empty SSID: the connection info may be the only place its name shows.
        if (connection != null && connectedBssid != null && isOptedOut(connection.ssid)) optedOut += connectedBssid

        val observations = ArrayList<WifiObservation>()
        for (ap in snapshot.scanResults) {
            val bssid = normaliseBssid(ap.bssid) ?: continue
            if (isOptedOut(ap.ssid)) {
                optedOut += bssid
                continue
            }
            val connected = bssid == connectedBssid
            val observedAt = scanTimestampNanos(ap.timestampMicros)
            if (!connected && isStale(observedAt, readAtElapsedNanos)) continue
            observations += WifiObservation(
                bssid = bssid,
                rssiDbm = ap.rssiDbm.takeIf { it in RSSI_DBM },
                frequencyMhz = ap.frequencyMhz.takeIf { it in FREQUENCY_MHZ },
                connected = connected,
                observedAtElapsedNanos = observedAt,
            )
        }
        if (connection != null && connectedBssid != null && observations.none { it.bssid == connectedBssid }) {
            observations += WifiObservation(
                bssid = connectedBssid,
                rssiDbm = connection.rssiDbm.takeIf { it != WIFI_INFO_INVALID_RSSI && it in RSSI_DBM },
                frequencyMhz = connection.frequencyMhz.takeIf { it in FREQUENCY_MHZ },
                connected = true,
                observedAtElapsedNanos = readAtElapsedNanos,
            )
        }
        return observations
            .filter { it.bssid !in optedOut }
            .sortedWith(WIFI_ORDER)
            .distinctBy { it.bssid }
            .take(max.coerceIn(0, RadioPolicy.MAX_WIFI_LIMIT))
    }

    /**
     * Whether an observation made at [observedAtElapsedNanos] is older than [MAX_OBSERVATION_AGE_MS] at
     * [nowElapsedNanos]. An unknown time (null) or one in the future is not stale: such entries are kept, as before.
     */
    private fun isStale(observedAtElapsedNanos: Long?, nowElapsedNanos: Long): Boolean {
        val observed = observedAtElapsedNanos ?: return false
        if (observed > nowElapsedNanos) return false
        return nowElapsedNanos - observed > MAX_OBSERVATION_AGE_MS * 1_000_000
    }

    /** `ScanResult.timestamp` (µs since boot) in ns, or null when unset. */
    private fun scanTimestampNanos(micros: Long?): Long? =
        micros?.takeIf { it > 0 && it <= Long.MAX_VALUE / 1_000 }?.let { it * 1_000 }

    // ---- Cells ----

    /**
     * Validated cells, neighbour (not registered) cells older than [MAX_OBSERVATION_AGE_MS] at [readAtElapsedNanos]
     * left out, registered first, then strongest first (unknown strength last); at most [max].
     */
    fun cells(raw: List<RawCell>, readAtElapsedNanos: Long, max: Int): List<CellObservation> = raw
        .map { cell ->
            CellObservation(
                type = cell.type,
                mcc = cell.mcc?.takeIf { MCC.matches(it) },
                mnc = cell.mnc?.takeIf { MNC.matches(it) },
                areaCode = cell.areaCode.within(AREA_CODE),
                cellId = cell.cellId.takeIf { it != UNAVAILABLE_LONG && it in CELL_ID },
                pci = cell.pci.within(PCI),
                signalDbm = cell.signalDbm.within(SIGNAL_DBM),
                timingAdvance = cell.timingAdvance.within(TIMING_ADVANCE),
                registered = cell.registered,
                observedAtElapsedNanos = cellTimestampNanos(cell.timestampMillis, cell.timestampNanos),
            )
        }
        .filter { it.registered || !isStale(it.observedAtElapsedNanos, readAtElapsedNanos) }
        .sortedWith(CELL_ORDER)
        .take(max.coerceIn(0, RadioPolicy.MAX_CELLS_LIMIT))

    private fun Int.within(range: IntRange): Int? = takeIf { it != UNAVAILABLE && it in range }

    /** `getTimestampMillis()` (API 30+) when valid, else `getTimeStamp()`, in elapsedRealtime ns; null when unknown. */
    private fun cellTimestampNanos(millis: Long?, nanos: Long?): Long? {
        millis?.takeIf { it > 0 && it <= Long.MAX_VALUE / 1_000_000 }?.let { return it * 1_000_000 }
        return nanos?.takeIf { it > 0 && it != UNAVAILABLE_LONG }
    }

    /** Pre-API 28 `getMcc()`: three digits, or null when unavailable or not a 3-digit code. */
    fun legacyMcc(value: Int): String? = if (value in 0..999) String.format(Locale.ROOT, "%03d", value) else null

    /**
     * Pre-API 28 `getMnc()`: at least two digits (`%02d`), or null. The integer cannot tell `04` from `004`; the
     * two-digit form is the common case.
     */
    fun legacyMnc(value: Int): String? = if (value in 0..999) String.format(Locale.ROOT, "%02d", value) else null

    /** Widens an `int` cell identity, keeping "unavailable" distinguishable from a real NR NCI. */
    fun widenCellId(value: Int): Long = if (value == UNAVAILABLE) UNAVAILABLE_LONG else value.toLong()

    // ---- Section ----

    /**
     * The `radio` section, with each item's age taken at [nowElapsedNanos], the monotonic instant at which
     * `collected_at_ms` is read (as for fix ages). Ages that are negative or beyond 24 h become null.
     */
    fun toSection(capture: RadioCapture, nowElapsedNanos: Long): RadioSection = when (capture) {
        RadioCapture.NotRequested -> RadioSection.NOT_REQUESTED
        is RadioCapture.Unavailable -> RadioSection.unavailable(capture.reason)
        is RadioCapture.Collected -> RadioSection(
            status = SectionStatus.COLLECTED,
            wifi = capture.wifi.take(RadioPolicy.MAX_WIFI_LIMIT).map {
                WifiEvidence(it.bssid, it.rssiDbm, it.frequencyMhz, it.connected, ageMs(it.observedAtElapsedNanos, nowElapsedNanos))
            },
            cells = capture.cells.take(RadioPolicy.MAX_CELLS_LIMIT).map {
                CellEvidence(
                    type = it.type,
                    mcc = it.mcc,
                    mnc = it.mnc,
                    areaCode = it.areaCode,
                    cellId = it.cellId,
                    pci = it.pci,
                    signalDbm = it.signalDbm,
                    timingAdvance = it.timingAdvance,
                    registered = it.registered,
                    ageMs = ageMs(it.observedAtElapsedNanos, nowElapsedNanos),
                )
            },
        )
    }

    private fun ageMs(observedAtElapsedNanos: Long?, nowElapsedNanos: Long): Long? {
        val observed = observedAtElapsedNanos ?: return null
        if (observed > nowElapsedNanos) return null
        return ((nowElapsedNanos - observed) / 1_000_000).takeIf { it in 0..MAX_AGE_MS }
    }
}
