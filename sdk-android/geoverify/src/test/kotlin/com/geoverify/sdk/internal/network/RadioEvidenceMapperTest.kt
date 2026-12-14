package com.geoverify.sdk.internal.network

import com.geoverify.sdk.internal.core.json.JsonReader
import com.geoverify.sdk.internal.evidence.CellEvidence
import com.geoverify.sdk.internal.evidence.CellType
import com.geoverify.sdk.internal.evidence.EvidenceDocument
import com.geoverify.sdk.internal.evidence.EvidenceSerializer
import com.geoverify.sdk.internal.evidence.IntegritySection
import com.geoverify.sdk.internal.evidence.LocationPermission
import com.geoverify.sdk.internal.evidence.LocationSection
import com.geoverify.sdk.internal.evidence.MotionSection
import com.geoverify.sdk.internal.evidence.NetworkSection
import com.geoverify.sdk.internal.evidence.RadioSection
import com.geoverify.sdk.internal.evidence.SectionStatus
import com.geoverify.sdk.internal.evidence.UnavailableReason
import com.geoverify.sdk.internal.evidence.WifiEvidence
import com.geoverify.sdk.internal.network.RadioEvidenceMapper.UNAVAILABLE
import com.geoverify.sdk.internal.network.RadioEvidenceMapper.UNAVAILABLE_LONG
import com.geoverify.sdk.testing.TestVectors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale
import kotlin.random.Random

class RadioEvidenceMapperTest {

    /** 200 000 s since boot, so 24-hour-old timestamps are representable. */
    private val now = 200_000L * 1_000_000_000L
    private val ms = 1_000_000L

    private fun ap(
        bssid: String?,
        ssid: String? = "Office",
        rssi: Int = -60,
        frequency: Int = 2412,
        timestampMicros: Long? = (now - 1_000 * ms) / 1_000,
    ) = RawWifiAp(bssid, ssid, rssi, frequency, timestampMicros)

    private fun connection(bssid: String?, ssid: String? = "\"Office\"", rssi: Int = -45, frequency: Int = 5180) =
        RawWifiAp(bssid, ssid, rssi, frequency, null)

    private fun wifi(scans: List<RawWifiAp>, connected: RawWifiAp? = null, max: Int = 50): List<WifiObservation> =
        RadioEvidenceMapper.wifi(WifiSnapshot(scans, connected), now, max)

    private fun cell(
        type: CellType = CellType.LTE,
        mcc: String? = "452",
        mnc: String? = "04",
        areaCode: Int = 12501,
        cellId: Long = 26918913L,
        pci: Int = 278,
        signal: Int = -97,
        timingAdvance: Int = 4,
        registered: Boolean = true,
        millis: Long? = null,
        nanos: Long? = now - 900 * ms,
    ) = RawCell(type, mcc, mnc, areaCode, cellId, pci, signal, timingAdvance, registered, millis, nanos)

    private fun one(raw: RawCell): CellObservation = RadioEvidenceMapper.cells(listOf(raw), now, 16).single()

    private fun section(wifi: List<WifiObservation> = emptyList(), cells: List<CellObservation> = emptyList()): RadioSection =
        RadioEvidenceMapper.toSection(RadioCapture.Collected(wifi, cells), now)

    private fun document(radio: RadioSection) = EvidenceDocument(
        challengeId = "chl_TESTVECTOR000000000002", appId = "com.example.geoapp", appVersion = "1.0 (1)",
        installId = "0b6f3d0e-8c47-4a8f-b1a4-6f2a9c1e7d33", osVersion = "15", model = "Pixel 8", utcOffsetMinutes = 420,
        collectedAtMs = 1_795_700_002_500L, collectionDurationMs = 2_210,
        location = LocationSection(SectionStatus.UNAVAILABLE, UnavailableReason.TIMEOUT, LocationPermission.PRECISE, emptyList(), emptyList()),
        integrity = IntegritySection.NOT_REQUESTED, network = NetworkSection.NOT_REQUESTED, motion = MotionSection.NOT_REQUESTED,
        radio = radio,
    )

    // ---- BSSID exclusions ----

    @Test
    fun validBssidsAreKeptLowercase() {
        val valid = mapOf(
            "00:11:22:33:44:55" to "00:11:22:33:44:55",
            "A4:5E:60:E1:2B:9C" to "a4:5e:60:e1:2b:9c",
            "fc:FB:fb:01:02:03" to "fc:fb:fb:01:02:03",
            "04:00:00:00:00:01" to "04:00:00:00:00:01",
            "08:00:27:00:00:01" to "08:00:27:00:00:01",
            "0c:00:00:00:00:01" to "0c:00:00:00:00:01",
        )
        for ((raw, expected) in valid) {
            assertEquals(raw, expected, RadioEvidenceMapper.normaliseBssid(raw))
            assertEquals(raw, listOf(expected), wifi(listOf(ap(raw))).map { it.bssid })
        }
    }

    @Test
    fun locallyAdministeredAndMulticastBssidsAreLeftOut() {
        val excluded = listOf(
            "02:11:22:33:44:55", "06:11:22:33:44:55", "0a:11:22:33:44:55", "0E:11:22:33:44:55", "da:a1:19:12:34:56", // locally administered (randomised, hotspots)
            "01:00:5e:00:00:01", "03:11:22:33:44:55", "33:33:00:00:00:01", "ff:ff:ff:ff:ff:ff", // multicast / broadcast
        )
        for (bssid in excluded) {
            assertNull(bssid, RadioEvidenceMapper.normaliseBssid(bssid))
            assertTrue(bssid, wifi(listOf(ap(bssid))).isEmpty())
        }
    }

    @Test
    fun placeholderAndZeroBssidsAreLeftOut() {
        for (bssid in listOf("00:00:00:00:00:00", "02:00:00:00:00:00")) {
            assertNull(RadioEvidenceMapper.normaliseBssid(bssid))
            assertTrue(wifi(listOf(ap(bssid)), connection(bssid)).isEmpty())
        }
    }

    @Test
    fun malformedBssidsAreLeftOut() {
        val malformed = listOf(
            null, "", "00:11:22:33:44", "00:11:22:33:44:55:66", "0:11:22:33:44:55", "00-11-22-33-44-55",
            "001122334455", "00:11:22:33:44:5g", " 00:11:22:33:44:55", "00:11:22:33:44:55 ", "00:11:22:33:44:55\n",
            "<none>", "00:11:22:33:44:555", "000:11:22:33:44:55",
        )
        for (bssid in malformed) {
            assertNull("$bssid", RadioEvidenceMapper.normaliseBssid(bssid))
            assertTrue("$bssid", wifi(listOf(ap(bssid)), connection(bssid)).isEmpty())
        }
    }

    // ---- _nomap opt-out ----

    @Test
    fun nomapSuffixIsAnOptOutInAnyCase() {
        for (ssid in listOf("Cafe_nomap", "CAFE_NOMAP", "x_NoMap", "_nomap", "\"Home_nomap\"", "My Net_nomap")) {
            assertTrue(ssid, RadioEvidenceMapper.isOptedOut(ssid))
        }
        for (ssid in listOf(null, "", "nomap", "Cafe_nomapx", "Cafe_nomap ", "Cafe-nomap", "Cafe nomap", "<unknown ssid>", "_nomap_5G")) {
            assertFalse("$ssid", RadioEvidenceMapper.isOptedOut(ssid))
        }
    }

    @Test
    fun optedOutAccessPointsAreLeftOut() {
        val result = wifi(listOf(ap("00:11:22:33:44:01", ssid = "Shop_NOMAP"), ap("00:11:22:33:44:02", ssid = "Shop")))
        assertEquals(listOf("00:11:22:33:44:02"), result.map { it.bssid })
    }

    @Test
    fun optedOutConnectionIsLeftOutEvenWhenItsScanResultIsHidden() {
        // Hidden network: the scan result has an empty SSID; only the connection info names it.
        val result = wifi(
            listOf(ap("00:11:22:33:44:01", ssid = ""), ap("00:11:22:33:44:02")),
            connection("00:11:22:33:44:01", ssid = "\"Hidden_nomap\""),
        )
        assertEquals(listOf("00:11:22:33:44:02"), result.map { it.bssid })
        assertTrue(result.none { it.connected })
    }

    @Test
    fun connectionMatchingAnOptedOutScanResultIsNotAddedBack() {
        val result = wifi(listOf(ap("00:11:22:33:44:01", ssid = "Shop_nomap")), connection("00:11:22:33:44:01", ssid = "<unknown ssid>"))
        assertTrue(result.isEmpty())
    }

    // ---- Connected access point ----

    @Test
    fun connectedScanResultIsMarkedAndFirst() {
        val result = wifi(
            listOf(ap("00:11:22:33:44:01", rssi = -40), ap("00:11:22:33:44:02", rssi = -80), ap("00:11:22:33:44:03", rssi = -60)),
            connection("00:11:22:33:44:02"),
        )
        assertEquals(listOf("00:11:22:33:44:02", "00:11:22:33:44:01", "00:11:22:33:44:03"), result.map { it.bssid })
        assertEquals(listOf(true, false, false), result.map { it.connected })
        assertEquals("scan values win over the connection info", -80, result[0].rssiDbm)
        assertEquals(2412, result[0].frequencyMhz)
    }

    @Test
    fun connectionMissingFromTheScanCacheIsAddedFromTheConnectionInfo() {
        val result = wifi(listOf(ap("00:11:22:33:44:01", rssi = -40)), connection("00:11:22:33:44:AA", rssi = -71, frequency = 5745))
        assertEquals(WifiObservation("00:11:22:33:44:aa", -71, 5745, connected = true, observedAtElapsedNanos = now), result[0])
        assertEquals(2, result.size)
        val evidence = section(result).wifi[0]
        assertEquals(WifiEvidence("00:11:22:33:44:aa", -71, 5745, connected = true, ageMs = 0), evidence)
    }

    @Test
    fun connectionInfoUnknownValuesAreNull() {
        val added = wifi(emptyList(), connection("00:11:22:33:44:01", rssi = RadioEvidenceMapper.WIFI_INFO_INVALID_RSSI, frequency = -1)).single()
        assertNull(added.rssiDbm)
        assertNull(added.frequencyMhz)
        assertTrue(added.connected)
    }

    @Test
    fun noConnectionOrAPlaceholderMarksNothing() {
        val scans = listOf(ap("00:11:22:33:44:01"))
        for (connected in listOf(null, connection(null), connection("02:00:00:00:00:00"), connection(""))) {
            assertEquals("$connected", listOf(false), wifi(scans, connected).map { it.connected })
        }
    }

    // ---- Wi-Fi values ----

    @Test
    fun outOfRangeWifiValuesAreNull() {
        for (rssi in listOf(1, 5, -128, -200, Int.MIN_VALUE, Int.MAX_VALUE)) {
            assertNull("rssi $rssi", wifi(listOf(ap("00:11:22:33:44:01", rssi = rssi))).single().rssiDbm)
        }
        for (rssi in listOf(0, -1, -127)) assertEquals(rssi, wifi(listOf(ap("00:11:22:33:44:01", rssi = rssi))).single().rssiDbm)
        for (frequency in listOf(-1, 0, 1999, 8001, 58320, Int.MAX_VALUE)) {
            assertNull("frequency $frequency", wifi(listOf(ap("00:11:22:33:44:01", frequency = frequency))).single().frequencyMhz)
        }
        for (frequency in listOf(2000, 2412, 5955, 8000)) {
            assertEquals(frequency, wifi(listOf(ap("00:11:22:33:44:01", frequency = frequency))).single().frequencyMhz)
        }
    }

    @Test
    fun scanAgesAreTakenAtCollectionTimeAndNullWhenOutOfRange() {
        // Connected, so that entries older than MAX_OBSERVATION_AGE_MS are kept and their age_ms bound can be checked.
        fun age(timestampMicros: Long?, at: Long = now, connected: Boolean = false): Long? {
            val bssid = "00:11:22:33:44:01"
            val observations = wifi(listOf(ap(bssid, timestampMicros = timestampMicros)), if (connected) connection(bssid) else null)
            return RadioEvidenceMapper.toSection(RadioCapture.Collected(observations, emptyList()), at).wifi.single().ageMs
        }
        assertEquals(1_000L, age((now - 1_000 * ms) / 1_000))
        assertEquals("aged to the later collected_at instant", 3_500L, age((now - 1_000 * ms) / 1_000, at = now + 2_500 * ms))
        assertEquals(0L, age(now / 1_000))
        assertEquals(RadioEvidenceMapper.MAX_AGE_MS, age((now - RadioEvidenceMapper.MAX_AGE_MS * ms) / 1_000, connected = true))
        assertNull("older than 24 h", age((now - (RadioEvidenceMapper.MAX_AGE_MS + 1) * ms) / 1_000, connected = true))
        assertNull("in the future", age((now + 5 * ms) / 1_000))
        assertNull("unset", age(0))
        assertNull("negative", age(-1))
        assertNull("absent", age(null))
        assertNull("overflow", age(Long.MAX_VALUE))
    }

    // ---- Stale observations (MAX_OBSERVATION_AGE_MS) ----

    private fun scanAgedMs(ageMs: Long): Long = (now - ageMs * ms) / 1_000
    private val maxObservationAge = RadioEvidenceMapper.MAX_OBSERVATION_AGE_MS

    @Test
    fun maxObservationAgeMatchesTheBackendsWidestFreshnessWindow() {
        assertEquals(120_000L, RadioEvidenceMapper.MAX_OBSERVATION_AGE_MS)
    }

    @Test
    fun oldCachedScanEntriesAreDroppedAndFreshOnesKept() {
        val result = wifi(
            listOf(
                ap("00:11:22:33:44:01", timestampMicros = scanAgedMs(maxObservationAge + 1)), // just too old
                ap("00:11:22:33:44:02", timestampMicros = scanAgedMs(maxObservationAge)), // exactly at the limit
                ap("00:11:22:33:44:03", timestampMicros = scanAgedMs(5_000)),
                ap("00:11:22:33:44:04", timestampMicros = scanAgedMs(6 * 3_600_000L)), // hours old (e.g. at home)
            ),
        )
        assertEquals(listOf("02", "03"), result.map { it.bssid.takeLast(2) })
    }

    @Test
    fun scanEntriesOfUnknownAgeAreKept() {
        for (timestamp in listOf(null, 0L, -1L, Long.MAX_VALUE, (now + 5 * ms) / 1_000)) {
            assertEquals("$timestamp", 1, wifi(listOf(ap("00:11:22:33:44:01", timestampMicros = timestamp))).size)
        }
    }

    @Test
    fun anOldScanEntryOfTheConnectedAccessPointIsKept() {
        val result = wifi(
            listOf(ap("00:11:22:33:44:01", timestampMicros = scanAgedMs(30 * 60_000L)), ap("00:11:22:33:44:02", timestampMicros = scanAgedMs(30 * 60_000L))),
            connection("00:11:22:33:44:01"),
        )
        assertEquals(listOf("00:11:22:33:44:01"), result.map { it.bssid })
        assertTrue(result.single().connected)
    }

    @Test
    fun anOldOptedOutScanEntryStillKeepsTheConnectionOut() {
        val result = wifi(
            listOf(ap("00:11:22:33:44:01", ssid = "Shop_nomap", timestampMicros = scanAgedMs(30 * 60_000L))),
            connection("00:11:22:33:44:01", ssid = "<unknown ssid>"),
        )
        assertTrue(result.isEmpty())
    }

    @Test
    fun staleScanEntriesAreDroppedBeforeTheLimitSoTheyDoNotCrowdOutFreshOnes() {
        val old = (1..5).map { ap("00:11:22:33:44:0$it", rssi = -30 - it, timestampMicros = scanAgedMs(10 * 60_000L)) }
        val fresh = (6..8).map { ap("00:11:22:33:44:0$it", rssi = -70 - it, timestampMicros = scanAgedMs(1_000)) }
        val result = wifi(old + fresh, connection("00:11:22:33:44:aa"), max = 3)
        assertEquals("connected first, then the strongest fresh entries", listOf("aa", "06", "07"), result.map { it.bssid.takeLast(2) })
    }

    @Test
    fun oldNeighbourCellsAreDroppedAndRegisteredCellsKept() {
        fun nanosAged(ageMs: Long) = now - ageMs * ms
        val raw = listOf(
            cell(pci = 1, registered = false, nanos = nanosAged(maxObservationAge + 1)), // old neighbour: dropped
            cell(pci = 2, registered = true, nanos = nanosAged(3_600_000L)), // old serving cell: kept
            cell(pci = 3, registered = false, nanos = nanosAged(maxObservationAge)), // at the limit: kept
            cell(pci = 4, registered = false, millis = (now - 10 * 60_000L * ms) / ms, nanos = nanosAged(1_000)), // millis wins: old
            cell(pci = 5, registered = false, nanos = nanosAged(500)),
            cell(pci = 6, registered = false, millis = null, nanos = null), // unknown age: kept
        )
        assertEquals(listOf(2, 3, 5, 6), RadioEvidenceMapper.cells(raw, now, 16).map { it.pci })
    }

    @Test
    fun staleNeighbourCellsAreDroppedBeforeTheLimit() {
        val old = (1..10).map { cell(pci = it, signal = -60, registered = false, nanos = now - 10 * 60_000L * ms) }
        val fresh = listOf(cell(pci = 20, signal = -110, registered = false), cell(pci = 21, signal = -100, registered = false))
        val serving = cell(pci = 30, signal = -120, registered = true, nanos = now - 10 * 60_000L * ms)
        assertEquals(listOf(30, 21), RadioEvidenceMapper.cells(old + fresh + serving, now, 2).map { it.pci })
    }

    // ---- Ordering and caps ----

    @Test
    fun wifiIsConnectedFirstThenStrongestWithUnknownLastAndCapped() {
        val scans = listOf(
            ap("00:11:22:33:44:01", rssi = -70),
            ap("00:11:22:33:44:02", rssi = 3), // out of range → null → last
            ap("00:11:22:33:44:03", rssi = -40),
            ap("00:11:22:33:44:04", rssi = -90),
            ap("00:11:22:33:44:05", rssi = -55),
        )
        val all = wifi(scans, connection("00:11:22:33:44:04"))
        assertEquals(listOf("04", "03", "05", "01", "02"), all.map { it.bssid.takeLast(2) })
        assertEquals(listOf(-90, -40, -55, -70, null), all.map { it.rssiDbm })
        assertEquals(listOf("04", "03"), wifi(scans, connection("00:11:22:33:44:04"), max = 2).map { it.bssid.takeLast(2) })
    }

    @Test
    fun wifiIsHardCappedAtTheSchemaLimitAndDeduplicated() {
        val many = (0 until 70).map { ap(String.format(Locale.ROOT, "00:11:22:33:%02x:%02x", it / 256, it % 256), rssi = -30 - it) }
        assertEquals(50, wifi(many, max = 1_000).size)
        assertEquals(-30, wifi(many, max = 1_000).first().rssiDbm)
        val duplicated = wifi(listOf(ap("00:11:22:33:44:01", rssi = -80), ap("00:11:22:33:44:01", rssi = -50)))
        assertEquals(listOf(-50), duplicated.map { it.rssiDbm })
    }

    @Test
    fun cellsAreRegisteredFirstThenStrongestWithUnknownLastAndCapped() {
        val raw = listOf(
            cell(pci = 1, signal = -110, registered = false),
            cell(pci = 2, signal = UNAVAILABLE, registered = false),
            cell(pci = 3, signal = -120, registered = true),
            cell(pci = 4, signal = -85, registered = false),
            cell(pci = 5, signal = 7, registered = false), // out of range → null
        )
        assertEquals(listOf(3, 4, 1, 2, 5), RadioEvidenceMapper.cells(raw, now, 16).map { it.pci })
        assertEquals(listOf(3, 4), RadioEvidenceMapper.cells(raw, now, 2).map { it.pci })
        assertEquals(16, RadioEvidenceMapper.cells((0 until 40).map { cell(pci = it) }, now, 1_000).size)
    }

    // ---- Cell values ----

    @Test
    fun platformUnavailableCellValuesAreNull() {
        val c = one(
            cell(
                mcc = null, mnc = null, areaCode = UNAVAILABLE, cellId = UNAVAILABLE_LONG, pci = UNAVAILABLE,
                signal = UNAVAILABLE, timingAdvance = UNAVAILABLE, millis = null, nanos = UNAVAILABLE_LONG,
            ),
        )
        assertEquals(CellObservation(CellType.LTE, null, null, null, null, null, null, null, true, null), c)
        assertEquals(UNAVAILABLE_LONG, RadioEvidenceMapper.widenCellId(UNAVAILABLE))
        assertEquals(268_435_455L, RadioEvidenceMapper.widenCellId(268_435_455))
        assertNull("a widened unavailable CID", one(cell(cellId = RadioEvidenceMapper.widenCellId(UNAVAILABLE))).cellId)
    }

    @Test
    fun outOfRangeCellValuesAreNull() {
        for (v in listOf(-1, 16_777_216, Int.MIN_VALUE)) assertNull("area $v", one(cell(areaCode = v)).areaCode)
        for (v in listOf(0, 65_535, 16_777_215)) assertEquals(v, one(cell(areaCode = v)).areaCode)
        for (v in listOf(-1L, 68_719_476_736L, Long.MIN_VALUE, Int.MAX_VALUE.toLong() * 100)) assertNull("cid $v", one(cell(cellId = v)).cellId)
        for (v in listOf(0L, 2_147_483_647L, 68_719_476_735L)) assertEquals(v, one(cell(cellId = v)).cellId)
        for (v in listOf(-1, 1_008, Int.MIN_VALUE)) assertNull("pci $v", one(cell(pci = v)).pci)
        for (v in listOf(0, 503, 1_007)) assertEquals(v, one(cell(pci = v)).pci)
        for (v in listOf(1, 51, -161, Int.MIN_VALUE)) assertNull("signal $v", one(cell(signal = v)).signalDbm)
        for (v in listOf(0, -44, -160)) assertEquals(v, one(cell(signal = v)).signalDbm)
        for (v in listOf(-1, 4_001, Int.MIN_VALUE)) assertNull("ta $v", one(cell(timingAdvance = v)).timingAdvance)
        for (v in listOf(0, 1_282, 4_000)) assertEquals(v, one(cell(timingAdvance = v)).timingAdvance)
        for (v in listOf("", "45", "4520", "abc", "45a", " 452", "452 ", "٤٥٢", "-45")) assertNull("mcc '$v'", one(cell(mcc = v)).mcc)
        for (v in listOf("452", "001", "310")) assertEquals(v, one(cell(mcc = v)).mcc)
        for (v in listOf("", "4", "0004", "ab", "4a", " 04")) assertNull("mnc '$v'", one(cell(mnc = v)).mnc)
        for (v in listOf("04", "004", "260")) assertEquals(v, one(cell(mnc = v)).mnc)
    }

    @Test
    fun legacyMccAndMncFormatting() {
        assertEquals("452", RadioEvidenceMapper.legacyMcc(452))
        assertEquals("001", RadioEvidenceMapper.legacyMcc(1))
        assertEquals("04", RadioEvidenceMapper.legacyMnc(4))
        assertEquals("00", RadioEvidenceMapper.legacyMnc(0))
        assertEquals("260", RadioEvidenceMapper.legacyMnc(260))
        for (v in listOf(UNAVAILABLE, -1, 1_000, Int.MIN_VALUE)) {
            assertNull(RadioEvidenceMapper.legacyMcc(v))
            assertNull(RadioEvidenceMapper.legacyMnc(v))
        }
        // ASCII digits whatever the default locale (Arabic would otherwise format as ٤٥٢).
        val default = Locale.getDefault()
        try {
            Locale.setDefault(Locale.forLanguageTag("ar-EG"))
            assertEquals("452", RadioEvidenceMapper.legacyMcc(452))
            assertEquals("04", RadioEvidenceMapper.legacyMnc(4))
        } finally {
            Locale.setDefault(default)
        }
    }

    @Test
    fun cellAgesPreferMillisAndAreNullWhenUnknownOrOutOfRange() {
        fun age(millis: Long?, nanos: Long?): Long? = section(cells = listOf(one(cell(millis = millis, nanos = nanos)))).cells.single().ageMs
        assertEquals(900L, age(millis = null, nanos = now - 900 * ms))
        assertEquals("millis (API 30+) preferred", 400L, age(millis = (now - 400 * ms) / ms, nanos = now - 900 * ms))
        assertEquals("unavailable millis falls back", 900L, age(millis = UNAVAILABLE_LONG, nanos = now - 900 * ms))
        assertEquals(900L, age(millis = 0, nanos = now - 900 * ms))
        assertNull(age(millis = null, nanos = null))
        assertNull(age(millis = null, nanos = UNAVAILABLE_LONG))
        assertNull(age(millis = null, nanos = 0))
        assertNull("future", age(millis = null, nanos = now + ms))
        assertNull("older than 24 h", age(millis = (now / ms) - RadioEvidenceMapper.MAX_AGE_MS - 1, nanos = null))
    }

    // ---- Section ----

    @Test
    fun sectionStatuses() {
        assertEquals(RadioSection.NOT_REQUESTED, RadioEvidenceMapper.toSection(RadioCapture.NotRequested, now))
        assertEquals(
            RadioSection.unavailable(UnavailableReason.PERMISSION_DENIED),
            RadioEvidenceMapper.toSection(RadioCapture.Unavailable(UnavailableReason.PERMISSION_DENIED), now),
        )
        assertEquals(RadioSection(SectionStatus.COLLECTED), section())
        val c = section(cells = listOf(one(cell()))).cells.single()
        assertEquals(CellEvidence(CellType.LTE, "452", "04", 12501, 26918913L, 278, -97, 4, true, 900L), c)
    }

    @Test
    fun noSsidEverReachesTheEvidenceBytes() {
        val ssids = listOf("CorpNet-Floor3", "Home Sweet Home", "Guest WiFi 5G", "Hidden_nomap", "Cafe")
        val snapshot = WifiSnapshot(
            listOf(
                ap("00:11:22:33:44:01", ssid = ssids[0]),
                ap("00:11:22:33:44:02", ssid = ssids[1]),
                ap("00:11:22:33:44:03", ssid = ssids[2]),
                ap("00:11:22:33:44:04", ssid = ""),
                ap("00:11:22:33:44:06", ssid = ssids[3]), // opted out: left out entirely
            ),
            connection("00:11:22:33:44:05", ssid = "\"${ssids[4]}\""),
        )
        val observations = RadioEvidenceMapper.wifi(snapshot, now, 50)
        assertEquals(5, observations.size)
        val text = String(EvidenceSerializer.serialize(document(section(observations))), Charsets.UTF_8)
        for (ssid in ssids) assertFalse("SSID '$ssid' in evidence", text.contains(ssid))
        assertFalse("no ssid key", Regex("\"ssid\"", RegexOption.IGNORE_CASE).containsMatchIn(text))
        for (ap in snapshot.scanResults + snapshot.connected!!) {
            assertFalse("toString leaks the SSID", ap.ssid!!.isNotEmpty() && ap.toString().contains(ap.ssid!!.removeSurrounding("\"")))
        }
        assertFalse(snapshot.toString().contains(ssids[0]))
    }

    /** Whatever the platform reports, the serialised section passes the schema the backend enforces. */
    @Test
    fun arbitraryPlatformValuesAlwaysSerialiseToASchemaValidSection() {
        val random = Random(20261214)
        val ints = listOf(
            Int.MIN_VALUE, -100_000, -1_000, -161, -160, -128, -127, -97, -1, 0, 1, 4, 503, 1_007, 1_008, 1_999, 2_000,
            2_412, 4_000, 4_001, 8_000, 8_001, 65_535, 16_777_215, 16_777_216, UNAVAILABLE,
        )
        val longs = listOf(Long.MIN_VALUE, -1L, 0L, 1L, 268_435_455L, 68_719_476_735L, 68_719_476_736L, UNAVAILABLE_LONG)
        val strings = listOf(null, "", "4", "04", "004", "452", "4520", "abc", "٤٥٢", " 45")
        val bssids = listOf(
            null, "", "00:11:22:33:44:55", "AA:BB:CC:DD:EE:FF", "02:00:00:00:00:00", "00:00:00:00:00:00", "01:00:5e:00:00:01",
            "a4:5e:60:e1:2b:9c", "0:1:2:3:4:5", "00-11-22-33-44-55", "zz:zz:zz:zz:zz:zz", "00:11:22:33:44:55:66",
        )
        val times = listOf(null, Long.MIN_VALUE, -1L, 0L, 1L, now / 1_000 - 5_000_000, now / 1_000, now / 1_000 + 1, Long.MAX_VALUE)
        val schema = TestVectors.evidenceSchema
        repeat(300) {
            val scans = (0 until random.nextInt(0, 70)).map {
                RawWifiAp(bssids.random(random), listOf("a", "b_nomap", null).random(random), ints.random(random), ints.random(random), times.random(random))
            }
            val connected = if (random.nextBoolean()) RawWifiAp(bssids.random(random), "\"c\"", ints.random(random), ints.random(random), null) else null
            val cells = (0 until random.nextInt(0, 25)).map {
                RawCell(
                    CellType.entries.random(random), strings.random(random), strings.random(random),
                    ints.random(random), longs.random(random), ints.random(random), ints.random(random), ints.random(random),
                    random.nextBoolean(), times.random(random), times.random(random),
                )
            }
            val capture = RadioCapture.Collected(
                RadioEvidenceMapper.wifi(WifiSnapshot(scans, connected), now, random.nextInt(-5, 100)),
                RadioEvidenceMapper.cells(cells, now, random.nextInt(-5, 30)),
            )
            val radio = RadioEvidenceMapper.toSection(capture, now + random.nextLong(0, 10_000) * ms)
            val json = JsonReader.parse(EvidenceSerializer.serialize(document(radio))).asObject()!!
            assertEquals(emptyList<String>(), schema.validate(json))
            assertEquals(emptyList<String>(), schema.validate(json.obj("radio")!!, "radio"))
        }
    }
}
