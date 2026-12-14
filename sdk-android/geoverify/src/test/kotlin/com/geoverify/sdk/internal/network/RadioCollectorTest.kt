package com.geoverify.sdk.internal.network

import com.geoverify.sdk.internal.configuration.RadioPolicy
import com.geoverify.sdk.internal.evidence.CellType
import com.geoverify.sdk.internal.evidence.LocationPermission
import com.geoverify.sdk.internal.evidence.UnavailableReason
import com.geoverify.sdk.internal.location.LocationAccess
import com.geoverify.sdk.testing.FakeClock
import com.geoverify.sdk.testing.FakeLocationAccess
import com.geoverify.sdk.testing.FakeRadioProbe
import com.geoverify.sdk.testing.NOW_ELAPSED_NS
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.coroutines.cancellation.CancellationException

class RadioCollectorTest {

    private val clock = FakeClock()
    private val access = FakeLocationAccess()
    private val probe = FakeRadioProbe()
    private val policy = RadioPolicy(enabled = true, maxWifi = 20, maxCells = 8)
    private val release = CountDownLatch(1)

    @After
    fun releaseBlockedProbeCalls() = release.countDown()

    private fun collector(timeoutMs: Long = 2_000, cellUpdateTimeoutMs: Long = 1_500) =
        DefaultRadioCollector(probe, access, clock, Dispatchers.IO, timeoutMs, cellUpdateTimeoutMs)

    private fun collect(collector: DefaultRadioCollector = collector()): RadioCapture = runBlocking { collector.collect(policy) }

    private val scan = RawWifiAp("00:11:22:33:44:55", "Office", -60, 2412, (NOW_ELAPSED_NS - 2_000_000_000L) / 1_000)
    private fun lte(pci: Int, registered: Boolean = false) =
        RawCell(CellType.LTE, "452", "04", 12501, 26918913L, pci, -97, 4, registered, null, NOW_ELAPSED_NS - 500_000_000L)

    private fun collected(capture: RadioCapture): RadioCapture.Collected {
        assertTrue("got $capture", capture is RadioCapture.Collected)
        return capture as RadioCapture.Collected
    }

    @Test
    fun timeoutsMatchTheProtocol() {
        assertEquals(2_000L, DefaultRadioCollector.TIMEOUT_MS)
        assertEquals(1_500L, DefaultRadioCollector.CELL_UPDATE_TIMEOUT_MS)
    }

    @Test
    fun disabledPolicyIsNotRequestedAndTouchesNothing() {
        probe.wifi = { error("must not be read") }
        val result = runBlocking { collector().collect(RadioPolicy.DISABLED) }
        assertEquals(RadioCapture.NotRequested, result)
        assertEquals(0, probe.freshCalls.get() + probe.cachedCalls.get())
    }

    @Test
    fun collectsWifiAndFreshCells() {
        probe.wifi = { WifiSnapshot(listOf(scan), null) }
        probe.fresh = { listOf(lte(1), lte(2, registered = true)) }
        probe.cached = { error("not needed when the fresh request answers") }
        val result = collected(collect())
        assertEquals(listOf(WifiObservation("00:11:22:33:44:55", -60, 2412, false, NOW_ELAPSED_NS - 2_000_000_000L)), result.wifi)
        assertEquals("registered first", listOf(2, 1), result.cells.map { it.pci })
        assertEquals(0, probe.cachedCalls.get())
    }

    @Test
    fun policyLimitsCapTheResult() {
        probe.wifi = { WifiSnapshot((10..40).map { RawWifiAp("00:11:22:33:44:$it", null, -it, 2412, null) }, null) }
        probe.cached = { (0 until 12).map { lte(it) } }
        val result = collected(runBlocking { collector().collect(RadioPolicy(true, maxWifi = 3, maxCells = 2)) })
        assertEquals(listOf(-10, -11, -12), result.wifi.map { it.rssiDbm })
        assertEquals(2, result.cells.size)
    }

    @Test
    fun staleCachedObservationsAreDroppedBeforeThePolicyLimits() {
        clock.elapsedNanos = 1_000_000_000_000L // 1 000 s since boot
        val tenMinutesAgo = clock.elapsedNanos - 600_000_000_000L
        val twoSecondsAgo = clock.elapsedNanos - 2_000_000_000L
        probe.wifi = {
            WifiSnapshot(
                (10..15).map { RawWifiAp("00:11:22:33:44:$it", null, -it, 2412, tenMinutesAgo / 1_000) } +
                    RawWifiAp("00:11:22:33:44:55", null, -80, 2412, twoSecondsAgo / 1_000),
                null,
            )
        }
        probe.fresh = {
            (1..5).map { lte(it).copy(timestampNanos = tenMinutesAgo) } +
                lte(6).copy(timestampNanos = twoSecondsAgo) + lte(7, registered = true).copy(timestampNanos = tenMinutesAgo)
        }
        val result = collected(runBlocking { collector().collect(RadioPolicy(true, maxWifi = 2, maxCells = 2)) })
        assertEquals("old scan entries dropped before max_wifi", listOf("00:11:22:33:44:55"), result.wifi.map { it.bssid })
        assertEquals("old serving cell kept, old neighbours dropped before max_cells", listOf(7, 6), result.cells.map { it.pci })
    }

    @Test
    fun aFailedOrUnsupportedFreshRequestFallsBackToTheCache() {
        probe.fresh = { null }
        probe.cached = { listOf(lte(7)) }
        assertEquals(listOf(7), collected(collect()).cells.map { it.pci })
        assertEquals(1, probe.cachedCalls.get())
    }

    @Test
    fun aSlowFreshRequestIsBoundedAndFallsBackToTheCache() {
        probe.fresh = { awaitCancellation() }
        probe.cached = { listOf(lte(9)) }
        val started = System.nanoTime()
        val result = collected(collect(collector(cellUpdateTimeoutMs = 100)))
        assertEquals(listOf(9), result.cells.map { it.pci })
        assertTrue("bounded", (System.nanoTime() - started) / 1_000_000 < 1_500)
    }

    @Test
    fun noTelephonyGivesNoCellsButStillCollectsWifi() {
        probe.telephony = false
        probe.wifi = { WifiSnapshot(listOf(scan), null) }
        probe.cached = { error("must not be called") }
        val result = collected(collect())
        assertEquals(1, result.wifi.size)
        assertEquals(emptyList<CellObservation>(), result.cells)
        assertEquals(0, probe.freshCalls.get() + probe.cachedCalls.get())
    }

    @Test
    fun noRadioAccessFeatureGivesNoCells() {
        probe.cached = { throw UnsupportedOperationException("no FEATURE_TELEPHONY_RADIO_ACCESS") }
        assertEquals(emptyList<CellObservation>(), collected(collect()).cells)
        probe.fresh = { throw UnsupportedOperationException() }
        assertEquals(emptyList<CellObservation>(), collected(collect()).cells)
    }

    @Test
    fun nothingVisibleIsCollectedAndEmpty() {
        assertEquals(RadioCapture.Collected(emptyList(), emptyList()), collect())
    }

    @Test
    fun withoutFineLocationItIsPermissionDeniedAndTheRadioIsNotRead() {
        probe.wifi = { error("must not be read") }
        probe.cached = { error("must not be read") }
        for (permission in listOf(LocationPermission.APPROXIMATE, LocationPermission.DENIED)) {
            access.permission = permission
            assertEquals("$permission", RadioCapture.Unavailable(UnavailableReason.PERMISSION_DENIED), collect())
        }
        assertEquals(0, probe.freshCalls.get() + probe.cachedCalls.get())
    }

    @Test
    fun locationServicesOffIsServicesDisabled() {
        access.enabled = false
        probe.wifi = { error("must not be read") }
        assertEquals(RadioCapture.Unavailable(UnavailableReason.SERVICES_DISABLED), collect())
    }

    @Test
    fun securityExceptionsArePermissionDenied() {
        val denied = RadioCapture.Unavailable(UnavailableReason.PERMISSION_DENIED)
        probe.wifi = { throw SecurityException("revoked") }
        assertEquals(denied, collect())

        probe.wifi = { WifiSnapshot(emptyList(), null) }
        probe.fresh = { throw SecurityException("revoked") }
        assertEquals(denied, collect())

        probe.fresh = { null }
        probe.cached = { throw SecurityException("revoked") }
        assertEquals(denied, collect())
    }

    @Test
    fun otherFailuresAreError() {
        val error = RadioCapture.Unavailable(UnavailableReason.ERROR)
        probe.wifi = { throw IllegalStateException("wifi service died") }
        assertEquals(error, collect())

        probe.wifi = { WifiSnapshot(emptyList(), null) }
        probe.cached = { throw RuntimeException("telephony died") }
        assertEquals(error, collect())

        probe.cached = { emptyList() }
        val failingAccess = object : LocationAccess {
            override fun permission() = LocationPermission.PRECISE
            override fun isLocationEnabled(): Boolean = throw IllegalStateException("LocationManager died")
        }
        assertEquals(error, runBlocking { DefaultRadioCollector(probe, failingAccess, clock, Dispatchers.IO).collect(policy) })
    }

    @Test
    fun aHungPlatformCallIsTimeoutWithinTheBound() {
        probe.wifi = { release.await(); WifiSnapshot(emptyList(), null) } // a binder call that never returns
        val started = System.nanoTime()
        assertEquals(RadioCapture.Unavailable(UnavailableReason.TIMEOUT), collect(collector(timeoutMs = 200)))
        assertTrue("not delayed by the blocked call", (System.nanoTime() - started) / 1_000_000 < 1_500)
    }

    @Test
    fun aHungCellRequestAndCacheIsTimeout() {
        probe.fresh = { awaitCancellation() }
        probe.cached = { release.await(); emptyList() }
        assertEquals(RadioCapture.Unavailable(UnavailableReason.TIMEOUT), collect(collector(timeoutMs = 300, cellUpdateTimeoutMs = 100)))
    }

    @Test
    fun cancellationPropagatesPromptlyEvenDuringABlockingCall() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        val returned = AtomicBoolean(false)
        probe.wifi = { entered.complete(Unit); release.await(); WifiSnapshot(emptyList(), null) }
        val call = async(Dispatchers.Default) {
            collector(timeoutMs = 60_000).collect(policy).also { returned.set(true) }
        }
        withTimeout(5_000) { entered.await() }
        call.cancel()
        withTimeout(1_000) { call.join() } // not held by the blocked platform call
        assertTrue(runCatching { call.await() }.exceptionOrNull() is CancellationException)
        assertFalse("cancellation is not turned into a result", returned.get())
    }
}
