package com.geoverify.sdk.internal.antispoofing

import com.geoverify.sdk.internal.evidence.FixEvidence
import com.geoverify.sdk.testing.TestVectors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalAnomalyDetectorTest {

    private fun fix(lat: Double, lon: Double, acc: Double, t: Long) = FixEvidence(
        latitude = lat, longitude = lon, horizontalAccuracyM = acc, altitudeM = null, verticalAccuracyM = null,
        speedMps = null, speedAccuracyMps = null, courseDeg = null, courseAccuracyDeg = null,
        timestampMs = t, ageMs = null, provider = "gps", simulated = false,
    )

    private fun fixesOf(vector: String): Pair<List<FixEvidence>, Long> {
        val json = TestVectors.json("evidence/$vector")
        val fixes = json.obj("location")!!.array("fixes")!!.items.map { it.asObject()!! }.map {
            fix(it.double("latitude")!!, it.double("longitude")!!, it.double("horizontal_accuracy_m")!!, it.long("timestamp_ms")!!)
        }
        return fixes to json.long("collected_at_ms")!!
    }

    @Test
    fun emulatorTeleportVectorYieldsFixJump() {
        val (fixes, collectedAt) = fixesOf("android-emulator-teleport.json")
        val expected = TestVectors.json("evidence/android-emulator-teleport.json")
            .obj("location")!!.array("local_anomalies")!!.items.map { it.asString() }
        assertEquals(listOf("fix_jump"), LocalAnomalyDetector.detect(fixes, collectedAt))
        assertEquals(expected, LocalAnomalyDetector.detect(fixes, collectedAt))
    }

    @Test
    fun validVectorsYieldNothing() {
        for (name in listOf("android-valid.json", "android-mock-location.json", "ios-valid.json")) {
            val (fixes, collectedAt) = fixesOf(name)
            assertEquals(name, emptyList<String>(), LocalAnomalyDetector.detect(fixes, collectedAt))
        }
    }

    @Test
    fun haversineDistanceIsAccurate() {
        // Hanoi -> Singapore is roughly 2,200 km.
        val d = LocalAnomalyDetector.haversineMeters(21.028511, 105.854165, 1.352083, 103.819839)
        assertTrue(d in 2_180_000.0..2_220_000.0)
        assertEquals(0.0, LocalAnomalyDetector.haversineMeters(10.0, 20.0, 10.0, 20.0), 1e-9)
        // One degree of latitude ~ 111.2 km.
        assertEquals(111_195.0, LocalAnomalyDetector.haversineMeters(0.0, 0.0, 1.0, 0.0), 50.0)
    }

    @Test
    fun jumpThresholdAccountsForAccuracyRadii() {
        // 1 km apart in 1 s, but with accuracy radii of 400 m each: excess 200 m/s < 340 m/s.
        val a = fix(0.0, 0.0, 400.0, 0)
        val b = fix(1_000.0 / 111_195.0, 0.0, 400.0, 1_000)
        assertFalse(LocalAnomalyDetector.isJump(a, b))
        // Same with 10 m radii: ~980 m/s.
        assertTrue(LocalAnomalyDetector.isJump(a.copy(horizontalAccuracyM = 10.0), b.copy(horizontalAccuracyM = 10.0)))
        // Simultaneous fixes far apart are a jump; overlapping ones are not.
        assertTrue(LocalAnomalyDetector.isJump(a.copy(horizontalAccuracyM = 10.0), b.copy(horizontalAccuracyM = 10.0, timestampMs = 0)))
        assertFalse(LocalAnomalyDetector.isJump(a, a.copy(latitude = 1e-5)))
        // An airliner (250 m/s) is not a jump.
        assertFalse(LocalAnomalyDetector.isJump(fix(0.0, 0.0, 5.0, 0), fix(25_000.0 / 111_195.0, 0.0, 5.0, 100_000)))
    }

    @Test
    fun detectsTimeRegressionFutureFixesAndDuplicates() {
        val collectedAt = 1_000_000L
        val regression = listOf(fix(1.0, 1.0, 5.0, 900_000), fix(1.0, 1.00001, 5.0, 899_000))
        assertEquals(listOf("fix_time_regression"), LocalAnomalyDetector.detect(regression, collectedAt))

        val future = listOf(fix(1.0, 1.0, 5.0, collectedAt + 5_001))
        assertEquals(listOf("future_fix"), LocalAnomalyDetector.detect(future, collectedAt))
        assertEquals(emptyList<String>(), LocalAnomalyDetector.detect(listOf(fix(1.0, 1.0, 5.0, collectedAt + 5_000)), collectedAt))

        val dup = List(3) { fix(1.0, 1.0, 5.0, 900_000L + it * 1000) }
        assertEquals(listOf("duplicate_fixes"), LocalAnomalyDetector.detect(dup, collectedAt))
        assertEquals(emptyList<String>(), LocalAnomalyDetector.detect(dup.take(2), collectedAt))
        val differentAccuracy = dup.mapIndexed { i, f -> f.copy(horizontalAccuracyM = 5.0 + i) }
        assertEquals(emptyList<String>(), LocalAnomalyDetector.detect(differentAccuracy, collectedAt))
    }

    @Test
    fun codesComeInAFixedOrder() {
        val collectedAt = 1_000_000L
        val fixes = listOf(
            fix(1.0, 1.0, 5.0, collectedAt + 10_000),
            fix(1.0, 1.0, 5.0, collectedAt - 1_000),
            fix(1.0, 1.0, 5.0, collectedAt - 500),
            fix(40.0, 40.0, 5.0, collectedAt),
        )
        assertEquals(
            listOf("fix_time_regression", "fix_jump", "future_fix", "duplicate_fixes"),
            LocalAnomalyDetector.detect(fixes, collectedAt),
        )
    }
}
