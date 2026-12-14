package com.geoverify.sdk.internal.evidence

import com.geoverify.sdk.internal.core.json.JsonArray
import com.geoverify.sdk.internal.core.json.JsonObject
import com.geoverify.sdk.internal.core.json.JsonReader
import com.geoverify.sdk.internal.core.json.JsonString
import com.geoverify.sdk.internal.core.json.JsonValue
import com.geoverify.sdk.testing.TestVectors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class EvidenceSerializerTest {

    /** Builds the SDK's evidence model from a sample document (the inverse of the serializer, test-only). */
    private fun documentFrom(json: JsonObject): EvidenceDocument {
        val device = json.obj("device")!!
        val app = json.obj("app")!!
        val loc = json.obj("location")!!
        val integ = json.obj("integrity")!!
        val net = json.obj("network")!!
        val mot = json.obj("motion")!!
        fun status(o: JsonObject) = SectionStatus.entries.first { it.wire == o.string("status") }
        fun reason(o: JsonObject) = o.string("reason")?.let { r -> UnavailableReason.entries.first { it.wire == r } }
        fun radio(o: JsonObject) = RadioSection(
            status = status(o),
            reason = reason(o),
            wifi = o.array("wifi")?.items?.map { it.asObject()!! }?.map { w ->
                WifiEvidence(w.string("bssid")!!, w.long("rssi_dbm")?.toInt(), w.long("frequency_mhz")?.toInt(), w.boolean("connected")!!, w.long("age_ms"))
            } ?: emptyList(),
            cells = o.array("cells")?.items?.map { it.asObject()!! }?.map { c ->
                CellEvidence(
                    type = CellType.entries.first { it.wire == c.string("type") },
                    mcc = c.string("mcc"), mnc = c.string("mnc"),
                    areaCode = c.long("area_code")?.toInt(), cellId = c.long("cell_id"), pci = c.long("pci")?.toInt(),
                    signalDbm = c.long("signal_dbm")?.toInt(), timingAdvance = c.long("timing_advance")?.toInt(),
                    registered = c.boolean("registered")!!, ageMs = c.long("age_ms"),
                )
            } ?: emptyList(),
        )
        return EvidenceDocument(
            challengeId = json.string("challenge_id")!!,
            appId = app.string("app_id")!!,
            appVersion = app.string("app_version"),
            installId = device.string("install_id")!!,
            osVersion = device.string("os_version")!!,
            model = device.string("model"),
            utcOffsetMinutes = device.long("utc_offset_minutes")?.toInt(),
            collectedAtMs = json.long("collected_at_ms")!!,
            collectionDurationMs = json.long("collection_duration_ms"),
            location = LocationSection(
                status = status(loc),
                reason = reason(loc),
                permission = LocationPermission.entries.first { it.wire == loc.string("permission") },
                fixes = loc.array("fixes")!!.items.map { it.asObject()!! }.map { f ->
                    FixEvidence(
                        latitude = f.double("latitude")!!, longitude = f.double("longitude")!!,
                        horizontalAccuracyM = f.double("horizontal_accuracy_m")!!,
                        altitudeM = f.double("altitude_m"), verticalAccuracyM = f.double("vertical_accuracy_m"),
                        speedMps = f.double("speed_mps"), speedAccuracyMps = f.double("speed_accuracy_mps"),
                        courseDeg = f.double("course_deg"), courseAccuracyDeg = f.double("course_accuracy_deg"),
                        timestampMs = f.long("timestamp_ms")!!, ageMs = f.long("age_ms"),
                        provider = f.string("provider")!!, simulated = f.boolean("simulated"),
                        fromAccessory = f.boolean("from_accessory"),
                    )
                },
                localAnomalies = loc.array("local_anomalies")!!.items.map { it.asString()!! },
            ),
            integrity = IntegritySection(status(integ), reason(integ), integ.array("indicators")?.items?.map { it.asString()!! } ?: emptyList()),
            network = NetworkSection(
                status(net), reason(net), net.string("connection_type"), net.boolean("vpn_active"),
                net.boolean("proxy_configured"), net.string("carrier_country_iso"),
            ),
            motion = MotionSection(
                status(mot), reason(mot), mot.long("window_ms"), mot.long("sample_count"),
                mot.double("accel_magnitude_mean"), mot.double("accel_magnitude_stddev"),
                mot.double("gyro_magnitude_mean"), mot.double("gyro_magnitude_stddev"),
            ),
            radio = json.obj("radio")?.let { radio(it) } ?: RadioSection.NOT_REQUESTED,
            sdkName = json.obj("sdk")!!.string("name")!!,
            sdkVersion = json.obj("sdk")!!.string("version")!!,
        )
    }

    /** Keys in document order, recursively (arrays contribute their elements' keys). */
    private fun keyPaths(value: JsonValue, prefix: String = ""): List<String> = when (value) {
        is JsonObject -> value.members.flatMap { (k, v) -> listOf("$prefix$k") + keyPaths(v, "$prefix$k.") }
        is JsonArray -> value.items.flatMapIndexed { i, v -> keyPaths(v, "$prefix[$i].") }
        else -> emptyList()
    }

    @Test
    fun reproducesTheAndroidSampleExactly() {
        val sample = TestVectors.json("evidence/android-valid.json")
        assertEquals("1.2", sample.string("schema_version"))
        val produced = JsonReader.parse(EvidenceSerializer.serialize(documentFrom(sample))).asObject()!!
        assertEquals(sample, produced) // same keys, values and nulls, radio section included
        assertEquals("key order", keyPaths(sample), keyPaths(produced))
    }

    /**
     * The other Android samples predate schema 1.2: re-serialised by this SDK they gain `schema_version` 1.2 and
     * `radio: not_requested` (always present now), and are otherwise byte-for-byte the same document.
     */
    @Test
    fun reproducesTheSchema10AndroidSamplesAsSchema12() {
        for (name in listOf("android-mock-location.json", "android-emulator-teleport.json")) {
            val sample = TestVectors.json("evidence/$name")
            assertEquals(name, "1.0", sample.string("schema_version"))
            assertFalse(name, sample.members.containsKey("radio"))
            val expected = JsonObject(
                LinkedHashMap(sample.members).apply {
                    put("schema_version", JsonString("1.2"))
                    put("radio", JsonReader.parse("""{"status":"not_requested"}"""))
                },
            )
            val produced = JsonReader.parse(EvidenceSerializer.serialize(documentFrom(sample))).asObject()!!
            assertEquals(name, expected, produced)
            assertEquals("$name key order", keyPaths(expected), keyPaths(produced))
        }
    }

    @Test
    fun producedDocumentsConformToTheSchema() {
        for (name in listOf("android-valid.json", "android-mock-location.json", "android-emulator-teleport.json")) {
            val produced = JsonReader.parse(EvidenceSerializer.serialize(documentFrom(TestVectors.json("evidence/$name"))))
            assertEquals(name, emptyList<String>(), TestVectors.evidenceSchema.validate(produced))
        }
        // The validator does catch radio violations.
        val bad = JsonReader.parse("""{"status":"collected","wifi":[{"bssid":"AA:BB:CC:DD:EE:FF","rssi_dbm":5}],"cells":[{"type":"cdma","pci":2000}]}""")
        assertEquals(4, TestVectors.evidenceSchema.validate(bad, "radio").size)
    }

    @Test
    fun keysAreSnakeCaseAndNullsExplicit() {
        val text = String(EvidenceSerializer.serialize(documentFrom(TestVectors.json("evidence/android-valid.json"))), Charsets.UTF_8)
        val keys = keyPaths(JsonReader.parse(text)).map { it.substringAfterLast('.') }
        assertTrue(keys.all { Regex("^[a-z][a-z0-9_]*$").matches(it) })
        assertTrue(text.contains("\"course_deg\":null"))
        assertTrue(text.contains("\"from_accessory\":null"))
        assertFalse("compact output", text.contains(": ") || text.contains("\n"))
        assertTrue(text.startsWith("{\"schema_version\":\"1.2\",\"challenge_id\":"))
        assertTrue(text.contains("\"mcc\":null,\"mnc\":null,\"area_code\":null,\"cell_id\":null"))
        assertTrue(text.contains("\"timing_advance\":null"))
        assertTrue("radio is the last section", text.contains(",\"radio\":{\"status\":\"collected\",\"wifi\":["))
    }

    @Test
    fun unavailableAndNotRequestedSectionsCarryOnlyStatusAndReason() {
        val base = documentFrom(TestVectors.json("evidence/android-valid.json"))
        val doc = base.copy(
            location = LocationSection(SectionStatus.UNAVAILABLE, UnavailableReason.TIMEOUT, LocationPermission.PRECISE, emptyList(), emptyList()),
            integrity = IntegritySection.NOT_REQUESTED,
            network = NetworkSection.unavailable(UnavailableReason.PERMISSION_DENIED),
            motion = MotionSection.unavailable(UnavailableReason.UNSUPPORTED),
            radio = RadioSection.unavailable(UnavailableReason.TIMEOUT),
        )
        val json = JsonReader.parse(EvidenceSerializer.serialize(doc)).asObject()!!
        assertEquals(
            JsonReader.parse("""{"status":"unavailable","reason":"timeout","permission":"precise","fixes":[],"local_anomalies":[]}"""),
            json.obj("location"),
        )
        assertEquals(JsonReader.parse("""{"status":"not_requested"}"""), json.obj("integrity"))
        assertEquals(JsonReader.parse("""{"status":"unavailable","reason":"permission_denied"}"""), json.obj("network"))
        assertEquals(JsonReader.parse("""{"status":"unavailable","reason":"unsupported"}"""), json.obj("motion"))
        assertEquals(JsonReader.parse("""{"status":"unavailable","reason":"timeout"}"""), json.obj("radio"))

        val notRequested = JsonReader.parse(EvidenceSerializer.serialize(doc.copy(radio = RadioSection.NOT_REQUESTED))).asObject()!!
        assertEquals(JsonReader.parse("""{"status":"not_requested"}"""), notRequested.obj("radio"))
        val empty = JsonReader.parse(EvidenceSerializer.serialize(doc.copy(radio = RadioSection(SectionStatus.COLLECTED)))).asObject()!!
        assertEquals("collected with nothing visible", JsonReader.parse("""{"status":"collected","wifi":[],"cells":[]}"""), empty.obj("radio"))
    }

    @Test
    fun serialisationIsDeterministic() {
        val doc = documentFrom(TestVectors.json("evidence/android-valid.json"))
        assertTrue(EvidenceSerializer.serialize(doc).contentEquals(EvidenceSerializer.serialize(doc)))
    }
}
