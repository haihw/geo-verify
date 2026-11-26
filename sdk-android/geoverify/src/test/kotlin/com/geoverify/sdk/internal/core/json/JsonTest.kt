package com.geoverify.sdk.internal.core.json

import com.geoverify.sdk.internal.transport.VerificationResponse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class JsonTest {

    /** The sample response of protocol §7, plus an unknown field. */
    private val sampleResponse = """
        {
          "verification_id": "ver_2xP0b8mQ7rYc4Kd1Lw9fZt",
          "challenge_id": "chl_9GmB0yq2lJk3xWc1Zs8n4Q",
          "decision": "VERIFIED",
          "reasons": [],
          "assurance": "attested",
          "location": { "latitude": 21.028511, "longitude": 105.854165, "horizontal_accuracy_m": 8.0, "timestamp_ms": 1795700002100 },
          "evaluated_at_ms": 1795700003010,
          "decision_token": "eyJhbGciOiJFZERTQSIsImtpZCI6Ii4uLiJ9.e30.c2ln",
          "future_field": { "nested": [1, 2.5e3, -0.5, true, null, "x\u00e9\n"] }
        }
    """.trimIndent()

    @Test
    fun readsTheSampleVerificationResponse() {
        val json = JsonReader.parse(sampleResponse).asObject()!!
        assertEquals("ver_2xP0b8mQ7rYc4Kd1Lw9fZt", json.string("verification_id"))
        assertEquals(1795700003010L, json.long("evaluated_at_ms"))
        val location = json.obj("location")!!
        assertEquals(21.028511, location.double("latitude")!!, 0.0)
        assertEquals(8.0, location.double("horizontal_accuracy_m")!!, 0.0)
        assertEquals(1795700002100L, location.long("timestamp_ms"))
        val nested = json.obj("future_field")!!.array("nested")!!.items
        assertEquals(1L, nested[0].asLong())
        assertEquals(2500.0, nested[1].asDouble()!!, 0.0)
        assertEquals(2500L, nested[1].asLong())
        assertEquals(-0.5, nested[2].asDouble()!!, 0.0)
        assertNull(nested[2].asLong())
        assertEquals(true, nested[3].asBoolean())
        assertTrue(nested[4].isNull)
        assertEquals("xé\n", nested[5].asString())

        val response = VerificationResponse.parse(sampleResponse.toByteArray())
        assertEquals("VERIFIED", response.decision)
        assertEquals(emptyList<String>(), response.reasons)
        assertEquals(1795700002100L, response.location!!.timestampMs)
    }

    @Test
    fun decodesEscapesAndSurrogatePairs() {
        val value = JsonReader.parse("\"a\\\"b\\\\c\\/d\\b\\f\\n\\r\\t\\u0041\\ud83d\\ude00\"").asString()
        assertEquals("a\"b\\c/d\b\u000C\n\r\tA\uD83D\uDE00", value)
    }

    @Test
    fun writerEscapesAndRoundTrips() {
        val original = jsonObject {
            put("s", "quote\" backslash\\ newline\n tab\t ctrl\u0001 sep\u2028 Hà Nội 河内 😀")
            put("i", 1795700002500L)
            put("d", 21.02839)
            put("small", 1.0E-7)
            put("nan", Double.NaN)
            put("b", false)
            put("n", null as String?)
            putStrings("a", listOf("x", "y"))
        }
        val text = original.toJsonString()
        assertTrue(text.contains("\\u0001"))
        assertTrue(text.contains("\\u2028"))
        assertTrue(text.contains("\"nan\":null"))
        assertTrue(text.contains("\"i\":1795700002500"))
        assertTrue(!text.contains(" :") && !text.contains(", "))
        val parsed = JsonReader.parse(original.toJsonBytes()).asObject()!!
        assertEquals(original.string("s"), parsed.string("s"))
        assertEquals(1795700002500L, parsed.long("i"))
        assertEquals(21.02839, parsed.double("d")!!, 0.0)
        assertEquals(1.0E-7, parsed.double("small")!!, 0.0)
        assertEquals(listOf("i", "d"), parsed.members.keys.filter { it == "i" || it == "d" })
    }

    @Test
    fun preservesKeyOrder() {
        val text = jsonObject { put("z", 1); put("a", 2); put("m", 3) }.toJsonString()
        assertEquals("{\"z\":1,\"a\":2,\"m\":3}", text)
    }

    @Test
    fun rejectsInvalidDocuments() {
        val invalid = listOf(
            "", "{", "{\"a\":}", "[1,]", "{\"a\":1,}", "01", "1.", "-", "1e", "\"unterminated", "tru", "nul",
            "{\"a\" 1}", "\"\\x\"", "\"\u0001\"", "{} extra", "[1 2]", "NaN", "Infinity",
        )
        for (text in invalid) {
            try {
                JsonReader.parse(text)
                fail("Expected failure for <$text>")
            } catch (e: JsonParseException) {
                // expected
            }
        }
    }

    @Test(expected = JsonParseException::class)
    fun boundsNestingDepth() {
        JsonReader.parse("[".repeat(JsonReader.MAX_DEPTH + 2) + "]".repeat(JsonReader.MAX_DEPTH + 2))
    }
}
