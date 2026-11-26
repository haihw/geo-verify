package com.geoverify.sdk.internal.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import kotlin.random.Random

class Base64UrlTest {

    @Test
    fun rfc4648VectorsWithoutPadding() {
        val cases = mapOf("" to "", "f" to "Zg", "fo" to "Zm8", "foo" to "Zm9v", "foob" to "Zm9vYg", "fooba" to "Zm9vYmE", "foobar" to "Zm9vYmFy")
        for ((plain, encoded) in cases) {
            assertEquals(encoded, Base64Url.encode(plain.toByteArray()))
            assertEquals(plain, String(Base64Url.decode(encoded)))
        }
    }

    @Test
    fun urlSafeAlphabet() {
        val bytes = byteArrayOf(0xfb.toByte(), 0xff.toByte(), 0xfe.toByte())
        assertEquals("-__-", Base64Url.encode(bytes))
        assertArrayEquals(bytes, Base64Url.decode("-__-"))
    }

    @Test
    fun acceptsPaddedInput() {
        assertEquals("f", String(Base64Url.decode("Zg==")))
        assertEquals("fo", String(Base64Url.decode("Zm8=")))
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsStandardAlphabet() {
        Base64Url.decode("+/+/")
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsImpossibleLength() {
        Base64Url.decode("Zm9vY")
    }

    @Test
    fun roundTripsRandomData() {
        val random = Random(42)
        repeat(200) {
            val bytes = random.nextBytes(random.nextInt(0, 100))
            assertArrayEquals(bytes, Base64Url.decode(Base64Url.encode(bytes)))
        }
    }
}
