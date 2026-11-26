package com.geoverify.sdk.internal.attestation

import com.geoverify.sdk.internal.core.Base64Url
import com.geoverify.sdk.testing.TestVectors
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** test-vectors/binding-v1.json: byte-identical request binding across iOS, Android and the backend (protocol §3). */
class BindingVectorsTest {

    private val vectors = TestVectors.json("binding-v1.json")

    private fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

    @Test
    fun requestHashMatchesEveryVector() {
        val cases = vectors.array("request_hash")!!.items.map { it.asObject()!! }
        assertTrue(cases.size >= 3)
        for (case in cases) {
            val name = case.string("name")
            val evidence = case.string("evidence_utf8")!!.toByteArray(Charsets.UTF_8)
            val expected = case.obj("expected")!!
            assertArrayEquals(name, evidence, Base64Url.decode(case.string("evidence_b64url")!!))
            assertEquals(name, case.string("evidence_b64url"), Base64Url.encode(evidence))
            assertEquals(name, expected.string("evidence_hash_hex"), RequestBinding.evidenceHash(evidence).hex())

            val nonce = Base64Url.decode(case.string("nonce")!!)
            assertEquals(name, 32, nonce.size)
            val hash = RequestBinding.requestHash(case.string("challenge_id")!!, nonce, evidence)
            assertEquals(name, expected.string("request_hash_hex"), hash.hex())
            val b64 = Base64Url.encode(hash)
            assertEquals(name, expected.string("request_hash_b64url"), b64)
            assertEquals("Play Integrity requestHash is 43 characters", 43, b64.length)
        }
    }

    @Test
    fun registrationHashMatchesEveryVector() {
        val cases = vectors.array("registration_hash")!!.items.map { it.asObject()!! }
        assertTrue(cases.isNotEmpty())
        for (case in cases) {
            val hash = RequestBinding.registrationHash(
                case.string("challenge_id")!!,
                Base64Url.decode(case.string("nonce")!!),
                case.string("key_id")!!,
            )
            assertEquals(case.string("name"), case.obj("expected")!!.string("registration_hash_hex"), hash.hex())
        }
    }

    @Test
    fun whitespaceInEvidenceChangesTheHash() {
        val nonce = ByteArray(32) { it.toByte() }
        val compact = RequestBinding.requestHash("chl_AAAAAAAAAAAAAAAAAAAAAA", nonce, "{\"a\":1}".toByteArray())
        val spaced = RequestBinding.requestHash("chl_AAAAAAAAAAAAAAAAAAAAAA", nonce, "{ \"a\": 1 }".toByteArray())
        assertTrue(!compact.contentEquals(spaced))
    }
}
