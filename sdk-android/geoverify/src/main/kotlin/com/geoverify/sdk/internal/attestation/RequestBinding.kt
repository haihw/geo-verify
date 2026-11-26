package com.geoverify.sdk.internal.attestation

import java.security.MessageDigest

/**
 * Request binding of protocol §3. All implementations (iOS, Android, backend) must produce byte-identical
 * hashes; test-vectors/binding-v1.json pins them.
 *
 * ```
 * request_hash = SHA-256("GEOVERIFY-BIND-V1" || 0x00 || UTF8(challenge_id) || 0x00 || nonce_bytes || SHA-256(evidence_bytes))
 * ```
 */
internal object RequestBinding {
    private val BIND_DOMAIN = "GEOVERIFY-BIND-V1".toByteArray(Charsets.US_ASCII)
    private val ATTEST_DOMAIN = "GEOVERIFY-ATTEST-V1".toByteArray(Charsets.US_ASCII)

    fun sha256(vararg parts: ByteArray): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        parts.forEach(digest::update)
        return digest.digest()
    }

    fun evidenceHash(evidenceBytes: ByteArray): ByteArray = sha256(evidenceBytes)

    /** The 32-byte hash an attestation must carry for this submission. */
    fun requestHash(challengeId: String, nonceBytes: ByteArray, evidenceBytes: ByteArray): ByteArray =
        sha256(BIND_DOMAIN, byteArrayOf(0), challengeId.toByteArray(Charsets.UTF_8), byteArrayOf(0), nonceBytes, evidenceHash(evidenceBytes))

    /** App Attest key registration hash (iOS only; implemented so the shared vectors are checked here too). */
    fun registrationHash(challengeId: String, nonceBytes: ByteArray, keyId: String): ByteArray =
        sha256(ATTEST_DOMAIN, byteArrayOf(0), challengeId.toByteArray(Charsets.UTF_8), byteArrayOf(0), nonceBytes, keyId.toByteArray(Charsets.UTF_8))
}
