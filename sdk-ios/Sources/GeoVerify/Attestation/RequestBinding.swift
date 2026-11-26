import CryptoKit
import Foundation

/// Request binding (protocol §3). Must be byte-identical with the backend and the Android SDK
/// (`test-vectors/binding-v1.json`).
enum RequestBinding {
    static let bindDomain = "GEOVERIFY-BIND-V1"
    static let attestDomain = "GEOVERIFY-ATTEST-V1"

    /// `SHA-256(evidence_bytes)`.
    static func evidenceHash(_ evidence: Data) -> Data {
        Data(SHA256.hash(data: evidence))
    }

    /// `SHA-256("GEOVERIFY-BIND-V1" || 0x00 || UTF8(challenge_id) || 0x00 || nonce_bytes || SHA-256(evidence_bytes))`.
    ///
    /// The 32 raw bytes are App Attest's `clientDataHash` for `generateAssertion`.
    static func requestHash(challengeId: String, nonce: Data, evidence: Data) -> Data {
        var hasher = SHA256()
        hasher.update(data: Data(bindDomain.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: Data(challengeId.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: nonce)
        hasher.update(data: evidenceHash(evidence))
        return Data(hasher.finalize())
    }

    /// `SHA-256("GEOVERIFY-ATTEST-V1" || 0x00 || UTF8(challenge_id) || 0x00 || nonce_bytes || UTF8(key_id))`.
    ///
    /// `key_id` exactly as sent in the registration request. Used as `clientDataHash` for `attestKey`.
    static func registrationHash(challengeId: String, nonce: Data, keyId: String) -> Data {
        var hasher = SHA256()
        hasher.update(data: Data(attestDomain.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: Data(challengeId.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: nonce)
        hasher.update(data: Data(keyId.utf8))
        return Data(hasher.finalize())
    }
}
