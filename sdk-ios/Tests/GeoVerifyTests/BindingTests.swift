import Foundation
import Testing
@testable import GeoVerify

@Suite("Request binding (protocol §3, test-vectors/binding-v1.json)")
struct BindingTests {
    @Test("Every request_hash vector matches byte for byte")
    func requestHashVectors() throws {
        let vectors = try TestVectors.object("binding-v1.json")
        let cases = try #require(vectors["request_hash"] as? [[String: Any]])
        #expect(cases.count >= 3)
        let names = cases.compactMap { $0["name"] as? String }
        #expect(Set(names).isSuperset(of: ["ascii_minimal", "utf8_multibyte", "whitespace_is_significant"]))

        for vector in cases {
            let name = vector["name"] as? String ?? "?"
            let challengeId = try #require(vector["challenge_id"] as? String)
            let nonceText = try #require(vector["nonce"] as? String)
            let nonce = try #require(Base64URL.decode(nonceText))
            let evidence = Data(try #require(vector["evidence_utf8"] as? String).utf8)
            let expected = try #require(vector["expected"] as? [String: Any])

            #expect(nonce.count == 32, "\(name)")
            #expect(Base64URL.encode(evidence) == vector["evidence_b64url"] as? String, "\(name)")
            #expect(RequestBinding.evidenceHash(evidence).hex == expected["evidence_hash_hex"] as? String, "\(name)")
            let hash = RequestBinding.requestHash(challengeId: challengeId, nonce: nonce, evidence: evidence)
            #expect(hash.count == 32, "\(name)")
            #expect(hash.hex == expected["request_hash_hex"] as? String, "\(name)")
            #expect(Base64URL.encode(hash) == expected["request_hash_b64url"] as? String, "\(name)")
        }
    }

    @Test("Every registration_hash vector matches byte for byte")
    func registrationHashVectors() throws {
        let vectors = try TestVectors.object("binding-v1.json")
        let cases = try #require(vectors["registration_hash"] as? [[String: Any]])
        #expect(!cases.isEmpty)
        for vector in cases {
            let name = vector["name"] as? String ?? "?"
            let challengeId = try #require(vector["challenge_id"] as? String)
            let nonceText = try #require(vector["nonce"] as? String)
            let nonce = try #require(Base64URL.decode(nonceText))
            let keyId = try #require(vector["key_id"] as? String)
            let expected = try #require(vector["expected"] as? [String: Any])
            let hash = RequestBinding.registrationHash(challengeId: challengeId, nonce: nonce, keyId: keyId)
            #expect(hash.hex == expected["registration_hash_hex"] as? String, "\(name)")
        }
    }

    @Test("SDK binding agrees with the independent implementation the fake server uses")
    func agreesWithIndependentImplementation() {
        let nonce = Data((0..<32).map { UInt8($0 * 3) })
        let evidence = Data("{\"schema_version\":\"1.0\"}".utf8)
        #expect(RequestBinding.requestHash(challengeId: "chl_x", nonce: nonce, evidence: evidence)
            == IndependentBinding.requestHash(challengeId: "chl_x", nonce: nonce, evidence: evidence))
        #expect(RequestBinding.registrationHash(challengeId: "chl_x", nonce: nonce, keyId: "k+/=")
            == IndependentBinding.registrationHash(challengeId: "chl_x", nonce: nonce, keyId: "k+/="))
    }
}
