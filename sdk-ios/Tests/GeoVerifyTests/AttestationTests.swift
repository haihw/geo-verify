import Foundation
import Testing
@testable import GeoVerify

@Suite("App Attest provider")
struct AttestationTests {
    final class FakeRegistrar: AttestationRegistrar, @unchecked Sendable {
        struct State {
            var outcome: RegistrationOutcome = .registered
            var challengeError: Error?
            var challenges = 0
            var registrations: [(challengeId: String, keyId: String, object: Data)] = []
        }

        let state = Locked(State())
        static let nonce = Data((0..<32).map { UInt8($0) })

        func registrationChallenge() async throws -> Challenge {
            try state.withLock { state in
                state.challenges += 1
                if let error = state.challengeError { throw error }
                return Challenge(id: "chl_AAAAAAAAAAAAAAAAAAAAAA", nonce: Self.nonce, policy: .defaults)
            }
        }

        func register(challengeId: String, keyId: String, attestationObject: Data) async throws -> RegistrationOutcome {
            state.withLock { state in
                state.registrations.append((challengeId, keyId, attestationObject))
                return state.outcome
            }
        }
    }

    @Test("Policy disabled → none/disabled_by_policy without touching App Attest")
    func disabledByPolicy() async {
        let service = FakeAppAttestService()
        let registrar = FakeRegistrar()
        let provider = AppAttestProvider(service: service, keyStore: InMemoryKeyStore())
        let prepared = await provider.prepare(mode: .disabled, registrar: registrar)
        #expect(prepared == .unavailable(.disabledByPolicy))
        #expect(await provider.attest(prepared, requestHash: Data(count: 32)) == .unavailable(.disabledByPolicy))
        #expect(service.state.snapshot.generatedKeys == 0)
        #expect(service.state.snapshot.assertionCalls.isEmpty)
        #expect(registrar.state.snapshot.challenges == 0)
    }

    @Test("Unsupported device → none/unsupported")
    func unsupported() async {
        let service = FakeAppAttestService()
        service.state.withLock { $0.supported = false }
        let provider = AppAttestProvider(service: service, keyStore: InMemoryKeyStore())
        #expect(await provider.prepare(mode: .required, registrar: FakeRegistrar()) == .unavailable(.unsupported))
    }

    @Test("First use registers a key with registration_hash and stores it only once registered")
    func firstUseRegistration() async throws {
        let service = FakeAppAttestService()
        let store = InMemoryKeyStore()
        let registrar = FakeRegistrar()
        let provider = AppAttestProvider(service: service, keyStore: store)

        let prepared = await provider.prepare(mode: .preferred, registrar: registrar)
        guard case .key(let keyId) = prepared else {
            Issue.record("expected a key, got \(prepared)")
            return
        }
        #expect(store.load() == keyId)
        let attest = try #require(service.state.snapshot.attestCalls.first)
        #expect(attest.keyId == keyId)
        #expect(attest.clientDataHash == IndependentBinding.registrationHash(
            challengeId: "chl_AAAAAAAAAAAAAAAAAAAAAA", nonce: FakeRegistrar.nonce, keyId: keyId))
        let registration = try #require(registrar.state.snapshot.registrations.first)
        #expect(registration.keyId == keyId)
        #expect(registration.object == Data("attestation-object:\(keyId)".utf8))

        let requestHash = Data((0..<32).map { UInt8(255 - $0) })
        let payload = await provider.attest(prepared, requestHash: requestHash)
        #expect(payload == .appAttest(keyId: keyId, assertion: Data("assertion-counter:1".utf8)))
        #expect(service.state.snapshot.assertionCalls.first?.clientDataHash == requestHash)
        #expect(payload.wire.provider == "apple_app_attest")
        #expect(payload.wire.keyId == keyId)
        #expect(payload.wire.unavailableReason == nil)
    }

    @Test("A stored key is reused without registering")
    func reusesStoredKey() async {
        let service = FakeAppAttestService()
        let registrar = FakeRegistrar()
        let provider = AppAttestProvider(service: service, keyStore: InMemoryKeyStore("key-A"))
        #expect(await provider.prepare(mode: .required, registrar: registrar) == .key("key-A"))
        #expect(service.state.snapshot.generatedKeys == 0)
        #expect(registrar.state.snapshot.challenges == 0)
    }

    @Test("400 attestation_invalid → key discarded (never stored), none/key_registration_failed")
    func attestationInvalid() async {
        let service = FakeAppAttestService()
        let store = InMemoryKeyStore()
        let registrar = FakeRegistrar()
        registrar.state.withLock { $0.outcome = .attestationInvalid }
        let provider = AppAttestProvider(service: service, keyStore: store)
        #expect(await provider.prepare(mode: .preferred, registrar: registrar) == .unavailable(.keyRegistrationFailed))
        #expect(store.load() == nil)
        // Next time a new key is generated.
        registrar.state.withLock { $0.outcome = .registered }
        _ = await provider.prepare(mode: .preferred, registrar: registrar)
        #expect(service.state.snapshot.generatedKeys == 2)
    }

    @Test("Registration failures map to key_registration_failed or unsupported")
    func registrationFailures() async {
        let unsupported = FakeAppAttestService()
        unsupported.state.withLock { $0.generateKeyError = .featureUnsupported }
        #expect(await AppAttestProvider(service: unsupported, keyStore: InMemoryKeyStore())
            .prepare(mode: .preferred, registrar: FakeRegistrar()) == .unavailable(.unsupported))

        let invalidKey = FakeAppAttestService()
        invalidKey.state.withLock { $0.attestError = .invalidKey }
        let store = InMemoryKeyStore()
        #expect(await AppAttestProvider(service: invalidKey, keyStore: store)
            .prepare(mode: .preferred, registrar: FakeRegistrar()) == .unavailable(.keyRegistrationFailed))
        #expect(store.load() == nil)

        let offline = FakeRegistrar()
        offline.state.withLock { $0.challengeError = FlowFailure(.networkUnavailable) }
        #expect(await AppAttestProvider(service: FakeAppAttestService(), keyStore: InMemoryKeyStore())
            .prepare(mode: .preferred, registrar: offline) == .unavailable(.keyRegistrationFailed))
    }

    @Test("DCError.invalidKey on assertion deletes the stored key; that verification goes out as none/error")
    func assertionInvalidKey() async {
        let service = FakeAppAttestService()
        service.state.withLock { $0.assertionError = .invalidKey }
        let store = InMemoryKeyStore("key-A")
        let provider = AppAttestProvider(service: service, keyStore: store)
        let payload = await provider.attest(.key("key-A"), requestHash: Data(count: 32))
        #expect(payload == .unavailable(.error))
        #expect(payload.wire == AttestationWire(provider: "none", keyId: nil, assertion: nil, unavailableReason: "error"))
        #expect(store.load() == nil)
    }

    @Test("Other assertion errors keep the key")
    func assertionOtherError() async {
        let service = FakeAppAttestService()
        service.state.withLock { $0.assertionError = .serverUnavailable }
        let store = InMemoryKeyStore("key-A")
        #expect(await AppAttestProvider(service: service, keyStore: store).attest(.key("key-A"), requestHash: Data(count: 32)) == .unavailable(.error))
        #expect(store.load() == "key-A")
    }

    @Test("Invalid key does not delete a different key registered meanwhile")
    func discardOnlyOwnKey() async {
        let service = FakeAppAttestService()
        service.state.withLock { $0.assertionError = .invalidKey }
        let store = InMemoryKeyStore("key-B")
        _ = await AppAttestProvider(service: service, keyStore: store).attest(.key("key-A"), requestHash: Data(count: 32))
        #expect(store.load() == "key-B")
    }

    @Test("DCError mapping")
    func dcErrorMapping() {
        #expect(DeviceCheckAppAttestService.map(nil) == .unknown)
        #expect(DeviceCheckAppAttestService.map(NSError(domain: "x", code: 1)) == .unknown)
    }
}
