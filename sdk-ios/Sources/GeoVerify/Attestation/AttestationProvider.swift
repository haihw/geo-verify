import Foundation

/// `attestation.unavailable_reason` values (protocol §7).
enum AttestationUnavailableReason: String, Sendable, Equatable {
    case unsupported
    case notConfigured = "not_configured"
    case disabledByPolicy = "disabled_by_policy"
    case keyRegistrationFailed = "key_registration_failed"
    case error
}

/// The outcome of preparing attestation for one verification, before the evidence exists.
enum PreparedAttestation: Sendable, Equatable {
    /// A registered App Attest key is ready for an assertion.
    case key(String)
    case unavailable(AttestationUnavailableReason)
}

/// The `attestation` object sent with a verification.
///
/// The SDK never fabricates an attestation result: either it carries a real App Attest assertion
/// (verified on the backend), or it says explicitly that none is available and why.
enum AttestationPayload: Sendable, Equatable {
    case appAttest(keyId: String, assertion: Data)
    case unavailable(AttestationUnavailableReason)

    var wire: AttestationWire {
        switch self {
        case let .appAttest(keyId, assertion):
            AttestationWire(provider: "apple_app_attest", keyId: keyId, assertion: Base64URL.encode(assertion))
        case let .unavailable(reason):
            AttestationWire(provider: "none", unavailableReason: reason.rawValue)
        }
    }
}

/// The backend calls App Attest key registration needs (protocol §5).
protocol AttestationRegistrar: Sendable {
    /// `POST /v1/challenges` with `purpose: app_attest_registration`.
    func registrationChallenge() async throws -> Challenge
    /// `POST /v1/attestations/apple`.
    func register(challengeId: String, keyId: String, attestationObject: Data) async throws -> RegistrationOutcome
}

protocol AttestationProviding: Sendable {
    /// Ensures a registered key exists (registering one on first use), unless policy disables attestation.
    /// Runs concurrently with evidence collection.
    func prepare(mode: AttestationMode, registrar: any AttestationRegistrar) async -> PreparedAttestation
    /// Signs `requestHash` (the 32 raw bytes of `request_hash`).
    func attest(_ prepared: PreparedAttestation, requestHash: Data) async -> AttestationPayload
    /// The backend answered `attestation_key_registered: false` for `keyId` (protocol §7), e.g. after its key
    /// store was reset: forget the key so the next verification registers a new one.
    func keyNotRegistered(_ keyId: String)
}

extension AttestationProviding {
    func keyNotRegistered(_ keyId: String) {}
}

/// Failures of `DCAppAttestService`, independent of DeviceCheck so tests can produce them.
enum AppAttestError: Error, Sendable, Equatable {
    case featureUnsupported
    case invalidKey
    case invalidInput
    case serverUnavailable
    case unknown
}

/// `DCAppAttestService`, behind a protocol so tests can fake it.
protocol AppAttestServicing: Sendable {
    var isSupported: Bool { get }
    func generateKey() async throws -> String
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data
}

/// Persistent storage for the registered key id (Keychain in production).
protocol AttestationKeyStore: Sendable {
    func load() -> String?
    @discardableResult func save(_ keyId: String) -> Bool
    func delete()
}

/// Apple App Attest.
///
/// - First use: `generateKey` → registration challenge → `attestKey(keyId, clientDataHash: registration_hash)`
///   → `POST /v1/attestations/apple`. The key id is stored only once the backend has registered it.
/// - Each verification: `generateAssertion(keyId, clientDataHash: request_hash)`.
/// - `DCError.invalidKey`, or `400 attestation_invalid` at registration, discards the key so a new one is
///   made next time; that verification goes out with provider `none`.
///
/// App Attest proves that a genuine instance of the app on a genuine Apple device signed the request. It
/// says nothing about whether the location in the evidence is physically true.
struct AppAttestProvider: AttestationProviding {
    let service: any AppAttestServicing
    let keyStore: any AttestationKeyStore

    func prepare(mode: AttestationMode, registrar: any AttestationRegistrar) async -> PreparedAttestation {
        if mode == .disabled { return .unavailable(.disabledByPolicy) }
        guard service.isSupported else { return .unavailable(.unsupported) }
        if let keyId = keyStore.load(), !keyId.isEmpty { return .key(keyId) }
        return await registerNewKey(registrar: registrar)
    }

    func attest(_ prepared: PreparedAttestation, requestHash: Data) async -> AttestationPayload {
        let keyId: String
        switch prepared {
        case .unavailable(let reason): return .unavailable(reason)
        case .key(let id): keyId = id
        }
        do {
            let assertion = try await service.generateAssertion(keyId, clientDataHash: requestHash)
            return .appAttest(keyId: keyId, assertion: assertion)
        } catch AppAttestError.invalidKey {
            discard(keyId)
            return .unavailable(.error)
        } catch {
            return .unavailable(.error)
        }
    }

    private func registerNewKey(registrar: any AttestationRegistrar) async -> PreparedAttestation {
        let keyId: String
        do {
            keyId = try await service.generateKey()
        } catch AppAttestError.featureUnsupported {
            return .unavailable(.unsupported)
        } catch {
            return .unavailable(.keyRegistrationFailed)
        }
        do {
            let challenge = try await registrar.registrationChallenge()
            let hash = RequestBinding.registrationHash(challengeId: challenge.id, nonce: challenge.nonce, keyId: keyId)
            let attestation = try await service.attestKey(keyId, clientDataHash: hash)
            let outcome = try await registrar.register(
                challengeId: challenge.id, keyId: keyId, attestationObject: attestation
            )
            switch outcome {
            case .registered:
                // If the Keychain write fails the key is still valid for this verification;
                // a new key is registered next time.
                keyStore.save(keyId)
                return .key(keyId)
            case .attestationInvalid:
                // Never stored, so it is discarded: a new key is generated next time.
                return .unavailable(.keyRegistrationFailed)
            }
        } catch AppAttestError.featureUnsupported {
            return .unavailable(.unsupported)
        } catch {
            return .unavailable(.keyRegistrationFailed)
        }
    }

    func keyNotRegistered(_ keyId: String) {
        discard(keyId)
    }

    private func discard(_ keyId: String) {
        // Do not delete a different key that a concurrent verification may have registered meanwhile.
        if keyStore.load() == keyId {
            keyStore.delete()
        }
    }
}

/// Registration calls over the SDK's API client.
struct APIAttestationRegistrar: AttestationRegistrar {
    let api: APIClient
    let challengeRequest: ChallengeRequestBody

    func registrationChallenge() async throws -> Challenge {
        try await api.requestChallenge(challengeRequest)
    }

    func register(challengeId: String, keyId: String, attestationObject: Data) async throws -> RegistrationOutcome {
        try await api.registerAppAttestKey(AppAttestRegistrationBody(
            challengeId: challengeId,
            keyId: keyId,
            attestationObject: Base64URL.encode(attestationObject)
        ))
    }
}
