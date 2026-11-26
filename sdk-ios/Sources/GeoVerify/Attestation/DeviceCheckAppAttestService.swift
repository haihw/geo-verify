import DeviceCheck
import Foundation

/// Production `AppAttestServicing` over `DCAppAttestService.shared`.
///
/// The DeviceCheck calls cannot be cancelled; each one is raced against task cancellation so a
/// cancelled verification returns promptly (a late callback is ignored).
struct DeviceCheckAppAttestService: AppAttestServicing {
    var isSupported: Bool {
        DCAppAttestService.shared.isSupported
    }

    func generateKey() async throws -> String {
        try await withCancellableContinuation { resume in
            DCAppAttestService.shared.generateKey { keyId, error in
                if let keyId {
                    resume(.success(keyId))
                } else {
                    resume(.failure(Self.map(error)))
                }
            }
        }
    }

    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        try await withCancellableContinuation { resume in
            DCAppAttestService.shared.attestKey(keyId, clientDataHash: clientDataHash) { object, error in
                if let object {
                    resume(.success(object))
                } else {
                    resume(.failure(Self.map(error)))
                }
            }
        }
    }

    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        try await withCancellableContinuation { resume in
            DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: clientDataHash) { assertion, error in
                if let assertion {
                    resume(.success(assertion))
                } else {
                    resume(.failure(Self.map(error)))
                }
            }
        }
    }

    static func map(_ error: Error?) -> AppAttestError {
        guard let error = error as? DCError else { return .unknown }
        switch error.code {
        case .featureUnsupported: return .featureUnsupported
        case .invalidKey: return .invalidKey
        case .invalidInput: return .invalidInput
        case .serverUnavailable: return .serverUnavailable
        case .unknownSystemFailure: return .unknown
        @unknown default: return .unknown
        }
    }
}
