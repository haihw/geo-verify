#if canImport(DeviceCheck)
import DeviceCheck
#endif
import Foundation

/// `DCDevice.generateToken` finished without a token, or DeviceCheck is not available on this platform.
enum DeviceTokenError: Error, Sendable, Equatable {
    case noToken
}

/// Production `DeviceTokenProviding` over `DCDevice.current`.
///
/// `generateToken` cannot be cancelled; it is raced against task cancellation so a cancelled or timed-out
/// collection returns promptly (a late callback is ignored). The token is opaque and is never logged.
struct DeviceCheckDeviceTokenProvider: DeviceTokenProviding {
    var isSupported: Bool {
        #if canImport(DeviceCheck)
        DCDevice.current.isSupported
        #else
        false
        #endif
    }

    func generateToken() async throws -> Data {
        #if canImport(DeviceCheck)
        try await withCancellableContinuation { resume in
            DCDevice.current.generateToken { token, error in
                if let token {
                    resume(.success(token))
                } else {
                    resume(.failure(error ?? DeviceTokenError.noToken))
                }
            }
        }
        #else
        throw DeviceTokenError.noToken
        #endif
    }
}
