import Foundation

/// `DCDevice.current`, behind a protocol so tests can fake it. `DCDevice` exists on macOS too, so tests must
/// never reach the real one.
protocol DeviceTokenProviding: Sendable {
    /// `DCDevice.isSupported`: false on the Simulator and on hardware without DeviceCheck.
    var isSupported: Bool { get }
    /// A fresh, single-use DeviceCheck device token. Must throw `CancellationError` promptly when the
    /// task is cancelled, even if the underlying call cannot be cancelled.
    func generateToken() async throws -> Data
}

/// Collects the `device_check` evidence section (schema 1.1), only when the challenge policy asks for it.
///
/// The backend forwards the token to Apple to read and set the device's two DeviceCheck bits, so it can
/// remember a device that had a hard-fraud rejection, even across app reinstalls. The token is opaque and
/// Apple-encrypted, not an identifier the backend can read; the SDK never logs it.
///
/// - Policy off → `not_requested`, and `DCDevice` is not touched.
/// - `isSupported == false` (Simulator, unsupported hardware) → `unavailable/unsupported`.
/// - No token within `timeout` → `unavailable/timeout`. Any thrown error, an empty token, or one larger than
///   the evidence allows (`maxTokenBytes`) → `unavailable/error`.
/// - Task cancellation (the caller, or the overall `VerificationOptions.timeout`) ends it at once; a late
///   DeviceCheck callback is ignored. It therefore never outlives the verification.
///
/// It runs concurrently with the other collectors, so it adds time only when the token is still pending after
/// they are done, and never more than `timeout`.
struct DeviceCheckCollector: Sendable {
    let provider: any DeviceTokenProviding
    /// Upper bound for `generateToken`, in real time (like the overall bound, independent of the injected clock).
    var timeout: TimeInterval = 3
    /// `device_check.token` may hold at most 16 384 base64 characters, i.e. 12 288 bytes. Real tokens are a few
    /// kilobytes; a larger one is not sent, since it would make the whole evidence document invalid.
    static let maxTokenBytes = 12_288

    func collect(enabled: Bool) async -> DeviceCheckEvidence {
        guard enabled else { return .notRequested }
        guard provider.isSupported else { return .unavailable(.unsupported) }
        if Task.isCancelled { return .unavailable(.error) }

        enum Outcome: Sendable {
            case token(Data)
            case failed
            case timedOut
            case cancelled
        }

        let provider = self.provider
        let timeout = self.timeout
        let outcome = await withTaskGroup(of: Outcome.self) { group -> Outcome in
            group.addTask {
                do {
                    return .token(try await provider.generateToken())
                } catch {
                    return Task.isCancelled ? .cancelled : .failed
                }
            }
            group.addTask {
                do {
                    try await Task.sleep(nanoseconds: Nanoseconds.from(seconds: timeout))
                    return .timedOut
                } catch {
                    return .cancelled
                }
            }
            var result = Outcome.cancelled
            race: while let next = await group.next() {
                switch next {
                case .cancelled:
                    continue race
                case .token, .failed, .timedOut:
                    result = next
                    break race
                }
            }
            // Cancels the loser; the group then waits for it, and a pending DeviceCheck call returns at once.
            group.cancelAll()
            return result
        }

        switch outcome {
        case .token(let token):
            guard !token.isEmpty, token.count <= Self.maxTokenBytes else { return .unavailable(.error) }
            return .collected(token)
        case .failed:
            return .unavailable(.error)
        case .timedOut:
            return .unavailable(.timeout)
        case .cancelled:
            // The verification was cancelled; this section is discarded with the rest of the evidence.
            return .unavailable(.error)
        }
    }
}
