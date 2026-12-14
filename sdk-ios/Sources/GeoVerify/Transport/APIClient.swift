import Foundation

/// A verified, decoded challenge.
struct Challenge: Sendable, Equatable {
    let id: String
    /// The 32 raw nonce bytes (base64url-decoded).
    let nonce: Data
    let policy: VerificationPolicy
}

enum RegistrationOutcome: Sendable, Equatable {
    case registered
    /// `400 attestation_invalid`: the backend refused the attestation object.
    case attestationInvalid
}

/// The SDK side of protocol v1: endpoints, headers, bounded retries (§10) and error mapping.
///
/// Errors thrown are `FlowFailure` (mapped to an SDK reason code) or `CancellationError`.
struct APIClient: Sendable {
    let configuration: ResolvedConfiguration
    let transport: any HTTPTransport
    let clock: GeoClock
    /// Backoff before retry 1 and retry 2 (protocol §10: 500 ms, then 1000 ms).
    var retryDelays: [TimeInterval] = [0.5, 1.0]
    /// Per-request timeout. The whole call is separately bounded by `VerificationOptions.timeout`.
    var requestTimeout: TimeInterval = 10

    var headers: [String: String] {
        [
            "X-GeoVerify-Client-Key": configuration.clientKey,
            "X-GeoVerify-SDK": SDKInfo.sdkHeader,
            "User-Agent": SDKInfo.userAgent,
            "Content-Type": "application/json",
            "Accept": "application/json",
        ]
    }

    /// `POST /v1/challenges`, with up to 2 retries on connection error, timeout or 5xx.
    ///
    /// `400 context_required` (the tenant requires `VerificationOptions.context` and none was sent),
    /// `400 subject_mismatch` (the context was registered with another subject) and
    /// `409 context_already_used` (another install claimed the registered context) are integration
    /// errors → CONFIGURATION_INVALID.
    func requestChallenge(_ body: ChallengeRequestBody) async throws -> Challenge {
        let data = try encode(body)
        let response = try await post("challenges", body: data, retryDelays: retryDelays)
        guard (200...299).contains(response.statusCode) else {
            if Self.isBindingError(status: response.statusCode, code: errorCode(of: response)) {
                throw FlowFailure(.configurationInvalid)
            }
            throw failure(forStatus: response.statusCode)
        }
        guard let decoded = try? JSONDecoder().decode(ChallengeResponseBody.self, from: response.body),
              !decoded.challengeId.isEmpty,
              let nonce = Base64URL.decode(decoded.nonce),
              nonce.count == 32
        else {
            throw FlowFailure(.internalError)
        }
        return Challenge(id: decoded.challengeId, nonce: nonce, policy: VerificationPolicy(wire: decoded.policy))
    }

    static func isBindingError(status: Int, code: String?) -> Bool {
        switch (status, code) {
        case (400, "context_required"), (400, "subject_mismatch"), (409, "context_already_used"): return true
        default: return false
        }
    }

    /// `POST /v1/verifications`. Retries resend the **identical** body (the backend is idempotent per
    /// challenge, protocol §7).
    func submitVerification(_ body: Data) async throws -> VerificationResponseBody {
        let response = try await post("verifications", body: body, retryDelays: retryDelays)
        guard (200...299).contains(response.statusCode) else {
            throw failure(forStatus: response.statusCode)
        }
        guard let decoded = try? JSONDecoder().decode(VerificationResponseBody.self, from: response.body) else {
            throw FlowFailure(.internalError)
        }
        return decoded
    }

    /// `POST /v1/attestations/apple`. Not retried: the challenge is consumed whatever the outcome (§5).
    func registerAppAttestKey(_ body: AppAttestRegistrationBody) async throws -> RegistrationOutcome {
        let data = try encode(body)
        let response = try await post("attestations/apple", body: data, retryDelays: [])
        if (200...299).contains(response.statusCode) {
            return .registered
        }
        if response.statusCode == 400, errorCode(of: response) == "attestation_invalid" {
            return .attestationInvalid
        }
        throw failure(forStatus: response.statusCode)
    }

    // MARK: - Internals

    /// `error.code` of a `{ "error": { "code": … } }` body, if it has one.
    private func errorCode(of response: HTTPResponse) -> String? {
        (try? JSONDecoder().decode(ErrorEnvelope.self, from: response.body))?.error?.code
    }

    private func encode<T: Encodable>(_ value: T) throws -> Data {
        do {
            return try WireJSON.encoder().encode(value)
        } catch {
            throw FlowFailure(.internalError)
        }
    }

    private func post(_ path: String, body: Data, retryDelays: [TimeInterval]) async throws -> HTTPResponse {
        let request = HTTPRequest(
            method: "POST",
            url: configuration.endpoint(path),
            headers: headers,
            body: body,
            timeout: requestTimeout
        )
        var attempt = 0
        while true {
            try Task.checkCancellation()
            let failure: FlowFailure
            do {
                let response = try await transport.send(request)
                if (500...599).contains(response.statusCode) {
                    failure = FlowFailure(.serviceUnavailable)
                } else {
                    return response
                }
            } catch is CancellationError {
                throw CancellationError()
            } catch TransportError.timedOut {
                failure = FlowFailure(.timeout)
            } catch {
                if Task.isCancelled { throw CancellationError() }
                failure = FlowFailure(.networkUnavailable)
            }
            guard attempt < retryDelays.count else { throw failure }
            try await clock.sleep(retryDelays[attempt])
            attempt += 1
        }
    }

    /// Non-retryable statuses. 429 → RATE_LIMITED (never retried); 401/403 → the client key or app is not
    /// accepted, which only the integrator can fix → CONFIGURATION_INVALID; anything else → INTERNAL_ERROR.
    private func failure(forStatus status: Int) -> FlowFailure {
        switch status {
        case 429: FlowFailure(.rateLimited)
        case 401, 403: FlowFailure(.configurationInvalid)
        case 500...599: FlowFailure(.serviceUnavailable)
        default: FlowFailure(.internalError)
        }
    }
}
