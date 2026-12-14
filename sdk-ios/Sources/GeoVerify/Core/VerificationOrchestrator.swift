import Foundation

/// Runs one verification flow (protocol §2, §10):
///
/// 1. configuration check (the app's bundle ID, and the format of `VerificationOptions.context` and `subject`);
/// 2. local location services / permission check (no network call when it fails);
/// 3. `POST /v1/challenges`, carrying the customer's `context` and `subject` when set (never on the App Attest
///    registration challenge);
/// 4. evidence collection in parallel (location, integrity, network, motion, and the DeviceCheck device token and
///    the connected Wi-Fi access point when the policy asks for them) under the challenge policy, with App Attest
///    key preparation alongside;
/// 5. serialise the evidence once → `request_hash` → App Attest assertion;
/// 6. `POST /v1/verifications` with base64url(evidence bytes), retrying the identical body;
/// 7. map the decision; restart once on `REJECTED` + `CHALLENGE_EXPIRED`.
///
/// Steps 5 (assertion) and 6 (submission and its retries) run under `submissionLock`, one verification
/// at a time per SDK instance, so App Attest counters reach the backend in increasing order.
///
/// The whole call is bounded by `VerificationOptions.timeout` (→ `TIMEOUT`), and task cancellation
/// yields `CANCELLED`. Every collector is awaited to completion, so sensors are always stopped before
/// this returns.
final class VerificationOrchestrator: Sendable {
    let configuration: ResolvedConfiguration
    let dependencies: VerificationDependencies
    let api: APIClient
    /// Shared by every orchestrator of one `SDKRuntime`, so re-initialising does not open a window
    /// for interleaved assertions.
    let submissionLock: AsyncSerialLock

    init(
        configuration: ResolvedConfiguration,
        dependencies: VerificationDependencies,
        submissionLock: AsyncSerialLock = AsyncSerialLock()
    ) {
        self.configuration = configuration
        self.dependencies = dependencies
        self.submissionLock = submissionLock
        self.api = APIClient(configuration: configuration, transport: dependencies.transport, clock: dependencies.clock)
    }

    func verify(options: VerificationOptions) async -> VerificationResult {
        if Task.isCancelled { return .local(.cancelled) }
        // A malformed context or subject is an integration error: fail before any work or network call.
        guard let binding = options.userBinding else { return .local(.configurationInvalid) }
        let timeout = options.effectiveTimeout
        guard timeout > 0 else { return .local(.timeout) }

        enum RaceOutcome: Sendable {
            case finished(VerificationResult)
            case timedOut
            case timerCancelled
        }

        let outcome = await withTaskGroup(of: RaceOutcome.self) { group -> VerificationResult in
            group.addTask { .finished(await self.runFlow(binding: binding)) }
            group.addTask {
                // The overall bound always uses real time, independent of the injected clock.
                do {
                    try await Task.sleep(nanoseconds: Nanoseconds.from(seconds: timeout))
                    return .timedOut
                } catch {
                    return .timerCancelled
                }
            }
            var result = VerificationResult.local(.cancelled)
            race: while let next = await group.next() {
                switch next {
                case .finished(let value):
                    result = value
                    break race
                case .timedOut:
                    result = .local(.timeout)
                    break race
                case .timerCancelled:
                    continue race
                }
            }
            // Cancels the loser. The group then waits for it, so collectors are stopped before returning.
            group.cancelAll()
            return result
        }
        if Task.isCancelled { return .local(.cancelled) }
        return outcome
    }

    /// One attempt, plus one restart when the challenge expired before submission. The restart sends the
    /// same `binding`: the backend only echoes it, and single use is enforced by the customer's backend.
    func runFlow(binding: UserBinding) async -> VerificationResult {
        let first = await attempt(binding: binding)
        if case .rejected(let rejected) = first, rejected.reason == .challengeExpired, !Task.isCancelled {
            return await attempt(binding: binding)
        }
        return first
    }

    private func attempt(binding: UserBinding) async -> VerificationResult {
        do {
            return try await performAttempt(binding: binding)
        } catch let failure as FlowFailure {
            return Task.isCancelled ? .local(.cancelled) : .local(failure.reason)
        } catch is CancellationError {
            return .local(.cancelled)
        } catch {
            return Task.isCancelled ? .local(.cancelled) : .local(.internalError)
        }
    }

    private func performAttempt(binding: UserBinding) async throws -> VerificationResult {
        let deps = dependencies
        guard let app = deps.device.appInfo() else { throw FlowFailure(.configurationInvalid) }

        // Local checks: no backend call when location cannot be used.
        guard await deps.location.servicesEnabled() else { throw FlowFailure(.locationServicesDisabled) }
        let authorization = await deps.location.authorization()
        guard authorization.allowsCollection else { throw FlowFailure(.locationPermissionDenied) }
        try Task.checkCancellation()

        let challenge = try await api.requestChallenge(challengeRequest(purpose: .verification, app: app, binding: binding))
        let policy = challenge.policy
        try Task.checkCancellation()

        // The registration challenge is about the install's App Attest key, not the user: no binding.
        let registrar = APIAttestationRegistrar(
            api: api,
            challengeRequest: challengeRequest(purpose: .appAttestRegistration, app: app, binding: nil)
        )
        let startedAt = deps.clock.now()
        async let preparedAttestation = deps.attestation.prepare(mode: policy.attestation, registrar: registrar)
        async let location = deps.location.collect(policy: policy.location, permission: authorization.evidencePermission)
        async let integrity = collectIntegrity(enabled: policy.integrityEnabled)
        async let network = collectNetwork(enabled: policy.networkEnabled)
        async let motion = deps.motion.collect(policy: policy.motion)
        // Bounded by its own short timeout and by cancellation, so it never outlives the verification.
        async let deviceCheck = deps.deviceCheck.collect(enabled: policy.deviceCheckEnabled)
        // Also bounded by its own short timeout and by cancellation. Needs precise location, read above.
        async let radio = deps.radio.collect(policy: policy.radio, permission: authorization.evidencePermission)
        let sections = await (location, integrity, network, motion, deviceCheck, radio)
        let collectedAt = deps.clock.now()
        try Task.checkCancellation()

        let document = EvidenceAssembler.makeDocument(
            challengeId: challenge.id,
            app: app,
            device: deps.device.deviceInfo(),
            installId: deps.installId,
            utcOffsetMinutes: deps.device.utcOffsetMinutes(at: collectedAt),
            startedAt: startedAt,
            collectedAt: collectedAt,
            location: sections.0,
            integrity: sections.1,
            network: sections.2,
            motion: sections.3,
            deviceCheck: sections.4,
            radio: sections.5
        )
        // Serialised exactly once: these bytes are hashed and sent unchanged.
        let evidenceBytes: Data
        do {
            evidenceBytes = try EvidenceSerializer.serialize(document)
        } catch {
            throw FlowFailure(.internalError)
        }
        let requestHash = RequestBinding.requestHash(challengeId: challenge.id, nonce: challenge.nonce, evidence: evidenceBytes)

        let prepared = await preparedAttestation
        try Task.checkCancellation()

        // Assertion → submission → response (with retries) runs one verification at a time per SDK
        // instance: the backend rejects an App Attest counter that is not strictly increasing, so a
        // lower counter must never arrive after a higher one.
        let api = self.api
        let challengeId = challenge.id
        let (response, attestation) = try await submissionLock.withLock {
            let attestation = await deps.attestation.attest(prepared, requestHash: requestHash)
            try Task.checkCancellation()
            let submission = VerificationSubmissionBody(
                challengeId: challengeId,
                evidence: Base64URL.encode(evidenceBytes),
                attestation: attestation.wire
            )
            let body: Data
            do {
                body = try WireJSON.encoder().encode(submission)
            } catch {
                throw FlowFailure(.internalError)
            }
            return (try await api.submitVerification(body), attestation)
        }
        if response.attestationKeyRegistered == false, case .appAttest(let keyId, _) = attestation {
            deps.attestation.keyNotRegistered(keyId)
        }
        return ResultMapper.map(response)
    }

    private func collectIntegrity(enabled: Bool) async -> IntegrityEvidence {
        enabled ? await dependencies.integrity.collect() : .notRequested
    }

    private func collectNetwork(enabled: Bool) async -> NetworkEvidence {
        enabled ? await dependencies.network.collect() : .notRequested
    }

    private func challengeRequest(purpose: ChallengePurpose, app: AppInfo, binding: UserBinding?) -> ChallengeRequestBody {
        ChallengeRequestBody(
            purpose: purpose.rawValue,
            platform: SDKInfo.platform,
            appId: app.appId,
            installId: dependencies.installId,
            sdkVersion: SDKInfo.version,
            verificationLevel: configuration.verificationLevel.wireValue,
            context: binding?.context,
            subject: binding?.subject
        )
    }
}
