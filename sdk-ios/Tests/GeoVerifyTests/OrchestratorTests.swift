import Foundation
import Testing
@testable import GeoVerify

@Suite("Verification flow with fakes")
struct OrchestratorTests {
    // MARK: Happy path

    @Test("Happy path: registration, evidence bytes, request binding, headers, result")
    func happyPath() async throws {
        let harness = Harness(storedKey: nil)
        let result = await harness.verify()

        guard case .verified(let location) = result else {
            Issue.record("expected verified, got \(result)")
            return
        }
        #expect(location.receipt == VerificationReceipt(verificationId: "ver_1", decisionToken: "tok_1"))
        #expect(location.latitude == 21.028511)

        // Requests: verification challenge, registration challenge, registration, verification (order of the
        // middle two depends on concurrency, so check by purpose).
        let issued = harness.server.issued
        #expect(issued.map(\.purpose).sorted() == ["app_attest_registration", "verification"])
        #expect(harness.server.requests(to: "/v1/challenges").count == 2)
        #expect(harness.server.requests(to: "/v1/attestations/apple").count == 1)
        #expect(harness.server.requests(to: "/v1/verifications").count == 1)

        // Every request carries the §10 headers.
        for request in harness.server.requests {
            #expect(request.method == "POST")
            #expect(request.url.scheme == "https")
            #expect(request.headers["X-GeoVerify-Client-Key"] == "pk_test_1234567890")
            #expect(request.headers["X-GeoVerify-SDK"] == "ios/0.1.0")
            #expect(request.headers["User-Agent"] == "GeoVerify-iOS/0.1.0")
            #expect(request.headers["Content-Type"] == "application/json")
        }

        // Challenge request body (§4).
        let challengeBodies = try harness.server.requests(to: "/v1/challenges").map { try JSONHelpers.object($0.body ?? Data()) }
        let body = try #require(challengeBodies.first { $0["purpose"] as? String == "verification" })
        let registrationBody = try #require(challengeBodies.first { $0["purpose"] as? String == "app_attest_registration" })
        #expect(registrationBody["install_id"] as? String == testInstallId)
        #expect(body["platform"] as? String == "ios")
        #expect(body["app_id"] as? String == "com.example.geoapp")
        #expect(body["install_id"] as? String == testInstallId)
        #expect(body["sdk_version"] as? String == "0.1.0")
        #expect(body["verification_level"] as? String == "high")

        // Registration: attestKey was asked to sign the registration_hash the server computes (§3, §5).
        let registration = try #require(harness.server.registrations.first)
        let attestCall = try #require(harness.attestService.state.snapshot.attestCalls.first)
        #expect(attestCall.keyId == registration.keyId)
        #expect(attestCall.clientDataHash == registration.expectedRegistrationHash)
        #expect(registration.attestationObject == Data("attestation-object:\(registration.keyId)".utf8))
        #expect(harness.server.issued.first { $0.id == registration.challengeId }?.purpose == "app_attest_registration")
        #expect(harness.keyStore.load() == registration.keyId)

        // Submission: evidence bytes decode; request_hash computed by the server equals what App Attest signed.
        let submission = try #require(harness.server.submissions.first)
        #expect(harness.server.issued.first { $0.id == submission.challengeId }?.purpose == "verification")
        let assertionCall = try #require(harness.attestService.state.snapshot.assertionCalls.first)
        #expect(assertionCall.clientDataHash == submission.expectedRequestHash)
        #expect(assertionCall.clientDataHash.count == 32)
        #expect(assertionCall.keyId == registration.keyId)
        #expect(submission.attestation == AttestationWire(
            provider: "apple_app_attest", keyId: registration.keyId,
            assertion: Base64URL.encode(Data("assertion-counter:1".utf8)), unavailableReason: nil
        ))

        let evidence = try JSONHelpers.object(submission.evidenceBytes)
        #expect(evidence["schema_version"] as? String == "1.2")
        #expect(evidence["challenge_id"] as? String == submission.challengeId)
        #expect(evidence["platform"] as? String == "ios")
        #expect((evidence["device"] as? [String: Any])?["install_id"] as? String == testInstallId)
        #expect(evidence["collected_at_ms"] as? NSNumber == NSNumber(value: TestClock.defaultNowMs))
        let locationSection = try #require(evidence["location"] as? [String: Any])
        #expect(locationSection["status"] as? String == "collected")
        #expect(locationSection["permission"] as? String == "precise")
        #expect((locationSection["fixes"] as? [[String: Any]])?.map { ($0["age_ms"] as? NSNumber)?.int64Value } == [1400, 400])
        #expect((locationSection["local_anomalies"] as? [String]) == [])
        #expect((evidence["integrity"] as? [String: Any])?["status"] as? String == "collected")
        #expect((evidence["network"] as? [String: Any])?["connection_type"] as? String == "wifi")
        #expect((evidence["motion"] as? [String: Any])?["sample_count"] as? NSNumber == 50)
        // The default policy does not ask for a DeviceCheck token: DCDevice is not touched.
        #expect(NSDictionary(dictionary: evidence["device_check"] as? [String: Any] ?? [:]).isEqual(to: ["status": "not_requested"]))
        #expect(harness.deviceToken.state.snapshot.calls == 0)
        // Nor does it ask for radio: NEHotspotNetwork is not touched.
        #expect(NSDictionary(dictionary: evidence["radio"] as? [String: Any] ?? [:]).isEqual(to: ["status": "not_requested"]))
        #expect(harness.wifi.state.snapshot.calls == 0)
        // Key set compatible with the iOS sample (schema 1.2, with `radio`), plus the schema 1.1 `device_check`
        // section, which the shared sample does not carry.
        let sample = try TestVectors.object("evidence/ios-valid.json")
        #expect(Set(evidence.keys) == Set(sample.keys).union(["device_check"]))
        #expect(Set(locationSection.keys) == Set((sample["location"] as? [String: Any] ?? [:]).keys))

        // The policy from the challenge drove the collectors.
        #expect(harness.location.state.snapshot.policies == [LocationPolicy(desiredAccuracyM: 100, timeoutMs: 8000, maxFixAgeMs: 30_000, maxFixes: 3)])
        #expect(harness.clock.recordedSleeps.isEmpty, "no retries")
    }

    @Test("A second verification reuses the registered key")
    func secondVerificationReusesKey() async {
        let harness = Harness(storedKey: nil)
        let orchestrator = harness.orchestrator()
        _ = await orchestrator.verify(options: VerificationOptions())
        _ = await orchestrator.verify(options: VerificationOptions())
        #expect(harness.server.requests(to: "/v1/attestations/apple").count == 1)
        #expect(harness.attestService.state.snapshot.generatedKeys == 1)
        #expect(harness.attestService.state.snapshot.assertionCalls.count == 2)
    }

    @Test("The backend no longer knows the key: it is forgotten and a new one is registered next time")
    func serverForgotTheKey() async {
        let harness = Harness(storedKey: "registered-key-1")
        let orchestrator = harness.orchestrator()
        harness.server.setKeyNotRegistered(true)
        guard case .verified = await orchestrator.verify(options: VerificationOptions()) else {
            Issue.record("expected verified")
            return
        }
        #expect(harness.keyStore.load() == nil)
        #expect(harness.server.requests(to: "/v1/attestations/apple").isEmpty)

        harness.server.setKeyNotRegistered(false)
        _ = await orchestrator.verify(options: VerificationOptions())
        #expect(harness.server.requests(to: "/v1/attestations/apple").count == 1)
        let newKey = harness.keyStore.load()
        #expect(newKey != nil && newKey != "registered-key-1")
        #expect(harness.server.submissions.last?.attestation.keyId == newKey)
    }

    // MARK: Local failures (no network)

    @Test("Permission denied / not determined / restricted → LOCATION_PERMISSION_DENIED, no HTTP calls", arguments: [
        LocationAuthorizationSnapshot.Status.denied, .notDetermined, .restricted,
    ])
    func permissionDenied(status: LocationAuthorizationSnapshot.Status) async {
        let harness = Harness()
        harness.location.state.withLock { $0.authorization = LocationAuthorizationSnapshot(status: status, reducedAccuracy: false) }
        let result = await harness.verify()
        #expect(result.localReason == .locationPermissionDenied)
        #expect(result.receipt == nil)
        #expect(harness.server.requests.isEmpty)
        #expect(harness.location.state.snapshot.collectCalls == 0)
    }

    @Test("Location services off → LOCATION_SERVICES_DISABLED, no HTTP calls (checked before permission)")
    func servicesDisabled() async {
        let harness = Harness()
        harness.location.state.withLock {
            $0.servicesEnabled = false
            $0.authorization = LocationAuthorizationSnapshot(status: .denied, reducedAccuracy: false)
        }
        let result = await harness.verify()
        #expect(result.localReason == .locationServicesDisabled)
        #expect(harness.server.requests.isEmpty)
        #expect(harness.location.state.snapshot.authorizationCalls == 0)
    }

    @Test("Missing bundle identifier → CONFIGURATION_INVALID, no HTTP calls")
    func missingBundleIdentifier() async {
        let harness = Harness()
        harness.device.app = nil
        #expect(await harness.verify().localReason == .configurationInvalid)
        #expect(harness.server.requests.isEmpty)
    }

    // MARK: User binding (context / subject)

    @Test("context and subject go in the verification challenge, never in the App Attest registration challenge")
    func bindingInVerificationChallengeOnly() async throws {
        let harness = Harness(storedKey: nil)
        guard case .verified = await harness.verify(context: "ctx-3f9a.b_c~d:e", subject: "subj-Hk2_x9") else {
            Issue.record("expected verified")
            return
        }
        let verification = try #require(harness.server.challengeBodies(purpose: "verification").first)
        #expect(verification["context"] as? String == "ctx-3f9a.b_c~d:e")
        #expect(verification["subject"] as? String == "subj-Hk2_x9")
        let registration = try #require(harness.server.challengeBodies(purpose: "app_attest_registration").first)
        #expect(Set(registration.keys).isDisjoint(with: ["context", "subject"]))
        #expect(harness.server.requests(to: "/v1/attestations/apple").count == 1)
    }

    @Test("A nil context or subject leaves its key out of every challenge body")
    func bindingKeysOmittedWhenNil() async throws {
        let harness = Harness(storedKey: nil)
        _ = await harness.verify()
        let bodies = try harness.server.requests(to: "/v1/challenges").map { try JSONHelpers.object($0.body ?? Data()) }
        #expect(bodies.count == 2)
        for body in bodies {
            #expect(Set(body.keys).isDisjoint(with: ["context", "subject"]), "\(body["purpose"] ?? "?")")
        }

        let contextOnly = Harness()
        _ = await contextOnly.verify(context: "ctx-1")
        let body = try #require(contextOnly.server.challengeBodies(purpose: "verification").first)
        #expect(body["context"] as? String == "ctx-1")
        #expect(!body.keys.contains("subject"))
    }

    @Test("128 characters from the whole allowed set are accepted and sent unchanged")
    func bindingBoundaryAccepted() async throws {
        let allowed = "ABCXYZabcxyz0189._~:-"
        let context = String(String(repeating: allowed, count: 7).prefix(128))
        #expect(context.utf8.count == 128)
        let harness = Harness()
        guard case .verified = await harness.verify(context: context, subject: allowed) else {
            Issue.record("expected verified")
            return
        }
        let body = try #require(harness.server.challengeBodies(purpose: "verification").first)
        #expect(body["context"] as? String == context)
        #expect(body["subject"] as? String == allowed)
    }

    @Test("Malformed context or subject → CONFIGURATION_INVALID without a receipt, no HTTP calls", arguments: [
        "has space", String(repeating: "a", count: 129), "", "ctx-é", "١٢٣", "ctx\n",
    ], ["context", "subject"])
    func malformedBinding(value: String, field: String) async {
        let harness = Harness()
        let result = await harness.verify(
            context: field == "context" ? value : nil,
            subject: field == "subject" ? value : nil
        )
        #expect(result.localReason == .configurationInvalid)
        #expect(result.receipt == nil)
        #expect(harness.server.requests.isEmpty)
        #expect(harness.location.state.snapshot.authorizationCalls == 0)
        #expect(harness.location.state.snapshot.collectCalls == 0)
    }

    @Test("The CHALLENGE_EXPIRED restart sends the same context and subject again")
    func bindingResentOnRestart() async throws {
        let harness = Harness()
        harness.server.script("verifications", [.decision("REJECTED", ["CHALLENGE_EXPIRED"])])
        guard case .verified = await harness.verify(context: "ctx-once", subject: "subj-1") else {
            Issue.record("expected verified")
            return
        }
        let bodies = try harness.server.challengeBodies(purpose: "verification")
        #expect(bodies.map { $0["context"] as? String } == ["ctx-once", "ctx-once"])
        #expect(bodies.map { $0["subject"] as? String } == ["subj-1", "subj-1"])
    }

    @Test("400 context_required from /v1/challenges → CONFIGURATION_INVALID, not retried; other 400s stay INTERNAL_ERROR")
    func contextRequired() async {
        let harness = Harness()
        harness.server.script("challenges", [
            .status(400, #"{"error":{"code":"context_required","message":"this tenant requires a context"}}"#),
        ])
        let result = await harness.verify()
        #expect(result.localReason == .configurationInvalid)
        #expect(result.receipt == nil)
        #expect(harness.server.requests.count == 1)
        #expect(harness.clock.recordedSleeps.isEmpty)
        #expect(harness.location.state.snapshot.collectCalls == 0)

        let other = Harness()
        other.server.script("challenges", [.status(400, #"{"error":{"code":"invalid_request"}}"#)])
        #expect(await other.verify().localReason == .internalError)
    }

    @Test("Registered-context errors from /v1/challenges → CONFIGURATION_INVALID, not retried")
    func registeredContextErrors() async {
        for (status, code) in [(400, "subject_mismatch"), (409, "context_already_used")] {
            let harness = Harness()
            harness.server.script("challenges", [.status(status, #"{"error":{"code":"\#(code)","message":""}}"#)])
            let result = await harness.verify()
            #expect(result.localReason == .configurationInvalid, "\(code)")
            #expect(harness.server.requests.count == 1)
        }
        let wrongStatus = Harness()
        wrongStatus.server.script("challenges", [.status(409, #"{"error":{"code":"subject_mismatch"}}"#)])
        #expect(await wrongStatus.verify().localReason == .internalError)
    }

    // MARK: Transport

    @Test("Network unavailable: 1 + 2 retries with 500 ms / 1000 ms backoff → NETWORK_UNAVAILABLE")
    func networkUnavailable() async {
        let harness = Harness()
        harness.server.script("challenges", [.connectionError, .connectionError, .connectionError])
        let result = await harness.verify()
        #expect(result.localReason == .networkUnavailable)
        #expect(harness.server.requests(to: "/v1/challenges").count == 3)
        #expect(harness.clock.recordedSleeps == [0.5, 1.0])
        #expect(harness.location.state.snapshot.collectCalls == 0)
    }

    @Test("Challenge recovers after a connection error and a timeout")
    func challengeRetrySucceeds() async {
        let harness = Harness()
        harness.server.script("challenges", [.connectionError, .timeout])
        guard case .verified = await harness.verify() else {
            Issue.record("expected verified")
            return
        }
        #expect(harness.server.requests(to: "/v1/challenges").count == 3)
        #expect(harness.clock.recordedSleeps == [0.5, 1.0])
    }

    @Test("Exhausted request timeouts → TIMEOUT")
    func requestTimeouts() async {
        let harness = Harness()
        harness.server.script("challenges", [.timeout, .timeout, .timeout])
        #expect(await harness.verify().localReason == .timeout)
    }

    @Test("5xx then success: the verification is resent with the identical body")
    func serverErrorThenSuccess() async throws {
        let harness = Harness()
        harness.server.script("verifications", [.status(503), .status(500)])
        guard case .verified = await harness.verify() else {
            Issue.record("expected verified")
            return
        }
        let submissions = harness.server.requests(to: "/v1/verifications")
        #expect(submissions.count == 3)
        let bodies = submissions.compactMap(\.body)
        #expect(bodies.count == 3)
        #expect(Set(bodies).count == 1, "retries must resend identical bytes")
        #expect(harness.server.requests(to: "/v1/challenges").count == 1, "no new challenge for a retry")
        #expect(harness.attestService.state.snapshot.assertionCalls.count == 1, "no new assertion for a retry")
        #expect(harness.clock.recordedSleeps == [0.5, 1.0])
    }

    @Test("Exhausted 5xx → SERVICE_UNAVAILABLE")
    func serviceUnavailable() async {
        let harness = Harness()
        harness.server.script("challenges", [.status(502), .status(503), .status(504)])
        #expect(await harness.verify().localReason == .serviceUnavailable)
        #expect(harness.server.requests.count == 3)
    }

    @Test("429 → RATE_LIMITED without retry")
    func rateLimited() async {
        let harness = Harness()
        harness.server.script("challenges", [.status(429, #"{"error":{"code":"rate_limited","message":"slow down"}}"#)])
        #expect(await harness.verify().localReason == .rateLimited)
        #expect(harness.server.requests.count == 1)
        #expect(harness.clock.recordedSleeps.isEmpty)
    }

    @Test("429 on submission → RATE_LIMITED without retry")
    func rateLimitedSubmission() async {
        let harness = Harness()
        harness.server.script("verifications", [.status(429)])
        #expect(await harness.verify().localReason == .rateLimited)
        #expect(harness.server.requests(to: "/v1/verifications").count == 1)
    }

    @Test("401 invalid_client_key → CONFIGURATION_INVALID")
    func invalidClientKey() async {
        let harness = Harness()
        harness.server.script("challenges", [.status(401, #"{"error":{"code":"invalid_client_key"}}"#)])
        #expect(await harness.verify().localReason == .configurationInvalid)
    }

    @Test("Undecodable challenge or decision → INTERNAL_ERROR", arguments: ["not json", #"{"challenge_id":"chl_1","nonce":"short"}"#])
    func undecodableChallenge(body: String) async {
        let harness = Harness()
        harness.server.script("challenges", [.status(201, body)])
        #expect(await harness.verify().localReason == .internalError)
    }

    @Test("Undecodable verification response → INTERNAL_ERROR without receipt")
    func undecodableVerification() async {
        let harness = Harness()
        harness.server.script("verifications", [.rawOK(#"{"decision":"VERIFIED"}"#)])
        let result = await harness.verify()
        #expect(result.localReason == .internalError)
        #expect(result.receipt == nil)
    }

    // MARK: Decisions

    @Test("REJECTED + CHALLENGE_EXPIRED restarts the whole flow exactly once")
    func challengeExpiredRestartsOnce() async {
        let harness = Harness()
        harness.server.script("verifications", [
            .decision("REJECTED", ["CHALLENGE_EXPIRED"]), .decision("REJECTED", ["CHALLENGE_EXPIRED"]),
        ])
        guard case .rejected(let rejected) = await harness.verify() else {
            Issue.record("expected rejected")
            return
        }
        #expect(rejected.reason == .challengeExpired)
        #expect(harness.server.requests(to: "/v1/challenges").count == 2)
        #expect(harness.server.requests(to: "/v1/verifications").count == 2)
        #expect(harness.location.state.snapshot.collectCalls == 2, "fresh evidence")
        let submissions = harness.server.submissions
        #expect(Set(submissions.map(\.challengeId)).count == 2, "new challenge")
    }

    @Test("CHALLENGE_EXPIRED then VERIFIED → verified")
    func challengeExpiredThenVerified() async {
        let harness = Harness()
        harness.server.script("verifications", [.decision("REJECTED", ["CHALLENGE_EXPIRED", "REPLAY_DETECTED"])])
        guard case .verified(let location) = await harness.verify() else {
            Issue.record("expected verified")
            return
        }
        #expect(location.receipt.verificationId == "ver_2")
    }

    @Test("Other rejections are not restarted")
    func otherRejectionsNotRestarted() async {
        let harness = Harness()
        harness.server.script("verifications", [.decision("REJECTED", ["REPLAY_DETECTED", "CHALLENGE_EXPIRED"])])
        guard case .rejected(let rejected) = await harness.verify() else {
            Issue.record("expected rejected")
            return
        }
        #expect(rejected.reason == .replayDetected)
        #expect(harness.server.requests(to: "/v1/challenges").count == 1)
    }

    @Test("Unknown reason codes are preserved in server order")
    func unknownReasonPreserved() async {
        let harness = Harness()
        harness.server.script("verifications", [.decision("SUSPICIOUS", ["QUANTUM_ENTANGLEMENT_MISMATCH", "ANONYMIZING_NETWORK"])])
        guard case .suspicious(let suspicious) = await harness.verify() else {
            Issue.record("expected suspicious")
            return
        }
        #expect(suspicious.reasons.map(\.code) == ["QUANTUM_ENTANGLEMENT_MISMATCH", "ANONYMIZING_NETWORK"])
        #expect(suspicious.receipt.decisionToken == "tok_1")
    }

    @Test("Server UNABLE_TO_VERIFY keeps its receipt")
    func serverUnable() async {
        let harness = Harness()
        harness.server.script("verifications", [.decision("UNABLE_TO_VERIFY", ["ATTESTATION_UNAVAILABLE"])])
        let unable = await harness.verify().unable
        #expect(unable?.reason == .attestationUnavailable)
        #expect(unable?.receipt?.verificationId == "ver_1")
    }

    // MARK: Policy

    @Test("attestation: disabled → none/disabled_by_policy and App Attest is never called")
    func attestationDisabledByPolicy() async throws {
        let harness = Harness(storedKey: nil)
        harness.server.setPolicy(#"{"attestation":"disabled"}"#)
        _ = await harness.verify()
        let submission = try #require(harness.server.submissions.first)
        #expect(submission.attestation == AttestationWire(provider: "none", keyId: nil, assertion: nil, unavailableReason: "disabled_by_policy"))
        let calls = harness.attestService.state.snapshot
        #expect(calls.generatedKeys == 0 && calls.attestCalls.isEmpty && calls.assertionCalls.isEmpty)
        #expect(harness.server.requests(to: "/v1/attestations/apple").isEmpty)
        #expect(harness.server.issued.count == 1)
    }

    @Test("Registration refused (400 attestation_invalid) → submission goes out unattested, key not kept")
    func registrationRefused() async throws {
        let harness = Harness(storedKey: nil)
        harness.server.script("attestations/apple", [.status(400, #"{"error":{"code":"attestation_invalid","message":"x"}}"#)])
        _ = await harness.verify()
        let submission = try #require(harness.server.submissions.first)
        #expect(submission.attestation.provider == "none")
        #expect(submission.attestation.unavailableReason == "key_registration_failed")
        #expect(harness.keyStore.load() == nil)
        #expect(harness.attestService.state.snapshot.assertionCalls.isEmpty)
    }

    @Test("Unsupported App Attest (Simulator, macOS) → none/unsupported")
    func attestationUnsupported() async throws {
        let harness = Harness(storedKey: nil)
        harness.attestService.state.withLock { $0.supported = false }
        _ = await harness.verify()
        let submission = try #require(harness.server.submissions.first)
        #expect(submission.attestation.unavailableReason == "unsupported")
    }

    @Test("Disabled collectors are not run and are reported not_requested")
    func collectorsDisabledByPolicy() async throws {
        let harness = Harness()
        harness.server.setPolicy(#"{"motion":{"enabled":false},"network":{"enabled":false},"integrity_checks":{"enabled":false},"device_check":{"enabled":false}}"#)
        _ = await harness.verify()
        #expect(harness.network.calls.snapshot == 0)
        #expect(harness.integrity.calls.snapshot == 0)
        #expect(harness.deviceToken.state.snapshot.calls == 0)
        let evidence = try JSONHelpers.object(try #require(harness.server.submissions.first).evidenceBytes)
        for section in ["motion", "network", "integrity", "device_check"] {
            #expect(NSDictionary(dictionary: evidence[section] as? [String: Any] ?? [:]).isEqual(to: ["status": "not_requested"]), "\(section)")
        }
    }

    @Test("No fix before the location timeout: evidence is still submitted with location unavailable/timeout")
    func noFixStillSubmitted() async throws {
        let harness = Harness()
        harness.location.state.withLock { $0.result = .unavailable(.timeout, permission: .precise) }
        harness.server.script("verifications", [.decision("UNABLE_TO_VERIFY", ["LOCATION_UNAVAILABLE"])])
        let result = await harness.verify()
        #expect(result.unable?.reason == .locationUnavailable)
        let evidence = try JSONHelpers.object(try #require(harness.server.submissions.first).evidenceBytes)
        let location = try #require(evidence["location"] as? [String: Any])
        #expect(location["status"] as? String == "unavailable")
        #expect(location["reason"] as? String == "timeout")
    }

    // MARK: Timeout and cancellation

    @Test("Whole call bounded by the timeout → TIMEOUT, collectors stopped")
    func overallTimeout() async {
        let harness = Harness()
        harness.location.state.withLock { $0.hang = true }
        harness.motion.state.withLock { $0.hang = true }
        let started = Date()
        let result = await harness.verify(timeout: 0.3)
        #expect(result.localReason == .timeout)
        #expect(Date().timeIntervalSince(started) < 5)
        #expect(harness.location.state.snapshot.stoppedAfterCancel == 1)
        #expect(harness.motion.state.snapshot.stoppedAfterCancel == 1)
        #expect(harness.server.requests(to: "/v1/verifications").isEmpty)
    }

    @Test("Zero timeout → TIMEOUT immediately, no HTTP calls")
    func zeroTimeout() async {
        let harness = Harness()
        #expect(await harness.verify(timeout: 0).localReason == .timeout)
        #expect(harness.server.requests.isEmpty)
    }

    @Test("Task cancellation → CANCELLED, collectors stopped")
    func cancellation() async {
        let harness = Harness()
        harness.location.state.withLock { $0.hang = true }
        harness.motion.state.withLock { $0.hang = true }
        let orchestrator = harness.orchestrator()
        let task = Task { await orchestrator.verify(options: VerificationOptions(timeout: 30)) }
        await waitUntil { harness.location.state.snapshot.collectCalls == 1 && harness.motion.state.snapshot.calls == 1 }
        task.cancel()
        let result = await task.value
        #expect(result.localReason == .cancelled)
        #expect(harness.location.state.snapshot.stoppedAfterCancel == 1)
        #expect(harness.motion.state.snapshot.stoppedAfterCancel == 1)
        #expect(harness.server.requests(to: "/v1/verifications").isEmpty)
    }

    @Test("Already-cancelled task → CANCELLED without any work")
    func alreadyCancelled() async {
        let harness = Harness()
        let orchestrator = harness.orchestrator()
        let task = Task {
            withUnsafeCurrentTask { $0?.cancel() }
            return await orchestrator.verify(options: VerificationOptions())
        }
        #expect(await task.value.localReason == .cancelled)
        #expect(harness.server.requests.isEmpty)
    }
}
