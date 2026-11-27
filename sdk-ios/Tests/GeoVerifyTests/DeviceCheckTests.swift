import Foundation
import Testing
@testable import GeoVerify

@Suite("DeviceCheck device token (evidence schema 1.1 device_check)")
struct DeviceCheckTests {
    private static let enabledPolicy = #"{"device_check":{"enabled":true}}"#

    private func deviceCheckSection(_ harness: Harness) throws -> [String: Any] {
        let submission = try #require(harness.server.submissions.first)
        let evidence = try JSONHelpers.object(submission.evidenceBytes)
        return try #require(evidence["device_check"] as? [String: Any])
    }

    // MARK: Collector

    @Test("Policy off → not_requested without touching DeviceCheck")
    func notRequested() async {
        let provider = FakeDeviceTokenProvider()
        #expect(await DeviceCheckCollector(provider: provider).collect(enabled: false) == .notRequested)
        #expect(provider.state.snapshot.calls == 0)
    }

    @Test("Unsupported (Simulator) → unavailable/unsupported without asking for a token")
    func unsupported() async {
        let provider = FakeDeviceTokenProvider(supported: false)
        #expect(await DeviceCheckCollector(provider: provider).collect(enabled: true) == .unavailable(.unsupported))
        #expect(provider.state.snapshot.calls == 0)
    }

    @Test("A token → collected with exactly those bytes")
    func collected() async {
        let provider = FakeDeviceTokenProvider()
        #expect(await DeviceCheckCollector(provider: provider).collect(enabled: true) == .collected(FakeDeviceTokenProvider.sampleToken))
        #expect(provider.state.snapshot.calls == 1)
    }

    @Test("Any thrown error, or an empty token → unavailable/error", arguments: [
        AppAttestError.unknown, .featureUnsupported, .serverUnavailable,
    ])
    func errors(error: AppAttestError) async {
        let failing = FakeDeviceTokenProvider()
        failing.state.withLock { $0.error = error }
        #expect(await DeviceCheckCollector(provider: failing).collect(enabled: true) == .unavailable(.error))

        let empty = FakeDeviceTokenProvider()
        empty.state.withLock { $0.token = Data() }
        #expect(await DeviceCheckCollector(provider: empty).collect(enabled: true) == .unavailable(.error))
    }

    @Test("Token size: up to 12 288 bytes (16 384 base64 characters) is sent; a larger one → unavailable/error")
    func tokenSizeLimit() async throws {
        let largest = Data(repeating: 0xAB, count: DeviceCheckCollector.maxTokenBytes)
        #expect(largest.base64EncodedString().count == 16_384)
        let provider = FakeDeviceTokenProvider()
        provider.state.withLock { $0.token = largest }
        #expect(await DeviceCheckCollector(provider: provider).collect(enabled: true) == .collected(largest))

        provider.state.withLock { $0.token = Data(repeating: 0xAB, count: DeviceCheckCollector.maxTokenBytes + 1) }
        #expect(await DeviceCheckCollector(provider: provider).collect(enabled: true) == .unavailable(.error))
    }

    @Test("The production bound is 3 s")
    func defaultTimeout() {
        #expect(DeviceCheckCollector(provider: FakeDeviceTokenProvider()).timeout == 3)
    }

    @Test("No callback within the timeout → unavailable/timeout, and the pending call is abandoned")
    func timeout() async {
        let provider = FakeDeviceTokenProvider()
        provider.state.withLock { $0.hang = true }
        let started = Date()
        let evidence = await DeviceCheckCollector(provider: provider, timeout: 0.1).collect(enabled: true)
        #expect(evidence == .unavailable(.timeout))
        #expect(Date().timeIntervalSince(started) < 2)
        #expect(provider.state.snapshot.stoppedAfterCancel == 1)
    }

    @Test("Task cancellation ends a pending call at once, long before the timeout")
    func cancellation() async {
        let provider = FakeDeviceTokenProvider()
        provider.state.withLock { $0.hang = true }
        let collector = DeviceCheckCollector(provider: provider, timeout: 30)
        let started = Date()
        let task = Task { await collector.collect(enabled: true) }
        await waitUntil { provider.state.snapshot.calls == 1 }
        task.cancel()
        let evidence = await task.value
        #expect(evidence.status == .unavailable)
        #expect(Date().timeIntervalSince(started) < 5)
        #expect(provider.state.snapshot.stoppedAfterCancel == 1)
    }

    // MARK: Verification flow

    @Test("Policy enables it → one token, sent as device_check collected and covered by the request binding")
    func enabledInFlow() async throws {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicy)
        // Location collection waits until the token was asked for: the two run concurrently.
        harness.location.state.withLock { [deviceToken = harness.deviceToken] state in
            state.gate = { deviceToken.state.snapshot.calls > 0 }
        }
        guard case .verified = await harness.verify() else {
            Issue.record("expected verified")
            return
        }
        #expect(harness.deviceToken.state.snapshot.calls == 1)
        #expect(harness.location.state.snapshot.gateSatisfied == true, "token requested while location was collecting")

        let section = try deviceCheckSection(harness)
        let token = FakeDeviceTokenProvider.sampleToken.base64EncodedString()
        #expect(NSDictionary(dictionary: section).isEqual(to: ["status": "collected", "token": token]))

        // The token is part of the hashed evidence bytes, so the App Attest assertion covers it.
        let submission = try #require(harness.server.submissions.first)
        let assertion = try #require(harness.attestService.state.snapshot.assertionCalls.first)
        #expect(assertion.clientDataHash == submission.expectedRequestHash)
        let text = String(decoding: submission.evidenceBytes, as: UTF8.self)
        #expect(text.contains("\"token\":\"\(token)\""))
        let tampered = Data(text.replacingOccurrences(of: token, with: "AAAAAAA=").utf8)
        let nonce = try #require(harness.server.issued.first { $0.id == submission.challengeId }?.nonce)
        #expect(IndependentBinding.requestHash(challengeId: submission.challengeId, nonce: nonce, evidence: tampered)
            != assertion.clientDataHash)
    }

    @Test("Policy absent, disabled or malformed → DeviceCheck is never called; device_check not_requested", arguments: [
        FakeServer.defaultPolicyJSON,
        #"{"device_check":{"enabled":false}}"#,
        #"{"device_check":"yes"}"#,
        #"{"device_check":{"enabled":"true"}}"#,
    ])
    func notRequestedInFlow(policy: String) async throws {
        let harness = Harness()
        harness.server.setPolicy(policy)
        _ = await harness.verify()
        #expect(harness.deviceToken.state.snapshot.calls == 0)
        #expect(NSDictionary(dictionary: try deviceCheckSection(harness)).isEqual(to: ["status": "not_requested"]))
    }

    @Test("Unsupported device → unavailable/unsupported; the verification goes ahead")
    func unsupportedInFlow() async throws {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicy)
        harness.deviceToken.state.withLock { $0.supported = false }
        guard case .verified = await harness.verify() else {
            Issue.record("expected verified")
            return
        }
        #expect(harness.deviceToken.state.snapshot.calls == 0)
        #expect(NSDictionary(dictionary: try deviceCheckSection(harness)).isEqual(to: ["status": "unavailable", "reason": "unsupported"]))
    }

    @Test("DeviceCheck error → unavailable/error; the verification goes ahead")
    func errorInFlow() async throws {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicy)
        harness.deviceToken.state.withLock { $0.error = .unknown }
        guard case .verified = await harness.verify() else {
            Issue.record("expected verified")
            return
        }
        #expect(NSDictionary(dictionary: try deviceCheckSection(harness)).isEqual(to: ["status": "unavailable", "reason": "error"]))
    }

    @Test("Slow DeviceCheck → unavailable/timeout, and the result is not delayed beyond the location collection")
    func slowProviderInFlow() async throws {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicy)
        harness.deviceToken.state.withLock { $0.hang = true }
        harness.deviceCheckTimeout = 0.2
        let locationTime: TimeInterval = 0.6
        harness.location.state.withLock { $0.delay = locationTime }

        let started = Date()
        let result = await harness.verify(timeout: 15)
        let elapsed = Date().timeIntervalSince(started)
        guard case .verified = result else {
            Issue.record("expected verified, got \(result)")
            return
        }
        #expect(elapsed >= locationTime)
        #expect(elapsed < locationTime + 1.5, "took \(elapsed) s")
        #expect(NSDictionary(dictionary: try deviceCheckSection(harness)).isEqual(to: ["status": "unavailable", "reason": "timeout"]))
        #expect(harness.deviceToken.state.snapshot.stoppedAfterCancel == 1, "the pending call was abandoned")
    }

    @Test("A pending DeviceCheck call never extends the overall timeout")
    func overallTimeoutWithPendingToken() async {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicy)
        harness.deviceToken.state.withLock { $0.hang = true }
        harness.deviceCheckTimeout = 30
        let started = Date()
        let result = await harness.verify(timeout: 0.3)
        #expect(result.localReason == .timeout)
        #expect(Date().timeIntervalSince(started) < 5)
        #expect(harness.deviceToken.state.snapshot.stoppedAfterCancel == 1)
        #expect(harness.server.requests(to: "/v1/verifications").isEmpty)
    }

    @Test("Task cancellation stops a pending DeviceCheck call → CANCELLED")
    func cancellationInFlow() async {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicy)
        harness.deviceToken.state.withLock { $0.hang = true }
        harness.deviceCheckTimeout = 30
        let orchestrator = harness.orchestrator()
        let started = Date()
        let task = Task { await orchestrator.verify(options: VerificationOptions(timeout: 30)) }
        await waitUntil { harness.deviceToken.state.snapshot.calls == 1 }
        task.cancel()
        let result = await task.value
        #expect(result.localReason == .cancelled)
        #expect(Date().timeIntervalSince(started) < 5)
        #expect(harness.deviceToken.state.snapshot.stoppedAfterCancel == 1)
        #expect(harness.server.requests(to: "/v1/verifications").isEmpty)
    }

    @Test("The token appears only inside the evidence bytes: not in results, descriptions, headers or other requests")
    func tokenNeverLeaks() async throws {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicy)
        let result = await harness.verify()
        let raw = FakeDeviceTokenProvider.sampleToken
        let forms = [raw.base64EncodedString(), Base64URL.encode(raw), raw.hex]

        var dumped = ""
        dump(result, to: &dumped)
        for text in [String(describing: result), String(reflecting: result), dumped] {
            for form in forms {
                #expect(!text.contains(form), "token in result description: \(text)")
            }
        }

        let submission = try #require(harness.server.submissions.first)
        for request in harness.server.requests {
            let visible = request.url.absoluteString + request.headers.map { "\($0.key): \($0.value)" }.joined(separator: "\n")
            for form in forms {
                #expect(!visible.contains(form), "token in URL or headers of \(request.url.path)")
            }
            guard !request.url.path.hasSuffix("/v1/verifications") else { continue }
            let body = String(decoding: request.body ?? Data(), as: UTF8.self)
            for form in forms {
                #expect(!body.contains(form), "token in \(request.url.path)")
            }
        }
        // Inside the submission it is carried only by the evidence document, base64url-wrapped with the rest.
        let evidence = String(decoding: submission.evidenceBytes, as: UTF8.self)
        #expect(evidence.components(separatedBy: raw.base64EncodedString()).count == 2, "exactly once, in device_check")
        let outer = try JSONHelpers.object(submission.body)
        #expect(Set(outer.keys) == ["challenge_id", "evidence", "attestation"])
    }
}
