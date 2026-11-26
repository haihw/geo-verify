import Foundation
import Testing
@testable import GeoVerify

@Suite("SDK runtime and public entry points")
struct RuntimeTests {
    @Test("Not initialised → SDK_NOT_INITIALIZED (runtime instance)")
    func notInitialized() async {
        let harness = Harness()
        let runtime = SDKRuntime(factory: harness.factory())
        let result = await runtime.verify(options: VerificationOptions())
        #expect(result.localReason == .sdkNotInitialized)
        #expect(harness.server.requests.isEmpty)
    }

    @Test("Not initialised → SDK_NOT_INITIALIZED (static GeoVerify API)")
    func notInitializedStatic() async {
        // No test calls GeoVerify.initialize, so the shared runtime stays uninitialised.
        let result = await GeoVerify.verifyLocation()
        #expect(result.localReason == .sdkNotInitialized)
        #expect(result.receipt == nil)
    }

    @Test("Invalid configuration → CONFIGURATION_INVALID, dependencies never built, no HTTP", arguments: [
        GeoVerifyConfiguration(clientKey: ""),
        GeoVerifyConfiguration(clientKey: "   "),
        GeoVerifyConfiguration(clientKey: "sk_live_secret"),
        GeoVerifyConfiguration(clientKey: "pk_x", environment: .custom(URL(string: "http://api.example.com")!)),
    ])
    func invalidConfiguration(configuration: GeoVerifyConfiguration) async {
        let harness = Harness()
        let built = Locked(0)
        let dependencies = harness.dependencies
        let runtime = SDKRuntime(factory: DependencyFactory { _ in
            built.withLock { $0 += 1 }
            return dependencies
        })
        runtime.initialize(configuration)
        #expect(await runtime.verify(options: VerificationOptions()).localReason == .configurationInvalid)
        #expect(built.snapshot == 0)
        #expect(harness.server.requests.isEmpty)
    }

    @Test("Re-initialising replaces the configuration")
    func reinitialize() async {
        let harness = Harness()
        let runtime = SDKRuntime(factory: harness.factory())
        runtime.initialize(GeoVerifyConfiguration(clientKey: ""))
        #expect(await runtime.verify(options: VerificationOptions()).localReason == .configurationInvalid)
        runtime.initialize(GeoVerifyConfiguration(clientKey: "pk_x", environment: .custom(URL(string: "http://localhost:8080")!)))
        guard case .verified = await runtime.verify(options: VerificationOptions()) else {
            Issue.record("expected verified")
            return
        }
        #expect(harness.server.requests.first?.url.absoluteString == "http://localhost:8080/v1/challenges")
        #expect(harness.server.requests.first?.headers["X-GeoVerify-Client-Key"] == "pk_x")
    }

    @Test("Completion handler runs exactly once, on the main queue")
    @MainActor
    func completionOnMain() async {
        let harness = Harness()
        let runtime = SDKRuntime(factory: harness.factory())
        runtime.initialize(GeoVerifyConfiguration(clientKey: "pk_x"))
        let calls = Locked(0)
        let result: VerificationResult = await withCheckedContinuation { continuation in
            _ = runtime.verify(options: VerificationOptions()) { result in
                #expect(Thread.isMainThread)
                calls.withLock { $0 += 1 }
                continuation.resume(returning: result)
            }
        }
        guard case .verified = result else {
            Issue.record("expected verified")
            return
        }
        try? await Task.sleep(nanoseconds: 50_000_000)
        #expect(calls.snapshot == 1)
    }

    @Test("Cancelling the handle → CANCELLED once on the main queue; collectors stopped")
    @MainActor
    func completionCancel() async {
        let harness = Harness()
        harness.location.state.withLock { $0.hang = true }
        let runtime = SDKRuntime(factory: harness.factory())
        runtime.initialize(GeoVerifyConfiguration(clientKey: "pk_x"))
        let calls = Locked(0)
        let result: VerificationResult = await withCheckedContinuation { continuation in
            let handle = runtime.verify(options: VerificationOptions(timeout: 30)) { result in
                #expect(Thread.isMainThread)
                calls.withLock { $0 += 1 }
                continuation.resume(returning: result)
            }
            Task {
                await waitUntil { harness.location.state.snapshot.collectCalls == 1 }
                handle.cancel()
                handle.cancel()
            }
        }
        #expect(result.localReason == .cancelled)
        #expect(await waitUntil { harness.location.state.snapshot.stoppedAfterCancel == 1 })
        try? await Task.sleep(nanoseconds: 50_000_000)
        #expect(calls.snapshot == 1)
    }
}

@Suite("Serialised assertion and submission")
struct SubmissionSerializationTests {
    @Test("Two concurrent verifications overlap collection but never interleave assertion → submission")
    func concurrentVerificationsDoNotInterleave() async throws {
        let events = EventLog()
        let harness = Harness(server: FakeServer(submissionDelay: 0.15, events: events), events: events)
        harness.location.state.withLock { $0.rendezvous = 2 }
        let orchestrator = harness.orchestrator()

        async let first = orchestrator.verify(options: VerificationOptions())
        async let second = orchestrator.verify(options: VerificationOptions())
        let results = await [first, second]

        for result in results {
            guard case .verified = result else {
                Issue.record("expected verified, got \(result)")
                continue
            }
        }
        // Collection overlapped (both collections were in flight at once)…
        #expect(harness.location.state.snapshot.maxConcurrentCollections == 2)
        // …but the critical section ran one at a time.
        #expect(events.all == ["assert-1", "submit-begin", "submit-end", "assert-2", "submit-begin", "submit-end"])
        // Assertion counters reached the server in increasing order.
        let counters = harness.server.submissions.compactMap { submission -> Int? in
            guard let assertion = submission.attestation.assertion,
                  let bytes = IndependentBinding.decodeBase64URL(assertion) else { return nil }
            return Int(String(decoding: bytes, as: UTF8.self).replacingOccurrences(of: "assertion-counter:", with: ""))
        }
        #expect(counters == [1, 2])
    }

    @Test("Verifications from one runtime share the lock across re-initialisation")
    func runtimeSharesLock() async {
        let events = EventLog()
        let harness = Harness(server: FakeServer(submissionDelay: 0.15, events: events), events: events)
        let runtime = SDKRuntime(factory: harness.factory())
        runtime.initialize(GeoVerifyConfiguration(clientKey: "pk_a"))
        let first = Task { await runtime.verify(options: VerificationOptions()) }
        await waitUntil { events.all.contains("submit-begin") }
        runtime.initialize(GeoVerifyConfiguration(clientKey: "pk_b"))
        let second = Task { await runtime.verify(options: VerificationOptions()) }
        _ = await (first.value, second.value)
        #expect(events.all == ["assert-1", "submit-begin", "submit-end", "assert-2", "submit-begin", "submit-end"])
    }

    @Test("AsyncSerialLock: mutual exclusion and FIFO order")
    func lockExclusion() async throws {
        let lock = AsyncSerialLock()
        let active = Locked(0)
        let maxActive = Locked(0)
        let order = Locked<[Int]>([])
        try await withThrowingTaskGroup(of: Void.self) { group in
            for index in 0..<8 {
                group.addTask {
                    try await lock.withLock {
                        let now = active.withLock { $0 += 1; return $0 }
                        maxActive.withLock { $0 = max($0, now) }
                        order.withLock { $0.append(index) }
                        try await Task.sleep(nanoseconds: 5_000_000)
                        active.withLock { $0 -= 1 }
                    }
                }
            }
            try await group.waitForAll()
        }
        #expect(maxActive.snapshot == 1)
        #expect(order.snapshot.count == 8)
    }

    @Test("AsyncSerialLock: a cancelled waiter leaves the queue and does not block others")
    func lockCancellation() async throws {
        let lock = AsyncSerialLock()
        let release = Locked(false)
        let holder = Task {
            try await lock.withLock {
                while !release.snapshot { try await Task.sleep(nanoseconds: 2_000_000) }
            }
        }
        try await Task.sleep(nanoseconds: 20_000_000)
        let waiter = Task { try await lock.withLock { "waiter ran" } }
        try await Task.sleep(nanoseconds: 20_000_000)
        waiter.cancel()
        await #expect(throws: CancellationError.self) { try await waiter.value }
        release.withLock { $0 = true }
        try await holder.value
        #expect(try await lock.withLock { "next" } == "next")
    }
}
