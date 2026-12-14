import CryptoKit
import Foundation
@testable import GeoVerify

// MARK: - Shared test vectors

enum TestVectors {
    /// `<repo>/test-vectors`, resolved from this file: `sdk-ios/Tests/GeoVerifyTests/TestSupport.swift`.
    static let root: URL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent() // GeoVerifyTests
        .deletingLastPathComponent() // Tests
        .deletingLastPathComponent() // sdk-ios
        .deletingLastPathComponent() // repository root
        .appendingPathComponent("test-vectors")

    static func data(_ relativePath: String) throws -> Data {
        try Data(contentsOf: root.appendingPathComponent(relativePath))
    }

    static func object(_ relativePath: String) throws -> [String: Any] {
        try JSONHelpers.object(data(relativePath))
    }

    /// Decodes `location.fixes` of a sample evidence document.
    static func fixes(_ relativePath: String) throws -> [LocationFix] {
        let document = try object(relativePath)
        guard let location = document["location"] as? [String: Any] else { throw JSONHelpers.NotAnObject() }
        let fixesJSON = try JSONSerialization.data(withJSONObject: location["fixes"] ?? [])
        return try JSONDecoder().decode([LocationFix].self, from: fixesJSON)
    }
}

enum JSONHelpers {
    struct NotAnObject: Error {}

    static func object(_ data: Data) throws -> [String: Any] {
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw NotAnObject() }
        return object
    }

    static func data(_ string: String) -> Data { Data(string.utf8) }
}

extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}

/// Independent implementation of protocol §3, used by the fake server (not the SDK's `RequestBinding`).
enum IndependentBinding {
    static func requestHash(challengeId: String, nonce: Data, evidence: Data) -> Data {
        var input = Data("GEOVERIFY-BIND-V1".utf8)
        input.append(0)
        input.append(Data(challengeId.utf8))
        input.append(0)
        input.append(nonce)
        input.append(Data(SHA256.hash(data: evidence)))
        return Data(SHA256.hash(data: input))
    }

    static func registrationHash(challengeId: String, nonce: Data, keyId: String) -> Data {
        var input = Data("GEOVERIFY-ATTEST-V1".utf8)
        input.append(0)
        input.append(Data(challengeId.utf8))
        input.append(0)
        input.append(nonce)
        input.append(Data(keyId.utf8))
        return Data(SHA256.hash(data: input))
    }

    /// Lenient base64url decoder for the fake server.
    static func decodeBase64URL(_ string: String) -> Data? {
        var base64 = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while base64.count % 4 != 0 { base64 += "=" }
        return Data(base64Encoded: base64)
    }
}

// MARK: - Waiting

/// Polls `condition` every 5 ms for up to `timeout` seconds.
@discardableResult
func waitUntil(timeout: TimeInterval = 3, _ condition: @Sendable () -> Bool) async -> Bool {
    let deadline = Date().addingTimeInterval(timeout)
    while Date() < deadline {
        if condition() { return true }
        try? await Task.sleep(nanoseconds: 5_000_000)
    }
    return condition()
}

/// Event log shared by fakes to check ordering.
final class EventLog: @unchecked Sendable {
    private let events = Locked<[String]>([])
    func append(_ event: String) { events.withLock { $0.append(event) } }
    var all: [String] { events.snapshot }
}

// MARK: - Clock

/// `now` is fixed; `sleep` records the requested duration and returns at once (honouring cancellation).
final class TestClock: @unchecked Sendable {
    static let defaultNowMs: Int64 = 1_795_700_002_500
    private let sleeps = Locked<[TimeInterval]>([])
    let nowMs: Int64

    init(nowMs: Int64 = TestClock.defaultNowMs) {
        self.nowMs = nowMs
    }

    var recordedSleeps: [TimeInterval] { sleeps.snapshot }

    var clock: GeoClock {
        let now = Date(epochMilliseconds: nowMs)
        return GeoClock(
            now: { now },
            sleep: { [sleeps] seconds in
                sleeps.withLock { $0.append(seconds) }
                try Task.checkCancellation()
                await Task.yield()
                try Task.checkCancellation()
            }
        )
    }

    /// Fixed `now`, real sleeping: for collectors whose timers must actually elapse.
    var realSleepClock: GeoClock {
        let now = Date(epochMilliseconds: nowMs)
        return GeoClock(now: { now }, sleep: GeoClock.system.sleep)
    }
}

// MARK: - Fake backend

/// A scripted in-memory backend implementing protocol v1 well enough to check what the SDK sends.
final class FakeServer: HTTPTransport, @unchecked Sendable {
    enum Reply: Sendable {
        case status(Int, String = "")
        case connectionError
        case timeout
        /// Verifications only: process the submission normally and answer with this decision.
        case decision(String, [String])
        /// Answer with a raw 200 body.
        case rawOK(String)
    }

    struct Submission: Sendable {
        let body: Data
        let challengeId: String
        let evidenceBytes: Data
        let attestation: AttestationWire
        /// request_hash computed by the server per §3 from the challenge it issued.
        let expectedRequestHash: Data
    }

    struct Registration: Sendable {
        let challengeId: String
        let keyId: String
        let attestationObject: Data
        let expectedRegistrationHash: Data
    }

    struct IssuedChallenge: Sendable {
        let id: String
        let nonce: Data
        let purpose: String
    }

    struct State {
        var requests: [HTTPRequest] = []
        var scripts: [String: [Reply]] = [:]
        var issued: [IssuedChallenge] = []
        var submissions: [Submission] = []
        var registrations: [Registration] = []
        var policyJSON = FakeServer.defaultPolicyJSON
        /// Answer App Attest submissions as if the key were unknown (`attestation_key_registered: false`).
        var keyNotRegistered = false
    }

    static let defaultPolicyJSON = """
    {"verification_level":"standard","attestation":"preferred",
     "location":{"desired_accuracy_m":100,"timeout_ms":8000,"max_fix_age_ms":30000,"max_fixes":3},
     "motion":{"enabled":true,"window_ms":1000,"sample_rate_hz":50},
     "network":{"enabled":true},"integrity_checks":{"enabled":true}}
    """

    private let state = Locked(State())
    /// Optional delay inside verification handling, with an event log, for the serialisation test.
    let submissionDelay: TimeInterval
    let events: EventLog?

    init(submissionDelay: TimeInterval = 0, events: EventLog? = nil) {
        self.submissionDelay = submissionDelay
        self.events = events
    }

    var requests: [HTTPRequest] { state.snapshot.requests }
    var submissions: [Submission] { state.snapshot.submissions }
    var registrations: [Registration] { state.snapshot.registrations }
    var issued: [IssuedChallenge] { state.snapshot.issued }

    func requests(to endpoint: String) -> [HTTPRequest] {
        requests.filter { $0.url.path.hasSuffix(endpoint) }
    }

    /// Decoded `POST /v1/challenges` bodies with this `purpose`, in request order.
    func challengeBodies(purpose: String) throws -> [[String: Any]] {
        try requests(to: "/v1/challenges")
            .map { try JSONHelpers.object($0.body ?? Data()) }
            .filter { $0["purpose"] as? String == purpose }
    }

    func setKeyNotRegistered(_ value: Bool) {
        state.withLock { $0.keyNotRegistered = value }
    }

    func setPolicy(_ json: String) {
        state.withLock { $0.policyJSON = json }
    }

    func script(_ endpoint: String, _ replies: [Reply]) {
        state.withLock { $0.scripts[endpoint, default: []].append(contentsOf: replies) }
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        try Task.checkCancellation()
        let endpoint: String
        if request.url.path.hasSuffix("/v1/challenges") {
            endpoint = "challenges"
        } else if request.url.path.hasSuffix("/v1/verifications") {
            endpoint = "verifications"
        } else if request.url.path.hasSuffix("/v1/attestations/apple") {
            endpoint = "attestations/apple"
        } else {
            endpoint = "unknown"
        }
        let reply: Reply? = state.withLock { state in
            state.requests.append(request)
            guard var queue = state.scripts[endpoint], !queue.isEmpty else { return nil }
            let next = queue.removeFirst()
            state.scripts[endpoint] = queue
            return next
        }
        switch reply {
        case .status(let code, let body)?:
            return HTTPResponse(statusCode: code, headers: [:], body: Data(body.utf8))
        case .connectionError?:
            throw TransportError.connectivity
        case .timeout?:
            throw TransportError.timedOut
        case .rawOK(let body)?:
            return HTTPResponse(statusCode: 200, headers: [:], body: Data(body.utf8))
        case .decision(let decision, let reasons)?:
            return try await handleVerification(request, decision: decision, reasons: reasons)
        case nil:
            switch endpoint {
            case "challenges": return try issueChallenge(request)
            case "verifications": return try await handleVerification(request, decision: "VERIFIED", reasons: [])
            case "attestations/apple": return try handleRegistration(request)
            default: return HTTPResponse(statusCode: 404, headers: [:], body: Data())
            }
        }
    }

    private func issueChallenge(_ request: HTTPRequest) throws -> HTTPResponse {
        let body = try JSONHelpers.object(request.body ?? Data())
        let purpose = body["purpose"] as? String ?? "?"
        let (challenge, policy) = state.withLock { state -> (IssuedChallenge, String) in
            let index = state.issued.count + 1
            let id = String(format: "chl_TESTCHALLENGE%06d", index)
            let nonce = Data((0..<32).map { UInt8((index * 31 + $0) & 0xFF) })
            let challenge = IssuedChallenge(id: id, nonce: nonce, purpose: purpose)
            state.issued.append(challenge)
            return (challenge, state.policyJSON)
        }
        let nonce = Base64URL.encode(challenge.nonce)
        let json = """
        {"challenge_id":"\(challenge.id)","nonce":"\(nonce)","issued_at_ms":1795700000000,
         "expires_at_ms":1795700120000,"policy":\(policy),"unknown_future_field":{"x":1}}
        """
        return HTTPResponse(statusCode: 201, headers: [:], body: Data(json.utf8))
    }

    private func handleVerification(_ request: HTTPRequest, decision: String, reasons: [String]) async throws -> HTTPResponse {
        events?.append("submit-begin")
        if submissionDelay > 0 {
            try await Task.sleep(nanoseconds: Nanoseconds.from(seconds: submissionDelay))
        }
        let bodyData = request.body ?? Data()
        let body = try JSONHelpers.object(bodyData)
        let challengeId = body["challenge_id"] as? String ?? ""
        let evidenceBytes = IndependentBinding.decodeBase64URL(body["evidence"] as? String ?? "") ?? Data()
        let attestationJSON = try JSONSerialization.data(withJSONObject: body["attestation"] ?? [:])
        let attestation = try JSONDecoder().decode(AttestationWire.self, from: attestationJSON)
        let nonce = issued.first(where: { $0.id == challengeId })?.nonce ?? Data()
        let submission = Submission(
            body: bodyData,
            challengeId: challengeId,
            evidenceBytes: evidenceBytes,
            attestation: attestation,
            expectedRequestHash: IndependentBinding.requestHash(challengeId: challengeId, nonce: nonce, evidence: evidenceBytes)
        )
        let index = state.withLock { state -> Int in
            state.submissions.append(submission)
            return state.submissions.count
        }
        let reasonsJSON = String(data: try JSONSerialization.data(withJSONObject: reasons), encoding: .utf8) ?? "[]"
        let unknownKey = state.snapshot.keyNotRegistered && attestation.provider == "apple_app_attest"
        let assuranceJSON = unknownKey ? "\"assurance\":\"unattested\",\"attestation_key_registered\":false" : "\"assurance\":\"attested\""
        let json = """
        {"verification_id":"ver_\(index)","challenge_id":"\(challengeId)","decision":"\(decision)",
         "reasons":\(reasonsJSON),\(assuranceJSON),
         "location":{"latitude":21.028511,"longitude":105.854165,"horizontal_accuracy_m":8.0,"timestamp_ms":1795700002100},
         "evaluated_at_ms":1795700003010,"decision_token":"tok_\(index)","risk_extra":"ignored"}
        """
        events?.append("submit-end")
        return HTTPResponse(statusCode: 200, headers: [:], body: Data(json.utf8))
    }

    private func handleRegistration(_ request: HTTPRequest) throws -> HTTPResponse {
        let body = try JSONHelpers.object(request.body ?? Data())
        let challengeId = body["challenge_id"] as? String ?? ""
        let keyId = body["key_id"] as? String ?? ""
        let object = IndependentBinding.decodeBase64URL(body["attestation_object"] as? String ?? "") ?? Data()
        let nonce = issued.first(where: { $0.id == challengeId })?.nonce ?? Data()
        let registration = Registration(
            challengeId: challengeId, keyId: keyId, attestationObject: object,
            expectedRegistrationHash: IndependentBinding.registrationHash(challengeId: challengeId, nonce: nonce, keyId: keyId)
        )
        state.withLock { $0.registrations.append(registration) }
        return HTTPResponse(statusCode: 201, headers: [:], body: Data("{\"key_id\":\"\(keyId)\",\"status\":\"registered\"}".utf8))
    }
}

// MARK: - Fake collectors

let sampleFixes: [LocationFix] = [
    LocationFix(
        latitude: 21.028472, longitude: 105.854121, horizontalAccuracyM: 14.0,
        altitudeM: 13.8, verticalAccuracyM: 4.0, speedMps: 0.0, speedAccuracyMps: 0.6,
        courseDeg: nil, courseAccuracyDeg: nil, timestampMs: 1_795_700_001_100, ageMs: nil,
        provider: "core_location", simulated: false, fromAccessory: false
    ),
    LocationFix(
        latitude: 21.028511, longitude: 105.854165, horizontalAccuracyM: 8.0,
        altitudeM: 14.2, verticalAccuracyM: 3.0, speedMps: 0.0, speedAccuracyMps: 0.4,
        courseDeg: nil, courseAccuracyDeg: nil, timestampMs: 1_795_700_002_100, ageMs: nil,
        provider: "core_location", simulated: false, fromAccessory: false
    ),
]

final class FakeLocationCollector: LocationCollecting, @unchecked Sendable {
    struct State {
        var servicesEnabled = true
        var authorization = LocationAuthorizationSnapshot.precise
        var result: LocationCollection?
        var hang = false
        /// Real time the collection takes before returning (0: immediately).
        var delay: TimeInterval = 0
        /// Collection waits (up to 2 s) for this condition; whether it held is recorded in `gateSatisfied`.
        var gate: (@Sendable () -> Bool)?
        var gateSatisfied: Bool?
        var rendezvous: Int?
        var collectCalls = 0
        var activeCollections = 0
        var maxConcurrentCollections = 0
        var stoppedAfterCancel = 0
        var policies: [LocationPolicy] = []
        var authorizationCalls = 0
    }

    let state = Locked(State())

    func servicesEnabled() async -> Bool { state.snapshot.servicesEnabled }

    func authorization() async -> LocationAuthorizationSnapshot {
        state.withLock { $0.authorizationCalls += 1; return $0.authorization }
    }

    func collect(policy: LocationPolicy, permission: LocationPermission) async -> LocationCollection {
        let config = state.withLock { state -> State in
            state.collectCalls += 1
            state.activeCollections += 1
            state.maxConcurrentCollections = max(state.maxConcurrentCollections, state.activeCollections)
            state.policies.append(policy)
            return state
        }
        defer { state.withLock { $0.activeCollections -= 1 } }
        if config.hang {
            try? await Task.sleep(nanoseconds: 60_000_000_000)
            state.withLock { $0.stoppedAfterCancel += 1 }
            return .unavailable(.error, permission: permission)
        }
        if let rendezvous = config.rendezvous {
            await waitUntil(timeout: 2) { [state] in state.snapshot.collectCalls >= rendezvous }
        }
        if let gate = config.gate {
            let satisfied = await waitUntil(timeout: 2, gate)
            state.withLock { $0.gateSatisfied = satisfied }
        }
        if config.delay > 0 {
            try? await Task.sleep(nanoseconds: Nanoseconds.from(seconds: config.delay))
        }
        return config.result ?? .collected(sampleFixes, permission: permission)
    }
}

final class FakeIntegrityCollector: IntegrityCollecting, @unchecked Sendable {
    let calls = Locked(0)
    let indicators: [String]

    init(indicators: [String] = []) {
        self.indicators = indicators
    }

    func collect() async -> IntegrityEvidence {
        calls.withLock { $0 += 1 }
        return .collected(indicators)
    }
}

final class FakeNetworkCollector: NetworkCollecting, @unchecked Sendable {
    let calls = Locked(0)

    func collect() async -> NetworkEvidence {
        calls.withLock { $0 += 1 }
        return .collected(connectionType: .wifi, vpnActive: false, proxyConfigured: false)
    }
}

final class FakeMotionCollector: MotionCollecting, @unchecked Sendable {
    struct State {
        var hang = false
        var calls = 0
        var stoppedAfterCancel = 0
    }

    let state = Locked(State())

    func collect(policy: MotionPolicy) async -> MotionEvidence {
        let hang = state.withLock { $0.calls += 1; return $0.hang }
        guard policy.enabled else { return .notRequested }
        if hang {
            try? await Task.sleep(nanoseconds: 60_000_000_000)
            state.withLock { $0.stoppedAfterCancel += 1 }
            return .unavailable(.error)
        }
        return MotionEvidence(
            status: .collected, reason: nil, windowMs: policy.windowMs, sampleCount: 50,
            accelMagnitudeMean: 9.807, accelMagnitudeStddev: 0.021,
            gyroMagnitudeMean: 0.004, gyroMagnitudeStddev: 0.002
        )
    }
}

struct FakeDeviceInfo: DeviceInfoProviding {
    var app: AppInfo? = AppInfo(appId: "com.example.geoapp", appVersion: "1.0 (1)")

    func appInfo() -> AppInfo? { app }
    func deviceInfo() -> DeviceInfo { DeviceInfo(osName: "iOS", osVersion: "18.1", model: "iPhone15,2") }
    func utcOffsetMinutes(at date: Date) -> Int? { 420 }
}

// MARK: - Fake App Attest

final class FakeAppAttestService: AppAttestServicing, @unchecked Sendable {
    struct State {
        var supported = true
        var generateKeyError: AppAttestError?
        var attestError: AppAttestError?
        var assertionError: AppAttestError?
        var generatedKeys = 0
        var attestCalls: [(keyId: String, clientDataHash: Data)] = []
        var assertionCalls: [(keyId: String, clientDataHash: Data)] = []
        var counter = 0
    }

    let state = Locked(State())
    let events: EventLog?

    init(events: EventLog? = nil) {
        self.events = events
    }

    var isSupported: Bool { state.snapshot.supported }

    func generateKey() async throws -> String {
        try state.withLock { state in
            if let error = state.generateKeyError { throw error }
            state.generatedKeys += 1
            // Real key ids are standard base64 (with + / =), as in binding-v1.json.
            return "pV1+8vI0dZ2Yc7c3XzT6lS0qJ9Hk/4QmNfR1bWl2Yx\(state.generatedKeys)="
        }
    }

    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        try state.withLock { state in
            state.attestCalls.append((keyId, clientDataHash))
            if let error = state.attestError { throw error }
            return Data("attestation-object:\(keyId)".utf8)
        }
    }

    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        let counter = try state.withLock { state -> Int in
            state.assertionCalls.append((keyId, clientDataHash))
            if let error = state.assertionError { throw error }
            state.counter += 1
            return state.counter
        }
        events?.append("assert-\(counter)")
        return Data("assertion-counter:\(counter)".utf8)
    }
}

// MARK: - Fake DeviceCheck device token

/// Stands in for `DCDevice.current`; tests must never reach the real one (it exists on macOS too).
final class FakeDeviceTokenProvider: DeviceTokenProviding, @unchecked Sendable {
    /// Standard base64 of these bytes is `+//+ABA=` (with `+`, `/` and padding), so base64url would differ.
    static let sampleToken = Data([0xFB, 0xFF, 0xFE, 0x00, 0x10])

    struct State {
        var supported = true
        var token = FakeDeviceTokenProvider.sampleToken
        var error: AppAttestError?
        /// Like a DeviceCheck callback that never arrives: returns only when the task is cancelled.
        var hang = false
        var calls = 0
        var stoppedAfterCancel = 0
    }

    let state = Locked(State())

    init(supported: Bool = true) {
        state.withLock { $0.supported = supported }
    }

    var isSupported: Bool { state.snapshot.supported }

    func generateToken() async throws -> Data {
        let config = state.withLock { state -> State in
            state.calls += 1
            return state
        }
        if config.hang {
            do {
                // The same bridge the live provider uses: the callback never fires, only cancellation resumes it.
                return try await withCancellableContinuation { (_: @escaping @Sendable (Result<Data, Error>) -> Void) in }
            } catch {
                state.withLock { $0.stoppedAfterCancel += 1 }
                throw error
            }
        }
        if let error = config.error { throw error }
        return config.token
    }
}

// MARK: - Fake Wi-Fi (NEHotspotNetwork)

/// Stands in for `NEHotspotNetwork.fetchCurrent`.
final class FakeWiFiNetworkProvider: CurrentWiFiNetworkProviding, @unchecked Sendable {
    /// Distinctive, so a test can prove it never appears in the evidence or anywhere else.
    static let sampleSSID = "GeoVerify-Test-SSID-7f3a9c"
    /// iOS style, without leading zeros; normalizes to the sample's `00:00:5e:00:53:01`.
    static let sampleBSSID = "0:0:5E:0:53:1"
    static let sampleNetwork = CurrentWiFiNetwork(ssid: sampleSSID, bssid: sampleBSSID)

    struct State {
        var supported = true
        /// `nil`: not on Wi-Fi, or the app lacks the entitlement.
        var network: CurrentWiFiNetwork? = FakeWiFiNetworkProvider.sampleNetwork
        var error: AppAttestError?
        /// Like a callback that never arrives: returns only when the task is cancelled.
        var hang = false
        var calls = 0
        var stoppedAfterCancel = 0
    }

    let state = Locked(State())

    init(network: CurrentWiFiNetwork? = FakeWiFiNetworkProvider.sampleNetwork, supported: Bool = true) {
        state.withLock {
            $0.network = network
            $0.supported = supported
        }
    }

    var isSupported: Bool { state.snapshot.supported }

    func fetchCurrent() async throws -> CurrentWiFiNetwork? {
        let config = state.withLock { state -> State in
            state.calls += 1
            return state
        }
        if config.hang {
            do {
                // The same bridge the live provider uses: the callback never fires, only cancellation resumes it.
                return try await withCancellableContinuation { (_: @escaping @Sendable (Result<CurrentWiFiNetwork?, Error>) -> Void) in }
            } catch {
                state.withLock { $0.stoppedAfterCancel += 1 }
                throw error
            }
        }
        if let error = config.error { throw error }
        return config.network
    }
}

final class InMemoryKeyStore: AttestationKeyStore, @unchecked Sendable {
    let stored: Locked<String?>
    let deletes = Locked(0)

    init(_ keyId: String? = nil) {
        stored = Locked(keyId)
    }

    func load() -> String? { stored.snapshot }

    @discardableResult
    func save(_ keyId: String) -> Bool {
        stored.withLock { $0 = keyId }
        return true
    }

    func delete() {
        deletes.withLock { $0 += 1 }
        stored.withLock { $0 = nil }
    }
}

// MARK: - Harness

let testInstallId = "4f9c2b8e-3a51-4d0e-9a57-2f1b0c7d5e61"

/// Wires an orchestrator to fakes.
final class Harness: @unchecked Sendable {
    let server: FakeServer
    let location = FakeLocationCollector()
    let integrity = FakeIntegrityCollector()
    let network = FakeNetworkCollector()
    let motion = FakeMotionCollector()
    let deviceToken = FakeDeviceTokenProvider()
    /// `DeviceCheckCollector.timeout`; the production 3 s by default.
    var deviceCheckTimeout: TimeInterval = 3
    let wifi = FakeWiFiNetworkProvider()
    /// `RadioCollector.timeout`; the production 2 s by default.
    var radioTimeout: TimeInterval = 2
    let attestService: FakeAppAttestService
    let keyStore: InMemoryKeyStore
    let clock = TestClock()
    var device = FakeDeviceInfo()

    init(storedKey: String? = "registered-key-1", server: FakeServer = FakeServer(), events: EventLog? = nil) {
        self.server = server
        self.attestService = FakeAppAttestService(events: events)
        self.keyStore = InMemoryKeyStore(storedKey)
    }

    static let configuration = ResolvedConfiguration(GeoVerifyConfiguration(
        clientKey: "pk_test_1234567890",
        environment: .custom(URL(string: "https://api.test.example")!),
        verificationLevel: .high
    ))!

    var dependencies: VerificationDependencies {
        VerificationDependencies(
            transport: server,
            location: location,
            integrity: integrity,
            network: network,
            motion: motion,
            deviceCheck: DeviceCheckCollector(provider: deviceToken, timeout: deviceCheckTimeout),
            radio: RadioCollector(provider: wifi, timeout: radioTimeout),
            attestation: AppAttestProvider(service: attestService, keyStore: keyStore),
            device: device,
            clock: clock.clock,
            installId: testInstallId
        )
    }

    func orchestrator(lock: AsyncSerialLock = AsyncSerialLock()) -> VerificationOrchestrator {
        VerificationOrchestrator(configuration: Self.configuration, dependencies: dependencies, submissionLock: lock)
    }

    func verify(timeout: TimeInterval = 15, context: String? = nil, subject: String? = nil) async -> VerificationResult {
        await orchestrator().verify(options: VerificationOptions(timeout: timeout, context: context, subject: subject))
    }

    func factory() -> DependencyFactory {
        let dependencies = self.dependencies
        return DependencyFactory { _ in dependencies }
    }
}

extension VerificationResult {
    var unable: UnableToVerify? {
        if case .unableToVerify(let value) = self { return value }
        return nil
    }

    var localReason: VerificationReason? {
        guard let unable, unable.receipt == nil else { return nil }
        return unable.reason
    }
}
