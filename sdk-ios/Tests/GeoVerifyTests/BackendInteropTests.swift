import CryptoKit
import Foundation
import Testing
@testable import GeoVerify

/// The backend these tests talk to; set by `scripts/interop.sh` (backend started with `backend/config/dev.json`).
private let interopBackendURL: URL? = ProcessInfo.processInfo.environment["GEOVERIFY_BACKEND_URL"]
    .flatMap { $0.isEmpty ? nil : URL(string: $0) }

/// Runs the SDK's real orchestrator and `URLSessionTransport` against a running backend, so the wire contract
/// is exercised end to end: challenge parsing, policy, evidence bytes, request binding, decision mapping and the
/// signed decision token. Only the device collectors are fakes; App Attest reports `unsupported` (as on a
/// device without it), since real App Attest needs hardware and Apple's servers.
@Suite("Backend interop (opt-in: GEOVERIFY_BACKEND_URL)", .enabled(if: interopBackendURL != nil), .serialized)
struct BackendInteropTests {
    // Throwaway local-development credentials from backend/config/dev.json.
    static let clientKey = "pk_test_localdev"
    static let secretKey = "sk_test_localdev_only"
    /// The access point the device is connected to, sent as `radio.wifi[0]` (`connected: true`).
    static let interopAccessPoint = CurrentWiFiNetwork(ssid: "GeoVerify-Interop", bssid: "00:00:5e:00:53:10")

    /// Fixes taken "just now", at collection time (the backend checks freshness against its own clock).
    final class LiveLocationCollector: LocationCollecting, @unchecked Sendable {
        let accuracy: Double
        let simulated: Bool
        let authorizationSnapshot: LocationAuthorizationSnapshot

        init(accuracy: Double = 6.5, simulated: Bool = false, authorization: LocationAuthorizationSnapshot = .precise) {
            self.accuracy = accuracy
            self.simulated = simulated
            self.authorizationSnapshot = authorization
        }

        func servicesEnabled() async -> Bool { true }
        func authorization() async -> LocationAuthorizationSnapshot { authorizationSnapshot }

        func collect(policy: LocationPolicy, permission: LocationPermission) async -> LocationCollection {
            let now = Date().epochMilliseconds
            let fixes = [800, 300].map { (age: Int64) in
                LocationFix(
                    latitude: 21.028511, longitude: 105.804817, horizontalAccuracyM: accuracy,
                    altitudeM: 14.2, verticalAccuracyM: 3.0, speedMps: 0.0, speedAccuracyMps: 0.4,
                    courseDeg: nil, courseAccuracyDeg: nil, timestampMs: now - age, ageMs: nil,
                    provider: "core_location", simulated: simulated, fromAccessory: false
                )
            }
            return .collected(fixes, permission: permission)
        }
    }

    func verify(
        level: VerificationLevel = .standard,
        location: LiveLocationCollector = LiveLocationCollector(),
        indicators: [String] = [],
        options: VerificationOptions = VerificationOptions(timeout: 15)
    ) async throws -> VerificationResult {
        let backend = try #require(interopBackendURL)
        let configuration = try #require(ResolvedConfiguration(GeoVerifyConfiguration(
            clientKey: Self.clientKey, environment: .custom(backend), verificationLevel: level
        )))
        let attestService = FakeAppAttestService()
        attestService.state.withLock { $0.supported = false }
        let dependencies = VerificationDependencies(
            transport: URLSessionTransport(),
            location: location,
            integrity: FakeIntegrityCollector(indicators: indicators),
            network: FakeNetworkCollector(),
            motion: FakeMotionCollector(),
            // Like App Attest: unsupported, since a real DeviceCheck token needs hardware and Apple's servers.
            deviceCheck: DeviceCheckCollector(provider: FakeDeviceTokenProvider(supported: false)),
            // A plausible radio environment for when the dev backend sends `radio.enabled: true`: the dev radio
            // locator places this access point at the fixes above (the sample's :01 is about 5 km east).
            radio: RadioCollector(provider: FakeWiFiNetworkProvider(network: Self.interopAccessPoint)),
            attestation: AppAttestProvider(service: attestService, keyStore: InMemoryKeyStore()),
            device: FakeDeviceInfo(),
            clock: .system,
            installId: UUID().uuidString.lowercased() // fresh install per case: no cross-test history
        )
        let orchestrator = VerificationOrchestrator(
            configuration: configuration, dependencies: dependencies, submissionLock: AsyncSerialLock()
        )
        return await orchestrator.verify(options: options)
    }

    @Test("A genuine fix is verified; the decision token and the server-to-server record check out")
    func genuineFixIsVerified() async throws {
        let result = try await verify()
        guard case .verified(let location) = result else {
            Issue.record("expected verified, got \(result)")
            return
        }
        #expect(abs(location.latitude - 21.028511) < 1e-9)

        let claims = try await verifyToken(location.receipt.decisionToken)
        #expect(claims["sub"] as? String == location.receipt.verificationId)
        #expect(claims["dec"] as? String == "VERIFIED")
        #expect(claims["plt"] as? String == "ios")
        #expect(claims["app"] as? String == "com.example.geoapp")

        let record = try await getJSON("/v1/verifications/\(location.receipt.verificationId)", bearer: Self.secretKey)
        #expect(record["decision"] as? String == "VERIFIED")
    }

    @Test("context and subject are echoed in the signed decision token as ctx and subj")
    func contextAndSubjectEchoed() async throws {
        let context = "ctx-" + UUID().uuidString
        let result = try await verify(options: VerificationOptions(timeout: 15, context: context, subject: "subj-interop-1"))
        // Any server decision carries a token; the echo is what is under test, not the verdict.
        let receipt = try #require(result.receipt, "expected a server decision, got \(result)")
        let claims = try await verifyToken(receipt.decisionToken)
        #expect(claims["ctx"] as? String == context)
        #expect(claims["subj"] as? String == "subj-interop-1")
    }

    @Test("A simulated fix is rejected")
    func simulatedFixIsRejected() async throws {
        let result = try await verify(location: LiveLocationCollector(simulated: true))
        guard case .rejected(let rejected) = result else {
            Issue.record("expected rejected, got \(result)")
            return
        }
        #expect(rejected.reason == .locationSimulated)
    }

    @Test("Approximate-only location is unable to verify")
    func approximateOnly() async throws {
        let result = try await verify(location: LiveLocationCollector(accuracy: 3000, authorization: .approximate))
        guard case .unableToVerify(let unable) = result else {
            Issue.record("expected unableToVerify, got \(result)")
            return
        }
        #expect(unable.reason == .preciseLocationRequired)
        #expect(unable.receipt != nil, "decided by the server")
    }

    @Test("Jailbreak and hooking indicators are not verified")
    func integrityIndicators() async throws {
        let result = try await verify(indicators: ["jailbreak.suspicious_files", "hooking.frida"])
        switch result {
        case .suspicious(let value): #expect(value.reasons.contains(.deviceIntegrityCompromised))
        case .rejected(let value): #expect(value.reasons.contains(.deviceIntegrityCompromised))
        default: Issue.record("expected suspicious or rejected, got \(result)")
        }
    }

    @Test("High level without App Attest is unable to verify")
    func highLevelWithoutAttestation() async throws {
        let result = try await verify(level: .high)
        guard case .unableToVerify(let unable) = result else {
            Issue.record("expected unableToVerify, got \(result)")
            return
        }
        #expect(unable.reason == .attestationUnavailable)
    }

    // MARK: Helpers

    private func getJSON(_ path: String, bearer: String? = nil) async throws -> [String: Any] {
        let backend = try #require(interopBackendURL)
        var request = URLRequest(url: backend.appendingPathComponent(path))
        if let bearer { request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization") }
        // Uncached: the JWKS is cacheable for 5 min, and each dev backend run has a new ephemeral key.
        let (data, response) = try await URLSession(configuration: .ephemeral).data(for: request)
        #expect((response as? HTTPURLResponse)?.statusCode == 200, "GET \(path)")
        return try JSONHelpers.object(data)
    }

    /// Verifies a compact EdDSA JWS against `/v1/keys` and returns its claims.
    private func verifyToken(_ token: String) async throws -> [String: Any] {
        struct MalformedToken: Error { let step: String }
        let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3,
              let headerBytes = IndependentBinding.decodeBase64URL(parts[0]),
              let claimBytes = IndependentBinding.decodeBase64URL(parts[1]),
              let signature = IndependentBinding.decodeBase64URL(parts[2])
        else { throw MalformedToken(step: "decode") }
        let header = try JSONHelpers.object(headerBytes)
        #expect(header["alg"] as? String == "EdDSA")

        let keys = try await getJSON("/v1/keys")["keys"] as? [[String: Any]] ?? []
        guard let jwk = keys.first(where: { $0["kid"] as? String == header["kid"] as? String }),
              let x = jwk["x"] as? String, let raw = IndependentBinding.decodeBase64URL(x)
        else { throw MalformedToken(step: "no JWKS key for kid \(header["kid"] ?? "nil")") }
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: raw)
        #expect(publicKey.isValidSignature(signature, for: Data("\(parts[0]).\(parts[1])".utf8)), "decision token signature")
        return try JSONHelpers.object(claimBytes)
    }
}
