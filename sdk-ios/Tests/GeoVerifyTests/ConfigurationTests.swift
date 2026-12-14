import Foundation
import Testing
@testable import GeoVerify

@Suite("Configuration, policy and small utilities")
struct ConfigurationTests {
    private func resolve(_ key: String = "pk_live_abc", _ environment: GeoVerifyConfiguration.Environment = .production) -> ResolvedConfiguration? {
        ResolvedConfiguration(GeoVerifyConfiguration(clientKey: key, environment: environment))
    }

    @Test("Production and sandbox base URLs")
    func baseURLs() {
        #expect(resolve()?.baseURL.absoluteString == "https://api.geoverify.example")
        #expect(resolve("pk_test_x", .sandbox)?.baseURL.absoluteString == "https://sandbox.api.geoverify.example")
        #expect(resolve()?.endpoint("challenges").absoluteString == "https://api.geoverify.example/v1/challenges")
        let prefixed = resolve("pk_x", .custom(URL(string: "https://geo.example.com/api/")!))
        #expect(prefixed?.endpoint("attestations/apple").absoluteString == "https://geo.example.com/api/v1/attestations/apple")
        #expect(prefixed?.storageScope == "https://geo.example.com/api")
    }

    @Test("Client key validation", arguments: [
        ("pk_live_abc", true), ("  pk_live_abc\n", true), ("", false), ("   ", false),
        ("pk live", false), ("sk_live_secret", false), ("SK_LIVE_SECRET", false), ("pk_é", false),
    ])
    func clientKeys(key: String, valid: Bool) {
        #expect((resolve(key) != nil) == valid)
    }

    @Test("Custom URLs: HTTPS anywhere, HTTP only on loopback", arguments: [
        ("https://geo.example.com", true), ("http://localhost:8080", true), ("http://127.0.0.1:3000", true),
        ("http://[::1]:3000", true), ("http://LOCALHOST", true), ("http://example.com", false),
        ("http://192.168.1.10:8080", false), ("ftp://example.com", false), ("mailto:a@example.com", false), ("file:///tmp", false),
    ])
    func customURLs(url: String, valid: Bool) throws {
        let parsed = try #require(URL(string: url))
        #expect((resolve("pk_x", .custom(parsed)) != nil) == valid, "\(url)")
    }

    @Test("Policy: missing → local defaults")
    func policyDefaults() {
        let policy = VerificationPolicy(wire: nil)
        #expect(policy == .defaults)
        #expect(policy.attestation == .preferred)
        #expect(policy.location == LocationPolicy(desiredAccuracyM: 100, timeoutMs: 8000, maxFixAgeMs: 30_000, maxFixes: 3))
        #expect(policy.motion == MotionPolicy(enabled: true, windowMs: 1000, sampleRateHz: 50))
        #expect(policy.networkEnabled && policy.integrityEnabled)
        #expect(!policy.deviceCheckEnabled, "DeviceCheck tokens only when the backend asks")
        #expect(policy.radio == .disabled)
        #expect(!policy.radio.enabled, "radio evidence only when the backend asks")
    }

    private func decodePolicy(_ json: String) throws -> VerificationPolicy {
        VerificationPolicy(wire: try JSONDecoder().decode(PolicyWire.self, from: Data(json.utf8)))
    }

    @Test("Policy: remote values replace defaults; out-of-range values are clamped")
    func policyOverrides() throws {
        let policy = try decodePolicy("""
        {"attestation":"disabled","location":{"desired_accuracy_m":25,"timeout_ms":5000.0,"max_fix_age_ms":10000,"max_fixes":50},
         "motion":{"enabled":false,"window_ms":2000,"sample_rate_hz":1000},"network":{"enabled":false},
         "integrity_checks":{"enabled":false},"future":{"x":true}}
        """)
        #expect(policy.attestation == .disabled)
        #expect(policy.location == LocationPolicy(desiredAccuracyM: 25, timeoutMs: 5000, maxFixAgeMs: 10_000, maxFixes: 20))
        #expect(policy.motion == MotionPolicy(enabled: false, windowMs: 2000, sampleRateHz: 100))
        #expect(!policy.networkEnabled)
        #expect(!policy.integrityEnabled)
    }

    @Test("Policy: an unknown attestation mode never disables attestation; wrong types fall back")
    func policyLenient() throws {
        let policy = try decodePolicy("""
        {"attestation":"sometimes","location":{"timeout_ms":"soon","max_fixes":0},"motion":{"enabled":"yes"}}
        """)
        #expect(policy.attestation == .preferred)
        #expect(policy.location.timeoutMs == 8000)
        #expect(policy.location.maxFixes == 1)
        #expect(policy.motion.enabled)
    }

    @Test("Policy: device_check.enabled true turns the DeviceCheck token on, false keeps it off")
    func policyDeviceCheckEnabled() throws {
        #expect(try decodePolicy(#"{"device_check":{"enabled":true}}"#).deviceCheckEnabled)
        #expect(try !decodePolicy(#"{"device_check":{"enabled":false}}"#).deviceCheckEnabled)
        // Other sections are unaffected.
        let policy = try decodePolicy(#"{"network":{"enabled":false},"device_check":{"enabled":true,"future":1}}"#)
        #expect(policy.deviceCheckEnabled)
        #expect(!policy.networkEnabled)
        #expect(policy.integrityEnabled)
    }

    @Test("Policy: absent or malformed device_check → disabled", arguments: [
        #"{}"#,
        #"{"device_check":null}"#,
        #"{"device_check":{}}"#,
        #"{"device_check":true}"#,
        #"{"device_check":"enabled"}"#,
        #"{"device_check":[true]}"#,
        #"{"device_check":{"enabled":"yes"}}"#,
        #"{"device_check":{"enabled":null}}"#,
    ])
    func policyDeviceCheckDisabled(json: String) throws {
        let policy = try decodePolicy(json)
        #expect(!policy.deviceCheckEnabled, "\(json)")
        #expect(policy.networkEnabled && policy.integrityEnabled, "a bad device_check must not affect other sections")
    }

    @Test("A challenge carrying device_check decodes it; a malformed one does not fail the challenge")
    func deviceCheckInChallenge() throws {
        let nonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        let enabled = #"{"challenge_id":"chl_x","nonce":"\#(nonce)","policy":{"device_check":{"enabled":true}}}"#
        let body = try JSONDecoder().decode(ChallengeResponseBody.self, from: Data(enabled.utf8))
        #expect(VerificationPolicy(wire: body.policy).deviceCheckEnabled)

        let malformed = #"{"challenge_id":"chl_x","nonce":"\#(nonce)","policy":{"attestation":"required","device_check":7}}"#
        let other = try JSONDecoder().decode(ChallengeResponseBody.self, from: Data(malformed.utf8))
        #expect(!VerificationPolicy(wire: other.policy).deviceCheckEnabled)
        #expect(VerificationPolicy(wire: other.policy).attestation == .required)
    }

    // MARK: policy.radio (schema 1.2)

    @Test("Policy: radio enabled with in-range limits is taken as is")
    func policyRadioEnabled() throws {
        let policy = try decodePolicy(#"{"radio":{"enabled":true,"max_wifi":20,"max_cells":8}}"#)
        #expect(policy.radio == RadioPolicy(enabled: true, maxWifi: 20, maxCells: 8))
        #expect(policy.radio.enabled)
        #expect(policy.radio.maxWifi == 20)
        #expect(policy.radio.maxCells == 8)
        // Unknown extra keys are ignored, and radio does not affect the other sections.
        let extra = try decodePolicy(#"{"network":{"enabled":false},"radio":{"enabled":true,"max_wifi":1,"max_cells":16,"future":"x"}}"#)
        #expect(extra.radio == RadioPolicy(enabled: true, maxWifi: 1, maxCells: 16))
        #expect(!extra.networkEnabled)
        #expect(extra.integrityEnabled && !extra.deviceCheckEnabled)
    }

    @Test("Policy: radio limits are clamped to max_wifi 1–50 and max_cells 1–16", arguments: [
        (#"{"enabled":true,"max_wifi":0,"max_cells":0}"#, 1, 1),
        (#"{"enabled":true,"max_wifi":-5,"max_cells":-1}"#, 1, 1),
        (#"{"enabled":true,"max_wifi":51,"max_cells":17}"#, 50, 16),
        (#"{"enabled":true,"max_wifi":1000000000000000,"max_cells":1000000000000000}"#, 50, 16),
        (#"{"enabled":true,"max_wifi":50,"max_cells":16}"#, 50, 16),
        (#"{"enabled":true,"max_wifi":1,"max_cells":1}"#, 1, 1),
        (#"{"enabled":true,"max_wifi":20.0,"max_cells":8.0}"#, 20, 8),
    ])
    func policyRadioClamped(radio: String, maxWifi: Int, maxCells: Int) throws {
        let policy = try decodePolicy(#"{"radio":\#(radio)}"#)
        #expect(policy.radio == RadioPolicy(enabled: true, maxWifi: maxWifi, maxCells: maxCells), "\(radio)")
        #expect(policy.radio.maxWifi == maxWifi && policy.radio.maxCells == maxCells, "\(radio)")
    }

    @Test("Policy: absent, disabled or malformed radio → disabled", arguments: [
        #"{}"#,
        #"{"radio":null}"#,
        #"{"radio":{}}"#,
        #"{"radio":true}"#,
        #"{"radio":"enabled"}"#,
        #"{"radio":[true]}"#,
        #"{"radio":7}"#,
        #"{"radio":{"enabled":false,"max_wifi":20,"max_cells":8}}"#,
        #"{"radio":{"enabled":"true","max_wifi":20,"max_cells":8}}"#,
        #"{"radio":{"enabled":1,"max_wifi":20,"max_cells":8}}"#,
        #"{"radio":{"enabled":null,"max_wifi":20,"max_cells":8}}"#,
        #"{"radio":{"max_wifi":20,"max_cells":8}}"#,
        #"{"radio":{"enabled":true}}"#,
        #"{"radio":{"enabled":true,"max_wifi":20}}"#,
        #"{"radio":{"enabled":true,"max_cells":8}}"#,
        #"{"radio":{"enabled":true,"max_wifi":"20","max_cells":8}}"#,
        #"{"radio":{"enabled":true,"max_wifi":20,"max_cells":"8"}}"#,
        #"{"radio":{"enabled":true,"max_wifi":null,"max_cells":8}}"#,
        #"{"radio":{"enabled":true,"max_wifi":true,"max_cells":8}}"#,
        #"{"radio":{"enabled":true,"max_wifi":[20],"max_cells":8}}"#,
        #"{"radio":{"enabled":true,"max_wifi":20.4,"max_cells":8}}"#,
        #"{"radio":{"enabled":true,"max_wifi":20,"max_cells":7.5}}"#,
    ])
    func policyRadioDisabled(json: String) throws {
        let policy = try decodePolicy(json)
        #expect(!policy.radio.enabled, "\(json)")
        #expect(policy.radio == .disabled, "\(json)")
        #expect(policy.networkEnabled && policy.integrityEnabled, "a bad radio object must not affect other sections")
    }

    @Test("A challenge carrying radio decodes it; a malformed one does not fail the challenge")
    func radioInChallenge() throws {
        let nonce = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
        let enabled = #"{"challenge_id":"chl_x","nonce":"\#(nonce)","policy":{"radio":{"enabled":true,"max_wifi":20,"max_cells":8}}}"#
        let body = try JSONDecoder().decode(ChallengeResponseBody.self, from: Data(enabled.utf8))
        #expect(VerificationPolicy(wire: body.policy).radio == RadioPolicy(enabled: true, maxWifi: 20, maxCells: 8))

        let malformed = #"{"challenge_id":"chl_x","nonce":"\#(nonce)","policy":{"attestation":"required","radio":"on"}}"#
        let other = try JSONDecoder().decode(ChallengeResponseBody.self, from: Data(malformed.utf8))
        #expect(VerificationPolicy(wire: other.policy).radio == .disabled)
        #expect(VerificationPolicy(wire: other.policy).attestation == .required)
    }

    @Test("A challenge with a malformed policy still decodes, with defaults")
    func malformedPolicyInChallenge() throws {
        let json = #"{"challenge_id":"chl_x","nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","policy":"nonsense"}"#
        let body = try JSONDecoder().decode(ChallengeResponseBody.self, from: Data(json.utf8))
        #expect(body.policy == nil)
        #expect(VerificationPolicy(wire: body.policy) == .defaults)
    }

    @Test("Options: timeout normalisation")
    func options() {
        #expect(VerificationOptions().timeout == 15)
        #expect(VerificationOptions(timeout: .nan).effectiveTimeout == 15)
        #expect(VerificationOptions(timeout: .infinity).effectiveTimeout == 15)
        #expect(VerificationOptions(timeout: -3).effectiveTimeout == 0)
        #expect(VerificationOptions(timeout: 1e9).effectiveTimeout == 3600)
    }

    @Test("Options: context and subject default to nil")
    func optionsBindingDefaults() {
        #expect(VerificationOptions().context == nil)
        #expect(VerificationOptions().subject == nil)
        #expect(VerificationOptions(timeout: 20) == VerificationOptions(timeout: 20, context: nil, subject: nil))
        #expect(VerificationOptions().userBinding == UserBinding(context: nil, subject: nil))
    }

    @Test("base64url: unpadded output, padded or unpadded input")
    func base64url() {
        let bytes = Data([0xFB, 0xFF, 0xBF, 0x00, 0x01])
        let encoded = Base64URL.encode(bytes)
        #expect(encoded == "-_-_AAE")
        #expect(Base64URL.decode(encoded) == bytes)
        #expect(Base64URL.decode("-_-_AAE=") == bytes)
        #expect(Base64URL.decode("a") == nil)
        #expect(Base64URL.decode("") == Data())
    }

    final class MemoryInstallIdStorage: InstallIdStorage, @unchecked Sendable {
        let value: Locked<String?>
        let writes = Locked(0)
        init(_ value: String? = nil) { self.value = Locked(value) }
        func read() -> String? { value.snapshot }
        func write(_ installId: String) {
            writes.withLock { $0 += 1 }
            value.withLock { $0 = installId }
        }
    }

    @Test("Install ID: random lowercase UUID created once, then reused; garbage is replaced")
    func installId() {
        let storage = MemoryInstallIdStorage()
        let first = InstallIdentity.loadOrCreate(storage)
        #expect(UUID(uuidString: first) != nil)
        #expect(first == first.lowercased())
        #expect(InstallIdentity.loadOrCreate(storage) == first)
        #expect(storage.writes.snapshot == 1)

        let upper = MemoryInstallIdStorage("4F9C2B8E-3A51-4D0E-9A57-2F1B0C7D5E61")
        #expect(InstallIdentity.loadOrCreate(upper) == "4f9c2b8e-3a51-4d0e-9a57-2f1b0c7d5e61")

        let garbage = MemoryInstallIdStorage("not-a-uuid")
        #expect(InstallIdentity.loadOrCreate(garbage) != "not-a-uuid")
        #expect(garbage.writes.snapshot == 1)
    }

    @Test("Install ID file storage: persists across instances, and its directory is excluded from backup")
    func fileInstallIdStorage() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("geoverify-install-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }

        let first = InstallIdentity.loadOrCreate(FileInstallIdStorage(directory: directory))
        #expect(InstallIdentity.loadOrCreate(FileInstallIdStorage(directory: directory)) == first)
        let values = try directory.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(values.isExcludedFromBackup == true)
    }

    @Test("Device info: OS version format and model identifier")
    func deviceInfo() {
        let info = SystemDeviceInfoProvider().deviceInfo()
        #expect(info.osVersion.split(separator: ".").count >= 2)
        #expect(info.model?.isEmpty == false)
        #expect(abs(SystemDeviceInfoProvider().utcOffsetMinutes(at: Date()) ?? 0) <= 840)
    }
}

@Suite("Result mapping (protocol §7, §8)")
struct ResultMapperTests {
    private func response(_ decision: String, reasons: [String] = [], location: Bool = true) throws -> VerificationResponseBody {
        let locationJSON = location
            ? #"{"latitude":21.028511,"longitude":105.854165,"horizontal_accuracy_m":8.0,"timestamp_ms":1795700002100}"#
            : "null"
        let reasonsJSON = String(decoding: try JSONSerialization.data(withJSONObject: reasons), as: UTF8.self)
        let json = """
        {"verification_id":"ver_1","challenge_id":"chl_1","decision":"\(decision)","reasons":\(reasonsJSON),
         "assurance":"attested","location":\(locationJSON),"evaluated_at_ms":1,"decision_token":"tok.en.sig"}
        """
        return try JSONDecoder().decode(VerificationResponseBody.self, from: Data(json.utf8))
    }

    private let receipt = VerificationReceipt(verificationId: "ver_1", decisionToken: "tok.en.sig")

    @Test("VERIFIED → verified with location and receipt")
    func verified() throws {
        guard case .verified(let location) = ResultMapper.map(try response("VERIFIED")) else {
            Issue.record("expected verified")
            return
        }
        #expect(location.latitude == 21.028511)
        #expect(location.longitude == 105.854165)
        #expect(location.horizontalAccuracy == 8)
        #expect(location.timestamp == Date(epochMilliseconds: 1_795_700_002_100))
        #expect(location.receipt == receipt)
    }

    @Test("SUSPICIOUS keeps server order and unknown codes")
    func suspicious() throws {
        let result = ResultMapper.map(try response("SUSPICIOUS", reasons: ["NEW_CODE_2030", "ANONYMIZING_NETWORK"]))
        guard case .suspicious(let suspicious) = result else {
            Issue.record("expected suspicious")
            return
        }
        #expect(suspicious.reasons.map(\.code) == ["NEW_CODE_2030", "ANONYMIZING_NETWORK"])
        #expect(suspicious.reasons[1] == .anonymizingNetwork)
        #expect(suspicious.location?.horizontalAccuracy == 8)
        #expect(result.receipt == receipt)
    }

    @Test("REJECTED: primary reason is the first")
    func rejected() throws {
        guard case .rejected(let rejected) = ResultMapper.map(try response("REJECTED", reasons: ["LOCATION_SIMULATED", "DEVICE_INTEGRITY_COMPROMISED"])) else {
            Issue.record("expected rejected")
            return
        }
        #expect(rejected.reason == .locationSimulated)
        #expect(rejected.reasons == [.locationSimulated, .deviceIntegrityCompromised])
        #expect(rejected.receipt == receipt)
    }

    @Test("UNABLE_TO_VERIFY from the server carries a receipt")
    func unable() throws {
        let unable = try #require(ResultMapper.map(try response("UNABLE_TO_VERIFY", reasons: ["PRECISE_LOCATION_REQUIRED"], location: false)).unable)
        #expect(unable.reason == .preciseLocationRequired)
        #expect(unable.receipt == receipt)
    }

    @Test("Unknown decision → unableToVerify(INTERNAL_ERROR) with receipt")
    func unknownDecision() throws {
        let unable = try #require(ResultMapper.map(try response("PENDING_REVIEW", reasons: ["X"])).unable)
        #expect(unable.reason == .internalError)
        #expect(unable.reasons == [.internalError])
        #expect(unable.receipt == receipt)
    }

    @Test("VERIFIED without a location cannot be represented → INTERNAL_ERROR with receipt")
    func verifiedWithoutLocation() throws {
        let unable = try #require(ResultMapper.map(try response("VERIFIED", location: false)).unable)
        #expect(unable.reason == .internalError)
        #expect(unable.receipt == receipt)
    }

    @Test("REJECTED without reasons gets INTERNAL_ERROR as its primary reason")
    func rejectedWithoutReasons() throws {
        guard case .rejected(let rejected) = ResultMapper.map(try response("REJECTED")) else {
            Issue.record("expected rejected")
            return
        }
        #expect(rejected.reason == .internalError)
    }

    @Test("Reason constants cover every protocol §8 code")
    func reasonConstants() {
        let codes: [VerificationReason] = [
            .locationSimulated, .locationInconsistent, .impossibleTravel, .networkLocationMismatch, .anonymizingNetwork,
            .deviceIntegrityCompromised, .deviceReputationRisk, .appIntegrityFailed, .clockInconsistent,
            .sensorInconsistent, .challengeInvalid,
            .challengeExpired, .replayDetected, .malformedEvidence, .attestationUnavailable, .locationUnavailable,
            .locationPermissionDenied, .locationServicesDisabled, .preciseLocationRequired, .locationAccuracyInsufficient,
            .locationStale, .sdkNotInitialized, .configurationInvalid, .networkUnavailable, .timeout, .serviceUnavailable,
            .rateLimited, .cancelled, .internalError,
        ]
        #expect(Set(codes.map(\.code)).count == 29)
        #expect(codes.allSatisfy { $0.code == $0.code.uppercased() })
        #expect(VerificationReason(code: "LOCATION_STALE") == .locationStale)
        #expect(VerificationReason.timeout.description == "TIMEOUT")
    }

    @Test("DEVICE_REPUTATION_RISK round-trips through the constant and a server decision")
    func deviceReputationRisk() throws {
        #expect(VerificationReason.deviceReputationRisk.code == "DEVICE_REPUTATION_RISK")
        #expect(VerificationReason(code: "DEVICE_REPUTATION_RISK") == .deviceReputationRisk)
        #expect(VerificationReason.deviceReputationRisk.description == "DEVICE_REPUTATION_RISK")
        let result = ResultMapper.map(try response("SUSPICIOUS", reasons: ["DEVICE_REPUTATION_RISK", "ANONYMIZING_NETWORK"]))
        guard case .suspicious(let suspicious) = result else {
            Issue.record("expected suspicious, got \(result)")
            return
        }
        #expect(suspicious.reasons == [.deviceReputationRisk, .anonymizingNetwork])
        #expect(suspicious.reasons.first?.code == "DEVICE_REPUTATION_RISK")
    }
}

@Suite("Receipt redaction: the decision token never appears in descriptions, dumps or mirrors")
struct ReceiptRedactionTests {
    private static let token = "eyJhbGciOiJFZERTQSJ9.eyJqdGkiOiJ2ZXJfcmVkYWN0In0.c2lnbmF0dXJlLXNlY3JldA"
    private let receipt = VerificationReceipt(verificationId: "ver_redact1", decisionToken: Self.token)

    /// Every textual form an app, a logger or a crash reporter is likely to produce.
    private func renderings(_ value: Any) -> [String] {
        var dumped = ""
        dump(value, to: &dumped)
        return [String(describing: value), String(reflecting: value), "\(value)", dumped]
    }

    /// The mirror's children, recursively (what reflection-based tools walk).
    private func mirrorStrings(_ value: Any) -> [String] {
        Mirror(reflecting: value).children.flatMap { child -> [String] in
            [String(describing: child.value)] + mirrorStrings(child.value)
        }
    }

    private var sampleResults: [VerificationResult] {
        let date = Date(epochMilliseconds: 1_795_700_002_100)
        return [
            .verified(VerifiedLocation(latitude: 21.03, longitude: 105.85, horizontalAccuracy: 8, timestamp: date, receipt: receipt)),
            .suspicious(SuspiciousVerification(reasons: [.anonymizingNetwork], location: nil, receipt: receipt)),
            .rejected(RejectedVerification(reason: .locationSimulated, reasons: [.locationSimulated], receipt: receipt)),
            .unableToVerify(UnableToVerify(reason: .locationUnavailable, reasons: [.locationUnavailable], receipt: receipt)),
        ]
    }

    @Test("Receipt: description, debugDescription, dump and Mirror show <redacted>, not the token")
    func receiptIsRedacted() {
        for text in renderings(receipt) {
            #expect(!text.contains(Self.token), "token in: \(text)")
            #expect(text.contains("<redacted>"))
            #expect(text.contains("ver_redact1"), "the verification id stays visible")
        }
        let children = Dictionary(uniqueKeysWithValues: Mirror(reflecting: receipt).children.map { ($0.label ?? "", "\($0.value)") })
        #expect(children == ["verificationId": "ver_redact1", "decisionToken": "<redacted>"])
        #expect(!mirrorStrings(receipt).contains { $0.contains(Self.token) })
        #expect(receipt.decisionToken == Self.token, "the property itself is unchanged")
    }

    @Test("A result holding a receipt: printing, dumping and reflecting it never shows the token")
    func resultsAreRedacted() {
        for result in sampleResults {
            #expect(result.receipt?.decisionToken == Self.token)
            for text in renderings(result) {
                #expect(!text.contains(Self.token), "token in: \(text)")
                #expect(text.contains("<redacted>"))
            }
            #expect(!mirrorStrings(result).contains { $0.contains(Self.token) })
        }
    }
}
