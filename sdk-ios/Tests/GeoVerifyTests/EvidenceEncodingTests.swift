import Foundation
import Testing
@testable import GeoVerify

@Suite("Evidence encoding (protocol §6)")
struct EvidenceEncodingTests {
    private static let app = AppInfo(appId: "com.example.geoapp", appVersion: "1.0 (1)")
    private static let iPhone15 = DeviceInfo(osName: "iOS", osVersion: "18.1", model: "iPhone15,2")
    private static let collectedAt = Date(epochMilliseconds: 1_795_700_002_500)

    private func encode(_ document: EvidenceDocument) throws -> [String: Any] {
        try JSONHelpers.object(EvidenceSerializer.serialize(document))
    }

    private func sample(_ name: String) throws -> [String: Any] {
        try TestVectors.object("evidence/\(name)")
    }

    private func assertEqualJSON(_ produced: [String: Any], _ expected: [String: Any], _ name: String) {
        #expect(NSDictionary(dictionary: produced).isEqual(to: expected), "\(name): \(produced) != \(expected)")
        #expect(keyPaths(produced) == keyPaths(expected), "\(name): key sets differ")
    }

    /// Compares a schema 1.1 document with a shared sample in test-vectors/evidence/, which may still be a
    /// schema 1.0 document without `device_check`. 1.1 only adds that optional section (protocol §11), so the
    /// 1.1 parts are checked here and everything else must match the sample exactly.
    private func assertMatchesSample(_ produced: [String: Any], _ name: String) throws {
        var produced = produced
        var expected = try sample(name)
        #expect(produced["schema_version"] as? String == "1.1", "\(name)")
        #expect((expected["schema_version"] as? String)?.hasPrefix("1.") == true, "\(name): sample is not schema 1.x")
        #expect(NSDictionary(dictionary: produced["device_check"] as? [String: Any] ?? [:]).isEqual(to: ["status": "not_requested"]),
                "\(name): device_check")
        for key in ["schema_version", "device_check"] {
            produced[key] = nil
            expected[key] = nil
        }
        assertEqualJSON(produced, expected, name)
    }

    /// All key paths of a JSON object, e.g. `location.fixes[].course_deg`.
    private func keyPaths(_ value: Any, prefix: String = "") -> Set<String> {
        var paths = Set<String>()
        if let object = value as? [String: Any] {
            for (key, child) in object {
                let path = prefix.isEmpty ? key : "\(prefix).\(key)"
                paths.insert(path)
                paths.formUnion(keyPaths(child, prefix: path))
            }
        } else if let array = value as? [Any] {
            for child in array { paths.formUnion(keyPaths(child, prefix: "\(prefix)[]")) }
        }
        return paths
    }

    private func document(
        challengeId: String,
        installId: String = testInstallId,
        device: DeviceInfo = iPhone15,
        durationMs: Int64,
        location: LocationCollection,
        integrity: IntegrityEvidence = .collected([]),
        network: NetworkEvidence = .collected(connectionType: .wifi, vpnActive: false, proxyConfigured: false),
        motion: MotionEvidence,
        deviceCheck: DeviceCheckEvidence = .notRequested
    ) -> EvidenceDocument {
        EvidenceAssembler.makeDocument(
            challengeId: challengeId,
            app: Self.app,
            device: device,
            installId: installId,
            utcOffsetMinutes: 420,
            startedAt: Self.collectedAt.addingTimeInterval(-Double(durationMs) / 1000),
            collectedAt: Self.collectedAt,
            location: location,
            integrity: integrity,
            network: network,
            motion: motion,
            deviceCheck: deviceCheck
        )
    }

    private static let collectedMotion = MotionEvidence(
        status: .collected, reason: nil, windowMs: 1000, sampleCount: 50,
        accelMagnitudeMean: 9.807, accelMagnitudeStddev: 0.021, gyroMagnitudeMean: 0.004, gyroMagnitudeStddev: 0.002
    )

    @Test("Reproduces test-vectors/evidence/ios-valid.json exactly (keys, nulls, values)")
    func iosValid() throws {
        let fixes = try TestVectors.fixes("evidence/ios-valid.json").map { fix -> LocationFix in
            var fix = fix
            fix.ageMs = nil // recomputed by the assembler from collected_at_ms
            return fix
        }
        let produced = try encode(document(
            challengeId: "chl_TESTVECTOR000000000001",
            durationMs: 1830,
            location: .collected(fixes, permission: .precise),
            motion: Self.collectedMotion
        ))
        try assertMatchesSample(produced, "ios-valid.json")
    }

    @Test("Reproduces ios-approximate-only.json (approximate permission, motion not_requested)")
    func iosApproximateOnly() throws {
        let fixes = try TestVectors.fixes("evidence/ios-approximate-only.json")
        let produced = try encode(document(
            challengeId: "chl_TESTVECTOR000000000007",
            durationMs: 900,
            location: .collected(fixes, permission: .approximate),
            motion: .notRequested
        ))
        try assertMatchesSample(produced, "ios-approximate-only.json")
    }

    @Test("Reproduces ios-jailbroken.json (integrity indicators)")
    func iosJailbroken() throws {
        let fixes = try TestVectors.fixes("evidence/ios-jailbroken.json")
        var motion = Self.collectedMotion
        motion.accelMagnitudeMean = 9.80
        motion.accelMagnitudeStddev = 0.03
        motion.gyroMagnitudeMean = 0.005
        let produced = try encode(document(
            challengeId: "chl_TESTVECTOR000000000004",
            installId: "c3e8a1f2-6b4d-4e9a-a7c5-1d2f3e4a5b6c",
            device: DeviceInfo(osName: "iOS", osVersion: "16.5", model: "iPhone12,1"),
            durationMs: 1500,
            location: .collected(fixes, permission: .precise),
            integrity: .collected(["jailbreak.suspicious_files", "jailbreak.injected_library"]),
            motion: motion
        ))
        try assertMatchesSample(produced, "ios-jailbroken.json")
    }

    @Test("Reproduces ios-permission-denied.json (unavailable location section)")
    func iosPermissionDenied() throws {
        let produced = try encode(document(
            challengeId: "chl_TESTVECTOR000000000005",
            durationMs: 20,
            location: .unavailable(.permissionDenied, permission: .denied),
            motion: .notRequested
        ))
        try assertMatchesSample(produced, "ios-permission-denied.json")
    }

    @Test("Unknown values are explicit nulls, never false; keys are snake_case")
    func nullsAndSnakeCase() throws {
        var fix = sampleFixes[1]
        fix.speedMps = nil
        fix.simulated = nil
        fix.fromAccessory = nil
        let doc = document(
            challengeId: "chl_TESTCHALLENGE000001",
            device: DeviceInfo(osName: "iOS", osVersion: "18.1", model: nil),
            durationMs: 10,
            location: .collected([fix], permission: .precise),
            network: .collected(connectionType: .unknown, vpnActive: nil, proxyConfigured: nil),
            motion: .unavailable(.unsupported)
        )
        let bytes = try EvidenceSerializer.serialize(doc)
        let text = String(decoding: bytes, as: UTF8.self)
        for needle in ["\"speed_mps\":null", "\"simulated\":null", "\"from_accessory\":null", "\"course_deg\":null",
                       "\"model\":null", "\"vpn_active\":null", "\"proxy_configured\":null", "\"carrier_country_iso\":null"] {
            #expect(text.contains(needle), "missing \(needle)")
        }
        let object = try JSONHelpers.object(bytes)
        let motion = try #require(object["motion"] as? [String: Any])
        #expect(NSDictionary(dictionary: motion).isEqual(to: ["status": "unavailable", "reason": "unsupported"]))
        for path in keyPaths(object) {
            let key = path.split(separator: ".").last.map(String.init) ?? path
            #expect(key.replacingOccurrences(of: "[]", with: "").allSatisfy { $0.isLowercase || $0 == "_" || $0.isNumber },
                    "not snake_case: \(path)")
        }
    }

    @Test("Section shapes: not_requested carries only status; unavailable carries status and reason")
    func sectionShapes() throws {
        let doc = document(
            challengeId: "chl_TESTCHALLENGE000001",
            durationMs: 0,
            location: .unavailable(.timeout, permission: .precise),
            integrity: .notRequested,
            network: .unavailable(.error),
            motion: .notRequested
        )
        let object = try encode(doc)
        #expect(NSDictionary(dictionary: object["integrity"] as? [String: Any] ?? [:]).isEqual(to: ["status": "not_requested"]))
        #expect(NSDictionary(dictionary: object["network"] as? [String: Any] ?? [:]).isEqual(to: ["status": "unavailable", "reason": "error"]))
        let location = try #require(object["location"] as? [String: Any])
        #expect(location["status"] as? String == "unavailable")
        #expect(location["reason"] as? String == "timeout")
        #expect(location["permission"] as? String == "precise")
        #expect((location["fixes"] as? [Any])?.isEmpty == true)
        #expect(object["schema_version"] as? String == "1.1")
        #expect(NSDictionary(dictionary: object["device_check"] as? [String: Any] ?? [:]).isEqual(to: ["status": "not_requested"]))
        #expect(object["platform"] as? String == "ios")
        let sdk = try #require(object["sdk"] as? [String: Any])
        #expect(sdk["name"] as? String == "geoverify-ios")
        #expect(sdk["version"] as? String == "0.1.0")
    }

    @Test("device_check (schema 1.1): collected carries status and a standard base64 token", arguments: [
        FakeDeviceTokenProvider.sampleToken,
        Data((0..<2048).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ 3) }),
    ])
    func deviceCheckCollected(token: Data) throws {
        let object = try encode(document(
            challengeId: "chl_TESTCHALLENGE000001",
            durationMs: 5,
            location: .collected(sampleFixes, permission: .precise),
            motion: Self.collectedMotion,
            deviceCheck: .collected(token)
        ))
        #expect(object["schema_version"] as? String == "1.1")
        let section = try #require(object["device_check"] as? [String: Any])
        #expect(Set(section.keys) == ["status", "token"])
        #expect(section["status"] as? String == "collected")
        let encoded = try #require(section["token"] as? String)
        #expect(encoded == token.base64EncodedString())
        #expect(Data(base64Encoded: encoded) == token)
        if token == FakeDeviceTokenProvider.sampleToken {
            #expect(encoded == "+//+ABA=", "standard base64 with padding, not base64url")
        }
        // The other sections are unchanged by the new one.
        #expect((object["motion"] as? [String: Any])?["status"] as? String == "collected")
        #expect((object["location"] as? [String: Any])?["status"] as? String == "collected")
    }

    @Test("device_check: unavailable carries status and reason; not_requested carries only status", arguments: [
        (DeviceCheckEvidence.unavailable(.unsupported), ["status": "unavailable", "reason": "unsupported"]),
        (DeviceCheckEvidence.unavailable(.timeout), ["status": "unavailable", "reason": "timeout"]),
        (DeviceCheckEvidence.unavailable(.error), ["status": "unavailable", "reason": "error"]),
        (DeviceCheckEvidence.notRequested, ["status": "not_requested"]),
    ])
    func deviceCheckShapes(section: DeviceCheckEvidence, expected: [String: String]) throws {
        let object = try encode(document(
            challengeId: "chl_TESTCHALLENGE000001",
            durationMs: 5,
            location: .collected(sampleFixes, permission: .precise),
            motion: .notRequested,
            deviceCheck: section
        ))
        let encoded = try #require(object["device_check"] as? [String: Any])
        #expect(NSDictionary(dictionary: encoded).isEqual(to: expected), "\(encoded)")
    }

    @Test("device_check is a top-level key next to the other sections; the token is redacted from descriptions")
    func deviceCheckPlacementAndRedaction() throws {
        let token = FakeDeviceTokenProvider.sampleToken
        let doc = document(
            challengeId: "chl_TESTCHALLENGE000001",
            durationMs: 5,
            location: .collected(sampleFixes, permission: .precise),
            motion: Self.collectedMotion,
            deviceCheck: .collected(token)
        )
        let object = try encode(doc)
        #expect(Set(object.keys).isSuperset(of: ["location", "integrity", "network", "motion", "device_check"]))

        var dumped = ""
        dump(doc, to: &dumped)
        let descriptions = [
            String(describing: doc), String(reflecting: doc), dumped,
            String(describing: doc.deviceCheck), String(reflecting: doc.deviceCheck),
            "\(doc.deviceCheck)",
        ]
        for text in descriptions {
            #expect(!text.contains(token.base64EncodedString()), "token in: \(text)")
            #expect(!text.contains(Base64URL.encode(token)), "token in: \(text)")
            #expect(!text.contains(token.hex), "token hex in: \(text)")
            // `dump` of a `Data` lists its bytes one per line ("- 251").
            #expect(!text.contains("- 251"), "token bytes in: \(text)")
        }
        #expect(String(describing: doc.deviceCheck).contains("redacted"))
        #expect(!Mirror(reflecting: doc.deviceCheck).children.contains { $0.value is Data })
    }

    @Test("A collected location with no fixes is encoded as unavailable/timeout, never as collected with []")
    func collectedWithoutFixesBecomesUnavailable() {
        let evidence = EvidenceAssembler.locationEvidence(.collected([], permission: .precise), collectedAtMs: 0)
        #expect(evidence.status == .unavailable)
        #expect(evidence.reason == .timeout)
    }

    @Test("age_ms is collected_at_ms minus the fix timestamp; local anomalies are attached")
    func agesAndAnomalies() throws {
        let teleport = try TestVectors.fixes("evidence/android-emulator-teleport.json")
        let evidence = EvidenceAssembler.locationEvidence(
            .collected(teleport, permission: .precise),
            collectedAtMs: 1_795_700_012_500
        )
        #expect(evidence.fixes.map(\.ageMs) == [10_500, 5500, 500])
        #expect(evidence.localAnomalies == ["fix_jump"])
    }

    @Test("Serialisation is deterministic")
    func deterministic() throws {
        let doc = document(
            challengeId: "chl_TESTCHALLENGE000001",
            durationMs: 5,
            location: .collected(sampleFixes, permission: .precise),
            motion: Self.collectedMotion
        )
        #expect(try EvidenceSerializer.serialize(doc) == EvidenceSerializer.serialize(doc))
    }
}
