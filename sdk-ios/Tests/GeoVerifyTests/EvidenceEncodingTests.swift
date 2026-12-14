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

    /// Compares a schema 1.2 document with a shared sample in test-vectors/evidence/. Some samples are still
    /// schema 1.0 documents without the optional `device_check` (1.1) and `radio` (1.2) sections (protocol §11:
    /// a minor bump only adds optional fields). An optional section the sample has must match exactly; one it
    /// lacks must be `not_requested` here (an absent section means the same). Everything else must match exactly.
    private func assertMatchesSample(_ produced: [String: Any], _ name: String) throws {
        var produced = produced
        var expected = try sample(name)
        #expect(produced["schema_version"] as? String == "1.2", "\(name)")
        #expect((expected["schema_version"] as? String)?.hasPrefix("1.") == true, "\(name): sample is not schema 1.x")
        produced["schema_version"] = nil
        expected["schema_version"] = nil
        for key in ["device_check", "radio"] where expected[key] == nil {
            #expect(NSDictionary(dictionary: produced[key] as? [String: Any] ?? [:]).isEqual(to: ["status": "not_requested"]),
                    "\(name): \(key)")
            produced[key] = nil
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
        deviceCheck: DeviceCheckEvidence = .notRequested,
        radio: RadioEvidence = .notRequested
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
            deviceCheck: deviceCheck,
            radio: radio
        )
    }

    private static let collectedMotion = MotionEvidence(
        status: .collected, reason: nil, windowMs: 1000, sampleCount: 50,
        accelMagnitudeMean: 9.807, accelMagnitudeStddev: 0.021, gyroMagnitudeMean: 0.004, gyroMagnitudeStddev: 0.002
    )

    @Test("Reproduces test-vectors/evidence/ios-valid.json exactly (schema 1.2, radio included; keys, nulls, values)")
    func iosValid() async throws {
        let fixes = try TestVectors.fixes("evidence/ios-valid.json").map { fix -> LocationFix in
            var fix = fix
            fix.ageMs = nil // recomputed by the assembler from collected_at_ms
            return fix
        }
        // The radio section comes from the real collector, fed what NEHotspotNetwork reports on iOS: an SSID and
        // a BSSID without leading zeros ("0:0:5E:0:53:1").
        let radio = await RadioCollector(provider: FakeWiFiNetworkProvider())
            .collect(policy: RadioPolicy(enabled: true, maxWifi: 20, maxCells: 8), permission: .precise)
        let produced = try encode(document(
            challengeId: "chl_TESTVECTOR000000000001",
            durationMs: 1830,
            location: .collected(fixes, permission: .precise),
            motion: Self.collectedMotion,
            radio: radio
        ))
        let expected = try sample("ios-valid.json")
        #expect(expected["schema_version"] as? String == "1.2")
        #expect(expected["radio"] != nil, "the sample carries a radio section")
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
        #expect(object["schema_version"] as? String == "1.2")
        #expect(NSDictionary(dictionary: object["device_check"] as? [String: Any] ?? [:]).isEqual(to: ["status": "not_requested"]))
        #expect(NSDictionary(dictionary: object["radio"] as? [String: Any] ?? [:]).isEqual(to: ["status": "not_requested"]))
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
        #expect(object["schema_version"] as? String == "1.2")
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

    // MARK: radio (schema 1.2)

    @Test("radio collected: status, wifi, cells; every item has bssid, rssi_dbm, frequency_mhz, connected, age_ms with explicit nulls")
    func radioCollected() throws {
        let doc = document(
            challengeId: "chl_TESTCHALLENGE000001",
            durationMs: 5,
            location: .collected(sampleFixes, permission: .precise),
            motion: Self.collectedMotion,
            radio: .collected(wifi: [.connected(bssid: "00:00:5e:00:53:01")])
        )
        let bytes = try EvidenceSerializer.serialize(doc)
        let object = try JSONHelpers.object(bytes)
        #expect(object["schema_version"] as? String == "1.2")
        let section = try #require(object["radio"] as? [String: Any])
        #expect(Set(section.keys) == ["status", "wifi", "cells"])
        #expect(section["status"] as? String == "collected")
        #expect((section["cells"] as? [Any])?.isEmpty == true)
        let wifi = try #require(section["wifi"] as? [[String: Any]])
        #expect(wifi.count == 1)
        #expect(Set(wifi[0].keys) == ["bssid", "rssi_dbm", "frequency_mhz", "connected", "age_ms"])
        #expect(wifi[0]["bssid"] as? String == "00:00:5e:00:53:01")
        #expect(wifi[0]["connected"] as? Bool == true)
        let text = String(decoding: bytes, as: UTF8.self)
        for needle in ["\"rssi_dbm\":null", "\"frequency_mhz\":null", "\"age_ms\":null", "\"connected\":true", "\"cells\":[]"] {
            #expect(text.contains(needle), "missing \(needle)")
        }
        // connected is a JSON boolean, not 1.
        #expect((wifi[0]["connected"] as? NSNumber).map { CFGetTypeID($0) == CFBooleanGetTypeID() } == true)
    }

    @Test("radio collected with no access point: wifi and cells are empty lists")
    func radioCollectedEmpty() throws {
        let object = try encode(document(
            challengeId: "chl_TESTCHALLENGE000001",
            durationMs: 5,
            location: .collected(sampleFixes, permission: .precise),
            motion: .notRequested,
            radio: .collected(wifi: [])
        ))
        let section = try #require(object["radio"] as? [String: Any])
        #expect(NSDictionary(dictionary: section).isEqual(to: ["status": "collected", "wifi": [Any](), "cells": [Any]()]), "\(section)")
    }

    @Test("radio: unavailable carries status and reason; not_requested carries only status", arguments: [
        (RadioEvidence.unavailable(.permissionDenied), ["status": "unavailable", "reason": "permission_denied"]),
        (RadioEvidence.unavailable(.timeout), ["status": "unavailable", "reason": "timeout"]),
        (RadioEvidence.unavailable(.error), ["status": "unavailable", "reason": "error"]),
        (RadioEvidence.unavailable(.unsupported), ["status": "unavailable", "reason": "unsupported"]),
        (RadioEvidence.notRequested, ["status": "not_requested"]),
    ])
    func radioShapes(section: RadioEvidence, expected: [String: String]) throws {
        let object = try encode(document(
            challengeId: "chl_TESTCHALLENGE000001",
            durationMs: 5,
            location: .collected(sampleFixes, permission: .precise),
            motion: .notRequested,
            radio: section
        ))
        let encoded = try #require(object["radio"] as? [String: Any])
        #expect(NSDictionary(dictionary: encoded).isEqual(to: expected), "\(encoded)")
    }

    @Test("radio.wifi never exceeds 50 items")
    func radioWifiCap() {
        let many = (0..<60).map { WifiAccessPoint.connected(bssid: String(format: "00:00:5e:00:%02x:%02x", $0 / 256, $0 % 256)) }
        #expect(RadioEvidence.collected(wifi: many).wifi.count == 50)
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
