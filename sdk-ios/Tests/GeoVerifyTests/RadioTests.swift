import Foundation
import Testing
@testable import GeoVerify

@Suite("Radio environment (evidence schema 1.2 radio)")
struct RadioTests {
    private static let enabledPolicyJSON = #"{"radio":{"enabled":true,"max_wifi":20,"max_cells":8}}"#
    private static let enabled = RadioPolicy(enabled: true, maxWifi: 20, maxCells: 8)
    private static let sampleItem = WifiAccessPoint.connected(bssid: "00:00:5e:00:53:01")

    private func collect(
        _ network: CurrentWiFiNetwork?,
        policy: RadioPolicy = RadioTests.enabled,
        permission: LocationPermission = .precise
    ) async -> RadioEvidence {
        await RadioCollector(provider: FakeWiFiNetworkProvider(network: network)).collect(policy: policy, permission: permission)
    }

    private func radioSection(_ harness: Harness) throws -> [String: Any] {
        let submission = try #require(harness.server.submissions.first)
        let evidence = try JSONHelpers.object(submission.evidenceBytes)
        return try #require(evidence["radio"] as? [String: Any])
    }

    // MARK: BSSID normalization

    @Test("BSSID: padded to two digits per octet and lowercased", arguments: [
        ("00:00:5e:00:53:01", "00:00:5e:00:53:01"),
        ("0:0:5e:0:53:1", "00:00:5e:00:53:01"),
        ("0:0:5E:0:53:1", "00:00:5e:00:53:01"),
        ("A4:2B:3C:4D:5E:6F", "a4:2b:3c:4d:5e:6f"),
        ("a:2b:c:d:e:f", "0a:2b:0c:0d:0e:0f"),
        ("0:0:0:0:0:0", "00:00:00:00:00:00"),
        ("ff:FF:fF:Ff:ff:ff", "ff:ff:ff:ff:ff:ff"),
    ])
    func normalizes(raw: String, normalized: String) {
        #expect(WiFiAccessPointFilter.normalizeBSSID(raw) == normalized, "\(raw)")
    }

    @Test("BSSID: anything but six ':'-separated octets of one or two ASCII hex digits is dropped", arguments: [
        "",
        ":::::",
        "00:00:5e:00:53",
        "00:00:5e:00:53:01:02",
        "00:00:5e:00:53:01:",
        ":00:00:5e:00:53:01",
        "00::5e:00:53:01",
        "000:00:5e:00:53:01",
        "00:00:5e:00:53:001",
        "g0:00:5e:00:53:01",
        "00:00:5e:00:53:0z",
        "00-00-5e-00-53-01",
        "00.00.5e.00.53.01",
        "00005e005301",
        " 00:00:5e:00:53:01",
        "00:00:5e:00:53:01 ",
        "00:00:5e:00: 53:01",
        "+a:00:5e:00:53:01",
        "-1:00:5e:00:53:01",
        "0x:00:5e:00:53:01",
        "\u{FF10}\u{FF10}:00:5e:00:53:01", // fullwidth digits
        "é0:00:5e:00:53:01",
    ])
    func rejectsMalformed(raw: String) async {
        #expect(WiFiAccessPointFilter.normalizeBSSID(raw) == nil, "\(raw)")
        #expect(await collect(CurrentWiFiNetwork(ssid: "Cafe", bssid: raw)) == .collected(wifi: []), "\(raw)")
    }

    // MARK: Exclusions

    @Test("SSID ending in _nomap (any case) → left out: the owner's opt-out", arguments: [
        "Cafe_nomap", "Cafe_NOMAP", "Cafe_NoMap", "_nomap", "my net_nomap",
    ])
    func nomapLeftOut(ssid: String) async {
        #expect(WiFiAccessPointFilter.isOptedOut(ssid: ssid))
        #expect(await collect(CurrentWiFiNetwork(ssid: ssid, bssid: "00:00:5e:00:53:01")) == .collected(wifi: []))
    }

    @Test("SSIDs that merely contain nomap are kept", arguments: [
        "nomap_Cafe", "Cafe_nomap2", "Cafenomap_", "Cafe-nomap-x", "Cafe_nomap.", "",
    ])
    func nomapLookalikesKept(ssid: String) async {
        #expect(!WiFiAccessPointFilter.isOptedOut(ssid: ssid))
        #expect(await collect(CurrentWiFiNetwork(ssid: ssid, bssid: "00:00:5e:00:53:01")) == .collected(wifi: [Self.sampleItem]))
    }

    @Test("Locally administered, multicast and placeholder BSSIDs → left out", arguments: [
        "02:00:00:00:00:00", // placeholder (also locally administered)
        "2:0:0:0:0:0", // the same placeholder as iOS might print it
        "00:00:00:00:00:00", // all-zero placeholder
        "0:0:0:0:0:0",
        "02:1a:2b:3c:4d:5e", // locally administered (randomized address, phone hotspot)
        "06:1a:2b:3c:4d:5e",
        "0a:1a:2b:3c:4d:5e",
        "da:a1:19:00:00:01",
        "fe:1a:2b:3c:4d:5e",
        "01:00:5e:00:00:fb", // multicast
        "03:1a:2b:3c:4d:5e", // multicast and locally administered
        "33:33:00:00:00:01",
        "ff:ff:ff:ff:ff:ff", // broadcast
    ])
    func excludedBSSIDs(raw: String) async throws {
        let normalized = try #require(WiFiAccessPointFilter.normalizeBSSID(raw))
        #expect(WiFiAccessPointFilter.isExcluded(normalizedBSSID: normalized), "\(raw)")
        #expect(await collect(CurrentWiFiNetwork(ssid: "Cafe", bssid: raw)) == .collected(wifi: []), "\(raw)")
    }

    @Test("Globally administered unicast BSSIDs are kept", arguments: [
        ("00:00:5e:00:53:01", "00:00:5e:00:53:01"),
        ("a4:2b:3c:4d:5e:6f", "a4:2b:3c:4d:5e:6f"),
        ("FC:1A:2B:3C:4D:5E", "fc:1a:2b:3c:4d:5e"),
        ("0:0:0:0:0:1", "00:00:00:00:00:01"),
        ("4:1a:2b:3c:4d:5e", "04:1a:2b:3c:4d:5e"),
    ])
    func keptBSSIDs(raw: String, normalized: String) async {
        #expect(await collect(CurrentWiFiNetwork(ssid: "Cafe", bssid: raw)) == .collected(wifi: [.connected(bssid: normalized)]))
    }

    // MARK: Collector

    @Test("A connected network → collected with one item: normalized BSSID, connected, null signal, frequency and age")
    func connectedNetwork() async {
        let provider = FakeWiFiNetworkProvider()
        let evidence = await RadioCollector(provider: provider).collect(policy: Self.enabled, permission: .precise)
        #expect(evidence == .collected(wifi: [WifiAccessPoint(
            bssid: "00:00:5e:00:53:01", rssiDbm: nil, frequencyMhz: nil, connected: true, ageMs: nil
        )]))
        #expect(provider.state.snapshot.calls == 1)
    }

    @Test("fetchCurrent returns nil (not on Wi-Fi, or no entitlement) → collected with an empty list, not a failure")
    func noNetwork() async {
        #expect(await collect(nil) == .collected(wifi: []))
    }

    @Test("Policy off → not_requested without touching NEHotspotNetwork")
    func notRequested() async {
        let provider = FakeWiFiNetworkProvider()
        for permission in [LocationPermission.precise, .approximate, .denied] {
            #expect(await RadioCollector(provider: provider).collect(policy: .disabled, permission: permission) == .notRequested)
        }
        #expect(provider.state.snapshot.calls == 0)
    }

    @Test("Location not precise → unavailable/permission_denied without asking", arguments: [
        LocationPermission.approximate, .denied, .notDetermined, .restricted, .unknown,
    ])
    func permissionDenied(permission: LocationPermission) async {
        let provider = FakeWiFiNetworkProvider()
        let evidence = await RadioCollector(provider: provider).collect(policy: Self.enabled, permission: permission)
        #expect(evidence == .unavailable(.permissionDenied))
        #expect(provider.state.snapshot.calls == 0)
    }

    @Test("No NEHotspotNetwork (macOS test host) → unavailable/unsupported without asking")
    func unsupported() async {
        let provider = FakeWiFiNetworkProvider(supported: false)
        #expect(await RadioCollector(provider: provider).collect(policy: Self.enabled, permission: .precise) == .unavailable(.unsupported))
        #expect(provider.state.snapshot.calls == 0)
    }

    @Test("The live provider is unsupported on macOS, and supported on iOS")
    func liveProviderSupport() {
        #if os(iOS)
        #expect(HotspotNetworkProvider().isSupported)
        #else
        #expect(!HotspotNetworkProvider().isSupported)
        #endif
    }

    @Test("A thrown error → unavailable/error")
    func error() async {
        let provider = FakeWiFiNetworkProvider()
        provider.state.withLock { $0.error = .unknown }
        #expect(await RadioCollector(provider: provider).collect(policy: Self.enabled, permission: .precise) == .unavailable(.error))
    }

    @Test("The production bound is 2 s")
    func defaultTimeout() {
        #expect(RadioCollector(provider: FakeWiFiNetworkProvider()).timeout == 2)
    }

    @Test("No answer within the timeout → unavailable/timeout, and the pending call is abandoned")
    func timeout() async {
        let provider = FakeWiFiNetworkProvider()
        provider.state.withLock { $0.hang = true }
        let started = Date()
        let evidence = await RadioCollector(provider: provider, timeout: 0.1).collect(policy: Self.enabled, permission: .precise)
        #expect(evidence == .unavailable(.timeout))
        #expect(Date().timeIntervalSince(started) < 2)
        #expect(provider.state.snapshot.stoppedAfterCancel == 1)
    }

    @Test("Task cancellation ends a pending call at once, long before the timeout")
    func cancellation() async {
        let provider = FakeWiFiNetworkProvider()
        provider.state.withLock { $0.hang = true }
        let collector = RadioCollector(provider: provider, timeout: 30)
        let started = Date()
        let task = Task { await collector.collect(policy: Self.enabled, permission: .precise) }
        await waitUntil { provider.state.snapshot.calls == 1 }
        task.cancel()
        let evidence = await task.value
        #expect(evidence.status == .unavailable)
        #expect(Date().timeIntervalSince(started) < 5)
        #expect(provider.state.snapshot.stoppedAfterCancel == 1)
    }

    @Test("The SSID never reaches the evidence or a description of what the collector handles")
    func ssidNeverInEvidence() async throws {
        let network = FakeWiFiNetworkProvider.sampleNetwork
        let ssid = FakeWiFiNetworkProvider.sampleSSID
        let evidence = await collect(network)
        #expect(evidence.status == .collected)
        #expect(!evidence.wifi.isEmpty)

        var dumpedNetwork = ""
        dump(network, to: &dumpedNetwork)
        var dumpedEvidence = ""
        dump(evidence, to: &dumpedEvidence)
        for text in [
            String(describing: network), String(reflecting: network), "\(network)", dumpedNetwork,
            String(describing: evidence), String(reflecting: evidence), dumpedEvidence,
        ] {
            #expect(!text.contains(ssid), "SSID in: \(text)")
        }
        #expect(!Mirror(reflecting: network).children.contains { ($0.value as? String) == ssid })

        let bytes = try EvidenceSerializer.serialize(EvidenceAssembler.makeDocument(
            challengeId: "chl_TESTCHALLENGE000001",
            app: AppInfo(appId: "com.example.geoapp", appVersion: "1.0 (1)"),
            device: DeviceInfo(osName: "iOS", osVersion: "18.1", model: "iPhone15,2"),
            installId: testInstallId,
            utcOffsetMinutes: 420,
            startedAt: Date(epochMilliseconds: TestClock.defaultNowMs - 5),
            collectedAt: Date(epochMilliseconds: TestClock.defaultNowMs),
            location: .collected(sampleFixes, permission: .precise),
            integrity: .collected([]),
            network: .collected(connectionType: .wifi, vpnActive: false, proxyConfigured: false),
            motion: .notRequested,
            deviceCheck: .notRequested,
            radio: evidence
        ))
        let text = String(decoding: bytes, as: UTF8.self)
        #expect(!text.contains(ssid))
        #expect(!text.lowercased().contains("\"ssid\""), "no SSID key either")
        #expect(text.contains("00:00:5e:00:53:01"))
    }

    // MARK: Verification flow

    @Test("Policy enables it → the connected access point is sent as radio collected, covered by the request binding")
    func enabledInFlow() async throws {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicyJSON)
        // Location collection waits until Wi-Fi was asked for: the two run concurrently.
        harness.location.state.withLock { [wifi = harness.wifi] state in
            state.gate = { wifi.state.snapshot.calls > 0 }
        }
        guard case .verified = await harness.verify() else {
            Issue.record("expected verified")
            return
        }
        #expect(harness.wifi.state.snapshot.calls == 1)
        #expect(harness.location.state.snapshot.gateSatisfied == true, "Wi-Fi requested while location was collecting")

        let section = try radioSection(harness)
        let expected: [String: Any] = [
            "status": "collected",
            "wifi": [["bssid": "00:00:5e:00:53:01", "rssi_dbm": NSNull(), "frequency_mhz": NSNull(), "connected": true, "age_ms": NSNull()]],
            "cells": [Any](),
        ]
        #expect(NSDictionary(dictionary: section).isEqual(to: expected), "\(section)")

        // The section is part of the hashed evidence bytes, so the App Attest assertion covers it.
        let submission = try #require(harness.server.submissions.first)
        let assertion = try #require(harness.attestService.state.snapshot.assertionCalls.first)
        #expect(assertion.clientDataHash == submission.expectedRequestHash)
        let text = String(decoding: submission.evidenceBytes, as: UTF8.self)
        #expect(text.contains("\"schema_version\":\"1.2\""))
        let tampered = Data(text.replacingOccurrences(of: "00:00:5e:00:53:01", with: "00:00:5e:00:53:02").utf8)
        let nonce = try #require(harness.server.issued.first { $0.id == submission.challengeId }?.nonce)
        #expect(IndependentBinding.requestHash(challengeId: submission.challengeId, nonce: nonce, evidence: tampered)
            != assertion.clientDataHash)
    }

    @Test("Policy absent, disabled or malformed → NEHotspotNetwork is never called; radio not_requested", arguments: [
        FakeServer.defaultPolicyJSON,
        #"{"radio":{"enabled":false,"max_wifi":20,"max_cells":8}}"#,
        #"{"radio":"yes"}"#,
        #"{"radio":{"enabled":"true","max_wifi":20,"max_cells":8}}"#,
        #"{"radio":{"enabled":true}}"#,
    ])
    func notRequestedInFlow(policy: String) async throws {
        let harness = Harness()
        harness.server.setPolicy(policy)
        _ = await harness.verify()
        #expect(harness.wifi.state.snapshot.calls == 0)
        #expect(NSDictionary(dictionary: try radioSection(harness)).isEqual(to: ["status": "not_requested"]))
    }

    @Test("Approximate location → radio unavailable/permission_denied; the verification goes ahead")
    func approximateInFlow() async throws {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicyJSON)
        harness.location.state.withLock { $0.authorization = .approximate }
        _ = await harness.verify()
        #expect(harness.server.submissions.count == 1)
        #expect(harness.wifi.state.snapshot.calls == 0)
        #expect(NSDictionary(dictionary: try radioSection(harness)).isEqual(to: ["status": "unavailable", "reason": "permission_denied"]))
    }

    @Test("Not on Wi-Fi or no entitlement → radio collected with empty lists; the verification goes ahead")
    func noNetworkInFlow() async throws {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicyJSON)
        harness.wifi.state.withLock { $0.network = nil }
        guard case .verified = await harness.verify() else {
            Issue.record("expected verified")
            return
        }
        let section = try radioSection(harness)
        #expect(NSDictionary(dictionary: section).isEqual(to: ["status": "collected", "wifi": [Any](), "cells": [Any]()]), "\(section)")
    }

    @Test("Slow fetchCurrent → unavailable/timeout, and the result is not delayed beyond the location collection")
    func slowProviderInFlow() async throws {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicyJSON)
        harness.wifi.state.withLock { $0.hang = true }
        harness.radioTimeout = 0.2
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
        #expect(NSDictionary(dictionary: try radioSection(harness)).isEqual(to: ["status": "unavailable", "reason": "timeout"]))
        #expect(harness.wifi.state.snapshot.stoppedAfterCancel == 1, "the pending call was abandoned")
    }

    @Test("A pending fetchCurrent never extends the overall timeout")
    func overallTimeoutWithPendingFetch() async {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicyJSON)
        harness.wifi.state.withLock { $0.hang = true }
        harness.radioTimeout = 30
        let started = Date()
        let result = await harness.verify(timeout: 0.3)
        #expect(result.localReason == .timeout)
        #expect(Date().timeIntervalSince(started) < 5)
        #expect(harness.wifi.state.snapshot.stoppedAfterCancel == 1)
        #expect(harness.server.requests(to: "/v1/verifications").isEmpty)
    }

    @Test("Task cancellation stops a pending fetchCurrent → CANCELLED")
    func cancellationInFlow() async {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicyJSON)
        harness.wifi.state.withLock { $0.hang = true }
        harness.radioTimeout = 30
        let orchestrator = harness.orchestrator()
        let started = Date()
        let task = Task { await orchestrator.verify(options: VerificationOptions(timeout: 30)) }
        await waitUntil { harness.wifi.state.snapshot.calls == 1 }
        task.cancel()
        let result = await task.value
        #expect(result.localReason == .cancelled)
        #expect(Date().timeIntervalSince(started) < 5)
        #expect(harness.wifi.state.snapshot.stoppedAfterCancel == 1)
        #expect(harness.server.requests(to: "/v1/verifications").isEmpty)
    }

    @Test("The SSID appears nowhere: not in the evidence bytes, any request, header or result description", arguments: [
        FakeWiFiNetworkProvider.sampleNetwork,
        CurrentWiFiNetwork(ssid: FakeWiFiNetworkProvider.sampleSSID + "_nomap", bssid: "00:00:5e:00:53:01"),
    ])
    func ssidNeverSent(network: CurrentWiFiNetwork) async throws {
        let harness = Harness()
        harness.server.setPolicy(Self.enabledPolicyJSON)
        harness.wifi.state.withLock { $0.network = network }
        let result = await harness.verify()
        #expect(harness.wifi.state.snapshot.calls == 1)
        let ssid = FakeWiFiNetworkProvider.sampleSSID
        let forms = [ssid, ssid.lowercased(), Data(ssid.utf8).base64EncodedString(), Base64URL.encode(Data(ssid.utf8)), Data(ssid.utf8).hex]

        let submission = try #require(harness.server.submissions.first)
        let evidence = String(decoding: submission.evidenceBytes, as: UTF8.self)
        for form in forms {
            #expect(!evidence.contains(form), "SSID in the evidence")
        }
        for request in harness.server.requests {
            let visible = request.url.absoluteString
                + request.headers.map { "\($0.key): \($0.value)" }.joined(separator: "\n")
                + String(decoding: request.body ?? Data(), as: UTF8.self)
            for form in forms {
                #expect(!visible.contains(form), "SSID in \(request.url.path)")
            }
        }
        var dumped = ""
        dump(result, to: &dumped)
        for text in [String(describing: result), String(reflecting: result), dumped] {
            #expect(!text.contains(ssid), "SSID in result description")
        }

        let section = try radioSection(harness)
        let wifi = try #require(section["wifi"] as? [[String: Any]])
        if FakeWiFiNetworkProvider.sampleNetwork == network {
            #expect(wifi.map { $0["bssid"] as? String } == ["00:00:5e:00:53:01"])
        } else {
            // An opted-out network is left out entirely: not even its BSSID is sent.
            #expect(wifi.isEmpty)
            #expect(!evidence.contains("00:00:5e:00:53:01"))
        }
    }
}
