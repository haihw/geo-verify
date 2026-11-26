import Foundation
import Testing
@testable import GeoVerify

@Suite("Integrity indicators (supplementary, protocol §6.2)")
struct IntegrityTests {
    struct FakeEnvironment: IntegrityEnvironment {
        var isSimulator = false
        var inspectsFilesystem = true
        var existingPaths: Set<String> = []
        var sandboxWritable = false
        var images: [String] = ["/usr/lib/libSystem.B.dylib", "/System/Library/Frameworks/UIKit.framework/UIKit"]
        var debugger = false

        func fileExists(atPath path: String) -> Bool { existingPaths.contains(path) }
        func canWriteOutsideSandbox() -> Bool { sandboxWritable }
        func loadedImageNames() -> [String] { images }
        func isDebuggerAttached() -> Bool { debugger }
    }

    @Test("A clean device yields no indicators (which is not proof of integrity)")
    func clean() {
        #expect(IntegrityChecks.indicators(in: FakeEnvironment()).isEmpty)
    }

    @Test("Every iOS code, in §6.2 order")
    func everything() {
        var environment = FakeEnvironment()
        environment.existingPaths = ["/var/jb"]
        environment.sandboxWritable = true
        environment.images.append("/Library/MobileSubstrate/DynamicLibraries/Tweak.dylib")
        environment.images.append("/usr/lib/frida/frida-agent.dylib")
        environment.isSimulator = true
        environment.debugger = true
        #expect(IntegrityChecks.indicators(in: environment) == [
            "jailbreak.suspicious_files", "jailbreak.sandbox_writable", "jailbreak.injected_library",
            "emulator.simulator", "hooking.frida", "debugger.attached",
        ])
    }

    @Test("Each listed jailbreak path triggers suspicious_files", arguments: IntegrityChecks.suspiciousPaths)
    func suspiciousPath(path: String) {
        var environment = FakeEnvironment()
        environment.existingPaths = [path]
        #expect(IntegrityChecks.indicators(in: environment) == ["jailbreak.suspicious_files"])
    }

    @Test("Injection frameworks are matched case-insensitively", arguments: [
        "/usr/lib/TweakInject/x.dylib", "/usr/lib/libhooker.dylib", "/usr/lib/libsubstitute.dylib",
        "/var/jb/usr/lib/ElleKit.dylib", "/Library/Frameworks/CydiaSubstrate.framework/../MobileSubstrate.dylib",
    ])
    func injection(image: String) {
        var environment = FakeEnvironment()
        environment.images.append(image)
        #expect(IntegrityChecks.indicators(in: environment) == ["jailbreak.injected_library"])
    }

    @Test("Frida gadget is detected")
    func frida() {
        var environment = FakeEnvironment()
        environment.images.append("/private/var/containers/Bundle/Application/X/App.app/Frameworks/FridaGadget.dylib")
        #expect(IntegrityChecks.indicators(in: environment) == ["hooking.frida"])
    }

    @Test("In the Simulator filesystem checks are skipped (the host Mac has /bin/bash)")
    func simulatorSkipsFilesystem() {
        var environment = FakeEnvironment()
        environment.isSimulator = true
        environment.inspectsFilesystem = false
        environment.existingPaths = Set(IntegrityChecks.suspiciousPaths)
        environment.sandboxWritable = true
        #expect(IntegrityChecks.indicators(in: environment) == ["emulator.simulator"])
    }

    @Test("Collector: unsupported platform → unavailable/unsupported; otherwise collected")
    func collector() async {
        #expect(await IntegrityCollector(environment: nil).collect() == .unavailable(.unsupported))
        var environment = FakeEnvironment()
        environment.debugger = true
        #expect(await IntegrityCollector(environment: environment).collect() == .collected(["debugger.attached"]))
        #if os(macOS)
        #expect(await IntegrityCollector.live.collect() == .unavailable(.unsupported))
        #endif
    }

    @Test("Live environment probes run without crashing on the host")
    func liveSmoke() {
        let live = LiveIntegrityEnvironment()
        #expect(!live.loadedImageNames().isEmpty)
        _ = live.isDebuggerAttached()
        #expect(!live.fileExists(atPath: "/definitely/not/here-\(UUID().uuidString)"))
    }
}

@Suite("Network evidence (protocol §6)")
struct NetworkTests {
    @Test("Unreadable settings → unknown (null), not negative")
    func unreadable() {
        #expect(ProxySettingsInterpreter.interpret(nil) == ProxyFindings(vpnActive: nil, proxyConfigured: nil))
    }

    @Test("No proxy, no tunnel → false/false")
    func clean() {
        let settings: [String: Any] = ["__SCOPED__": ["en0": "scoped", "pdp_ip0": "scoped"], "HTTPEnable": NSNumber(value: 0)]
        #expect(ProxySettingsInterpreter.interpret(settings) == ProxyFindings(vpnActive: false, proxyConfigured: false))
    }

    @Test("Tunnel interfaces under __SCOPED__ indicate a VPN", arguments: ["utun3", "tun0", "tap1", "ppp0", "ipsec0", "UTUN0"])
    func vpn(interface: String) {
        let settings: [String: Any] = ["__SCOPED__": ["en0": "scoped", interface: "scoped"]]
        #expect(ProxySettingsInterpreter.interpret(settings).vpnActive == true)
    }

    @Test("HTTP/HTTPS proxy enable keys or a PAC URL indicate a proxy")
    func proxy() {
        #expect(ProxySettingsInterpreter.interpret(["HTTPEnable": NSNumber(value: 1)]).proxyConfigured == true)
        #expect(ProxySettingsInterpreter.interpret(["HTTPSEnable": NSNumber(value: 1)]).proxyConfigured == true)
        #expect(ProxySettingsInterpreter.interpret(["ProxyAutoConfigEnable": NSNumber(value: 1)]).proxyConfigured == true)
        #expect(ProxySettingsInterpreter.interpret(["ProxyAutoConfigURLString": "http://wpad/proxy.pac"]).proxyConfigured == true)
        #expect(ProxySettingsInterpreter.interpret(["ProxyAutoConfigURLString": "  "]).proxyConfigured == false)
    }

    @Test("Connection type classification")
    func classification() {
        typealias Facts = ConnectionClassifier.PathFacts
        #expect(ConnectionClassifier.classify(Facts(satisfied: false, wifi: true)) == ConnectionType.none)
        #expect(ConnectionClassifier.classify(Facts(satisfied: true, wifi: true, other: true)) == .wifi)
        #expect(ConnectionClassifier.classify(Facts(satisfied: true, cellular: true)) == .cellular)
        #expect(ConnectionClassifier.classify(Facts(satisfied: true, wiredEthernet: true)) == .ethernet)
        #expect(ConnectionClassifier.classify(Facts(satisfied: true, other: true)) == .other)
        #expect(ConnectionClassifier.classify(Facts(satisfied: true)) == .unknown)
    }

    @Test("Collector combines the probes; carrier country is always null; no IP or SSID fields")
    func collector() async throws {
        let collector = LiveNetworkCollector(
            connectionType: { .cellular },
            proxyFindings: { ProxyFindings(vpnActive: true, proxyConfigured: false) }
        )
        let evidence = await collector.collect()
        #expect(evidence == .collected(connectionType: .cellular, vpnActive: true, proxyConfigured: false))
        let json = try JSONHelpers.object(WireJSON.encoder().encode(evidence))
        #expect(Set(json.keys) == ["status", "connection_type", "vpn_active", "proxy_configured", "carrier_country_iso"])
        #expect(json["carrier_country_iso"] is NSNull)
    }

    @Test("Live probes return on the host")
    func liveSmoke() async {
        let evidence = await LiveNetworkCollector(connectionType: { await PathMonitorProbe.currentConnectionType(timeout: 1) }).collect()
        #expect(evidence.status == .collected)
        #expect(evidence.carrierCountryISO == nil)
    }
}
