import Foundation

/// The device facts the integrity checks need, behind a protocol so tests can fake them.
protocol IntegrityEnvironment: Sendable {
    /// Running in the iOS Simulator.
    var isSimulator: Bool { get }
    /// Whether filesystem checks are meaningful. In the Simulator the filesystem is the host Mac's
    /// (which has `/bin/bash`, `/usr/sbin/sshd`, …), so they would only produce false positives.
    var inspectsFilesystem: Bool { get }
    func fileExists(atPath path: String) -> Bool
    /// Attempts a write outside the app sandbox, removing the file if it succeeded.
    func canWriteOutsideSandbox() -> Bool
    /// Paths of the images (dylibs, frameworks) loaded in this process.
    func loadedImageNames() -> [String]
    /// `P_TRACED` is set for this process.
    func isDebuggerAttached() -> Bool
}

/// Supplementary device-integrity indicators (protocol §6.2, iOS codes).
///
/// - Important: These are heuristics. An empty list means the checks ran and found nothing, which is
///   **not** proof of integrity, and a capable attacker can hide every one of them. App Attest,
///   verified on the backend, is the primary integrity signal.
enum IntegrityChecks {
    static let suspiciousFiles = "jailbreak.suspicious_files"
    static let sandboxWritable = "jailbreak.sandbox_writable"
    static let injectedLibrary = "jailbreak.injected_library"
    static let simulator = "emulator.simulator"
    static let frida = "hooking.frida"
    static let debugger = "debugger.attached"

    /// Known jailbreak artefacts (protocol §6.2).
    static let suspiciousPaths = [
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/bin/bash",
        "/usr/sbin/sshd",
        "/etc/apt",
        "/private/var/lib/apt",
        "/var/jb",
    ]

    /// Substrings (lowercased) of loaded image paths that indicate an injection framework.
    static let injectionMarkers = ["mobilesubstrate", "libhooker", "substitute", "tweakinject", "ellekit"]

    /// Substrings (lowercased) of loaded image paths that indicate Frida (frida-agent, FridaGadget, …).
    static let fridaMarkers = ["frida"]

    /// Runs every check and returns the indicator codes found, in the fixed order of §6.2.
    static func indicators(in environment: any IntegrityEnvironment) -> [String] {
        var codes: [String] = []
        if environment.inspectsFilesystem {
            if suspiciousPaths.contains(where: { environment.fileExists(atPath: $0) }) {
                codes.append(suspiciousFiles)
            }
            if environment.canWriteOutsideSandbox() {
                codes.append(sandboxWritable)
            }
        }
        let images = environment.loadedImageNames().map { $0.lowercased() }
        if images.contains(where: { image in injectionMarkers.contains(where: image.contains) }) {
            codes.append(injectedLibrary)
        }
        if environment.isSimulator {
            codes.append(simulator)
        }
        if images.contains(where: { image in fridaMarkers.contains(where: image.contains) }) {
            codes.append(frida)
        }
        if environment.isDebuggerAttached() {
            codes.append(debugger)
        }
        return codes
    }
}

protocol IntegrityCollecting: Sendable {
    func collect() async -> IntegrityEvidence
}

struct IntegrityCollector: IntegrityCollecting {
    /// `nil` where the checks are not supported (macOS host builds).
    let environment: (any IntegrityEnvironment)?

    func collect() async -> IntegrityEvidence {
        guard let environment else { return .unavailable(.unsupported) }
        let codes = await runOffMain { IntegrityChecks.indicators(in: environment) }
        return .collected(codes)
    }

    static var live: IntegrityCollector {
        #if os(iOS)
        IntegrityCollector(environment: LiveIntegrityEnvironment())
        #else
        IntegrityCollector(environment: nil)
        #endif
    }
}
