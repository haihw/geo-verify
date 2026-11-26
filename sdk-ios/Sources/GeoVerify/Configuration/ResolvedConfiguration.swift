import Foundation

/// A validated ``GeoVerifyConfiguration``.
struct ResolvedConfiguration: Sendable, Equatable {
    let clientKey: String
    let baseURL: URL
    let verificationLevel: VerificationLevel

    /// Validates a public configuration. Returns `nil` when it is invalid (→ `CONFIGURATION_INVALID`).
    init?(_ configuration: GeoVerifyConfiguration) {
        let key = configuration.clientKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard ConfigurationValidator.isValidClientKey(key) else { return nil }
        let url: URL
        switch configuration.environment {
        case .production: url = BaseURLs.production
        case .sandbox: url = BaseURLs.sandbox
        case .custom(let custom): url = custom
        }
        guard ConfigurationValidator.isAllowedBaseURL(url) else { return nil }
        self.clientKey = key
        self.baseURL = url
        self.verificationLevel = configuration.verificationLevel
    }

    /// `<base>/v1/<path>`.
    func endpoint(_ path: String) -> URL {
        var url = baseURL.appendingPathComponent("v1")
        for component in path.split(separator: "/") {
            url.appendPathComponent(String(component))
        }
        return url
    }

    /// Scope for per-backend persistent state (the App Attest key id).
    var storageScope: String {
        var string = baseURL.absoluteString
        while string.hasSuffix("/") { string.removeLast() }
        return string
    }
}

enum BaseURLs {
    // Placeholders until the production hostnames are fixed.
    static let production = URL(string: "https://api.geoverify.example")!
    static let sandbox = URL(string: "https://sandbox.api.geoverify.example")!
}

enum ConfigurationValidator {
    static let loopbackHosts: Set<String> = ["localhost", "127.0.0.1", "::1"]

    /// Non-blank, header-safe (printable ASCII, no spaces), and not a secret key.
    static func isValidClientKey(_ key: String) -> Bool {
        guard !key.isEmpty, key.utf8.count <= 256 else { return false }
        guard key.unicodeScalars.allSatisfy({ (0x21...0x7E).contains($0.value) }) else { return false }
        // A secret key must never ship in an app (protocol §1). Refuse it rather than send it.
        guard !key.lowercased().hasPrefix("sk_") else { return false }
        return true
    }

    /// HTTPS anywhere; HTTP only for loopback hosts (protocol §10).
    static func isAllowedBaseURL(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), var host = url.host?.lowercased(), !host.isEmpty else {
            return false
        }
        if host.hasPrefix("["), host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
        }
        switch scheme {
        case "https": return true
        case "http": return loopbackHosts.contains(host)
        default: return false
        }
    }
}

extension VerificationLevel {
    var wireValue: String {
        switch self {
        case .standard: "standard"
        case .high: "high"
        }
    }
}
