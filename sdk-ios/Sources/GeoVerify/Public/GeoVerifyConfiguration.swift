import Foundation

/// The settings ``GeoVerify`` uses for every later verification.
///
/// Pass it to ``GeoVerify/initialize(configuration:)``. Creating a configuration
/// never fails; an invalid one (blank client key, a secret `sk_…` key, or an
/// `http` URL for a non-loopback host) makes every later
/// ``GeoVerify/verifyLocation(options:)`` return
/// ``VerificationResult/unableToVerify(_:)`` with
/// ``VerificationReason/configurationInvalid``.
///
/// - Important: The client key (`pk_…`) identifies your tenant and app and is
///   **not** a secret. Never put a secret key (`sk_…`) in an app; the SDK refuses one.
///
/// ```swift
/// let configuration = GeoVerifyConfiguration(
///     clientKey: "pk_live_…",
///     environment: .production,
///     verificationLevel: .high
/// )
/// GeoVerify.initialize(configuration: configuration)
/// ```
public struct GeoVerifyConfiguration: Sendable, Equatable {
    /// Which verification backend the SDK talks to.
    public enum Environment: Sendable, Equatable {
        /// The production backend.
        case production
        /// The sandbox backend, for integration testing.
        case sandbox
        /// A custom base URL, for example a self-hosted backend.
        ///
        /// The URL must use `https`. Plain `http` is accepted only for loopback hosts
        /// (`localhost`, `127.0.0.1`, `::1`) during local development; any other `http`
        /// URL makes the configuration invalid. Endpoints are resolved below this URL
        /// (`<url>/v1/challenges`, …).
        case custom(URL)
    }

    /// Your public client key (`pk_…`), sent as `X-GeoVerify-Client-Key` on every SDK call.
    public let clientKey: String
    /// The backend to use.
    public let environment: Environment
    /// The verification level to request. It can only raise your tenant's configured
    /// minimum; the backend applies `max(requested, tenant_minimum)`.
    public let verificationLevel: VerificationLevel

    /// Creates a configuration.
    ///
    /// - Parameters:
    ///   - clientKey: Your public client key (`pk_…`). Leading and trailing whitespace is ignored.
    ///   - environment: The backend to use. Defaults to ``Environment/production``.
    ///   - verificationLevel: The level to request. Defaults to ``VerificationLevel/standard``.
    public init(
        clientKey: String,
        environment: Environment = .production,
        verificationLevel: VerificationLevel = .standard
    ) {
        self.clientKey = clientKey
        self.environment = environment
        self.verificationLevel = verificationLevel
    }
}

/// How much evidence the backend requires before it returns ``VerificationResult/verified(_:)``.
///
/// The requested level can only raise the minimum configured for your tenant.
/// At ``high`` the backend typically requires a valid App Attest assertion, so
/// devices without App Attest get ``VerificationResult/unableToVerify(_:)`` with
/// ``VerificationReason/attestationUnavailable`` rather than a verified result.
public enum VerificationLevel: Sendable, Hashable {
    /// The default level. Unattested devices can still be verified, with reduced assurance.
    case standard
    /// A stricter level for high-value actions.
    case high
}
