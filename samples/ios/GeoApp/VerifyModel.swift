import CoreLocation
import Foundation
import GeoVerify
import os

/// The state of the sample's one screen: the backend URL, location permission, and the last result.
@MainActor
final class VerifyModel: NSObject, ObservableObject {
    /// The iOS Simulator shares the Mac's network, so `cd backend && npm start` is reachable on loopback.
    nonisolated static let defaultBackendURL = "http://127.0.0.1:8080"
    /// The throwaway public client key of the `demo` tenant in backend/config/dev.json. Not a secret.
    nonisolated static let clientKey = "pk_test_localdev"
    /// `xcrun simctl launch <device> com.example.geoapp -GeoAutoVerify YES` verifies once on launch,
    /// for scripted runs (grant location first: `xcrun simctl privacy <device> grant location com.example.geoapp`).
    static var autoVerifyOnLaunch: Bool { UserDefaults.standard.bool(forKey: "GeoAutoVerify") }

    @Published var backendURL: String {
        didSet { UserDefaults.standard.set(backendURL, forKey: Self.backendURLKey) }
    }
    @Published private(set) var isVerifying = false
    @Published private(set) var outcome: Outcome?

    private static let backendURLKey = "backendURL"
    private let logger = Logger(subsystem: "com.example.geoapp", category: "verify")
    private let locationManager = CLLocationManager()
    private var configuredURL: URL?
    private var authorizationWaiters: [CheckedContinuation<Void, Never>] = []

    override init() {
        backendURL = UserDefaults.standard.string(forKey: Self.backendURLKey) ?? Self.defaultBackendURL
        super.init()
        locationManager.delegate = self
        configureSDK()
    }

    func verify() async {
        guard !isVerifying else { return }
        isVerifying = true
        defer { isVerifying = false }

        guard let url = configureSDK() else {
            outcome = .invalidURL
            return
        }
        await requestLocationAuthorizationIfNeeded()

        let started = Date()
        let result = await GeoVerify.verifyLocation(options: VerificationOptions(timeout: 20))
        let outcome = Outcome(result, elapsed: Date().timeIntervalSince(started))
        // The decision token is deliberately not logged: it is a bearer credential for your backend.
        logger.notice("""
            decision=\(outcome.decision, privacy: .public) \
            reasons=\(outcome.reasons.joined(separator: ","), privacy: .public) \
            verification_id=\(outcome.verificationId ?? "-", privacy: .public) \
            backend=\(url.absoluteString, privacy: .public)
            """)
        self.outcome = outcome
    }

    /// (Re)initialises the SDK when the URL changed. Returns nil when the text is not an absolute URL.
    @discardableResult
    private func configureSDK() -> URL? {
        let text = backendURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: text), url.scheme != nil, url.host != nil else { return nil }
        if url != configuredURL {
            // An http URL to a non-loopback host is accepted here but makes every verification
            // return UNABLE_TO_VERIFY / CONFIGURATION_INVALID; the screen explains that.
            GeoVerify.initialize(
                configuration: GeoVerifyConfiguration(
                    clientKey: Self.clientKey,
                    environment: .custom(url),
                    verificationLevel: .standard
                )
            )
            configuredURL = url
        }
        return url
    }

    /// The SDK never shows a prompt: the app asks for When-In-Use location, and for temporary
    /// precise location when the user granted only approximate location.
    private func requestLocationAuthorizationIfNeeded() async {
        if locationManager.authorizationStatus == .notDetermined {
            await withCheckedContinuation { continuation in
                authorizationWaiters.append(continuation)
                locationManager.requestWhenInUseAuthorization()
            }
        }
        let status = locationManager.authorizationStatus
        guard status == .authorizedWhenInUse || status == .authorizedAlways,
              locationManager.accuracyAuthorization == .reducedAccuracy else { return }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            locationManager.requestTemporaryFullAccuracyAuthorization(withPurposeKey: "Verification") { @Sendable _ in
                continuation.resume()
            }
        }
    }

    private func authorizationDidChange() {
        let waiters = authorizationWaiters
        authorizationWaiters.removeAll()
        waiters.forEach { $0.resume() }
    }
}

extension VerifyModel: CLLocationManagerDelegate {
    nonisolated func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        guard manager.authorizationStatus != .notDetermined else { return }
        Task { @MainActor in self.authorizationDidChange() }
    }
}

/// What the screen shows for one verification.
struct Outcome: Equatable {
    var decision: String
    var reasons: [String]
    var verificationId: String?
    var location: String?
    var hint: String?
    var elapsed: TimeInterval?

    static let invalidURL = Outcome(
        decision: "NOT STARTED",
        reasons: [],
        hint: "Enter an absolute URL such as \(VerifyModel.defaultBackendURL)."
    )

    init(
        decision: String,
        reasons: [String],
        verificationId: String? = nil,
        location: String? = nil,
        hint: String? = nil,
        elapsed: TimeInterval? = nil
    ) {
        self.decision = decision
        self.reasons = reasons
        self.verificationId = verificationId
        self.location = location
        self.hint = hint
        self.elapsed = elapsed
    }

    init(_ result: VerificationResult, elapsed: TimeInterval) {
        let reasons: [VerificationReason]
        switch result {
        case .verified(let verified):
            decision = "VERIFIED"
            reasons = []
            location = Self.format(verified.latitude, verified.longitude, verified.horizontalAccuracy)
        case .suspicious(let suspicious):
            decision = "SUSPICIOUS"
            reasons = suspicious.reasons
            location = suspicious.location.map { Self.format($0.latitude, $0.longitude, $0.horizontalAccuracy) }
        case .rejected(let rejected):
            decision = "REJECTED"
            reasons = rejected.reasons
            location = nil
        case .unableToVerify(let unable):
            decision = "UNABLE_TO_VERIFY"
            reasons = unable.reasons
            location = nil
        }
        self.reasons = reasons.map(\.code)
        self.verificationId = result.receipt?.verificationId
        self.hint = reasons.lazy.compactMap(Self.hint(for:)).first
        self.elapsed = elapsed
    }

    private static func format(_ latitude: Double, _ longitude: Double, _ accuracy: Double) -> String {
        String(format: "%.5f, %.5f (±%.0f m)", latitude, longitude, accuracy)
    }

    private static func hint(for reason: VerificationReason) -> String? {
        switch reason {
        case .configurationInvalid:
            "The SDK accepts https, or plain http only to localhost, 127.0.0.1 or ::1."
        case .networkUnavailable, .serviceUnavailable:
            "Is the backend running? cd backend && npm start"
        case .locationPermissionDenied:
            "Allow location for GeoVerify Sample in Settings."
        case .locationServicesDisabled:
            "Turn on Location Services in Settings → Privacy & Security."
        case .locationUnavailable:
            "No fix. In the Simulator, pick one under Features → Location."
        case .networkLocationMismatch:
            "The local backend geolocates 127.0.0.1 to Hanoi (dev.json); simulate a location there."
        default:
            nil
        }
    }
}
