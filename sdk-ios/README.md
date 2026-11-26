# GeoVerify iOS SDK

Location verification and anti-spoofing for iOS apps. The SDK collects location,
device-integrity, network and motion evidence, binds it to a short-lived server
challenge with Apple App Attest, and asks the GeoVerify backend for a decision.

**The backend decides. The SDK never decides on the device.** The result your app
receives is a convenience for the UI; gate anything of value on your own backend
after it has verified the signed `decisionToken`.

- iOS 15+ (macOS 12+ builds exist only so the test suite runs on a Mac)
- Swift 6, strict concurrency, no third-party dependencies
- Wire protocol v1: [`docs/protocol.md`](../docs/protocol.md); public API contract:
  [`docs/sdk-api.md`](../docs/sdk-api.md)

## Installation (Swift Package Manager)

In Xcode: **File → Add Package Dependencies…**, enter the repository URL, and add the
`GeoVerify` library to your app target.

Or in `Package.swift`:

```swift
dependencies: [
    .package(url: "https://github.com/<org>/geoverify-sdk-ios.git", from: "0.1.0"),
],
targets: [
    .target(name: "MyApp", dependencies: [.product(name: "GeoVerify", package: "geoverify-sdk-ios")]),
]
```

## App setup

### Info.plist

| Key | Required | Why |
|---|---|---|
| `NSLocationWhenInUseUsageDescription` | Yes | Your app requests When-In-Use location authorisation. The SDK never shows a prompt. |
| `NSLocationTemporaryUsageDescriptionDictionary` | Recommended | Lets you ask for temporary precise location (`requestTemporaryFullAccuracyAuthorization`) when the user granted only approximate location. |

Raw accelerometer and gyroscope readings need no prompt and no Info.plist key. The SDK
does not use `CMMotionActivityManager` or the pedometer.

### App Attest capability

In **Signing & Capabilities**, add **App Attest**. This adds the entitlement

```xml
<key>com.apple.developer.devicecheck.appattest-environment</key>
<string>production</string>   <!-- or "development" for debug builds -->
```

The backend tenant must be configured for the same environment (`appattestdevelop`
vs `appattest` AAGUID) and with your `TEAM_ID.bundle_id`. Without the capability, or on
devices and simulators that do not support App Attest, the SDK sends explicitly
unattested evidence (`provider: "none"`), which the backend treats with reduced
assurance (and, at `.high`, as `ATTESTATION_UNAVAILABLE`).

## Initialise

Call once, early, for example in `application(_:didFinishLaunchingWithOptions:)`:

```swift
import GeoVerify

GeoVerify.initialize(
    configuration: GeoVerifyConfiguration(
        clientKey: "pk_live_…",          // public client key, not a secret
        environment: .production,        // .sandbox, or .custom(URL) for a self-hosted backend
        verificationLevel: .high         // can only raise your tenant's minimum
    )
)
```

`initialize` does not throw and does no network I/O. It reads (or creates, once) a random
install ID kept in `Application Support/com.geoverify.sdk/install_id`, excluded from
backup, so a reinstall or a restore onto another device starts a new install. An invalid configuration
(blank client key, a secret `sk_…` key, or an `http` URL for a non-loopback host) does not
crash: every later verification returns `unableToVerify(CONFIGURATION_INVALID)`.
`.custom(URL)` may use plain `http` only for `localhost`, `127.0.0.1` or `::1`.

## Verify

### Swift concurrency

```swift
let result = await GeoVerify.verifyLocation(options: VerificationOptions(timeout: 15))
```

Cancelling the calling `Task` stops the verification (location updates and sensors are
stopped) and returns `.unableToVerify` with reason `CANCELLED`.

### Completion handler

```swift
let handle = GeoVerify.verifyLocation { result in
    // Called exactly once, on the main queue.
    self.render(result)
}

// For example when the screen goes away:
handle.cancel()   // the handler then runs once with CANCELLED
```

Concurrent verifications are allowed; each runs its own flow.

## Handle the result

```swift
switch result {
case .verified(let location):
    // location.latitude / longitude / horizontalAccuracy / timestamp
    try await myBackend.confirmCheckIn(decisionToken: location.receipt.decisionToken)

case .suspicious(let suspicious):
    // Conflicting evidence, e.g. [.anonymizingNetwork]. Ask for more verification,
    // or let your backend decide with the receipt.
    showStepUp(suspicious.reasons)

case .rejected(let rejected):
    // Hard failure, e.g. .locationSimulated, .appIntegrityFailed, .replayDetected.
    showBlocked(rejected.reason)

case .unableToVerify(let unable):
    // NOT a fraud verdict: no permission, services off, offline, unsupported device…
    switch unable.reason {
    case .locationPermissionDenied: promptToEnableLocation()
    case .locationServicesDisabled: promptToEnableLocationServices()
    case .preciseLocationRequired: requestTemporaryPreciseLocation()
    case .networkUnavailable, .timeout, .serviceUnavailable: applyOfflinePolicy()
    default: showGenericFailure(unable.reason)
    }
}
```

`VerificationReason` is an open set: compare against the named constants and handle any
other `code` generically. New server codes never break an existing app.

### Forward the decision token to your backend

```swift
if let receipt = result.receipt {          // nil only for SDK-local results
    try await api.post("/check-ins", json: [
        "verification_id": receipt.verificationId,
        "decision_token": receipt.decisionToken,
    ])
}
```

On your backend, verify `decision_token` (compact JWS, EdDSA/Ed25519) against the JWKS at
`GET /v1/keys`, check `aud` (your tenant), `exp`, and that `jti` has not been seen before.
Alternatively call `GET /v1/verifications/{verificationId}` with your secret key. Never put
the secret key in the app.

## Permissions

| | Behaviour |
|---|---|
| Location not determined, denied or restricted | `unableToVerify(LOCATION_PERMISSION_DENIED)` immediately, without contacting the backend |
| Location services off | `unableToVerify(LOCATION_SERVICES_DISABLED)` immediately, without contacting the backend |
| Approximate location only | Evidence is sent with `permission: approximate`; the backend usually answers `PRECISE_LOCATION_REQUIRED` |
| Permission revoked during collection | Location section is `unavailable/permission_denied` |
| Motion | No prompt; unsupported hardware is reported as `unavailable/unsupported` |

## What the SDK collects

| Evidence | Details |
|---|---|
| Location | Up to `max_fixes` Core Location fixes (coordinates, accuracy, altitude, speed, course, timestamps, `isSimulatedBySoftware`, `isProducedByAccessory`) collected for one verification only |
| Integrity | Supplementary indicator codes (`jailbreak.*`, `emulator.simulator`, `hooking.frida`, `debugger.attached`) |
| Network | Connection type, a VPN heuristic, whether a proxy is configured |
| Motion | Accelerometer/gyroscope magnitude mean and standard deviation over a short window (no raw samples) |
| Device | Install ID (random UUID), OS name/version, model identifier, UTC offset, app ID and version |

Not collected: public IP (the backend uses the connection's address), Wi-Fi SSID/BSSID,
cell IDs, carrier, advertising or vendor identifiers, raw sensor streams. Collection policy
(accuracy, timeouts, which collectors run) comes from the backend with each challenge, so
operators can tighten it without an app release.

## Threading and resources

- No SDK work runs on the main thread except creating the `CLLocationManager` (Apple
  requires a run loop) and delivering completion handlers.
- Location updates and motion sensors run only during a verification and are always stopped
  when it finishes, fails, times out or is cancelled. There is no background collection.
- The whole call is bounded by `VerificationOptions.timeout` (default 15 s) → `TIMEOUT`.
- Network: challenge and submission are retried at most twice (500 ms, then 1 s) on connection
  errors, timeouts and 5xx; a submission retry resends the identical body. `429` is not retried
  (`RATE_LIMITED`). An expired challenge restarts the flow once.
- App Attest assertions and their submissions are serialised per process, because the backend
  requires a strictly increasing assertion counter; evidence collection still runs concurrently.

## Platform limitations

- **iOS Simulator**: App Attest is unsupported (`provider: none`, `unsupported`); the evidence
  carries `emulator.simulator`; filesystem jailbreak checks are skipped (the Simulator sees the
  host Mac's filesystem). Use a physical device to test attestation.
- **macOS** (test host only): motion, integrity checks and, in practice, App Attest report
  `unsupported`.
- `carrier_country_iso` is always `null` on iOS (there is no reliable API).
- The App Attest key is created on first use (an extra challenge and `POST /v1/attestations/apple`).
  After an app reinstall or a device restore a new key is registered automatically, and so
  is one after the backend reports it no longer knows the key (`attestation_key_registered: false`).

## Security notes

- **A verified result is not proof of physical location.** GPS can be spoofed, and nothing
  running on a phone can prove where the phone is. The backend weighs independent evidence.
- **App Attest is not location proof.** It shows that a genuine instance of your app on a genuine
  Apple device signed this exact evidence for this exact challenge. It says nothing about whether
  the coordinates are true.
- **Jailbreak, hooking and debugger checks are supplementary.** A capable attacker can hide every
  one of them; an empty indicator list is not proof of integrity.
- **Missing evidence is not fraud.** `unableToVerify` means "could not tell", never "cheating".
- The SDK never fabricates attestation results: either a real assertion is sent, or the
  submission says explicitly that none is available and why.
- Requests are bound to a single-use server challenge (`request_hash`, protocol §3), sent over
  HTTPS only (no redirects, no cookies, no caching), with the client key in a header.
- The App Attest key ID is stored in the Keychain with
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, scoped to the backend URL.
- Always verify `decisionToken` server-side. A modified app can display any result it likes.

## Development

```sh
swift test --package-path sdk-ios        # unit tests on the Mac (no hardware, no network)
xcodebuild -scheme GeoVerify -destination 'generic/platform=iOS Simulator' build
```

Shared fixtures in `../test-vectors` (binding hashes, evidence samples) keep this SDK, the
Android SDK and the backend byte-compatible.

Module layout (`Sources/GeoVerify/`): `Public` (API), `Core` (orchestration, runtime),
`Configuration` (validation, remote policy), `Location`, `Integrity`, `Attestation`,
`Network`, `Sensor`, `AntiSpoofing`, `Evidence`, `Transport`.
