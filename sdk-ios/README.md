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
assurance: at `.standard` the result is at best `SUSPICIOUS` (`ATTESTATION_UNAVAILABLE`)
unless your tenant allows unattested results, and at `.high` it is `UNABLE_TO_VERIFY`. An
install or account that attested before and stops is always `SUSPICIOUS` at best.

### DeviceCheck

No setup: `DCDevice` needs no capability and no Info.plist key. When the backend's
policy asks for it, the SDK sends a fresh DeviceCheck device token with the evidence, which
the backend forwards to Apple to remember devices that had a hard-fraud rejection, even
across reinstalls. Apple only answers for a DeviceCheck key from the same developer team as
the app.

### Wi-Fi radio evidence (optional)

When the backend's policy asks for it (`policy.radio`), the SDK adds a `radio` section with the
Wi-Fi access point the device is connected to. The backend compares where that access point is
known to be with the GPS fix. iOS lets an app read only the connected network
(`NEHotspotNetwork.fetchCurrent`), so the list holds at most one access point, and `cells` is
always empty (no iOS API exposes cell identity).

- **What is sent:** the access point's BSSID (its MAC address, normalised to lowercase
  `xx:xx:xx:xx:xx:xx`) and `connected: true`. Signal strength, frequency and age are `null` on iOS.
- **Never sent:** the network name (SSID). The SDK reads it only to honour the owner's opt-out and
  never puts it in the evidence or a log. Left out entirely: networks whose SSID ends in `_nomap`,
  randomised or hotspot addresses (locally administered or multicast BSSIDs) and placeholder
  addresses.
- **Requirements:** precise location authorisation, and the **Access Wi-Fi Information**
  capability (Signing & Capabilities), which adds the entitlement

  ```xml
  <key>com.apple.developer.networking.wifi-info</key>
  <true/>
  ```

- **Without them it is never a failure.** With approximate location the section is
  `unavailable/permission_denied`. Without the entitlement, or when the device is not on Wi-Fi,
  iOS returns nothing and the section is `collected` with an empty list. The SDK cannot tell
  these cases apart, and the backend never treats an empty list as negative evidence.
- The lookup runs alongside the other collectors and is bounded to 2 s
  (`unavailable/timeout`); cancellation and the overall timeout stop it at once.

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
    // Conflicting evidence or a risky device, e.g. [.anonymizingNetwork] or
    // [.deviceReputationRisk]. Ask for more verification, or let your backend decide
    // with the receipt.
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
Then check `lvl` is the level this action needs (the app picks the requested level, so a
tampered app can ask for less; or set `minimumLevel` for the app on the backend), `asr` is
`attested` for anything valuable, and, if you bind verifications to your user (below), `ctx`
and `subj`. Only then read `dec`, `rsn` and `loc`. Alternatively call `GET /v1/verifications/{verificationId}` with your secret key. Never put
the secret key in the app.

## Binding a verification to your user

On its own, a decision token says only that *some* device passed, so a token produced by someone
at the location could be handed to another account. To prevent that, have your backend issue two
values for the logged-in session before each verification, and pass them to the SDK:

- `context`: a fresh, one-time random value bound to this user's session;
- `subject`: an opaque, stable handle for the account, for example
  `base64url(HMAC-SHA256(serverKey, userId))`. Never a raw user ID or an email address.
  The backend also keys account-level history on it.

```swift
let binding = try await api.post("/geoverify/binding")   // { "context": "…", "subject": "…" }

let result = await GeoVerify.verifyLocation(options: VerificationOptions(
    timeout: 15,
    context: binding.context,
    subject: binding.subject
))
```

The SDK sends both with the challenge request, and the backend echoes them in the signed
decision token as the claims `ctx` and `subj`. After verifying the token as above, your backend
accepts it only if:

1. `ctx` equals the one-time value it issued for this session and has not been used. Mark it used
   at once, atomically, so the token cannot be replayed.
2. `subj` equals the logged-in user's handle.

Each value must be 1–128 ASCII characters from `A–Z a–z 0–9 . _ ~ : -`. Any other value, or no
`context` when your tenant requires one, returns `unableToVerify(CONFIGURATION_INVALID)`. A malformed
value is caught before any network call. The result on the device stays display-only: only your
backend's checks bind the verification to the user.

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
| DeviceCheck | Only when the backend's policy asks for it: a fresh DeviceCheck device token, an opaque, Apple-encrypted token the backend forwards to Apple. It is not an identifier the backend can read, and the SDK never logs it |
| Radio | Only when the backend's policy asks for it: the BSSID of the connected Wi-Fi access point, never its SSID (see [Wi-Fi radio evidence](#wi-fi-radio-evidence-optional)) |
| Device | Install ID (random UUID), OS name/version, model identifier, UTC offset, app ID and version |

Not collected: public IP (the backend uses the connection's address), Wi-Fi network names
(SSIDs), other nearby access points, cell IDs, carrier, advertising or vendor identifiers, raw
sensor streams. Collection policy
(accuracy, timeouts, which collectors run) comes from the backend with each challenge, so
operators can tighten it without an app release.

## Threading and resources

- No SDK work runs on the main thread except creating the `CLLocationManager` (Apple
  requires a run loop) and delivering completion handlers.
- Location updates and motion sensors run only during a verification and are always stopped
  when it finishes, fails, times out or is cancelled. There is no background collection.
- The whole call is bounded by `VerificationOptions.timeout` (default 15 s) → `TIMEOUT`.
- The DeviceCheck token, when the policy asks for it, is requested alongside the other collectors
  and waited for at most 3 s (then `device_check` is `unavailable/timeout`). Cancellation and the
  overall timeout stop it at once.
- Network: challenge and submission are retried at most twice (500 ms, then 1 s) on connection
  errors, timeouts and 5xx; a submission retry resends the identical body. `429` is not retried
  (`RATE_LIMITED`). An expired challenge restarts the flow once.
- App Attest assertions and their submissions are serialised per process, because the backend
  requires a strictly increasing assertion counter; evidence collection still runs concurrently.

## Platform limitations

- **iOS Simulator**: App Attest is unsupported (`provider: none`, `unsupported`); the evidence
  carries `emulator.simulator`; filesystem jailbreak checks are skipped (the Simulator sees the
  host Mac's filesystem); DeviceCheck is unsupported (`device_check` is `unavailable/unsupported`);
  expect an empty `radio.wifi`. Use a physical device to test attestation, DeviceCheck and the
  Wi-Fi radio evidence.
- **macOS** (test host only): motion, integrity checks, radio and, in practice, App Attest report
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
  one of them; an empty indicator list is not proof of integrity. **Harder-to-hide jailbreak checks
  are coming soon, not yet available**
  ([protocol §6.2](../docs/protocol.md#stronger-device-integrity-protection-coming-soon-not-yet-available)).
  App Attest cannot see a jailbreak, so on iOS these client-side checks stay the only jailbreak signal.
- **Missing evidence is not fraud.** `unableToVerify` means "could not tell", never "cheating".
- The SDK never fabricates attestation results: either a real assertion is sent, or the
  submission says explicitly that none is available and why.
- The DeviceCheck token is part of the evidence bytes, so the request binding and the App Attest
  assertion cover it like everything else. Like every device signal, a modified app can withhold it;
  a missing token is "unavailable", not fraud.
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

## License

[PolyForm Noncommercial License 1.0.0](../LICENSE.md): free for noncommercial use, and a commercial
licence is needed to ship the SDK in a commercial app. If you distribute an app that contains the
SDK, include the licence terms (or their URL) and the `Required Notice:` line from `LICENSE.md`. See
[Licensing](../README.md#licensing).
