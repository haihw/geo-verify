# Public SDK API (iOS and Android)

This is the customer-facing contract. Both SDKs expose the same concepts under the
same names, adapted to each language's conventions. Everything not listed here is
internal and may change in any release.

## Concepts

| Concept | iOS (Swift) | Android (Kotlin) |
|---|---|---|
| Entry point | `enum GeoVerify` (static) | `object GeoVerify` |
| Configuration | `struct GeoVerifyConfiguration` | `data class GeoVerifyConfiguration` |
| Environment | `GeoVerifyConfiguration.Environment`: `.production`, `.sandbox`, `.custom(URL)` | `Environment.PRODUCTION`, `Environment.SANDBOX`, `Environment.Custom(url)` (sealed) |
| Level | `VerificationLevel`: `.standard`, `.high` | `VerificationLevel.STANDARD`, `.HIGH` |
| Per-call options | `struct VerificationOptions(timeout: TimeInterval = 15, context: String? = nil, subject: String? = nil)` | `data class VerificationOptions(timeoutMillis: Long = 15_000, context: String? = null, subject: String? = null)` |
| Result | `enum VerificationResult` | `sealed class VerificationResult` |
| Reason | `struct VerificationReason` (open set, raw `code`) | `class VerificationReason(code)` (open set) |
| Receipt | `struct VerificationReceipt(verificationId, decisionToken)` | `data class VerificationReceipt(verificationId, decisionToken)` |
| Cancellation handle | `protocol GeoVerifyCancellable { func cancel() }` | `fun interface Cancellable { fun cancel() }` |

## Initialisation

```swift
GeoVerify.initialize(
    configuration: GeoVerifyConfiguration(
        clientKey: "pk_live_…",
        environment: .production,
        verificationLevel: .high
    )
)
```

```kotlin
GeoVerify.initialize(
    context,
    GeoVerifyConfiguration(
        clientKey = "pk_live_…",
        environment = Environment.PRODUCTION,
        verificationLevel = VerificationLevel.HIGH,
        playIntegrityCloudProjectNumber = 123456789012L, // optional, enables Play Integrity
    )
)
```

- Does not throw and does no I/O beyond reading SDK state (install ID). Target < 200 ms.
- Calling it again replaces the configuration for later verifications.
- An invalid configuration (blank client key, `http` URL for a non-loopback host) is not
  an exception: every later `verifyLocation` returns `UnableToVerify(CONFIGURATION_INVALID)`.
- Android warms up the Play Integrity token provider in the background when a cloud project number is set.

## Verification

```swift
// Structured concurrency. Cancelling the Task cancels the verification.
let result = await GeoVerify.verifyLocation(options: VerificationOptions(timeout: 15))

// Completion handler. Called exactly once, on the main queue.
let handle = GeoVerify.verifyLocation { result in … }
handle.cancel()
```

```kotlin
// Coroutines. Cancelling the calling coroutine cancels the verification
// (CancellationException propagates, per Kotlin convention).
val result = GeoVerify.verifyLocation(VerificationOptions(timeoutMillis = 15_000))

// Callback. Called exactly once, on the main thread.
val handle = GeoVerify.verifyLocation { result -> … }
handle.cancel()
```

Cancellation semantics:

| API | On cancel |
|---|---|
| Swift `async` | Returns `.unableToVerify` with reason `CANCELLED` |
| Kotlin `suspend` | Throws `CancellationException` (do not catch-and-ignore) |
| Callback / completion (both) | Callback runs once with `UnableToVerify(CANCELLED)` |

The SDK never throws for an expected failure: every outcome is a `VerificationResult`.

### Binding the verification to the signed-in user

`context` and `subject` tie the decision token to the customer's session and account
(docs/threat-model.md T3). Get both from your backend before each verification:

- `context`: a fresh one-time value for this session and action. The token echoes it as `ctx`;
  your backend accepts the token only if `ctx` equals the value it issued, then marks it used.
- `subject`: a stable, opaque account handle such as `base64url(HMAC-SHA256(key, user_id))`,
  never a raw user ID, email or phone number. Echoed as `subj`.
- Register both from your backend with your secret key before handing the context to the app:
  `POST /v1/verification-contexts` with `{ "context": …, "subject": … }` (protocol.md §4.1). The
  backend then takes the subject from that registration and keeps history and attestation state
  per account, so rotating the install ID does not reset them. A subject the app passes without a
  registered context is only echoed: it gets no account-level history, because anyone could name
  someone else's handle (docs/threat-model.md T5).

```swift
let binding = try await myBackend.startLocationCheck()
let result = await GeoVerify.verifyLocation(
    options: VerificationOptions(timeout: 15, context: binding.context, subject: binding.subject))
```

```kotlin
val binding = myBackend.startLocationCheck()
val result = GeoVerify.verifyLocation(
    VerificationOptions(timeoutMillis = 15_000, context = binding.context, subject = binding.subject))
```

Each value must match `[A-Za-z0-9._~:-]{1,128}`; otherwise the result is
`UnableToVerify(CONFIGURATION_INVALID)` and no request is made. A tenant configured with
`requireContext` refuses verifications without a context, which the SDK also reports as
`CONFIGURATION_INVALID`, and so do `subject_mismatch` (the app passed a different subject from the
registered one) and `context_already_used` (another install claimed the context). Neither value
changes the decision shown on the device, which stays
display-only: your backend checks the token.

## Results

```swift
public enum VerificationResult: Sendable {
    case verified(VerifiedLocation)
    case suspicious(SuspiciousVerification)
    case rejected(RejectedVerification)
    case unableToVerify(UnableToVerify)

    public var receipt: VerificationReceipt? { get }   // nil only for SDK-local results
}

public struct VerifiedLocation: Sendable, Equatable {
    public let latitude: Double
    public let longitude: Double
    public let horizontalAccuracy: Double      // metres
    public let timestamp: Date
    public let receipt: VerificationReceipt
}
public struct SuspiciousVerification: Sendable, Equatable {
    public let reasons: [VerificationReason]
    public let location: ReportedLocation?
    public let receipt: VerificationReceipt
}
public struct RejectedVerification: Sendable, Equatable {
    public let reason: VerificationReason       // primary reason (reasons.first)
    public let reasons: [VerificationReason]
    public let receipt: VerificationReceipt
}
public struct UnableToVerify: Sendable, Equatable {
    public let reason: VerificationReason
    public let reasons: [VerificationReason]
    public let receipt: VerificationReceipt?   // nil when the SDK produced the result locally
}
public struct ReportedLocation: Sendable, Equatable { latitude, longitude, horizontalAccuracy, timestamp }
```

```kotlin
sealed class VerificationResult {
    abstract val receipt: VerificationReceipt?

    data class Verified(val location: VerifiedLocation, override val receipt: VerificationReceipt) : VerificationResult()
    data class Suspicious(val reasons: List<VerificationReason>, val location: ReportedLocation?, override val receipt: VerificationReceipt) : VerificationResult()
    data class Rejected(val reason: VerificationReason, val reasons: List<VerificationReason>, override val receipt: VerificationReceipt) : VerificationResult()
    data class UnableToVerify(val reason: VerificationReason, val reasons: List<VerificationReason>, override val receipt: VerificationReceipt?) : VerificationResult()
}

data class VerifiedLocation(val latitude: Double, val longitude: Double, val horizontalAccuracyMeters: Double, val timestampMillis: Long)
data class ReportedLocation(val latitude: Double, val longitude: Double, val horizontalAccuracyMeters: Double, val timestampMillis: Long)
```

The receipt sits where each language puts it naturally: in Swift every case carries one
payload struct, so `VerifiedLocation` holds the `receipt`; in Kotlin the receipt is a
property of the `Verified` result and `VerifiedLocation` is just the fix. Both expose
`result.receipt`.

Malformed responses never crash or invent a decision: an unknown decision, or a
`VERIFIED` response without a location, maps to `UnableToVerify(INTERNAL_ERROR)` with
the receipt; a `REJECTED` / `UNABLE_TO_VERIFY` response without reasons keeps its
decision, with `INTERNAL_ERROR` as the primary reason.

`VerificationReason` is an **open** set so that new server codes never break an
existing app. It exposes `code: String` and named constants for every code in
[protocol §8](protocol.md#8-public-reason-codes); an unknown code is kept as-is.

### What a result means

- `verified`: the backend found sufficient, consistent evidence under the effective
  policy. It is **not** proof that the device is physically there; nothing on a
  phone can prove that.
- `suspicious`: evidence conflicts. Ask for more verification, or let the customer
  backend decide.
- `rejected`: a hard security failure or strong manipulation evidence.
- `unableToVerify`: not enough evidence, unsupported device, no network, or the
  service is down. **Not** a fraud verdict. The app applies its own offline policy.

### Server-side confirmation

Send `result.receipt?.decisionToken` to your backend and verify it there (JWKS at
`/v1/keys`), or call `GET /v1/verifications/{verificationId}` with your secret key.
Never unlock value on the device's word alone.

## Permissions and platform setup

| | iOS | Android |
|---|---|---|
| Location | `NSLocationWhenInUseUsageDescription`; the **app** requests authorisation. The SDK never shows a prompt | App declares `ACCESS_FINE_LOCATION` (+ `ACCESS_COARSE_LOCATION`) and requests it. The SDK declares only `INTERNET`, `ACCESS_NETWORK_STATE` and `ACCESS_WIFI_STATE` |
| Attestation | App Attest capability (`com.apple.developer.devicecheck.appattest-environment`) | Play Integrity enabled in Play Console + cloud project number |
| Motion | No prompt for raw accelerometer/gyroscope | None |
| Radio environment ([protocol §6.4](protocol.md#64-radio-environment-schema-12)), when the backend asks for it | Connected access point only: needs the **Access Wi-Fi Information** capability (`com.apple.developer.networking.wifi-info`) and precise location. Without them the list is empty, never a failure. No cell data on iOS | Cached Wi-Fi scan results (the SDK never starts a scan) and cell info. Needs the app's `ACCESS_FINE_LOCATION` and location services on; the SDK declares `ACCESS_WIFI_STATE`. Otherwise `unavailable`, never a failure |

If permission is denied or location services are off, the SDK returns
`UnableToVerify(LOCATION_PERMISSION_DENIED | LOCATION_SERVICES_DISABLED)` locally,
without contacting the backend.

## Threading and resources

- No work on the main thread except delivering callbacks, and on iOS creating and
  driving `CLLocationManager`, which Core Location requires on the main run loop (its
  callbacks are cheap; everything else runs off the main thread).
- iOS serialises the App Attest assertion and its submission across concurrent
  verifications ([protocol §7](protocol.md#retries-and-idempotency)); collection still runs
  in parallel.
- Location updates and sensors run only during a verification and are always stopped
  when it finishes, fails or is cancelled. No background collection.
- Concurrent `verifyLocation` calls are allowed; each runs its own flow.
