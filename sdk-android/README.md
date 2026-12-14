# GeoVerify Android SDK

Location verification and anti-spoofing for Android apps. The SDK collects evidence about the device's
reported location, binds it to a short-lived server challenge, attests it with Google Play Integrity, and asks
the GeoVerify backend for a decision. The backend decides; the SDK never trusts the device on its own.

> **No client-side signal proves physical location.** A `Verified` result means the backend found sufficient,
> consistent evidence under your policy, not that the device is physically at the coordinates. Gate business
> actions on **your backend**, after verifying the signed decision token.

- Wire protocol: [`docs/protocol.md`](../docs/protocol.md) (v1). Public API contract: [`docs/sdk-api.md`](../docs/sdk-api.md).
- minSdk 24, compileSdk 36, Kotlin 2.2, JVM target 17.
- Version 0.1.0.

## Installation

The SDK is a single Android library module, `geoverify` (namespace `com.geoverify.sdk`).

```kotlin
// settings.gradle.kts of your app: include(":geoverify") pointing at this module, or copy the release AAR
dependencies {
    implementation(project(":geoverify"))
}
```

(No Maven coordinates are published yet; when they are, depend on the artifact instead.)

Runtime dependencies (pulled in transitively): `kotlinx-coroutines-android` and `kotlinx-coroutines-play-services`
1.10.2, `com.google.android.play:integrity` 1.3.0, `com.google.android.gms:play-services-location` 21.3.0.
No other third-party libraries. The AAR ships consumer R8 rules; no app-side keep rules are needed.

Build the SDK from this directory:

```sh
./gradlew :geoverify:testDebugUnitTest :geoverify:assembleRelease
```

## Manifest and permissions

The SDK manifest declares only `INTERNET`, `ACCESS_NETWORK_STATE` and `ACCESS_WIFI_STATE` (normal permissions,
granted at install). **Your app** declares and requests location permission; the SDK never shows a prompt:

```xml
<uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
<uses-permission android:name="android.permission.ACCESS_COARSE_LOCATION" />
```

Request `ACCESS_FINE_LOCATION` at runtime before verifying. With only approximate location (COARSE) the backend
usually answers `UnableToVerify(PRECISE_LOCATION_REQUIRED)`. If neither is granted, or the device location setting
is off, the SDK returns `UnableToVerify(LOCATION_PERMISSION_DENIED)` or `UnableToVerify(LOCATION_SERVICES_DISABLED)`
immediately, without contacting the backend.

Motion sensors need no permission. The SDK samples at most 200 Hz, so `HIGH_SAMPLING_RATE_SENSORS` is not needed.

## Radio environment (Wi-Fi and cells)

When the challenge policy asks for it (`policy.radio`, protocol §4 and §6.4), the evidence includes the Wi-Fi access
points and cell towers the device can see. The backend compares their known positions with the GPS fix: an
independent estimate of where the device is. Like every client-side signal it can be forged on a compromised
device, so it is consistency evidence, not proof.

- **What is collected:** for each access point its BSSID, signal strength, frequency, whether the device is
  connected to it and how old the observation is; for each cell its technology (GSM, WCDMA, TD-SCDMA, LTE, NR),
  MCC/MNC, area code (LAC/TAC), cell ID, physical cell ID, signal strength, timing advance and whether it is the
  serving cell. At most the policy's `max_wifi` (≤ 50) access points and `max_cells` (≤ 16) cells, connected or
  serving first, then strongest first.
- **Permissions:** your app's `ACCESS_FINE_LOCATION` (granted at runtime), the SDK's own `ACCESS_WIFI_STATE`
  (declared in its manifest, nothing to do) and the device location setting on. With only approximate location the
  section is reported as `unavailable` / `permission_denied`.
- **No scans:** the SDK reads the system's *cached* Wi-Fi scan results (`WifiManager.getScanResults()`) plus the
  current connection; it never calls `startScan()`, so it costs no extra battery and is not subject to scan
  throttling. Cell info is requested fresh on Android 10+ (`requestCellInfoUpdate`, at most 1.5 s) and read from
  the cache otherwise. Cached scan results and neighbour cells older than 2 minutes are dropped on the device
  (they could show where the user was earlier, and the backend would ignore them); the connected access point and
  the serving cell are kept. The whole collection runs alongside the other collectors and is bounded to 2 s.
- **Missing data is never a failure:** no permission, location off, no Wi-Fi or SIM, nothing in range, a timeout or
  a platform error only marks the section `unavailable` (or leaves a list empty). The verification goes on, and the
  backend never treats missing radio data as manipulation. Values the platform does not know, or reports outside
  the protocol's ranges, are sent as `null`.
- **Privacy:** network names (SSIDs) are never sent, stored or logged; the SDK reads the name only to honour the
  owner's opt-out and leaves out every access point whose SSID ends in `_nomap`. It also leaves out randomised
  (locally administered) and multicast BSSIDs, such as phone hotspots, which move with their owner. Without
  `policy.radio` enabled, nothing is read and the evidence says `"radio": { "status": "not_requested" }`.

## Play Integrity setup

Play Integrity is the primary device and app integrity signal. Without it, verifications are sent unattested
and tenants at the `HIGH` level typically receive `UnableToVerify(ATTESTATION_UNAVAILABLE)`.

1. In the **Play Console**, open your app → *Release* → *App integrity* → *Play Integrity API* and link a
   Google Cloud project (or create one). Enable the Play Integrity API in that Cloud project.
2. Copy the **Cloud project number** (a number, not the project ID) from the Cloud console dashboard.
3. Give the GeoVerify backend what it needs to decrypt and verify tokens for your package (see the backend
   documentation); the SDK never sees or holds any Google credentials.
4. Pass the number as `playIntegrityCloudProjectNumber`.

The SDK uses the **Standard** API: it prepares a token provider in the background right after `initialize`, and
each verification requests a token with `requestHash = base64url(request_hash)`, which binds the token to that
challenge and those exact evidence bytes. A token is passed to the backend exactly as Google Play returns it;
the SDK never fabricates or interprets verdicts.

## Initialisation

Call once, from `Application.onCreate`. It does not throw and does no blocking I/O on the calling thread.

```kotlin
class App : Application() {
    override fun onCreate() {
        super.onCreate()
        GeoVerify.initialize(
            this,
            GeoVerifyConfiguration(
                clientKey = "pk_live_…",                      // public client key, safe to ship
                environment = Environment.PRODUCTION,          // or SANDBOX, or Environment.Custom(url)
                verificationLevel = VerificationLevel.HIGH,    // can only raise the tenant's minimum
                playIntegrityCloudProjectNumber = 123456789012L,
            ),
        )
    }
}
```

An invalid configuration (blank key, a secret `sk_…` key, a non-positive project number, or a custom URL that is
not HTTPS) does not throw; every verification then returns `UnableToVerify(CONFIGURATION_INVALID)`. Calling
`initialize` again replaces the configuration for later verifications.

`Environment.Custom("http://127.0.0.1:8080")` is accepted for local development only (loopback hosts). Android 9+
also requires the app to allow cleartext for that host in its network security configuration.

## Verifying

### Coroutines

```kotlin
lifecycleScope.launch {
    when (val result = GeoVerify.verifyLocation(VerificationOptions(timeoutMillis = 15_000))) {
        is VerificationResult.Verified -> onVerified(result.location, result.receipt)
        is VerificationResult.Suspicious -> askForMoreVerification(result.reasons, result.receipt)
        is VerificationResult.Rejected -> showRejected(result.reason)
        is VerificationResult.UnableToVerify -> when (result.reason) {
            VerificationReason.LOCATION_PERMISSION_DENIED -> requestLocationPermission()
            VerificationReason.LOCATION_SERVICES_DISABLED -> openLocationSettings()
            VerificationReason.NETWORK_UNAVAILABLE, VerificationReason.TIMEOUT -> offerRetry()
            else -> applyOfflinePolicy(result.reason)
        }
    }
}
```

`verifyLocation` is main-safe (the work runs on background dispatchers). Concurrent calls are allowed.

### Callback (Java-friendly)

```kotlin
val handle: Cancellable = GeoVerify.verifyLocation { result ->
    // Always called exactly once, on the main thread.
    render(result)
}
// e.g. in onStop()
handle.cancel()
```

```java
Cancellable handle = GeoVerify.verifyLocation(result -> { render(result); return Unit.INSTANCE; });
```

## Handling results

| Result | Meaning | Typical app action |
|---|---|---|
| `Verified(location, receipt)` | Sufficient, consistent evidence under the effective policy | Send `receipt.decisionToken` to your backend; proceed once it confirms |
| `Suspicious(reasons, location?, receipt)` | Evidence conflicts (e.g. VPN plus distant IP location) | Step-up verification, or let your backend decide |
| `Rejected(reason, reasons, receipt)` | Hard security failure or strong manipulation evidence (mock location, invalid attestation, replay) | Deny, without revealing detection details to the user |
| `UnableToVerify(reason, reasons, receipt?)` | Not enough evidence, no network, service down, cancelled. **Not a fraud verdict** | Retry or apply your own offline policy |

`reasons` are in server order, most severe first. `VerificationReason` is an open set: compare with the named
constants and keep a default branch, because new server codes arrive as unknown codes (`reason.code` keeps the
raw string). Local results produced on the device (no server decision) have `receipt == null`:
`SDK_NOT_INITIALIZED`, `CONFIGURATION_INVALID`, `LOCATION_PERMISSION_DENIED`, `LOCATION_SERVICES_DISABLED`,
`NETWORK_UNAVAILABLE`, `SERVICE_UNAVAILABLE`, `RATE_LIMITED`, `TIMEOUT`, `CANCELLED`, `INTERNAL_ERROR`.

### Forward the decision token to your backend

The on-device decision is a convenience; a tampered app can display anything. It cannot forge the token.

```kotlin
result.receipt?.let { receipt ->
    myApi.confirmLocation(verificationId = receipt.verificationId, decisionToken = receipt.decisionToken)
}
```

On your backend, verify the compact JWS (`alg: EdDSA`) against the JWKS at `GET /v1/keys`, check `aud` (your
tenant), `exp`, that `jti` was not seen before, that `lvl` is the level this action needs (the app picks the
requested level, so a tampered app can ask for less; or set `minimumLevel` for the app on the backend), that `asr`
is `attested` for anything valuable and, if you bind verifications to your user (below), `ctx` and `subj`; then
read `dec`, `rsn` and `loc`. Alternatively call `GET /v1/verifications/{verificationId}` with
your secret key (`sk_…`, which must never be in the app). Only then unlock value. `VerificationReceipt.toString()` redacts the token; do not log it yourself.

## Binding a verification to your user

On its own, a decision token says that *a* device passed at that place and time, not *whose* session it was
for: someone who is physically at the location could hand their token to another account. Bind each
verification to the signed-in user so your backend can refuse such a transplanted token.

Your backend issues, per verification attempt, a one-time `context` (for example 32 random bytes, base64url)
stored with the user's session, plus the account's `subject`: an opaque, stable handle such as
`base64url(HMAC-SHA256(serverSecret, userId))`. Never pass a raw user ID, email address or phone number. The app
hands both to the SDK:

```kotlin
val binding = myApi.startLocationCheck() // { context, subject } issued by your backend for this session
val result = GeoVerify.verifyLocation(
    VerificationOptions(timeoutMillis = 15_000, context = binding.context, subject = binding.subject),
)
result.receipt?.let { myApi.confirmLocation(it.verificationId, it.decisionToken) }
```

The SDK sends them with the challenge request, and the signed decision token carries them as `ctx` and `subj`
(the backend also keeps account-level history by `subject`). After verifying the token as described above, your
backend accepts it only if:

- `ctx` equals the one-time value it issued for **this** session and has not been used yet; it then marks the
  value used;
- `subj` equals the handle of the signed-in user.

Each value must match `[A-Za-z0-9._~:-]{1,128}`; otherwise the SDK returns `UnableToVerify(CONFIGURATION_INVALID)`
without contacting the backend. If your tenant requires a context and none is passed, the backend refuses the
challenge (`context_required`) and the SDK returns `UnableToVerify(CONFIGURATION_INVALID)` as well. Binding does
not change what the device shows: the on-device decision stays display-only.

## What the SDK does during a verification

1. Checks permission and the location setting locally.
2. `POST /v1/challenges` (with your `context` and `subject`, when set) → a single-use challenge (nonce, ~120 s
   TTL) and the collection **policy** (remote configuration: accuracy, timeouts, which collectors run, whether
   attestation is required).
3. Collects concurrently, only for the duration of this verification:
   - **Location**: Fused Location Provider (or LocationManager GPS + network providers without Google Play
     services), until `max_fixes`, or the newest fix is within `desired_accuracy_m` (≥ 2 fixes, or 1 after 3 s), or
     `timeout_ms`. Stale fixes are dropped. Mock flags (`isMock` / `isFromMockProvider`) are reported, not judged.
   - **Local anomalies**: time regression, impossible jumps (> 340 m/s beyond accuracy radii), future fixes,
     duplicate fixes.
   - **Integrity indicators**: `su`, Magisk artefacts, test-keys, debuggable/insecure build properties, emulator
     build properties, Frida/Xposed artefacts, attached debugger.
   - **Network**: connection type, VPN transport, proxy configured, carrier network country.
   - **Motion**: accelerometer and gyroscope magnitude mean/standard deviation over a short window.
   - **Radio** (only when the policy enables it): cached Wi-Fi scan results and cell info, see
     [Radio environment](#radio-environment-wi-fi-and-cells).
4. Serialises the evidence once, computes `request_hash` over those bytes, obtains a Play Integrity token bound to it.
5. `POST /v1/verifications`; retries the **identical** body up to twice on connection errors or 5xx (the challenge
   makes it idempotent). An expired challenge restarts the flow once.

All location and sensor listeners are removed when the verification finishes, fails, times out or is cancelled.
There is no background collection.

## Devices without Google Play services (reduced assurance)

The SDK works on devices without GMS (and on GMS too old for the client libraries): location comes from the
platform `LocationManager`, and the submission carries `attestation: none / play_services_unavailable`.
The backend treats this as **unattested** (reduced assurance): at the `STANDARD` level such a device is at best
`Suspicious(ATTESTATION_UNAVAILABLE)`, unless your tenant allows unattested results; at `HIGH` it gets
`UnableToVerify(ATTESTATION_UNAVAILABLE)`. This is never a fraud verdict.
Decide per use case whether unattested results are acceptable; the decision token's `asr` claim tells your
backend which it was.

## Cancellation

| API | On cancel |
|---|---|
| `suspend fun verifyLocation` | Cancelling the calling coroutine throws `CancellationException` (Kotlin convention). Do not catch and ignore it |
| Callback `verifyLocation { }` | `handle.cancel()` → the callback runs **once** with `UnableToVerify(CANCELLED)`; calling `cancel()` after delivery does nothing |

Either way, location updates and sensor listeners are released and in-flight HTTP requests are aborted.
The whole call is also bounded by `VerificationOptions.timeoutMillis` (default 15 s) → `UnableToVerify(TIMEOUT)`.

## Platform limitations

- Location fixes need a sky view or Wi-Fi/cell positioning; indoors, cold GPS starts may exceed the policy timeout
  and end in `LOCATION_UNAVAILABLE` (the evidence is still submitted, marked unavailable).
- Approximate-only permission usually fails the accuracy policy (`PRECISE_LOCATION_REQUIRED`).
- Android does not say whether a fix came from an external accessory (`from_accessory` is always null).
- `carrier_country_iso` is the network's country as reported by the SIM's network; null without telephony.
- Speed/bearing accuracies and vertical accuracy are only available on API 26+.
- No public IP, Wi-Fi network names (SSIDs), raw sensor streams, advertising ID or hardware identifiers are
  collected. Access point BSSIDs and cell identities are collected only when the challenge policy enables `radio`
  (above). The install ID is a random UUID kept in no-backup storage, reset on uninstall or "clear data".
- Radio evidence depends on what the system has cached: if no app or system service scanned for Wi-Fi recently,
  the list may be short, stale (see each item's `age_ms`) or empty.
- The integrity probes do not query the package list (no `QUERY_ALL_PACKAGES`).

## Security notes

- **Play Integrity ≠ physical location proof.** It attests that a genuine, unmodified app runs on a device that
  passes Google's integrity checks. A genuine device can still lie about where it is (e.g. via a rooted-but-hidden
  setup or external GPS spoofing hardware).
- **`isMock` is not sufficient alone.** Mock flags are trivially hidden on rooted devices and by some spoofing
  tools; the backend correlates fixes, movement, network and history instead of trusting one flag.
- **Root, emulator and hooking checks are supplementary.** They only raise risk; their absence proves nothing,
  and tools such as Magisk DenyList/Shamiko or renamed Frida gadgets hide them. The SDK never turns them into a
  verdict on the device. **Stronger protection is coming soon, not yet available:** Key Attestation of the
  bootloader and verified-boot state, checked by the backend, plus native-code checks that hooks cannot hide
  ([protocol §6.2](../docs/protocol.md#stronger-device-integrity-protection-coming-soon-not-yet-available)).
  Until then, require Play Integrity's `strong` verdict for high-value flows.
- **Unavailable is not negative.** Missing evidence (no permission, no sensors, no Play services) is reported as
  unavailable with a reason, never as fraud.
- **Client key, not secrets.** The client key (`pk_…`) is a public identifier. The SDK refuses secret keys
  (`sk_…`); keep them on your backend.
- **Transport.** HTTPS only (platform trust store), no redirects followed, cleartext only to loopback for
  development. Evidence is bound to a single-use, short-lived challenge; replays are rejected by the backend.
- **Trust the backend, not the device.** Never unlock value because the app *displayed* `Verified`.

## Development

```sh
./gradlew :geoverify:testDebugUnitTest       # JVM unit tests, no device needed
./gradlew :geoverify:assembleRelease         # release AAR in geoverify/build/outputs/aar/
```

Unit tests read the shared cross-platform fixtures in `../test-vectors/` (binding hashes, evidence samples), so
the Android SDK stays byte-compatible with the iOS SDK and the backend. Internals are organised by module under
`com.geoverify.sdk.internal`: `core`, `configuration`, `location`, `integrity`, `attestation`, `network`,
`sensor`, `antispoofing`, `evidence`, `transport`. Everything outside `com.geoverify.sdk` (top level) is internal
and may change in any release.

## License

[PolyForm Noncommercial License 1.0.0](../LICENSE.md): free for noncommercial use, and a commercial
licence is needed to ship the SDK in a commercial app. If you distribute an app that contains the
SDK, include the licence terms (or their URL) and the `Required Notice:` line from `LICENSE.md`. See
[Licensing](../README.md#licensing).
