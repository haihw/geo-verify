# Sample apps

Two minimal apps that run the whole GeoVerify flow against a backend: one screen with a backend URL
field, a **Verify location** button, and the result (decision, reasons, verification ID, location,
time taken). They are also the starting point for the device lab in
[`docs/testing.md`](../docs/testing.md): real App Attest and Play Integrity have not yet run on hardware.

| | iOS ([`ios/`](ios)) | Android ([`android/`](android)) |
|---|---|---|
| UI | SwiftUI, iOS 15+ | Android Views (no AndroidX), minSdk 24, targetSdk 36 |
| SDK | `sdk-ios` as a local Swift package | `sdk-android`'s `:geoverify` module, built from source |
| App ID | `com.example.geoapp` | `com.example.geoapp` |
| Default backend URL | `http://127.0.0.1:8080` | `http://127.0.0.1:8080` + `adb reverse tcp:8080 tcp:8080` |

Both use the throwaway public client key `pk_test_localdev` of the `demo` tenant in
[`backend/config/dev.json`](../backend/config/dev.json), which registers `com.example.geoapp` for both
platforms. The decision on screen is for display only: a real app forwards the decision token to its
own backend and acts on that ([`docs/sdk-api.md`](../docs/sdk-api.md)).

## 1. Start the backend

```bash
cd backend && npm start
```

It listens on `http://127.0.0.1:8080`. Its static IP table geolocates `127.0.0.1` to Hanoi, so a
simulated fix far from Hanoi adds `NETWORK_LOCATION_MISMATCH`. The commands below simulate
21.0285, 105.8542.

## 2. iOS (Simulator)

Open `samples/ios/GeoApp.xcodeproj` (Xcode 16 or later), pick the **GeoApp** scheme and an iPhone
simulator, and run. Set a location under **Features → Location → Custom Location…**, then tap
**Verify location** and allow location access.

From the command line:

```bash
xcodebuild -project samples/ios/GeoApp.xcodeproj -scheme GeoApp -destination 'generic/platform=iOS Simulator' build
```

```bash
xcrun simctl location booted set 21.0285,105.8542
```

```bash
xcrun simctl privacy booted grant location com.example.geoapp
```

Install the built `GeoApp.app` with `xcrun simctl install booted <path>`, then launch. `-GeoAutoVerify YES`
verifies once on launch, and the result is also logged (subsystem `com.example.geoapp`):

```bash
xcrun simctl launch booted com.example.geoapp -GeoAutoVerify YES
```

What the app sets up, as [`sdk-ios/README.md`](../sdk-ios/README.md) asks:

- `NSLocationWhenInUseUsageDescription` and `NSLocationTemporaryUsageDescriptionDictionary` (purpose key
  `Verification`) in [`ios/Config/Info.plist`](ios/Config/Info.plist). The app requests When-In-Use
  location itself, and temporary precise location when only approximate was granted.
- The App Attest capability in [`ios/Config/GeoApp.entitlements`](ios/Config/GeoApp.entitlements):
  `development` for Debug builds, `production` for Release.
- `NSAllowsLocalNetworking`, for plain http to the local backend.

## 3. Android (emulator)

Open `samples/android` in Android Studio and run the `app` configuration, or:

```bash
cd samples/android && ./gradlew assembleDebug
```

```bash
adb install -r samples/android/app/build/outputs/apk/debug/app-debug.apk
```

Point the emulator's loopback at the backend and give it a fix (longitude first):

```bash
adb reverse tcp:8080 tcp:8080
```

```bash
adb emu geo fix 105.8542 21.0285
```

Launch the app, tap **Verify location** and allow location access. For a scripted run, grant the
permission and pass `autoVerify`; the result is logged under the `GeoVerifySample` tag:

```bash
adb shell pm grant com.example.geoapp android.permission.ACCESS_FINE_LOCATION
```

```bash
adb shell am start -n com.example.geoapp/.MainActivity --ez autoVerify true
```

The app declares `ACCESS_FINE_LOCATION` and `ACCESS_COARSE_LOCATION` and requests them at runtime, as
[`sdk-android/README.md`](../sdk-android/README.md) asks. Debug builds allow cleartext only to
`127.0.0.1` and `localhost` ([`app/src/debug/res/xml/network_security_config.xml`](android/app/src/debug/res/xml/network_security_config.xml));
release builds allow none.

**Why not `http://10.0.2.2:8080`?** The SDK accepts plain http only for loopback hosts (`localhost`,
`127.0.0.1`, `::1`; protocol §10), so with `10.0.2.2` every verification returns
`UNABLE_TO_VERIFY / CONFIGURATION_INVALID` without contacting the backend. `adb reverse` makes the host's
port 8080 appear on the device's own loopback, and works the same for a USB-connected phone.

## What to expect in a simulator or emulator

Neither can produce `VERIFIED`, and that is the anti-spoofing working, not a bug:

| Platform | Decision | Reasons | Why |
|---|---|---|---|
| iOS Simulator | `REJECTED` | `LOCATION_SIMULATED`, `DEVICE_INTEGRITY_COMPROMISED` | Simulator locations are flagged `isSimulatedBySoftware`; the evidence carries `emulator.simulator`; no App Attest |
| Android emulator | `SUSPICIOUS` | `DEVICE_INTEGRITY_COMPROMISED`, `SENSOR_INCONSISTENT` | Emulator build properties; flat accelerometer and gyroscope; no Play Integrity token |

Other results you may see: `UNABLE_TO_VERIFY` with `NETWORK_UNAVAILABLE` (backend not running, or
`adb reverse` missing), `LOCATION_PERMISSION_DENIED`, or `LOCATION_UNAVAILABLE` (no simulated fix).
The screen shows a hint for each.

## Physical devices

Not yet tried on hardware. What each platform needs:

**Android.** Over USB, `adb reverse tcp:8080 tcp:8080` and the default URL work unchanged. For Play
Integrity, build with your Cloud project number
(`./gradlew assembleDebug -Pgeoverify.playIntegrityCloudProjectNumber=123456789012`), and give the backend
`playIntegrityServiceAccountPath` and the signing certificate's SHA-256 in the tenant's
`certificateSha256Digests` ([`docs/backend.md`](../docs/backend.md)). Through `adb reverse` the backend
sees `127.0.0.1`, which dev.json places in Hanoi: elsewhere, expect `NETWORK_LOCATION_MISMATCH` unless you
edit that `ipIntel` range in a copy of the config (`GEOVERIFY_CONFIG=… npm start`).

**iOS.** Copy [`ios/Config/Local.xcconfig.example`](ios/Config/Local.xcconfig.example) to
`ios/Config/Local.xcconfig` and set `DEVELOPMENT_TEAM` (and a bundle ID your team can register, if
`com.example.geoapp` is taken). The tenant must list the same team ID and bundle ID, with
`apple.environment: "development"` for Debug builds, and the backend needs `appleAppAttestRootCaPath`
for App Attest registration. An iPhone cannot reach the Mac's loopback and the SDK refuses plain http to
anything else, so serve the backend over HTTPS on the LAN (`server.tls`, `server.host`) with a
certificate the phone trusts, and enter that `https://` URL in the app.
