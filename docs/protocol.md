# GeoVerify Verification Protocol v1

Status: **v1 draft**. This is the wire contract between the mobile SDKs and the
verification backend. The iOS SDK, the Android SDK and the backend each
implement it independently; `test-vectors/` holds the shared fixtures that keep
them in agreement.

Conventions used everywhere in this protocol:

- JSON keys are `snake_case`. Bodies are UTF-8 JSON (`Content-Type: application/json`).
- **base64url** means RFC 4648 §5 *without* padding. Receivers accept padded input.
- Times are integer **milliseconds since the Unix epoch**, suffixed `_ms`.
  Durations are integer milliseconds, also suffixed `_ms`.
- Distances are metres (`_m`), speeds metres per second (`_mps`), angles degrees (`_deg`).
- An absent optional field and an explicit `null` mean the same thing: *unknown*.
  `false` is never used to mean unknown.
- Unknown JSON fields **must be ignored** by every receiver (forward compatibility
  within a major version).

## 1. Actors and credentials

| Credential | Held by | Secret? | Used for |
|---|---|---|---|
| Client key `pk_…` | Mobile app (inside the SDK config) | **No**. It identifies the tenant and app; treat it like a public ID | `X-GeoVerify-Client-Key` header on every SDK call |
| Secret key `sk_…` | Customer backend only | **Yes**. It never ships in an app | `Authorization: Bearer sk_…` on server-to-server calls |
| Decision-token signing key | Verification backend only | Yes | Signs `decision_token`; public half is served at `/v1/keys` |

The backend stores only SHA-256 hashes of secret keys.

## 2. Flow

```
App            SDK                                  Backend
 |  verify()    |                                      |
 |------------->| POST /v1/challenges                  |
 |              |------------------------------------->|  nonce = CSPRNG(32 bytes), TTL 120 s
 |              |<-------------------------------------|  { challenge_id, nonce, policy }
 |              | collect location, integrity,         |
 |              | network, motion  -> evidence bytes E |
 |              | request_hash = H(challenge, nonce, E)|
 |              | attestation bound to request_hash    |
 |              | POST /v1/verifications               |
 |              |------------------------------------->|  consume challenge (single use)
 |              |                                      |  verify attestation + binding
 |              |                                      |  risk engine -> decision
 |              |<-------------------------------------|  { decision, reasons, decision_token }
 |<-------------| VerificationResult                   |
 |  forward decision_token to the customer backend, which verifies it (JWKS) |
```

The decision the app sees is a convenience. **Business actions must be gated on
the customer backend**, after it verifies `decision_token` or calls
`GET /v1/verifications/{id}` with its secret key. A tampered app can show itself
any result it likes; it cannot forge a signed token.

## 3. Request binding

All three implementations must produce byte-identical hashes for the same input
(see `test-vectors/binding-v1.json`).

```
evidence_bytes = the exact UTF-8 JSON bytes of the Evidence document (§6)
evidence_hash  = SHA-256(evidence_bytes)

request_hash   = SHA-256( "GEOVERIFY-BIND-V1" || 0x00 ||
                          UTF8(challenge_id)  || 0x00 ||
                          nonce_bytes          ||          # base64url-decoded nonce, 32 bytes
                          evidence_hash )                  # 32 raw bytes
```

The SDK serialises the evidence **once** and sends those exact bytes, base64url
encoded, in the `evidence` field. The backend hashes the decoded bytes before it
parses them, so no JSON canonicalisation is needed and key order does not matter.

How each attestation provider carries `request_hash`:

| Provider | Binding |
|---|---|
| `apple_app_attest` | `clientDataHash` argument of `DCAppAttestService.generateAssertion` = the 32 raw bytes of `request_hash` |
| `play_integrity` | `StandardIntegrityTokenRequest.setRequestHash(base64url(request_hash))` (43 characters) |

App Attest key registration (§5) uses its own hash:

```
registration_hash = SHA-256( "GEOVERIFY-ATTEST-V1" || 0x00 ||
                             UTF8(challenge_id)    || 0x00 ||
                             nonce_bytes           ||
                             UTF8(key_id) )        # key_id exactly as sent in the request
```

and passes it as `clientDataHash` to `DCAppAttestService.attestKey`.

## 4. `POST /v1/challenges`

Headers: `X-GeoVerify-Client-Key`.

```json
{
  "purpose": "verification",
  "platform": "ios",
  "app_id": "com.example.app",
  "install_id": "4f9c2b8e-3a51-4d0e-9a57-2f1b0c7d5e61",
  "sdk_version": "0.1.0",
  "verification_level": "standard",
  "context": "sess_9f2c7d1e",
  "subject": "u_Jk3xWc1Zs8n4Q"
}
```

| Field | Rules |
|---|---|
| `purpose` | `verification` or `app_attest_registration` |
| `platform` | `ios` or `android`; must be allowed for the tenant |
| `app_id` | iOS bundle ID / Android package name; must be registered for the tenant |
| `install_id` | Random UUID the SDK generates once per install and keeps (Keychain / no-backup storage). Not a hardware identifier |
| `verification_level` | `standard` or `high`. **Can only raise** the configured minimum; the effective level is `max(requested, tenant minimumLevel, app minimumLevel)`. It is the `lvl` claim of the decision token, which the customer's backend checks |
| `context` | Optional, verification challenges only. A one-time value the **customer's backend** issued for the user's session, passed through the app. Echoed as the `ctx` claim. 1–128 characters of `A–Z a–z 0–9 . _ ~ : -`. Opaque to GeoVerify |
| `subject` | Optional, verification challenges only. A stable, opaque handle of the customer's account (e.g. `base64url(HMAC-SHA256(key, user_id))`), never a raw identifier. Echoed as `subj`. The backend keeps verification history and attestation state per subject (docs/privacy.md) **only when the subject is bound**: the `context` was registered with this subject through `POST /v1/verification-contexts` (§4.1). A subject the app sends on its own is echoed but touches no account state, because anyone can name someone else's handle (docs/threat-model.md T5). Same format as `context` |

`201 Created`:

```json
{
  "challenge_id": "chl_9GmB0yq2lJk3xWc1Zs8n4Q",
  "nonce": "q3B6c0b9tV7x8m0Qe1Yk2Jr4Lw5Pz6Nu7Ad8Sf9Gh0I",
  "issued_at_ms": 1795700000000,
  "expires_at_ms": 1795700120000,
  "policy": {
    "verification_level": "standard",
    "attestation": "preferred",
    "location": { "desired_accuracy_m": 100, "timeout_ms": 8000, "max_fix_age_ms": 30000, "max_fixes": 3 },
    "motion":   { "enabled": true, "window_ms": 1000, "sample_rate_hz": 50 },
    "network":  { "enabled": true },
    "integrity_checks": { "enabled": true },
    "device_check": { "enabled": false },
    "radio": { "enabled": true, "max_wifi": 20, "max_cells": 8 }
  }
}
```

- `policy` is the **remote configuration**: the SDK uses it in place of its local
  defaults for this verification. Operators can tighten collection without an app release.
- `policy.attestation`: `required`, `preferred` or `disabled`. With `disabled` the SDK
  sends `provider: "none"`, `unavailable_reason: "disabled_by_policy"`.
- `policy.device_check` (added with schema 1.1): `true` only for iOS apps whose tenant configuration
  opts into DeviceCheck device flags. The SDK then adds a `device_check` section to the evidence
  (§6.3). Absent or malformed means disabled; Android ignores it.
- `policy.radio` (added with schema 1.2): when `enabled` is `true`, the SDK adds a `radio` section
  with nearby Wi-Fi access points and cell towers (§6.4), at most `max_wifi` (1–50) and
  `max_cells` (1–16) of each. The backend enables it only when it can use it (a radio locator is
  configured, docs/backend.md) and the tenant's policy does not turn it off. Absent or malformed
  means disabled, and the SDK then sends `"radio": { "status": "not_requested" }`.
- A challenge is **single use** and expires after `expires_at_ms` (server clock, default 120 s).
- Errors: `400 invalid_request`, `400 context_required` (the tenant has `requireContext` and the
  verification challenge has no `context`; the SDKs report `CONFIGURATION_INVALID`),
  `400 subject_mismatch` (the `context` was registered with a different `subject`),
  `401 invalid_client_key`, `403 app_not_allowed`, `409 context_already_used` (another install
  already claimed this registered `context`), `429 rate_limited` (per IP or IPv6 /64, per install
  ID, and an optional tenant-wide valve).

### 4.1 `POST /v1/verification-contexts` (customer backend, secret key)

The customer's backend starts each verification by registering the one-time `context` it hands to
the app, together with the signed-in account's `subject`:

```http
POST /v1/verification-contexts
Authorization: Bearer sk_…

{ "context": "sess_9f2c:checkout-1", "subject": "u_Jk3xWc1Zs8n4Q" }
```

`201 Created` → `{ "context": "…", "subject": "…", "expires_at_ms": 1795700600000 }`.

- `context` is required, `subject` optional; both use the challenge's format. Use a fresh context
  per verification: `409 context_already_registered` while one is live.
- The registration lasts 10 minutes. The first install whose challenge names the context claims
  it; the same install may name it again (an SDK restart after `CHALLENGE_EXPIRED`), any other
  gets `409 context_already_used`. After expiry the context behaves like an unregistered one.
- A challenge naming a registered context takes the subject from the registration and binds it:
  only then does the backend read and write account history and attestation state for it.
- Errors: `400 invalid_request`, `401 invalid_secret_key`, `409`, `429` (per tenant,
  `rateLimits.verificationContextsPerMinutePerTenant`, and a server-wide cap on live
  registrations).
- Unregistered contexts keep working as before (echoed as `ctx`), so this is opt-in; it is what
  makes account-level history safe to use.

## 5. `POST /v1/attestations/apple` (App Attest key registration)

Called once per install, before the first assertion, with a challenge whose
`purpose` was `app_attest_registration`.

```json
{
  "challenge_id": "chl_…",
  "key_id": "<keyId string exactly as returned by DCAppAttestService.generateKey>",
  "attestation_object": "<base64url of the attestation object>"
}
```

The backend verifies, per Apple's documentation:

1. `x5c` chains to the Apple App Attestation Root CA (configured on the backend).
2. The nonce extension (OID `1.2.840.113635.100.8.2`) equals `SHA-256(authData || registration_hash)`.
3. `SHA-256(leaf public key, uncompressed X9.62 point)` equals the decoded `key_id` and the credential ID in `authData`.
4. `rpIdHash` equals `SHA-256("<TEAM_ID>.<bundle_id>")`.
5. `signCount` is 0, and `aaguid` matches the tenant's configured environment (`appattestdevelop` or `appattest\0\0\0\0\0\0\0`).
6. `attStmt.receipt` is present (Apple always includes it). It is outside the signed nonce, so it is
   not trusted: it is only exchanged with Apple for receipts carrying the fraud risk metric, and a
   key whose receipt Apple never accepts is scored after 72 hours (docs/threat-model.md T19).

`201 Created` → `{ "key_id": "…", "status": "registered" }`.
`400 attestation_invalid` → the SDK discards the key and generates a new one next time.
The challenge is consumed whatever the outcome.

## 6. Evidence document (schema 1.2)

Formal definition: [`schema/evidence-v1.schema.json`](../schema/evidence-v1.schema.json).
Samples: `test-vectors/evidence/`.

```json
{
  "schema_version": "1.2",
  "challenge_id": "chl_…",
  "platform": "ios",
  "sdk": { "name": "geoverify-ios", "version": "0.1.0" },
  "app": { "app_id": "com.example.app", "app_version": "1.4.0 (87)" },
  "device": {
    "install_id": "4f9c2b8e-…",
    "os_name": "iOS", "os_version": "18.1", "model": "iPhone15,2",
    "utc_offset_minutes": 420
  },
  "collected_at_ms": 1795700002500,
  "collection_duration_ms": 1830,
  "location": {
    "status": "collected",
    "permission": "precise",
    "fixes": [
      {
        "latitude": 21.028511, "longitude": 105.854165,
        "horizontal_accuracy_m": 8.0,
        "altitude_m": 14.2, "vertical_accuracy_m": 3.0,
        "speed_mps": 0.0, "speed_accuracy_mps": 0.4,
        "course_deg": null, "course_accuracy_deg": null,
        "timestamp_ms": 1795700002100, "age_ms": 400,
        "provider": "core_location",
        "simulated": false, "from_accessory": false
      }
    ],
    "local_anomalies": []
  },
  "integrity": { "status": "collected", "indicators": [] },
  "network": {
    "status": "collected", "connection_type": "wifi",
    "vpn_active": false, "proxy_configured": false, "carrier_country_iso": null
  },
  "motion": {
    "status": "collected", "window_ms": 1000, "sample_count": 50,
    "accel_magnitude_mean": 9.807, "accel_magnitude_stddev": 0.021,
    "gyro_magnitude_mean": 0.004, "gyro_magnitude_stddev": 0.002
  },
  "device_check": { "status": "not_requested" },
  "radio": {
    "status": "collected",
    "wifi": [ { "bssid": "00:00:5e:00:53:01", "rssi_dbm": null, "frequency_mhz": null, "connected": true, "age_ms": null } ],
    "cells": []
  }
}
```

### Section status

Every evidence section (`location`, `integrity`, `network`, `motion`, `device_check`, `radio`) has a
`status`:

| `status` | Meaning |
|---|---|
| `collected` | The SDK ran the collector and the section's fields are populated |
| `unavailable` | The collector could not run or failed. `reason` says why |
| `not_requested` | Policy disabled this collector |

An absent optional section is the same as `not_requested`. **Unavailable is not
negative evidence**: the risk engine never treats missing data as manipulation.

`reason` values: `permission_denied`, `services_disabled`, `timeout`,
`unsupported`, `restricted`, `error`.

### Fields

| Path | Type | Notes |
|---|---|---|
| `location.permission` | `precise` · `approximate` · `denied` · `not_determined` · `restricted` · `unknown` | iOS: authorization + `accuracyAuthorization`; Android: FINE vs COARSE granted |
| `location.fixes[]` | 1–20 fixes when `collected`, oldest first | |
| `…latitude` / `longitude` | number, [-90, 90] / [-180, 180] | |
| `…horizontal_accuracy_m` | number > 0 | Fixes with invalid accuracy (iOS < 0) are dropped by the SDK, not sent |
| `…altitude_m`, `vertical_accuracy_m` | number or null | null when vertical accuracy is invalid |
| `…speed_mps`, `speed_accuracy_mps` | number ≥ 0 or null | iOS `speed < 0` → null; Android `hasSpeed() == false` → null |
| `…course_deg`, `course_accuracy_deg` | [0, 360) or null | iOS `course < 0` → null; Android `hasBearing() == false` → null |
| `…timestamp_ms` | integer | The fix's own wall-clock timestamp |
| `…age_ms` | integer | Age of the fix at `collected_at_ms`. Android: from `elapsedRealtimeNanos` (monotonic); iOS: `Date.now - location.timestamp` |
| `…provider` | `core_location` · `fused` · `gps` · `network` · `passive` · `unknown` | |
| `…simulated` | bool or null | iOS 15+: `sourceInformation.isSimulatedBySoftware`; Android 31+: `isMock`, older: `isFromMockProvider`. null when the OS does not say |
| `…from_accessory` | bool or null | iOS `sourceInformation.isProducedByAccessory`; Android always null |
| `location.local_anomalies` | string[] | Supplementary SDK-side findings, see §6.1. The backend recomputes everything it relies on |
| `integrity.indicators` | string[] (≤ 50) | Codes from §6.2. Empty with `collected` means the checks ran and found nothing, which is not proof of integrity |
| `network.connection_type` | `wifi` · `cellular` · `ethernet` · `none` · `other` · `unknown` | |
| `network.vpn_active`, `proxy_configured` | bool or null | Device-side heuristics only |
| `network.carrier_country_iso` | 2-letter lowercase or null | Android `TelephonyManager.networkCountryIso`; iOS null (no reliable API) |
| `motion.*` | numbers | Aggregates only (no raw samples): magnitude mean and standard deviation of accelerometer (m/s², gravity included) and gyroscope (rad/s) |

**No public IP from the client.** The backend uses the connection's source address
(behind configured trusted proxies only). Wi-Fi BSSIDs and cell identities are collected only
when the challenge policy asks for them (§6.4), to check the location against the radio
environment; Wi-Fi network names (SSIDs) and raw sensor streams are never collected (privacy,
§13 of AGENT.md).

### 6.1 Local anomaly codes

`fix_time_regression` (a fix's timestamp is earlier than the previous fix),
`fix_jump` (consecutive fixes imply > 340 m/s beyond their accuracy radii),
`future_fix` (fix timestamp more than 5 s after `collected_at_ms`),
`duplicate_fixes` (≥ 3 fixes with bit-identical coordinates and accuracy).

### 6.2 Integrity indicator codes

Format `<category>.<name>`, category one of `root`, `jailbreak`, `emulator`,
`hooking`, `debugger`, `tamper`. v1 codes:

| Code | Platform | Signal |
|---|---|---|
| `root.su_binary` | Android | `su` found in a standard path |
| `root.magisk` | Android | Magisk artefacts present |
| `root.test_keys` | Android | `Build.TAGS` contains `test-keys` |
| `root.dangerous_props` | Android | `ro.debuggable=1` or `ro.secure=0` |
| `jailbreak.suspicious_files` | iOS | Known jailbreak paths exist (Cydia, Sileo, `/bin/bash`, `/usr/sbin/sshd`, `/etc/apt`, `/private/var/lib/apt`, `/var/jb`) |
| `jailbreak.sandbox_writable` | iOS | A write outside the app sandbox succeeded |
| `jailbreak.injected_library` | iOS | A loaded dylib name matches a known injection framework (MobileSubstrate, libhooker, substitute, TweakInject, ElleKit) |
| `emulator.simulator` | iOS | Running in the iOS Simulator |
| `emulator.build_props` | Android | Build fingerprint/model/hardware match emulator patterns (goldfish, ranchu, sdk_gphone, generic) |
| `hooking.frida` | both | Frida artefacts (`frida-agent`/`gadget` in loaded images or `/proc/self/maps`) |
| `hooking.xposed` | Android | Xposed/LSPosed classes loadable |
| `debugger.attached` | both | iOS `P_TRACED` via `sysctl`; Android `Debug.isDebuggerConnected()` |

Every indicator is **supplementary**: it raises risk, never proves integrity, and a
capable attacker can hide it. Hardware-backed attestation (§7) is the primary
integrity signal.

#### Stronger device-integrity protection: coming soon (not yet available)

The checks above look for well-known traces (files, build properties, library names). Current
hiding tools defeat them: Magisk DenyList and Shamiko on Android, and rootless jailbreaks
(Dopamine, palera1n) with hiding tweaks on iOS. On iOS they are the only jailbreak signal, since
App Attest does not see the OS state. Stronger protection is planned. **None of it ships today,
and none of the codes or fields below are sent yet.**

| Planned | Platform | What it adds |
|---|---|---|
| Android Key Attestation, verified by the backend | Android | The SDK creates a hardware-backed key bound to the challenge and sends its certificate chain. The backend checks the chain against Google's hardware attestation roots and the revocation list, then reads the device's own report of whether the **bootloader is locked** and the **boot is verified**. An unlocked bootloader then shows up even when every root trace is hidden. This adds an attestation field in a new minor schema version; older backends ignore it |
| Harder-to-hide on-device checks | both | Android: file checks done in native code through direct system calls, so hooked Java and libc calls cannot hide them; Zygisk and LSPosed traces; mount-namespace inconsistencies; SELinux not enforcing. iOS: a sandbox `fork()` test, suspicious symbolic links in system paths, and a wider list of tweak loaders and injected libraries. New indicator codes in the existing `root.` / `jailbreak.` / `hooking.` categories, which current backends already accept |
| Optional in-app protection (RASP) adapter | both | An integration point so an app that already uses a runtime-protection product (for example freeRASP, Guardsquare or Promon) can pass its findings into the evidence as indicator codes. The GeoVerify SDKs themselves stay free of third-party dependencies |

The new signals add risk like today's indicators (AGENT.md §18: never treat jailbreak detection as
absolute), and only Key Attestation is hardware-backed. Each will be tested on real rooted and
jailbroken devices with hiding tools enabled before release (docs/testing.md, device lab).
Until then, on Android require Play Integrity's `strong` verdict for high-value flows; on iOS
rely on the App Attest risk metric, DeviceCheck flags and the cross-checks (Wi-Fi/cell, IP,
history, clock).

### 6.3 DeviceCheck token (schema 1.1, iOS)

Schema 1.1 adds one optional top-level section. Both SDKs now emit schema 1.2 (§6.4), which
includes it; the backend accepts every 1.x document (§11).

```json
"device_check": { "status": "collected", "token": "<DCDevice.current.generateToken(), standard base64>" }
"device_check": { "status": "unavailable", "reason": "unsupported" }
"device_check": { "status": "not_requested" }
```

- Sent only when the challenge policy enables `device_check`. `unsupported` when
  `DCDevice.current.isSupported` is false (the Simulator); `timeout` after 3 s; `error` otherwise.
- The token is opaque and Apple-encrypted. The backend forwards it to Apple's DeviceCheck API to
  read or set the tenant's per-device bits, and never stores or logs it. It is part of the evidence
  bytes, so the request hash and the App Attest assertion cover it like everything else.
- A `collected` section without a token, or a token that is not base64 (≤ 16384 characters), is
  `MALFORMED_EVIDENCE`. A missing token is never negative evidence.

### 6.4 Radio environment (schema 1.2)

The Wi-Fi access points and cell towers the device can see. Their known positions are an
independent estimate of where the device is, which the backend compares with the GPS fix
(rule `radio.location_mismatch`, docs/risk-engine.md). Sent only when the challenge policy enables
`radio` (§4); both SDKs emit `"schema_version": "1.2"` and always include the section, as
`not_requested` when the policy does not ask for it.

```json
"radio": {
  "status": "collected",
  "wifi": [
    { "bssid": "00:00:5e:00:53:01", "rssi_dbm": -52, "frequency_mhz": 5180, "connected": false, "age_ms": 2100 }
  ],
  "cells": [
    { "type": "lte", "mcc": "452", "mnc": "04", "area_code": 12501, "cell_id": 26918913, "pci": 278,
      "signal_dbm": -97, "timing_advance": 4, "registered": true, "age_ms": 900 }
  ]
}
"radio": { "status": "unavailable", "reason": "permission_denied" }
"radio": { "status": "not_requested" }
```

| Path | Type | Notes |
|---|---|---|
| `wifi[]` | 0–50 items, connected first, then strongest first | Empty: none visible (or, on iOS, not on Wi-Fi). Never negative evidence |
| `…bssid` | `^[0-9a-f]{2}(:[0-9a-f]{2}){5}$` | Lowercase, two digits per octet (iOS can report `a:2b:…`; the SDK pads it) |
| `…rssi_dbm` | integer −127…0 or null | iOS: null |
| `…frequency_mhz` | integer 2000–8000 or null | iOS: null |
| `…connected` | bool | The access point the device is associated with |
| `…age_ms` | integer ≥ 0 or null | Age of the scan result at `collected_at_ms` (Android `ScanResult.timestamp`); iOS null |
| `cells[]` | 0–16 items, registered first, then strongest first | Always empty on iOS (no API exposes cell identity) |
| `…type` | `gsm` · `wcdma` · `tdscdma` · `lte` · `nr` | CDMA cells are not reported |
| `…mcc`, `mnc` | strings `^[0-9]{3}$`, `^[0-9]{2,3}$`, or null | Kept as strings: MNC `04` and `004` differ |
| `…area_code` | integer 0–16777215 or null | LAC (GSM, WCDMA, TD-SCDMA) or TAC (LTE, NR) |
| `…cell_id` | integer 0–68719476735 or null | CID, UTRAN CI, LTE ECI or NR NCI. Neighbour cells often have only `pci` |
| `…pci` | integer 0–1007 or null | Physical cell ID (LTE, NR) or PSC (WCDMA) |
| `…signal_dbm` | integer −160…0 or null | |
| `…timing_advance` | integer 0–4000 or null | |
| `…registered` | bool | The serving cell |
| `…age_ms` | integer ≥ 0 or null | Age of the cell info at `collected_at_ms` |

Android values the platform reports as unavailable (`CellInfo.UNAVAILABLE`) are null.

**What the SDKs collect, and what they leave out:**

- **Android:** the system's cached Wi-Fi scan results (`WifiManager.getScanResults()`; the SDK
  never starts a scan) plus the connected access point, and `TelephonyManager` cell info (fresh
  via `requestCellInfoUpdate` on API 29+, bounded to 1.5 s, else `getAllCellInfo()`). Both need
  `ACCESS_FINE_LOCATION`, granted by the app (`permission_denied` otherwise), and location
  services on (`services_disabled`). The SDK declares `ACCESS_WIFI_STATE`.
- **iOS:** the connected access point only (`NEHotspotNetwork.fetchCurrent`), which needs precise
  location and the app's *Access Wi-Fi Information* entitlement. Without either, `wifi` is empty.
- **Never sent:** network names (SSIDs). **Left out:** access points whose SSID ends in `_nomap`
  (the owner's opt-out from location databases), locally administered or multicast BSSIDs
  (randomized addresses and phone hotspots, which move: first octet `& 0x03 ≠ 0`), and the
  placeholder `02:00:00:00:00:00`.
- **Stale cache:** Android drops cached scan results and neighbour cells older than 2 minutes
  (the backend's widest observation window); the connected access point and registered cells are
  kept. Old cached scans could show where the user was earlier, and the backend would ignore them.
- The whole collection is bounded to 2 s (`timeout`). Errors give `unavailable` / `error`.

The backend never stores BSSIDs or cell identities as sent: see docs/privacy.md.

## 7. `POST /v1/verifications`

Headers: `X-GeoVerify-Client-Key`.

```json
{
  "challenge_id": "chl_…",
  "evidence": "<base64url(evidence_bytes)>",
  "attestation": { "provider": "apple_app_attest", "key_id": "…", "assertion": "<base64url>" }
}
```

`attestation` variants:

| `provider` | Fields |
|---|---|
| `apple_app_attest` | `key_id` (as registered), `assertion` (base64url of the CBOR assertion) |
| `play_integrity` | `token` (Standard API integrity token, as returned) |
| `none` | `unavailable_reason`: `unsupported` · `not_configured` · `disabled_by_policy` · `play_services_unavailable` · `key_registration_failed` · `error` |

### Retries and idempotency

The challenge makes a submission idempotent. If the backend receives a submission
for an already-consumed challenge **with the same `request_hash` and attestation
payload**, it returns the original response unchanged. Any other submission for a
consumed challenge is `REJECTED` with `REPLAY_DETECTED`. Such replays, and submissions naming
an unknown challenge or another tenant's (`CHALLENGE_INVALID`), get a signed rejection but are not
stored: `GET /v1/verifications/{id}` answers 404 for them and they are not in the learning
dataset (docs/threat-model.md T17). SDKs may therefore retry
the identical body after a timeout or 5xx response. If the original is still being
evaluated, the identical retry gets `503 verification_in_progress` with `Retry-After: 1`.

App Attest assertion counters must strictly increase per key, so the iOS SDK runs the
assertion-and-submit step of concurrent verifications one at a time (assertion, then the
submission and its retries, under one per-process lock). Play Integrity tokens have no
counter, so Android needs no such lock.

### Response

Every request that names a challenge gets `200 OK` with a decision, including
rejections:

```json
{
  "verification_id": "ver_2xP0b8mQ7rYc4Kd1Lw9fZt",
  "challenge_id": "chl_…",
  "decision": "VERIFIED",
  "reasons": [],
  "assurance": "attested",
  "verification_level": "standard",
  "location": { "latitude": 21.028511, "longitude": 105.854165, "horizontal_accuracy_m": 8.0, "timestamp_ms": 1795700002100 },
  "evaluated_at_ms": 1795700003010,
  "decision_token": "eyJhbGciOiJFZERTQSIsImtpZCI6Ii4uLiJ9.…"
}
```

- `decision`: `VERIFIED` · `SUSPICIOUS` · `REJECTED` · `UNABLE_TO_VERIFY`.
- `reasons`: public reason codes (§8), most severe first. The first one is the primary reason.
- `assurance`: `attested` (attestation verified server-side) or `unattested`. By default an
  unattested result is at best `SUSPICIOUS` (`ATTESTATION_UNAVAILABLE`) at `standard`, unless
  the tenant allows it (policy `unattested: "allow"`), and `UNABLE_TO_VERIFY` at `high`.
- `verification_level`: the effective level (§4); `null` when the challenge was unknown.
- `location`: for `VERIFIED` and `SUSPICIOUS`, the fix the decision applies to (the most
  accurate fix within the policy's maximum age; ties go to the newest). `null` otherwise.
  A `VERIFIED` response always has one (no usable fix cannot be verified).
- `attestation_key_registered`: present, and `false`, only when an `apple_app_attest`
  assertion named a key this backend has no registration for (for example after its key
  store was reset). The iOS SDK then forgets the key and registers a new one on the next
  verification. Nothing else about attestation failures is returned to the device, so the
  response is not an oracle for forging assertions.
- Internal rule IDs and the risk score are **not** returned to the device. The
  customer backend can read them with `GET /v1/verifications/{id}`.

Protocol errors use `{ "error": { "code": "…", "message": "…" } }`:
`400 invalid_request` (envelope unparsable, no `challenge_id`), `401 invalid_client_key`,
`413 payload_too_large` (> 64 KiB), `429 rate_limited` (with `Retry-After`).

### Decision token

`decision_token` is a compact JWS (`alg: EdDSA`, Ed25519, `typ: JWT`, `kid`):

```json
{
  "iss": "geoverify", "aud": "<tenant_id>", "sub": "ver_…", "jti": "ver_…",
  "iat": 1795700003, "exp": 1795700603,
  "chl": "chl_…", "dec": "VERIFIED", "rsn": [],
  "asr": "attested", "plt": "ios", "app": "com.example.app",
  "lvl": "standard", "ctx": "sess_9f2c7d1e", "subj": "u_Jk3xWc1Zs8n4Q",
  "loc": { "lat": 21.028511, "lon": 105.854165, "acc": 8.0, "ts": 1795700002100 }
}
```

`lvl` is the effective level (`null` if the challenge was unknown); `ctx` and `subj` are the
challenge's `context` and `subject`, `null` when absent.

The customer backend verifies the signature against `GET /v1/keys` (JWKS), checks
`aud`, `exp`, and that it has not seen `jti` before. Then, before acting on `dec`:

- `lvl` is the level the action needs. The app chooses the requested level, so a tampered
  app can ask for `standard`; setting `minimumLevel` on the tenant or app removes the choice.
- `asr` is `attested` for anything valuable.
- `ctx` equals the one-time value it issued for this user's session, which it then marks
  used; `subj` equals the account's handle. Without this, a token produced by someone at the
  location can be used by another account (docs/threat-model.md T3). The JWKS is served with
`Cache-Control: public, max-age=300`; a verifier that meets a `kid` it does not have
refetches the JWKS once, bypassing its cache, before rejecting the token (this is what
makes key rotation safe).

## 8. Public reason codes

Stable within a major version. SDKs must keep **unknown** codes (preserve the raw
string) and not fail on them.

| Code | Typical decision | Meaning |
|---|---|---|
| `LOCATION_SIMULATED` | REJECTED | The OS flagged the location as mock/simulated |
| `LOCATION_INCONSISTENT` | SUSPICIOUS | Fixes jump, repeat exactly, or carry implausible values |
| `IMPOSSIBLE_TRAVEL` | SUSPICIOUS | Movement since this device's previous verification is physically implausible |
| `NETWORK_LOCATION_MISMATCH` | SUSPICIOUS | IP geolocation is far from the reported location |
| `ANONYMIZING_NETWORK` | SUSPICIOUS | VPN, proxy, Tor or hosting network |
| `DEVICE_INTEGRITY_COMPROMISED` | SUSPICIOUS / REJECTED | Root, jailbreak, emulator or hooking indicators, or a failed device verdict |
| `APP_INTEGRITY_FAILED` | REJECTED | Attestation invalid, or the app is not recognised |
| `CLOCK_INCONSISTENT` | SUSPICIOUS | Device and fix clocks disagree with each other or with the server |
| `SENSOR_INCONSISTENT` | SUSPICIOUS | Motion data contradicts the location timeline or looks synthetic |
| `CHALLENGE_INVALID` | REJECTED | Unknown challenge, or it belongs to another tenant, app or platform |
| `CHALLENGE_EXPIRED` | REJECTED | The challenge expired before submission |
| `REPLAY_DETECTED` | REJECTED | The challenge or attestation was already used |
| `MALFORMED_EVIDENCE` | REJECTED | The evidence failed schema validation or its binding |
| `ATTESTATION_UNAVAILABLE` | UNABLE_TO_VERIFY | Policy requires attestation and the device could not provide it |
| `LOCATION_UNAVAILABLE` | UNABLE_TO_VERIFY | No usable fix |
| `LOCATION_PERMISSION_DENIED` | UNABLE_TO_VERIFY | The user denied location access |
| `LOCATION_SERVICES_DISABLED` | UNABLE_TO_VERIFY | Location services are off |
| `PRECISE_LOCATION_REQUIRED` | UNABLE_TO_VERIFY | Only approximate location was granted, and it is not accurate enough |
| `LOCATION_ACCURACY_INSUFFICIENT` | UNABLE_TO_VERIFY | Best fix is less accurate than the policy allows |
| `LOCATION_STALE` | UNABLE_TO_VERIFY | Newest fix is older than the policy allows |
| `DEVICE_REPUTATION_RISK` | SUSPICIOUS | Apple-sourced device reputation (iOS): the device was flagged through DeviceCheck after an earlier hard-fraud rejection, or its App Attest risk metric is high (many keys attested on it in 30 days) |

SDK-only codes, used for `UNABLE_TO_VERIFY` results produced **without** a server decision
(no receipt): `SDK_NOT_INITIALIZED`, `CONFIGURATION_INVALID`, `NETWORK_UNAVAILABLE`,
`TIMEOUT`, `SERVICE_UNAVAILABLE`, `RATE_LIMITED`, `CANCELLED`, `INTERNAL_ERROR`.
Location permission/services codes above may also be produced locally, in which
case the SDK does not contact the backend.

## 9. Server-to-server API

- `GET /v1/verifications/{verification_id}` with `Authorization: Bearer sk_…` →
  the full record: decision, public reasons, `risk_score` (0–100), triggered
  `signals` (internal rule IDs with dimension and weight), assurance,
  `verification_level`, `context`, `subject`, timestamps. Unknown-challenge and replay
  rejections are not stored and answer 404 (§7).
- `POST /v1/verification-contexts` with `Authorization: Bearer sk_…` → register a context and
  its account subject before the app verifies (§4.1).
- `POST /v1/outcomes` with `Authorization: Bearer sk_…` → report what you later learned
  about verifications (confirmed fraud, chargebacks, cleared reviews):

  ```json
  { "outcomes": [
      { "verification_id": "ver_…", "label": "fraud", "category": "location_spoofing",
        "source": "chargeback", "observed_at_ms": 1795700000000 }
  ] }
  ```

  `verification_id` is the token's `jti`. `label` is `fraud` or `legitimate` (required).
  `category`, only with `fraud`: `location_spoofing`, `account_sharing`, `device_farm`,
  `payment_fraud`, `promo_abuse`, `other`. `source`: `manual_review`, `chargeback`,
  `user_report`, `automated_rule`, `other` (default). `observed_at_ms`: when you learned it
  (default now; not before the verification, not in the future). 1–100 items per request.
  There is no free-text field, and unknown fields are ignored, never stored.

  `200` → `{ "accepted": 1, "rejected": 0, "results": [ { "index": 0, "verification_id": "ver_…", "status": "accepted" } ] }`.
  Each `status` is `accepted`, `unknown_verification` (not this tenant's, or older than the
  server's event retention) or `invalid` (with `error`). The latest label for a verification
  wins: send a correction the same way, and resending a batch is safe. Errors: `400` for a
  malformed batch, `404 outcomes_disabled` when the server keeps no events, `429` per tenant,
  `503 storage_unavailable` (retry). Labels never change a decision; they are what rules and
  models are measured and retrained on.
- `GET /v1/keys` → JWKS for decision tokens (no auth).
- `GET /healthz` → `{ "status": "ok" }`.

## 10. SDK transport rules

- HTTPS only. A custom base URL may use `http` only for loopback hosts (`localhost`, `127.0.0.1`, `::1`), for local development.
- Challenge request: up to 2 retries on connection error, timeout or 5xx, backoff 500 ms then 1000 ms.
- Verification submission: up to 2 retries of the **identical** body on connection error, timeout or 5xx.
- `429`: no retry; result `UNABLE_TO_VERIFY` / `RATE_LIMITED`.
- Decision `REJECTED` with primary reason `CHALLENGE_EXPIRED`: restart the whole flow **once** (new challenge, fresh evidence).
- Whole call bounded by the caller's timeout (default 15 s) → `TIMEOUT`.
- Headers on every call: `X-GeoVerify-Client-Key`, `X-GeoVerify-SDK: <ios|android>/<version>`, `User-Agent: GeoVerify-<iOS|Android>/<version>`.

## 11. Versioning

- `schema_version` is `MAJOR.MINOR`. A minor bump only adds optional fields; receivers ignore unknown fields.
- The backend accepts every minor version of a supported major version and rejects unknown majors with `MALFORMED_EVIDENCE`.
- The URL prefix `/v1` changes only with an incompatible protocol change.
