# Testing

Three automated suites share one set of fixtures (`test-vectors/`), which is how the
platforms are kept consistent:

| Fixture | Used by | Guarantees |
|---|---|---|
| `binding-v1.json` | backend, iOS, Android | Byte-identical request and registration hashes |
| `evidence/*.json` | backend (validation and decisions), SDKs (encoder shape) | One evidence schema with the same semantics everywhere |
| `decisions-v1.json` | backend | Equivalent evidence gets the same decision whichever platform sent it |

Regenerate the binding vectors with `node test-vectors/generate-binding.mjs` (only when
the binding itself changes, which is a protocol version change).

## Suites

| Suite | Command | Tests |
|---|---|---|
| Backend | `cd backend && npm test` | 221 (protocol, schema, rules, decision vectors, radio evidence, locators and rule, App Attest, App Attest receipts and risk metric, DeviceCheck flags, Apple API clients, Play Integrity, HTTP API, threat-model fixes, rate-limit keys, production preflight, config, event store and features, outcomes API, shadow models, dataset export) |
| iOS SDK | `swift test --package-path sdk-ios` | 195 + 6 interop (Swift Testing, macOS host, fakes for hardware) |
| Android SDK | `cd sdk-android && ./gradlew :geoverify:testDebugUnitTest` | 197 + 6 interop (JUnit, JVM, fakes for hardware) |
| SDK ↔ backend interop | `scripts/interop.sh android\|ios\|all` | 6 per platform |

The interop tests are skipped unless a backend URL is set. `scripts/interop.sh` starts the
backend with `backend/config/dev.json` on port 18080 (`GEOVERIFY_INTEROP_PORT`), runs each
SDK's real orchestrator and HTTP transport against it, and stops it. Only the device
collectors are fakes, so this covers what the unit suites cannot: challenge and policy
parsing, the exact evidence bytes and request binding, decision mapping, and the signed
decision token (its Ed25519 signature is checked against `/v1/keys`, and the record via
`GET /v1/verifications/{id}`). Cases: genuine fix → `VERIFIED`; simulated fix →
`REJECTED LOCATION_SIMULATED`; approximate only → `UNABLE_TO_VERIFY PRECISE_LOCATION_REQUIRED`;
root/jailbreak + hooking indicators → not verified, `DEVICE_INTEGRITY_COMPROMISED`;
`high` level without attestation → `UNABLE_TO_VERIFY ATTESTATION_UNAVAILABLE`; `context` and
`subject` come back as the token's `ctx` and `subj`. The demo tenant in `dev.json` allows
unattested results at `standard` (the JVM and simulators cannot attest), which is why the
genuine fix is `VERIFIED` there; the default policy is covered by the backend tests.

Not covered by any automated suite: real App Attest and Play Integrity tokens, real GPS,
sensors and network APIs, and the SDKs inside a running app (see the device lab below).

## AGENT.md §15 coverage

✅ automated · 🧪 needs the device lab below · ➖ not applicable yet

### Functional

| Case | Where |
|---|---|
| Valid GPS location | ✅ backend `api.test.ts` "a basic location request is verified"; SDK orchestrator happy-path tests |
| Location permission denied | ✅ SDK tests (local result, no network call); backend `decision-vectors` `permission_denied_is_unable` |
| Location services disabled | ✅ SDK tests; backend `rules.test.ts` |
| Poor GPS accuracy | ✅ backend `approximate_only_is_unable`, `location.accuracy_insufficient` |
| Network unavailable | ✅ SDK tests (bounded retries → `NETWORK_UNAVAILABLE`) |
| Unsupported device capabilities | ✅ attestation `unsupported` → at best `SUSPICIOUS` (standard; `VERIFIED` with reduced assurance if the tenant allows it) / `UNABLE_TO_VERIFY` (high); our own provider outage is not held against the device |
| Background / foreground transitions | 🧪 |

### Anti-spoofing

| Case | Where |
|---|---|
| Android mock location | ✅ `android_mock_location_is_rejected`; 🧪 with real mock-location apps |
| GPS spoofing applications | 🧪 (iOS: Xcode location simulation, jailbreak tweaks; Android: Fake GPS apps) |
| Rooted Android | ✅ detector unit tests with fake probes; 🧪 Magisk + DenyList/Shamiko |
| Jailbroken iOS | ✅ `ios_jailbreak_indicators_are_suspicious_not_rejected`; 🧪 palera1n/Dopamine with hiding tweaks |
| Emulator | ✅ `emulator_teleport_flat_sensors_is_rejected`; 🧪 Android emulator, iOS Simulator |
| Runtime instrumentation | ✅ hooking indicator rules; 🧪 Frida gadget/server, LSPosed |
| Application repackaging | ✅ Play `UNRECOGNIZED_VERSION`, certificate mismatch, App Attest rpId; 🧪 re-signed builds |
| VPN / proxy | ✅ `gps_hanoi_ip_singapore_vpn_is_suspicious`, anonymizer rule |
| Replay attack | ✅ `api.test.ts` replay, idempotent retry, concurrent submissions, replayed App Attest assertion |
| Modified device clock | ✅ `wrong_device_clock_alone_is_not_fraud`, `wrong_device_clock_with_vpn_is_suspicious`, `clock.fix_age_mismatch` |
| Impossible travel | ✅ in-request teleport and cross-request `IMPOSSIBLE_TRAVEL`, also across install IDs of one account (`subject`) |
| Inconsistent GPS and network location | ✅ `network.ip_location_mismatch` vectors |
| GPS far from the visible Wi-Fi / cells | ✅ `radio.location_mismatch`: backend `radio.test.ts` (validation, locators, margins, end to end) and the `gps_hanoi_visible_wifi_singapore…` decision vectors; SDK collector tests on both platforms |

### Cross-platform

| Case | Where |
|---|---|
| Same evidence schema semantics | ✅ shared samples + JSON Schema |
| Consistent decisions for equivalent evidence | ✅ `decisions-v1.json` |
| Platform capability differences | ✅ `from_accessory`/`carrier_country_iso` null handling; Play vs App Attest paths |
| OS versions, manufacturers, low/high-end devices | 🧪 |

### Backend

| Case | Where (`backend/test/`) |
|---|---|
| Invalid nonce | ✅ unknown challenge; App Attest assertion over a wrong nonce |
| Expired challenge | ✅ |
| Replayed attestation | ✅ App Attest assertion reused on a new challenge; counter regression; stale Play token |
| Invalid signature | ✅ assertion signed by another key; tampered decision token |
| Missing evidence | ✅ `MALFORMED_EVIDENCE`; unavailable sections are not fraud |
| Malformed payload | ✅ 15 schema cases, bad base64, bad envelopes, 413 |
| Concurrent requests | ✅ concurrent identical and differing submissions on one challenge |
| Rate limiting | ✅ 429 + `Retry-After`, recovery |
| Service failure | ✅ IP-intel outage, Play Integrity outage, Apple attestation-data and DeviceCheck outages (not fraud) |
| Device reputation | ✅ `apple-receipt.test.ts` (receipt signature, chain, BER, wrong key/app/type), `apple-device-services.test.ts` (refresh schedule, flag expiry, anti-griefing), `device-reputation.test.ts` (end to end: metric scored on the next verification, flagged device, flag set only with valid App Attest) |

## Device lab (adversarial environment)

Needed before production, because these behaviours cannot be faked convincingly in unit tests:

1. **Real App Attest**: development and production environments, first-run registration,
   reinstall (key invalidated), and the server path against Apple's real root CA. Then the
   receipt refresh against `data-development.appattest.apple.com` (request body, response
   encoding, field encodings, the risk metric after several reinstalls) and DeviceCheck
   query/update with a real token, including "Bit State Not Found" and a reinstall keeping the bit.
2. **Real Play Integrity**: Play-installed build vs sideloaded vs re-signed; device without
   Google Play services (LocationManager fallback, `play_services_unavailable`).
3. **Spoofing tools**: mock-location apps, Magisk + hiding modules, Frida, LSPosed GPS
   hooks, iOS jailbreak location tweaks, Xcode/Simulator location, external GPS accessories.
4. **Field false-positive runs**: commuting, highway, train, flight (airplane mode then
   landing), underground, dense urban canyon, cross-border carrier routing, corporate VPN.
   Record per-rule hit rates (`GET /v1/verifications/{id}` exposes triggered rules) and tune
   weights in `backend/src/risk/policy.ts` and the rules.
5. **Performance and battery**: initialisation < 200 ms, collection < 3 s, end-to-end
   < 2 s backend time, across low- and high-end devices.
