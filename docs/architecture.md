# Architecture

## Components

```
┌──────────────────────┐   pk_ client key    ┌──────────────────────────────────────────────┐
│ Customer app         │ ──────────────────▶ │ Verification backend (backend/)              │
│  └ GeoVerify SDK     │   HTTPS, protocol   │  challenge ─ attestation ─ evidence ─ risk   │
│    (sdk-ios,         │ ◀────────────────── │  service     verifiers     validator  engine │
│     sdk-android)     │   decision + token  │                     │                        │
└──────────┬───────────┘                     │  stores: challenges, App Attest keys,        │
           │ decision_token                  │  verifications, history, events + outcomes   │
           ▼                                 └──────────────┬───────────────────────────────┘
┌──────────────────────┐   sk_ secret key or JWKS           │ Apple root CA (App Attest)
│ Customer backend     │ ◀──────────────────────────────────┤ Google decodeIntegrityToken
│ (makes the business  │                                    │ IP intelligence provider
│  decision)           │                                    ▼
└──────────────────────┘
```

| Component | Lives in | Trusted? |
|---|---|---|
| Customer app + SDK | The user's device | **No.** Assume it is rooted, hooked, emulated, or replaced outright |
| Verification backend | Our infrastructure | Yes: makes every decision |
| Risk engine | Inside the backend (`backend/src/risk`) | Yes |
| Customer backend | The customer's infrastructure | Yes, for its own business decisions; trusts only signed tokens |

## Trust boundaries

1. **Device → backend.** Everything in the evidence document is a claim. The backend
   validates types and ranges, then cross-checks claims against each other and against
   evidence the device cannot forge: hardware attestation bound to the request, the
   connection's IP, server-side history and the server clock.
2. **Backend → device → customer backend.** The device relays the decision, so it could
   lie about it. The customer backend verifies the Ed25519 `decision_token` against
   `/v1/keys`, or fetches the record with its secret key.
3. **Backend → Apple/Google.** App Attest chains are verified locally against Apple's
   root CA. Play Integrity Standard tokens are decoded by Google's API with a service account.

## Request binding

One server-generated nonce ties the whole request together
([protocol §3](protocol.md#3-request-binding)):

```
request_hash = SHA-256("GEOVERIFY-BIND-V1" ‖ 0 ‖ challenge_id ‖ 0 ‖ nonce ‖ SHA-256(evidence bytes))
```

- iOS signs `request_hash` with the App Attest key (assertion `clientDataHash`).
- Android puts `request_hash` into the Play Integrity token (`requestHash`).
- The backend recomputes it from the bytes it received. Changing a single evidence byte,
  reusing an assertion, or answering a different challenge breaks the signature or the
  hash match.
- Challenges are single use (atomic consume) and expire after 120 s (server clock). An
  identical retry gets the stored answer; anything else on a used challenge is
  `REPLAY_DETECTED`. App Attest counters must strictly increase.

## SDK modules

Both SDKs use the module split of AGENT.md §4. Only the `Public` API is exported.

| Module | iOS | Android |
|---|---|---|
| Core | `VerificationOrchestrator` (actor): flow, retries, timeout, cancellation | Orchestrator (coroutines) |
| Configuration | Config validation, remote policy from the challenge | same |
| Location | `CLLocationManager`, `CLLocationSourceInformation` | Fused Location Provider, `LocationManager` fallback without Play services |
| Device Integrity | Jailbreak files, sandbox write, injected dylibs, debugger, simulator | su/Magisk, build props, emulator, Frida maps, Xposed, debugger |
| Attestation | App Attest (`DCAppAttestService`) | Play Integrity Standard API |
| Network | `NWPathMonitor`, system proxy/VPN heuristics | `ConnectivityManager`, `TelephonyManager.networkCountryIso` |
| Radio (when the backend asks) | `NEHotspotNetwork.fetchCurrent`: the connected access point's BSSID | Cached `WifiManager` scan results, `TelephonyManager` cell info |
| Sensor | `CMMotionManager` aggregates | `SensorManager` aggregates |
| Anti-Spoofing | Local anomaly detector (`fix_jump`, …) | same |
| Evidence | Codable model, single serialisation | Internal JSON writer |
| Transport | `URLSession`, HTTPS-only, bounded retries | `HttpURLConnection` |

Every collector sits behind an interface so the orchestrator is unit-tested with fakes.

## Backend modules

| Path | Role |
|---|---|
| `src/app.ts`, `src/http/` | Routing, auth (client/secret keys), body limits, client IP |
| `src/challenge/` | Nonce generation, single-use store, remote policy |
| `src/evidence/` | Schema 1.x validator → internal model |
| `src/attestation/apple/` | App Attest attestation + assertion verification, key store |
| `src/attestation/google/` | Play Integrity verdict evaluation, Google API decoder |
| `src/network/` | IP intelligence provider interface + static CIDR table; radio locator interface (static table, Google Geolocation API) |
| `src/history/` | Recent verified locations per install |
| `src/risk/` | Policies, rules, engine, shadow models |
| `src/verification/` | The pipeline and the verification record store |
| `src/events/` | Learning dataset: features, pseudonymous keys, event store, outcomes API, dataset export |
| `src/token/` | Decision-token signing and JWKS |
| `src/ratelimit/`, `src/observability/` | Token buckets, metrics, structured logs |

Storage is in memory behind async interfaces (`ChallengeStore`, `AppAttestKeyStore`,
`VerificationStore`, `HistoryStore`); events and outcomes go to an `EventStore` (memory, or
daily JSONL files). For more than one instance, back them with a shared
store (Redis/Postgres). `ChallengeStore.consume` and `AppAttestKeyStore.advanceCounter`
must stay atomic, because they are the replay boundary.

## What this does and does not protect against

| Attack | Primary defence | Residual risk |
|---|---|---|
| Mock-location apps (Android developer option) | `isMock` → `LOCATION_SIMULATED`; Play Integrity device verdict | Rooted devices can hide the mock flag; then it relies on attestation + consistency |
| iOS location simulation (Xcode, accessories, jailbreak tweaks) | `isSimulatedBySoftware`, App Attest, jailbreak indicators | Hardware GPS spoofers (SDR) look like genuine GNSS to the phone |
| Emulators | Attestation fails/unavailable; emulator indicators; flat sensors | Emulators pass nothing hardware-backed: unverifiable at `high`, at best `SUSPICIOUS` at `standard` unless the tenant allows unattested results ([T1](threat-model.md#t1-attestation-downgrade-at-standard-verified)) |
| Replay of a captured request | Single-use challenge, request hash binding, App Attest counter | None known within the TTL |
| Repackaged / modified app | App Attest (genuine app only), Play `PLAY_RECOGNIZED` + signing cert; unattested results capped at `SUSPICIOUS`; an install or account that attested before and stops is a downgrade | A tenant that sets `unattested: allow` accepts unattested `VERIFIED` results ([T1](threat-model.md#t1-attestation-downgrade-at-standard-verified)) |
| Runtime hooking (Frida, Xposed, Substrate) | Hooking indicators; attestation still binds the evidence hash | A hooked genuine app can still feed fake coordinates into genuine attestation: attestation ≠ location truth |
| VPN / proxy to fake network location | IP intel anonymizer + IP/GPS correlation | Residential proxies near the spoofed location |
| Spoofed GPS with the mock flag hidden (rooted device, hooked location API) | Visible Wi-Fi/cells located by the backend vs. the fix (`radio.location_mismatch`) | Forged or relayed radio environment; stale locator data ([T16](threat-model.md#t16-forged-or-replayed-radio-environment-design)) |
| Teleporting between requests | Server-timed impossible-travel, per install and per customer account (`subject`) | Without a `subject`, a new install ID starts with no history ([T5](threat-model.md#t5-history-keyed-on-a-client-chosen-install-id-verified)) |
| Forging the decision | Ed25519-signed token, verified by the customer backend | — |
| Using someone else's decision (token transplant, relay) | Short token TTL, single-use `jti`; `ctx`/`subj` claims bind the token to the customer's session and account | Only if the customer backend checks `ctx` and `subj`; a colluder physically at the location can still answer for someone else ([T3](threat-model.md#t3-no-binding-to-the-customers-user-session-or-action-verified)) |

The full threat model, with attack surfaces and ranked findings, is in
[threat-model.md](threat-model.md).

**No client-side signal proves physical presence.** The system raises the cost of
spoofing and makes it detectable; it cannot make spoofing impossible.
