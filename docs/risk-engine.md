# Risk engine

Source: `backend/src/risk/`. The engine turns verified evidence into one of four decisions.
It runs only on the server; nothing the device says about its own trustworthiness is taken
at face value.

## Inputs

| Input | Source | Trusted because |
|---|---|---|
| Evidence document | SDK | It is **not** trusted. Schema-validated, then treated as claims to cross-check |
| Attestation outcome | Backend's own App Attest / Play Integrity verification | Cryptographic checks against Apple/Google roots and the request hash |
| IP intelligence | Connection source address → provider | The address comes from the socket (or a trusted proxy), not from the client |
| History | Previous `VERIFIED` locations for this install, timed by the server clock | Server-side state |
| Server time | Backend clock | Freshness never depends on the device clock |
| Policy | Tenant config + verification level | Server-side config; a client can raise the level, never lower it |

## Decision precedence

Rules emit **signals**. Each signal has an action:

1. Any `reject` signal → **REJECTED** (hard security failure).
2. Otherwise any `unable` signal → **UNABLE_TO_VERIFY** (insufficient evidence; never a fraud verdict).
3. Otherwise score = sum of `score` weights (capped at 100):
   score ≥ `rejectScore` → **REJECTED**; ≥ `suspiciousScore` → **SUSPICIOUS**; else **VERIFIED**.

Reasons are listed most severe first: hard signals, then by weight (rule order breaks ties).
`VERIFIED` returns no reasons; every triggered signal is still recorded and visible to the
customer backend through `GET /v1/verifications/{id}`.

Before the engine runs, the verification service applies the request-freshness gates,
each a hard `REJECTED`: unknown or foreign challenge (`CHALLENGE_INVALID`), expired
(`CHALLENGE_EXPIRED`), already consumed by a different submission (`REPLAY_DETECTED`),
schema or envelope failure (`MALFORMED_EVIDENCE`), and evidence not bound to the challenge's
app, platform or install (`CHALLENGE_INVALID`).

## Rules (v1)

| Rule | Dimension | Action / weight | Reason | Fires when |
|---|---|---|---|---|
| `attestation.invalid` | attestation | reject | APP_INTEGRITY_FAILED | Assertion/token failed verification, wrong binding, counter not increasing, wrong app |
| `attestation.required_unavailable` | attestation | unable | ATTESTATION_UNAVAILABLE | Policy requires attestation and none could be verified |
| `attestation.device_verdict` | attestation | reject (high) · 35/50 (standard) | DEVICE_INTEGRITY_COMPROMISED | Play Integrity device tier below `minimumDeviceTier` |
| `location.unavailable` | location | unable | LOCATION_PERMISSION_DENIED / LOCATION_SERVICES_DISABLED / LOCATION_UNAVAILABLE | No location collected |
| `location.simulated` | location | reject (or 60) | LOCATION_SIMULATED | The OS flagged a fix as mock/simulated |
| `location.stale` | location | unable | LOCATION_STALE | No fix younger than `maxFixAgeMs` |
| `location.accuracy_insufficient` | location | unable | PRECISE_LOCATION_REQUIRED / LOCATION_ACCURACY_INSUFFICIENT | Selected fix less accurate than `maxAccuracyM` |
| `location.teleport` | location | 40 (one jump) · 55 (two or more) | LOCATION_INCONSISTENT | Consecutive fixes need > 340 m/s beyond both accuracy radii |
| `location.time_regression` | location | 15 | LOCATION_INCONSISTENT | Fix timestamps go backwards |
| `location.future_fix` | location | 20 | LOCATION_INCONSISTENT | Fix stamped > 5 s after collection |
| `location.duplicate_fixes` | location | 10 | LOCATION_INCONSISTENT | ≥ 3 bit-identical fixes |
| `location.implausible_values` | location | 50 (0,0) · 15 (< 1 m accuracy) | LOCATION_INCONSISTENT | Null Island, or impossibly precise accuracy |
| `integrity.root_or_jailbreak` | device_integrity | 35 | DEVICE_INTEGRITY_COMPROMISED | `root.*` / `jailbreak.*` indicators |
| `integrity.emulator` | device_integrity | 40 | DEVICE_INTEGRITY_COMPROMISED | `emulator.*` (skipped if `allowEmulators`) |
| `integrity.hooking` | device_integrity | 50 | DEVICE_INTEGRITY_COMPROMISED | `hooking.*` |
| `integrity.debugger` | device_integrity | 20 | DEVICE_INTEGRITY_COMPROMISED | `debugger.*` |
| `integrity.tamper` | device_integrity | 50 | APP_INTEGRITY_FAILED | `tamper.*` |
| `network.ip_location_mismatch` | network | 15 (> 1000 km) · 25 (> 5000 km) | NETWORK_LOCATION_MISMATCH | IP geolocation far from the fix, beyond the provider's accuracy radius |
| `network.anonymizer` | network | 25 (Tor) · 15 (VPN/proxy/hosting) · 10 (device-reported) | ANONYMIZING_NETWORK | IP intelligence or device flags |
| `network.timezone_mismatch` | network | 10 | LOCATION_INCONSISTENT | Device UTC offset > 4 h from the fix's solar offset |
| `clock.skew` | clock | 20 | CLOCK_INCONSISTENT | Device clock > 10 min from server clock |
| `clock.fix_age_mismatch` | clock | 15 | CLOCK_INCONSISTENT | Monotonic fix age disagrees with wall-clock age by > 10 s (Android) |
| `movement.flat_signal` | movement | 25 | SENSOR_INCONSISTENT | Accelerometer and gyroscope variance exactly zero |
| `movement.stationary_while_moving` | movement | 15 | SENSOR_INCONSISTENT | Device perfectly still while fixes imply > 15 m/s |
| `history.impossible_travel` | history | 45 | IMPOSSIBLE_TRAVEL | Movement since the last verified location > 340 m/s (server-timed, > 1 km) |

Client-reported `local_anomalies` are recorded but **not** scored: the server recomputes
everything it relies on.

## Policies

`backend/src/risk/policy.ts`, overridable per tenant (`policyOverrides`):

| Setting | standard | high |
|---|---|---|
| Attestation | preferred | **required** |
| Max accuracy | 500 m | 100 m |
| Max fix age | 60 s | 15 s |
| Play Integrity tier below `device` | +35 / +50 | **reject** |
| Suspicious / reject score | 30 / 80 | 25 / 70 |
| SDK collection: desired accuracy, timeout, fixes | 100 m, 8 s, 3 | 30 m, 10 s, 5 |
| SDK collection: motion window | 1.0 s @ 50 Hz | 1.5 s @ 50 Hz |

The collection settings travel to the SDK inside each challenge, so changing a policy
changes device behaviour on the next verification, with no app release.

## Design choices worth knowing

- **Missing evidence is never fraud.** Every unavailable dimension is skipped, or becomes
  `UNABLE_TO_VERIFY` when the policy needs it. A Google outage under the `high` level makes
  Android requests unverifiable; it does not reject them.
- **Client integrity indicators never reject alone.** Jailbreak/root checks have false
  positives and are trivially hidden. Hardware attestation is the hard signal.
- **IP vs. GPS never rejects alone.** Carrier routing, VPNs and corporate egress all
  produce honest mismatches. Combined with other anomalies it can reach SUSPICIOUS.
- **History only stores VERIFIED locations**, rounded to ~110 m, the last 5 per install,
  for 24 h by default. A spoofed location does not poison the next genuine one.
- **Thresholds are first guesses.** Weights and cut-offs need calibration against labelled
  real-device data before production; track false positives per rule
  (`GET /v1/verifications/{id}` exposes the triggered rules).

## Adding a rule

1. Add a `Rule` (pure function of `RiskContext`) under `backend/src/risk/rules/`.
2. Register it in `rules/index.ts`.
3. Unit-test it in `backend/test/rules.test.ts`; add a cross-platform case to
   `test-vectors/decisions-v1.json` if it changes a decision.
4. Document it in the table above. A new public reason code is a protocol change (§8 of
   `protocol.md`): add, never rename.
