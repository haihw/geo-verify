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
| Radio estimate | The evidence's visible Wi-Fi access points and cells → radio locator (`radioLocator`: a static table, or the Google Geolocation API) | The positions come from the locator, not the device. The identifiers are device claims: covered by the attestation's request hash, but a rooted or jailbroken device can forge them |
| History | Previous `VERIFIED` locations for this install and, when the challenge has a `subject`, for that customer account; timed by the server clock | Server-side state. The account handle comes from the customer's backend, so rotating the install ID does not reset it |
| Attested before | Whether this install (App Attest key registered, or a valid attestation) or account passed attestation in the last 90 days | Server-side state |
| App Attest risk metric (iOS) | Apple's attestation-data API, from the key's stored receipt | Receipts are fetched from Apple over TLS; CMS signature, chain to Apple Root CA - G3, app ID, key and creation time are checked |
| DeviceCheck flag (iOS, opt-in) | Apple's DeviceCheck two bits, for the evidence's device token | Read from Apple; set only by this backend after a hard-fraud rejection with a valid App Attest assertion |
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
| `attestation.unattested` | attestation | `suspiciousScore` | ATTESTATION_UNAVAILABLE | Policy `preferred` with `unattested: suspicious` (default), no attestation, and not because of our own provider outage |
| `attestation.downgrade` | attestation | `suspiciousScore` | ATTESTATION_UNAVAILABLE | No attestation from an install or account that attested before (also when the tenant allows unattested results) |
| `attestation.device_verdict` | attestation | reject (high) · 35/50 (standard) | DEVICE_INTEGRITY_COMPROMISED | Play Integrity device tier below `minimumDeviceTier` |
| `attestation.risk_metric` | attestation | 30 · 45 above 3× the maximum | DEVICE_REPUTATION_RISK | App Attest risk metric (keys this app attested on the device in 30 days) above `appAttestRiskMetricMax` |
| `attestation.risk_metric_unavailable` | attestation | 30 | DEVICE_REPUTATION_RISK | The risk metric is configured, but Apple has not accepted this key's receipt in the 72 h since registration (receipt dropped, forged or rejected; docs/threat-model.md T19) |
| `attestation.play_device_activity` | attestation | 30 (LEVEL_4) · 15 (LEVEL_3) | DEVICE_REPUTATION_RISK | Play Integrity recent device activity: unusually many integrity requests (farms, automation) |
| `attestation.play_protect` | attestation | 25 (HIGH_RISK) · 15 (MEDIUM_RISK) | DEVICE_INTEGRITY_COMPROMISED | Play Protect verdict |
| `attestation.play_app_access` | attestation | 20 | DEVICE_INTEGRITY_COMPROMISED | An app not installed from Play can control the device (`UNKNOWN_CONTROLLING`) |
| `attestation.play_licensing` | attestation | 40 | APP_INTEGRITY_FAILED | `requirePlayLicense` and the licensing verdict is `UNLICENSED` (paid apps) |
| `location.unavailable` | location | unable | LOCATION_PERMISSION_DENIED / LOCATION_SERVICES_DISABLED / LOCATION_UNAVAILABLE | No location collected |
| `location.simulated` | location | reject (or 60) | LOCATION_SIMULATED | The OS flagged a fix as mock/simulated |
| `location.stale` | location | unable | LOCATION_STALE | No fix younger than `maxFixAgeMs` |
| `location.accuracy_insufficient` | location | unable | PRECISE_LOCATION_REQUIRED / LOCATION_ACCURACY_INSUFFICIENT | Selected fix less accurate than `maxAccuracyM` |
| `location.teleport` | location | 40 (one jump) · 55 (two or more) | LOCATION_INCONSISTENT | Consecutive fixes need > 340 m/s beyond both accuracy radii |
| `location.time_regression` | location | 15 | LOCATION_INCONSISTENT | Fix timestamps go backwards |
| `location.future_fix` | location | 20 | LOCATION_INCONSISTENT | Fix stamped > 5 s after collection |
| `location.duplicate_fixes` | location | 10 | LOCATION_INCONSISTENT | ≥ 3 bit-identical fixes |
| `location.implausible_values` | location | 50 (0,0) · 15 (< 1 m accuracy) | LOCATION_INCONSISTENT | Null Island, or impossibly precise accuracy |
| `integrity.root_or_jailbreak` | device_integrity | 35 (reject with `compromisedDeviceAction: reject`) | DEVICE_INTEGRITY_COMPROMISED | `root.*` / `jailbreak.*` indicators |
| `integrity.emulator` | device_integrity | 40 | DEVICE_INTEGRITY_COMPROMISED | `emulator.*` (skipped if `allowEmulators`) |
| `integrity.hooking` | device_integrity | 50 (reject with `compromisedDeviceAction: reject`) | DEVICE_INTEGRITY_COMPROMISED | `hooking.*` |
| `integrity.debugger` | device_integrity | 20 | DEVICE_INTEGRITY_COMPROMISED | `debugger.*` |
| `integrity.tamper` | device_integrity | 50 | APP_INTEGRITY_FAILED | `tamper.*` |
| `radio.location_mismatch` | network | 45 (Wi-Fi-grade estimate, radius ≤ 250 m) · 25 (cell-grade) | NETWORK_LOCATION_MISMATCH | The fix is more than `radioMismatchM` from where the visible Wi-Fi/cells are, beyond both accuracy radii and the distance the device could have moved since the scan (reported speed, capped at 70 m/s) |
| `network.ip_location_mismatch` | network | 15 (> 1000 km) · 25 (> 5000 km) | NETWORK_LOCATION_MISMATCH | IP geolocation far from the fix, beyond the provider's accuracy radius |
| `network.anonymizer` | network | 25 (Tor) · 15 (VPN/proxy/hosting) · 10 (device-reported) | ANONYMIZING_NETWORK | IP intelligence or device flags |
| `network.timezone_mismatch` | network | 10 | LOCATION_INCONSISTENT | Device UTC offset > 4 h from the fix's solar offset |
| `clock.skew` | clock | 20 | CLOCK_INCONSISTENT | Device clock > 10 min from server clock |
| `clock.fix_age_mismatch` | clock | 15 | CLOCK_INCONSISTENT | Monotonic fix age disagrees with wall-clock age by > 10 s (Android) |
| `movement.flat_signal` | movement | 25 | SENSOR_INCONSISTENT | Accelerometer and gyroscope variance exactly zero |
| `movement.stationary_while_moving` | movement | 15 | SENSOR_INCONSISTENT | Device perfectly still while fixes imply > 15 m/s |
| `history.impossible_travel` | history | 45 | IMPOSSIBLE_TRAVEL | Movement since the last verified location > 340 m/s (server-timed, > 1 km) |
| `history.device_flagged` | history | 30 | DEVICE_REPUTATION_RISK | The tenant's DeviceCheck bit is set for this device and younger than `expireAfterMonths` (default 6) |

Client-reported `local_anomalies` are recorded but **not** scored: the server recomputes
everything it relies on.

## Policies

`backend/src/risk/policy.ts`, overridable per tenant (`policyOverrides`):

| Setting | standard | high |
|---|---|---|
| Attestation | preferred | **required** |
| Unattested result (`unattested`) | `suspicious`: + `suspiciousScore`, so at best SUSPICIOUS | n/a (required) |
| Root, jailbreak, hooking (`compromisedDeviceAction`) | `score` | `score` (already ≥ `suspiciousScore`) |
| Play licensing (`requirePlayLicense`) | off | off |
| Max accuracy | 500 m | 100 m |
| Max fix age | 60 s | 15 s |
| Play Integrity tier below `device` | +35 / +50 | **reject** |
| App Attest risk metric maximum (`appAttestRiskMetricMax`) | 10 | 5 |
| Radio mismatch margin (`radioMismatchM`) | 1000 m | 500 m |
| Oldest Wi-Fi scan / cell info used (`radioMaxObservationAgeMs`) | 120 s | 60 s |
| Suspicious / reject score | 30 / 80 | 25 / 70 |
| SDK collection: desired accuracy, timeout, fixes | 100 m, 8 s, 3 | 30 m, 10 s, 5 |
| SDK collection: motion window | 1.0 s @ 50 Hz | 1.5 s @ 50 Hz |
| SDK collection: radio (`radioEnabled`, `radioMaxWifi`, `radioMaxCells`) | on, 20 access points, 8 cells | on, 20, 8 |

Radio collection is requested only when a radio locator is configured; with `radioLocator:
none` (the default) the challenge always says `radio.enabled: false`.

The collection settings travel to the SDK inside each challenge, so changing a policy
changes device behaviour on the next verification, with no app release.

## Design choices worth knowing

- **Missing evidence is never fraud, but it is never better than failing either.** Every
  unavailable dimension is skipped, or becomes `UNABLE_TO_VERIFY` when the policy needs it. A
  Google outage under the `high` level makes Android requests unverifiable; it does not reject
  them. Missing *attestation* is special: anyone holding the public client key can fabricate
  evidence and claim the device cannot attest, so at `standard` an unattested result is capped
  at SUSPICIOUS (`attestation.unattested`) unless the tenant sets `unattested: allow`, and an
  install or account that attested before and stops is always SUSPICIOUS at best
  (`attestation.downgrade`). Neither ever rejects. Our own outages (Google unreachable) do not
  count against the device.
- **Client integrity indicators reject only by opt-in.** Jailbreak/root checks have false
  positives and are trivially hidden; hardware attestation is the hard signal. App Attest does
  not see a jailbroken OS, though, so a tenant that accepts no such device can set
  `compromisedDeviceAction: reject`.
- **IP vs. GPS never rejects alone.** Carrier routing, VPNs and corporate egress all
  produce honest mismatches. Combined with other anomalies it can reach SUSPICIOUS.
- **Radio vs. GPS is stronger, and still never rejects alone.** Mock location apps and a hooked
  location API move the fix but not the Wi-Fi the phone can see, so a Wi-Fi-grade mismatch alone
  is SUSPICIOUS (45). Locator data goes stale, though: an access point moves with its owner, cells
  are re-planned. So the rule gives away both accuracy radii, a margin, and the movement since
  the scan, and matches that disagree widen the static locator's estimate instead of averaging
  it away. Even with an IP mismatch and a VPN on top it stays below `rejectScore` at standard. A
  device that is not on Wi-Fi, an iOS app without the Wi-Fi entitlement, a permission refusal,
  transmitters the locator does not know, or a locator outage all skip the rule (missing evidence,
  never fraud). Agreement does not lower the score: forging a consistent radio environment is
  possible on a rooted device (docs/threat-model.md T16).
- **Device reputation never rejects alone.** A high App Attest risk metric or a DeviceCheck
  flag reaches SUSPICIOUS (30–45 points); it takes other evidence to reject. Both only add risk:
  a missing metric (first verification with a key, Apple unreachable) or a withheld DeviceCheck
  token changes nothing, so a client can suppress them but never use them to look cleaner.
  - The risk metric is scored from the previous receipt refresh: the backend refreshes lazily,
    in the background, at most daily per key, so a key's first verification has no metric. Our own
    key resets (a lost key store) make the SDK attest new keys and raise the metric too; keep the
    key store durable.
  - The DeviceCheck flag is set only when the decision is REJECTED, App Attest verified the
    request, and one of `flagOnRules` fired (default `location.simulated`, `integrity.hooking`,
    `integrity.tamper`; a jailbreak alone does not flag), and each App Attest key sets at most one
    flag. Nothing ties the device token in the evidence to the device that signed (Apple offers no
    link), so a genuine app on an attacker's phone could carry a victim's token; the one-flag-per-key
    limit makes each such victim cost the attacker a new key, which raises their own risk metric
    (docs/threat-model.md T18). Apple's bits survive reinstalls, which is the point:
    reinstall-and-retry no longer starts from a clean slate.
  - A key whose receipt Apple never accepts (`attestation.risk_metric_unavailable`) is scored like a
    suspicious metric: otherwise dropping the receipt at registration would escape the metric.
- **History only stores VERIFIED locations**, rounded to ~110 m, the last 5 per install and
  per account (`subject`, only when the customer backend registered it with the context), for 24 h
  by default. A spoofed location does not poison the next genuine one.
- **Thresholds are first guesses.** Weights and cut-offs need calibration against labelled
  real-device data before production; track false positives per rule
  (`GET /v1/verifications/{id}` exposes the triggered rules).

## Shadow models

A shadow model scores every live request beside the rules and decides nothing. Its score and
decision are stored with the verification event, so it can be compared with the live decision
(metric `geoverify_shadow_decisions_total{model,agrees}`) and with the outcomes customers
report (`npm run export-dataset`, [backend.md](backend.md#data-for-learning)) before anyone
switches to it. This is how re-calibrated weights or a trained model earn their way in.

Format (`shadowModels` in the config, inline or `{ "path": "…" }`; example in
`backend/config/models/example-candidate.json`):

```json
{ "id": "weights-2026-12", "kind": "linear", "link": "logistic", "intercept": -3.2,
  "weights": { "rule:network.anonymizer": 1.4, "feature:ip_fix_distance_km": 0.0004,
               "feature:loc_provider=network": 0.8 },
  "thresholds": { "suspicious": 30, "reject": 80 } }
```

- `rule:<id>` adds its weight when the rule fired. `feature:<name>` multiplies the feature's
  value (true is 1, false 0; null or text add nothing). `feature:<name>=<value>` adds its
  weight when a categorical feature has that value. Feature names are the dataset's columns
  without the `f_` prefix.
- `identity` clamps the sum to 0–100. `logistic` gives 100 × sigmoid(sum), a probability in
  percent: the output of a logistic regression trained on the exported dataset.
- Hard rules keep their precedence: any `reject` signal is `REJECTED` and any `unable`
  signal `UNABLE_TO_VERIFY`, whatever the model says. A model only replaces the weighted
  score. A `rule:` key adds one fixed weight; graded rules (one jump or two, Tor or VPN) can
  be told apart through features such as `dim_location` and `dim_network`.
- Models run in process once the decision is made, up to 10 of them; one that throws is
  recorded as failed and affects nothing else.

## Adding a rule

1. Add a `Rule` (pure function of `RiskContext`) under `backend/src/risk/rules/`.
2. Register it in `rules/index.ts`.
3. Unit-test it in `backend/test/rules.test.ts`; add a cross-platform case to
   `test-vectors/decisions-v1.json` if it changes a decision.
4. Document it in the table above. A new public reason code is a protocol change (§8 of
   `protocol.md`): add, never rename.
