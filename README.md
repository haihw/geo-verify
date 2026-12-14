# GeoVerify: location verification and anti-spoofing SDK (proof of concept)

> [!WARNING]
> **This is a proof of concept, not a production product.** It has not been tested on physical
> phones, against real spoofing tools, or with Apple's and Google's live attestation services.
> Its detection and false-positive rates are unknown, and its rule weights are uncalibrated.
> It has had no independent security review. Do not use it to make real decisions about people,
> money or access. Read the [disclaimer](#disclaimer) before using any part of it.

GeoVerify checks whether a device's reported location can be trusted. The mobile SDKs
collect evidence from independent sources: GPS/GNSS fixes and OS mock flags, hardware
attestation, device integrity, network and motion. The backend binds that evidence to a
one-time challenge, verifies the attestation itself, and lets a risk engine decide:
`VERIFIED`, `SUSPICIOUS`, `REJECTED` or `UNABLE_TO_VERIFY`.

> **Never trust GPS coordinates alone.** No client-side signal proves physical presence.
> GeoVerify makes spoofing costly and detectable; it does not make it impossible. See
> [what it does and does not protect against](docs/architecture.md#what-this-does-and-does-not-protect-against).

The product requirements and engineering rules are in [AGENT.md](AGENT.md).

## Repository

| Path | What |
|---|---|
| [`LICENSE.md`](LICENSE.md) | PolyForm Noncommercial License 1.0.0: free for noncommercial use; commercial use needs a separate licence ([Licensing](#licensing)) |
| [`AGENT.md`](AGENT.md) | Product spec and engineering rules |
| [`docs/protocol.md`](docs/protocol.md) | Wire protocol v1: challenge, binding, evidence, decisions, reason codes |
| [`docs/sdk-api.md`](docs/sdk-api.md) | The public SDK API, shared by iOS and Android |
| [`docs/architecture.md`](docs/architecture.md) | Components, trust boundaries, threat coverage |
| [`docs/threat-model.md`](docs/threat-model.md) | Adversaries, attack surface, ranked findings and fixes |
| [`docs/risk-engine.md`](docs/risk-engine.md) | Rules, weights, decision precedence, policies |
| [`docs/backend.md`](docs/backend.md) | Running and configuring the backend, production checklist |
| [`docs/privacy.md`](docs/privacy.md) | What is collected, stored and for how long |
| [`docs/testing.md`](docs/testing.md) | Test coverage against AGENT.md §15, and the device-lab plan |
| [`schema/evidence-v1.schema.json`](schema/evidence-v1.schema.json) | JSON Schema of the evidence document |
| [`test-vectors/`](test-vectors) | Cross-platform fixtures: binding hashes, sample evidence, expected decisions |
| [`backend/`](backend) | Verification backend + risk engine (Node.js 24, TypeScript, no runtime dependencies) |
| [`sdk-ios/`](sdk-ios) | iOS SDK (Swift Package, iOS 15+) |
| [`sdk-android/`](sdk-android) | Android SDK (Kotlin library, minSdk 24) |
| [`scripts/interop.sh`](scripts/interop.sh) | Runs both SDKs against a live local backend |
| [`samples/`](samples) | Minimal iOS and Android apps that run a verification against a backend (simulator, emulator, devices) |

## Quick start

Backend (tests, then a demo that plays the SDK's part with the sample evidence):

```bash
cd backend && npm install && npm test
```

```bash
cd backend && npm run demo
```

iOS SDK:

```bash
swift test --package-path sdk-ios
```

Android SDK:

```bash
cd sdk-android && ./gradlew :geoverify:testDebugUnitTest
```

Both SDKs against a live local backend (starts and stops it):

```bash
scripts/interop.sh all
```

Integrating the SDK into an app: [`sdk-ios/README.md`](sdk-ios/README.md),
[`sdk-android/README.md`](sdk-android/README.md). Sample apps to run in a simulator, emulator or on a
device: [`samples/README.md`](samples/README.md).

## How a verification works

1. The SDK asks the backend for a challenge: a 256-bit nonce, valid 120 s, single use, plus
   the collection policy for this verification.
2. It collects evidence (location fixes, integrity indicators, network facts, motion
   aggregates) and serialises it once.
3. It computes `request_hash = H(challenge, nonce, evidence bytes)` and has App Attest
   (iOS) or Play Integrity (Android) sign or embed that hash.
4. The backend consumes the challenge, recomputes the hash, verifies the attestation, adds
   what only it knows (connection IP intelligence, this install's history, server time),
   and runs the risk engine.
5. The app receives the decision and an Ed25519-signed `decision_token`. **The app's own
   backend verifies the token** (or fetches the record with its secret key) before acting.

## How location verification is tested so far

**Short answer: only with simulated locations. The solution has not yet run on a physical phone,**
so how often it catches real spoofing and how often it wrongly flags real users are not known yet.
The rule weights are first guesses until field data comes in.

What has been exercised, from most synthetic to most realistic:

| Stage | What runs | Scenarios and results |
|---|---|---|
| 1. Scripted scenarios | Hand-written evidence documents ([`test-vectors/evidence/`](test-vectors/evidence)) fed to the risk engine and to the running backend (`npm run demo`) | 28 cases with expected decisions ([`decisions-v1.json`](test-vectors/decisions-v1.json)), including: genuine fix in Hanoi → `VERIFIED`; Android mock location → `REJECTED`; emulator teleporting Hanoi → Singapore with flat sensors → `REJECTED`; jailbreak indicators → `SUSPICIOUS`; GPS in Hanoi with IP or Wi-Fi in Singapore → `SUSPICIOUS`; impossible travel between verifications; wrong device clock; permission denied or approximate location → `UNABLE_TO_VERIFY` |
| 2. Real SDK code, scripted sensors | Each SDK's full flow (challenge, collection, signing, upload, decision token) against a local backend, with injected GPS fixes and sensor readings (`scripts/interop.sh`) | Genuine fix → `VERIFIED`; simulated fix → `REJECTED`; approximate only → `UNABLE_TO_VERIFY`; root or jailbreak plus hooking → not verified; `high` level without attestation → `UNABLE_TO_VERIFY` |
| 3. Sample apps in a simulator | The [sample apps](samples/README.md) in the iOS Simulator and the Android emulator, using the OS location APIs with a position set by `simctl location` / `adb emu geo fix` | Neither is verified, which is correct: Simulator → `REJECTED` (the OS marks the location as simulated); emulator → `SUSPICIOUS` (emulator build, motionless sensors) |

Not tested yet. This is the device lab in [`docs/testing.md`](docs/testing.md#device-lab-adversarial-environment), needed before production:

- **Real phones:** a genuine verification end to end, with real App Attest and Play Integrity.
- **Real spoofing tools:** Fake GPS apps, Magisk with hiding modules, Frida and LSPosed location hooks, jailbreak location tweaks, external GPS accessories.
- **Field runs** to measure false positives: commuting, highway, train, flight, underground, dense city, cross-border roaming, corporate VPN.
- **Real Wi-Fi and cell scans** checked against a radio locator.

Unit tests, CI and per-suite counts are in [`docs/testing.md`](docs/testing.md).

## Status

Roadmap phases are those of [AGENT.md §17](AGENT.md#17-development-roadmap).

| Phase | State |
|---|---|
| 1 Foundation | Done: structure, public API, GPS collection, mock detection, IP/GPS comparison, verification API, schema, risk engine. Invalid and expired challenges are rejected |
| 2 Device security | Implemented: App Attest (client + server), Play Integrity (client + server verdict evaluation), root/jailbreak/emulator/hooking indicators (basic; stronger protection [coming soon](docs/protocol.md#stronger-device-integrity-protection-coming-soon-not-yet-available), not yet available), replay protection, Apple device reputation on iOS (App Attest risk metric, opt-in DeviceCheck device flags). **Not yet exercised against real Apple/Google services** |
| 3 Advanced detection | Partial: in-request teleport, motion/location consistency, server-side impossible travel, clock checks. Missing: GNSS raw-measurement analysis, false-positive measurement on real cohorts |
| 4 Production hardening | Started: docs, CI workflow, sample evidence, sample apps (simulator and emulator only so far). Missing: shared storage, a real IP intelligence provider, battery/performance profiling, release process |

Before production: run the device-security path on real hardware, replace the in-memory
stores, plug in IP intelligence, and calibrate the rule weights on labelled data
([production checklist](docs/backend.md#production-checklist)).

## Licensing

**The code is open to everyone for non-commercial use.** You can read, use, change and share it
for free under the [PolyForm Noncommercial License 1.0.0](LICENSE.md). Commercial use needs a
licence from the copyright holder. Because of that restriction it is *source-available* rather than
open source as the Open Source Initiative defines it.

- **Free, for noncommercial purposes:**
  - personal research, experiments, testing, study and hobby projects, as long as no commercial
    application is anticipated
  - use by charities, educational institutions, public research organisations, public safety
    and health organisations, environmental protection organisations and government
    institutions, however they are funded

  The licence text defines these terms. Free use covers using, changing and sharing the code.
- **Commercial use needs a separate commercial licence from the copyright holder.** That
  includes:
  - a company trying GeoVerify out for one of its products
  - building the SDK into an app or service a business uses or sells
  - running the backend for paying customers
  - offering GeoVerify as a service

  To ask for one, contact Hai Hw through the GitHub repository
  [haihw/geo-verify](https://github.com/haihw/geo-verify).
- **Passing it on:** anyone who gets a copy of any part of GeoVerify from you, including the
  SDKs inside an app you distribute, must also get the licence terms (or their URL) and the
  `Required Notice:` line at the top of [`LICENSE.md`](LICENSE.md).

This summary is for convenience only. If it differs from [`LICENSE.md`](LICENSE.md), the licence
governs.

## Disclaimer

GeoVerify is a **proof of concept** built to explore and demonstrate an approach to location
verification. It is shared for evaluation, discussion and further development only.

- **Not production-ready.** It has no releases or version guarantees, and the protocol, schema,
  APIs and SDKs may change incompatibly at any time. The backend keeps its state in memory, uses a
  single signing key, and ships development configs whose keys (`pk_test_…`, `sk_test_…`) and
  IP and radio tables are throwaway fixtures. See the
  [production checklist](docs/backend.md#production-checklist).
- **Not validated.**
  - It has run only on synthetic evidence, simulated sensors, the iOS Simulator and the Android
    emulator ([how it has been tested](#how-location-verification-is-tested-so-far)).
  - The App Attest and Play Integrity checks are built from the vendors' documentation and tested
    against self-made fixtures, not against the vendors' live services.
  - Some protections described in the docs are planned and not yet available. They are marked
    "coming soon".
- **No guarantee of results.** No software running on a phone can prove where the phone is.
  GeoVerify can fail to detect spoofing, and it can flag genuine users as suspicious. Its output is
  a risk signal, not proof.
- **Do not use it alone for decisions that affect people.** Examples are refusing a service,
  payment or account, attendance and payroll, regulatory or legal compliance, and anything
  safety-related. Any such use needs independent validation, calibration on real data, a human
  review path, and a security assessment first.
- **Unaudited security.** There has been no independent security review or penetration test. The
  [threat model](docs/threat-model.md) lists known open risks.
- **Privacy and legal compliance are the deployer's responsibility.** Location, device, network
  and Wi-Fi/cell data can be personal data. Whoever deploys it must:
  - get any consent that is required
  - publish accurate privacy notices and app-store disclosures
  - comply with the data-protection laws that apply to them and their users
  - account for data sent to third parties
  
  [docs/privacy.md](docs/privacy.md) describes what is collected. It is not legal advice.
- **Third-party services.** Apple App Attest and DeviceCheck, Google Play Integrity and the Google
  Geolocation API have their own terms, quotas and costs. GeoVerify is not affiliated with or
  endorsed by Apple or Google.
- **No warranty.** The software is provided "as is", without warranty of any kind, express or
  implied, including merchantability, fitness for a particular purpose and non-infringement. The
  authors are not liable for any claim, damage or loss arising from its use.

Licensing terms are in [`LICENSE.md`](LICENSE.md) and [Licensing](#licensing). The licence's own
"No Liability" clause applies as well.
