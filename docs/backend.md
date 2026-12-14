# Verification backend

TypeScript on Node.js 24 with **no runtime dependencies**. Node runs the `.ts` sources
directly (type stripping), so there is no build step. `typescript` and `@types/node` are
dev-only, for `npm run typecheck`.

## Run it

```bash
cd backend && npm install
```

```bash
npm test            # unit, vector, attestation and HTTP end-to-end tests
```

```bash
npm run demo        # in-process server + sample evidence, prints each decision
```

```bash
npm start           # serves config/dev.json on http://127.0.0.1:8080
```

`GEOVERIFY_CONFIG=/path/to/config.json npm start` picks another config.

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/v1/challenges` | `X-GeoVerify-Client-Key` | Issue a challenge + collection policy |
| POST | `/v1/attestations/apple` | client key | Register an App Attest key |
| POST | `/v1/verifications` | client key | Submit evidence, get a decision |
| GET | `/v1/verifications/{id}` | `Authorization: Bearer sk_…` | Full record incl. risk score and rules (customer backend) |
| POST | `/v1/verification-contexts` | `Authorization: Bearer sk_…` | Register a one-time `context` with the account `subject` before the app verifies; only such bound subjects get account-level history ([protocol.md §4.1](protocol.md#41-post-v1verification-contexts-customer-backend-secret-key)) |
| POST | `/v1/outcomes` | `Authorization: Bearer sk_…` | Report fraud or legitimate outcomes for past verifications ([Data for learning](#data-for-learning)) |
| GET | `/v1/keys` | none | JWKS for decision tokens |
| GET | `/healthz` | none | Liveness |
| GET | `/metrics` | none, enable with `server.metricsEnabled` | Prometheus text. Expose internally only |

Wire formats: [protocol.md](protocol.md).

## Configuration

`config/dev.json` is a complete local example. Fields:

| Field | Meaning |
|---|---|
| `server.host`, `server.port` | Listen address |
| `server.tls.certPath`, `keyPath` | Serve HTTPS directly. Otherwise terminate TLS at a proxy |
| `server.trustedProxies` | Exact proxy IPs whose `X-Forwarded-For` is honoured |
| `server.maxBodyBytes` | Request body limit (default 64 KiB) |
| `server.maxConnections` | Concurrent connection cap (default 10 000) |
| `challengeTtlMs` | Challenge lifetime (default 120 s, allowed 10 s – 10 min) |
| `decisionTokenTtlSeconds` | Token `exp` (default 600) |
| `signingKeyPath` | Ed25519 private key PEM. **Required in production**: without it a random key is generated per process |
| `appleAppAttestRootCaPath` | Apple App Attestation Root CA PEM. Without it, App Attest registration returns 503 and iOS requests are unattested |
| `appleRootCaG3Path` | Apple Root CA - G3 (PEM or DER), which signs App Attest receipts. Without it, the App Attest risk metric is not collected (a startup warning says so) |
| `playIntegrityServiceAccountPath` | Google service-account JSON with Play Integrity access. Without it, Android requests are unattested |
| `retention.historyMs`, `retention.verificationRecordsMs` | Retention (default 24 h each) |
| `retention.attestedSubjectsMs` | How long an install or account that attested is remembered for the downgrade rule (default 90 days) |
| `rateLimits.challengesPerMinutePerIp`, `verificationsPerMinutePerIp` | Per IPv4 address or IPv6 /64 (defaults 30 / 30) |
| `rateLimits.challengesPerMinutePerInstall` | Per tenant and install ID (default 10) |
| `rateLimits.appAttestRegistrationsPerDayPerIp` | App Attest key registrations per IP or /64 per day (default 50). Caps key minting by device farms; raise it if many of your users share a carrier-grade NAT address |
| `rateLimits.outcomesPerMinutePerTenant` | `POST /v1/outcomes` requests per tenant per minute (default 120, up to 100 outcomes each) |
| `rateLimits.verificationContextsPerMinutePerTenant` | `POST /v1/verification-contexts` requests per tenant per minute (default 1200: one per verification) |
| `rateLimits.challengesPerMinutePerClientKey` | Tenant-wide valve, shared by all of a tenant's users, so an attacker can exhaust it and lock everyone out. `0` (default) is off; if you set it, set it high and alert on the `tenant_challenge_valve_tripped` log |
| `ipIntel` | `{ "provider": "none" }` or a static CIDR table. Plug a commercial provider in via `IpIntelProvider` |
| `radioLocator` | Where visible Wi-Fi access points and cells are ([protocol §6.4](protocol.md#64-radio-environment-schema-12), rule `radio.location_mismatch`). `{ "provider": "none" }` (default) also stops the SDKs collecting them. `{ "provider": "static", "wifi": [{ "bssid", "latitude", "longitude", "accuracyM" }], "cells": [{ "mcc", "mnc", "areaCode", "cellId", "latitude", "longitude", "accuracyM" }] }`: your own sites (the access points in your stores, depots, offices); MCC/MNC are strings. `{ "provider": "google", "apiKeyPath": "secrets/geolocation.key", "timeoutMs": 1500 }`: the Google Geolocation API, which then receives BSSIDs and cell IDs ([privacy](privacy.md)); the key file is relative to the config. Plug another database in via `RadioLocator`. Metric `geoverify_radio_lookups_total{provider,result}`; outages count in `geoverify_dependency_failures_total{dependency="radio_locator"}` and skip the check |
| `events.store` | `memory` (default, lost on restart), `jsonl` (one file per UTC day in `events.directory`) or `none` (no events, and `/v1/outcomes` is off). See [Data for learning](#data-for-learning) |
| `events.directory` | For `jsonl`, relative to the config file. `config/dev.json` uses `backend/var/events` (git-ignored) |
| `events.retentionMs` | Events and outcomes older than this are deleted (default 90 days). Cover the window in which you learn outcomes: card chargebacks can arrive up to 120 days later |
| `events.pseudonymKeyPath` | At least 32 secret bytes (`openssl rand -base64 48 > secrets/pseudonym.key`): the HMAC key of the install, account and network join keys. Without it they change on every restart. Rotating it severs joins with older events |
| `shadowModels` | Candidate models that score live traffic beside the rules and decide nothing, inline or `{ "path": "models/x.json" }` ([risk-engine.md](risk-engine.md#shadow-models)). `config/dev.json` loads `config/models/example-candidate.json` |
| `tenants[]` | `id`, `clientKeys` (`pk_…`), `secretKeySha256` (from `npm run hash-key -- sk_…`), `minimumLevel`, `requireContext`, `apps[]` (platform, appId, Apple `teamId` + `environment`, Android signing-cert digests, optional `minimumLevel`), `policyOverrides` |
| `tenants[].minimumLevel`, `apps[].minimumLevel` | The client can raise the level, never lower it below these. Pin valuable apps to `high` here rather than trusting the app's configuration |
| `tenants[].requireContext` | Refuse verification challenges without a `context` from your backend (`400 context_required`), so every token is bound to one of your sessions |
| `tenants[].policyOverrides` | Per level, any policy field ([risk-engine.md](risk-engine.md#policies)), e.g. `{ "standard": { "unattested": "allow" } }` for simulators and development tenants. `config/dev.json` sets exactly that |

### Apple device reputation (iOS, optional)

Two Apple signals feed the `DEVICE_REPUTATION_RISK` reason ([risk-engine.md](risk-engine.md)). Both need
a key from the Apple developer account with **DeviceCheck** enabled (Certificates, Identifiers & Profiles →
Keys; download the `.p8` once), set per iOS app:

```json
{
  "platform": "ios",
  "appId": "com.example.geoapp",
  "apple": {
    "teamId": "ABCDE12345",
    "environment": "production",
    "deviceCheckKey": { "keyId": "KEY1234567", "privateKeyPath": "../secrets/AuthKey_KEY1234567.p8" },
    "deviceCheckFlag": { "bit": 0, "expireAfterMonths": 6 }
  }
}
```

- **App Attest risk metric**: `deviceCheckKey` plus the top-level `appleRootCaG3Path`. The backend keeps each
  key's receipt and, after a valid assertion, exchanges it in the background (at most daily) with
  `data[-development].appattest.apple.com`. Refreshed receipts are verified before the metric is stored.
- **DeviceCheck flag** (opt-in, `deviceCheckFlag`): the challenge policy asks the iOS SDK for a DeviceCheck
  token; the backend reads the configured bit on each verification (1.5 s budget, in parallel with
  attestation) and sets it after a hard-fraud rejection with a valid App Attest assertion (`flagOnRules`,
  default `location.simulated`, `integrity.hooking`, `integrity.tamper`). **The two bits belong to the whole
  developer team** and are shared by all its apps: pick a bit no other system of yours uses. Apple keeps them
  until you change them; the backend ignores a flag older than `expireAfterMonths` but never clears one.
- `environment` selects Apple's development or production hosts for both APIs, as for App Attest.
- Paths are relative to the config file. A missing or non-EC key fails at startup.

Create a signing key:

```bash
openssl genpkey -algorithm ed25519 -out secrets/decision-signing.pem
```

## Data for learning

Every decision is also written to an event store, and customers report what they later
learned with `POST /v1/outcomes` ([protocol.md](protocol.md#9-server-to-server-api)).
Together they are the labelled dataset that rule weights and models are measured and trained
on. Nothing here changes a live decision.

- **Verification events**, one per decision (hard rejections included): tenant, app, level,
  decision, public reasons, score, the triggered rules with their details, about 70 named
  features ([src/events/features.ts](../backend/src/events/features.ts): fix accuracy, age and
  provider, mock flags, attestation status and Play verdicts, IP-to-fix distance, carrier and
  IP country, motion statistics, distance and speed since the last verified location,
  per-dimension scores, …), join keys, and each shadow model's answer.
- **Join keys**: install, account (`subject`) and network (IPv4 /24, IPv6 /48) as
  HMAC-SHA256 pseudonyms scoped to the tenant, plus a ~11 km location cell. They let a later
  job count how many installs share a network or how often an account changes device,
  without storing the identifiers.
- **Outcomes**: label, category, source, when observed and when received. The latest wins.
- **Shadow models** ([risk-engine.md](risk-engine.md#shadow-models)) score every request. The
  metric `geoverify_shadow_decisions_total{model,agrees}` shows how often each agrees with the
  live decision.

Export a training table, with an evaluation on the labelled rows:

```bash
npm run export-dataset -- --dir var/events --out dataset.csv --labelled-only
```

One row per verification: identity columns, `label` (1 fraud, 0 legitimate, empty when
unlabelled), one `r_<rule>` column per rule (0 or 1), one `f_<feature>` column per feature,
and each shadow model's score and decision. The summary gives precision, recall and
false-positive rate for the live decisions and each shadow model (flagged = `SUSPICIOUS` or
`REJECTED`). `--format jsonl`, `--tenant` and `--since YYYY-MM-DD` are also available.
`npm run demo` leaves a small labelled example in `var/events`.

The JSONL store suits a pilot on one instance: it appends one line per event and keeps an
in-memory index of the verification IDs within retention. Beyond that, implement
`EventStore` ([src/events/store.ts](../backend/src/events/store.ts)) on a warehouse
(ClickHouse, BigQuery) or a queue in front of one.

Not built yet: pooling join keys across tenants (shared device, network and location
reputation), which needs customer consent in the contract and its own key; the training jobs;
and models served on live traffic (shadow models are in-process linear models).

## Production checklist

With `NODE_ENV=production` the backend runs a preflight (`src/security/preflight.ts`) and
**refuses to start** without `signingKeyPath`, without TLS (`server.tls` or a proxy in
`trustedProxies`), with `/metrics` on the public listener, with the static IP table, with
`pk_test_` client keys, with an iOS app on the App Attest `development` environment, or with an
Android app that accepts any signing certificate. It logs warnings for the rest: no IP
intelligence, App Attest or Play Integrity not configured, tenants that allow unattested results
or do not require a context, in-memory stores, and an in-memory or unkeyed event store.

- [ ] TLS everywhere (`server.tls` or a TLS proxy in `trustedProxies`).
- [ ] `signingKeyPath` set; key stored in a secret manager; rotation plan (publish the new key in JWKS before switching).
- [ ] `appleAppAttestRootCaPath` → Apple's App Attestation Root CA, downloaded from Apple's certificate authority page and checked against its published fingerprint.
- [ ] Apple `environment: "production"` for App Store / TestFlight builds.
- [ ] If you use Apple device reputation: `deviceCheckKey` from a secret manager, `appleRootCaG3Path` →
      Apple Root CA - G3 (checked against Apple's published fingerprint), a DeviceCheck bit no other system
      of your team uses, and a durable App Attest key store (receipts and metrics live there).
- [ ] `playIntegrityServiceAccountPath` set; Play Integrity enabled in Play Console; `certificateSha256Digests` set to your release signing cert.
- [ ] Replace the in-memory stores with shared ones (atomic `consume` / `advanceCounter`).
- [ ] A real IP intelligence provider (geolocation + VPN/proxy/Tor/hosting).
- [ ] A radio locator if you want the Wi-Fi/cell check: the `static` table for your own sites, or `google` with the key in a secret manager and Google named as a processor in your privacy notice. iOS apps add the Access Wi-Fi Information capability.
- [ ] Rate limits sized for real traffic; a shared limiter across instances; edge rate limiting or a WAF in front.
- [ ] `requireContext` on, and your backend checks `lvl`, `asr`, `ctx` and `subj` in every token ([protocol.md](protocol.md#decision-token)).
- [ ] No `unattested: "allow"` override unless unattested results are acceptable for that tenant.
- [ ] `/metrics` reachable only from monitoring.
- [ ] Calibrate rule weights and thresholds on labelled device data ([risk-engine.md](risk-engine.md)).
- [ ] `events.store: "jsonl"` (or a warehouse `EventStore`), `events.pseudonymKeyPath` from the secret manager, the events directory readable only by the service and the data team, encrypted at rest, and `events.retentionMs` written into the customer agreement.
- [ ] Customers send outcomes (`POST /v1/outcomes`) from the first day of a pilot: labels are what any later model is built on.

## Verified vs. not verified here

- Verified by tests: binding vectors, schema validation, every rule, the 28 cross-platform
  decision vectors, challenge expiry, replay and idempotency (including concurrent
  submissions), rate limiting, IP-intel outage, decision-token signing, and the **full App
  Attest attestation + assertion path** under a test root CA built by the tests.
- Also verified by tests: App Attest receipt verification (CMS signature, chain, BER
  variants, payload checks) under a self-built "G3" root, the risk-metric refresh scheduling,
  the DeviceCheck flag rules (anti-griefing, expiry, configured bit), and the Apple API clients
  (JWT, hosts, headers, status handling) against a fake HTTP layer.
- Also verified by tests: the radio section's validation, the static locator, the radio rule's
  margins and movement allowance, and the Google Geolocation client (request body, key header,
  `considerIp: false`, 404 and error handling) against a fake HTTP layer. **Not verified against
  Google's live API**, and the weights (45/25) are first guesses like every other weight.
- **Not verified against real Apple/Google services.** App Attest is implemented from
  Apple's documented format and tested with self-built fixtures; run it against a real
  device before relying on it. The Play Integrity Google API client is tested with a fake
  HTTP layer only. The same holds for Apple's attestation-data and DeviceCheck APIs: Apple's
  documentation leaves some details open (the exact request body of the attestation-data call,
  the encoding of receipt field values, the body of "Bit State Not Found"), and the client
  accepts the plausible variants. Check them against Apple with a real device and key first.
