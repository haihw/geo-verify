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
| `challengeTtlMs` | Challenge lifetime (default 120 s, allowed 10 s – 10 min) |
| `decisionTokenTtlSeconds` | Token `exp` (default 600) |
| `signingKeyPath` | Ed25519 private key PEM. **Required in production**: without it a random key is generated per process |
| `appleAppAttestRootCaPath` | Apple App Attestation Root CA PEM. Without it, App Attest registration returns 503 and iOS requests are unattested |
| `playIntegrityServiceAccountPath` | Google service-account JSON with Play Integrity access. Without it, Android requests are unattested |
| `retention.historyMs`, `retention.verificationRecordsMs` | Retention (default 24 h each) |
| `rateLimits.*` | Per-IP and per-tenant token buckets (per minute) |
| `ipIntel` | `{ "provider": "none" }` or a static CIDR table. Plug a commercial provider in via `IpIntelProvider` |
| `tenants[]` | `id`, `clientKeys` (`pk_…`), `secretKeySha256` (from `npm run hash-key -- sk_…`), `minimumLevel`, `apps[]` (platform, appId, Apple `teamId` + `environment`, Android signing-cert digests), `policyOverrides` |

Create a signing key:

```bash
openssl genpkey -algorithm ed25519 -out secrets/decision-signing.pem
```

## Production checklist

- [ ] TLS everywhere (`server.tls` or a TLS proxy in `trustedProxies`).
- [ ] `signingKeyPath` set; key stored in a secret manager; rotation plan (publish the new key in JWKS before switching).
- [ ] `appleAppAttestRootCaPath` → Apple's App Attestation Root CA, downloaded from Apple's certificate authority page and checked against its published fingerprint.
- [ ] Apple `environment: "production"` for App Store / TestFlight builds.
- [ ] `playIntegrityServiceAccountPath` set; Play Integrity enabled in Play Console; `certificateSha256Digests` set to your release signing cert.
- [ ] Replace the in-memory stores with shared ones (atomic `consume` / `advanceCounter`).
- [ ] A real IP intelligence provider (geolocation + VPN/proxy/Tor/hosting).
- [ ] Rate limits sized for real traffic; a shared limiter across instances.
- [ ] `/metrics` reachable only from monitoring.
- [ ] Calibrate rule weights and thresholds on labelled device data ([risk-engine.md](risk-engine.md)).

## Verified vs. not verified here

- Verified by tests: binding vectors, schema validation, every rule, the 18 cross-platform
  decision vectors, challenge expiry, replay and idempotency (including concurrent
  submissions), rate limiting, IP-intel outage, decision-token signing, and the **full App
  Attest attestation + assertion path** under a test root CA built by the tests.
- **Not verified against real Apple/Google services.** App Attest is implemented from
  Apple's documented format and tested with self-built fixtures; run it against a real
  device before relying on it. The Play Integrity Google API client is tested with a fake
  HTTP layer only.
