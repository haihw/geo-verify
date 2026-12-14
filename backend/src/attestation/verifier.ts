import type { X509Certificate } from 'node:crypto';
import type { Tenant, TenantApp } from '../config.ts';
import type { ChallengeRecord } from '../challenge/store.ts';
import { HttpError } from '../http/errors.ts';
import { registrationHash } from '../protocol/binding.ts';
import { b64url, fromB64Any, fromB64url } from '../util/base64url.ts';
import type { Clock } from '../util/clock.ts';
import { isObject, type JsonObject } from '../util/json.ts';
import { verifyAssertion, verifyAttestation } from './apple/app-attest.ts';
import type { AppAttestKeyStore } from './apple/key-store.ts';
import type { AttestedStore } from '../history/attested.ts';
import { installSubject } from '../history/subjects.ts';
import { initialRefreshAfterMs, type AppAttestRiskMetric } from './apple/risk-metric.ts';
import { evaluatePlayIntegrity, PlayIntegrityDecodeError, type PlayIntegrityDecoder } from './google/play-integrity.ts';
import type { AttestationOutcome } from './types.ts';

/** The `attestation` object of a verification submission (docs/protocol.md §7), shape-checked. */
export type AttestationEnvelope =
  | { provider: 'apple_app_attest'; keyId: string; assertion: Buffer }
  | { provider: 'play_integrity'; token: string }
  | { provider: 'none'; unavailableReason: string };

const NONE_REASONS = new Set(['unsupported', 'not_configured', 'disabled_by_policy', 'play_services_unavailable', 'key_registration_failed', 'error']);

/** Returns null when the envelope is malformed. */
export function parseAttestationEnvelope(value: unknown): AttestationEnvelope | null {
  if (value === undefined || value === null) return { provider: 'none', unavailableReason: 'error' };
  if (!isObject(value)) return null;
  const o: JsonObject = value;
  switch (o['provider']) {
    case 'apple_app_attest': {
      const keyId = o['key_id'];
      const assertion = typeof o['assertion'] === 'string' && o['assertion'].length <= 8192 ? fromB64url(o['assertion']) : null;
      if (typeof keyId !== 'string' || keyId.length > 128 || !assertion) return null;
      return { provider: 'apple_app_attest', keyId, assertion };
    }
    case 'play_integrity': {
      const token = o['token'];
      if (typeof token !== 'string' || token.length === 0 || token.length > 16_384) return null;
      return { provider: 'play_integrity', token };
    }
    case 'none': {
      const reason = o['unavailable_reason'];
      return { provider: 'none', unavailableReason: typeof reason === 'string' && NONE_REASONS.has(reason) ? reason : 'error' };
    }
    default:
      return null;
  }
}

/** Canonical form for submission fingerprints (idempotency vs. replay). */
export function canonicalEnvelope(e: AttestationEnvelope): string {
  switch (e.provider) {
    case 'apple_app_attest': return `apple|${e.keyId}|${b64url(e.assertion)}`;
    case 'play_integrity': return `play|${e.token}`;
    case 'none': return `none|${e.unavailableReason}`;
  }
}

export interface AttestationDeps {
  clock: Clock;
  appAttestKeys: AppAttestKeyStore;
  /** null when App Attest is not configured on this backend. */
  appleRootCa: X509Certificate | null;
  /** null when Play Integrity is not configured on this backend. */
  playIntegrity: PlayIntegrityDecoder | null;
  /** Max age of a Play Integrity token: the challenge TTL plus slack. */
  maxTokenAgeMs: number;
  /** null when the App Attest risk metric is not configured. */
  riskMetric?: AppAttestRiskMetric | null;
  /** Remembers installs that registered an App Attest key (rule `attestation.downgrade`). */
  attested?: AttestedStore;
}

/**
 * Verifies a submission's attestation against the request hash. All conclusions come from
 * server-side cryptographic checks; the client can only choose which evidence to present.
 */
export class AttestationVerifier {
  readonly #deps: AttestationDeps;

  constructor(deps: AttestationDeps) {
    this.#deps = deps;
  }

  async verify(envelope: AttestationEnvelope, challenge: ChallengeRecord, app: TenantApp, requestHash: Buffer): Promise<AttestationOutcome> {
    switch (envelope.provider) {
      case 'none':
        return { status: 'unavailable', provider: 'none', reason: envelope.unavailableReason };
      case 'apple_app_attest':
        if (challenge.platform !== 'ios') return { status: 'invalid', provider: 'apple_app_attest', detail: 'platform_mismatch' };
        return this.#appAttest(envelope, challenge, app, requestHash);
      case 'play_integrity':
        if (challenge.platform !== 'android') return { status: 'invalid', provider: 'play_integrity', detail: 'platform_mismatch' };
        return this.#playIntegrity(envelope.token, app, requestHash);
    }
  }

  async #appAttest(e: { keyId: string; assertion: Buffer }, challenge: ChallengeRecord, app: TenantApp, requestHash: Buffer): Promise<AttestationOutcome> {
    const keyIdBytes = fromB64Any(e.keyId);
    if (!keyIdBytes || keyIdBytes.length !== 32) return { status: 'invalid', provider: 'apple_app_attest', detail: 'key_id' };
    const key = await this.#deps.appAttestKeys.get(b64url(keyIdBytes));
    if (!app.apple) return { status: 'unavailable', provider: 'apple_app_attest', reason: 'not_configured' };
    // Unknown key: we cannot check it. Not proof of fraud (the key store may have been reset); the response
    // tells the SDK so it registers a new key (protocol §7 `attestation_key_registered`).
    if (!key) return { status: 'unavailable', provider: 'apple_app_attest', reason: 'key_not_registered' };
    if (key.tenantId !== challenge.tenantId || key.appId !== challenge.appId || key.installId !== challenge.installId) {
      return { status: 'invalid', provider: 'apple_app_attest', detail: 'key_binding' };
    }
    const result = verifyAssertion({
      assertion: e.assertion,
      clientDataHash: requestHash,
      key,
      app: { teamId: app.apple.teamId, bundleId: app.appId, environment: app.apple.environment },
    });
    if (!result.ok) return { status: 'invalid', provider: 'apple_app_attest', detail: result.error };
    if (!(await this.#deps.appAttestKeys.advanceCounter(key.keyId, key.counter, result.counter))) {
      return { status: 'invalid', provider: 'apple_app_attest', detail: 'counter_race' };
    }
    const riskMetric = this.#deps.riskMetric;
    if (!riskMetric) return { status: 'valid', provider: 'apple_app_attest', keyId: key.keyId };
    // Scored from the previous refresh; the next one runs in the background.
    const metric = riskMetric.currentMetric(key);
    const unavailable = riskMetric.unavailable(key, app);
    riskMetric.refreshIfDue(key, app);
    return {
      status: 'valid',
      provider: 'apple_app_attest',
      keyId: key.keyId,
      ...(metric === undefined ? {} : { riskMetric: metric }),
      ...(unavailable ? { riskMetricUnavailable: true as const } : {}),
    };
  }

  async #playIntegrity(token: string, app: TenantApp, requestHash: Buffer): Promise<AttestationOutcome> {
    const decoder = this.#deps.playIntegrity;
    if (!decoder) return { status: 'unavailable', provider: 'play_integrity', reason: 'not_configured' };
    try {
      const payload = await decoder.decode(app.appId, token);
      return evaluatePlayIntegrity(payload, {
        packageName: app.appId,
        requestHash: b64url(requestHash),
        nowMs: this.#deps.clock.nowMs(),
        maxTokenAgeMs: this.#deps.maxTokenAgeMs,
        certificateDigests: app.android?.certificateSha256Digests ?? [],
      });
    } catch (error) {
      if (error instanceof PlayIntegrityDecodeError && error.kind === 'invalid_token') {
        return { status: 'invalid', provider: 'play_integrity', detail: 'token_invalid' };
      }
      // Google unreachable: evidence missing, not fraud.
      return { status: 'unavailable', provider: 'play_integrity', reason: 'decoder_unavailable' };
    }
  }
}

/** App Attest key registration (docs/protocol.md §5). Throws HttpError on any failure. */
export async function registerAppAttestKey(
  deps: AttestationDeps & { challenges: { get(id: string): Promise<ChallengeRecord | null>; consume(id: string, f: string): Promise<{ first: boolean }> } },
  tenant: Tenant,
  body: unknown,
): Promise<{ key_id: string; status: 'registered' }> {
  if (!isObject(body)) throw new HttpError(400, 'invalid_request', 'body must be a JSON object');
  const { challenge_id: challengeId, key_id: keyId, attestation_object: attestationText } = body;
  if (typeof challengeId !== 'string' || typeof keyId !== 'string' || typeof attestationText !== 'string' || attestationText.length > 32_768) {
    throw new HttpError(400, 'invalid_request', 'challenge_id, key_id and attestation_object are required');
  }
  const attestationObject = fromB64url(attestationText);
  if (!attestationObject) throw new HttpError(400, 'invalid_request', 'attestation_object must be base64url');

  const challenge = await deps.challenges.get(challengeId);
  if (!challenge || challenge.tenantId !== tenant.id || challenge.purpose !== 'app_attest_registration') {
    throw new HttpError(400, 'challenge_invalid', 'unknown challenge');
  }
  const consumed = await deps.challenges.consume(challengeId, `register|${keyId}`);
  if (!consumed.first) throw new HttpError(400, 'challenge_invalid', 'challenge already used');
  if (deps.clock.nowMs() > challenge.expiresAtMs) throw new HttpError(400, 'challenge_expired', 'challenge expired');
  if (!deps.appleRootCa) throw new HttpError(503, 'attestation_not_configured', 'App Attest is not configured on this server');
  const app = tenant.apps.find((a) => a.platform === 'ios' && a.appId === challenge.appId);
  if (!app?.apple) throw new HttpError(400, 'app_not_allowed', 'app has no App Attest configuration');

  const result = verifyAttestation({
    attestationObject,
    keyId,
    clientDataHash: registrationHash(challengeId, challenge.nonce, keyId),
    app: { teamId: app.apple.teamId, bundleId: app.appId, environment: app.apple.environment },
    rootCa: deps.appleRootCa,
    nowMs: deps.clock.nowMs(),
  });
  if (!result.ok) throw new HttpError(400, 'attestation_invalid', `attestation rejected (${result.error})`);

  const canonicalKeyId = b64url(result.keyIdBytes);
  // Re-registering an existing key would reset its counter and re-open old assertions to replay.
  if (await deps.appAttestKeys.get(canonicalKeyId)) throw new HttpError(409, 'key_already_registered', 'key already registered');
  const registeredAtMs = deps.clock.nowMs();
  await deps.appAttestKeys.put({
    keyId: canonicalKeyId,
    tenantId: tenant.id,
    appId: challenge.appId,
    installId: challenge.installId,
    publicKeySpkiDer: result.publicKeySpkiDer,
    counter: 0,
    registeredAtMs,
    // Kept to exchange with Apple for receipts that carry the risk metric (it carries none itself).
    receipt: result.receipt,
    riskMetric: null,
    receiptRefreshAfterMs: initialRefreshAfterMs(result.receipt, registeredAtMs),
  });
  // From now on this install can attest: an unattested verification from it is a downgrade.
  await deps.attested?.mark([installSubject(challenge)], registeredAtMs);
  return { key_id: keyId, status: 'registered' };
}
