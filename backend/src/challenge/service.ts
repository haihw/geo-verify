import { randomBytes } from 'node:crypto';
import type { Tenant, TenantApp } from '../config.ts';
import { HttpError } from '../http/errors.ts';
import type { Level, Platform } from '../protocol/reasons.ts';
import { maxLevel, resolvePolicy, type LevelPolicy } from '../risk/policy.ts';
import { b64url } from '../util/base64url.ts';
import type { Clock } from '../util/clock.ts';
import { randomId } from '../util/ids.ts';
import { isObject } from '../util/json.ts';
import type { VerificationContextStore } from './contexts.ts';
import type { ChallengePurpose, ChallengeStore } from './store.ts';

const INSTALL_ID = /^[0-9a-fA-F-]{36}$/;
/** `context` and `subject`: opaque to us, URL-safe, short (protocol §4). */
export const BINDING_VALUE = /^[A-Za-z0-9._~:-]{1,128}$/;
const NONCE_BYTES = 32;

export interface ChallengeResponse {
  challenge_id: string;
  nonce: string;
  issued_at_ms: number;
  expires_at_ms: number;
  policy: {
    verification_level: Level;
    attestation: LevelPolicy['attestation'];
    location: { desired_accuracy_m: number; timeout_ms: number; max_fix_age_ms: number; max_fixes: number };
    motion: { enabled: boolean; window_ms: number; sample_rate_hz: number };
    network: { enabled: boolean };
    integrity_checks: { enabled: boolean };
    /** Schema 1.1: whether the iOS SDK should add a DeviceCheck device token to the evidence. */
    device_check: { enabled: boolean };
    /** Schema 1.2: whether the SDK should add the visible Wi-Fi access points and cells. */
    radio: { enabled: boolean; max_wifi: number; max_cells: number };
  };
}

/** Issues short-lived, single-use challenges with a 256-bit CSPRNG nonce (docs/protocol.md §4). */
export class ChallengeService {
  readonly #store: ChallengeStore;
  readonly #clock: Clock;
  readonly #ttlMs: number;
  readonly #deviceCheckEnabled: (app: TenantApp) => boolean;
  readonly #radioLocatorConfigured: boolean;
  readonly #contexts: VerificationContextStore | null;

  constructor(deps: {
    store: ChallengeStore; clock: Clock; ttlMs: number; deviceCheckEnabled?: (app: TenantApp) => boolean;
    /** A radio locator is configured; without one the radio environment is never asked for. */
    radioLocatorConfigured?: boolean;
    /** Contexts registered by customer backends (`POST /v1/verification-contexts`). */
    contexts?: VerificationContextStore | null;
  }) {
    this.#store = deps.store;
    this.#contexts = deps.contexts ?? null;
    this.#clock = deps.clock;
    this.#ttlMs = deps.ttlMs;
    this.#deviceCheckEnabled = deps.deviceCheckEnabled ?? (() => false);
    this.#radioLocatorConfigured = deps.radioLocatorConfigured ?? false;
  }

  async issue(tenant: Tenant, body: unknown): Promise<ChallengeResponse> {
    if (!isObject(body)) throw new HttpError(400, 'invalid_request', 'body must be a JSON object');
    const purpose = body['purpose'] ?? 'verification';
    const platform = body['platform'];
    const appId = body['app_id'];
    const installId = body['install_id'];
    const requested = body['verification_level'] ?? 'standard';
    const context = body['context'] ?? null;
    const subject = body['subject'] ?? null;
    if (purpose !== 'verification' && purpose !== 'app_attest_registration') throw new HttpError(400, 'invalid_request', 'purpose is invalid');
    if (platform !== 'ios' && platform !== 'android') throw new HttpError(400, 'invalid_request', 'platform must be ios or android');
    if (typeof appId !== 'string' || appId.length === 0 || appId.length > 255) throw new HttpError(400, 'invalid_request', 'app_id is required');
    if (typeof installId !== 'string' || !INSTALL_ID.test(installId)) throw new HttpError(400, 'invalid_request', 'install_id must be a UUID');
    if (requested !== 'standard' && requested !== 'high') throw new HttpError(400, 'invalid_request', 'verification_level must be standard or high');
    if (purpose === 'app_attest_registration' && platform !== 'ios') throw new HttpError(400, 'invalid_request', 'app_attest_registration is iOS only');
    for (const [name, value] of [['context', context], ['subject', subject]] as const) {
      if (value !== null && (typeof value !== 'string' || !BINDING_VALUE.test(value))) {
        throw new HttpError(400, 'invalid_request', `${name} must be 1–128 characters of A–Z a–z 0–9 . _ ~ : -`);
      }
      if (value !== null && purpose !== 'verification') throw new HttpError(400, 'invalid_request', `${name} applies to verification challenges only`);
    }
    if (purpose === 'verification' && context === null && tenant.requireContext) {
      throw new HttpError(400, 'context_required', 'this tenant requires a context from your backend in every verification');
    }
    const app = tenant.apps.find((a) => a.platform === platform && a.appId === appId);
    if (!app) throw new HttpError(403, 'app_not_allowed', 'app is not registered for this client key');

    // The client can raise the level, never lower it below the tenant's or the app's minimum (T2).
    const level = maxLevel(maxLevel(requested, tenant.minimumLevel), app.minimumLevel ?? 'standard');
    const policy = resolvePolicy(level, tenant.policyOverrides);
    const now = this.#clock.nowMs();

    // A context the customer backend registered brings the account subject with it. Only such a
    // bound subject gets account-level history and attestation state: a subject the app names on
    // its own could be anyone's handle (docs/threat-model.md T5).
    let boundSubject: string | null = null;
    if (context !== null && this.#contexts) {
      const claim = await this.#contexts.claim(tenant.id, context as string, installId.toLowerCase(), now);
      if (claim.kind === 'claimed_by_other') throw new HttpError(409, 'context_already_used', 'this context was already used by another install');
      if (claim.kind === 'claimed' && claim.entry.subject !== null) {
        if (subject !== null && subject !== claim.entry.subject) throw new HttpError(400, 'subject_mismatch', 'subject differs from the one registered with this context');
        boundSubject = claim.entry.subject;
      }
    }
    const record = {
      id: randomId('chl'),
      nonce: randomBytes(NONCE_BYTES),
      tenantId: tenant.id,
      platform: platform as Platform,
      appId,
      installId: installId.toLowerCase(),
      purpose: purpose as ChallengePurpose,
      level,
      context: context as string | null,
      subject: boundSubject ?? (subject as string | null),
      subjectBound: boundSubject !== null,
      issuedAtMs: now,
      expiresAtMs: now + this.#ttlMs,
    };
    await this.#store.put(record);
    const c = policy.collection;
    return {
      challenge_id: record.id,
      nonce: b64url(record.nonce),
      issued_at_ms: record.issuedAtMs,
      expires_at_ms: record.expiresAtMs,
      policy: {
        verification_level: level,
        attestation: policy.attestation,
        location: { desired_accuracy_m: c.desiredAccuracyM, timeout_ms: c.timeoutMs, max_fix_age_ms: c.maxFixAgeMs, max_fixes: c.maxFixes },
        motion: { enabled: c.motionEnabled, window_ms: c.motionWindowMs, sample_rate_hz: c.motionSampleRateHz },
        network: { enabled: c.networkEnabled },
        integrity_checks: { enabled: c.integrityChecksEnabled },
        device_check: { enabled: record.purpose === 'verification' && this.#deviceCheckEnabled(app) },
        radio: {
          enabled: record.purpose === 'verification' && this.#radioLocatorConfigured && c.radioEnabled,
          max_wifi: c.radioMaxWifi,
          max_cells: c.radioMaxCells,
        },
      },
    };
  }
}
