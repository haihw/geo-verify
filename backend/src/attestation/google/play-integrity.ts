import { createSign } from 'node:crypto';
import type { AttestationOutcome, PlaySignals } from '../types.ts';
import type { DeviceTier } from '../../risk/policy.ts';

/**
 * Google Play Integrity (Standard API) verdict evaluation. A verdict establishes app and device
 * integrity properties; it does NOT establish that the location is genuine (AGENT.md §5.3).
 */
export interface PlayIntegrityPayload {
  requestDetails?: { requestPackageName?: string; requestHash?: string; timestampMillis?: string | number };
  appIntegrity?: { appRecognitionVerdict?: string; packageName?: string; certificateSha256Digest?: string[]; versionCode?: string };
  deviceIntegrity?: { deviceRecognitionVerdict?: string[]; recentDeviceActivity?: { deviceActivityLevel?: string } };
  accountDetails?: { appLicensingVerdict?: string };
  environmentDetails?: { playProtectVerdict?: string; appAccessRiskVerdict?: { appsDetected?: string[] } };
}

export class PlayIntegrityDecodeError extends Error {
  /** `invalid_token`: Google rejected the token. `unavailable`: Google could not be reached. */
  readonly kind: 'invalid_token' | 'unavailable';

  constructor(message: string, kind: 'invalid_token' | 'unavailable') {
    super(message);
    this.kind = kind;
  }
}

/** Decrypts and verifies an integrity token, returning the verdict payload. */
export interface PlayIntegrityDecoder {
  decode(packageName: string, token: string): Promise<PlayIntegrityPayload>;
}

export interface PlayIntegrityExpectations {
  packageName: string;
  /** base64url(request_hash) the SDK passed to setRequestHash. */
  requestHash: string;
  nowMs: number;
  /** Tokens older than this are treated as replays. */
  maxTokenAgeMs: number;
  /** Allowed signing-certificate SHA-256 digests (as Play reports them). Empty: not checked. */
  certificateDigests: string[];
}

function deviceTier(verdicts: string[] | undefined): DeviceTier {
  const v = new Set(verdicts ?? []);
  if (v.has('MEETS_STRONG_INTEGRITY')) return 'strong';
  if (v.has('MEETS_DEVICE_INTEGRITY')) return 'device';
  if (v.has('MEETS_BASIC_INTEGRITY')) return 'basic';
  return 'none';
}

const str = (v: unknown): string | undefined => (typeof v === 'string' && v.length > 0 && v.length <= 64 ? v : undefined);

/** The optional verdict fields (docs/threat-model.md T7); malformed values are dropped. */
export function playSignals(payload: PlayIntegrityPayload): PlaySignals {
  const signals: PlaySignals = {};
  const activity = str(payload.deviceIntegrity?.recentDeviceActivity?.deviceActivityLevel);
  if (activity) signals.activityLevel = activity;
  const protect = str(payload.environmentDetails?.playProtectVerdict);
  if (protect) signals.playProtect = protect;
  const apps = payload.environmentDetails?.appAccessRiskVerdict?.appsDetected;
  if (Array.isArray(apps)) signals.appsDetected = apps.map(str).filter((a): a is string => a !== undefined).slice(0, 16);
  const licensing = str(payload.accountDetails?.appLicensingVerdict);
  if (licensing) signals.licensing = licensing;
  return signals;
}

/** Turns a decoded payload into an outcome. Binding, freshness and app identity are hard checks. */
export function evaluatePlayIntegrity(payload: PlayIntegrityPayload, expect: PlayIntegrityExpectations): AttestationOutcome {
  const invalid = (detail: string): AttestationOutcome => ({ status: 'invalid', provider: 'play_integrity', detail });
  const req = payload.requestDetails;
  if (!req || req.requestPackageName !== expect.packageName) return invalid('request_package_mismatch');
  if (req.requestHash !== expect.requestHash) return invalid('request_hash_mismatch');
  const issuedAt = Number(req.timestampMillis);
  if (!Number.isFinite(issuedAt) || issuedAt < expect.nowMs - expect.maxTokenAgeMs || issuedAt > expect.nowMs + 60_000) {
    return invalid('token_stale');
  }

  const tier = deviceTier(payload.deviceIntegrity?.deviceRecognitionVerdict);
  const signals = playSignals(payload);
  const play = Object.keys(signals).length > 0 ? { play: signals } : {};
  const app = payload.appIntegrity;
  switch (app?.appRecognitionVerdict) {
    case 'PLAY_RECOGNIZED':
      break;
    case 'UNRECOGNIZED_VERSION':
      return invalid('app_unrecognized');
    default:
      // UNEVALUATED (or absent): Google could not judge the app. Missing evidence, not fraud.
      return { status: 'unavailable', provider: 'play_integrity', reason: 'app_unevaluated', deviceTier: tier, ...play };
  }
  if (app.packageName !== expect.packageName) return invalid('app_package_mismatch');
  if (expect.certificateDigests.length > 0) {
    const digests = app.certificateSha256Digest ?? [];
    if (!digests.some((d) => expect.certificateDigests.includes(d))) return invalid('certificate_mismatch');
  }
  return { status: 'valid', provider: 'play_integrity', deviceTier: tier, ...play };
}

export interface ServiceAccount {
  client_email: string;
  private_key: string;
  token_uri?: string;
}

/**
 * Decodes tokens with Google's `decodeIntegrityToken` endpoint, authenticating with a service
 * account (OAuth 2.0 JWT bearer). Standard API tokens can only be decrypted by Google.
 * Not exercised against Google in this repository's tests; see docs/backend.md.
 */
export class GoogleApiPlayIntegrityDecoder implements PlayIntegrityDecoder {
  readonly #account: ServiceAccount;
  readonly #fetch: typeof fetch;
  #accessToken: { value: string; expiresAtMs: number } | null = null;

  constructor(account: ServiceAccount, fetchImpl: typeof fetch = fetch) {
    this.#account = account;
    this.#fetch = fetchImpl;
  }

  async decode(packageName: string, token: string): Promise<PlayIntegrityPayload> {
    const accessToken = await this.#token();
    let response: Response;
    try {
      response = await this.#fetch(`https://playintegrity.googleapis.com/v1/${encodeURIComponent(packageName)}:decodeIntegrityToken`, {
        method: 'POST',
        headers: { authorization: `Bearer ${accessToken}`, 'content-type': 'application/json' },
        body: JSON.stringify({ integrity_token: token }),
        signal: AbortSignal.timeout(5000),
      });
    } catch (error) {
      throw new PlayIntegrityDecodeError(`decodeIntegrityToken unreachable: ${(error as Error).message}`, 'unavailable');
    }
    if (response.status === 400) throw new PlayIntegrityDecodeError('token rejected by Google', 'invalid_token');
    if (!response.ok) throw new PlayIntegrityDecodeError(`decodeIntegrityToken HTTP ${response.status}`, 'unavailable');
    const body = (await response.json()) as { tokenPayloadExternal?: PlayIntegrityPayload };
    if (!body.tokenPayloadExternal) throw new PlayIntegrityDecodeError('empty payload', 'unavailable');
    return body.tokenPayloadExternal;
  }

  async #token(): Promise<string> {
    const now = Date.now();
    if (this.#accessToken && this.#accessToken.expiresAtMs - 60_000 > now) return this.#accessToken.value;
    const tokenUri = this.#account.token_uri ?? 'https://oauth2.googleapis.com/token';
    const iat = Math.floor(now / 1000);
    const enc = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const unsigned = `${enc({ alg: 'RS256', typ: 'JWT' })}.${enc({
      iss: this.#account.client_email,
      scope: 'https://www.googleapis.com/auth/playintegrity',
      aud: tokenUri, iat, exp: iat + 3600,
    })}`;
    const signature = createSign('RSA-SHA256').update(unsigned).sign(this.#account.private_key).toString('base64url');
    let response: Response;
    try {
      response = await this.#fetch(tokenUri, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${unsigned}.${signature}` }),
        signal: AbortSignal.timeout(5000),
      });
    } catch (error) {
      throw new PlayIntegrityDecodeError(`OAuth token endpoint unreachable: ${(error as Error).message}`, 'unavailable');
    }
    if (!response.ok) throw new PlayIntegrityDecodeError(`OAuth token HTTP ${response.status}`, 'unavailable');
    const body = (await response.json()) as { access_token?: string; expires_in?: number };
    if (!body.access_token) throw new PlayIntegrityDecodeError('OAuth response without access_token', 'unavailable');
    this.#accessToken = { value: body.access_token, expiresAtMs: now + (body.expires_in ?? 3600) * 1000 };
    return body.access_token;
  }
}
