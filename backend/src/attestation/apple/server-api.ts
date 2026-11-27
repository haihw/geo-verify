import { randomUUID, sign, type KeyObject } from 'node:crypto';
import type { Clock } from '../../util/clock.ts';

/**
 * Clients for Apple's device server APIs, authenticated with a developer-account key that has
 * DeviceCheck enabled (the `.p8` file, ES256):
 * - App Attest attestation data: exchange a receipt for a fresh one carrying the fraud risk metric
 *   (Apple, "Assessing fraud risk").
 * - DeviceCheck two bits: two bits per device and developer team that survive app reinstalls
 *   (Apple, "Accessing and modifying per-device data").
 * Not exercised against Apple in this repository's tests; see docs/backend.md.
 */
export interface AppleServerCredential {
  teamId: string;
  /** 10-character Key ID of the `.p8` key. */
  keyId: string;
  privateKey: KeyObject;
}

export type AppleEnvironment = 'development' | 'production';

export type ReceiptRefresh =
  | { kind: 'receipt'; receipt: Buffer }
  /** 304: before the receipt's not-before time; keep the current one. */
  | { kind: 'not_modified' }
  | { kind: 'failed'; status: number | null; retryable: boolean };

export type TwoBitsQuery =
  | { kind: 'bits'; bit0: boolean; bit1: boolean; lastUpdateTime: string | null }
  /** Apple has no bits for this device (never set). */
  | { kind: 'not_set' }
  | { kind: 'invalid_token' }
  | { kind: 'failed'; status: number | null };

export interface AppleServerApi {
  refreshReceipt(credential: AppleServerCredential, environment: AppleEnvironment, receipt: Buffer): Promise<ReceiptRefresh>;
  queryTwoBits(credential: AppleServerCredential, environment: AppleEnvironment, deviceToken: string, timeoutMs: number): Promise<TwoBitsQuery>;
  /** Sets only the bits given. Resolves false when Apple did not accept the update. */
  updateTwoBits(credential: AppleServerCredential, environment: AppleEnvironment, deviceToken: string, bits: { bit0?: boolean; bit1?: boolean }): Promise<boolean>;
}

const ATTESTATION_DATA: Record<AppleEnvironment, string> = {
  development: 'https://data-development.appattest.apple.com/v1/attestationData',
  production: 'https://data.appattest.apple.com/v1/attestationData',
};
const DEVICE_CHECK: Record<AppleEnvironment, string> = {
  development: 'https://api.development.devicecheck.apple.com',
  production: 'https://api.devicecheck.apple.com',
};
/** Apple accepts tokens up to an hour old; renew well before that. */
const JWT_REUSE_MS = 30 * 60_000;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

/** ES256 JWTs for Apple's server APIs: header `kid`, claims `iss` (Team ID) and `iat`. */
export class AppleJwtSigner {
  readonly #clock: Clock;
  readonly #cache = new Map<string, { token: string; issuedAtMs: number }>();

  constructor(clock: Clock) {
    this.#clock = clock;
  }

  token(credential: AppleServerCredential): string {
    const now = this.#clock.nowMs();
    const cacheKey = `${credential.teamId}.${credential.keyId}`;
    const cached = this.#cache.get(cacheKey);
    if (cached && now - cached.issuedAtMs < JWT_REUSE_MS && cached.issuedAtMs <= now) return cached.token;
    const enc = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const unsigned = `${enc({ alg: 'ES256', kid: credential.keyId })}.${enc({ iss: credential.teamId, iat: Math.floor(now / 1000) })}`;
    // JWS wants the raw r||s form, not DER.
    const signature = sign('sha256', Buffer.from(unsigned), { key: credential.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
    const token = `${unsigned}.${signature}`;
    this.#cache.set(cacheKey, { token, issuedAtMs: now });
    return token;
  }
}

export class HttpAppleServerApi implements AppleServerApi {
  readonly #fetch: typeof fetch;
  readonly #clock: Clock;
  readonly #jwt: AppleJwtSigner;
  readonly #timeoutMs: number;

  constructor(options: { clock: Clock; fetch?: typeof fetch; timeoutMs?: number }) {
    this.#clock = options.clock;
    this.#fetch = options.fetch ?? fetch;
    this.#jwt = new AppleJwtSigner(options.clock);
    this.#timeoutMs = options.timeoutMs ?? 5000;
  }

  async refreshReceipt(credential: AppleServerCredential, environment: AppleEnvironment, receipt: Buffer): Promise<ReceiptRefresh> {
    let response: Response;
    try {
      response = await this.#fetch(ATTESTATION_DATA[environment], {
        method: 'POST',
        // Apple's example sends the JWT without a scheme on this endpoint.
        headers: { authorization: this.#jwt.token(credential) },
        body: receipt.toString('base64'),
        signal: AbortSignal.timeout(this.#timeoutMs),
      });
    } catch {
      return { kind: 'failed', status: null, retryable: true };
    }
    if (response.status === 304) return { kind: 'not_modified' };
    if (response.status !== 200) return { kind: 'failed', status: response.status, retryable: response.status === 429 || response.status >= 500 };
    const body = Buffer.from(await response.arrayBuffer());
    const asText = body.toString('ascii').trim();
    // Documented as base64; accept raw DER too.
    const fresh = BASE64.test(asText) ? Buffer.from(asText, 'base64') : body[0] === 0x30 ? body : null;
    return fresh && fresh.length > 0 ? { kind: 'receipt', receipt: fresh } : { kind: 'failed', status: 200, retryable: false };
  }

  async queryTwoBits(credential: AppleServerCredential, environment: AppleEnvironment, deviceToken: string, timeoutMs: number): Promise<TwoBitsQuery> {
    let response: Response;
    try {
      response = await this.#deviceCheck(credential, environment, 'query_two_bits', { device_token: deviceToken }, Math.min(timeoutMs, this.#timeoutMs));
    } catch {
      return { kind: 'failed', status: null };
    }
    const text = (await response.text()).trim();
    if (response.status === 400 && /device token/i.test(text)) return { kind: 'invalid_token' };
    if (response.status !== 200) return { kind: 'failed', status: response.status };
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      // "Bit State Not Found": the device has never had bits set.
      return /not found/i.test(text) || text === '' ? { kind: 'not_set' } : { kind: 'failed', status: 200 };
    }
    if (typeof body !== 'object' || body === null) return { kind: 'failed', status: 200 };
    const b = body as { bit0?: unknown; bit1?: unknown; last_update_time?: unknown };
    return {
      kind: 'bits',
      bit0: b.bit0 === true,
      bit1: b.bit1 === true,
      lastUpdateTime: typeof b.last_update_time === 'string' ? b.last_update_time : null,
    };
  }

  async updateTwoBits(credential: AppleServerCredential, environment: AppleEnvironment, deviceToken: string, bits: { bit0?: boolean; bit1?: boolean }): Promise<boolean> {
    try {
      const response = await this.#deviceCheck(credential, environment, 'update_two_bits', { device_token: deviceToken, ...bits }, this.#timeoutMs);
      await response.arrayBuffer();
      return response.status === 200;
    } catch {
      return false;
    }
  }

  #deviceCheck(credential: AppleServerCredential, environment: AppleEnvironment, path: string, fields: object, timeoutMs: number): Promise<Response> {
    return this.#fetch(`${DEVICE_CHECK[environment]}/v1/${path}`, {
      method: 'POST',
      headers: { authorization: `Bearer ${this.#jwt.token(credential)}`, 'content-type': 'application/json' },
      body: JSON.stringify({ ...fields, transaction_id: randomUUID(), timestamp: this.#clock.nowMs() }),
      signal: AbortSignal.timeout(timeoutMs),
    });
  }
}
