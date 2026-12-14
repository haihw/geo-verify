import type { Tenant } from '../config.ts';
import { HttpError } from '../http/errors.ts';
import type { Clock } from '../util/clock.ts';
import { isObject } from '../util/json.ts';

/** A registered context is claimable this long after the customer backend registers it. */
export const CONTEXT_TTL_MS = 10 * 60_000;
/** Bounds memory whatever the customer backends do: past it, new registrations get 429. */
export const DEFAULT_MAX_CONTEXTS = 200_000;

const BINDING_VALUE = /^[A-Za-z0-9._~:-]{1,128}$/;

/**
 * A `context` the customer backend registered with its secret key, with the account `subject` it
 * belongs to (docs/threat-model.md T3, T5). The app passes the same `context` in its challenge
 * request; the challenge then takes the subject from here, not from the app, and only such a bound
 * subject gets account-level history and attestation state.
 */
export interface RegisteredContext {
  tenantId: string;
  context: string;
  subject: string | null;
  expiresAtMs: number;
  /** The install whose challenge claimed it first; only that install can use it again (SDK retries). */
  claimedBy: string | null;
}

export type ClaimResult = { kind: 'claimed'; entry: RegisteredContext } | { kind: 'not_registered' } | { kind: 'claimed_by_other' };

export interface VerificationContextStore {
  /** False when the tenant already registered this context and it has not expired. */
  put(entry: RegisteredContext, nowMs: number): Promise<boolean>;
  /**
   * Claims the context for `installId`: the first claim wins, the same install may claim it again.
   * Must be atomic across instances in a multi-node deployment.
   */
  claim(tenantId: string, context: string, installId: string, nowMs: number): Promise<ClaimResult>;
}

export class InMemoryVerificationContextStore implements VerificationContextStore {
  readonly #entries = new Map<string, RegisteredContext>();
  readonly #max: number;

  constructor(options: { maxEntries?: number } = {}) {
    this.#max = options.maxEntries ?? DEFAULT_MAX_CONTEXTS;
  }

  async put(entry: RegisteredContext, nowMs: number): Promise<boolean> {
    const key = keyOf(entry.tenantId, entry.context);
    const existing = this.#entries.get(key);
    if (existing && nowMs <= existing.expiresAtMs) return false;
    if (!existing && this.#entries.size >= this.#max) {
      this.sweep(nowMs);
      if (this.#entries.size >= this.#max) throw new HttpError(429, 'too_many_contexts', 'too many registered contexts; retry later', { 'retry-after': '60' });
    }
    this.#entries.set(key, { ...entry });
    return true;
  }

  async claim(tenantId: string, context: string, installId: string, nowMs: number): Promise<ClaimResult> {
    const entry = this.#entries.get(keyOf(tenantId, context));
    if (!entry || nowMs > entry.expiresAtMs) return { kind: 'not_registered' };
    // No await between the check and the write: atomic within this process.
    if (entry.claimedBy === null) entry.claimedBy = installId;
    return entry.claimedBy === installId ? { kind: 'claimed', entry: { ...entry } } : { kind: 'claimed_by_other' };
  }

  sweep(nowMs: number): void {
    for (const [key, e] of this.#entries) if (nowMs > e.expiresAtMs) this.#entries.delete(key);
  }

  get size(): number {
    return this.#entries.size;
  }
}

function keyOf(tenantId: string, context: string): string {
  return `${tenantId}\u0000${context}`;
}

/** `POST /v1/verification-contexts` (secret key): the customer backend starts a verification. */
export class VerificationContextService {
  readonly #store: VerificationContextStore;
  readonly #clock: Clock;

  constructor(deps: { store: VerificationContextStore; clock: Clock }) {
    this.#store = deps.store;
    this.#clock = deps.clock;
  }

  async register(tenant: Tenant, body: unknown): Promise<{ context: string; subject: string | null; expires_at_ms: number }> {
    if (!isObject(body)) throw new HttpError(400, 'invalid_request', 'body must be a JSON object');
    const context = body['context'];
    const subject = body['subject'] ?? null;
    if (typeof context !== 'string' || !BINDING_VALUE.test(context)) {
      throw new HttpError(400, 'invalid_request', 'context must be 1–128 characters of A–Z a–z 0–9 . _ ~ : -');
    }
    if (subject !== null && (typeof subject !== 'string' || !BINDING_VALUE.test(subject))) {
      throw new HttpError(400, 'invalid_request', 'subject must be 1–128 characters of A–Z a–z 0–9 . _ ~ : -');
    }
    const now = this.#clock.nowMs();
    const expiresAtMs = now + CONTEXT_TTL_MS;
    const stored = await this.#store.put({ tenantId: tenant.id, context, subject: subject as string | null, expiresAtMs, claimedBy: null }, now);
    if (!stored) throw new HttpError(409, 'context_already_registered', 'this context is already registered; use a fresh one per verification');
    return { context, subject: subject as string | null, expires_at_ms: expiresAtMs };
  }
}
