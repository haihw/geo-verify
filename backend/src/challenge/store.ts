import type { Level, Platform } from '../protocol/reasons.ts';

export type ChallengePurpose = 'verification' | 'app_attest_registration';

export interface ChallengeRecord {
  id: string;
  nonce: Buffer;
  tenantId: string;
  platform: Platform;
  appId: string;
  installId: string;
  purpose: ChallengePurpose;
  /** Effective level: max(requested, tenant minimum, app minimum). */
  level: Level;
  /** Customer one-time session value, echoed as the `ctx` claim (docs/threat-model.md T3). */
  context: string | null;
  /** Customer's opaque account handle, echoed as `subj`. */
  subject: string | null;
  /**
   * The subject came from a context the customer backend registered with its secret key, not from
   * the app. Only then is account-level history and attestation state read and written.
   */
  subjectBound?: boolean;
  issuedAtMs: number;
  expiresAtMs: number;
}

export type ConsumeResult = { first: true } | { first: false; fingerprint: string };

/**
 * Single-use challenge storage. `consume` must be atomic across instances in a multi-node
 * deployment (e.g. Redis `SET NX`), because it is the replay-protection boundary.
 */
export interface ChallengeStore {
  put(record: ChallengeRecord): Promise<void>;
  get(id: string): Promise<ChallengeRecord | null>;
  /** Marks the challenge used by a submission with this fingerprint; reports an earlier use. */
  consume(id: string, fingerprint: string): Promise<ConsumeResult>;
}

export class InMemoryChallengeStore implements ChallengeStore {
  readonly #records = new Map<string, { record: ChallengeRecord; consumedBy: string | null }>();
  /** Consumed challenges are remembered this long after expiry, so late retries stay idempotent. */
  readonly #graceMs: number;

  constructor(options: { graceAfterExpiryMs?: number } = {}) {
    this.#graceMs = options.graceAfterExpiryMs ?? 10 * 60_000;
  }

  async put(record: ChallengeRecord) {
    this.#records.set(record.id, { record, consumedBy: null });
  }

  async get(id: string) {
    return this.#records.get(id)?.record ?? null;
  }

  async consume(id: string, fingerprint: string): Promise<ConsumeResult> {
    const entry = this.#records.get(id);
    if (!entry) throw new Error('consume() on unknown challenge');
    // No await between the check and the write: atomic within this process.
    if (entry.consumedBy === null) {
      entry.consumedBy = fingerprint;
      return { first: true };
    }
    return { first: false, fingerprint: entry.consumedBy };
  }

  sweep(nowMs: number): void {
    for (const [id, { record }] of this.#records) if (nowMs > record.expiresAtMs + this.#graceMs) this.#records.delete(id);
  }

  get size(): number {
    return this.#records.size;
  }
}
