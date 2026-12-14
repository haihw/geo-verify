import type { Signal } from '../risk/context.ts';
import type { Decision, Level, Reason } from '../protocol/reasons.ts';

/** The response a device received; stored so an identical retry gets the identical answer. */
export interface VerificationResponse {
  verification_id: string;
  challenge_id: string;
  decision: Decision;
  reasons: Reason[];
  assurance: 'attested' | 'unattested';
  /** Effective level the decision was made at; null when the challenge was unknown. */
  verification_level: Level | null;
  location: { latitude: number; longitude: number; horizontal_accuracy_m: number; timestamp_ms: number } | null;
  evaluated_at_ms: number;
  decision_token: string;
  /** Present (false) only when an App Attest assertion named a key this server has not registered. */
  attestation_key_registered?: false;
}

export interface VerificationRecord {
  id: string;
  tenantId: string;
  challengeId: string;
  fingerprint: string | null;
  platform: string;
  appId: string;
  context: string | null;
  subject: string | null;
  score: number | null;
  signals: Signal[];
  attestationProvider: string;
  response: VerificationResponse;
}

export interface VerificationStore {
  put(record: VerificationRecord): Promise<void>;
  get(id: string): Promise<VerificationRecord | null>;
  /** The verification that consumed a challenge, if any. */
  byChallenge(challengeId: string): Promise<VerificationRecord | null>;
}

/** About 1.3 KB each: roughly 260 MB at the cap. */
export const DEFAULT_MAX_RECORDS = 200_000;

export class InMemoryVerificationStore implements VerificationStore {
  readonly #byId = new Map<string, VerificationRecord>();
  readonly #byChallenge = new Map<string, string>();
  readonly #retentionMs: number;
  readonly #maxRecords: number;

  /** `maxRecords` bounds memory whatever the request rate: past it, the oldest records go first. */
  constructor(options: { retentionMs: number; maxRecords?: number }) {
    this.#retentionMs = options.retentionMs;
    this.#maxRecords = options.maxRecords ?? DEFAULT_MAX_RECORDS;
  }

  async put(record: VerificationRecord) {
    while (this.#byId.size >= this.#maxRecords) {
      const [oldestId, oldest] = this.#byId.entries().next().value as [string, VerificationRecord];
      this.#byId.delete(oldestId);
      if (this.#byChallenge.get(oldest.challengeId) === oldestId) this.#byChallenge.delete(oldest.challengeId);
    }
    this.#byId.set(record.id, record);
    if (record.fingerprint !== null) this.#byChallenge.set(record.challengeId, record.id);
  }

  async get(id: string) {
    return this.#byId.get(id) ?? null;
  }

  async byChallenge(challengeId: string) {
    const id = this.#byChallenge.get(challengeId);
    return id ? (this.#byId.get(id) ?? null) : null;
  }

  sweep(nowMs: number): void {
    for (const [id, r] of this.#byId) {
      if (nowMs - r.response.evaluated_at_ms > this.#retentionMs) {
        this.#byId.delete(id);
        if (this.#byChallenge.get(r.challengeId) === id) this.#byChallenge.delete(r.challengeId);
      }
    }
  }
}
