/**
 * Subjects (installs, accounts) that passed attestation recently. An attested subject that later
 * comes back unattested is a downgrade (docs/threat-model.md T1, rule `attestation.downgrade`).
 * Holds subject strings and a timestamp only.
 */
export interface AttestedStore {
  /** True if any of the subjects was marked within the retention period. */
  any(subjects: string[], nowMs: number): Promise<boolean>;
  mark(subjects: string[], nowMs: number): Promise<void>;
}

export class InMemoryAttestedStore implements AttestedStore {
  readonly #lastAttestedMs = new Map<string, number>();
  readonly #retentionMs: number;

  constructor(options: { retentionMs: number }) {
    this.#retentionMs = options.retentionMs;
  }

  async any(subjects: string[], nowMs: number): Promise<boolean> {
    return subjects.some((s) => {
      const at = this.#lastAttestedMs.get(s);
      return at !== undefined && nowMs - at <= this.#retentionMs;
    });
  }

  async mark(subjects: string[], nowMs: number): Promise<void> {
    for (const s of subjects) this.#lastAttestedMs.set(s, nowMs);
  }

  sweep(nowMs: number): void {
    for (const [s, at] of this.#lastAttestedMs) if (nowMs - at > this.#retentionMs) this.#lastAttestedMs.delete(s);
  }
}
