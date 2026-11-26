/**
 * Recent verified locations per subject, used for impossible-travel checks. Privacy by design:
 * coordinates are rounded to 3 decimals (~110 m), only the last few entries are kept, and entries
 * expire after the configured retention (default 24 h).
 */
export interface HistoryEntry {
  latitude: number;
  longitude: number;
  horizontalAccuracyM: number;
  /** Server time of the verification, never the device clock. */
  observedAtMs: number;
}

export interface HistoryStore {
  recent(subject: string, nowMs: number): Promise<HistoryEntry[]>;
  append(subject: string, entry: HistoryEntry): Promise<void>;
}

const round3 = (value: number) => Math.round(value * 1000) / 1000;

export class InMemoryHistoryStore implements HistoryStore {
  readonly #entries = new Map<string, HistoryEntry[]>();
  readonly #retentionMs: number;
  readonly #maxPerSubject: number;

  constructor(options: { retentionMs: number; maxPerSubject?: number }) {
    this.#retentionMs = options.retentionMs;
    this.#maxPerSubject = options.maxPerSubject ?? 5;
  }

  async recent(subject: string, nowMs: number): Promise<HistoryEntry[]> {
    const kept = (this.#entries.get(subject) ?? []).filter((e) => nowMs - e.observedAtMs <= this.#retentionMs);
    if (kept.length === 0) this.#entries.delete(subject);
    else this.#entries.set(subject, kept);
    return kept;
  }

  async append(subject: string, entry: HistoryEntry): Promise<void> {
    const list = this.#entries.get(subject) ?? [];
    list.push({ ...entry, latitude: round3(entry.latitude), longitude: round3(entry.longitude) });
    this.#entries.set(subject, list.slice(-this.#maxPerSubject));
  }

  /** Drops expired subjects. Call periodically. */
  sweep(nowMs: number): void {
    for (const [subject, list] of this.#entries) {
      const kept = list.filter((e) => nowMs - e.observedAtMs <= this.#retentionMs);
      if (kept.length === 0) this.#entries.delete(subject);
      else this.#entries.set(subject, kept);
    }
  }
}
