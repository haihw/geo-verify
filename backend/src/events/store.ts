import { createReadStream, mkdirSync, readdirSync } from 'node:fs';
import { appendFile, unlink } from 'node:fs/promises';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import type { Logger } from '../observability/log.ts';
import type { Metrics } from '../observability/metrics.ts';
import { isObject } from '../util/json.ts';
import type { OutcomeEvent, StoredEvent, VerificationEvent } from './model.ts';

export interface VerificationInfo {
  tenant: string;
  at: number;
}

/**
 * Where verification events and outcomes go. Recording a verification never throws and never
 * delays the decision: losing a training row is better than failing a user. Production deployments
 * that outgrow files implement this interface on a warehouse (ClickHouse, BigQuery, …).
 */
export interface EventStore {
  /** false: collection is off (`events.store: "none"`), and outcomes are refused. */
  readonly enabled: boolean;
  /** Fire and forget. */
  recordVerification(event: VerificationEvent): void;
  /** Resolves once stored; rejects if it could not be. */
  recordOutcome(event: OutcomeEvent): Promise<void>;
  /** The tenant and time of a verification still within retention, or null. */
  verificationInfo(id: string): Promise<VerificationInfo | null>;
  /** Resolves once everything recorded so far is written. */
  flush(): Promise<void>;
  /** Drops what is past retention. Call periodically. */
  sweep(nowMs: number): void;
}

export const noEventStore: EventStore = {
  enabled: false,
  recordVerification: () => {},
  recordOutcome: async () => { throw new Error('event collection is off'); },
  verificationInfo: async () => null,
  flush: async () => {},
  sweep: () => {},
};

/** Development and tests: bounded, lost on restart. */
export class InMemoryEventStore implements EventStore {
  readonly enabled = true;
  readonly #events: StoredEvent[] = [];
  readonly #index = new Map<string, VerificationInfo>();
  readonly #retentionMs: number;
  readonly #maxEvents: number;

  constructor(options: { retentionMs: number; maxEvents?: number }) {
    this.#retentionMs = options.retentionMs;
    this.#maxEvents = options.maxEvents ?? 100_000;
  }

  recordVerification(event: VerificationEvent): void {
    this.#events.push(event);
    this.#index.set(event.id, { tenant: event.tenant, at: event.at });
    if (this.#events.length > this.#maxEvents) this.#drop(this.#events.length - this.#maxEvents);
  }

  async recordOutcome(event: OutcomeEvent): Promise<void> {
    this.#events.push(event);
    if (this.#events.length > this.#maxEvents) this.#drop(this.#events.length - this.#maxEvents);
  }

  async verificationInfo(id: string) {
    return this.#index.get(id) ?? null;
  }

  async flush() {}

  /** Everything still held, oldest first. */
  all(): readonly StoredEvent[] {
    return this.#events;
  }

  sweep(nowMs: number): void {
    const cut = this.#events.findIndex((e) => nowMs - eventTime(e) <= this.#retentionMs);
    this.#drop(cut === -1 ? this.#events.length : cut);
  }

  #drop(count: number): void {
    for (const e of this.#events.splice(0, count)) if (e.type === 'verification') this.#index.delete(e.id);
  }
}

export const EVENT_FILE_PATTERN = /^events-(\d{4}-\d{2}-\d{2})\.jsonl$/;
const DAY_MS = 86_400_000;

export function eventFileName(ms: number): string {
  return `events-${new Date(ms).toISOString().slice(0, 10)}.jsonl`;
}

function eventTime(e: StoredEvent): number {
  return e.type === 'verification' ? e.at : e.receivedAt;
}

/**
 * One JSON object per line, one file per UTC day (`events-YYYY-MM-DD.jsonl`), so retention deletes
 * whole files and any tool reads them. Keeps an in-memory index of verification IDs within
 * retention (tenant and time only) to validate outcomes.
 */
export class JsonlEventStore implements EventStore {
  readonly enabled = true;
  readonly #dir: string;
  readonly #retentionMs: number;
  readonly #logger: Logger;
  readonly #metrics: Metrics;
  readonly #index = new Map<string, VerificationInfo>();
  readonly #ready: Promise<void>;
  #queue: Promise<void> = Promise.resolve();

  constructor(options: { directory: string; retentionMs: number; nowMs: number; logger: Logger; metrics: Metrics }) {
    this.#dir = options.directory;
    this.#retentionMs = options.retentionMs;
    this.#logger = options.logger;
    this.#metrics = options.metrics;
    mkdirSync(this.#dir, { recursive: true }); // fail at startup, not on the first event
    // An unreadable day file must not crash the process with an unhandled rejection: log it and
    // carry on with what was read (outcomes for the verifications it held answer 404).
    this.#ready = this.#loadIndex(options.nowMs).catch((error: unknown) => {
      this.#logger.error('event_index_load_failed', { message: error instanceof Error ? error.message : String(error) });
    });
  }

  recordVerification(event: VerificationEvent): void {
    this.#index.set(event.id, { tenant: event.tenant, at: event.at });
    this.#append(event).catch(() => this.#index.delete(event.id));
  }

  recordOutcome(event: OutcomeEvent): Promise<void> {
    return this.#append(event);
  }

  async verificationInfo(id: string) {
    await this.#ready;
    return this.#index.get(id) ?? null;
  }

  async flush() {
    await this.#ready;
    await this.#queue;
  }

  sweep(nowMs: number): void {
    for (const [id, info] of this.#index) if (nowMs - info.at > this.#retentionMs) this.#index.delete(id);
    const expired = listEventFiles(this.#dir).filter((f) => f.dayStartMs + DAY_MS < nowMs - this.#retentionMs);
    for (const file of expired) {
      this.#queue = this.#queue.then(() => unlink(join(this.#dir, file.name))).then(
        () => this.#logger.info('event_file_expired', { file: file.name }),
        () => this.#logger.warn('event_file_delete_failed', { file: file.name }),
      );
    }
  }

  #append(event: StoredEvent): Promise<void> {
    const line = `${JSON.stringify(event)}\n`;
    const path = join(this.#dir, eventFileName(eventTime(event)));
    const write = this.#queue.then(() => appendFile(path, line, { mode: 0o600 }));
    this.#queue = write.then(
      () => this.#metrics.increment('geoverify_events_written_total', { type: event.type }),
      (error: unknown) => {
        this.#metrics.increment('geoverify_event_write_failures_total', { type: event.type });
        this.#logger.error('event_write_failed', { type: event.type, message: error instanceof Error ? error.message : String(error) });
      },
    );
    return write;
  }

  async #loadIndex(nowMs: number): Promise<void> {
    let skipped = 0;
    for await (const e of readEventFiles(this.#dir, { sinceMs: nowMs - this.#retentionMs, onSkip: () => skipped++ })) {
      if (e.type === 'verification' && nowMs - e.at <= this.#retentionMs) this.#index.set(e.id, { tenant: e.tenant, at: e.at });
    }
    if (skipped > 0) this.#logger.warn('event_lines_skipped', { count: skipped });
  }
}

export function listEventFiles(dir: string): { name: string; dayStartMs: number }[] {
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return [];
  }
  return names.flatMap((name) => {
    const m = EVENT_FILE_PATTERN.exec(name);
    return m ? [{ name, dayStartMs: Date.parse(`${m[1]}T00:00:00Z`) }] : [];
  }).sort((a, b) => a.dayStartMs - b.dayStartMs);
}

/** Every well-formed event in a directory, oldest file first. Lines that do not parse are skipped. */
export async function* readEventFiles(dir: string, options: { sinceMs?: number; onSkip?: () => void } = {}): AsyncGenerator<StoredEvent> {
  for (const file of listEventFiles(dir)) {
    if (options.sinceMs !== undefined && file.dayStartMs + DAY_MS < options.sinceMs) continue;
    const lines = createInterface({ input: createReadStream(join(dir, file.name), 'utf8'), crlfDelay: Infinity });
    for await (const line of lines) {
      if (line.trim() === '') continue;
      const e = parseEvent(line);
      if (e) yield e;
      else options.onSkip?.();
    }
  }
}

function parseEvent(line: string): StoredEvent | null {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return null;
  }
  if (!isObject(value) || value['v'] !== 1 || typeof value['tenant'] !== 'string') return null;
  if (value['type'] === 'verification' && typeof value['id'] === 'string' && typeof value['at'] === 'number') return value as unknown as VerificationEvent;
  if (value['type'] === 'outcome' && typeof value['verification'] === 'string' && typeof value['receivedAt'] === 'number') return value as unknown as OutcomeEvent;
  return null;
}
