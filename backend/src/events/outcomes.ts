import type { Tenant } from '../config.ts';
import { HttpError } from '../http/errors.ts';
import type { Logger } from '../observability/log.ts';
import type { Metrics } from '../observability/metrics.ts';
import type { Clock } from '../util/clock.ts';
import { VERIFICATION_ID_PATTERN } from '../util/ids.ts';
import { isObject } from '../util/json.ts';
import {
  OUTCOME_CATEGORIES, OUTCOME_LABELS, OUTCOME_SOURCES,
  type OutcomeCategory, type OutcomeEvent, type OutcomeLabel, type OutcomeSource,
} from './model.ts';
import type { EventStore } from './store.ts';

export const MAX_OUTCOMES_PER_REQUEST = 100;
/** How far in the future a customer's `observed_at_ms` may be (their clock drifts too). */
const MAX_FUTURE_MS = 5 * 60_000;

export interface OutcomeItemResult {
  index: number;
  verification_id: string | null;
  status: 'accepted' | 'unknown_verification' | 'invalid';
  error?: string;
}

export interface OutcomeBatchResult {
  accepted: number;
  rejected: number;
  results: OutcomeItemResult[];
}

/**
 * `POST /v1/outcomes` (docs/protocol.md §9): what a customer later learned about verifications —
 * confirmed fraud, chargebacks, cleared reviews. These labels are what any model is trained and
 * judged on. A tenant can only label its own verifications; the latest label for a verification
 * wins, so corrections are a resubmission. No free text: labels are enumerations, so no personal
 * data can ride along.
 */
export class OutcomeService {
  readonly #d: { events: EventStore; clock: Clock; metrics: Metrics; logger: Logger };

  constructor(deps: { events: EventStore; clock: Clock; metrics: Metrics; logger: Logger }) {
    this.#d = deps;
  }

  async submit(tenant: Tenant, body: unknown): Promise<OutcomeBatchResult> {
    const items = isObject(body) ? body['outcomes'] : undefined;
    if (!Array.isArray(items) || items.length === 0 || items.length > MAX_OUTCOMES_PER_REQUEST) {
      throw new HttpError(400, 'invalid_request', `outcomes must be a list of 1–${MAX_OUTCOMES_PER_REQUEST} items`);
    }
    const results: OutcomeItemResult[] = [];
    for (const [index, item] of items.entries()) {
      const result = await this.#one(tenant, index, item);
      this.#d.metrics.increment('geoverify_outcomes_total', { status: result.status });
      results.push(result);
    }
    const accepted = results.filter((r) => r.status === 'accepted').length;
    this.#d.logger.info('outcomes', { tenant: tenant.id, accepted, rejected: results.length - accepted });
    return { accepted, rejected: results.length - accepted, results };
  }

  async #one(tenant: Tenant, index: number, item: unknown): Promise<OutcomeItemResult> {
    const invalid = (verificationId: string | null, error: string): OutcomeItemResult => ({ index, verification_id: verificationId, status: 'invalid', error });
    if (!isObject(item)) return invalid(null, 'must be an object');
    const id = item['verification_id'];
    if (typeof id !== 'string' || !VERIFICATION_ID_PATTERN.test(id)) return invalid(null, 'verification_id must be a ver_… ID');

    const label = item['label'];
    if (!OUTCOME_LABELS.includes(label as OutcomeLabel)) return invalid(id, `label must be one of ${OUTCOME_LABELS.join(', ')}`);
    const category = item['category'] ?? null;
    if (category !== null) {
      if (label !== 'fraud') return invalid(id, 'category is only for label fraud');
      if (!OUTCOME_CATEGORIES.includes(category as OutcomeCategory)) return invalid(id, `category must be one of ${OUTCOME_CATEGORIES.join(', ')}`);
    }
    const source = item['source'] ?? 'other';
    if (!OUTCOME_SOURCES.includes(source as OutcomeSource)) return invalid(id, `source must be one of ${OUTCOME_SOURCES.join(', ')}`);

    const now = this.#d.clock.nowMs();
    const observed = item['observed_at_ms'] ?? now;
    if (typeof observed !== 'number' || !Number.isSafeInteger(observed) || observed > now + MAX_FUTURE_MS) {
      return invalid(id, 'observed_at_ms must be a time in ms, not in the future');
    }

    // Another tenant's ID looks exactly like one that never existed.
    const info = await this.#d.events.verificationInfo(id);
    if (!info || info.tenant !== tenant.id) return { index, verification_id: id, status: 'unknown_verification' };
    if (observed < info.at) return invalid(id, 'observed_at_ms is before the verification');

    const event: OutcomeEvent = {
      type: 'outcome', v: 1, verification: id, tenant: tenant.id,
      label: label as OutcomeLabel, category: category as OutcomeCategory | null, source: source as OutcomeSource,
      observedAt: observed, receivedAt: now,
    };
    try {
      await this.#d.events.recordOutcome(event);
    } catch {
      // Items before this one are stored; resubmitting the whole batch is safe (latest wins).
      throw new HttpError(503, 'storage_unavailable', 'outcomes could not be stored; retry the request', { 'retry-after': '5' });
    }
    return { index, verification_id: id, status: 'accepted' };
  }
}
