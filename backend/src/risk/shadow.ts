import type { Features, ShadowResult } from '../events/model.ts';
import type { Decision } from '../protocol/reasons.ts';
import type { Signal } from './context.ts';

/**
 * A candidate model that runs beside the rules on live traffic and decides nothing
 * (docs/risk-engine.md "Shadow models"). Its answers go to the event store, so it can be compared
 * with the live decision and with the outcomes customers report before anyone switches to it.
 */
export interface ShadowModel {
  readonly id: string;
  evaluate(input: ShadowInput): ShadowResult;
}

export interface ShadowInput {
  features: Features;
  signals: readonly Signal[];
}

/**
 * A linear model over rule hits and features, the format an offline training job exports
 * (logistic regression, or re-calibrated rule weights).
 *
 * Weight keys:
 * - `rule:<rule id>`: added when that rule triggered.
 * - `feature:<name>`: times the feature's value (true = 1, false = 0; null or text adds nothing).
 * - `feature:<name>=<value>`: added when the feature equals that value (categorical features).
 *
 * The output is 0–100: the sum clamped (`identity`), or 100 × sigmoid(sum) (`logistic`). The live
 * engine's hard rules keep their precedence: any `reject` signal is REJECTED and any `unable`
 * signal UNABLE_TO_VERIFY, whatever the model says. A model only replaces the weighted score.
 */
export interface LinearModelSpec {
  id: string;
  kind: 'linear';
  link: 'identity' | 'logistic';
  intercept: number;
  weights: Record<string, number>;
  thresholds: { suspicious: number; reject: number };
}

export const MODEL_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const WEIGHT_KEY_PATTERN = /^(rule:[a-z_]+\.[a-z0-9_]+|feature:[a-z0-9_]+(=[^=]{1,64})?)$/;
const MAX_WEIGHTS = 5000;

/** Problems with a model spec, empty when it is usable. */
export function validateModelSpec(spec: unknown): string[] {
  const s = spec as Partial<LinearModelSpec> | null;
  if (!s || typeof s !== 'object') return ['must be an object'];
  const problems: string[] = [];
  if (typeof s.id !== 'string' || !MODEL_ID_PATTERN.test(s.id)) problems.push('id must be 1–64 of a-z, 0-9, ".", "_", "-"');
  if (s.kind !== 'linear') problems.push('kind must be "linear"');
  if (s.link !== 'identity' && s.link !== 'logistic') problems.push('link must be "identity" or "logistic"');
  if (typeof s.intercept !== 'number' || !Number.isFinite(s.intercept)) problems.push('intercept must be a number');
  if (!s.weights || typeof s.weights !== 'object' || Array.isArray(s.weights)) {
    problems.push('weights must be an object');
  } else {
    const entries = Object.entries(s.weights);
    if (entries.length > MAX_WEIGHTS) problems.push(`at most ${MAX_WEIGHTS} weights`);
    for (const [key, w] of entries) {
      if (!WEIGHT_KEY_PATTERN.test(key)) problems.push(`weight key ${key} must be rule:<id>, feature:<name> or feature:<name>=<value>`);
      if (typeof w !== 'number' || !Number.isFinite(w)) problems.push(`weight ${key} must be a number`);
    }
  }
  const t = s.thresholds;
  if (!t || typeof t.suspicious !== 'number' || typeof t.reject !== 'number' || !(t.suspicious >= 0 && t.suspicious <= t.reject && t.reject <= 100)) {
    problems.push('thresholds must satisfy 0 ≤ suspicious ≤ reject ≤ 100');
  }
  return problems;
}

export class LinearShadowModel implements ShadowModel {
  readonly id: string;
  readonly #spec: LinearModelSpec;
  readonly #rules: [string, number][] = [];
  readonly #numeric: [string, number][] = [];
  readonly #categorical: [string, string, number][] = [];

  constructor(spec: LinearModelSpec) {
    const problems = validateModelSpec(spec);
    if (problems.length > 0) throw new Error(`shadow model ${String(spec?.id)}: ${problems.join('; ')}`);
    this.id = spec.id;
    this.#spec = spec;
    for (const [key, w] of Object.entries(spec.weights)) {
      if (key.startsWith('rule:')) {
        this.#rules.push([key.slice(5), w]);
      } else {
        const [name, value] = key.slice(8).split('=') as [string, string | undefined];
        if (value === undefined) this.#numeric.push([name, w]);
        else this.#categorical.push([name, value, w]);
      }
    }
  }

  evaluate({ features, signals }: ShadowInput): ShadowResult {
    const fired = new Set(signals.map((s) => s.rule));
    let sum = this.#spec.intercept;
    for (const [rule, w] of this.#rules) if (fired.has(rule)) sum += w;
    for (const [name, w] of this.#numeric) {
      const v = features[name];
      if (typeof v === 'number') sum += w * v;
      else if (typeof v === 'boolean') sum += v ? w : 0;
    }
    for (const [name, value, w] of this.#categorical) {
      const v = features[name];
      if (v !== null && v !== undefined && String(v) === value) sum += w;
    }
    const raw = this.#spec.link === 'logistic' ? 100 / (1 + Math.exp(-sum)) : Math.min(100, Math.max(0, sum));
    const score = Math.round(raw * 100) / 100;

    const t = this.#spec.thresholds;
    let decision: Decision;
    if (signals.some((s) => s.action === 'reject')) decision = 'REJECTED';
    else if (signals.some((s) => s.action === 'unable')) decision = 'UNABLE_TO_VERIFY';
    else if (score >= t.reject) decision = 'REJECTED';
    else if (score >= t.suspicious) decision = 'SUSPICIOUS';
    else decision = 'VERIFIED';
    return { model: this.id, score, decision };
  }
}

/** Runs every model; a model that throws is recorded as failed and never affects the others. */
export function runShadowModels(models: readonly ShadowModel[], input: ShadowInput): ShadowResult[] {
  return models.map((m) => {
    try {
      return m.evaluate(input);
    } catch (error) {
      return { model: m.id, score: null, decision: null, error: error instanceof Error ? error.message.slice(0, 200) : 'failed' };
    }
  });
}
