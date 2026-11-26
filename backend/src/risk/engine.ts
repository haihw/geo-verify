import type { Decision, Reason } from '../protocol/reasons.ts';
import type { Fix } from '../evidence/model.ts';
import { selectFix, type Dimension, type RiskContext, type Rule, type Signal } from './context.ts';
import { DEFAULT_RULES } from './rules/index.ts';

export interface Assessment {
  decision: Decision;
  /** Public reasons, most severe first. Empty for VERIFIED. */
  reasons: Reason[];
  /** 0–100, sum of `score` signals, capped. Server-side only. */
  score: number;
  signals: Signal[];
  dimensionScores: Partial<Record<Dimension, number>>;
  selectedFix: Fix | null;
  assurance: 'attested' | 'unattested';
}

/**
 * Hard rules first, then insufficiency, then the weighted score (AGENT.md §11: not a weighted
 * average alone). Precedence: any `reject` signal → REJECTED; else any `unable` signal →
 * UNABLE_TO_VERIFY; else score ≥ rejectScore → REJECTED, ≥ suspiciousScore → SUSPICIOUS, else VERIFIED.
 */
export class RiskEngine {
  readonly #rules: readonly Rule[];

  constructor(rules: readonly Rule[] = DEFAULT_RULES) {
    this.#rules = rules;
  }

  assess(input: Omit<RiskContext, 'selectedFix'>): Assessment {
    const ctx: RiskContext = { ...input, selectedFix: selectFix(input.evidence, input.policy) };
    const signals: Signal[] = [];
    for (const rule of this.#rules) {
      const s = rule.evaluate(ctx);
      if (s) signals.push(s);
    }

    const scored = signals.filter((s) => s.action === 'score');
    const score = Math.min(100, scored.reduce((sum, s) => sum + s.weight, 0));
    const dimensionScores: Partial<Record<Dimension, number>> = {};
    for (const s of scored) dimensionScores[s.dimension] = Math.min(100, (dimensionScores[s.dimension] ?? 0) + s.weight);

    const byWeight = [...scored].sort((a, b) => b.weight - a.weight); // stable: rule order breaks ties
    const rejects = signals.filter((s) => s.action === 'reject');
    const unables = signals.filter((s) => s.action === 'unable');

    let decision: Decision;
    let ordered: Signal[];
    if (rejects.length > 0) {
      decision = 'REJECTED';
      ordered = [...rejects, ...byWeight];
    } else if (unables.length > 0) {
      decision = 'UNABLE_TO_VERIFY';
      ordered = [...unables, ...byWeight];
    } else if (score >= ctx.policy.rejectScore) {
      decision = 'REJECTED';
      ordered = byWeight;
    } else if (score >= ctx.policy.suspiciousScore) {
      decision = 'SUSPICIOUS';
      ordered = byWeight;
    } else {
      decision = 'VERIFIED';
      ordered = [];
    }

    return {
      decision,
      reasons: [...new Set(ordered.map((s) => s.reason))],
      score,
      signals,
      dimensionScores,
      selectedFix: ctx.selectedFix,
      assurance: ctx.attestation.status === 'valid' ? 'attested' : 'unattested',
    };
  }
}
