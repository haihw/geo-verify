import { Reason } from '../../protocol/reasons.ts';
import { signal, type Rule } from '../context.ts';

/**
 * Device clock vs. server clock. A wrong clock alone is common and harmless, so it only adds
 * risk. Freshness itself is never judged from client time: the server-side challenge TTL does that.
 */
export const clockSkew: Rule = {
  id: 'clock.skew',
  dimension: 'clock',
  evaluate(ctx) {
    const skew = ctx.serverNowMs - ctx.evidence.collectedAtMs;
    return Math.abs(skew) > ctx.policy.clockSkewToleranceMs
      ? signal(this, 'score', 20, Reason.CLOCK_INCONSISTENT, { skew_s: Math.round(skew / 1000) })
      : null;
  },
};

/**
 * Android reports fix age from the monotonic clock; it must agree with the wall-clock age. Mock
 * providers and clock tampering often break that. On iOS both come from the same clock.
 */
export const fixAgeMismatch: Rule = {
  id: 'clock.fix_age_mismatch',
  dimension: 'clock',
  evaluate(ctx) {
    const e = ctx.evidence;
    let worst = 0;
    for (const f of e.location.fixes) {
      if (f.ageMs === null) continue;
      worst = Math.max(worst, Math.abs(e.collectedAtMs - f.timestampMs - f.ageMs));
    }
    return worst > 10_000 ? signal(this, 'score', 15, Reason.CLOCK_INCONSISTENT, { worst_gap_ms: worst }) : null;
  },
};
