import { Reason } from '../../protocol/reasons.ts';
import { signal, type Rule } from '../context.ts';

/**
 * Client-side integrity indicators are supplementary (AGENT.md §5.2, §18): they add risk, never
 * reject on their own, and their absence proves nothing. Hardware attestation is the primary signal.
 */
function category(rule: Rule, prefixes: string[], weight: number, reason: Reason = Reason.DEVICE_INTEGRITY_COMPROMISED, skip?: (ctx: Parameters<Rule['evaluate']>[0]) => boolean): Rule {
  return {
    ...rule,
    evaluate(ctx) {
      if (ctx.evidence.integrity.status !== 'collected' || skip?.(ctx)) return null;
      const hits = ctx.evidence.integrity.indicators.filter((code) => prefixes.some((p) => code.startsWith(`${p}.`)));
      return hits.length > 0 ? signal(rule, 'score', weight, reason, { indicators: hits.join(',') }) : null;
    },
  };
}

const base = (id: string): Rule => ({ id, dimension: 'device_integrity', evaluate: () => null });

export const rootOrJailbreak = category(base('integrity.root_or_jailbreak'), ['root', 'jailbreak'], 35);
export const emulator = category(base('integrity.emulator'), ['emulator'], 40, Reason.DEVICE_INTEGRITY_COMPROMISED, (ctx) => ctx.policy.allowEmulators);
export const hooking = category(base('integrity.hooking'), ['hooking'], 50);
export const debuggerAttached = category(base('integrity.debugger'), ['debugger'], 20);
export const appTampering = category(base('integrity.tamper'), ['tamper'], 50, Reason.APP_INTEGRITY_FAILED);
