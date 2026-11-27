import { Reason } from '../../protocol/reasons.ts';
import { signal, type Rule } from '../context.ts';

/**
 * Client-side integrity indicators are supplementary (AGENT.md §5.2, §18): they add risk, and
 * their absence proves nothing. Hardware attestation is the primary signal. Root, jailbreak and
 * hooking reject only when the tenant opts in (`compromisedDeviceAction: 'reject'`).
 */
type Ctx = Parameters<Rule['evaluate']>[0];

function category(
  rule: Rule, prefixes: string[], weight: number, reason: Reason = Reason.DEVICE_INTEGRITY_COMPROMISED,
  skip?: (ctx: Ctx) => boolean, rejects?: (ctx: Ctx) => boolean,
): Rule {
  return {
    ...rule,
    evaluate(ctx) {
      if (ctx.evidence.integrity.status !== 'collected' || skip?.(ctx)) return null;
      const hits = ctx.evidence.integrity.indicators.filter((code) => prefixes.some((p) => code.startsWith(`${p}.`)));
      if (hits.length === 0) return null;
      return rejects?.(ctx)
        ? signal(rule, 'reject', 100, reason, { indicators: hits.join(',') })
        : signal(rule, 'score', weight, reason, { indicators: hits.join(',') });
    },
  };
}

/** `compromisedDeviceAction: 'reject'` (default at `high`): a tenant that accepts no jailbroken or hooked device. */
const rejectCompromised = (ctx: Ctx) => ctx.policy.compromisedDeviceAction === 'reject';

const base = (id: string): Rule => ({ id, dimension: 'device_integrity', evaluate: () => null });

export const rootOrJailbreak = category(base('integrity.root_or_jailbreak'), ['root', 'jailbreak'], 35, Reason.DEVICE_INTEGRITY_COMPROMISED, undefined, rejectCompromised);
export const emulator = category(base('integrity.emulator'), ['emulator'], 40, Reason.DEVICE_INTEGRITY_COMPROMISED, (ctx) => ctx.policy.allowEmulators);
export const hooking = category(base('integrity.hooking'), ['hooking'], 50, Reason.DEVICE_INTEGRITY_COMPROMISED, undefined, rejectCompromised);
export const debuggerAttached = category(base('integrity.debugger'), ['debugger'], 20);
export const appTampering = category(base('integrity.tamper'), ['tamper'], 50, Reason.APP_INTEGRITY_FAILED);
