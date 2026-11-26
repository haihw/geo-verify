import { Reason } from '../../protocol/reasons.ts';
import { signal, type Rule } from '../context.ts';
import { tierAtLeast } from '../policy.ts';

export const attestationInvalid: Rule = {
  id: 'attestation.invalid',
  dimension: 'attestation',
  evaluate(ctx) {
    const a = ctx.attestation;
    return a.status === 'invalid'
      ? signal(this, 'reject', 100, Reason.APP_INTEGRITY_FAILED, { provider: a.provider, detail: a.detail })
      : null;
  },
};

/** Missing attestation is never fraud; under a `required` policy it makes the request unverifiable. */
export const attestationRequired: Rule = {
  id: 'attestation.required_unavailable',
  dimension: 'attestation',
  evaluate(ctx) {
    const a = ctx.attestation;
    return a.status === 'unavailable' && ctx.policy.attestation === 'required'
      ? signal(this, 'unable', 0, Reason.ATTESTATION_UNAVAILABLE, { reason: a.reason })
      : null;
  },
};

/** Play Integrity device verdict. Present even when the app verdict was UNEVALUATED. */
export const deviceVerdict: Rule = {
  id: 'attestation.device_verdict',
  dimension: 'attestation',
  evaluate(ctx) {
    const a = ctx.attestation;
    if (a.status === 'invalid' || a.deviceTier === undefined) return null;
    if (tierAtLeast(a.deviceTier, ctx.policy.minimumDeviceTier)) return null;
    if (ctx.policy.deviceTierBelowMinimum === 'reject') {
      return signal(this, 'reject', 100, Reason.DEVICE_INTEGRITY_COMPROMISED, { tier: a.deviceTier });
    }
    return signal(this, 'score', a.deviceTier === 'none' ? 50 : 35, Reason.DEVICE_INTEGRITY_COMPROMISED, { tier: a.deviceTier });
  },
};
