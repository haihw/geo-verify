import { SERVER_SIDE_UNAVAILABLE, type PlaySignals } from '../../attestation/types.ts';
import { Reason } from '../../protocol/reasons.ts';
import { signal, type RiskContext, type Rule } from '../context.ts';
import { tierAtLeast } from '../policy.ts';

/** Missing attestation the client could have caused (anything but this backend's own outage). */
function clientUnattested(ctx: RiskContext): string | null {
  const a = ctx.attestation;
  if (a.status !== 'unavailable') return null;
  if (a.provider !== 'none' && SERVER_SIDE_UNAVAILABLE.has(a.reason)) return null;
  return a.reason;
}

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

/**
 * Under a `preferred` policy, a missing attestation must never score better than a failed one
 * (docs/threat-model.md T1): anyone with the public client key can fabricate evidence and claim
 * the device cannot attest. With `unattested: 'suspicious'` the result is at best SUSPICIOUS.
 */
export const attestationUnattested: Rule = {
  id: 'attestation.unattested',
  dimension: 'attestation',
  evaluate(ctx) {
    const reason = clientUnattested(ctx);
    if (reason === null || ctx.policy.attestation !== 'preferred' || ctx.policy.unattested !== 'suspicious') return null;
    return signal(this, 'score', ctx.policy.suspiciousScore, Reason.ATTESTATION_UNAVAILABLE, { reason });
  },
};

/**
 * This install or account attested before and now does not: a hooked or repackaged app strips
 * attestation to escape the device checks. Applies even where unattested results are allowed.
 */
export const attestationDowngrade: Rule = {
  id: 'attestation.downgrade',
  dimension: 'attestation',
  evaluate(ctx) {
    const reason = clientUnattested(ctx);
    if (reason === null || !ctx.previouslyAttested || ctx.policy.attestation === 'disabled') return null;
    return signal(this, 'score', ctx.policy.suspiciousScore, Reason.ATTESTATION_UNAVAILABLE, { reason, previously_attested: true });
  },
};

const playSignals = (ctx: RiskContext): PlaySignals | undefined => (ctx.attestation.status === 'invalid' ? undefined : ctx.attestation.play);

/** Play Integrity recent device activity: LEVEL_3/LEVEL_4 devices make unusually many integrity requests (farms, automation). */
export const playDeviceActivity: Rule = {
  id: 'attestation.play_device_activity',
  dimension: 'attestation',
  evaluate(ctx) {
    const level = playSignals(ctx)?.activityLevel;
    const weight = level === 'LEVEL_4' ? 30 : level === 'LEVEL_3' ? 15 : 0;
    return weight > 0 ? signal(this, 'score', weight, Reason.DEVICE_REPUTATION_RISK, { level: level! }) : null;
  },
};

/** Play Protect found risky apps on the device. */
export const playProtect: Rule = {
  id: 'attestation.play_protect',
  dimension: 'attestation',
  evaluate(ctx) {
    const verdict = playSignals(ctx)?.playProtect;
    const weight = verdict === 'HIGH_RISK' ? 25 : verdict === 'MEDIUM_RISK' ? 15 : 0;
    return weight > 0 ? signal(this, 'score', weight, Reason.DEVICE_INTEGRITY_COMPROMISED, { verdict: verdict! }) : null;
  },
};

/**
 * An app not installed from Play can control the device (remote control, automation): someone
 * else may be operating it. Apps installed from Play (accessibility tools) are not counted.
 */
export const playAppAccessRisk: Rule = {
  id: 'attestation.play_app_access',
  dimension: 'attestation',
  evaluate(ctx) {
    const apps = playSignals(ctx)?.appsDetected ?? [];
    return apps.includes('UNKNOWN_CONTROLLING') ? signal(this, 'score', 20, Reason.DEVICE_INTEGRITY_COMPROMISED, { apps: 'UNKNOWN_CONTROLLING' }) : null;
  },
};

/** Paid apps (`requirePlayLicense`): the user did not get the app from Play. */
export const playLicensing: Rule = {
  id: 'attestation.play_licensing',
  dimension: 'attestation',
  evaluate(ctx) {
    if (!ctx.policy.requirePlayLicense || playSignals(ctx)?.licensing !== 'UNLICENSED') return null;
    return signal(this, 'score', 40, Reason.APP_INTEGRITY_FAILED, { licensing: 'UNLICENSED' });
  },
};

/**
 * App Attest fraud risk metric (Apple): many keys attested on one device in 30 days points to a
 * device farm or a device resold as "clean" by reinstalling. Adds risk; never rejects alone.
 */
export const attestationRiskMetric: Rule = {
  id: 'attestation.risk_metric',
  dimension: 'attestation',
  evaluate(ctx) {
    const a = ctx.attestation;
    if (a.status !== 'valid' || a.riskMetric === undefined) return null;
    const max = ctx.policy.appAttestRiskMetricMax;
    if (a.riskMetric <= max) return null;
    return signal(this, 'score', a.riskMetric > 3 * max ? 45 : 30, Reason.DEVICE_REPUTATION_RISK, { metric: a.riskMetric, max });
  },
};

/**
 * The risk metric is configured, but Apple has not accepted this key's receipt in the days since
 * it was registered, so the key has no metric: its attestation receipt was dropped, forged or
 * rejected. Without this rule such a key would never be scored by `attestation.risk_metric`.
 */
export const attestationRiskMetricUnavailable: Rule = {
  id: 'attestation.risk_metric_unavailable',
  dimension: 'attestation',
  evaluate(ctx) {
    const a = ctx.attestation;
    if (a.status !== 'valid' || !a.riskMetricUnavailable || a.riskMetric !== undefined) return null;
    return signal(this, 'score', 30, Reason.DEVICE_REPUTATION_RISK, { risk_metric: 'unavailable' });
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
