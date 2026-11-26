import { speedBeyondAccuracyMps } from '../../util/geo.ts';
import { Reason } from '../../protocol/reasons.ts';
import { fixAgeMs, signal, type Rule } from '../context.ts';

/** No location at all. Unavailable evidence: UNABLE_TO_VERIFY, never fraud. */
export const locationUnavailable: Rule = {
  id: 'location.unavailable',
  dimension: 'location',
  evaluate(ctx) {
    const loc = ctx.evidence.location;
    if (loc.status === 'collected') return null;
    const reason =
      loc.reason === 'permission_denied' || loc.reason === 'restricted' || loc.permission === 'denied' || loc.permission === 'restricted'
        ? Reason.LOCATION_PERMISSION_DENIED
        : loc.reason === 'services_disabled'
          ? Reason.LOCATION_SERVICES_DISABLED
          : Reason.LOCATION_UNAVAILABLE;
    return signal(this, 'unable', 0, reason, { status: loc.status, reason: loc.reason ?? 'none' });
  },
};

/** The OS itself flagged a fix as mock/simulated (Android isMock, iOS isSimulatedBySoftware). */
export const locationSimulated: Rule = {
  id: 'location.simulated',
  dimension: 'location',
  evaluate(ctx) {
    const count = ctx.evidence.location.fixes.filter((f) => f.simulated === true).length;
    if (count === 0) return null;
    return ctx.policy.rejectSimulatedLocation
      ? signal(this, 'reject', 100, Reason.LOCATION_SIMULATED, { fixes: count })
      : signal(this, 'score', 60, Reason.LOCATION_SIMULATED, { fixes: count });
  },
};

export const locationStale: Rule = {
  id: 'location.stale',
  dimension: 'location',
  evaluate(ctx) {
    const loc = ctx.evidence.location;
    if (loc.status !== 'collected' || ctx.selectedFix) return null;
    const newestAge = Math.min(...loc.fixes.map((f) => fixAgeMs(f, ctx.evidence.collectedAtMs)));
    return signal(this, 'unable', 0, Reason.LOCATION_STALE, { newest_age_ms: newestAge });
  },
};

export const locationAccuracy: Rule = {
  id: 'location.accuracy_insufficient',
  dimension: 'location',
  evaluate(ctx) {
    const fix = ctx.selectedFix;
    if (!fix || fix.horizontalAccuracyM <= ctx.policy.maxAccuracyM) return null;
    const reason = ctx.evidence.location.permission === 'approximate'
      ? Reason.PRECISE_LOCATION_REQUIRED
      : Reason.LOCATION_ACCURACY_INSUFFICIENT;
    return signal(this, 'unable', 0, reason, { accuracy_m: fix.horizontalAccuracyM, max_m: ctx.policy.maxAccuracyM });
  },
};

/** Consecutive fixes that would need faster-than-airliner travel, beyond their accuracy radii. */
export const locationTeleport: Rule = {
  id: 'location.teleport',
  dimension: 'location',
  evaluate(ctx) {
    const fixes = [...ctx.evidence.location.fixes].sort((a, b) => a.timestampMs - b.timestampMs);
    let jumps = 0;
    let maxSpeed = 0;
    for (let i = 1; i < fixes.length; i++) {
      const a = fixes[i - 1]!;
      const b = fixes[i]!;
      const speed = speedBeyondAccuracyMps(
        { latitude: a.latitude, longitude: a.longitude, accuracyM: a.horizontalAccuracyM },
        { latitude: b.latitude, longitude: b.longitude, accuracyM: b.horizontalAccuracyM },
        b.timestampMs - a.timestampMs,
      );
      maxSpeed = Math.max(maxSpeed, speed);
      if (speed > ctx.policy.maxPlausibleSpeedMps) jumps++;
    }
    if (jumps === 0) return null;
    return signal(this, 'score', jumps >= 2 ? 55 : 40, Reason.LOCATION_INCONSISTENT, { jumps, max_speed_mps: Math.round(maxSpeed) });
  },
};

export const locationTimeRegression: Rule = {
  id: 'location.time_regression',
  dimension: 'location',
  evaluate(ctx) {
    const fixes = ctx.evidence.location.fixes;
    for (let i = 1; i < fixes.length; i++) {
      if (fixes[i]!.timestampMs < fixes[i - 1]!.timestampMs) return signal(this, 'score', 15, Reason.LOCATION_INCONSISTENT);
    }
    return null;
  },
};

/** A fix stamped in the future relative to the device's own collection time. */
export const locationFutureFix: Rule = {
  id: 'location.future_fix',
  dimension: 'location',
  evaluate(ctx) {
    const ahead = Math.max(...ctx.evidence.location.fixes.map((f) => f.timestampMs - ctx.evidence.collectedAtMs), 0);
    return ahead > 5000 ? signal(this, 'score', 20, Reason.LOCATION_INCONSISTENT, { ahead_ms: ahead }) : null;
  },
};

/** Static spoofers often replay one point: ≥ 3 fixes, bit-identical coordinates and accuracy. */
export const locationDuplicateFixes: Rule = {
  id: 'location.duplicate_fixes',
  dimension: 'location',
  evaluate(ctx) {
    const counts = new Map<string, Set<number>>();
    for (const f of ctx.evidence.location.fixes) {
      const key = `${f.latitude}|${f.longitude}|${f.horizontalAccuracyM}`;
      const times = counts.get(key) ?? new Set<number>();
      times.add(f.timestampMs);
      counts.set(key, times);
    }
    const max = Math.max(0, ...[...counts.values()].map((s) => s.size));
    return max >= 3 ? signal(this, 'score', 10, Reason.LOCATION_INCONSISTENT, { identical: max }) : null;
  },
};

export const locationImplausibleValues: Rule = {
  id: 'location.implausible_values',
  dimension: 'location',
  evaluate(ctx) {
    const fix = ctx.selectedFix;
    if (!fix) return null;
    if (Math.abs(fix.latitude) < 1e-6 && Math.abs(fix.longitude) < 1e-6) {
      return signal(this, 'score', 50, Reason.LOCATION_INCONSISTENT, { null_island: true });
    }
    if (fix.horizontalAccuracyM < 1) return signal(this, 'score', 15, Reason.LOCATION_INCONSISTENT, { accuracy_m: fix.horizontalAccuracyM });
    return null;
  },
};
