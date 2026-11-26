import { haversineMeters, speedBeyondAccuracyMps } from '../../util/geo.ts';
import { Reason } from '../../protocol/reasons.ts';
import { signal, type Rule } from '../context.ts';

/**
 * Movement since this device's last verified location, timed with server clocks only. Uses the
 * most recent entry: if each hop is plausible the whole path is.
 */
export const impossibleTravel: Rule = {
  id: 'history.impossible_travel',
  dimension: 'history',
  evaluate(ctx) {
    const fix = ctx.selectedFix;
    if (!fix || ctx.history.length === 0) return null;
    const last = ctx.history.reduce((a, b) => (b.observedAtMs > a.observedAtMs ? b : a));
    const distanceM = haversineMeters(last.latitude, last.longitude, fix.latitude, fix.longitude) - last.horizontalAccuracyM - fix.horizontalAccuracyM;
    if (distanceM < 1000) return null;
    const speed = speedBeyondAccuracyMps(
      { latitude: last.latitude, longitude: last.longitude, accuracyM: last.horizontalAccuracyM },
      { latitude: fix.latitude, longitude: fix.longitude, accuracyM: fix.horizontalAccuracyM },
      ctx.serverNowMs - last.observedAtMs,
    );
    return speed > ctx.policy.maxPlausibleSpeedMps
      ? signal(this, 'score', 45, Reason.IMPOSSIBLE_TRAVEL, { speed_mps: Math.round(speed), distance_km: Math.round(distanceM / 1000) })
      : null;
  },
};
