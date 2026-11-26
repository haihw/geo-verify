import { speedBeyondAccuracyMps } from '../../util/geo.ts';
import { Reason } from '../../protocol/reasons.ts';
import { signal, type Rule } from '../context.ts';

/**
 * Motion is an independent evidence source, but sensor streams can be faked too (AGENT.md §7):
 * these rules add risk when motion contradicts location; consistency never proves anything.
 */

/** Real sensors always have noise. Exactly zero variance on both sensors looks synthetic. */
export const flatSensorSignal: Rule = {
  id: 'movement.flat_signal',
  dimension: 'movement',
  evaluate(ctx) {
    const m = ctx.evidence.motion;
    if (m.status !== 'collected' || (m.sampleCount ?? 0) < 10) return null;
    return m.accelMagnitudeStddev === 0 && m.gyroMagnitudeStddev === 0
      ? signal(this, 'score', 25, Reason.SENSOR_INCONSISTENT, { samples: m.sampleCount ?? 0 })
      : null;
  },
};

/** Device perfectly still while its fixes say it moves at road speed or faster. */
export const stationaryWhileMoving: Rule = {
  id: 'movement.stationary_while_moving',
  dimension: 'movement',
  evaluate(ctx) {
    const m = ctx.evidence.motion;
    if (m.status !== 'collected' || m.accelMagnitudeStddev === null || m.gyroMagnitudeStddev === null) return null;
    if (m.accelMagnitudeStddev >= 0.05 || m.gyroMagnitudeStddev >= 0.02) return null;
    const fixes = [...ctx.evidence.location.fixes].sort((a, b) => a.timestampMs - b.timestampMs);
    let speed = Math.max(0, ...fixes.map((f) => f.speedMps ?? 0));
    for (let i = 1; i < fixes.length; i++) {
      const a = fixes[i - 1]!;
      const b = fixes[i]!;
      speed = Math.max(speed, speedBeyondAccuracyMps(
        { latitude: a.latitude, longitude: a.longitude, accuracyM: a.horizontalAccuracyM },
        { latitude: b.latitude, longitude: b.longitude, accuracyM: b.horizontalAccuracyM },
        b.timestampMs - a.timestampMs,
      ));
    }
    return speed > 15 ? signal(this, 'score', 15, Reason.SENSOR_INCONSISTENT, { speed_mps: Math.round(speed) }) : null;
  },
};
