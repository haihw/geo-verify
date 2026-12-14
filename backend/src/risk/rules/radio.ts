import { haversineMeters } from '../../util/geo.ts';
import { Reason } from '../../protocol/reasons.ts';
import { signal, type Rule } from '../context.ts';

/** Fastest movement credited between a radio scan and the fix: about 250 km/h. */
const MAX_CREDITED_SPEED_MPS = 70;
/** Radius up to which an estimate is Wi-Fi-grade, metres. */
const PRECISE_ESTIMATE_M = 250;

/**
 * The GPS fix is far from where the visible Wi-Fi access points or cells are known to be
 * (docs/protocol.md §6.4). Moving the fix is what location spoofing does; moving the radio
 * environment as well takes a rooted or jailbroken device and a forged scan of the target place.
 *
 * Both circles get the benefit of the doubt, plus the distance the device could have travelled at
 * its reported speed since the oldest scan result. Locator databases are sometimes wrong (an
 * access point moved with its owner, a cell re-planned), so this only ever adds risk, more when
 * the estimate is Wi-Fi-grade.
 */
export const radioLocationMismatch: Rule = {
  id: 'radio.location_mismatch',
  dimension: 'network',
  evaluate(ctx) {
    const radio = ctx.radio;
    const fix = ctx.selectedFix;
    if (!radio || !fix) return null;
    const distanceM = haversineMeters(fix.latitude, fix.longitude, radio.latitude, radio.longitude);
    const movementM = Math.min(Math.max(fix.speedMps ?? 0, 0), MAX_CREDITED_SPEED_MPS) * (radio.maxAgeMs / 1000);
    const beyondM = distanceM - fix.horizontalAccuracyM - radio.accuracyM - movementM;
    if (beyondM <= ctx.policy.radioMismatchM) return null;
    const precise = radio.accuracyM <= PRECISE_ESTIMATE_M;
    return signal(this, 'score', precise ? 45 : 25, Reason.NETWORK_LOCATION_MISMATCH, {
      source: radio.source,
      beyond_m: Math.round(beyondM),
      radio_accuracy_m: Math.round(radio.accuracyM),
    });
  },
};
