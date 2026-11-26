import { haversineMeters } from '../../util/geo.ts';
import { Reason } from '../../protocol/reasons.ts';
import { signal, type Rule } from '../context.ts';

/**
 * IP geolocation far from the fix. Carrier routing, VPNs and corporate egress produce honest
 * mismatches (AGENT.md §6), so this only ever adds risk.
 */
export const ipLocationMismatch: Rule = {
  id: 'network.ip_location_mismatch',
  dimension: 'network',
  evaluate(ctx) {
    const ip = ctx.ipIntel;
    const fix = ctx.selectedFix;
    if (!ip || !fix || ip.latitude === null || ip.longitude === null) return null;
    const beyondKm = haversineMeters(fix.latitude, fix.longitude, ip.latitude, ip.longitude) / 1000 - (ip.accuracyRadiusKm ?? 0);
    if (beyondKm <= ctx.policy.networkMismatchKm) return null;
    return signal(this, 'score', beyondKm > 5000 ? 25 : 15, Reason.NETWORK_LOCATION_MISMATCH, { beyond_km: Math.round(beyondKm) });
  },
};

export const anonymizingNetwork: Rule = {
  id: 'network.anonymizer',
  dimension: 'network',
  evaluate(ctx) {
    const kind = ctx.ipIntel?.anonymizer ?? null;
    if (kind === 'tor') return signal(this, 'score', 25, Reason.ANONYMIZING_NETWORK, { source: 'ip_intel', kind });
    if (kind) return signal(this, 'score', 15, Reason.ANONYMIZING_NETWORK, { source: 'ip_intel', kind });
    const net = ctx.evidence.network;
    if (net.status === 'collected' && (net.vpnActive === true || net.proxyConfigured === true)) {
      return signal(this, 'score', 10, Reason.ANONYMIZING_NETWORK, { source: 'device', vpn: net.vpnActive === true, proxy: net.proxyConfigured === true });
    }
    return null;
  },
};

/**
 * Device UTC offset vs. the fix's solar offset. Real time zones deviate from solar time by up to
 * ~3 h, so only a gap beyond 4 h counts, and only a little: a cheap check against naive spoofers.
 */
export const timezoneMismatch: Rule = {
  id: 'network.timezone_mismatch',
  dimension: 'network',
  evaluate(ctx) {
    const offset = ctx.evidence.device.utcOffsetMinutes;
    const fix = ctx.selectedFix;
    if (offset === null || !fix) return null;
    const solar = fix.longitude * 4;
    const diff = ((((offset - solar) % 1440) + 2160) % 1440) - 720;
    return Math.abs(diff) > 240 ? signal(this, 'score', 10, Reason.LOCATION_INCONSISTENT, { diff_minutes: Math.round(diff) }) : null;
  },
};
