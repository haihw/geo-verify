import { createHmac, randomBytes } from 'node:crypto';
import { isIP } from 'node:net';
import type { DeviceFlag } from '../attestation/apple/device-check.ts';
import type { AttestationOutcome } from '../attestation/types.ts';
import type { Evidence, Fix } from '../evidence/model.ts';
import type { HistoryEntry } from '../history/store.ts';
import type { IpIntel } from '../network/ip-intel.ts';
import type { LocatedRadio } from '../network/radio.ts';
import type { Level } from '../protocol/reasons.ts';
import { expandIpv6 } from '../ratelimit/keys.ts';
import type { Dimension } from '../risk/context.ts';
import { b64url } from '../util/base64url.ts';
import { haversineMeters } from '../util/geo.ts';
import type { EventKeys, Features } from './model.ts';

/** Everything the risk engine saw for one verification, plus its per-dimension scores. */
export interface FeatureInput {
  evidence: Evidence;
  level: Level;
  serverNowMs: number;
  attestation: AttestationOutcome;
  ipIntel: IpIntel | null;
  history: HistoryEntry[];
  deviceCheck: DeviceFlag | null;
  previouslyAttested: boolean;
  selectedFix: Fix | null;
  dimensionScores: Partial<Record<Dimension, number>>;
  /** The radio locator's estimate; absent or null when there was none. */
  radio?: LocatedRadio | null;
}

const DIMENSIONS: readonly Dimension[] = ['freshness', 'attestation', 'location', 'device_integrity', 'network', 'clock', 'movement', 'history'];

const round = (value: number, digits = 0) => {
  const f = 10 ** digits;
  return Math.round(value * f) / f;
};
const num = (value: number | null | undefined, digits = 0) => (value === null || value === undefined || !Number.isFinite(value) ? null : round(value, digits));
const list = (values: readonly string[] | undefined) => (values && values.length > 0 ? [...values].sort().join(',') : '');
/** true if any fix says true, false if all say false, null otherwise. */
const anyTrue = (values: (boolean | null)[]) => (values.some((v) => v === true) ? true : values.length > 0 && values.every((v) => v === false) ? false : null);

/**
 * A flat feature vector for one verification: numbers, booleans and short categorical strings,
 * named `<group>_<name>`. Stable names: models trained on them read them back by name (shadow
 * models, the dataset export). Add new features; never rename or repurpose one.
 */
export function extractFeatures(i: FeatureInput): Features {
  const e = i.evidence;
  const fix = i.selectedFix;
  const fixes = e.location.fixes;
  const ip = i.ipIntel;
  const a = i.attestation;
  const play = a.status === 'invalid' ? undefined : a.play;
  const newestHistory = i.history.reduce<HistoryEntry | null>((best, h) => (!best || h.observedAtMs > best.observedAtMs ? h : best), null);
  const histKm = fix && newestHistory ? haversineMeters(newestHistory.latitude, newestHistory.longitude, fix.latitude, fix.longitude) / 1000 : null;
  const histAgeS = newestHistory ? (i.serverNowMs - newestHistory.observedAtMs) / 1000 : null;
  const ipKm = fix && ip?.latitude != null && ip.longitude != null ? haversineMeters(ip.latitude, ip.longitude, fix.latitude, fix.longitude) / 1000 : null;
  const carrier = e.network.carrierCountryIso?.toUpperCase() ?? null;
  const ipCountry = ip?.country?.toUpperCase() ?? null;
  // Radio: counts, kinds and distances only. BSSIDs and cell identities never reach the event.
  const radioSection = e.radio;
  const radio = i.radio ?? null;
  const serving = radioSection.cells.find((c) => c.registered === true) ?? null;
  const radioKm = fix && radio ? haversineMeters(radio.latitude, radio.longitude, fix.latitude, fix.longitude) / 1000 : null;
  const radioAges = [...radioSection.wifi.map((w) => w.ageMs), ...radioSection.cells.map((c) => c.ageMs)].filter((v) => v !== null);

  const features: Features = {
    platform: e.platform,
    level: i.level,
    schema_version: e.schemaVersion,
    sdk_version: e.sdk.version,
    app_version: e.app.appVersion,
    os_version_major: num(Number.parseInt(e.device.osVersion, 10)),
    device_model: e.device.model,
    utc_offset_minutes: e.device.utcOffsetMinutes,
    clock_skew_ms: round(e.collectedAtMs - i.serverNowMs),
    collection_duration_ms: e.collectionDurationMs,

    loc_status: e.location.status,
    loc_reason: e.location.reason,
    loc_permission: e.location.permission,
    loc_fix_count: fixes.length,
    loc_usable: fix !== null,
    loc_accuracy_m: num(fix?.horizontalAccuracyM, 1),
    loc_fix_age_ms: fix ? round(fix.ageMs ?? e.collectedAtMs - fix.timestampMs) : null,
    loc_provider: fix?.provider ?? null,
    loc_speed_mps: num(fix?.speedMps, 2),
    loc_altitude_present: fix ? fix.altitudeM !== null : null,
    loc_vertical_accuracy_m: num(fix?.verticalAccuracyM, 1),
    loc_simulated_any: anyTrue(fixes.map((f) => f.simulated)),
    loc_from_accessory_any: anyTrue(fixes.map((f) => f.fromAccessory)),
    loc_anomaly_count: e.location.localAnomalies.length,
    loc_anomalies: list(e.location.localAnomalies),

    int_status: e.integrity.status,
    int_indicator_count: e.integrity.indicators.length,
    int_indicators: list(e.integrity.indicators),

    net_status: e.network.status,
    net_connection: e.network.connectionType,
    net_vpn: e.network.vpnActive,
    net_proxy: e.network.proxyConfigured,
    net_carrier_country: carrier,
    ip_known: ip !== null,
    ip_country: ipCountry,
    ip_anonymizer: ip?.anonymizer ?? null,
    ip_accuracy_km: num(ip?.accuracyRadiusKm),
    ip_fix_distance_km: num(ipKm),
    ip_carrier_country_match: carrier && ipCountry ? carrier === ipCountry : null,

    radio_status: radioSection.status,
    radio_reason: radioSection.reason,
    radio_wifi_count: radioSection.wifi.length,
    radio_wifi_connected: radioSection.status === 'collected' ? radioSection.wifi.some((w) => w.connected === true) : null,
    radio_cell_count: radioSection.cells.length,
    radio_serving_type: serving?.type ?? null,
    radio_serving_mcc: serving?.mcc ?? null,
    radio_max_age_ms: radioAges.length > 0 ? Math.max(...radioAges) : null,
    radio_located: radio !== null,
    radio_source: radio?.source ?? null,
    radio_accuracy_m: num(radio?.accuracyM),
    radio_matched_wifi: radio?.matchedWifi ?? null,
    radio_matched_cells: radio?.matchedCells ?? null,
    radio_fix_distance_km: num(radioKm, 2),

    motion_status: e.motion.status,
    motion_window_ms: e.motion.windowMs,
    motion_samples: e.motion.sampleCount,
    motion_accel_mean: num(e.motion.accelMagnitudeMean, 4),
    motion_accel_std: num(e.motion.accelMagnitudeStddev, 4),
    motion_gyro_mean: num(e.motion.gyroMagnitudeMean, 4),
    motion_gyro_std: num(e.motion.gyroMagnitudeStddev, 4),

    att_provider: a.provider,
    att_status: a.status,
    att_reason: a.status === 'unavailable' ? a.reason : a.status === 'invalid' ? a.detail : null,
    att_device_tier: a.status === 'invalid' ? null : (a.deviceTier ?? null),
    att_risk_metric: a.status === 'valid' ? (a.riskMetric ?? null) : null,
    att_previously_attested: i.previouslyAttested,
    play_activity_level: play?.activityLevel ?? null,
    play_protect: play?.playProtect ?? null,
    play_apps_detected: play?.appsDetected ? list(play.appsDetected) : null,
    play_licensing: play?.licensing ?? null,
    device_check: i.deviceCheck?.status ?? null,

    hist_count: i.history.length,
    hist_last_km: num(histKm, 1),
    hist_last_age_s: num(histAgeS),
    hist_last_speed_mps: histKm !== null && histAgeS !== null && histAgeS > 0 ? round((histKm * 1000) / histAgeS, 1) : null,
  };
  for (const d of DIMENSIONS) features[`dim_${d}`] = i.dimensionScores[d] ?? 0;
  return features;
}

/** The ~11 km cell of a fix: coarse enough to say "this city", not "this street". */
export function locationCell(fix: Fix | null): string | null {
  return fix ? `${round(fix.latitude, 1).toFixed(1)},${round(fix.longitude, 1).toFixed(1)}` : null;
}

/** The client's network: IPv4 /24 or IPv6 /48, the granularity at which farms and proxies cluster. */
export function networkPrefix(ip: string | null): string | null {
  if (!ip) return null;
  if (isIP(ip) === 4) return `${ip.split('.').slice(0, 3).join('.')}.0/24`;
  const groups = expandIpv6(ip);
  return groups ? `${groups.slice(0, 3).join(':')}::/48` : null;
}

/**
 * Keyed, tenant-scoped pseudonyms (HMAC-SHA256, 128 bits). The same value gets the same pseudonym
 * within a tenant for as long as the key is kept; nothing links it to the value without the key.
 */
export class Pseudonymizer {
  readonly #key: Buffer;
  readonly ephemeral: boolean;

  constructor(key: Buffer, options: { ephemeral?: boolean } = {}) {
    if (key.length < 32) throw new Error('the pseudonym key must be at least 32 bytes');
    this.#key = key;
    this.ephemeral = options.ephemeral ?? false;
  }

  /** A random key: pseudonyms change on every restart (development only). */
  static ephemeral(): Pseudonymizer {
    return new Pseudonymizer(randomBytes(32), { ephemeral: true });
  }

  pseudonym(tenantId: string, kind: 'install' | 'subject' | 'network', value: string): string {
    return `ps_${b64url(createHmac('sha256', this.#key).update(`${tenantId}\u0000${kind}\u0000${value}`).digest().subarray(0, 16))}`;
  }

  keys(tenantId: string, values: { installId: string | null; subject: string | null; clientIp: string | null; fix: Fix | null }): EventKeys {
    const network = networkPrefix(values.clientIp);
    return {
      install: values.installId ? this.pseudonym(tenantId, 'install', values.installId.toLowerCase()) : null,
      subject: values.subject ? this.pseudonym(tenantId, 'subject', values.subject) : null,
      network: network ? this.pseudonym(tenantId, 'network', network) : null,
      cell: locationCell(values.fix),
    };
  }
}
