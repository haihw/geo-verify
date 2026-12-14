import type { Level } from '../protocol/reasons.ts';

export type AttestationRequirement = 'required' | 'preferred' | 'disabled';
export type DeviceTier = 'strong' | 'device' | 'basic' | 'none';

/**
 * Everything the risk engine and the SDK collectors are allowed to tune. One policy per
 * verification level; tenants can override fields in config. Changing a policy takes effect on the
 * next challenge, with no app release (AGENT.md §16).
 */
export interface LevelPolicy {
  attestation: AttestationRequirement;
  /** Sent to the SDK in the challenge. */
  collection: {
    desiredAccuracyM: number;
    timeoutMs: number;
    maxFixAgeMs: number;
    maxFixes: number;
    motionEnabled: boolean;
    motionWindowMs: number;
    motionSampleRateHz: number;
    networkEnabled: boolean;
    integrityChecksEnabled: boolean;
    /**
     * Ask for the radio environment (Wi-Fi access points and cells, docs/protocol.md §6.4). Sent
     * only when a radio locator is configured, since nothing else uses it.
     */
    radioEnabled: boolean;
    radioMaxWifi: number;
    radioMaxCells: number;
  };
  /** Worst acceptable accuracy of the selected fix. Above it: UNABLE_TO_VERIFY. */
  maxAccuracyM: number;
  /** Newest usable fix must be at most this old (device-relative age). */
  maxFixAgeMs: number;
  /** OS-flagged mock location: reject outright, or only add risk. */
  rejectSimulatedLocation: boolean;
  /** Play Integrity device verdict below this tier counts against the device. */
  minimumDeviceTier: DeviceTier;
  /** What a device verdict below the minimum does: hard reject, or weighted risk. */
  deviceTierBelowMinimum: 'reject' | 'score';
  /** Allow emulator indicators (development tenants only). */
  allowEmulators: boolean;
  /**
   * What a missing attestation does under a `preferred` policy (docs/threat-model.md T1).
   * `suspicious` adds `suspiciousScore`, so an unattested result is at best SUSPICIOUS; `allow`
   * lets it be VERIFIED with `assurance: unattested` (simulators, development tenants).
   */
  unattested: 'allow' | 'suspicious';
  /**
   * Root, jailbreak and hooking indicators: weighted risk (default), or a hard reject for tenants
   * that accept no such device. App Attest does not detect a jailbroken OS, so these client-side
   * indicators are the only jailbreak signal on iOS (docs/threat-model.md T6). They are hideable
   * and can misfire, so rejecting on them is opt-in (AGENT.md §18).
   */
  compromisedDeviceAction: 'score' | 'reject';
  /** Play licensing verdict UNLICENSED (not installed from Play) counts against the app. For paid apps. */
  requirePlayLicense: boolean;
  /**
   * App Attest risk metric (keys this app attested on the device in 30 days) above which the device
   * counts as risky. A normal install creates one; reinstalls and key resets add a few.
   */
  appAttestRiskMetricMax: number;
  /** Fastest plausible movement for an ordinary device, m/s (≈ 1220 km/h, above airliner cruise). */
  maxPlausibleSpeedMps: number;
  /** IP geolocation further than this from the fix (beyond the IP accuracy radius) adds risk. */
  networkMismatchKm: number;
  /**
   * The fix further than this from the radio estimate, beyond both accuracy radii and the movement
   * since the scan, adds risk (rule radio.location_mismatch).
   */
  radioMismatchM: number;
  /** Wi-Fi scan results and cell info older than this are not used: the device may have moved since. */
  radioMaxObservationAgeMs: number;
  /** Device clock further than this from the server clock adds risk. */
  clockSkewToleranceMs: number;
  /** Score thresholds (0–100). */
  suspiciousScore: number;
  rejectScore: number;
}

export const DEFAULT_POLICIES: Record<Level, LevelPolicy> = {
  standard: {
    attestation: 'preferred',
    collection: {
      desiredAccuracyM: 100, timeoutMs: 8000, maxFixAgeMs: 30_000, maxFixes: 3,
      motionEnabled: true, motionWindowMs: 1000, motionSampleRateHz: 50,
      networkEnabled: true, integrityChecksEnabled: true,
      radioEnabled: true, radioMaxWifi: 20, radioMaxCells: 8,
    },
    maxAccuracyM: 500,
    maxFixAgeMs: 60_000,
    rejectSimulatedLocation: true,
    minimumDeviceTier: 'device',
    deviceTierBelowMinimum: 'score',
    allowEmulators: false,
    unattested: 'suspicious',
    compromisedDeviceAction: 'score',
    requirePlayLicense: false,
    appAttestRiskMetricMax: 10,
    maxPlausibleSpeedMps: 340,
    networkMismatchKm: 1000,
    radioMismatchM: 1000,
    radioMaxObservationAgeMs: 120_000,
    clockSkewToleranceMs: 10 * 60_000,
    suspiciousScore: 30,
    rejectScore: 80,
  },
  high: {
    attestation: 'required',
    collection: {
      desiredAccuracyM: 30, timeoutMs: 10_000, maxFixAgeMs: 15_000, maxFixes: 5,
      motionEnabled: true, motionWindowMs: 1500, motionSampleRateHz: 50,
      networkEnabled: true, integrityChecksEnabled: true,
      radioEnabled: true, radioMaxWifi: 20, radioMaxCells: 8,
    },
    maxAccuracyM: 100,
    maxFixAgeMs: 15_000,
    rejectSimulatedLocation: true,
    minimumDeviceTier: 'device',
    deviceTierBelowMinimum: 'reject',
    allowEmulators: false,
    unattested: 'suspicious',
    compromisedDeviceAction: 'score',
    requirePlayLicense: false,
    appAttestRiskMetricMax: 5,
    maxPlausibleSpeedMps: 340,
    networkMismatchKm: 1000,
    radioMismatchM: 500,
    radioMaxObservationAgeMs: 60_000,
    clockSkewToleranceMs: 10 * 60_000,
    suspiciousScore: 25,
    rejectScore: 70,
  },
};

export type PolicyOverrides = Partial<Omit<LevelPolicy, 'collection'>> & { collection?: Partial<LevelPolicy['collection']> };

export function resolvePolicy(level: Level, overrides?: Partial<Record<Level, PolicyOverrides>>): LevelPolicy {
  const base = DEFAULT_POLICIES[level];
  const o = overrides?.[level];
  if (!o) return base;
  return { ...base, ...o, collection: { ...base.collection, ...o.collection } };
}

export function maxLevel(a: Level, b: Level): Level {
  return a === 'high' || b === 'high' ? 'high' : 'standard';
}

const TIER_ORDER: DeviceTier[] = ['none', 'basic', 'device', 'strong'];
export function tierAtLeast(tier: DeviceTier, minimum: DeviceTier): boolean {
  return TIER_ORDER.indexOf(tier) >= TIER_ORDER.indexOf(minimum);
}
