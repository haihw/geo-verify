import type { DeviceTier } from '../risk/policy.ts';

export type AttestationProvider = 'apple_app_attest' | 'play_integrity' | 'none';

/**
 * Play Integrity verdict fields beyond the device tier (docs/threat-model.md T7). Values are
 * Google's strings, kept as-is; absent when the verdict did not include the field.
 */
export interface PlaySignals {
  /** `deviceIntegrity.recentDeviceActivity.deviceActivityLevel`: LEVEL_1 … LEVEL_4 (many integrity requests: farms, automation). */
  activityLevel?: string;
  /** `environmentDetails.playProtectVerdict`: NO_ISSUES, NO_DATA, POSSIBLE_RISK, MEDIUM_RISK, HIGH_RISK, UNEVALUATED. */
  playProtect?: string;
  /** `environmentDetails.appAccessRiskVerdict.appsDetected`: e.g. UNKNOWN_CONTROLLING (an app not from Play can control the device). */
  appsDetected?: string[];
  /** `accountDetails.appLicensingVerdict`: LICENSED, UNLICENSED, UNEVALUATED. */
  licensing?: string;
}

/**
 * What the backend concluded about an attestation, after verifying it itself. Never built from
 * client-supplied booleans (AGENT.md §8).
 * - `valid`: the token/assertion verified and is bound to this request.
 * - `invalid`: verification failed — forged, replayed, wrong app, wrong binding. Hard failure.
 * - `unavailable`: no attestation could be checked (unsupported device, provider outage, key not
 *   registered). Missing evidence, not fraud.
 */
export type AttestationOutcome =
  | {
    status: 'valid';
    provider: Exclude<AttestationProvider, 'none'>;
    deviceTier?: DeviceTier;
    /** App Attest fraud risk metric from Apple (keys attested on the device in 30 days), when known. */
    riskMetric?: number;
    /** App Attest only: the registered key that signed (canonical base64url key ID). */
    keyId?: string;
    /** App Attest only: the metric is configured but Apple never accepted this key's receipt. */
    riskMetricUnavailable?: true;
    play?: PlaySignals;
  }
  | { status: 'invalid'; provider: Exclude<AttestationProvider, 'none'>; detail: string }
  | { status: 'unavailable'; provider: AttestationProvider; reason: string; deviceTier?: DeviceTier; play?: PlaySignals };

/**
 * `unavailable` reasons caused by an outage of our upstream, not by the client (Google
 * unreachable). They do not count against the request. `not_configured` is not one of them (a
 * deployment without the provider should say so with `unattested: "allow"`), nor is
 * `key_not_registered`: any client can name an unknown key.
 */
export const SERVER_SIDE_UNAVAILABLE = new Set(['decoder_unavailable']);
