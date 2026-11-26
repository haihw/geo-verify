import type { DeviceTier } from '../risk/policy.ts';

export type AttestationProvider = 'apple_app_attest' | 'play_integrity' | 'none';

/**
 * What the backend concluded about an attestation, after verifying it itself. Never built from
 * client-supplied booleans (AGENT.md §8).
 * - `valid`: the token/assertion verified and is bound to this request.
 * - `invalid`: verification failed — forged, replayed, wrong app, wrong binding. Hard failure.
 * - `unavailable`: no attestation could be checked (unsupported device, provider outage, key not
 *   registered). Missing evidence, not fraud.
 */
export type AttestationOutcome =
  | { status: 'valid'; provider: Exclude<AttestationProvider, 'none'>; deviceTier?: DeviceTier }
  | { status: 'invalid'; provider: Exclude<AttestationProvider, 'none'>; detail: string }
  | { status: 'unavailable'; provider: AttestationProvider; reason: string; deviceTier?: DeviceTier };
