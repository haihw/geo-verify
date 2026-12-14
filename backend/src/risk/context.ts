import type { DeviceFlag } from '../attestation/apple/device-check.ts';
import type { AttestationOutcome } from '../attestation/types.ts';
import type { Evidence, Fix } from '../evidence/model.ts';
import type { HistoryEntry } from '../history/store.ts';
import type { IpIntel } from '../network/ip-intel.ts';
import type { LocatedRadio } from '../network/radio.ts';
import type { Level, Reason } from '../protocol/reasons.ts';
import type { LevelPolicy } from './policy.ts';

/** The independent dimensions of AGENT.md §11. Each rule belongs to exactly one. */
export type Dimension = 'freshness' | 'attestation' | 'location' | 'device_integrity' | 'network' | 'clock' | 'movement' | 'history';

/**
 * - `reject`: hard security failure; the decision is REJECTED whatever the score.
 * - `unable`: the evidence is insufficient for the policy; UNABLE_TO_VERIFY unless something rejects.
 * - `score`: adds `weight` (0–100) to the risk score.
 */
export type SignalAction = 'reject' | 'unable' | 'score';

export interface Signal {
  rule: string;
  dimension: Dimension;
  action: SignalAction;
  weight: number;
  reason: Reason;
  detail?: Record<string, number | string | boolean>;
}

export interface RiskContext {
  evidence: Evidence;
  level: Level;
  policy: LevelPolicy;
  serverNowMs: number;
  attestation: AttestationOutcome;
  /** null when the address is unknown to the provider or the provider is unavailable. */
  ipIntel: IpIntel | null;
  history: HistoryEntry[];
  /** Where the visible Wi-Fi and cells are; null or absent when not collected, unknown to the locator, or no locator. */
  radio?: LocatedRadio | null;
  /** DeviceCheck flag state; null or absent when not queried (not configured, no token, Apple unreachable). */
  deviceCheck?: DeviceFlag | null;
  /** This install, or the customer account (`subject`), passed attestation before (docs/threat-model.md T1). */
  previouslyAttested?: boolean;
  /** The fix the decision is about (see selectFix), or null when none is usable. */
  selectedFix: Fix | null;
}

/** A detection rule. Pure and independently testable: same context in, same signal out. */
export interface Rule {
  id: string;
  dimension: Dimension;
  evaluate(ctx: RiskContext): Signal | null;
}

export function signal(rule: Rule, action: SignalAction, weight: number, reason: Reason, detail?: Signal['detail']): Signal {
  return detail === undefined
    ? { rule: rule.id, dimension: rule.dimension, action, weight, reason }
    : { rule: rule.id, dimension: rule.dimension, action, weight, reason, detail };
}

/** Age of a fix at collection time, device-relative (monotonic on Android). */
export function fixAgeMs(fix: Fix, collectedAtMs: number): number {
  return fix.ageMs ?? collectedAtMs - fix.timestampMs;
}

/**
 * The most accurate fix that is fresh enough for the policy (ties go to the newest). Fixes from
 * the future beyond 5 s are not usable either.
 */
export function selectFix(evidence: Evidence, policy: LevelPolicy): Fix | null {
  let best: Fix | null = null;
  for (const fix of evidence.location.fixes) {
    const age = fixAgeMs(fix, evidence.collectedAtMs);
    if (age > policy.maxFixAgeMs || age < -5000) continue;
    if (!best || fix.horizontalAccuracyM < best.horizontalAccuracyM ||
        (fix.horizontalAccuracyM === best.horizontalAccuracyM && fix.timestampMs > best.timestampMs)) best = fix;
  }
  return best;
}
