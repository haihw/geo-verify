import type { TenantApp } from '../../config.ts';
import type { Logger } from '../../observability/log.ts';
import type { Metrics } from '../../observability/metrics.ts';
import type { Decision } from '../../protocol/reasons.ts';
import type { Signal } from '../../risk/context.ts';
import type { Clock } from '../../util/clock.ts';
import type { AttestationOutcome } from '../types.ts';
import type { AppleCredentials } from './risk-metric.ts';
import type { AppleServerApi } from './server-api.ts';

/**
 * Device reputation with Apple DeviceCheck's two per-device bits (opt-in per tenant app,
 * `apple.deviceCheckFlag`). Apple keeps two bits per device and developer team; they survive app
 * deletion and reinstall, which install IDs and App Attest keys do not. One configured bit means
 * "this device had a hard-fraud rejection", with Apple's month of last update as its age.
 *
 * - Query: on each iOS verification whose evidence carries a DeviceCheck token, in parallel with
 *   attestation, bounded by a short timeout. Any failure is missing evidence, never fraud.
 * - Set: only after a REJECTED decision that has a valid App Attest assertion and one of the
 *   configured hard-fraud rules, so nobody can flag a device without that device's genuine app.
 *
 * The flag only adds risk. A client that withholds the token avoids the lookup; the flag is a
 * deterrent against reinstall-and-retry, not a block list.
 */
export type DeviceFlag =
  | { status: 'flagged'; lastUpdate: string | null }
  | { status: 'clear' }
  | { status: 'unavailable'; reason: 'invalid_token' | 'apple_unavailable' };

export const DEFAULT_FLAG_RULES: readonly string[] = ['location.simulated', 'integrity.hooking', 'integrity.tamper'];
export const DEFAULT_FLAG_EXPIRY_MONTHS = 6;
export const DEVICE_CHECK_QUERY_TIMEOUT_MS = 1500;

export interface DeviceCheckDeps {
  api: AppleServerApi;
  credentials: AppleCredentials;
  clock: Clock;
  logger: Logger;
  metrics: Metrics;
  queryTimeoutMs?: number;
}

/** "YYYY-MM" of a time, in UTC (Apple reports `last_update_time` that way). */
export function yearMonth(ms: number): string {
  const d = new Date(ms);
  return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;
}

/** Whole months from "YYYY-MM" to now; null when the text is malformed. */
export function monthsSince(lastUpdate: string, nowMs: number): number | null {
  const m = /^(\d{4})-(\d{2})$/.exec(lastUpdate);
  if (!m) return null;
  const now = new Date(nowMs);
  return now.getUTCFullYear() * 12 + now.getUTCMonth() - (Number(m[1]) * 12 + Number(m[2]) - 1);
}

export class DeviceCheckFlags {
  readonly #d: DeviceCheckDeps;
  readonly #inflight = new Set<Promise<void>>();

  /**
   * App Attest keys that already set a flag. Nothing ties the DeviceCheck token in the evidence to
   * the device whose key signed it (Apple offers no link), so a genuine app on the attacker's own
   * phone could carry a victim's token. One flag per key makes each flagged device cost the
   * attacker a new key, which raises their own device's risk metric (docs/threat-model.md T18).
   */
  readonly #flaggedByKey = new Map<string, number>();

  constructor(deps: DeviceCheckDeps) {
    this.#d = deps;
  }

  /** Whether this app asks the SDK for a DeviceCheck token (challenge policy `device_check`). */
  enabledFor(app: TenantApp): boolean {
    return app.platform === 'ios' && Boolean(app.apple?.deviceCheckFlag) && this.#d.credentials(app) !== null;
  }

  async query(app: TenantApp, deviceToken: string): Promise<DeviceFlag | null> {
    const credential = this.#d.credentials(app);
    const config = app.apple?.deviceCheckFlag;
    if (!credential || !config || !app.apple) return null;
    const result = await this.#d.api.queryTwoBits(credential, app.apple.environment, deviceToken, this.#d.queryTimeoutMs ?? DEVICE_CHECK_QUERY_TIMEOUT_MS);
    this.#d.metrics.increment('geoverify_device_check_queries_total', { result: result.kind });
    switch (result.kind) {
      case 'not_set':
        return { status: 'clear' };
      case 'invalid_token':
        return { status: 'unavailable', reason: 'invalid_token' };
      case 'failed':
        this.#d.metrics.increment('geoverify_dependency_failures_total', { dependency: 'device_check' });
        return { status: 'unavailable', reason: 'apple_unavailable' };
      case 'bits': {
        const set = config.bit === 1 ? result.bit1 : result.bit0;
        if (!set) return { status: 'clear' };
        const age = result.lastUpdateTime === null ? null : monthsSince(result.lastUpdateTime, this.#d.clock.nowMs());
        const expired = age !== null && age >= (config.expireAfterMonths ?? DEFAULT_FLAG_EXPIRY_MONTHS);
        return expired ? { status: 'clear' } : { status: 'flagged', lastUpdate: result.lastUpdateTime };
      }
    }
  }

  /** Whether this decision should set the device's flag. */
  shouldFlag(app: TenantApp, input: { decision: Decision; signals: Signal[]; attestation: AttestationOutcome; current: DeviceFlag | null }): boolean {
    const config = app.apple?.deviceCheckFlag;
    if (!config || !this.enabledFor(app)) return false;
    if (input.decision !== 'REJECTED' || input.attestation.status !== 'valid' || input.attestation.provider !== 'apple_app_attest') return false;
    if (!input.attestation.keyId || this.#flaggedByKey.has(input.attestation.keyId)) return false;
    if (input.current?.status === 'unavailable' && input.current.reason === 'invalid_token') return false;
    // Already flagged this month: Apple's timestamp has month granularity, so an update adds nothing.
    if (input.current?.status === 'flagged' && input.current.lastUpdate === yearMonth(this.#d.clock.nowMs())) return false;
    const rules = config.flagOnRules ?? DEFAULT_FLAG_RULES;
    return input.signals.some((s) => rules.includes(s.rule));
  }

  /** Sets the configured bit in the background. Never throws, never delays the caller. */
  flag(app: TenantApp, deviceToken: string, context: { tenant: string; verificationId: string; keyId?: string }): void {
    const credential = this.#d.credentials(app);
    const config = app.apple?.deviceCheckFlag;
    if (!credential || !config || !app.apple) return;
    // Recorded before the call, synchronously after shouldFlag: a concurrent request cannot pass too.
    if (context.keyId) this.#flaggedByKey.set(context.keyId, this.#d.clock.nowMs());
    const bits = config.bit === 1 ? { bit1: true } : { bit0: true };
    const work = this.#d.api.updateTwoBits(credential, app.apple.environment, deviceToken, bits)
      .catch(() => false)
      .then((ok) => {
        this.#d.metrics.increment('geoverify_device_check_updates_total', { result: ok ? 'set' : 'failed' });
        this.#d.logger[ok ? 'info' : 'warn']('device_check_flag', { tenant: context.tenant, verification_id: context.verificationId, result: ok ? 'set' : 'failed' });
      })
      .finally(() => this.#inflight.delete(work));
    this.#inflight.add(work);
  }

  /** Waits for background updates (tests, shutdown). */
  async idle(): Promise<void> {
    await Promise.allSettled([...this.#inflight]);
  }
}
