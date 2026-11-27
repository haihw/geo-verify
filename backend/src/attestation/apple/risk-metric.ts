import type { X509Certificate } from 'node:crypto';
import type { TenantApp } from '../../config.ts';
import type { Logger } from '../../observability/log.ts';
import type { Metrics } from '../../observability/metrics.ts';
import type { Clock } from '../../util/clock.ts';
import type { AppAttestKey, AppAttestKeyStore } from './key-store.ts';
import { checkReceiptPayload, readReceiptPayloadUnverified, verifyReceipt } from './receipt.ts';
import type { AppleServerApi, AppleServerCredential } from './server-api.ts';

/** The tenant app's Apple server key, or null when it has none configured. */
export type AppleCredentials = (app: TenantApp) => AppleServerCredential | null;

const HOUR = 3600_000;
/** Refresh a key's receipt at most daily, and only when the key is used. */
export const RECEIPT_REFRESH_INTERVAL_MS = 24 * HOUR;
/** The metric counts keys over 30 days; an older reading says little about the device today. */
export const RISK_METRIC_MAX_AGE_MS = 30 * 24 * HOUR;
const RETRY_NOT_MODIFIED_MS = 6 * HOUR;
const RETRY_TRANSIENT_MS = HOUR;
const RETRY_PERMANENT_MS = 24 * HOUR;

export type RefreshResult = 'updated' | 'not_modified' | 'rejected' | 'failed' | 'skipped';

/** When to try the first refresh of a newly registered key: the attestation receipt's not-before time. */
export function initialRefreshAfterMs(receipt: Buffer | null, registeredAtMs: number): number {
  const notBefore = receipt ? readReceiptPayloadUnverified(receipt)?.notBeforeMs : null;
  return Math.max(registeredAtMs, notBefore ?? registeredAtMs);
}

/**
 * The App Attest fraud risk metric (Apple, "Assessing fraud risk"): how many App Attest keys this
 * app has attested on the device in the last 30 days. A normal install has one; device farms and
 * resellers of "clean" devices reinstall over and over. The backend exchanges the key's stored
 * receipt with Apple lazily, after a valid assertion, so the metric is that of the previous refresh
 * (at most a day old); a key's first verification has none.
 *
 * Refreshed receipts are fetched from Apple over TLS, then their CMS signature, chain to Apple Root
 * CA - G3, app ID, key and creation time are checked before the metric is stored.
 */
export class AppAttestRiskMetric {
  readonly #d: AppAttestRiskMetricDeps;
  readonly #inflight = new Map<string, Promise<RefreshResult>>();

  constructor(deps: AppAttestRiskMetricDeps) {
    this.#d = deps;
  }

  /** The metric to score for this key, or undefined when there is none recent enough. */
  currentMetric(key: AppAttestKey): number | undefined {
    const m = key.riskMetric;
    return m && this.#d.clock.nowMs() - m.receivedAtMs <= RISK_METRIC_MAX_AGE_MS ? m.value : undefined;
  }

  /** Starts a refresh in the background when one is due. Never throws, never delays the caller. */
  refreshIfDue(key: AppAttestKey, app: TenantApp): void {
    if (!this.#due(key, app) || this.#inflight.has(key.keyId)) return;
    const work = this.refresh(key, app)
      .catch((error: unknown): RefreshResult => {
        this.#d.logger.error('app_attest_receipt_refresh_error', { tenant: key.tenantId, error: (error as Error).message });
        return 'failed';
      })
      .finally(() => this.#inflight.delete(key.keyId));
    this.#inflight.set(key.keyId, work);
  }

  /** Waits for background refreshes (tests, shutdown). */
  async idle(): Promise<void> {
    await Promise.allSettled([...this.#inflight.values()]);
  }

  async refresh(key: AppAttestKey, app: TenantApp): Promise<RefreshResult> {
    const credential = this.#d.credentials(app);
    if (!credential || !app.apple || !key.receipt) return 'skipped';
    const result = await this.#d.api.refreshReceipt(credential, app.apple.environment, key.receipt);
    const now = this.#d.clock.nowMs();
    const count = (outcome: RefreshResult) => this.#d.metrics.increment('geoverify_app_attest_receipt_refreshes_total', { result: outcome });

    if (result.kind === 'not_modified') {
      await this.#d.keys.updateReceipt(key.keyId, { receiptRefreshAfterMs: now + RETRY_NOT_MODIFIED_MS });
      count('not_modified');
      return 'not_modified';
    }
    if (result.kind === 'failed') {
      await this.#d.keys.updateReceipt(key.keyId, { receiptRefreshAfterMs: now + (result.retryable ? RETRY_TRANSIENT_MS : RETRY_PERMANENT_MS) });
      if (!result.retryable) this.#d.logger.warn('app_attest_receipt_refresh_failed', { tenant: key.tenantId, status: result.status });
      this.#d.metrics.increment('geoverify_dependency_failures_total', { dependency: 'app_attest_receipts' });
      count('failed');
      return 'failed';
    }

    const verified = verifyReceipt({ receipt: result.receipt, rootCa: this.#d.rootCa, nowMs: now });
    const problem = verified.ok
      ? checkReceiptPayload(verified.payload, { appId: `${app.apple.teamId}.${app.appId}`, publicKeySpkiDer: key.publicKeySpkiDer, type: 'RECEIPT', nowMs: now })
      : verified.error;
    if (!verified.ok || problem) {
      await this.#d.keys.updateReceipt(key.keyId, { receiptRefreshAfterMs: now + RETRY_PERMANENT_MS });
      this.#d.logger.warn('app_attest_receipt_rejected', { tenant: key.tenantId, error: problem });
      count('rejected');
      return 'rejected';
    }
    const { riskMetric, notBeforeMs } = verified.payload;
    await this.#d.keys.updateReceipt(key.keyId, {
      receipt: result.receipt,
      ...(riskMetric === null ? {} : { riskMetric: { value: riskMetric, receivedAtMs: now } }),
      receiptRefreshAfterMs: Math.max(now + RECEIPT_REFRESH_INTERVAL_MS, notBeforeMs ?? 0),
    });
    count('updated');
    return 'updated';
  }

  #due(key: AppAttestKey, app: TenantApp): boolean {
    return Boolean(key.receipt) && this.#d.clock.nowMs() >= (key.receiptRefreshAfterMs ?? 0) && this.#d.credentials(app) !== null;
  }
}

export interface AppAttestRiskMetricDeps {
  clock: Clock;
  keys: AppAttestKeyStore;
  api: AppleServerApi;
  /** Apple Root CA - G3, which signs receipts (not the App Attestation root). */
  rootCa: X509Certificate;
  credentials: AppleCredentials;
  logger: Logger;
  metrics: Metrics;
}
