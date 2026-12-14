/** A registered App Attest key. Public data only; the private key never leaves the Secure Enclave. */
export interface AppAttestKey {
  /** base64url of the 32-byte key identifier. */
  keyId: string;
  tenantId: string;
  appId: string;
  installId: string;
  publicKeySpkiDer: Buffer;
  counter: number;
  registeredAtMs: number;
  /** Latest App Attest receipt: the attestation's until the first refresh with Apple. */
  receipt?: Buffer | null;
  /** Fraud risk metric of the latest verified refreshed receipt, and when the backend received it. */
  riskMetric?: { value: number; receivedAtMs: number } | null;
  /** Do not ask Apple for a new receipt before this time. */
  receiptRefreshAfterMs?: number;
  /**
   * When Apple last accepted this key's receipt (a refresh that returned a new one or "not
   * modified"). Unset until then: the attestation receipt itself is not covered by any signature
   * the backend checks at registration.
   */
  receiptAcceptedAtMs?: number;
}

export type ReceiptState = Pick<AppAttestKey, 'receipt' | 'riskMetric' | 'receiptRefreshAfterMs' | 'receiptAcceptedAtMs'>;

export interface AppAttestKeyStore {
  get(keyId: string): Promise<AppAttestKey | null>;
  put(key: AppAttestKey): Promise<void>;
  /**
   * Atomically moves the counter from `expected` to `next`. Returns false if another request
   * already moved it: two assertions racing on one counter value means one is a replay.
   */
  advanceCounter(keyId: string, expected: number, next: number): Promise<boolean>;
  /** Merges receipt bookkeeping into the key. Never touches the counter. */
  updateReceipt(keyId: string, state: Partial<ReceiptState>): Promise<void>;
}

export class InMemoryAppAttestKeyStore implements AppAttestKeyStore {
  readonly #keys = new Map<string, AppAttestKey>();

  async get(keyId: string) {
    return this.#keys.get(keyId) ?? null;
  }

  async put(key: AppAttestKey) {
    this.#keys.set(key.keyId, { ...key });
  }

  async advanceCounter(keyId: string, expected: number, next: number) {
    const key = this.#keys.get(keyId);
    if (!key || key.counter !== expected || next <= expected) return false;
    key.counter = next;
    return true;
  }

  async updateReceipt(keyId: string, state: Partial<ReceiptState>) {
    const key = this.#keys.get(keyId);
    if (key) Object.assign(key, state);
  }
}
