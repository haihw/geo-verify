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
}

export interface AppAttestKeyStore {
  get(keyId: string): Promise<AppAttestKey | null>;
  put(key: AppAttestKey): Promise<void>;
  /**
   * Atomically moves the counter from `expected` to `next`. Returns false if another request
   * already moved it: two assertions racing on one counter value means one is a replay.
   */
  advanceCounter(keyId: string, expected: number, next: number): Promise<boolean>;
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
}
