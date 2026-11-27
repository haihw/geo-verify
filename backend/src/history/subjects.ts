import type { ChallengeRecord } from '../challenge/store.ts';

/**
 * History and attestation-state subjects (docs/threat-model.md T5). The install ID is chosen by
 * the client and free to rotate, so it is not the only key: the customer's account handle (from
 * the customer's backend, via `subject`) cannot be rotated by the attacker.
 */
export function installSubject(c: Pick<ChallengeRecord, 'tenantId' | 'platform' | 'appId' | 'installId'>): string {
  return `${c.tenantId}:${c.platform}:${c.appId}:${c.installId}`;
}

/** Tenant-wide: one account may use several apps and platforms of the same customer. */
export function accountSubject(tenantId: string, subject: string): string {
  return `${tenantId}:subject:${subject}`;
}
