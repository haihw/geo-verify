import { createHash } from 'node:crypto';

const SEPARATOR = Buffer.from([0]);
const BIND_DOMAIN = Buffer.from('GEOVERIFY-BIND-V1', 'utf8');
const ATTEST_DOMAIN = Buffer.from('GEOVERIFY-ATTEST-V1', 'utf8');

function sha256(...parts: Uint8Array[]): Buffer {
  const hash = createHash('sha256');
  for (const part of parts) hash.update(part);
  return hash.digest();
}

/** SHA-256 of the exact evidence bytes the SDK sent (docs/protocol.md §3). */
export function evidenceHash(evidenceBytes: Uint8Array): Buffer {
  return sha256(evidenceBytes);
}

/**
 * The value every attestation must be bound to:
 * SHA-256("GEOVERIFY-BIND-V1" 0x00 challenge_id 0x00 nonce evidence_hash).
 */
export function requestHash(challengeId: string, nonce: Uint8Array, evidenceBytes: Uint8Array): Buffer {
  return sha256(BIND_DOMAIN, SEPARATOR, Buffer.from(challengeId, 'utf8'), SEPARATOR, nonce, evidenceHash(evidenceBytes));
}

/** clientDataHash for App Attest key registration (docs/protocol.md §3). */
export function registrationHash(challengeId: string, nonce: Uint8Array, keyId: string): Buffer {
  return sha256(ATTEST_DOMAIN, SEPARATOR, Buffer.from(challengeId, 'utf8'), SEPARATOR, nonce, Buffer.from(keyId, 'utf8'));
}

export { sha256 };
