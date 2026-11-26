import { readFileSync } from 'node:fs';

/** Shared cross-platform fixtures in /test-vectors. */
export const VECTORS_DIR = new URL('../../../test-vectors/', import.meta.url);

export function readVector<T = any>(relativePath: string): T {
  return JSON.parse(readFileSync(new URL(relativePath, VECTORS_DIR), 'utf8')) as T;
}

/**
 * A sample evidence document re-bound to a real challenge and re-timed so it was collected
 * `collectedAgoMs` before `nowMs` (fix ages are preserved).
 */
export function boundSample(name: string, challengeId: string, nowMs: number, mutate?: (e: any) => void, collectedAgoMs = 500) {
  const evidence = readVector(`evidence/${name}`);
  const shift = nowMs - collectedAgoMs - evidence.collected_at_ms;
  evidence.challenge_id = challengeId;
  evidence.collected_at_ms += shift;
  for (const fix of evidence.location.fixes ?? []) fix.timestamp_ms += shift;
  mutate?.(evidence);
  const bytes = Buffer.from(JSON.stringify(evidence), 'utf8');
  return { evidence, bytes, b64: bytes.toString('base64url') };
}
