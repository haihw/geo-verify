import { randomBytes } from 'node:crypto';
import { b64url } from './base64url.ts';

/** A random, unguessable identifier such as `chl_9GmB0yq2lJk3xWc1Zs8n4Q` (128 bits of entropy). */
export function randomId(prefix: 'chl' | 'ver'): string {
  return `${prefix}_${b64url(randomBytes(16))}`;
}

export const CHALLENGE_ID_PATTERN = /^chl_[A-Za-z0-9_-]{16,64}$/;
export const VERIFICATION_ID_PATTERN = /^ver_[A-Za-z0-9_-]{16,64}$/;
