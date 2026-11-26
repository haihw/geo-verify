const BASE64URL = /^[A-Za-z0-9_-]*={0,2}$/;
const BASE64_ANY = /^[A-Za-z0-9+/_-]*={0,2}$/;

/** Encodes bytes as base64url without padding (RFC 4648 §5). */
export function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64url');
}

/**
 * Strictly decodes base64url (padding optional). Returns null for any character outside the
 * alphabet: Node's own decoder silently skips invalid characters, which would let two different
 * strings decode to the same bytes.
 */
export function fromB64url(text: string): Buffer | null {
  if (!BASE64URL.test(text) || text.length % 4 === 1) return null;
  return Buffer.from(text.replace(/=+$/, ''), 'base64url');
}

/** Decodes standard or URL-safe base64 (Apple returns App Attest key IDs in standard base64). */
export function fromB64Any(text: string): Buffer | null {
  if (!BASE64_ANY.test(text)) return null;
  const normalized = text.replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
  if (normalized.length % 4 === 1) return null;
  return Buffer.from(normalized, 'base64url');
}
