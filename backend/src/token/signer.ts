import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';

/**
 * Signs decision tokens (compact JWS, EdDSA/Ed25519) so a customer backend can trust a decision
 * the device relayed. The private key stays on the verification backend.
 */
export interface DecisionClaims {
  iss: 'geoverify';
  aud: string;
  sub: string;
  jti: string;
  iat: number;
  exp: number;
  chl: string | null;
  dec: string;
  rsn: string[];
  asr: 'attested' | 'unattested';
  plt: string;
  app: string;
  /** Effective verification level; null when the challenge was unknown. Check it: the client picks the requested level. */
  lvl: 'standard' | 'high' | null;
  /** The customer's one-time `context` from the challenge request, or null. */
  ctx: string | null;
  /** The customer's account handle (`subject`) from the challenge request, or null. */
  subj: string | null;
  loc: { lat: number; lon: number; acc: number; ts: number } | null;
}

export interface Jwk {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
  kid: string;
  alg: 'EdDSA';
  use: 'sig';
}

export class DecisionSigner {
  readonly #privateKey: KeyObject;
  readonly kid: string;
  readonly #jwk: Jwk;

  constructor(privateKey: KeyObject) {
    if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('decision signing key must be Ed25519');
    this.#privateKey = privateKey;
    const publicKey = createPublicKey(privateKey);
    const spki = publicKey.export({ type: 'spki', format: 'der' });
    this.kid = createHash('sha256').update(spki).digest('base64url').slice(0, 16);
    const jwk = publicKey.export({ format: 'jwk' });
    this.#jwk = { kty: 'OKP', crv: 'Ed25519', x: String(jwk.x), kid: this.kid, alg: 'EdDSA', use: 'sig' };
  }

  static fromPemFile(path: string): DecisionSigner {
    return new DecisionSigner(createPrivateKey(readFileSync(path)));
  }

  /** Development only: the key changes on every restart, so issued tokens stop verifying. */
  static ephemeral(): DecisionSigner {
    return new DecisionSigner(generateKeyPairSync('ed25519').privateKey);
  }

  sign(claims: DecisionClaims): string {
    const enc = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const signingInput = `${enc({ alg: 'EdDSA', typ: 'JWT', kid: this.kid })}.${enc(claims)}`;
    return `${signingInput}.${sign(null, Buffer.from(signingInput), this.#privateKey).toString('base64url')}`;
  }

  jwks(): { keys: Jwk[] } {
    return { keys: [this.#jwk] };
  }
}

/**
 * Reference verification, as a customer backend would do it: signature against the JWKS key with
 * the token's kid, then expiry. Callers must also check `aud` and that `jti` is new.
 */
export function verifyDecisionToken(token: string, jwks: { keys: Jwk[] }, nowSeconds: number): DecisionClaims | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerText, payloadText, signatureText] = parts as [string, string, string];
  let header: { alg?: string; kid?: string };
  let claims: DecisionClaims;
  try {
    header = JSON.parse(Buffer.from(headerText, 'base64url').toString('utf8'));
    claims = JSON.parse(Buffer.from(payloadText, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (header.alg !== 'EdDSA') return null;
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk) return null;
  const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: jwk.x }, format: 'jwk' });
  if (!verify(null, Buffer.from(`${headerText}.${payloadText}`), key, Buffer.from(signatureText, 'base64url'))) return null;
  if (typeof claims.exp !== 'number' || claims.exp < nowSeconds) return null;
  return claims;
}
