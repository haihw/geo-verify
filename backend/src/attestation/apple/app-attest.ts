import { createPublicKey, timingSafeEqual, verify as verifySignature, X509Certificate } from 'node:crypto';
import { fromB64Any } from '../../util/base64url.ts';
import { sha256 } from '../../protocol/binding.ts';
import { cborMapGet, decodeCbor, type CborValue } from '../cbor.ts';
import { findCertificateExtension, derChildren, readDer } from '../der.ts';
import type { AppAttestKey } from './key-store.ts';

/**
 * Server-side Apple App Attest verification, following Apple's "Validating apps that connect to
 * your server". Establishes that requests come from a genuine instance of the app on a genuine
 * Apple device. It does NOT establish that the device is where its GPS says (AGENT.md §5.2).
 */
export interface AppAttestApp {
  teamId: string;
  bundleId: string;
  environment: 'development' | 'production';
}

const NONCE_EXTENSION_OID = '1.2.840.113635.100.8.2';
const AAGUID_DEVELOPMENT = Buffer.from('appattestdevelop', 'ascii');
const AAGUID_PRODUCTION = Buffer.concat([Buffer.from('appattest', 'ascii'), Buffer.alloc(7)]);
const FLAG_ATTESTED_CREDENTIAL_DATA = 0x40;

export type AttestationResult =
  | { ok: true; keyIdBytes: Buffer; publicKeySpkiDer: Buffer; receipt: Buffer | null }
  | { ok: false; error: string };

export type AssertionResult = { ok: true; counter: number } | { ok: false; error: string };

const fail = (error: string) => ({ ok: false as const, error });
const bytesOf = (v: CborValue): Buffer | null => (v instanceof Uint8Array ? Buffer.from(v) : null);
const equal = (a: Uint8Array, b: Uint8Array) => a.length === b.length && timingSafeEqual(a, b);

function rpIdHash(app: AppAttestApp): Buffer {
  return sha256(Buffer.from(`${app.teamId}.${app.bundleId}`, 'utf8'));
}

function validAt(cert: X509Certificate, nowMs: number): boolean {
  return Date.parse(cert.validFrom) <= nowMs && nowMs <= Date.parse(cert.validTo);
}

/** Uncompressed X9.62 point (0x04 || X || Y) of a P-256 public key. */
function uncompressedPoint(cert: X509Certificate): Buffer | null {
  const jwk = cert.publicKey.export({ format: 'jwk' });
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) return null;
  return Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]);
}

/** The nonce Apple embeds in the credential certificate: SEQUENCE { [1] { OCTET STRING } }. */
function certificateNonce(certDer: Uint8Array): Buffer | null {
  const ext = findCertificateExtension(certDer, NONCE_EXTENSION_OID);
  if (!ext) return null;
  const seq = readDer(ext).node;
  const tagged = derChildren(seq).find((n) => n.tag === 0xa1);
  const octets = tagged ? derChildren(tagged)[0] : undefined;
  return octets && octets.tag === 0x04 ? Buffer.from(octets.value) : null;
}

/**
 * Verifies the attestation object from `DCAppAttestService.attestKey` (key registration).
 * `clientDataHash` is the registration hash of docs/protocol.md §3; `keyId` is the client's key ID
 * string. Every step must pass; any failure is reported as an opaque error code.
 */
export function verifyAttestation(params: {
  attestationObject: Uint8Array;
  keyId: string;
  clientDataHash: Buffer;
  app: AppAttestApp;
  rootCa: X509Certificate;
  nowMs: number;
}): AttestationResult {
  let obj: CborValue;
  try {
    obj = decodeCbor(params.attestationObject);
  } catch {
    return fail('cbor');
  }
  if (cborMapGet(obj, 'fmt') !== 'apple-appattest') return fail('format');
  const attStmt = cborMapGet(obj, 'attStmt');
  const authData = bytesOf(cborMapGet(obj, 'authData'));
  const x5c = cborMapGet(attStmt, 'x5c');
  if (!authData || !Array.isArray(x5c) || x5c.length < 2) return fail('format');
  const leafDer = bytesOf(x5c[0]!);
  const intermediateDer = bytesOf(x5c[1]!);
  if (!leafDer || !intermediateDer) return fail('format');

  // 1. Certificate chain up to the configured Apple App Attestation Root CA.
  let leaf: X509Certificate;
  let intermediate: X509Certificate;
  try {
    leaf = new X509Certificate(leafDer);
    intermediate = new X509Certificate(intermediateDer);
  } catch {
    return fail('certificate');
  }
  const root = params.rootCa;
  if (!leaf.checkIssued(intermediate) || !leaf.verify(intermediate.publicKey)) return fail('chain');
  if (!intermediate.checkIssued(root) || !intermediate.verify(root.publicKey)) return fail('chain');
  if (!validAt(leaf, params.nowMs) || !validAt(intermediate, params.nowMs) || !validAt(root, params.nowMs)) return fail('certificate_expired');

  // 2. Nonce: SHA-256(authData || clientDataHash) must equal the certificate's nonce extension.
  let nonce: Buffer | null;
  try {
    nonce = certificateNonce(leafDer);
  } catch {
    return fail('nonce');
  }
  if (!nonce || !equal(nonce, sha256(authData, params.clientDataHash))) return fail('nonce');

  // 3. Key identifier = SHA-256 of the credential public key.
  const point = uncompressedPoint(leaf);
  const keyIdBytes = fromB64Any(params.keyId);
  if (!point || !keyIdBytes || keyIdBytes.length !== 32 || !equal(sha256(point), keyIdBytes)) return fail('key_id');

  // 4–6. Authenticator data: RP ID, counter, environment, credential ID.
  if (authData.length < 55) return fail('auth_data');
  if (!equal(authData.subarray(0, 32), rpIdHash(params.app))) return fail('rp_id');
  if (!(authData[32]! & FLAG_ATTESTED_CREDENTIAL_DATA)) return fail('auth_data');
  if (authData.readUInt32BE(33) !== 0) return fail('counter');
  const aaguid = authData.subarray(37, 53);
  const expectedAaguid = params.app.environment === 'production' ? AAGUID_PRODUCTION : AAGUID_DEVELOPMENT;
  if (!equal(aaguid, expectedAaguid)) return fail('environment');
  const credentialIdLength = authData.readUInt16BE(53);
  if (authData.length < 55 + credentialIdLength) return fail('auth_data');
  if (!equal(authData.subarray(55, 55 + credentialIdLength), keyIdBytes)) return fail('credential_id');

  // Apple always includes the receipt. It is outside the signed nonce, so a client can drop it to
  // escape the fraud risk metric (the backend can only refresh a key that has one): refuse that.
  const receipt = bytesOf(cborMapGet(attStmt, 'receipt') ?? null);
  if (!receipt || receipt.length === 0) return fail('receipt_missing');
  return {
    ok: true,
    keyIdBytes,
    publicKeySpkiDer: Buffer.from(leaf.publicKey.export({ type: 'spki', format: 'der' })),
    receipt,
  };
}

/**
 * Verifies an assertion from `DCAppAttestService.generateAssertion`, where `clientDataHash` is the
 * request hash (docs/protocol.md §3). The caller must then advance the stored counter atomically.
 */
export function verifyAssertion(params: {
  assertion: Uint8Array;
  clientDataHash: Buffer;
  key: AppAttestKey;
  app: AppAttestApp;
}): AssertionResult {
  let obj: CborValue;
  try {
    obj = decodeCbor(params.assertion);
  } catch {
    return fail('cbor');
  }
  const signature = bytesOf(cborMapGet(obj, 'signature'));
  const authenticatorData = bytesOf(cborMapGet(obj, 'authenticatorData'));
  if (!signature || !authenticatorData || authenticatorData.length < 37) return fail('format');

  const nonce = sha256(authenticatorData, params.clientDataHash);
  const publicKey = createPublicKey({ key: params.key.publicKeySpkiDer, format: 'der', type: 'spki' });
  let valid = false;
  try {
    valid = verifySignature('sha256', nonce, publicKey, signature);
  } catch {
    valid = false;
  }
  if (!valid) return fail('signature');
  if (!equal(authenticatorData.subarray(0, 32), rpIdHash(params.app))) return fail('rp_id');
  const counter = authenticatorData.readUInt32BE(33);
  if (counter <= params.key.counter) return fail('counter');
  return { ok: true, counter };
}
