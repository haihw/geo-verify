import { createHash, createPublicKey, timingSafeEqual, verify as verifySignature, X509Certificate } from 'node:crypto';
import { BerError, octetString, readBer, readBerExact, smallInteger, TAG, type BerNode } from '../ber.ts';
import { decodeOid } from '../der.ts';

/**
 * App Attest receipts (Apple, "Assessing fraud risk"). A receipt is a PKCS #7 / CMS SignedData
 * container signed by Apple, chained to Apple Root CA - G3, whose content is an ASN.1 SET of
 * SEQUENCE { INTEGER type, INTEGER version, OCTET STRING value }. The attestation object carries
 * an `ATTEST` receipt; exchanging a receipt with Apple's attestation-data endpoint returns a
 * `RECEIPT` receipt, which is the only kind that carries the fraud risk metric.
 */
export interface ReceiptPayload {
  /** Field 2: `<Team ID>.<bundle ID>`. */
  appId: string | null;
  /** Field 3: the attested key, as Apple encodes it (a DER certificate in practice). */
  attestedPublicKey: Buffer | null;
  /** Field 6: `ATTEST` or `RECEIPT`. */
  type: string | null;
  /** Field 12. */
  creationTimeMs: number | null;
  /** Field 17: keys this app attested on this device in the last 30 days. Only in `RECEIPT` receipts. */
  riskMetric: number | null;
  /** Field 19: do not ask Apple for a new receipt before this time. */
  notBeforeMs: number | null;
  /** Field 21: after this time Apple no longer accepts the receipt for a refresh. */
  expirationTimeMs: number | null;
}

export type ReceiptVerification = { ok: true; payload: ReceiptPayload } | { ok: false; error: string };

const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
const OID_RSASSA_PSS = '1.2.840.113549.1.1.10';
const DIGESTS: Record<string, string> = {
  '2.16.840.1.101.3.4.2.1': 'sha256',
  '2.16.840.1.101.3.4.2.2': 'sha384',
  '2.16.840.1.101.3.4.2.3': 'sha512',
};
const MAX_CHAIN = 5;

const fail = (error: string) => ({ ok: false as const, error });
const equal = (a: Uint8Array, b: Uint8Array) => a.length === b.length && timingSafeEqual(a, b);

interface SignedData {
  content: Buffer;
  certificates: Buffer[];
  signer: { digestOid: string; signedAttrs: BerNode | null; signatureAlgOid: string; signature: Buffer };
}

function oidOf(node: BerNode | undefined): string {
  if (!node || node.tag !== TAG.OID) throw new BerError('expected an OID');
  return decodeOid(node.value);
}

function algorithmOid(node: BerNode | undefined): string {
  if (!node || node.tag !== TAG.SEQUENCE) throw new BerError('expected an AlgorithmIdentifier');
  return oidOf(node.children[0]);
}

/** ContentInfo → SignedData (RFC 5652 §5.1), without checking anything yet. */
function readSignedData(bytes: Uint8Array): SignedData {
  const contentInfo = readBerExact(bytes);
  if (contentInfo.tag !== TAG.SEQUENCE || oidOf(contentInfo.children[0]) !== OID_SIGNED_DATA) throw new BerError('not CMS SignedData');
  const explicit = contentInfo.children[1];
  const signedData = explicit?.tag === 0xa0 ? explicit.children[0] : undefined;
  if (!signedData || signedData.tag !== TAG.SEQUENCE) throw new BerError('missing SignedData');
  const [, , encap, ...rest] = signedData.children;
  if (!encap || encap.tag !== TAG.SEQUENCE) throw new BerError('missing encapsulated content');
  const eContent = encap.children[1];
  if (!eContent || eContent.tag !== 0xa0 || !eContent.children[0]) throw new BerError('receipt has no content');
  const content = octetString(eContent.children[0]);

  const certificates = (rest.find((n) => n.tag === 0xa0)?.children ?? []).map((c) => {
    if (c.indefinite) throw new BerError('certificate is not DER');
    return Buffer.from(c.raw);
  });
  const signerInfos = rest.at(-1);
  if (!signerInfos || signerInfos.tag !== TAG.SET || signerInfos.children.length === 0) throw new BerError('missing SignerInfo');
  const si = signerInfos.children[0]!.children;
  // SignerInfo: version, sid, digestAlgorithm, [0] signedAttrs?, signatureAlgorithm, signature, [1] unsignedAttrs?
  const hasAttrs = si[3]?.tag === 0xa0;
  const signatureAlg = si[hasAttrs ? 4 : 3];
  const signature = si[hasAttrs ? 5 : 4];
  if (!signature) throw new BerError('missing signature');
  return {
    content,
    certificates,
    signer: {
      digestOid: algorithmOid(si[2]),
      signedAttrs: hasAttrs ? si[3]! : null,
      signatureAlgOid: algorithmOid(signatureAlg),
      signature: octetString(signature),
    },
  };
}

/** Apple documents the values as raw bytes; tolerate a DER string wrapper as well. */
function text(value: Buffer): string {
  if (value.length >= 2 && [0x0c, 0x13, 0x16].includes(value[0]!)) {
    try {
      const { node, next } = readBer(value);
      if (next === value.length && !node.constructed) return Buffer.from(node.value).toString('utf8');
    } catch {
      // not wrapped: fall through
    }
  }
  return value.toString('utf8');
}

function integerValue(value: Buffer): number | null {
  if (value[0] === TAG.INTEGER) {
    try {
      return smallInteger(readBerExact(value));
    } catch {
      return null;
    }
  }
  const s = text(value).trim();
  return /^\d{1,9}$/.test(s) ? Number(s) : null;
}

function timeValue(value: Buffer): number | null {
  const ms = Date.parse(text(value).trim());
  return Number.isFinite(ms) ? ms : null;
}

function readPayload(content: Uint8Array): ReceiptPayload {
  const set = readBerExact(content);
  if (set.tag !== TAG.SET) throw new BerError('receipt payload is not a SET');
  const fields = new Map<number, Buffer>();
  for (const entry of set.children) {
    const [type, , value] = entry.children;
    if (entry.tag !== TAG.SEQUENCE || !type || !value) throw new BerError('malformed receipt field');
    fields.set(smallInteger(type), octetString(value));
  }
  const get = <T>(n: number, decode: (b: Buffer) => T): T | null => {
    const v = fields.get(n);
    return v === undefined ? null : decode(v);
  };
  return {
    appId: get(2, text),
    attestedPublicKey: get(3, (b) => b),
    type: get(6, text),
    creationTimeMs: get(12, timeValue),
    riskMetric: get(17, integerValue),
    notBeforeMs: get(19, timeValue),
    expirationTimeMs: get(21, timeValue),
  };
}

/**
 * Reads a receipt's payload without verifying its signature. Only for scheduling (the not-before
 * time of the attestation receipt); never base a risk decision on an unverified payload.
 */
export function readReceiptPayloadUnverified(receipt: Uint8Array): ReceiptPayload | null {
  try {
    return readPayload(readSignedData(receipt).content);
  } catch {
    return null;
  }
}

function validAt(cert: X509Certificate, nowMs: number): boolean {
  return Date.parse(cert.validFrom) <= nowMs && nowMs <= Date.parse(cert.validTo);
}

/**
 * The signer must be an end-entity certificate, and every certificate above it a CA certificate
 * (basicConstraints CA:TRUE): otherwise any end-entity certificate under Apple Root CA - G3 whose
 * key someone holds could pose as an issuer of the receipt-signing certificate.
 */
function chainsTo(signer: X509Certificate, pool: X509Certificate[], root: X509Certificate, nowMs: number): boolean {
  if (signer.ca || signer.fingerprint256 === root.fingerprint256) return false;
  let current = signer;
  for (let i = 0; i < MAX_CHAIN; i++) {
    if (!validAt(current, nowMs)) return false;
    if (current.checkIssued(root) && current.verify(root.publicKey)) return validAt(root, nowMs);
    const issuer = pool.find((c) => c.ca && c !== current && c.fingerprint256 !== current.fingerprint256 && current.checkIssued(c) && current.verify(c.publicKey));
    if (!issuer) return false;
    current = issuer;
  }
  return false;
}

/**
 * Verifies a receipt's CMS signature and its certificate chain to `rootCa` (Apple Root CA - G3),
 * then decodes the payload. The caller checks the payload against the key it expects
 * (`checkReceiptPayload`).
 */
export function verifyReceipt(params: { receipt: Uint8Array; rootCa: X509Certificate; nowMs: number }): ReceiptVerification {
  let sd: SignedData;
  try {
    sd = readSignedData(params.receipt);
  } catch {
    return fail('format');
  }
  const hash = DIGESTS[sd.signer.digestOid];
  if (!hash) return fail('digest_algorithm');
  if (sd.signer.signatureAlgOid === OID_RSASSA_PSS) return fail('signature_algorithm');

  let signedBytes: Buffer = sd.content;
  if (sd.signer.signedAttrs) {
    const attrs = sd.signer.signedAttrs;
    if (attrs.indefinite) return fail('signed_attributes');
    let digest: Buffer | null = null;
    try {
      for (const attr of attrs.children) {
        if (oidOf(attr.children[0]) === OID_MESSAGE_DIGEST) digest = octetString(attr.children[1]!.children[0]!);
      }
    } catch {
      return fail('signed_attributes');
    }
    if (!digest || !equal(digest, createHash(hash).update(sd.content).digest())) return fail('message_digest');
    // The signature covers the DER of the attributes as a SET OF (tag 0x31), not the [0] IMPLICIT tag.
    signedBytes = Buffer.from(attrs.raw);
    signedBytes[0] = TAG.SET;
  }

  let certificates: X509Certificate[];
  try {
    certificates = sd.certificates.map((der) => new X509Certificate(der));
  } catch {
    return fail('certificate');
  }
  const signer = certificates.find((c) => {
    try {
      return verifySignature(hash, signedBytes, c.publicKey, sd.signer.signature);
    } catch {
      return false;
    }
  });
  if (!signer) return fail('signature');
  if (!chainsTo(signer, certificates, params.rootCa, params.nowMs)) return fail('chain');

  try {
    return { ok: true, payload: readPayload(sd.content) };
  } catch {
    return fail('payload');
  }
}

/** SPKI DER of the attested key in field 3, which Apple encodes as the credential certificate. */
function attestedKeySpki(field: Buffer): Buffer | null {
  try {
    return Buffer.from(new X509Certificate(field).publicKey.export({ type: 'spki', format: 'der' }));
  } catch {
    // not a certificate
  }
  try {
    return Buffer.from(createPublicKey({ key: field, format: 'der', type: 'spki' }).export({ type: 'spki', format: 'der' }));
  } catch {
    return null;
  }
}

/**
 * Apple's checks on a refreshed receipt: right app, right key, created within five minutes of now.
 * Returns null when it passes, else an error code.
 */
export function checkReceiptPayload(
  payload: ReceiptPayload,
  expect: { appId: string; publicKeySpkiDer: Buffer; type: 'ATTEST' | 'RECEIPT'; nowMs: number },
): string | null {
  if (payload.type !== expect.type) return 'type';
  if (payload.appId !== expect.appId) return 'app_id';
  const field = payload.attestedPublicKey;
  if (!field) return 'public_key';
  const spki = attestedKeySpki(field);
  const point = expect.publicKeySpkiDer.subarray(Math.max(0, expect.publicKeySpkiDer.length - 65));
  if (!(spki ? equal(spki, expect.publicKeySpkiDer) : equal(field, point))) return 'public_key';
  if (payload.creationTimeMs === null || Math.abs(expect.nowMs - payload.creationTimeMs) > 5 * 60_000) return 'creation_time';
  return null;
}
