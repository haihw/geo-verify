import { createHash, sign, X509Certificate, type KeyObject } from 'node:crypto';
import { certificate, p256 } from './app-attest.ts';
import { explicit, int, octets, oid, seq, set, tlv, utf8 } from './der-cbor.ts';

/**
 * Builds App Attest receipts the way Apple does (CMS SignedData with signed attributes, an
 * ASN.1 SET of { type, version, value } fields) under a throwaway "Apple Root CA - G3", so the
 * receipt verification path runs in tests.
 */
export interface ReceiptFields {
  appId: string;
  /** The attested public key (encoded as a certificate, like Apple) or raw field bytes. */
  attestedKey: KeyObject | Buffer;
  type: 'ATTEST' | 'RECEIPT' | string;
  creationTime: Date;
  riskMetric?: number;
  notBefore?: Date;
  expiration?: Date;
}

export interface BuildOptions {
  /** Field values as DER UTF8String instead of raw bytes. */
  wrapValues?: boolean;
  /** Indefinite lengths on the outer containers and a constructed OCTET STRING for the content. */
  ber?: boolean;
  /** Sign the content directly, without signed attributes. */
  noSignedAttributes?: boolean;
  /** Change one content byte after signing. */
  tamperContent?: boolean;
  /** Leave the intermediate CA out of the embedded certificates. */
  omitIntermediate?: boolean;
  /** Sign with a key that has no certificate in the receipt. */
  signWith?: KeyObject;
  /**
   * Sign with a certificate issued by an end-entity (CA:FALSE) certificate under the root, as
   * someone holding any ordinary certificate under Apple Root CA - G3 could.
   */
  viaEndEntity?: boolean;
}

const SHA256 = seq(oid('2.16.840.1.101.3.4.2.1'));
const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));
const DATA = '1.2.840.113549.1.7.1';
const name = (cn: string) => seq(set(seq(oid('2.5.4.3'), utf8(cn))));

export function receiptFixture(opts: { now: Date }) {
  const day = 24 * 3600_000;
  const notBefore = new Date(opts.now.getTime() - day);
  const notAfter = new Date(opts.now.getTime() + 365 * day);
  const root = p256();
  const intermediate = p256();
  const leaf = p256();
  const other = p256();
  const rootDer = certificate({ subject: 'Test Apple Root CA - G3', issuer: 'Test Apple Root CA - G3', publicKey: root.publicKey, signer: root.privateKey, ca: true, notBefore, notAfter });
  const otherRootDer = certificate({ subject: 'Unrelated Root', issuer: 'Unrelated Root', publicKey: other.publicKey, signer: other.privateKey, ca: true, notBefore, notAfter });
  const intermediateDer = certificate({ subject: 'Test Application Integration CA', issuer: 'Test Apple Root CA - G3', publicKey: intermediate.publicKey, signer: root.privateKey, ca: true, notBefore, notAfter });
  const leafDer = certificate({ subject: 'Test Receipt Signing', issuer: 'Test Application Integration CA', publicKey: leaf.publicKey, signer: intermediate.privateKey, ca: false, notBefore, notAfter });
  const endEntity = p256();
  const forger = p256();
  const endEntityDer = certificate({ subject: 'Some Merchant Identity', issuer: 'Test Application Integration CA', publicKey: endEntity.publicKey, signer: intermediate.privateKey, ca: false, notBefore, notAfter });
  const forgedLeafDer = certificate({ subject: 'Test Receipt Signing', issuer: 'Some Merchant Identity', publicKey: forger.publicKey, signer: endEntity.privateKey, ca: false, notBefore, notAfter });

  function value(text: string, wrap: boolean): Buffer {
    return wrap ? utf8(text) : Buffer.from(text, 'utf8');
  }

  function payload(f: ReceiptFields, wrap: boolean): Buffer {
    const key = Buffer.isBuffer(f.attestedKey)
      ? f.attestedKey
      : certificate({ subject: 'attested key', issuer: 'Test App Attestation CA 1', publicKey: f.attestedKey, signer: other.privateKey, ca: false, notBefore, notAfter });
    const fields: [number, Buffer][] = [
      [2, value(f.appId, wrap)],
      [3, key],
      [6, value(f.type, wrap)],
      [12, value(f.creationTime.toISOString(), wrap)],
    ];
    if (f.riskMetric !== undefined) fields.push([17, value(String(f.riskMetric), wrap)]);
    if (f.notBefore) fields.push([19, value(f.notBefore.toISOString(), wrap)]);
    if (f.expiration) fields.push([21, value(f.expiration.toISOString(), wrap)]);
    return set(...fields.map(([type, v]) => seq(int(type), int(1), octets(v))));
  }

  return {
    rootCa: new X509Certificate(rootDer),
    otherRootCa: new X509Certificate(otherRootDer),

    build(f: ReceiptFields, o: BuildOptions = {}): Buffer {
      const content = payload(f, o.wrapValues ?? false);
      const digest = createHash('sha256').update(content).digest();
      const attrs = [seq(oid('1.2.840.113549.1.9.3'), set(oid(DATA))), seq(oid('1.2.840.113549.1.9.4'), set(octets(digest)))];
      const signedAttrsSet = set(...attrs);
      const signer = o.signWith ?? (o.viaEndEntity ? forger.privateKey : leaf.privateKey);
      const signature = sign('sha256', o.noSignedAttributes ? content : signedAttrsSet, signer);
      const signedContent = o.tamperContent ? Buffer.from(content) : content;
      if (o.tamperContent) signedContent[signedContent.length - 1]! ^= 0x01;

      const signerInfo = seq(
        int(1),
        seq(name('Test Application Integration CA'), int(1)),
        SHA256,
        ...(o.noSignedAttributes ? [] : [tlv(0xa0, Buffer.concat(attrs))]),
        ECDSA_SHA256,
        octets(signature),
      );
      const certs = o.viaEndEntity ? [forgedLeafDer, endEntityDer, intermediateDer] : o.omitIntermediate ? [leafDer] : [leafDer, intermediateDer];
      const eContent = o.ber
        ? tlv(0x24, Buffer.concat([octets(signedContent.subarray(0, 7)), octets(signedContent.subarray(7))]))
        : octets(signedContent);
      const encap = seq(oid(DATA), explicit(0, eContent));
      const signedData = seq(int(1), set(SHA256), encap, tlv(0xa0, Buffer.concat(certs)), set(signerInfo));
      if (!o.ber) return seq(oid('1.2.840.113549.1.7.2'), explicit(0, signedData));
      const eoc = Buffer.from([0, 0]);
      return Buffer.concat([Buffer.from([0x30, 0x80]), oid('1.2.840.113549.1.7.2'), Buffer.from([0xa0, 0x80]), signedData, eoc, eoc]);
    },
  };
}
