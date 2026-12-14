import { createHash, generateKeyPairSync, sign, X509Certificate, type KeyObject } from 'node:crypto';
import { bitString, bool, cbor, explicit, int, octets, oid, seq, set, utcTime, utf8 } from './der-cbor.ts';

/**
 * Builds App Attest objects the way Apple does, but under a throwaway test root CA, so the full
 * server-side verification path runs in tests. Real devices chain to Apple's root instead.
 */
const sha256 = (...parts: Uint8Array[]) => { const h = createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };
const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));
const name = (cn: string) => seq(set(seq(oid('2.5.4.3'), utf8(cn))));
let serial = 1000;

export function certificate(opts: { subject: string; issuer: string; publicKey: KeyObject; signer: KeyObject; ca: boolean; notBefore: Date; notAfter: Date; extensions?: Buffer[] }): Buffer {
  const basicConstraints = seq(oid('2.5.29.19'), bool(true), octets(opts.ca ? seq(bool(true)) : seq()));
  const tbs = seq(
    explicit(0, int(2)), int(serial++), ECDSA_SHA256, name(opts.issuer),
    seq(utcTime(opts.notBefore), utcTime(opts.notAfter)), name(opts.subject),
    opts.publicKey.export({ type: 'spki', format: 'der' }),
    explicit(3, seq(basicConstraints, ...(opts.extensions ?? []))),
  );
  return seq(tbs, ECDSA_SHA256, bitString(sign('sha256', tbs, opts.signer)));
}

export const p256 = () => generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

function point(publicKey: KeyObject): Buffer {
  const jwk = publicKey.export({ format: 'jwk' });
  return Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, 'base64url'), Buffer.from(jwk.y!, 'base64url')]);
}

export interface AttestOverrides {
  rpId?: string;
  environment?: 'development' | 'production';
  nonce?: Buffer;
  counter?: number;
  /** Sign the leaf with a CA that does not chain to the test root. */
  foreignChain?: boolean;
  /** Leave the receipt out of the attestation statement. */
  noReceipt?: boolean;
}

export function appAttestFixture(opts: { teamId: string; bundleId: string; environment: 'development' | 'production'; now: Date }) {
  const day = 24 * 3600_000;
  const notBefore = new Date(opts.now.getTime() - day);
  const notAfter = new Date(opts.now.getTime() + 30 * day);
  const root = p256();
  const intermediate = p256();
  const rogue = p256();
  const device = p256();
  const rootDer = certificate({ subject: 'Test App Attestation Root CA', issuer: 'Test App Attestation Root CA', publicKey: root.publicKey, signer: root.privateKey, ca: true, notBefore, notAfter });
  const intermediateDer = certificate({ subject: 'Test App Attestation CA 1', issuer: 'Test App Attestation Root CA', publicKey: intermediate.publicKey, signer: root.privateKey, ca: true, notBefore, notAfter });
  const rogueIntermediateDer = certificate({ subject: 'Test App Attestation CA 1', issuer: 'Test App Attestation Root CA', publicKey: rogue.publicKey, signer: rogue.privateKey, ca: true, notBefore, notAfter });
  const keyIdBytes = sha256(point(device.publicKey));
  const keyId = keyIdBytes.toString('base64'); // Apple hands out standard base64
  const rpIdHash = (rpId?: string) => sha256(Buffer.from(rpId ?? `${opts.teamId}.${opts.bundleId}`));

  return {
    rootCa: new X509Certificate(rootDer),
    keyId,
    keyIdBytes,
    /** The attested (Secure Enclave) key's public half, as an App Attest receipt names it. */
    devicePublicKey: device.publicKey,

    attest(clientDataHash: Buffer, o: AttestOverrides = {}): Buffer {
      const env = o.environment ?? opts.environment;
      const aaguid = env === 'production' ? Buffer.concat([Buffer.from('appattest'), Buffer.alloc(7)]) : Buffer.from('appattestdevelop');
      const counter = Buffer.alloc(4);
      counter.writeUInt32BE(o.counter ?? 0);
      const credLen = Buffer.alloc(2);
      credLen.writeUInt16BE(keyIdBytes.length);
      const jwk = device.publicKey.export({ format: 'jwk' });
      const coseKey = cbor(new Map<any, any>([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x!, 'base64url')], [-3, Buffer.from(jwk.y!, 'base64url')]]));
      const authData = Buffer.concat([rpIdHash(o.rpId), Buffer.from([0x40]), counter, aaguid, credLen, keyIdBytes, coseKey]);
      const nonce = o.nonce ?? sha256(authData, clientDataHash);
      const nonceExtension = seq(oid('1.2.840.113635.100.8.2'), octets(seq(explicit(1, octets(nonce)))));
      const issuerKey = o.foreignChain ? rogue.privateKey : intermediate.privateKey;
      const leafDer = certificate({ subject: keyIdBytes.toString('hex'), issuer: 'Test App Attestation CA 1', publicKey: device.publicKey, signer: issuerKey, ca: false, notBefore, notAfter, extensions: [nonceExtension] });
      return cbor({ fmt: 'apple-appattest', attStmt: { x5c: [leafDer, o.foreignChain ? rogueIntermediateDer : intermediateDer], ...(o.noReceipt ? {} : { receipt: Buffer.from('test-receipt') }) }, authData });
    },

    assert(clientDataHash: Buffer, counter: number, o: { rpId?: string; signWith?: KeyObject } = {}): Buffer {
      const c = Buffer.alloc(4);
      c.writeUInt32BE(counter);
      const authenticatorData = Buffer.concat([rpIdHash(o.rpId), Buffer.from([0x00]), c]);
      const nonce = sha256(authenticatorData, clientDataHash);
      const signature = sign('sha256', nonce, o.signWith ?? device.privateKey);
      return cbor({ signature, authenticatorData });
    },

    otherKey: p256().privateKey,
  };
}
