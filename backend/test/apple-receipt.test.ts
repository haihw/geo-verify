import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkReceiptPayload, readReceiptPayloadUnverified, verifyReceipt } from '../src/attestation/apple/receipt.ts';
import { p256 } from './helpers/app-attest.ts';
import { receiptFixture, type ReceiptFields } from './helpers/receipt.ts';

const NOW = new Date(1_795_700_000_000);
const APP = 'ABCDE12345.com.example.geoapp';
const rx = receiptFixture({ now: NOW });
const device = p256();
const spki = Buffer.from(device.publicKey.export({ type: 'spki', format: 'der' }));
const fields = (patch: Partial<ReceiptFields> = {}): ReceiptFields => ({
  appId: APP, attestedKey: device.publicKey, type: 'RECEIPT', creationTime: new Date(NOW.getTime() - 1000),
  riskMetric: 3, notBefore: new Date(NOW.getTime() + 86_400_000), expiration: new Date(NOW.getTime() + 90 * 86_400_000), ...patch,
});
const verify = (receipt: Buffer, rootCa = rx.rootCa) => verifyReceipt({ receipt, rootCa, nowMs: NOW.getTime() });
const expect = { appId: APP, publicKeySpkiDer: spki, type: 'RECEIPT' as const, nowMs: NOW.getTime() };

test('receipt: a signed RECEIPT verifies and yields the risk metric and refresh window', () => {
  const r = verify(rx.build(fields()));
  assert.ok(r.ok, JSON.stringify(r));
  assert.equal(r.payload.appId, APP);
  assert.equal(r.payload.type, 'RECEIPT');
  assert.equal(r.payload.riskMetric, 3);
  assert.equal(r.payload.notBeforeMs, NOW.getTime() + 86_400_000);
  assert.equal(r.payload.expirationTimeMs, NOW.getTime() + 90 * 86_400_000);
  assert.equal(checkReceiptPayload(r.payload, expect), null);
});

test('receipt: BER containers, DER-wrapped values and unsigned-attribute signatures are accepted', () => {
  for (const options of [{ ber: true }, { wrapValues: true }, { noSignedAttributes: true }]) {
    const r = verify(rx.build(fields({ riskMetric: 12 }), options));
    assert.ok(r.ok, `${JSON.stringify(options)}: ${JSON.stringify(r)}`);
    assert.equal(r.payload.riskMetric, 12);
    assert.equal(checkReceiptPayload(r.payload, expect), null);
  }
});

test('receipt: tampering, foreign signers and other roots are rejected', () => {
  assert.deepEqual(verify(rx.build(fields(), { tamperContent: true })), { ok: false, error: 'message_digest' });
  assert.deepEqual(verify(rx.build(fields(), { signWith: p256().privateKey })), { ok: false, error: 'signature' });
  assert.deepEqual(verify(rx.build(fields()), rx.otherRootCa), { ok: false, error: 'chain' });
  assert.deepEqual(verify(rx.build(fields(), { omitIntermediate: true })), { ok: false, error: 'chain' });
  assert.deepEqual(verify(rx.build(fields(), { viaEndEntity: true })), { ok: false, error: 'chain' }, 'an end-entity certificate cannot issue the signer');
  assert.deepEqual(verify(Buffer.from('test-receipt')), { ok: false, error: 'format' });
  assert.deepEqual(verifyReceipt({ receipt: rx.build(fields()), rootCa: rx.rootCa, nowMs: NOW.getTime() + 400 * 86_400_000 }), { ok: false, error: 'chain' }, 'expired certificates');
});

test('receipt payload checks: type, app, key and a creation time within five minutes', () => {
  const payloadOf = (patch: Partial<ReceiptFields>) => {
    const r = verify(rx.build(fields(patch)));
    assert.ok(r.ok);
    return r.payload;
  };
  assert.equal(checkReceiptPayload(payloadOf({ type: 'ATTEST' }), expect), 'type');
  assert.equal(checkReceiptPayload(payloadOf({ appId: 'ZZZZZ99999.com.example.geoapp' }), expect), 'app_id');
  assert.equal(checkReceiptPayload(payloadOf({ attestedKey: p256().publicKey }), expect), 'public_key', "another key's receipt");
  assert.equal(checkReceiptPayload(payloadOf({ creationTime: new Date(NOW.getTime() - 6 * 60_000) }), expect), 'creation_time');
  assert.equal(checkReceiptPayload(payloadOf({ attestedKey: spki.subarray(spki.length - 65) }), expect), null, 'a raw EC point is accepted too');
});

test('receipt: the unverified reader only serves scheduling and tolerates junk', () => {
  assert.equal(readReceiptPayloadUnverified(rx.build(fields({ type: 'ATTEST', riskMetric: undefined })))?.notBeforeMs, NOW.getTime() + 86_400_000);
  assert.equal(readReceiptPayloadUnverified(Buffer.from('test-receipt')), null);
  assert.equal(readReceiptPayloadUnverified(Buffer.alloc(0)), null);
});
