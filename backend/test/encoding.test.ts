import assert from 'node:assert/strict';
import { test } from 'node:test';
import { cborMapGet, decodeCbor } from '../src/attestation/cbor.ts';
import { decodeOid } from '../src/attestation/der.ts';
import { fromB64Any, fromB64url } from '../src/util/base64url.ts';
import { cbor, oid } from './helpers/der-cbor.ts';

test('base64url decoding is strict', () => {
  assert.deepEqual(fromB64url('eyJhIjoxfQ'), Buffer.from('{"a":1}'));
  assert.deepEqual(fromB64url('eyJhIjoxfQ=='), Buffer.from('{"a":1}'));
  assert.equal(fromB64url('eyJh*IjoxfQ'), null, 'invalid characters are not skipped');
  assert.equal(fromB64url('eyJh+joxfQ'), null, 'standard alphabet is not base64url');
  assert.equal(fromB64url('a'), null);
  assert.deepEqual(fromB64Any('pV1+8vI0'), fromB64url('pV1-8vI0'));
});

test('CBOR round-trips the shapes App Attest uses', () => {
  const value = decodeCbor(cbor({ fmt: 'apple-appattest', n: -7, big: 70000, list: [Buffer.from([1, 2]), true, null] }));
  assert.equal(cborMapGet(value, 'fmt'), 'apple-appattest');
  assert.equal(cborMapGet(value, 'n'), -7);
  assert.equal(cborMapGet(value, 'big'), 70000);
  const list = cborMapGet(value, 'list') as unknown[];
  assert.deepEqual(Buffer.from(list[0] as Uint8Array), Buffer.from([1, 2]));
  assert.deepEqual(list.slice(1), [true, null]);
});

test('CBOR rejects truncated, trailing, indefinite and deeply nested input', () => {
  assert.throws(() => decodeCbor(Buffer.from([0x5a, 0xff, 0xff, 0xff, 0xff, 0x00])), /length|truncated/);
  assert.throws(() => decodeCbor(Buffer.from([0x01, 0x02])), /trailing/);
  assert.throws(() => decodeCbor(Buffer.from([0x5f])), /indefinite/);
  assert.throws(() => decodeCbor(Buffer.alloc(40, 0x81)), /deep/);
});

test('DER OID encode/decode agree', () => {
  for (const id of ['1.2.840.113635.100.8.2', '2.5.29.19', '1.2.840.10045.4.3.2']) {
    assert.equal(decodeOid(oid(id).subarray(2)), id);
  }
});
