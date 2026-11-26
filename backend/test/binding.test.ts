import assert from 'node:assert/strict';
import { test } from 'node:test';
import { evidenceHash, registrationHash, requestHash } from '../src/protocol/binding.ts';
import { fromB64url } from '../src/util/base64url.ts';
import { readVector } from './helpers/vectors.ts';

const vectors = readVector('binding-v1.json');

for (const v of vectors.request_hash) {
  test(`request_hash vector: ${v.name}`, () => {
    const bytes = fromB64url(v.evidence_b64url)!;
    assert.equal(bytes.toString('utf8'), v.evidence_utf8);
    assert.equal(evidenceHash(bytes).toString('hex'), v.expected.evidence_hash_hex);
    const rh = requestHash(v.challenge_id, fromB64url(v.nonce)!, bytes);
    assert.equal(rh.toString('hex'), v.expected.request_hash_hex);
    assert.equal(rh.toString('base64url'), v.expected.request_hash_b64url);
  });
}

for (const v of vectors.registration_hash) {
  test(`registration_hash vector: ${v.name}`, () => {
    assert.equal(registrationHash(v.challenge_id, fromB64url(v.nonce)!, v.key_id).toString('hex'), v.expected.registration_hash_hex);
  });
}
