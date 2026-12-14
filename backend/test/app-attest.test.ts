import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import { verifyAssertion, verifyAttestation, type AppAttestApp } from '../src/attestation/apple/app-attest.ts';
import type { AppAttestKey } from '../src/attestation/apple/key-store.ts';
import { appAttestFixture } from './helpers/app-attest.ts';

const app: AppAttestApp = { teamId: 'ABCDE12345', bundleId: 'com.example.geoapp', environment: 'development' };
const now = new Date('2026-11-26T10:00:00Z');
const fx = appAttestFixture({ ...app, now });
const clientDataHash = createHash('sha256').update('registration').digest();
const check = (attestationObject: Buffer, overrides: Partial<Parameters<typeof verifyAttestation>[0]> = {}) =>
  verifyAttestation({ attestationObject, keyId: fx.keyId, clientDataHash, app, rootCa: fx.rootCa, nowMs: now.getTime(), ...overrides });

test('App Attest: a well-formed attestation verifies and yields the credential key', () => {
  const r = check(fx.attest(clientDataHash));
  assert.ok(r.ok, r.ok ? '' : r.error);
  if (r.ok) assert.deepEqual(r.keyIdBytes, fx.keyIdBytes);
});

const attestationFailures: [string, () => ReturnType<typeof check>, string][] = [
  ['nonce bound to another challenge', () => check(fx.attest(createHash('sha256').update('other').digest())), 'nonce'],
  ['forged nonce extension', () => check(fx.attest(clientDataHash, { nonce: Buffer.alloc(32) })), 'nonce'],
  ['chain to a different root', () => check(fx.attest(clientDataHash, { foreignChain: true })), 'chain'],
  ['other app (rpId)', () => check(fx.attest(clientDataHash, { rpId: 'ZZZZZ99999.com.evil.app' })), 'rp_id'],
  ['production key on a development app', () => check(fx.attest(clientDataHash, { environment: 'production' })), 'environment'],
  ['non-zero counter', () => check(fx.attest(clientDataHash, { counter: 1 })), 'counter'],
  ['key id that is not the credential', () => check(fx.attest(clientDataHash), { keyId: Buffer.alloc(32, 7).toString('base64') }), 'key_id'],
  ['expired certificates', () => check(fx.attest(clientDataHash), { nowMs: now.getTime() + 365 * 24 * 3600_000 }), 'certificate_expired'],
  ['garbage bytes', () => check(Buffer.from('not cbor')), 'cbor'],
  ['receipt stripped (would escape the risk metric)', () => check(fx.attest(clientDataHash, { noReceipt: true })), 'receipt_missing'],
];
for (const [name, run, error] of attestationFailures) {
  test(`App Attest attestation rejected: ${name}`, () => {
    const r = run();
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.error, error);
  });
}

test('App Attest assertions: signature, binding, app and counter are all enforced', () => {
  const reg = check(fx.attest(clientDataHash));
  assert.ok(reg.ok);
  if (!reg.ok) return;
  const key: AppAttestKey = { keyId: fx.keyIdBytes.toString('base64url'), tenantId: 't', appId: app.bundleId, installId: 'i', publicKeySpkiDer: reg.publicKeySpkiDer, counter: 0, registeredAtMs: 0 };
  const rh = createHash('sha256').update('request').digest();

  const ok = verifyAssertion({ assertion: fx.assert(rh, 1), clientDataHash: rh, key, app });
  assert.deepEqual(ok, { ok: true, counter: 1 });

  const replayElsewhere = verifyAssertion({ assertion: fx.assert(rh, 2), clientDataHash: createHash('sha256').update('other').digest(), key, app });
  assert.deepEqual(replayElsewhere, { ok: false, error: 'signature' });

  const counterReplay = verifyAssertion({ assertion: fx.assert(rh, 1), clientDataHash: rh, key: { ...key, counter: 1 }, app });
  assert.deepEqual(counterReplay, { ok: false, error: 'counter' });

  const otherKey = verifyAssertion({ assertion: fx.assert(rh, 3, { signWith: fx.otherKey }), clientDataHash: rh, key, app });
  assert.deepEqual(otherKey, { ok: false, error: 'signature' });

  const otherApp = verifyAssertion({ assertion: fx.assert(rh, 3, { rpId: 'ABCDE12345.com.other' }), clientDataHash: rh, key, app });
  assert.deepEqual(otherApp, { ok: false, error: 'rp_id' });
});
