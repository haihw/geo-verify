import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import type { AppleServerApi, AppleServerCredential, TwoBitsQuery } from '../src/attestation/apple/server-api.ts';
import { parseEvidence } from '../src/evidence/validate.ts';
import { registrationHash, requestHash } from '../src/protocol/binding.ts';
import { resolvePolicy } from '../src/risk/policy.ts';
import { attestationRiskMetric } from '../src/risk/rules/attestation.ts';
import { deviceFlagged } from '../src/risk/rules/history.ts';
import type { RiskContext } from '../src/risk/context.ts';
import { fromB64url } from '../src/util/base64url.ts';
import { appAttestFixture, p256 } from './helpers/app-attest.ts';
import { receiptFixture } from './helpers/receipt.ts';
import { APP_ID, startTestServer, T0, TEAM_ID, testTenants } from './helpers/server.ts';
import { boundSample, readVector } from './helpers/vectors.ts';

const TOKEN = Buffer.from('opaque-devicecheck-token').toString('base64');
const credential: AppleServerCredential = { teamId: TEAM_ID, keyId: 'KEY1234567', privateKey: p256().privateKey };

/** A backend whose iOS app has a DeviceCheck key and flag, talking to a scripted Apple. */
async function setup(opts: { riskMetric?: number; bits?: () => TwoBitsQuery; rejectReceipts?: boolean } = {}) {
  const fx = appAttestFixture({ teamId: TEAM_ID, bundleId: APP_ID, environment: 'development', now: new Date(T0) });
  const rx = receiptFixture({ now: new Date(T0) });
  const tenants = testTenants();
  const ios = tenants[0]!.apps.find((a) => a.platform === 'ios')!;
  ios.apple = { ...ios.apple!, deviceCheckKey: { keyId: 'KEY1234567', privateKeyPath: 'unused.p8' }, deviceCheckFlag: { bit: 0 } };
  const apple = { refreshes: 0, queries: [] as string[], updates: [] as { token: string; bits: object }[] };
  let s: Awaited<ReturnType<typeof startTestServer>>;
  const api: AppleServerApi = {
    async refreshReceipt() {
      apple.refreshes += 1;
      if (opts.rejectReceipts) return { kind: 'receipt', receipt: Buffer.from('not a receipt Apple signed') };
      if (opts.riskMetric === undefined) return { kind: 'not_modified' };
      const receipt = rx.build({ appId: `${TEAM_ID}.${APP_ID}`, attestedKey: fx.devicePublicKey, type: 'RECEIPT', creationTime: new Date(s.clock.nowMs()), riskMetric: opts.riskMetric });
      return { kind: 'receipt', receipt };
    },
    async queryTwoBits(_c, _e, token) {
      apple.queries.push(token);
      return opts.bits?.() ?? { kind: 'not_set' };
    },
    async updateTwoBits(_c, _e, token, bits) {
      apple.updates.push({ token, bits });
      return true;
    },
  };
  s = await startTestServer({
    config: { tenants },
    overrides: { appleRootCa: fx.rootCa, appleRootCaG3: rx.rootCa, appleServerApi: api, appleCredentials: (app) => (app.platform === 'ios' ? credential : null) },
  });

  const reg = await s.challenge({ purpose: 'app_attest_registration' });
  assert.equal(reg.body.policy.device_check.enabled, false, 'registration collects no evidence');
  const attestation = fx.attest(registrationHash(reg.body.challenge_id, fromB64url(reg.body.nonce)!, fx.keyId));
  const registered = await s.post('/v1/attestations/apple', { challenge_id: reg.body.challenge_id, key_id: fx.keyId, attestation_object: attestation.toString('base64url') });
  assert.equal(registered.status, 201, JSON.stringify(registered.body));

  let counter = 0;
  /** One verification of ios-valid.json; `attested: false` sends no attestation. */
  const verify = async (o: { attested?: boolean; deviceCheck?: unknown; mutate?: (e: any) => void } = {}) => {
    const ch = await s.challenge();
    assert.equal(ch.body.policy.device_check.enabled, true);
    const { bytes, b64 } = boundSample('ios-valid.json', ch.body.challenge_id, s.clock.nowMs(), (e) => {
      e.schema_version = '1.1';
      if (o.deviceCheck !== null) e.device_check = o.deviceCheck ?? { status: 'collected', token: TOKEN };
      o.mutate?.(e);
    });
    const rh = requestHash(ch.body.challenge_id, fromB64url(ch.body.nonce)!, bytes);
    const envelope = o.attested === false
      ? { provider: 'none', unavailable_reason: 'unsupported' }
      : { provider: 'apple_app_attest', key_id: fx.keyId, assertion: fx.assert(rh, ++counter).toString('base64url') };
    const res = await s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: envelope });
    assert.equal(res.status, 200, JSON.stringify(res.body));
    await s.services.riskMetric?.idle();
    await s.services.deviceCheck?.idle();
    const record = await s.services.verificationStore.get(res.body.verification_id);
    return { body: res.body, rules: record?.signals.map((sig) => sig.rule) ?? [] };
  };
  return { s, fx, apple, verify };
}

describe('device reputation end to end', () => {
  test('challenge policy asks only iOS apps with a DeviceCheck flag for a token', async () => {
    const { s } = await setup();
    try {
      assert.equal((await s.challenge({ platform: 'android', install_id: '0b6f3d0e-8c47-4a8f-b1a4-6f2a9c1e7d33' })).body.policy.device_check.enabled, false);
    } finally { await s.close(); }
    const plain = await startTestServer();
    try {
      assert.deepEqual((await plain.challenge()).body.policy.device_check, { enabled: false }, 'not configured: disabled');
    } finally { await plain.close(); }
  });

  test('risk metric: the first verification refreshes the receipt, the next one is scored', async () => {
    const { s, apple, verify } = await setup({ riskMetric: 40 });
    try {
      const first = await verify();
      assert.equal(first.body.decision, 'VERIFIED', 'no metric yet');
      assert.equal(apple.refreshes, 1);
      const second = await verify();
      assert.equal(second.body.decision, 'SUSPICIOUS');
      assert.deepEqual(second.body.reasons, ['DEVICE_REPUTATION_RISK']);
      assert.ok(second.rules.includes('attestation.risk_metric'));
      assert.equal(apple.refreshes, 1, 'refreshed at most daily');
    } finally { await s.close(); }
  });

  test('risk metric: a key Apple never accepts a receipt for is scored after the grace period', async () => {
    const { s, verify } = await setup({ rejectReceipts: true });
    try {
      assert.equal((await verify()).body.decision, 'VERIFIED', 'within the grace period');
      s.clock.advance(73 * 3600_000);
      const later = await verify();
      assert.equal(later.body.decision, 'SUSPICIOUS');
      assert.deepEqual(later.body.reasons, ['DEVICE_REPUTATION_RISK']);
      assert.ok(later.rules.includes('attestation.risk_metric_unavailable'));
    } finally { await s.close(); }
  });

  test('risk metric: a normal device (one key) is not penalised', async () => {
    const { s, verify } = await setup({ riskMetric: 1 });
    try {
      await verify();
      assert.equal((await verify()).body.decision, 'VERIFIED');
    } finally { await s.close(); }
  });

  test('DeviceCheck: a flagged device is SUSPICIOUS; outages and missing tokens change nothing', async () => {
    let bits: TwoBitsQuery = { kind: 'bits', bit0: true, bit1: false, lastUpdateTime: '2026-10' };
    const { s, apple, verify } = await setup({ bits: () => bits });
    try {
      const flagged = await verify();
      assert.equal(flagged.body.decision, 'SUSPICIOUS');
      assert.deepEqual(flagged.body.reasons, ['DEVICE_REPUTATION_RISK']);
      assert.ok(flagged.rules.includes('history.device_flagged'));
      assert.deepEqual(apple.queries, [TOKEN]);

      bits = { kind: 'failed', status: 503 };
      assert.equal((await verify()).body.decision, 'VERIFIED', 'Apple down: missing evidence, not fraud');
      assert.equal(s.services.metrics.counter('geoverify_dependency_failures_total', { dependency: 'device_check' }), 1);

      assert.equal((await verify({ deviceCheck: { status: 'unavailable', reason: 'timeout' } })).body.decision, 'VERIFIED');
      assert.equal((await verify({ deviceCheck: null })).body.decision, 'VERIFIED', 'schema 1.0 evidence without the section');
      assert.equal(apple.queries.length, 2, 'no token, no lookup');
    } finally { await s.close(); }
  });

  test('DeviceCheck: a hard-fraud rejection with valid App Attest sets the flag; without App Attest it does not', async () => {
    const { s, apple, verify } = await setup();
    const simulate = (e: any) => { for (const f of e.location.fixes) f.simulated = true; };
    try {
      const unattested = await verify({ attested: false, mutate: simulate });
      assert.equal(unattested.body.decision, 'REJECTED');
      assert.deepEqual(apple.updates, [], 'no genuine app, no flag (anti-griefing)');

      const attested = await verify({ mutate: simulate });
      assert.equal(attested.body.decision, 'REJECTED');
      assert.ok(attested.body.reasons.includes('LOCATION_SIMULATED'));
      assert.deepEqual(apple.updates, [{ token: TOKEN, bits: { bit0: true } }]);

      const clean = await verify();
      assert.equal(clean.body.decision, 'VERIFIED');
      assert.equal(apple.updates.length, 1, 'only rejections flag');
    } finally { await s.close(); }
  });

  test('a malformed DeviceCheck token is malformed evidence', async () => {
    const { s, verify } = await setup();
    try {
      const bad = await verify({ deviceCheck: { status: 'collected', token: 'not base64!' } });
      assert.deepEqual(bad.body.reasons, ['MALFORMED_EVIDENCE']);
      const missing = await verify({ deviceCheck: { status: 'collected' } });
      assert.deepEqual(missing.body.reasons, ['MALFORMED_EVIDENCE']);
    } finally { await s.close(); }
  });
});

describe('device reputation rules', () => {
  const evidence = (() => {
    const parsed = parseEvidence(Buffer.from(JSON.stringify(readVector('evidence/ios-valid.json'))));
    if (!parsed.ok) throw new Error(parsed.issues.join(';'));
    return parsed.evidence;
  })();
  const ctx = (extra: Partial<RiskContext>, level: 'standard' | 'high' = 'standard'): RiskContext => ({
    evidence, level, policy: resolvePolicy(level), serverNowMs: evidence.collectedAtMs + 500,
    attestation: { status: 'unavailable', provider: 'none', reason: 'unsupported' }, ipIntel: null, history: [], selectedFix: null, ...extra,
  });
  const valid = (riskMetric?: number) => ({ attestation: { status: 'valid' as const, provider: 'apple_app_attest' as const, ...(riskMetric === undefined ? {} : { riskMetric }) } });

  test('risk metric: at or under the policy maximum is fine; above adds 30, far above 45', () => {
    assert.equal(attestationRiskMetric.evaluate(ctx(valid())), null);
    assert.equal(attestationRiskMetric.evaluate(ctx(valid(10))), null);
    assert.equal(attestationRiskMetric.evaluate(ctx(valid(11)))?.weight, 30);
    assert.equal(attestationRiskMetric.evaluate(ctx(valid(31)))?.weight, 45);
    assert.equal(attestationRiskMetric.evaluate(ctx(valid(6), 'high'))?.weight, 30, 'high level is stricter');
    assert.equal(attestationRiskMetric.evaluate(ctx(valid(11)))?.reason, 'DEVICE_REPUTATION_RISK');
  });

  test('device flag: only a current flag counts', () => {
    assert.equal(deviceFlagged.evaluate(ctx({})), null);
    assert.equal(deviceFlagged.evaluate(ctx({ deviceCheck: { status: 'clear' } })), null);
    assert.equal(deviceFlagged.evaluate(ctx({ deviceCheck: { status: 'unavailable', reason: 'apple_unavailable' } })), null);
    const s = deviceFlagged.evaluate(ctx({ deviceCheck: { status: 'flagged', lastUpdate: '2026-10' } }));
    assert.equal(s?.weight, 30);
    assert.deepEqual(s?.detail, { since: '2026-10' });
  });
});
