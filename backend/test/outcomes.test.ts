import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { buildDataset } from '../src/events/dataset.ts';
import type { VerificationEvent } from '../src/events/model.ts';
import { InMemoryEventStore, noEventStore, type EventStore } from '../src/events/store.ts';
import type { LinearModelSpec } from '../src/risk/shadow.ts';
import { BETA_SECRET_KEY, CLIENT_KEY, OTHER_CLIENT_KEY, SECRET_KEY, startTestServer } from './helpers/server.ts';
import { boundSample } from './helpers/vectors.ts';

type Server = Awaited<ReturnType<typeof startTestServer>>;
const NONE = { provider: 'none', unavailable_reason: 'unsupported' };
const auth = (key = SECRET_KEY) => ({ authorization: `Bearer ${key}` });
const CANDIDATE: LinearModelSpec = {
  id: 'strict', kind: 'linear', link: 'identity', intercept: 35, weights: {}, thresholds: { suspicious: 30, reject: 80 },
};

async function verify(s: Server, sample = 'ios-valid.json', clientKey = CLIENT_KEY) {
  const headers = { 'x-geoverify-client-key': clientKey };
  const ch = await s.challenge({}, headers);
  assert.equal(ch.status, 201, JSON.stringify(ch.body));
  const { b64 } = boundSample(sample, ch.body.challenge_id, s.clock.nowMs());
  const res = await s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: NONE }, headers);
  assert.equal(res.status, 200);
  return res.body as { verification_id: string; decision: string };
}

const memory = (s: Server) => s.services.events as InMemoryEventStore;
const eventOf = (s: Server, id: string) => memory(s).all().find((e): e is VerificationEvent => e.type === 'verification' && e.id === id);

describe('verification events', () => {
  let s: Server;
  before(async () => { s = await startTestServer({ config: { shadowModels: [CANDIDATE] } }); });
  after(() => s.close());

  test('every decision is recorded with features, pseudonymous keys and shadow results', async () => {
    const { verification_id: id, decision } = await verify(s);
    const e = eventOf(s, id)!;
    assert.ok(e, 'recorded');
    assert.equal(e.tenant, 'alpha');
    assert.equal(e.decision, decision);
    assert.equal(e.features['loc_accuracy_m'], 8);
    assert.match(e.keys.install!, /^ps_/);
    assert.match(e.keys.network!, /^ps_/);
    assert.equal(e.keys.cell, '21.0,105.9');
    assert.deepEqual(e.shadow, [{ model: 'strict', score: 35, decision: 'SUSPICIOUS' }]);
    assert.match(s.services.metrics.render(), /geoverify_shadow_decisions_total\{agrees="false",model="strict"\} 1|geoverify_shadow_decisions_total\{model="strict",agrees="false"\} 1/);
    const text = JSON.stringify(e);
    for (const secret of ['21.028472', '105.854121', '4f9c2b8e-3a51-4d0e-9a57-2f1b0c7d5e61', '127.0.0.1', 'eyJ']) {
      assert.equal(text.includes(secret), false, `${secret} is not in the event`);
    }
  });

  test('unknown challenges and replays are answered but leave no record and no event (T17)', async () => {
    const res = await s.post('/v1/verifications', { challenge_id: 'chl_unknownunknownunknown', evidence: 'e30', attestation: NONE });
    assert.equal(res.body.decision, 'REJECTED');
    assert.deepEqual(res.body.reasons, ['CHALLENGE_INVALID']);
    assert.ok(res.body.decision_token, 'still a signed rejection');
    assert.equal(eventOf(s, res.body.verification_id), undefined);
    assert.equal((await s.get(`/v1/verifications/${res.body.verification_id}`, { authorization: `Bearer ${SECRET_KEY}` })).status, 404);
  });

  test('a challenge used once and then resubmitted with other evidence is not stored again', async () => {
    const ch = await s.challenge({ install_id: 'e5e5e5e5-0000-4000-8000-000000000001' });
    const sample = (lat: number) => boundSample('ios-valid.json', ch.body.challenge_id, s.clock.nowMs(), (e) => {
      e.device.install_id = 'e5e5e5e5-0000-4000-8000-000000000001';
      for (const f of e.location.fixes) f.latitude = lat;
    }).b64;
    const first = await s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: sample(21.0285), attestation: NONE });
    assert.ok(eventOf(s, first.body.verification_id), 'the first use is recorded');
    const replay = await s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: sample(21.5), attestation: NONE });
    assert.deepEqual(replay.body.reasons, ['REPLAY_DETECTED']);
    assert.equal(eventOf(s, replay.body.verification_id), undefined);
  });

  test('a broken event store never fails a verification', async () => {
    const broken: EventStore = {
      ...noEventStore, enabled: true,
      recordVerification: () => { throw new Error('disk full'); },
    };
    const b = await startTestServer({ overrides: { events: broken } });
    try {
      const r = await verify(b);
      assert.equal(r.decision, 'VERIFIED');
      assert.match(b.services.metrics.render(), /geoverify_event_write_failures_total\{type="verification"\} 1/);
    } finally {
      await b.close();
    }
  });
});

describe('POST /v1/outcomes', () => {
  let s: Server;
  before(async () => { s = await startTestServer(); });
  after(() => s.close());

  test('needs the secret key, not the client key', async () => {
    const body = { outcomes: [{ verification_id: 'ver_aaaaaaaaaaaaaaaaaaaaaa', label: 'fraud' }] };
    assert.equal((await s.post('/v1/outcomes', body)).status, 401);
    assert.equal((await s.post('/v1/outcomes', body, { authorization: 'Bearer sk_test_unknown_key' })).status, 401);
  });

  test('labels a verification; a later label replaces it', async () => {
    const { verification_id: id } = await verify(s);
    s.clock.advance(60_000);
    const first = await s.post('/v1/outcomes', { outcomes: [{ verification_id: id, label: 'fraud', category: 'location_spoofing', source: 'chargeback' }] }, auth());
    assert.equal(first.status, 200);
    assert.deepEqual(first.body, { accepted: 1, rejected: 0, results: [{ index: 0, verification_id: id, status: 'accepted' }] });
    s.clock.advance(60_000);
    assert.equal((await s.post('/v1/outcomes', { outcomes: [{ verification_id: id, label: 'legitimate', source: 'manual_review' }] }, auth())).body.accepted, 1);

    const row = buildDataset(memory(s).all()).find((r) => r.event.id === id)!;
    assert.equal(row.outcome?.label, 'legitimate');
    assert.equal(row.outcome?.source, 'manual_review');
    assert.equal(row.outcome?.receivedAt, s.clock.nowMs());
    assert.equal(row.outcome?.observedAt, s.clock.nowMs(), 'observed_at_ms defaults to now');
  });

  test("another tenant's verification looks like an unknown one", async () => {
    const theirs = await verify(s, 'ios-valid.json', OTHER_CLIENT_KEY);
    const r = await s.post('/v1/outcomes', { outcomes: [
      { verification_id: theirs.verification_id, label: 'fraud' },
      { verification_id: 'ver_neverexistedneverexist', label: 'fraud' },
    ] }, auth());
    assert.deepEqual(r.body.results.map((x: any) => x.status), ['unknown_verification', 'unknown_verification']);
    const own = await s.post('/v1/outcomes', { outcomes: [{ verification_id: theirs.verification_id, label: 'fraud' }] }, auth(BETA_SECRET_KEY));
    assert.equal(own.body.accepted, 1, 'its own tenant can label it');
  });

  test('validates each item and reports per item', async () => {
    const { verification_id: id } = await verify(s);
    const now = s.clock.nowMs();
    const r = await s.post('/v1/outcomes', { outcomes: [
      'nope',
      { verification_id: 'chl_wrongkindofidxxxxxxx', label: 'fraud' },
      { verification_id: id, label: 'maybe' },
      { verification_id: id, label: 'legitimate', category: 'promo_abuse' },
      { verification_id: id, label: 'fraud', category: 'aliens' },
      { verification_id: id, label: 'fraud', source: 'gut_feeling' },
      { verification_id: id, label: 'fraud', observed_at_ms: now + 3600_000 },
      { verification_id: id, label: 'fraud', observed_at_ms: now - 3600_000 },
      { verification_id: id, label: 'fraud', observed_at_ms: now, note: 'free text is ignored, never stored' },
    ] }, auth());
    assert.equal(r.status, 200);
    assert.deepEqual(r.body.results.map((x: any) => x.status), ['invalid', 'invalid', 'invalid', 'invalid', 'invalid', 'invalid', 'invalid', 'invalid', 'accepted']);
    assert.match(r.body.results[7].error, /before the verification/);
    assert.deepEqual([r.body.accepted, r.body.rejected], [1, 8]);
    assert.equal(JSON.stringify(memory(s).all()).includes('free text'), false);
  });

  test('refuses malformed batches', async () => {
    for (const body of [{}, { outcomes: [] }, { outcomes: 'x' }, { outcomes: Array.from({ length: 101 }, () => ({})) }]) {
      const r = await s.post('/v1/outcomes', body, auth());
      assert.equal(r.status, 400, JSON.stringify(body).slice(0, 40));
      assert.equal(r.body.error.code, 'invalid_request');
    }
  });
});

describe('POST /v1/outcomes: limits and failures', () => {
  test('is off when event collection is off', async () => {
    const s = await startTestServer({ config: { events: { store: 'none' } } });
    try {
      const r = await s.post('/v1/outcomes', { outcomes: [{ verification_id: 'ver_aaaaaaaaaaaaaaaaaaaaaa', label: 'fraud' }] }, auth());
      assert.deepEqual([r.status, r.body.error.code], [404, 'outcomes_disabled']);
    } finally {
      await s.close();
    }
  });

  test('is rate limited per tenant', async () => {
    const s = await startTestServer({ config: { rateLimits: { outcomesPerMinutePerTenant: 2 } } });
    try {
      const body = { outcomes: [{ verification_id: 'ver_aaaaaaaaaaaaaaaaaaaaaa', label: 'fraud' }] };
      const statuses = [];
      for (let i = 0; i < 3; i++) statuses.push((await s.post('/v1/outcomes', body, auth())).status);
      assert.deepEqual(statuses, [200, 200, 429]);
      assert.equal((await s.post('/v1/outcomes', body, auth(BETA_SECRET_KEY))).status, 200, 'other tenants are unaffected');
    } finally {
      await s.close();
    }
  });

  test('a storage failure is a retryable 503', async () => {
    const inner = new InMemoryEventStore({ retentionMs: 86_400_000 });
    const failing: EventStore = {
      enabled: true,
      recordVerification: (e) => inner.recordVerification(e),
      recordOutcome: async () => { throw new Error('disk full'); },
      verificationInfo: (id) => inner.verificationInfo(id),
      flush: async () => {},
      sweep: () => {},
    };
    const s = await startTestServer({ overrides: { events: failing } });
    try {
      const { verification_id: id } = await verify(s);
      const r = await s.post('/v1/outcomes', { outcomes: [{ verification_id: id, label: 'fraud' }] }, auth());
      assert.deepEqual([r.status, r.body.error.code, r.headers.get('retry-after')], [503, 'storage_unavailable', '5']);
    } finally {
      await s.close();
    }
  });
});
