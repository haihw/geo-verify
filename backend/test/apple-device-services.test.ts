import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import { describe, test } from 'node:test';
import { DeviceCheckFlags, monthsSince, yearMonth, type DeviceFlag } from '../src/attestation/apple/device-check.ts';
import { InMemoryAppAttestKeyStore, type AppAttestKey } from '../src/attestation/apple/key-store.ts';
import { AppAttestRiskMetric, initialRefreshAfterMs, MAX_INITIAL_REFRESH_DELAY_MS, RISK_METRIC_GRACE_MS, RISK_METRIC_MAX_AGE_MS } from '../src/attestation/apple/risk-metric.ts';
import {
  AppleJwtSigner, HttpAppleServerApi, type AppleServerApi, type AppleServerCredential, type ReceiptRefresh, type TwoBitsQuery,
} from '../src/attestation/apple/server-api.ts';
import type { TenantApp } from '../src/config.ts';
import { silentLogger } from '../src/observability/log.ts';
import { Metrics } from '../src/observability/metrics.ts';
import type { Signal } from '../src/risk/context.ts';
import { p256 } from './helpers/app-attest.ts';
import { ManualClock } from './helpers/clock.ts';
import { receiptFixture } from './helpers/receipt.ts';

const T0 = 1_795_700_000_000; // 2026-11-26
const TEAM = 'ABCDE12345';
const signingKey = p256();
const credential: AppleServerCredential = { teamId: TEAM, keyId: 'KEY1234567', privateKey: signingKey.privateKey };
const app: TenantApp = {
  platform: 'ios', appId: 'com.example.geoapp',
  apple: { teamId: TEAM, environment: 'production', deviceCheckKey: { keyId: 'KEY1234567', privateKeyPath: 'unused.p8' }, deviceCheckFlag: { bit: 1 } },
};

interface Call { url: string; init: RequestInit }
function fakeFetch(respond: (call: Call) => Response | Promise<Response>) {
  const calls: Call[] = [];
  const impl = (async (url: string | URL, init?: RequestInit) => {
    const call = { url: String(url), init: init ?? {} };
    calls.push(call);
    return respond(call);
  }) as typeof fetch;
  return { impl, calls };
}

function decodeJwt(token: string) {
  const [h, p, s] = token.split('.');
  return {
    header: JSON.parse(Buffer.from(h!, 'base64url').toString()),
    payload: JSON.parse(Buffer.from(p!, 'base64url').toString()),
    valid: verify('sha256', Buffer.from(`${h}.${p}`), { key: createPublicKey(signingKey.privateKey), dsaEncoding: 'ieee-p1363' }, Buffer.from(s!, 'base64url')),
  };
}

describe('Apple server API client', () => {
  test('ES256 JWT: kid, iss, iat, P1363 signature, reused for 30 minutes', () => {
    const clock = new ManualClock(T0);
    const signer = new AppleJwtSigner(clock);
    const first = signer.token(credential);
    const jwt = decodeJwt(first);
    assert.deepEqual(jwt.header, { alg: 'ES256', kid: 'KEY1234567' });
    assert.deepEqual(jwt.payload, { iss: TEAM, iat: Math.floor(T0 / 1000) });
    assert.ok(jwt.valid);
    clock.advance(29 * 60_000);
    assert.equal(signer.token(credential), first);
    clock.advance(2 * 60_000);
    assert.notEqual(signer.token(credential), first);
  });

  test('attestation data: per-environment host, raw JWT header, base64 body; 200/304/errors', async () => {
    const fresh = Buffer.from([0x30, 0x03, 0x02, 0x01, 0x05]);
    const statuses = [200, 304, 429, 401, 503];
    const f = fakeFetch(() => {
      const status = statuses.shift()!;
      return new Response(status === 200 ? fresh.toString('base64') : null, { status });
    });
    const api = new HttpAppleServerApi({ clock: new ManualClock(T0), fetch: f.impl });
    const receipt = Buffer.from('stored-receipt');
    assert.deepEqual(await api.refreshReceipt(credential, 'development', receipt), { kind: 'receipt', receipt: fresh });
    assert.equal(f.calls[0]!.url, 'https://data-development.appattest.apple.com/v1/attestationData');
    const headers = f.calls[0]!.init.headers as Record<string, string>;
    assert.ok(decodeJwt(headers['authorization']!).valid, 'no "Bearer" on this endpoint');
    assert.equal(f.calls[0]!.init.body, receipt.toString('base64'));
    assert.deepEqual(await api.refreshReceipt(credential, 'production', receipt), { kind: 'not_modified' });
    assert.equal(f.calls[1]!.url, 'https://data.appattest.apple.com/v1/attestationData');
    assert.deepEqual(await api.refreshReceipt(credential, 'production', receipt), { kind: 'failed', status: 429, retryable: true });
    assert.deepEqual(await api.refreshReceipt(credential, 'production', receipt), { kind: 'failed', status: 401, retryable: false });
    assert.deepEqual(await api.refreshReceipt(credential, 'production', receipt), { kind: 'failed', status: 503, retryable: true });
    const down = new HttpAppleServerApi({ clock: new ManualClock(T0), fetch: (async () => { throw new Error('ECONNRESET'); }) as typeof fetch });
    assert.deepEqual(await down.refreshReceipt(credential, 'production', receipt), { kind: 'failed', status: null, retryable: true });
  });

  test('two bits: bearer JWT, transaction ID and timestamp; bits, never-set, bad token, outage', async () => {
    const replies: Response[] = [
      Response.json({ bit0: false, bit1: true, last_update_time: '2026-10' }),
      new Response('Bit State Not Found', { status: 200 }),
      new Response('Missing or incorrectly formatted device token payload', { status: 400 }),
      new Response('', { status: 500 }),
      new Response('', { status: 200 }),
    ];
    const f = fakeFetch(() => replies.shift()!);
    const api = new HttpAppleServerApi({ clock: new ManualClock(T0), fetch: f.impl });
    assert.deepEqual(await api.queryTwoBits(credential, 'production', 'dGVzdA==', 1000), { kind: 'bits', bit0: false, bit1: true, lastUpdateTime: '2026-10' });
    const call = f.calls[0]!;
    assert.equal(call.url, 'https://api.devicecheck.apple.com/v1/query_two_bits');
    const headers = call.init.headers as Record<string, string>;
    assert.match(headers['authorization']!, /^Bearer /);
    assert.ok(decodeJwt(headers['authorization']!.slice(7)).valid);
    const body = JSON.parse(String(call.init.body));
    assert.equal(body.device_token, 'dGVzdA==');
    assert.equal(body.timestamp, T0);
    assert.match(body.transaction_id, /^[0-9a-f-]{36}$/);
    assert.deepEqual(await api.queryTwoBits(credential, 'production', 'dGVzdA==', 1000), { kind: 'not_set' });
    assert.deepEqual(await api.queryTwoBits(credential, 'production', 'dGVzdA==', 1000), { kind: 'invalid_token' });
    assert.deepEqual(await api.queryTwoBits(credential, 'production', 'dGVzdA==', 1000), { kind: 'failed', status: 500 });
    assert.equal(await api.updateTwoBits(credential, 'development', 'dGVzdA==', { bit1: true }), true);
    const update = f.calls[4]!;
    assert.equal(update.url, 'https://api.development.devicecheck.apple.com/v1/update_two_bits');
    const updateBody = JSON.parse(String(update.init.body));
    assert.equal(updateBody.bit1, true);
    assert.equal('bit0' in updateBody, false, 'only the configured bit is written');
  });
});

/** An AppleServerApi double with scripted answers. */
function scriptedApi(script: { refresh?: () => ReceiptRefresh; query?: () => TwoBitsQuery } = {}) {
  const updates: { token: string; bits: object }[] = [];
  let refreshes = 0;
  const api: AppleServerApi = {
    async refreshReceipt() { refreshes += 1; return script.refresh?.() ?? { kind: 'failed', status: 500, retryable: true }; },
    async queryTwoBits() { return script.query?.() ?? { kind: 'not_set' }; },
    async updateTwoBits(_c, _e, token, bits) { updates.push({ token, bits }); return true; },
  };
  return { api, updates, refreshes: () => refreshes };
}

describe('App Attest risk metric', () => {
  const rx = receiptFixture({ now: new Date(T0) });
  const device = p256();
  const spki = Buffer.from(device.publicKey.export({ type: 'spki', format: 'der' }));
  const key = (): AppAttestKey => ({
    keyId: 'k1', tenantId: 't', appId: app.appId, installId: 'i', publicKeySpkiDer: spki, counter: 1, registeredAtMs: T0 - 1000,
    receipt: Buffer.from('attest-receipt'), riskMetric: null, receiptRefreshAfterMs: T0 - 1,
  });
  const receiptFor = (clock: ManualClock, patch: { riskMetric?: number; type?: string; attestedKey?: ReturnType<typeof p256>['publicKey'] } = {}) =>
    rx.build({ appId: `${TEAM}.${app.appId}`, attestedKey: patch.attestedKey ?? device.publicKey, type: patch.type ?? 'RECEIPT', creationTime: new Date(clock.nowMs()), riskMetric: patch.riskMetric ?? 7 });

  async function setup(refresh: (clock: ManualClock) => ReceiptRefresh) {
    const clock = new ManualClock(T0);
    const keys = new InMemoryAppAttestKeyStore();
    await keys.put(key());
    const s = scriptedApi({ refresh: () => refresh(clock) });
    const metrics = new Metrics();
    const service = new AppAttestRiskMetric({ clock, keys, api: s.api, rootCa: rx.rootCa, credentials: () => credential, logger: silentLogger, metrics });
    return { clock, keys, service, metrics, s };
  }

  test('a verified refresh stores the metric and the new receipt, and waits a day', async () => {
    const { clock, keys, service, s } = await setup((c) => ({ kind: 'receipt', receipt: receiptFor(c, { riskMetric: 7 }) }));
    service.refreshIfDue((await keys.get('k1'))!, app);
    service.refreshIfDue((await keys.get('k1'))!, app);
    await service.idle();
    assert.equal(s.refreshes(), 1, 'one refresh per key at a time');
    const stored = (await keys.get('k1'))!;
    assert.deepEqual(stored.riskMetric, { value: 7, receivedAtMs: T0 });
    assert.notEqual(stored.receipt?.toString(), 'attest-receipt');
    assert.equal(stored.receiptRefreshAfterMs, T0 + 24 * 3600_000);
    assert.equal(service.currentMetric(stored), 7);
    service.refreshIfDue(stored, app);
    await service.idle();
    assert.equal(s.refreshes(), 1, 'not due again yet');
    clock.advance(RISK_METRIC_MAX_AGE_MS + 1);
    assert.equal(service.currentMetric(stored), undefined, 'a month-old metric is not scored');
  });

  test("a receipt for another key, the wrong type or a bad signature is never stored", async () => {
    const other = p256().publicKey;
    for (const bad of [
      (c: ManualClock) => receiptFor(c, { attestedKey: other }),
      (c: ManualClock) => receiptFor(c, { type: 'ATTEST' }),
      () => Buffer.from('garbage'),
    ]) {
      const { keys, service, metrics } = await setup((c) => ({ kind: 'receipt', receipt: bad(c) }));
      assert.equal(await service.refresh((await keys.get('k1'))!, app), 'rejected');
      const stored = (await keys.get('k1'))!;
      assert.equal(stored.riskMetric, null);
      assert.equal(stored.receipt?.toString(), 'attest-receipt');
      assert.equal(stored.receiptRefreshAfterMs, T0 + 24 * 3600_000);
      assert.equal(metrics.counter('geoverify_app_attest_receipt_refreshes_total', { result: 'rejected' }), 1);
    }
  });

  test('304 and outages back off without touching the metric', async () => {
    const notModified = await setup(() => ({ kind: 'not_modified' }));
    assert.equal(await notModified.service.refresh((await notModified.keys.get('k1'))!, app), 'not_modified');
    assert.equal((await notModified.keys.get('k1'))!.receiptRefreshAfterMs, T0 + 6 * 3600_000);
    const outage = await setup(() => ({ kind: 'failed', status: 503, retryable: true }));
    assert.equal(await outage.service.refresh((await outage.keys.get('k1'))!, app), 'failed');
    assert.equal((await outage.keys.get('k1'))!.receiptRefreshAfterMs, T0 + 3600_000);
    assert.equal(outage.metrics.counter('geoverify_dependency_failures_total', { dependency: 'app_attest_receipts' }), 1);
  });

  test('first refresh waits for the attestation receipt’s not-before time', () => {
    const attest = rx.build({ appId: `${TEAM}.${app.appId}`, attestedKey: device.publicKey, type: 'ATTEST', creationTime: new Date(T0), notBefore: new Date(T0 + 3600_000) });
    assert.equal(initialRefreshAfterMs(attest, T0), T0 + 3600_000);
    assert.equal(initialRefreshAfterMs(Buffer.from('junk'), T0), T0);
    assert.equal(initialRefreshAfterMs(null, T0), T0);
    const farFuture = rx.build({ appId: `${TEAM}.${app.appId}`, attestedKey: device.publicKey, type: 'ATTEST', creationTime: new Date(T0), notBefore: new Date('9999-01-01T00:00:00Z') });
    assert.equal(initialRefreshAfterMs(farFuture, T0), T0 + MAX_INITIAL_REFRESH_DELAY_MS, 'an unverified date cannot postpone refreshes for ever');
  });

  test('a key Apple never accepted a receipt for is reported after the grace period', async () => {
    const rejected = await setup(() => ({ kind: 'receipt', receipt: Buffer.from('garbage') }));
    const fresh = (await rejected.keys.get('k1'))!;
    assert.equal(rejected.service.unavailable(fresh, app), false, 'not yet: just registered');
    assert.equal(await rejected.service.refresh(fresh, app), 'rejected');
    rejected.clock.advance(RISK_METRIC_GRACE_MS);
    assert.equal(rejected.service.unavailable((await rejected.keys.get('k1'))!, app), true);

    const accepted = await setup((c) => ({ kind: 'receipt', receipt: receiptFor(c, { riskMetric: 1 }) }));
    assert.equal(await accepted.service.refresh((await accepted.keys.get('k1'))!, app), 'updated');
    accepted.clock.advance(RISK_METRIC_GRACE_MS);
    assert.equal(accepted.service.unavailable((await accepted.keys.get('k1'))!, app), false);

    const notModified = await setup(() => ({ kind: 'not_modified' }));
    await notModified.service.refresh((await notModified.keys.get('k1'))!, app);
    notModified.clock.advance(RISK_METRIC_GRACE_MS);
    assert.equal(notModified.service.unavailable((await notModified.keys.get('k1'))!, app), false, '304 means Apple accepted it');
  });
});

describe('DeviceCheck flags', () => {
  const flags = (query: () => TwoBitsQuery, clock = new ManualClock(T0)) => {
    const s = scriptedApi({ query });
    const metrics = new Metrics();
    return { s, metrics, service: new DeviceCheckFlags({ api: s.api, credentials: () => credential, clock, logger: silentLogger, metrics }) };
  };
  const valid = { status: 'valid', provider: 'apple_app_attest', keyId: 'key-A' } as const;
  const simulated: Signal[] = [{ rule: 'location.simulated', dimension: 'location', action: 'reject', weight: 100, reason: 'LOCATION_SIMULATED' }];

  test('months and the configured bit decide whether a device is flagged', async () => {
    assert.equal(yearMonth(T0), '2026-11');
    assert.equal(monthsSince('2026-11', T0), 0);
    assert.equal(monthsSince('2025-12', T0), 11);
    assert.equal(monthsSince('11/2026', T0), null);
    const at = (q: TwoBitsQuery) => flags(() => q).service.query(app, 'dG9rZW4=');
    assert.deepEqual(await at({ kind: 'bits', bit0: false, bit1: true, lastUpdateTime: '2026-09' }), { status: 'flagged', lastUpdate: '2026-09' });
    assert.deepEqual(await at({ kind: 'bits', bit0: true, bit1: false, lastUpdateTime: '2026-09' }), { status: 'clear' }, 'the other bit belongs to someone else');
    assert.deepEqual(await at({ kind: 'bits', bit0: false, bit1: true, lastUpdateTime: '2026-05' }), { status: 'clear' }, 'six months old: expired');
    assert.deepEqual(await at({ kind: 'not_set' }), { status: 'clear' });
    assert.deepEqual(await at({ kind: 'invalid_token' }), { status: 'unavailable', reason: 'invalid_token' });
    assert.deepEqual(await at({ kind: 'failed', status: 500 }), { status: 'unavailable', reason: 'apple_unavailable' });
  });

  test('only a REJECTED, App Attest-valid decision with a hard-fraud rule sets the flag', () => {
    const { service } = flags(() => ({ kind: 'not_set' }));
    const clear: DeviceFlag = { status: 'clear' };
    const base = { decision: 'REJECTED' as const, signals: simulated, attestation: valid, current: clear };
    assert.equal(service.shouldFlag(app, base), true);
    assert.equal(service.shouldFlag(app, { ...base, decision: 'SUSPICIOUS' }), false);
    assert.equal(service.shouldFlag(app, { ...base, attestation: { status: 'unavailable', provider: 'none', reason: 'unsupported' } }), false, 'no griefing without the genuine app');
    assert.equal(service.shouldFlag(app, { ...base, signals: [{ ...simulated[0]!, rule: 'integrity.root_or_jailbreak' }] }), false, 'a jailbreak alone is not fraud');
    assert.equal(service.shouldFlag(app, { ...base, current: { status: 'flagged', lastUpdate: '2026-11' } }), false, 'already set this month');
    assert.equal(service.shouldFlag(app, { ...base, current: { status: 'flagged', lastUpdate: '2026-08' } }), true, 'refreshes an older flag');
    assert.equal(service.shouldFlag(app, { ...base, current: { status: 'unavailable', reason: 'invalid_token' } }), false);
    assert.equal(service.shouldFlag(app, { ...base, attestation: { status: 'valid', provider: 'apple_app_attest' } }), false, 'no key ID: no flag');
    const noFlag: TenantApp = { ...app, apple: { teamId: TEAM, environment: 'production', deviceCheckKey: app.apple!.deviceCheckKey! } };
    assert.equal(service.enabledFor(noFlag), false, 'opt-in');
    assert.equal(service.shouldFlag(noFlag, base), false);
  });

  test('each App Attest key sets at most one flag (T18)', () => {
    const { service } = flags(() => ({ kind: 'not_set' }));
    const base = { decision: 'REJECTED' as const, signals: simulated, attestation: valid, current: { status: 'clear' } as DeviceFlag };
    assert.equal(service.shouldFlag(app, base), true);
    service.flag(app, 'dmljdGltLTE=', { tenant: 't', verificationId: 'ver_1', keyId: 'key-A' });
    assert.equal(service.shouldFlag(app, base), false, 'the same key cannot flag a second device');
    assert.equal(service.shouldFlag(app, { ...base, attestation: { ...valid, keyId: 'key-B' } }), true, 'another key can');
  });

  test('flag writes only the configured bit, in the background', async () => {
    const { s, service, metrics } = flags(() => ({ kind: 'not_set' }));
    service.flag(app, 'dG9rZW4=', { tenant: 't', verificationId: 'ver_x' });
    await service.idle();
    assert.deepEqual(s.updates, [{ token: 'dG9rZW4=', bits: { bit1: true } }]);
    assert.equal(metrics.counter('geoverify_device_check_updates_total', { result: 'set' }), 1);
  });
});
