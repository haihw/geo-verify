import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { buildConfig } from '../src/config.ts';
import type { Evidence } from '../src/evidence/model.ts';
import { parseEvidence } from '../src/evidence/validate.ts';
import { extractFeatures } from '../src/events/features.ts';
import {
  channelOf, GoogleRadioLocator, radioQuery, StaticRadioLocator, type LocatedRadio, type RadioLocator, type RadioQuery,
} from '../src/network/radio.ts';
import { selectFix, type RiskContext } from '../src/risk/context.ts';
import { RiskEngine } from '../src/risk/engine.ts';
import { resolvePolicy } from '../src/risk/policy.ts';
import { radioLocationMismatch } from '../src/risk/rules/radio.ts';
import { startTestServer, testTenants } from './helpers/server.ts';
import { boundSample, readVector } from './helpers/vectors.ts';

const ANDROID_INSTALL = '0b6f3d0e-8c47-4a8f-b1a4-6f2a9c1e7d33';
const NONE = { provider: 'none', unavailable_reason: 'unsupported' };
/** Where the android-valid.json fixes are (Hoan Kiem, Hanoi), and a place 1,700 km away. */
const HANOI = { latitude: 21.02845, longitude: 105.8541 };
const SINGAPORE = { latitude: 1.2903, longitude: 103.8519 };

function parse(doc: unknown) {
  return parseEvidence(Buffer.from(JSON.stringify(doc)));
}
function sample(name: string, mutate: (e: any) => void = () => {}): any {
  const doc = readVector(`evidence/${name}`);
  mutate(doc);
  return doc;
}
function evidenceOf(name: string, mutate?: (e: any) => void): Evidence {
  const parsed = parse(sample(name, mutate));
  if (!parsed.ok) throw new Error(parsed.issues.join('; '));
  return parsed.evidence;
}
function issuesOf(mutate: (e: any) => void): string[] {
  const parsed = parse(sample('android-valid.json', mutate));
  assert.equal(parsed.ok, false, 'expected the document to be rejected');
  return parsed.ok ? [] : parsed.issues;
}

describe('radio evidence (schema 1.2)', () => {
  test('the Android sample parses Wi-Fi and cells; MCC/MNC stay strings', () => {
    const radio = evidenceOf('android-valid.json').radio;
    assert.equal(radio.status, 'collected');
    assert.equal(radio.wifi.length, 3);
    assert.deepEqual(radio.wifi[0], { bssid: '00:00:5e:00:53:01', rssiDbm: -52, frequencyMhz: 5180, connected: false, ageMs: 2100 });
    assert.deepEqual(radio.cells[0], {
      type: 'lte', mcc: '452', mnc: '04', areaCode: 12501, cellId: 26918913, pci: 278, signalDbm: -97, timingAdvance: 4, registered: true, ageMs: 900,
    });
    assert.equal(radio.cells[1]?.cellId, null, 'neighbour cell with only a PCI');
  });

  test('the iOS sample has the connected access point only and no cells', () => {
    const radio = evidenceOf('ios-valid.json').radio;
    assert.deepEqual(radio.wifi, [{ bssid: '00:00:5e:00:53:01', rssiDbm: null, frequencyMhz: null, connected: true, ageMs: null }]);
    assert.deepEqual(radio.cells, []);
  });

  test('absent means not_requested; unavailable keeps its reason and drops any lists', () => {
    assert.deepEqual(evidenceOf('android-valid.json', (e) => { delete e.radio; }).radio, { status: 'not_requested', reason: null, wifi: [], cells: [] });
    const denied = evidenceOf('android-valid.json', (e) => { e.radio = { status: 'unavailable', reason: 'permission_denied', wifi: [{ bssid: 'junk' }] }; });
    assert.deepEqual(denied.radio, { status: 'unavailable', reason: 'permission_denied', wifi: [], cells: [] });
  });

  test('malformed radio data fails the whole document', () => {
    assert.ok(issuesOf((e) => { e.radio.wifi[0].bssid = '00:00:5E:00:53:01'; }).some((i) => i.includes('bssid')), 'uppercase');
    assert.ok(issuesOf((e) => { e.radio.wifi[0].bssid = '0:0:5e:0:53:1'; }).some((i) => i.includes('bssid')), 'unpadded');
    assert.ok(issuesOf((e) => { e.radio.wifi[0].rssi_dbm = 5; }).some((i) => i.includes('rssi_dbm')));
    assert.ok(issuesOf((e) => { e.radio.wifi = Array.from({ length: 51 }, () => e.radio.wifi[0]); }).some((i) => i.includes('more than 50')));
    assert.ok(issuesOf((e) => { e.radio.cells[0].type = 'cdma'; }).some((i) => i.includes('type')));
    assert.ok(issuesOf((e) => { e.radio.cells[0].mnc = 4; }).some((i) => i.includes('mnc')), 'MNC as a number loses its leading zero');
    assert.ok(issuesOf((e) => { e.radio.cells[0].cell_id = 2 ** 36; }).some((i) => i.includes('cell_id')));
    assert.ok(issuesOf((e) => { e.radio.cells[0].pci = 1008; }).some((i) => i.includes('pci')));
    assert.ok(issuesOf((e) => { e.radio.cells = 'x'; }).some((i) => i.includes('radio.cells')));
    assert.ok(issuesOf((e) => { e.radio.wifi = [7]; }).some((i) => i.includes('radio.wifi[0]')));
  });

  test('an SSID or any other unknown field is ignored, never kept', () => {
    const e = evidenceOf('android-valid.json', (doc) => { doc.radio.wifi[0].ssid = 'HomeNetwork'; });
    assert.equal(JSON.stringify(e).includes('HomeNetwork'), false);
  });
});

describe('radio query', () => {
  test('keeps fresh observations and fully identified cells only', () => {
    const e = evidenceOf('android-valid.json', (doc) => { doc.radio.wifi[2].age_ms = 300_000; });
    const q = radioQuery(e, 120_000);
    assert.deepEqual(q?.wifi.map((w) => w.bssid), ['00:00:5e:00:53:01', '00:00:5e:00:53:02']);
    assert.deepEqual(q?.cells.map((c) => c.cellId), [26918913], 'the PCI-only neighbour is not sent');
    assert.equal(q?.maxAgeMs, 2100);
  });

  test('null when not collected or nothing is usable; iOS null ages count as current', () => {
    assert.equal(radioQuery(evidenceOf('android-valid.json', (doc) => { doc.radio = { status: 'not_requested' }; }), 120_000), null);
    assert.equal(radioQuery(evidenceOf('android-valid.json', (doc) => { doc.radio.wifi = []; doc.radio.cells = [doc.radio.cells[1]]; }), 120_000), null);
    assert.equal(radioQuery(evidenceOf('ios-valid.json'), 120_000)?.maxAgeMs, 0);
  });
});

describe('static radio locator', () => {
  const at = (p: { latitude: number; longitude: number }, accuracyM: number) => ({ ...p, accuracyM });
  const query = (e: Evidence) => radioQuery(e, 120_000)!;

  test('Wi-Fi wins over cells; unknown transmitters give null', async () => {
    const locator = new StaticRadioLocator({
      wifi: [{ bssid: '00:00:5E:00:53:01', ...at(HANOI, 40) }],
      cells: [{ mcc: '452', mnc: '04', areaCode: 12501, cellId: 26918913, ...at(HANOI, 1500) }],
    });
    const wifi = await locator.locate(query(evidenceOf('android-valid.json')));
    assert.equal(wifi?.source, 'wifi');
    assert.equal(Math.round(wifi?.accuracyM ?? 0), 40);
    assert.equal(wifi?.matchedCells, 1);
    const cellOnly = await locator.locate(query(evidenceOf('android-valid.json', (doc) => { doc.radio.wifi = []; })));
    assert.equal(cellOnly?.source, 'cell');
    assert.equal(Math.round(cellOnly?.accuracyM ?? 0), 1500);
    assert.equal(await new StaticRadioLocator({ wifi: [], cells: [] }).locate(query(evidenceOf('android-valid.json'))), null);
  });

  test('access points that disagree widen the estimate instead of averaging it away', async () => {
    const locator = new StaticRadioLocator({
      wifi: [{ bssid: '00:00:5e:00:53:01', ...at(HANOI, 40) }, { bssid: '00:00:5e:00:53:02', ...at({ latitude: 21.1, longitude: 105.8541 }, 40) }],
      cells: [],
    });
    const estimate = await locator.locate(query(evidenceOf('android-valid.json')));
    assert.ok(estimate && estimate.accuracyM > 3900, `accuracy ${estimate?.accuracyM}`);
  });
});

describe('Google radio locator', () => {
  function fakeFetch(status: number, body: unknown) {
    const calls: { url: string; init: RequestInit }[] = [];
    const impl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
    }) as unknown as typeof fetch;
    return { calls, impl };
  }

  test('sends BSSIDs and cells without IP fallback; the key goes in a header', async () => {
    const f = fakeFetch(200, { location: { lat: HANOI.latitude, lng: HANOI.longitude }, accuracy: 35 });
    const locator = new GoogleRadioLocator({ apiKey: 'test-key', timeoutMs: 1000, fetch: f.impl });
    const estimate = await locator.locate(radioQuery(evidenceOf('android-valid.json', (doc) => { doc.radio.wifi[0].ssid = 'Home'; }), 120_000)!);
    assert.deepEqual(estimate, { ...HANOI, accuracyM: 35, source: 'wifi', matchedWifi: 3, matchedCells: 1 });
    const call = f.calls[0]!;
    assert.equal(call.url.includes('test-key'), false);
    assert.equal((call.init.headers as Record<string, string>)['x-goog-api-key'], 'test-key');
    const sent = JSON.parse(String(call.init.body));
    assert.equal(sent.considerIp, false);
    assert.deepEqual(sent.wifiAccessPoints[0], { macAddress: '00:00:5e:00:53:01', signalStrength: -52, age: 2100, channel: 36 });
    assert.deepEqual(sent.cellTowers[0], {
      cellId: 26918913, locationAreaCode: 12501, mobileCountryCode: 452, mobileNetworkCode: 4, radioType: 'lte', signalStrength: -97, timingAdvance: 4, age: 900,
    });
    assert.equal(String(call.init.body).includes('Home'), false);
  });

  test('a single access point is not sent; a coarse answer counts as cell-grade', async () => {
    const f = fakeFetch(200, { location: { lat: 21.03, lng: 105.85 }, accuracy: 1200 });
    const locator = new GoogleRadioLocator({ apiKey: 'k', timeoutMs: 1000, fetch: f.impl });
    const full = radioQuery(evidenceOf('android-valid.json'), 120_000)!;
    const q: RadioQuery = { ...full, wifi: full.wifi.slice(0, 1) };
    const estimate = await locator.locate(q);
    assert.deepEqual(JSON.parse(String(f.calls[0]!.init.body)).wifiAccessPoints, []);
    assert.equal(estimate?.source, 'cell');
    const ios = await locator.locate(radioQuery(evidenceOf('ios-valid.json'), 120_000)!);
    assert.equal(ios, null, 'one access point and no cells: nothing to ask');
    assert.equal(f.calls.length, 1);
  });

  test('404 is "unknown"; errors and malformed answers reject (an outage, not fraud)', async () => {
    const q = radioQuery(evidenceOf('android-valid.json'), 120_000)!;
    assert.equal(await new GoogleRadioLocator({ apiKey: 'k', timeoutMs: 1000, fetch: fakeFetch(404, { error: {} }).impl }).locate(q), null);
    await assert.rejects(new GoogleRadioLocator({ apiKey: 'k', timeoutMs: 1000, fetch: fakeFetch(500, {}).impl }).locate(q));
    await assert.rejects(new GoogleRadioLocator({ apiKey: 'k', timeoutMs: 1000, fetch: fakeFetch(200, { location: { lat: 'x' } }).impl }).locate(q));
  });

  test('channel numbers', () => {
    assert.deepEqual([2412, 2437, 2484, 5180, 5825, 5955, 6415, 3000].map(channelOf), [1, 6, 14, 36, 165, 1, 93, null]);
  });
});

describe('rule radio.location_mismatch', () => {
  function ctx(radio: LocatedRadio | null, level: 'standard' | 'high' = 'standard', mutate?: (e: any) => void): RiskContext {
    const evidence = evidenceOf('android-valid.json', mutate);
    const policy = resolvePolicy(level);
    return {
      evidence, level, policy, serverNowMs: evidence.collectedAtMs + 500, attestation: { status: 'valid', provider: 'play_integrity', deviceTier: 'device' },
      ipIntel: null, history: [], radio, selectedFix: selectFix(evidence, policy),
    };
  }
  const located = (p: { latitude: number; longitude: number }, accuracyM: number, maxAgeMs = 2100): LocatedRadio =>
    ({ ...p, accuracyM, source: accuracyM <= 250 ? 'wifi' : 'cell', matchedWifi: accuracyM <= 250 ? 3 : 0, matchedCells: 1, maxAgeMs });

  test('agreement, no estimate or no fix: no signal', () => {
    assert.equal(radioLocationMismatch.evaluate(ctx(located(HANOI, 40))), null);
    assert.equal(radioLocationMismatch.evaluate(ctx(null)), null);
    assert.equal(radioLocationMismatch.evaluate(ctx(located(SINGAPORE, 40), 'standard', (e) => { e.location = { status: 'unavailable', reason: 'timeout' }; })), null);
  });

  test('GPS in Hanoi, Wi-Fi in Singapore: strong signal; cell-grade: weaker', () => {
    const wifi = radioLocationMismatch.evaluate(ctx(located(SINGAPORE, 40)));
    assert.equal(wifi?.weight, 45);
    assert.equal(wifi?.reason, 'NETWORK_LOCATION_MISMATCH');
    assert.equal(wifi?.detail?.['source'], 'wifi');
    assert.equal(radioLocationMismatch.evaluate(ctx(located(SINGAPORE, 3000)))?.weight, 25);
  });

  test('both accuracy radii and the policy margin are given away first', () => {
    // The selected fix is the 6.5 m one at 21.028498, 105.85414. 2 km north of it:
    // beyond = 2000 − 6.5 (fix) − 40 (radio) ≈ 1.95 km.
    const north = (m: number) => ({ latitude: 21.028498 + m / 111_195, longitude: 105.85414 });
    assert.equal(radioLocationMismatch.evaluate(ctx(located(north(2000), 40)))?.detail?.['beyond_m'], 1953, 'standard: beyond 1 km');
    assert.equal(radioLocationMismatch.evaluate(ctx(located(north(2000), 1100))), null, 'a 1.1 km radio radius covers most of it');
    assert.equal(radioLocationMismatch.evaluate(ctx(located(north(900), 40))), null, 'standard: 853 m is inside the margin');
    assert.ok(radioLocationMismatch.evaluate(ctx(located(north(900), 40), 'high')), 'high: beyond 500 m');
  });

  test('credits movement since the scan at the fix speed, capped', () => {
    const fiveKm = { latitude: 21.028498 + 5000 / 111_195, longitude: 105.85414 };
    const moving = (speed: number) => (e: any) => { for (const f of e.location.fixes) f.speed_mps = speed; };
    // A scan 100 s old at 60 m/s covers 6 km.
    assert.equal(radioLocationMismatch.evaluate(ctx(located(fiveKm, 40, 100_000), 'standard', moving(60))), null);
    // Claiming 1000 m/s buys at most 70 m/s × 100 s = 7 km; Singapore is still far.
    assert.ok(radioLocationMismatch.evaluate(ctx(located(SINGAPORE, 40, 100_000), 'standard', moving(1000))));
  });

  test('in the engine: a Wi-Fi mismatch alone makes an attested result SUSPICIOUS, never REJECTED', () => {
    const a = new RiskEngine().assess(ctx(located(SINGAPORE, 40)));
    assert.equal(a.decision, 'SUSPICIOUS');
    assert.deepEqual(a.reasons, ['NETWORK_LOCATION_MISMATCH']);
    assert.equal(a.dimensionScores.network, 45);
  });
});

describe('radio features', () => {
  test('counts, kinds and distances only: no BSSID or cell identity', () => {
    const evidence = evidenceOf('android-valid.json');
    const policy = resolvePolicy('standard');
    const features = extractFeatures({
      evidence, level: 'standard', serverNowMs: evidence.collectedAtMs, attestation: { status: 'unavailable', provider: 'none', reason: 'unsupported' },
      ipIntel: null, history: [], deviceCheck: null, previouslyAttested: false, selectedFix: selectFix(evidence, policy), dimensionScores: {},
      radio: { ...SINGAPORE, accuracyM: 40, source: 'wifi', matchedWifi: 3, matchedCells: 1, maxAgeMs: 2100 },
    });
    assert.equal(features['radio_status'], 'collected');
    assert.equal(features['radio_wifi_count'], 3);
    assert.equal(features['radio_wifi_connected'], false);
    assert.equal(features['radio_cell_count'], 2);
    assert.equal(features['radio_serving_type'], 'lte');
    assert.equal(features['radio_serving_mcc'], '452');
    assert.equal(features['radio_max_age_ms'], 2100);
    assert.equal(features['radio_located'], true);
    assert.equal(features['radio_source'], 'wifi');
    assert.ok(Number(features['radio_fix_distance_km']) > 1600);
    const text = JSON.stringify(features);
    for (const secret of ['00:00:5e', '26918913', '12501']) assert.equal(text.includes(secret), false, secret);
  });
});

describe('radio config and API', () => {
  test('config validation', () => {
    const tenants = testTenants();
    assert.doesNotThrow(() => buildConfig({ tenants, radioLocator: { provider: 'static', wifi: [{ bssid: '00:00:5e:00:53:01', ...HANOI, accuracyM: 40 }] } }));
    assert.throws(() => buildConfig({ tenants, radioLocator: { provider: 'static', wifi: [{ bssid: 'nope', ...HANOI, accuracyM: 0 }] } }), /bssid[\s\S]*accuracyM/);
    assert.throws(() => buildConfig({ tenants, radioLocator: { provider: 'static', cells: [{ mcc: '452', mnc: '4', areaCode: 1, cellId: 2, ...HANOI, accuracyM: 900 }] } }), /mnc/);
    assert.throws(() => buildConfig({ tenants, radioLocator: { provider: 'google' } as never }), /apiKeyPath/);
    assert.throws(() => buildConfig({ tenants, radioLocator: { provider: 'google', apiKeyPath: '/k', endpoint: 'http://x' } }), /https/);
    assert.throws(() => buildConfig({ tenants, radioLocator: { provider: 'other' } as never }), /provider/);
  });

  test('the challenge asks for radio data only when a locator is configured', async () => {
    const off = await startTestServer();
    try {
      const r = await off.challenge();
      assert.deepEqual(r.body.policy.radio, { enabled: false, max_wifi: 20, max_cells: 8 });
    } finally { await off.close(); }
    const on = await startTestServer({
      config: { radioLocator: { provider: 'static', wifi: [] }, tenants: testTenants().map((t) => (t.id === 'beta' ? { ...t, policyOverrides: { high: { collection: { radioEnabled: false } } } } : t)) },
    });
    try {
      assert.equal((await on.challenge()).body.policy.radio.enabled, true);
      assert.equal((await on.challenge({ purpose: 'app_attest_registration' })).body.policy.radio.enabled, false);
      assert.equal((await on.challenge({}, { 'x-geoverify-client-key': 'pk_test_beta' })).body.policy.radio.enabled, false, 'tenant turned it off');
    } finally { await on.close(); }
  });

  test('end to end: spoofed GPS far from the visible Wi-Fi; locator outages are not held against the device', async () => {
    let mode: 'table' | 'down' = 'table';
    const table = new StaticRadioLocator({ wifi: [{ bssid: '00:00:5e:00:53:01', ...HANOI, accuracyM: 40 }], cells: [] });
    const locator: RadioLocator = { provider: 'static', locate: (q) => (mode === 'down' ? Promise.reject(new Error('down')) : table.locate(q)) };
    const s = await startTestServer({ overrides: { radioLocator: locator } });
    try {
      const submit = async (mutate?: (e: any) => void) => {
        const ch = await s.challenge({ platform: 'android', install_id: ANDROID_INSTALL });
        const { b64 } = boundSample('android-valid.json', ch.body.challenge_id, s.clock.nowMs(), mutate);
        return (await s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: NONE })).body;
      };
      // Submissions are 6 h apart, so Hanoi → Singapore is not impossible travel (≈ 90 m/s).
      const genuine = await submit();
      assert.equal(genuine.decision, 'VERIFIED');
      s.clock.advance(6 * 3600_000);
      const toSingapore = (e: any) => { for (const f of e.location.fixes) { f.latitude += SINGAPORE.latitude - HANOI.latitude; f.longitude += SINGAPORE.longitude - HANOI.longitude; } };
      const spoofed = await submit(toSingapore);
      assert.equal(spoofed.decision, 'SUSPICIOUS');
      assert.ok(spoofed.reasons.includes('NETWORK_LOCATION_MISMATCH'));
      assert.equal(s.services.metrics.counter('geoverify_radio_lookups_total', { provider: 'static', result: 'wifi' }), 2);
      s.clock.advance(6 * 3600_000);
      mode = 'down';
      const outage = await submit();
      assert.equal(outage.decision, 'VERIFIED');
      assert.equal(s.services.metrics.counter('geoverify_dependency_failures_total', { dependency: 'radio_locator' }), 1);
    } finally { await s.close(); }
  });
});
