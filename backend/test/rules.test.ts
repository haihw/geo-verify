import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Evidence, Fix } from '../src/evidence/model.ts';
import { parseEvidence } from '../src/evidence/validate.ts';
import { selectFix, type RiskContext } from '../src/risk/context.ts';
import { resolvePolicy } from '../src/risk/policy.ts';
import { clockSkew, fixAgeMismatch } from '../src/risk/rules/clock.ts';
import { impossibleTravel } from '../src/risk/rules/history.ts';
import { locationDuplicateFixes, locationStale, locationTeleport, locationUnavailable } from '../src/risk/rules/location.ts';
import { flatSensorSignal, stationaryWhileMoving } from '../src/risk/rules/movement.ts';
import { ipLocationMismatch, timezoneMismatch } from '../src/risk/rules/network.ts';
import { readVector } from './helpers/vectors.ts';

/** Each detection rule is independently testable (AGENT.md §17 Phase 3 acceptance). */
function ctxFor(sample: string, patch: (e: Evidence) => void = () => {}, extra: Partial<RiskContext> = {}): RiskContext {
  const parsed = parseEvidence(Buffer.from(JSON.stringify(readVector(`evidence/${sample}`))));
  if (!parsed.ok) throw new Error(parsed.issues.join(';'));
  patch(parsed.evidence);
  const policy = resolvePolicy('standard');
  return {
    evidence: parsed.evidence, level: 'standard', policy, serverNowMs: parsed.evidence.collectedAtMs + 500,
    attestation: { status: 'unavailable', provider: 'none', reason: 'unsupported' }, ipIntel: null, history: [],
    selectedFix: selectFix(parsed.evidence, policy), ...extra,
  };
}
const fix = (lat: number, lon: number, t: number, acc = 5): Fix => ({
  latitude: lat, longitude: lon, horizontalAccuracyM: acc, altitudeM: null, verticalAccuracyM: null, speedMps: null,
  speedAccuracyMps: null, courseDeg: null, courseAccuracyDeg: null, timestampMs: t, ageMs: null, provider: 'gps', simulated: false, fromAccessory: null,
});

test('teleport: Hanoi → Singapore → Hanoi in 10 s counts two jumps', () => {
  const s = locationTeleport.evaluate(ctxFor('android-emulator-teleport.json'));
  assert.equal(s?.detail?.['jumps'], 2);
  assert.equal(s?.weight, 55);
});

test('teleport: normal walking jitter is not a jump', () => {
  assert.equal(locationTeleport.evaluate(ctxFor('android-valid.json')), null);
});

test('teleport: a jump within the accuracy radii is not a jump', () => {
  const ctx = ctxFor('ios-valid.json', (e) => { e.location.fixes = [fix(21.0, 105.8, 0, 2000), fix(21.02, 105.8, 1000, 2000)]; });
  assert.equal(locationTeleport.evaluate(ctx), null);
});

test('duplicate fixes: three bit-identical fixes flag, two do not', () => {
  const three = ctxFor('ios-valid.json', (e) => { e.location.fixes = [fix(21, 105, 1), fix(21, 105, 2), fix(21, 105, 3)]; });
  const two = ctxFor('ios-valid.json', (e) => { e.location.fixes = [fix(21, 105, 1), fix(21, 105, 2)]; });
  assert.ok(locationDuplicateFixes.evaluate(three));
  assert.equal(locationDuplicateFixes.evaluate(two), null);
});

test('unavailable location maps the reason, never to fraud', () => {
  const denied = locationUnavailable.evaluate(ctxFor('ios-permission-denied.json'));
  assert.equal(denied?.action, 'unable');
  assert.equal(denied?.reason, 'LOCATION_PERMISSION_DENIED');
  const off = locationUnavailable.evaluate(ctxFor('ios-permission-denied.json', (e) => {
    e.location.reason = 'services_disabled';
    e.location.permission = 'precise';
  }));
  assert.equal(off?.reason, 'LOCATION_SERVICES_DISABLED');
});

test('stale: every fix older than the policy allows', () => {
  const ctx = ctxFor('ios-valid.json', (e) => { for (const f of e.location.fixes) f.ageMs = 120_000; });
  assert.equal(ctx.selectedFix, null);
  assert.equal(locationStale.evaluate(ctx)?.reason, 'LOCATION_STALE');
});

test('timezone: UTC+7 in Hanoi is fine, UTC-5 is not', () => {
  assert.equal(timezoneMismatch.evaluate(ctxFor('ios-valid.json')), null);
  assert.ok(timezoneMismatch.evaluate(ctxFor('ios-valid.json', (e) => { e.device.utcOffsetMinutes = -300; })));
  assert.equal(timezoneMismatch.evaluate(ctxFor('ios-valid.json', (e) => { e.device.utcOffsetMinutes = null; })), null);
});

test('timezone: wraps around the date line', () => {
  // Fiji (UTC+12) at longitude 178.4 vs. a fix just across the line at -179.9: solar diff < 1 h.
  const ctx = ctxFor('ios-valid.json', (e) => {
    e.device.utcOffsetMinutes = 720;
    e.location.fixes = [fix(-17.7, -179.9, e.collectedAtMs - 100)];
  });
  assert.equal(timezoneMismatch.evaluate(ctx), null);
});

test('IP mismatch respects the provider accuracy radius', () => {
  const far = { country: 'SG', latitude: 1.29, longitude: 103.85, accuracyRadiusKm: 20, anonymizer: null };
  assert.equal(ipLocationMismatch.evaluate(ctxFor('ios-valid.json', undefined, { ipIntel: far }))?.weight, 15);
  assert.equal(ipLocationMismatch.evaluate(ctxFor('ios-valid.json', undefined, { ipIntel: { ...far, accuracyRadiusKm: 2500 } })), null);
  assert.equal(ipLocationMismatch.evaluate(ctxFor('ios-valid.json', undefined, { ipIntel: { ...far, latitude: null } })), null);
});

test('clock skew uses the server clock; fix-age mismatch uses the monotonic age', () => {
  const skewed = ctxFor('ios-valid.json');
  assert.equal(clockSkew.evaluate(skewed), null);
  assert.ok(clockSkew.evaluate({ ...skewed, serverNowMs: skewed.serverNowMs + 3600_000 }));
  const mismatch = ctxFor('android-valid.json', (e) => { e.location.fixes[0]!.ageMs = 60_000; });
  assert.ok(fixAgeMismatch.evaluate(mismatch));
  assert.equal(fixAgeMismatch.evaluate(ctxFor('android-valid.json')), null);
});

test('motion: zero-variance sensors and a still device at speed', () => {
  assert.ok(flatSensorSignal.evaluate(ctxFor('android-emulator-teleport.json')));
  assert.equal(flatSensorSignal.evaluate(ctxFor('android-valid.json')), null);
  const driving = ctxFor('ios-valid.json', (e) => { for (const f of e.location.fixes) f.speedMps = 25; });
  assert.ok(stationaryWhileMoving.evaluate(driving));
  assert.equal(stationaryWhileMoving.evaluate(ctxFor('ios-valid.json')), null);
});

test('impossible travel uses server time and ignores sub-kilometre moves', () => {
  const ctx = ctxFor('ios-valid.json');
  const near = [{ latitude: 21.0300, longitude: 105.8540, horizontalAccuracyM: 10, observedAtMs: ctx.serverNowMs - 1000 }];
  assert.equal(impossibleTravel.evaluate({ ...ctx, history: near }), null);
  const sg = [{ latitude: 1.35, longitude: 103.82, horizontalAccuracyM: 10, observedAtMs: ctx.serverNowMs - 60_000 }];
  assert.equal(impossibleTravel.evaluate({ ...ctx, history: sg })?.reason, 'IMPOSSIBLE_TRAVEL');
  const sgLongAgo = [{ ...sg[0]!, observedAtMs: ctx.serverNowMs - 6 * 3600_000 }];
  assert.equal(impossibleTravel.evaluate({ ...ctx, history: sgLongAgo }), null);
});
