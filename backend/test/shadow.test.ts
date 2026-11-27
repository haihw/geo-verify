import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { buildConfig, loadConfig } from '../src/config.ts';
import type { Signal } from '../src/risk/context.ts';
import { LinearShadowModel, runShadowModels, validateModelSpec, type LinearModelSpec, type ShadowModel } from '../src/risk/shadow.ts';
import { productionPreflight } from '../src/security/preflight.ts';
import { testTenants } from './helpers/server.ts';

const spec = (extra: Partial<LinearModelSpec> = {}): LinearModelSpec => ({
  id: 'candidate-1', kind: 'linear', link: 'identity', intercept: 0,
  weights: { 'rule:network.anonymizer': 30, 'feature:ip_fix_distance_km': 0.01, 'feature:net_vpn': 10, 'feature:loc_provider=network': 25 },
  thresholds: { suspicious: 30, reject: 80 },
  ...extra,
});
const scored = (rule: string, weight = 15): Signal => ({ rule, dimension: 'network', action: 'score', weight, reason: 'ANONYMIZING_NETWORK' });

test('shadow: rule hits, numeric, boolean and categorical terms add up', () => {
  const m = new LinearShadowModel(spec());
  assert.deepEqual(m.evaluate({ features: {}, signals: [] }), { model: 'candidate-1', score: 0, decision: 'VERIFIED' });
  assert.equal(m.evaluate({ features: {}, signals: [scored('network.anonymizer')] }).score, 30);
  const all = m.evaluate({ features: { ip_fix_distance_km: 2000, net_vpn: true, loc_provider: 'network' }, signals: [scored('network.anonymizer')] });
  assert.equal(all.score, 30 + 20 + 10 + 25);
  assert.equal(all.decision, 'REJECTED');
  const mid = m.evaluate({ features: { net_vpn: false, loc_provider: 'gps', ip_fix_distance_km: null }, signals: [scored('network.anonymizer')] });
  assert.deepEqual([mid.score, mid.decision], [30, 'SUSPICIOUS'], 'false, other categories and null add nothing');
});

test('shadow: identity clamps to 0–100, logistic maps through a sigmoid', () => {
  const identity = new LinearShadowModel(spec({ intercept: -50 }));
  assert.equal(identity.evaluate({ features: {}, signals: [] }).score, 0);
  const big = new LinearShadowModel(spec({ intercept: 500 }));
  assert.equal(big.evaluate({ features: {}, signals: [] }).score, 100);
  const logistic = new LinearShadowModel(spec({ link: 'logistic', intercept: 0, weights: { 'rule:network.anonymizer': 2 } }));
  assert.equal(logistic.evaluate({ features: {}, signals: [] }).score, 50);
  assert.equal(logistic.evaluate({ features: {}, signals: [scored('network.anonymizer')] }).score, 88.08);
});

test('shadow: the live hard rules keep their precedence', () => {
  const m = new LinearShadowModel(spec({ intercept: -100 }));
  const reject: Signal = { rule: 'location.simulated', dimension: 'location', action: 'reject', weight: 100, reason: 'LOCATION_SIMULATED' };
  const unable: Signal = { rule: 'location.stale', dimension: 'location', action: 'unable', weight: 0, reason: 'LOCATION_STALE' };
  assert.equal(m.evaluate({ features: {}, signals: [unable] }).decision, 'UNABLE_TO_VERIFY');
  assert.equal(m.evaluate({ features: {}, signals: [unable, reject] }).decision, 'REJECTED');
});

test('shadow: a failing model is recorded, never thrown', () => {
  const broken: ShadowModel = { id: 'broken', evaluate: () => { throw new Error('boom'); } };
  const [a, b] = runShadowModels([broken, new LinearShadowModel(spec())], { features: {}, signals: [] });
  assert.deepEqual(a, { model: 'broken', score: null, decision: null, error: 'boom' });
  assert.equal(b!.decision, 'VERIFIED');
});

test('shadow: specs are validated', () => {
  assert.deepEqual(validateModelSpec(spec()), []);
  const problems = (extra: object) => validateModelSpec({ ...spec(), ...extra }).join('\n');
  assert.match(problems({ id: 'Bad ID' }), /id must be/);
  assert.match(problems({ kind: 'tree' }), /kind/);
  assert.match(problems({ link: 'relu' }), /link/);
  assert.match(problems({ intercept: Number.NaN }), /intercept/);
  assert.match(problems({ weights: { 'rules:x.y': 1 } }), /weight key/);
  assert.match(problems({ weights: { 'feature:x': '1' } }), /must be a number/);
  assert.match(problems({ thresholds: { suspicious: 90, reject: 80 } }), /thresholds/);
  assert.match(validateModelSpec(null).join(), /object/);
  assert.throws(() => new LinearShadowModel({ ...spec(), link: 'relu' as 'identity' }), /link/);
});

test('config: events and shadow models are validated; model files resolve against the config', () => {
  const tenants = testTenants();
  assert.throws(() => buildConfig({ tenants, events: { store: 'jsonl' } }), /needs events.directory/);
  assert.throws(() => buildConfig({ tenants, events: { store: 'disk' as 'none' } }), /events.store/);
  assert.throws(() => buildConfig({ tenants, events: { retentionMs: 1000 } }), /at least one hour/);
  assert.throws(() => buildConfig({ tenants, shadowModels: [spec(), spec()] }), /duplicate id/);
  assert.throws(() => buildConfig({ tenants, shadowModels: [spec({ thresholds: { suspicious: 1, reject: 101 } })] }), /thresholds/);
  const defaults = buildConfig({ tenants });
  assert.deepEqual(defaults.events, { store: 'memory', retentionMs: 90 * 86_400_000 });
  assert.equal(defaults.rateLimits.outcomesPerMinutePerTenant, 120);

  const dir = mkdtempSync(join(tmpdir(), 'geoverify-config-'));
  try {
    writeFileSync(join(dir, 'model.json'), JSON.stringify(spec({ id: 'from-file' })));
    writeFileSync(join(dir, 'config.json'), JSON.stringify({
      tenants, events: { store: 'jsonl', directory: 'events', pseudonymKeyPath: 'pseudonym.key' }, shadowModels: [{ path: 'model.json' }, spec()],
    }));
    const config = loadConfig(join(dir, 'config.json'));
    assert.equal(config.events.directory, join(dir, 'events'));
    assert.equal(config.events.pseudonymKeyPath, join(dir, 'pseudonym.key'));
    assert.deepEqual(config.shadowModels.map((m) => m.id), ['from-file', 'candidate-1']);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('config: the development config ships an example shadow model and persistent events', () => {
  const dev = loadConfig(fileURLToPath(new URL('../config/dev.json', import.meta.url)));
  assert.equal(dev.events.store, 'jsonl');
  assert.deepEqual(dev.shadowModels.map((m) => m.id), ['example-stricter-network']);
  const { warnings } = productionPreflight(dev);
  assert.ok(warnings.some((w) => /pseudonymKeyPath/.test(w)));
  assert.ok(productionPreflight(buildConfig({ tenants: testTenants() })).warnings.some((w) => /events.store is "memory"/.test(w)));
});
