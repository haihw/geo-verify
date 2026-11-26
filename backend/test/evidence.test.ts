import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { test } from 'node:test';
import { parseEvidence } from '../src/evidence/validate.ts';
import { readVector, VECTORS_DIR } from './helpers/vectors.ts';

const samples = readdirSync(new URL('evidence/', VECTORS_DIR)).filter((f) => f.endsWith('.json'));

for (const name of samples) {
  test(`sample ${name} passes schema validation`, () => {
    const result = parseEvidence(Buffer.from(JSON.stringify(readVector(`evidence/${name}`))));
    assert.ok(result.ok, result.ok ? '' : result.issues.join('; '));
  });
}

const valid = () => readVector('evidence/ios-valid.json');
const parse = (e: unknown) => parseEvidence(Buffer.from(JSON.stringify(e)));

test('unknown fields are ignored (forward compatibility)', () => {
  const e = valid();
  e.future_section = { anything: true };
  e.location.fixes[0].future_field = 1;
  assert.ok(parse(e).ok);
});

test('absent and null optional fields both mean unknown', () => {
  const e = valid();
  delete e.location.fixes[0].speed_mps;
  e.location.fixes[1].simulated = null;
  delete e.motion;
  const r = parse(e);
  assert.ok(r.ok);
  if (!r.ok) return;
  assert.equal(r.evidence.location.fixes[0]!.speedMps, null);
  assert.equal(r.evidence.location.fixes[1]!.simulated, null);
  assert.equal(r.evidence.motion.status, 'not_requested');
});

const malformed: [string, (e: any) => void][] = [
  ['latitude out of range', (e) => { e.location.fixes[0].latitude = 91; }],
  ['longitude not a number', (e) => { e.location.fixes[0].longitude = '105.8'; }],
  ['zero accuracy', (e) => { e.location.fixes[0].horizontal_accuracy_m = 0; }],
  ['negative speed', (e) => { e.location.fixes[0].speed_mps = -1; }],
  ['course 360', (e) => { e.location.fixes[0].course_deg = 360; }],
  ['non-integer timestamp', (e) => { e.location.fixes[0].timestamp_ms = 1.5; }],
  ['unknown major schema version', (e) => { e.schema_version = '2.0'; }],
  ['missing challenge_id', (e) => { delete e.challenge_id; }],
  ['bad platform', (e) => { e.platform = 'windows'; }],
  ['simulated as string', (e) => { e.location.fixes[0].simulated = 'false'; }],
  ['collected without fixes', (e) => { e.location.fixes = []; }],
  ['too many fixes', (e) => { e.location.fixes = Array.from({ length: 21 }, () => e.location.fixes[0]); }],
  ['indicator outside catalog format', (e) => { e.integrity.indicators = ['rootkit detected!']; }],
  ['install_id not a UUID', (e) => { e.device.install_id = 'abc'; }],
  ['bad section status', (e) => { e.network.status = 'maybe'; }],
];

for (const [name, mutate] of malformed) {
  test(`malformed evidence is rejected: ${name}`, () => {
    const e = valid();
    mutate(e);
    const r = parse(e);
    assert.equal(r.ok, false);
  });
}

test('non-JSON and non-UTF-8 bytes are rejected', () => {
  assert.equal(parseEvidence(Buffer.from('not json')).ok, false);
  assert.equal(parseEvidence(Buffer.from([0x7b, 0xff, 0x7d])).ok, false);
  assert.equal(parseEvidence(Buffer.from('[]')).ok, false);
});
