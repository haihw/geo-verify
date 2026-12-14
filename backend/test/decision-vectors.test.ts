import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { AttestationOutcome } from '../src/attestation/types.ts';
import { parseEvidence } from '../src/evidence/validate.ts';
import { RiskEngine } from '../src/risk/engine.ts';
import { resolvePolicy } from '../src/risk/policy.ts';
import { readVector } from './helpers/vectors.ts';

/**
 * Cross-platform decision vectors (test-vectors/decisions-v1.json): the same evidence semantics
 * must produce the same decision whichever SDK sent it (AGENT.md §15, Cross-Platform Tests).
 */
const { cases } = readVector('decisions-v1.json');
const engine = new RiskEngine();

for (const c of cases) {
  test(`decision vector: ${c.name}`, () => {
    const parsed = parseEvidence(Buffer.from(JSON.stringify(readVector(c.evidence))));
    assert.ok(parsed.ok);
    if (!parsed.ok) return;
    const ctx = c.context;
    const a = ctx.attestation;
    const play = a.play ? {
      play: {
        ...(a.play.activity_level ? { activityLevel: a.play.activity_level } : {}),
        ...(a.play.play_protect ? { playProtect: a.play.play_protect } : {}),
        ...(a.play.apps_detected ? { appsDetected: a.play.apps_detected } : {}),
        ...(a.play.licensing ? { licensing: a.play.licensing } : {}),
      },
    } : {};
    const attestation: AttestationOutcome = a.status === 'valid'
      ? { status: 'valid', provider: a.provider, ...(a.device_integrity ? { deviceTier: a.device_integrity } : {}), ...play }
      : a.status === 'invalid'
        ? { status: 'invalid', provider: a.provider, detail: a.detail }
        : { status: 'unavailable', provider: a.provider ?? 'none', reason: a.reason };
    const ip = ctx.ip_intel;
    const result = engine.assess({
      evidence: parsed.evidence,
      level: ctx.verification_level,
      policy: resolvePolicy(ctx.verification_level, ctx.policy_overrides ? { [ctx.verification_level]: ctx.policy_overrides } : undefined),
      previouslyAttested: ctx.previously_attested ?? false,
      serverNowMs: ctx.server_now_ms,
      attestation,
      ipIntel: ip ? { country: ip.country, latitude: ip.latitude, longitude: ip.longitude, accuracyRadiusKm: ip.accuracy_radius_km, anonymizer: ip.anonymizer } : null,
      history: (ctx.history ?? []).map((h: any) => ({ latitude: h.latitude, longitude: h.longitude, horizontalAccuracyM: h.horizontal_accuracy_m, observedAtMs: h.observed_at_ms })),
      radio: ctx.radio ? {
        latitude: ctx.radio.latitude, longitude: ctx.radio.longitude, accuracyM: ctx.radio.accuracy_m, source: ctx.radio.source,
        matchedWifi: ctx.radio.matched_wifi, matchedCells: ctx.radio.matched_cells, maxAgeMs: ctx.radio.max_age_ms,
      } : null,
    });
    const debug = `signals: ${JSON.stringify(result.signals.map((s) => [s.rule, s.action, s.weight]))} score=${result.score}`;
    assert.equal(result.decision, c.expected.decision, debug);
    if (c.expected.reasons_exact) assert.deepEqual(result.reasons, c.expected.reasons_exact, debug);
    for (const r of c.expected.reasons_include ?? []) assert.ok(result.reasons.includes(r), `missing ${r}; ${debug}`);
    if (c.expected.assurance) assert.equal(result.assurance, c.expected.assurance);
  });
}
