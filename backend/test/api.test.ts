import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { registrationHash, requestHash } from '../src/protocol/binding.ts';
import { verifyDecisionToken } from '../src/token/signer.ts';
import { fromB64url } from '../src/util/base64url.ts';
import { appAttestFixture } from './helpers/app-attest.ts';
import { APP_ID, CLIENT_KEY, GAMMA_CLIENT_KEY, HIGH_APP_ID, OTHER_CLIENT_KEY, SECRET_KEY, startTestServer, T0, TEAM_ID } from './helpers/server.ts';
import { boundSample } from './helpers/vectors.ts';

type Server = Awaited<ReturnType<typeof startTestServer>>;
const IOS_INSTALL = '4f9c2b8e-3a51-4d0e-9a57-2f1b0c7d5e61';
const ANDROID_INSTALL = '0b6f3d0e-8c47-4a8f-b1a4-6f2a9c1e7d33';
const NONE = { provider: 'none', unavailable_reason: 'unsupported' };

async function verifySample(s: Server, sample = 'ios-valid.json', opts: { attestation?: unknown; mutate?: (e: any) => void; challengeFields?: Record<string, unknown> } = {}) {
  const ch = await s.challenge(opts.challengeFields);
  assert.equal(ch.status, 201, JSON.stringify(ch.body));
  const { b64 } = boundSample(sample, ch.body.challenge_id, s.clock.nowMs(), opts.mutate);
  const body = { challenge_id: ch.body.challenge_id, evidence: b64, attestation: opts.attestation ?? NONE };
  return { challenge: ch.body, body, res: await s.post('/v1/verifications', body) };
}

describe('challenges', () => {
  let s: Server;
  before(async () => { s = await startTestServer(); });
  after(() => s.close());

  test('issues a 256-bit nonce, a short expiry and the remote collection policy', async () => {
    const r = await s.challenge();
    assert.equal(r.status, 201);
    assert.match(r.body.challenge_id, /^chl_[A-Za-z0-9_-]{22}$/);
    assert.equal(fromB64url(r.body.nonce)!.length, 32);
    assert.equal(r.body.expires_at_ms - r.body.issued_at_ms, 120_000);
    assert.equal(r.body.policy.verification_level, 'standard');
    assert.equal(r.body.policy.attestation, 'preferred');
    assert.equal(r.body.policy.location.max_fixes, 3);
    assert.equal(r.headers.get('cache-control'), 'no-store');
  });

  test('nonces are unique', async () => {
    const nonces = new Set<string>();
    for (let i = 0; i < 50; i++) nonces.add((await s.challenge()).body.nonce);
    assert.equal(nonces.size, 50);
  });

  test('a client can raise the level but never lower the tenant minimum', async () => {
    assert.equal((await s.challenge({ verification_level: 'high' })).body.policy.verification_level, 'high');
    const beta = await s.challenge({ verification_level: 'standard' }, { 'x-geoverify-client-key': OTHER_CLIENT_KEY });
    assert.equal(beta.body.policy.verification_level, 'high');
    assert.equal(beta.body.policy.attestation, 'required');
  });

  test('rejects unknown client keys, unregistered apps and bad input', async () => {
    assert.equal((await s.challenge({}, { 'x-geoverify-client-key': 'pk_test_nobody' })).status, 401);
    assert.equal((await s.challenge({}, {})).status, 401);
    assert.equal((await s.challenge({ app_id: 'com.unknown' })).status, 403);
    assert.equal((await s.challenge({ platform: 'symbian' })).status, 400);
    assert.equal((await s.challenge({ install_id: 'nope' })).status, 400);
    assert.equal((await s.challenge({ verification_level: 'max' })).status, 400);
    assert.equal((await s.challenge({ purpose: 'app_attest_registration', platform: 'android' })).status, 400);
    assert.equal((await s.post('/v1/challenges', 'not json')).status, 400);
  });
});

describe('verifications', () => {
  let s: Server;
  before(async () => { s = await startTestServer(); });
  after(() => s.close());

  test('a basic location request is verified, with a token the customer backend can check', async () => {
    const { res, challenge } = await verifySample(s);
    assert.equal(res.status, 200);
    assert.equal(res.body.decision, 'VERIFIED');
    assert.deepEqual(res.body.reasons, []);
    assert.equal(res.body.assurance, 'unattested');
    assert.equal(res.body.location.horizontal_accuracy_m, 8);
    const jwks = (await s.get('/v1/keys')).body;
    const claims = verifyDecisionToken(res.body.decision_token, jwks, Math.floor(s.clock.nowMs() / 1000));
    assert.ok(claims);
    assert.equal(claims.aud, 'alpha');
    assert.equal(claims.sub, res.body.verification_id);
    assert.equal(claims.chl, challenge.challenge_id);
    assert.equal(claims.dec, 'VERIFIED');
    assert.equal(verifyDecisionToken(res.body.decision_token, jwks, claims.exp + 1), null, 'expired tokens do not verify');
  });

  test('a tampered decision token does not verify', async () => {
    const { res } = await verifySample(s);
    const [h, p, sig] = res.body.decision_token.split('.');
    const claims = JSON.parse(Buffer.from(p, 'base64url').toString());
    claims.dec = 'VERIFIED';
    claims.rsn = [];
    claims.loc = { lat: 0, lon: 0, acc: 1, ts: 0 };
    const forged = `${h}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.${sig}`;
    assert.equal(verifyDecisionToken(forged, (await s.get('/v1/keys')).body, 0), null);
  });

  test('unknown challenge (invalid nonce) is rejected', async () => {
    const { b64 } = boundSample('ios-valid.json', 'chl_AAAAAAAAAAAAAAAAAAAAAA', s.clock.nowMs());
    const r = await s.post('/v1/verifications', { challenge_id: 'chl_AAAAAAAAAAAAAAAAAAAAAA', evidence: b64, attestation: NONE });
    assert.equal(r.body.decision, 'REJECTED');
    assert.deepEqual(r.body.reasons, ['CHALLENGE_INVALID']);
  });

  test('expired challenge is rejected', async () => {
    const ch = await s.challenge();
    s.clock.advance(120_001);
    const { b64 } = boundSample('ios-valid.json', ch.body.challenge_id, s.clock.nowMs());
    const r = await s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: NONE });
    assert.equal(r.body.decision, 'REJECTED');
    assert.deepEqual(r.body.reasons, ['CHALLENGE_EXPIRED']);
  });

  test('a challenge of another tenant is invalid and is not burned', async () => {
    const ch = await s.challenge({ verification_level: 'high' }, { 'x-geoverify-client-key': OTHER_CLIENT_KEY });
    const { b64 } = boundSample('ios-valid.json', ch.body.challenge_id, s.clock.nowMs());
    const body = { challenge_id: ch.body.challenge_id, evidence: b64, attestation: NONE };
    assert.deepEqual((await s.post('/v1/verifications', body)).body.reasons, ['CHALLENGE_INVALID']);
    const own = await s.post('/v1/verifications', body, { 'x-geoverify-client-key': OTHER_CLIENT_KEY });
    assert.deepEqual(own.body.reasons, ['ATTESTATION_UNAVAILABLE'], 'beta (high level) still gets a real evaluation');
  });

  test('replay with different evidence is rejected; an identical retry is idempotent', async () => {
    const { res, body } = await verifySample(s);
    const retry = await s.post('/v1/verifications', body);
    assert.deepEqual(retry.body, res.body, 'same response, same verification_id');
    const { b64 } = boundSample('ios-valid.json', body.challenge_id, s.clock.nowMs(), (e) => { e.location.fixes[1].latitude = 10.77; });
    const replay = await s.post('/v1/verifications', { ...body, evidence: b64 });
    assert.equal(replay.body.decision, 'REJECTED');
    assert.deepEqual(replay.body.reasons, ['REPLAY_DETECTED']);
    assert.notEqual(replay.body.verification_id, res.body.verification_id);
    assert.deepEqual((await s.post('/v1/verifications', body)).body, res.body, 'the replay did not displace the original');
  });

  test('concurrent submissions on one challenge: identical ones share one result, a different one is a replay', async () => {
    const ch = await s.challenge();
    const a = boundSample('ios-valid.json', ch.body.challenge_id, s.clock.nowMs());
    const b = boundSample('ios-valid.json', ch.body.challenge_id, s.clock.nowMs(), (e) => { e.collection_duration_ms = 1; });
    const post = (b64: string) => s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: NONE });
    const results = await Promise.all([post(a.b64), post(a.b64), post(a.b64), post(b.b64)]);
    const ids = new Set(results.slice(0, 3).map((r) => r.body.verification_id));
    assert.equal(ids.size, 1);
    assert.equal(results[0]!.body.decision, 'VERIFIED');
    assert.deepEqual(results[3]!.body.reasons, ['REPLAY_DETECTED']);
  });

  test('evidence bound to another challenge, app or install is invalid', async () => {
    for (const mutate of [
      (e: any) => { e.challenge_id = 'chl_BBBBBBBBBBBBBBBBBBBBBB'; },
      (e: any) => { e.app.app_id = 'com.other.app'; },
      (e: any) => { e.device.install_id = '00000000-0000-0000-0000-000000000000'; },
      (e: any) => { e.platform = 'android'; },
    ]) {
      const { res } = await verifySample(s, 'ios-valid.json', { mutate });
      assert.deepEqual(res.body.reasons, ['CHALLENGE_INVALID']);
    }
  });

  test('missing or malformed evidence is rejected and burns the challenge', async () => {
    const ch = await s.challenge();
    const missing = await s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, attestation: NONE });
    assert.deepEqual(missing.body.reasons, ['MALFORMED_EVIDENCE']);
    for (const evidence of ['%%%', Buffer.from('{"schema_version":"1.0"}').toString('base64url')]) {
      const c = await s.challenge();
      const r = await s.post('/v1/verifications', { challenge_id: c.body.challenge_id, evidence, attestation: NONE });
      assert.deepEqual(r.body.reasons, ['MALFORMED_EVIDENCE']);
    }
    const c = await s.challenge();
    const { b64 } = boundSample('ios-valid.json', c.body.challenge_id, s.clock.nowMs());
    const badAttestation = await s.post('/v1/verifications', { challenge_id: c.body.challenge_id, evidence: b64, attestation: { provider: 'magic', verified: true } });
    assert.deepEqual(badAttestation.body.reasons, ['MALFORMED_EVIDENCE']);
  });

  test('malformed envelopes get protocol errors', async () => {
    assert.equal((await s.post('/v1/verifications', 'not json')).status, 400);
    assert.equal((await s.post('/v1/verifications', { evidence: 'x' })).status, 400);
    assert.equal((await s.post('/v1/verifications', [])).status, 400);
    const huge = await s.post('/v1/verifications', { challenge_id: 'chl_AAAAAAAAAAAAAAAAAAAAAA', evidence: 'A'.repeat(70_000) });
    assert.equal(huge.status, 413);
    assert.equal((await s.post('/v1/verifications', {}, { 'x-geoverify-client-key': 'pk_test_nobody' })).status, 401);
    assert.equal((await s.get('/v1/nothing')).status, 404);
  });

  test('client-asserted booleans are never trusted: a "verified" field changes nothing', async () => {
    const { res } = await verifySample(s, 'android-mock-location.json', {
      challengeFields: { platform: 'android', install_id: '9a1c5e77-2d3b-4f60-8e19-c4b2a7d0f5e8' },
      mutate: (e) => { e.isLocationVerified = true; e.risk_score = 0; },
    });
    assert.equal(res.body.decision, 'REJECTED');
    assert.equal(res.body.reasons[0], 'LOCATION_SIMULATED');
  });

  test('server-to-server lookup returns the internal detail with the secret key only', async () => {
    const { res } = await verifySample(s, 'ios-jailbroken.json', { challengeFields: { install_id: 'c3e8a1f2-6b4d-4e9a-a7c5-1d2f3e4a5b6c' } });
    assert.equal(res.body.decision, 'SUSPICIOUS');
    assert.equal(res.body.risk_score, undefined, 'devices never see the score');
    const path = `/v1/verifications/${res.body.verification_id}`;
    const full = await s.get(path, { authorization: `Bearer ${SECRET_KEY}` });
    assert.equal(full.status, 200);
    assert.equal(full.body.risk_score, 35);
    assert.equal(full.body.signals[0].rule, 'integrity.root_or_jailbreak');
    assert.equal((await s.get(path, { authorization: 'Bearer sk_test_wrong_secret' })).status, 401);
    assert.equal((await s.get(path, { 'x-geoverify-client-key': CLIENT_KEY })).status, 401);
    assert.equal((await s.get('/v1/verifications/ver_doesnotexist000000000', { authorization: `Bearer ${SECRET_KEY}` })).status, 404);
  });

  test('impossible travel across requests: Hanoi, then Singapore 5 s later', async () => {
    const first = await verifySample(s, 'ios-valid.json', { challengeFields: { install_id: '11111111-2222-3333-4444-555555555555' }, mutate: (e) => { e.device.install_id = '11111111-2222-3333-4444-555555555555'; } });
    assert.equal(first.res.body.decision, 'VERIFIED');
    s.clock.advance(5000);
    const jump = await verifySample(s, 'ios-valid.json', {
      challengeFields: { install_id: '11111111-2222-3333-4444-555555555555' },
      mutate: (e) => {
        e.device.install_id = '11111111-2222-3333-4444-555555555555';
        for (const f of e.location.fixes) { f.latitude = 1.3521; f.longitude = 103.8198; }
      },
    });
    assert.equal(jump.res.body.decision, 'SUSPICIOUS');
    assert.ok(jump.res.body.reasons.includes('IMPOSSIBLE_TRAVEL'));
  });
});

describe('dependencies and limits', () => {
  test('IP intelligence outage: the network dimension is skipped, the request still decides', async () => {
    const s = await startTestServer({ overrides: { ipIntel: { lookup: async () => { throw new Error('provider down'); } } } });
    try {
      const { res } = await verifySample(s);
      assert.equal(res.body.decision, 'VERIFIED');
      assert.equal(s.services.metrics.counter('geoverify_dependency_failures_total', { dependency: 'ip_intel' }), 1);
    } finally { await s.close(); }
  });

  test('GPS Hanoi + IP Singapore via VPN is suspicious, not rejected', async () => {
    const s = await startTestServer({ overrides: { ipIntel: { lookup: async () => ({ country: 'SG', latitude: 1.29, longitude: 103.85, accuracyRadiusKm: 20, anonymizer: 'vpn' as const }) } } });
    try {
      const { res } = await verifySample(s);
      assert.equal(res.body.decision, 'SUSPICIOUS');
      assert.deepEqual(res.body.reasons, ['NETWORK_LOCATION_MISMATCH', 'ANONYMIZING_NETWORK']);
    } finally { await s.close(); }
  });

  test('X-Forwarded-For is ignored unless the peer is a trusted proxy', async () => {
    const seen: string[] = [];
    const ipIntel = { lookup: async (ip: string) => { seen.push(ip); return null; } };
    const untrusted = await startTestServer({ overrides: { ipIntel } });
    try {
      const ch = await untrusted.challenge();
      const { b64 } = boundSample('ios-valid.json', ch.body.challenge_id, untrusted.clock.nowMs());
      await untrusted.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: NONE }, { 'x-geoverify-client-key': CLIENT_KEY, 'x-forwarded-for': '203.0.113.9' });
    } finally { await untrusted.close(); }
    const trusted = await startTestServer({ overrides: { ipIntel }, config: { server: { host: '127.0.0.1', port: 0, trustedProxies: ['127.0.0.1'], maxBodyBytes: 65536, metricsEnabled: false } } });
    try {
      const ch = await trusted.challenge();
      const { b64 } = boundSample('ios-valid.json', ch.body.challenge_id, trusted.clock.nowMs());
      await trusted.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: NONE }, { 'x-geoverify-client-key': CLIENT_KEY, 'x-forwarded-for': '198.51.100.7, 203.0.113.9' });
    } finally { await trusted.close(); }
    assert.deepEqual(seen, ['127.0.0.1', '203.0.113.9']);
  });

  test('rate limiting returns 429 with Retry-After, and recovers', async () => {
    const s = await startTestServer({ config: { rateLimits: { challengesPerMinutePerIp: 3, challengesPerMinutePerClientKey: 1000, verificationsPerMinutePerIp: 1000 } } });
    try {
      for (let i = 0; i < 3; i++) assert.equal((await s.challenge()).status, 201);
      const limited = await s.challenge();
      assert.equal(limited.status, 429);
      assert.equal(limited.body.error.code, 'rate_limited');
      assert.equal(limited.headers.get('retry-after'), '20');
      s.clock.advance(20_000);
      assert.equal((await s.challenge()).status, 201);
    } finally { await s.close(); }
  });
});

describe('App Attest end to end', () => {
  test('register a key, verify attested requests, reject replayed and forged assertions', async () => {
    const fx = appAttestFixture({ teamId: TEAM_ID, bundleId: APP_ID, environment: 'development', now: new Date(1_795_700_000_000) });
    const s = await startTestServer({ overrides: { appleRootCa: fx.rootCa } });
    try {
      // Registration
      const reg = await s.challenge({ purpose: 'app_attest_registration' });
      const attestation = fx.attest(registrationHash(reg.body.challenge_id, fromB64url(reg.body.nonce)!, fx.keyId));
      const registered = await s.post('/v1/attestations/apple', { challenge_id: reg.body.challenge_id, key_id: fx.keyId, attestation_object: attestation.toString('base64url') });
      assert.equal(registered.status, 201, JSON.stringify(registered.body));
      const again = await s.post('/v1/attestations/apple', { challenge_id: reg.body.challenge_id, key_id: fx.keyId, attestation_object: attestation.toString('base64url') });
      assert.equal(again.body.error.code, 'challenge_invalid', 'registration challenges are single use too');
      const reg2 = await s.challenge({ purpose: 'app_attest_registration' });
      const dup = await s.post('/v1/attestations/apple', { challenge_id: reg2.body.challenge_id, key_id: fx.keyId, attestation_object: fx.attest(registrationHash(reg2.body.challenge_id, fromB64url(reg2.body.nonce)!, fx.keyId)).toString('base64url') });
      assert.equal(dup.status, 409, 're-registering would reset the counter');

      // Attested verification
      const assertFor = async (counter: number, tamper?: (rh: Buffer) => Buffer) => {
        const ch = await s.challenge({ verification_level: 'high' });
        const { bytes, b64 } = boundSample('ios-valid.json', ch.body.challenge_id, s.clock.nowMs());
        const rh = requestHash(ch.body.challenge_id, fromB64url(ch.body.nonce)!, bytes);
        const assertion = fx.assert(tamper ? tamper(rh) : rh, counter).toString('base64url');
        return { body: { challenge_id: ch.body.challenge_id, evidence: b64, attestation: { provider: 'apple_app_attest', key_id: fx.keyId, assertion } } };
      };
      const ok = await assertFor(1);
      const okRes = await s.post('/v1/verifications', ok.body);
      assert.equal(okRes.body.decision, 'VERIFIED');
      assert.equal(okRes.body.assurance, 'attested');
      assert.equal('attestation_key_registered' in okRes.body, false, 'only sent for an unknown key');

      // The same assertion replayed on a fresh challenge: bound to the old request hash.
      const fresh = await assertFor(2);
      const replayed = await s.post('/v1/verifications', { ...fresh.body, attestation: ok.body.attestation });
      assert.equal(replayed.body.decision, 'REJECTED');
      assert.deepEqual(replayed.body.reasons, ['APP_INTEGRITY_FAILED']);
      assert.equal('attestation_key_registered' in replayed.body, false, 'an invalid assertion is not reported as an unknown key');

      // Invalid nonce: assertion signed over a hash with the wrong nonce.
      const wrongNonce = await assertFor(3, () => requestHash('chl_AAAAAAAAAAAAAAAAAAAAAA', Buffer.alloc(32), Buffer.from('{}')));
      assert.deepEqual((await s.post('/v1/verifications', wrongNonce.body)).body.reasons, ['APP_INTEGRITY_FAILED']);

      // Counter must increase.
      const stale = await assertFor(1);
      assert.deepEqual((await s.post('/v1/verifications', stale.body)).body.reasons, ['APP_INTEGRITY_FAILED']);
      const next = await assertFor(5);
      assert.equal((await s.post('/v1/verifications', next.body)).body.decision, 'VERIFIED');

      // Unregistered key (e.g. the key store was reset): no evidence, not fraud → high level cannot verify,
      // and the response tells the SDK to register a new key.
      const unknown = await assertFor(6);
      (unknown.body.attestation as any).key_id = Buffer.alloc(32, 9).toString('base64');
      const unknownRes = await s.post('/v1/verifications', unknown.body);
      assert.deepEqual(unknownRes.body.reasons, ['ATTESTATION_UNAVAILABLE']);
      assert.equal(unknownRes.body.attestation_key_registered, false);
    } finally { await s.close(); }
  });

  test('registration fails cleanly when App Attest is not configured', async () => {
    const s = await startTestServer();
    try {
      const reg = await s.challenge({ purpose: 'app_attest_registration' });
      const r = await s.post('/v1/attestations/apple', { challenge_id: reg.body.challenge_id, key_id: 'AAAA', attestation_object: 'AAAA' });
      assert.equal(r.status, 503);
      assert.equal(r.body.error.code, 'attestation_not_configured');
    } finally { await s.close(); }
  });
});

describe('Play Integrity end to end', () => {
  test('verdict bound to this request is attested; a token for another request is rejected; Google outage is unavailable', async () => {
    let mode: 'ok' | 'outage' = 'ok';
    let lastHash = '';
    const decoder = {
      async decode(packageName: string, token: string) {
        if (mode === 'outage') {
          const { PlayIntegrityDecodeError } = await import('../src/attestation/google/play-integrity.ts');
          throw new PlayIntegrityDecodeError('down', 'unavailable');
        }
        return {
          requestDetails: { requestPackageName: packageName, requestHash: token, timestampMillis: String(1_795_700_000_000) },
          appIntegrity: { appRecognitionVerdict: 'PLAY_RECOGNIZED', packageName, certificateSha256Digest: [] },
          deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_DEVICE_INTEGRITY'] },
        };
      },
    };
    const s = await startTestServer({ overrides: { playIntegrity: decoder } });
    try {
      const submit = async (tokenFor?: string) => {
        const ch = await s.challenge({ platform: 'android', install_id: ANDROID_INSTALL, verification_level: 'high' });
        const { bytes, b64 } = boundSample('android-valid.json', ch.body.challenge_id, s.clock.nowMs());
        lastHash = requestHash(ch.body.challenge_id, fromB64url(ch.body.nonce)!, bytes).toString('base64url');
        // The fake decoder echoes the token as the request hash, like a real token bound to it.
        return s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: { provider: 'play_integrity', token: tokenFor ?? lastHash } });
      };
      const ok = await submit();
      assert.equal(ok.body.decision, 'VERIFIED');
      assert.equal(ok.body.assurance, 'attested');
      const other = await submit('7bsyfVP8EnjTP9kqD-SbXCQTeGW7o-WcoN1J5ZzwWxE');
      assert.deepEqual(other.body.reasons, ['APP_INTEGRITY_FAILED']);
      mode = 'outage';
      const down = await submit();
      assert.deepEqual(down.body.reasons, ['ATTESTATION_UNAVAILABLE'], 'outage at high level: unable, never rejected');
      const wrongProvider = await (async () => {
        const ch = await s.challenge();
        const { b64 } = boundSample('ios-valid.json', ch.body.challenge_id, s.clock.nowMs());
        return s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: { provider: 'play_integrity', token: 'x' } });
      })();
      assert.deepEqual(wrongProvider.body.reasons, ['APP_INTEGRITY_FAILED'], 'Play Integrity on an iOS challenge');
    } finally { await s.close(); }
  });
});

/** A verification on `install` (any tenant via `key`), optionally with context/subject and a fix moved elsewhere. */
async function submitFor(s: Server, install: string, o: { key?: string; fields?: Record<string, unknown>; at?: [number, number]; attestation?: unknown } = {}) {
  const headers = { 'x-geoverify-client-key': o.key ?? CLIENT_KEY };
  const ch = await s.challenge({ install_id: install, ...o.fields }, headers);
  assert.equal(ch.status, 201, JSON.stringify(ch.body));
  const { b64 } = boundSample('ios-valid.json', ch.body.challenge_id, s.clock.nowMs(), (e) => {
    e.device.install_id = install;
    if (o.at) for (const f of e.location.fixes) { f.latitude = o.at[0]; f.longitude = o.at[1]; }
  });
  return s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: o.attestation ?? NONE }, headers);
}

/** The customer backend registers a context with the account it belongs to (secret key). */
async function bind(s: Server, context: string, subject: string): Promise<{ context: string; subject: string }> {
  const res = await s.post('/v1/verification-contexts', { context, subject }, { authorization: `Bearer ${SECRET_KEY}` });
  assert.equal(res.status, 201, JSON.stringify(res.body));
  return { context, subject };
}

const claimsOf = (s: Server, token: string) => verifyDecisionToken(token, s.services.signer.jwks(), Math.floor(s.clock.nowMs() / 1000))!;
const signalsOf = async (s: Server, id: string): Promise<string[]> =>
  (await s.get(`/v1/verifications/${id}`, { authorization: `Bearer ${SECRET_KEY}` })).body.signals.map((sig: any) => sig.rule);

describe('threat-model fixes (docs/threat-model.md)', () => {
  let s: Server;
  before(async () => { s = await startTestServer(); });
  after(() => s.close());

  test('T1: by default an unattested result is at best SUSPICIOUS', async () => {
    const res = await submitFor(s, 'a1a1a1a1-0000-4000-8000-000000000001', { key: GAMMA_CLIENT_KEY, fields: { context: 'sess-t1' } });
    assert.equal(res.body.decision, 'SUSPICIOUS');
    assert.deepEqual(res.body.reasons, ['ATTESTATION_UNAVAILABLE']);
    assert.equal(claimsOf(s, res.body.decision_token).asr, 'unattested');
  });

  test('T2: the effective level is in the response and the token; an app minimum cannot be lowered', async () => {
    const std = await submitFor(s, 'a1a1a1a1-0000-4000-8000-000000000002');
    assert.equal(std.body.verification_level, 'standard');
    assert.equal(claimsOf(s, std.body.decision_token).lvl, 'standard');
    const beta = await submitFor(s, 'a1a1a1a1-0000-4000-8000-000000000003', { key: OTHER_CLIENT_KEY, fields: { verification_level: 'standard' } });
    assert.equal(beta.body.verification_level, 'high', 'tenant minimum');
    assert.equal(claimsOf(s, beta.body.decision_token).lvl, 'high');
    const pinned = await s.challenge({ app_id: HIGH_APP_ID, verification_level: 'standard', context: 'sess-t2' }, { 'x-geoverify-client-key': GAMMA_CLIENT_KEY });
    assert.equal(pinned.body.policy.verification_level, 'high', 'app minimum');
    const unknown = await s.post('/v1/verifications', { challenge_id: 'chl_AAAAAAAAAAAAAAAAAAAAAA', evidence: 'e30', attestation: NONE });
    assert.equal(unknown.body.verification_level, null);
    assert.equal(claimsOf(s, unknown.body.decision_token).lvl, null);
  });

  test('T3: context and subject are validated, echoed as ctx/subj and kept on the record', async () => {
    const res = await submitFor(s, 'a1a1a1a1-0000-4000-8000-000000000004', { fields: { context: 'sess_9f2c:checkout-1', subject: 'u.HMAC~abc-123' } });
    assert.equal(res.body.decision, 'VERIFIED');
    const claims = claimsOf(s, res.body.decision_token);
    assert.equal(claims.ctx, 'sess_9f2c:checkout-1');
    assert.equal(claims.subj, 'u.HMAC~abc-123');
    const record = await s.get(`/v1/verifications/${res.body.verification_id}`, { authorization: `Bearer ${SECRET_KEY}` });
    assert.equal(record.body.context, 'sess_9f2c:checkout-1');
    assert.equal(record.body.subject, 'u.HMAC~abc-123');
    assert.equal('context' in res.body, false, 'the device response does not repeat them');

    const plain = await submitFor(s, 'a1a1a1a1-0000-4000-8000-000000000005');
    assert.equal(claimsOf(s, plain.body.decision_token).ctx, null);
    assert.equal(claimsOf(s, plain.body.decision_token).subj, null);

    for (const bad of ['', 'has space', 'x'.repeat(129), 'a/b', 'é', 42, true]) {
      for (const field of ['context', 'subject']) {
        const r = await s.challenge({ [field]: bad });
        assert.equal(r.status, 400, `${field}=${JSON.stringify(bad)}`);
        assert.equal(r.body.error.code, 'invalid_request');
      }
    }
    assert.equal((await s.challenge({ context: 'x'.repeat(128) })).status, 201);
    assert.equal((await s.challenge({ purpose: 'app_attest_registration', context: 'sess-1' })).status, 400, 'verification challenges only');
  });

  test('T3: a tenant that requires a context refuses challenges without one', async () => {
    const gamma = { 'x-geoverify-client-key': GAMMA_CLIENT_KEY };
    const missing = await s.challenge({}, gamma);
    assert.equal(missing.status, 400);
    assert.equal(missing.body.error.code, 'context_required');
    assert.equal((await s.challenge({ context: 'sess-ok' }, gamma)).status, 201);
    assert.equal((await s.challenge({ purpose: 'app_attest_registration' }, gamma)).status, 201, 'registration needs none');
  });

  test('T5: history follows a registered account across install IDs', async () => {
    const first = await submitFor(s, 'b2b2b2b2-0000-4000-8000-000000000001', { fields: await bind(s, 'ctx-travel-1', 'acct-travel') });
    assert.equal(first.body.decision, 'VERIFIED');
    s.clock.advance(5000);
    const rotated = await submitFor(s, 'b2b2b2b2-0000-4000-8000-000000000002', { fields: await bind(s, 'ctx-travel-2', 'acct-travel'), at: [1.3521, 103.8198] });
    assert.ok(rotated.body.reasons.includes('IMPOSSIBLE_TRAVEL'), JSON.stringify(rotated.body.reasons));
    s.clock.advance(5000);
    const stranger = await submitFor(s, 'b2b2b2b2-0000-4000-8000-000000000003', { at: [1.3521, 103.8198] });
    assert.equal(stranger.body.reasons.includes('IMPOSSIBLE_TRAVEL'), false, 'no account: no shared history');
  });

  test('T5: a subject the app names on its own neither writes nor reads account history', async () => {
    // An attacker who knows the victim's handle verifies far away under it...
    const attacker = await submitFor(s, 'b2b2b2b2-0000-4000-8000-000000000011', { fields: { subject: 'acct-victim' }, at: [1.3521, 103.8198] });
    assert.equal(attacker.body.decision, 'VERIFIED');
    assert.equal(claimsOf(s, attacker.body.decision_token).subj, 'acct-victim', 'still echoed for the customer to check');
    s.clock.advance(5000);
    // ...and the victim's next genuine verification is not affected.
    const victim = await submitFor(s, 'b2b2b2b2-0000-4000-8000-000000000012', { fields: await bind(s, 'ctx-victim-1', 'acct-victim') });
    assert.deepEqual(victim.body.reasons, []);
    assert.equal(victim.body.decision, 'VERIFIED');
  });

  test('POST /v1/verification-contexts: secret key, fresh contexts, first install wins', async () => {
    const noAuth = await s.post('/v1/verification-contexts', { context: 'ctx-auth', subject: 'acct-1' });
    assert.equal(noAuth.status, 401);
    await bind(s, 'ctx-once', 'acct-1');
    const again = await s.post('/v1/verification-contexts', { context: 'ctx-once', subject: 'acct-1' }, { authorization: `Bearer ${SECRET_KEY}` });
    assert.equal(again.status, 409);
    assert.equal(again.body.error.code, 'context_already_registered');
    const bad = await s.post('/v1/verification-contexts', { context: 'has space', subject: 'acct-1' }, { authorization: `Bearer ${SECRET_KEY}` });
    assert.equal(bad.status, 400);

    const mismatch = await s.challenge({ install_id: 'b2b2b2b2-0000-4000-8000-000000000021', context: 'ctx-once', subject: 'acct-2' });
    assert.equal(mismatch.status, 400);
    assert.equal(mismatch.body.error.code, 'subject_mismatch');
    const retry = await s.challenge({ install_id: 'b2b2b2b2-0000-4000-8000-000000000021', context: 'ctx-once' });
    assert.equal(retry.status, 201, 'the same install may use it again (SDK retry)');
    const other = await s.challenge({ install_id: 'b2b2b2b2-0000-4000-8000-000000000022', context: 'ctx-once' });
    assert.equal(other.status, 409);
    assert.equal(other.body.error.code, 'context_already_used');
    const v = await submitFor(s, 'b2b2b2b2-0000-4000-8000-000000000021', { fields: { context: 'ctx-once' } });
    assert.equal(claimsOf(s, v.body.decision_token).subj, 'acct-1', 'the registered subject');
    s.clock.advance(11 * 60_000);
    const late = await s.challenge({ install_id: 'b2b2b2b2-0000-4000-8000-000000000023', context: 'ctx-once' });
    assert.equal(late.status, 201, 'expired: an ordinary unregistered context again');
  });
});

describe('threat-model fixes: attestation downgrade (T1)', () => {
  test('an install or account that attested before is suspicious when it stops attesting', async () => {
    const fx = appAttestFixture({ teamId: TEAM_ID, bundleId: APP_ID, environment: 'development', now: new Date(T0) });
    const s = await startTestServer({ overrides: { appleRootCa: fx.rootCa } });
    const attestedInstall = 'c3c3c3c3-0000-4000-8000-000000000001';
    try {
      const reg = await s.challenge({ purpose: 'app_attest_registration', install_id: attestedInstall });
      const attestation = fx.attest(registrationHash(reg.body.challenge_id, fromB64url(reg.body.nonce)!, fx.keyId));
      assert.equal((await s.post('/v1/attestations/apple', { challenge_id: reg.body.challenge_id, key_id: fx.keyId, attestation_object: attestation.toString('base64url') })).status, 201);

      // Registered, never verified yet: already counts as an install that can attest.
      const stripped = await submitFor(s, attestedInstall);
      assert.equal(stripped.body.decision, 'SUSPICIOUS');
      assert.deepEqual(stripped.body.reasons, ['ATTESTATION_UNAVAILABLE']);
      assert.ok((await signalsOf(s, stripped.body.verification_id)).includes('attestation.downgrade'));

      // An attested verification for an account, then the same account from a fresh install without attestation.
      const ch = await s.challenge({ install_id: attestedInstall, ...(await bind(s, 'ctx-dg-1', 'acct-dg')) });
      const { bytes, b64 } = boundSample('ios-valid.json', ch.body.challenge_id, s.clock.nowMs(), (e) => { e.device.install_id = attestedInstall; });
      const assertion = fx.assert(requestHash(ch.body.challenge_id, fromB64url(ch.body.nonce)!, bytes), 1).toString('base64url');
      const attested = await s.post('/v1/verifications', { challenge_id: ch.body.challenge_id, evidence: b64, attestation: { provider: 'apple_app_attest', key_id: fx.keyId, assertion } });
      assert.equal(attested.body.decision, 'VERIFIED');
      const otherInstall = await submitFor(s, 'c3c3c3c3-0000-4000-8000-000000000002', { fields: await bind(s, 'ctx-dg-2', 'acct-dg') });
      assert.equal(otherInstall.body.decision, 'SUSPICIOUS');
      assert.ok((await signalsOf(s, otherInstall.body.verification_id)).includes('attestation.downgrade'));

      // Neither install nor account ever attested: the tenant allows unattested results.
      assert.equal((await submitFor(s, 'c3c3c3c3-0000-4000-8000-000000000003', { fields: { subject: 'acct-new' } })).body.decision, 'VERIFIED');
    } finally { await s.close(); }
  });
});

describe('threat-model fixes: limits (T4, T6)', () => {
  test('per-install challenge limit; no tenant-wide valve unless configured', async () => {
    const s = await startTestServer({ config: { rateLimits: { challengesPerMinutePerInstall: 2 } } });
    try {
      assert.equal(s.services.limits.challengesPerClientKey, null);
      const install = 'd4d4d4d4-0000-4000-8000-000000000001';
      assert.equal((await s.challenge({ install_id: install })).status, 201);
      assert.equal((await s.challenge({ install_id: install.toUpperCase() })).status, 201);
      const limited = await s.challenge({ install_id: install });
      assert.equal(limited.status, 429, 'install IDs are case-insensitive');
      assert.equal((await s.challenge({ install_id: 'd4d4d4d4-0000-4000-8000-000000000002' })).status, 201);
    } finally { await s.close(); }
  });

  test('App Attest key registrations are capped per IP per day', async () => {
    const s = await startTestServer({ config: { rateLimits: { appAttestRegistrationsPerDayPerIp: 2 } } });
    try {
      const attempt = () => s.post('/v1/attestations/apple', { challenge_id: 'chl_AAAAAAAAAAAAAAAAAAAAAA', key_id: 'AAAA', attestation_object: 'AAAA' });
      assert.notEqual((await attempt()).status, 429);
      assert.notEqual((await attempt()).status, 429);
      const limited = await attempt();
      assert.equal(limited.status, 429);
      assert.ok(Number(limited.headers.get('retry-after')) > 600, 'refills over the day, not the minute');
      s.clock.advance(24 * 3600_000);
      assert.notEqual((await attempt()).status, 429);
    } finally { await s.close(); }
  });
});

describe('observability', () => {
  test('metrics are aggregate counts with no identifiers', async () => {
    const s = await startTestServer({ config: { server: { host: '127.0.0.1', port: 0, trustedProxies: [], maxBodyBytes: 65536, metricsEnabled: true } } });
    try {
      await verifySample(s);
      const res = await fetch(`${s.base}/metrics`);
      const text = await res.text();
      assert.match(text, /geoverify_verifications_total\{decision="VERIFIED",platform="ios"\} 1/);
      assert.match(text, /geoverify_verification_latency_ms_count 1/);
      assert.doesNotMatch(text, /127\.0\.0\.1|chl_|ver_|21\.02/);
    } finally { await s.close(); }
  });
});
