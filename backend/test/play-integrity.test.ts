import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { evaluatePlayIntegrity, GoogleApiPlayIntegrityDecoder, PlayIntegrityDecodeError, type PlayIntegrityPayload } from '../src/attestation/google/play-integrity.ts';

const NOW = 1_795_700_000_000;
const expect = { packageName: 'com.example.geoapp', requestHash: 'ePjUFp1smg7sCyrYdKWcIZCzjdMbcT3R6OinabQQdec', nowMs: NOW, maxTokenAgeMs: 180_000, certificateDigests: [] as string[] };
const payload = (patch: (p: any) => void = () => {}): PlayIntegrityPayload => {
  const p: any = {
    requestDetails: { requestPackageName: 'com.example.geoapp', requestHash: expect.requestHash, timestampMillis: String(NOW - 2000) },
    appIntegrity: { appRecognitionVerdict: 'PLAY_RECOGNIZED', packageName: 'com.example.geoapp', certificateSha256Digest: ['abc123'], versionCode: '42' },
    deviceIntegrity: { deviceRecognitionVerdict: ['MEETS_DEVICE_INTEGRITY', 'MEETS_BASIC_INTEGRITY'] },
    accountDetails: { appLicensingVerdict: 'LICENSED' },
  };
  patch(p);
  return p;
};

test('Play Integrity: recognised app on a certified device is valid with device tier', () => {
  assert.deepEqual(evaluatePlayIntegrity(payload(), expect), { status: 'valid', provider: 'play_integrity', deviceTier: 'device', play: { licensing: 'LICENSED' } });
  const strong = evaluatePlayIntegrity(payload((p) => p.deviceIntegrity.deviceRecognitionVerdict.unshift('MEETS_STRONG_INTEGRITY')), expect);
  assert.equal(strong.status === 'valid' && strong.deviceTier, 'strong');
  const none = evaluatePlayIntegrity(payload((p) => { p.deviceIntegrity = {}; }), expect);
  assert.equal(none.status === 'valid' && none.deviceTier, 'none');
});

const invalid: [string, (p: any) => void, Partial<typeof expect>?, string?][] = [
  ['request hash bound to another request', (p) => { p.requestDetails.requestHash = 'AAAA'; }, undefined, 'request_hash_mismatch'],
  ['token requested by another package', (p) => { p.requestDetails.requestPackageName = 'com.evil'; }, undefined, 'request_package_mismatch'],
  ['stale token (replay)', (p) => { p.requestDetails.timestampMillis = String(NOW - 600_000); }, undefined, 'token_stale'],
  ['token from the future', (p) => { p.requestDetails.timestampMillis = String(NOW + 120_000); }, undefined, 'token_stale'],
  ['repackaged app', (p) => { p.appIntegrity.appRecognitionVerdict = 'UNRECOGNIZED_VERSION'; }, undefined, 'app_unrecognized'],
  ['signing certificate not allowed', () => {}, { certificateDigests: ['other'] }, 'certificate_mismatch'],
];
for (const [name, patch, exp, detail] of invalid) {
  test(`Play Integrity invalid: ${name}`, () => {
    const r = evaluatePlayIntegrity(payload(patch), { ...expect, ...exp });
    assert.equal(r.status, 'invalid');
    if (r.status === 'invalid') assert.equal(r.detail, detail);
  });
}

test('Play Integrity: UNEVALUATED app is missing evidence, not fraud, and keeps the device tier', () => {
  const r = evaluatePlayIntegrity(payload((p) => { p.appIntegrity = { appRecognitionVerdict: 'UNEVALUATED' }; p.deviceIntegrity = { deviceRecognitionVerdict: ['MEETS_BASIC_INTEGRITY'] }; }), expect);
  assert.deepEqual(r, { status: 'unavailable', provider: 'play_integrity', reason: 'app_unevaluated', deviceTier: 'basic', play: { licensing: 'LICENSED' } });
});

test('Play Integrity: environment, activity and licensing verdicts are kept for the risk engine (T7)', () => {
  const r = evaluatePlayIntegrity(payload((p) => {
    p.deviceIntegrity.recentDeviceActivity = { deviceActivityLevel: 'LEVEL_4' };
    p.environmentDetails = { playProtectVerdict: 'HIGH_RISK', appAccessRiskVerdict: { appsDetected: ['KNOWN_INSTALLED', 'UNKNOWN_CONTROLLING', 42] } };
    p.accountDetails.appLicensingVerdict = 'UNLICENSED';
  }), expect);
  assert.equal(r.status, 'valid');
  assert.deepEqual(r.status === 'valid' && r.play, {
    activityLevel: 'LEVEL_4', playProtect: 'HIGH_RISK', appsDetected: ['KNOWN_INSTALLED', 'UNKNOWN_CONTROLLING'], licensing: 'UNLICENSED',
  });
  // Absent fields stay absent.
  const bare = evaluatePlayIntegrity(payload((p) => { delete p.accountDetails; }), expect);
  assert.deepEqual(bare, { status: 'valid', provider: 'play_integrity', deviceTier: 'device' });
});

test('Google API decoder: OAuth JWT bearer flow, then decodeIntegrityToken', async () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const calls: { url: string; init: RequestInit }[] = [];
  const fakeFetch = (async (url: string, init: RequestInit) => {
    calls.push({ url, init });
    if (url.includes('oauth2')) return new Response(JSON.stringify({ access_token: 'at-1', expires_in: 3600 }));
    return new Response(JSON.stringify({ tokenPayloadExternal: payload() }));
  }) as typeof fetch;
  const decoder = new GoogleApiPlayIntegrityDecoder({ client_email: 'svc@example.iam.gserviceaccount.com', private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() }, fakeFetch);
  const decoded = await decoder.decode('com.example.geoapp', 'token');
  await decoder.decode('com.example.geoapp', 'token');
  assert.equal(decoded.appIntegrity?.appRecognitionVerdict, 'PLAY_RECOGNIZED');
  assert.equal(calls.filter((c) => c.url.includes('oauth2')).length, 1, 'access token is cached');
  assert.match(calls[1]!.url, /playintegrity\.googleapis\.com\/v1\/com\.example\.geoapp:decodeIntegrityToken$/);
  assert.equal((calls[1]!.init.headers as Record<string, string>)['authorization'], 'Bearer at-1');
});

test('Google API decoder: 400 means invalid token, outages mean unavailable', async () => {
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const respond = (status: number) => (async (url: string) =>
    url.includes('oauth2') ? new Response(JSON.stringify({ access_token: 'x' })) : new Response('{}', { status })) as typeof fetch;
  await assert.rejects(new GoogleApiPlayIntegrityDecoder({ client_email: 'a', private_key: pem }, respond(400)).decode('p', 't'),
    (e: unknown) => e instanceof PlayIntegrityDecodeError && e.kind === 'invalid_token');
  await assert.rejects(new GoogleApiPlayIntegrityDecoder({ client_email: 'a', private_key: pem }, respond(503)).decode('p', 't'),
    (e: unknown) => e instanceof PlayIntegrityDecodeError && e.kind === 'unavailable');
  const offline = (async () => { throw new TypeError('fetch failed'); }) as typeof fetch;
  await assert.rejects(new GoogleApiPlayIntegrityDecoder({ client_email: 'a', private_key: pem }, offline).decode('p', 't'),
    (e: unknown) => e instanceof PlayIntegrityDecodeError && e.kind === 'unavailable');
});
