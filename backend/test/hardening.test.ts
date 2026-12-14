import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { buildConfig, loadConfig, type ConfigInput } from '../src/config.ts';
import { addressKey, expandIpv6 } from '../src/ratelimit/keys.ts';
import { TokenBucketLimiter } from '../src/ratelimit/token-bucket.ts';
import { productionPreflight } from '../src/security/preflight.ts';
import { InMemoryVerificationStore } from '../src/verification/store.ts';
import { testTenants } from './helpers/server.ts';

// docs/threat-model.md T4, T8, T11.

test('rate-limit keys: IPv4 as is, IPv6 by /64 whatever the notation', () => {
  assert.equal(addressKey('198.51.100.7'), 'ip:198.51.100.7');
  assert.equal(addressKey(null), 'ip:unknown');
  const a = addressKey('2001:db8:85a3:12::1');
  assert.equal(a, 'ip6:2001:db8:85a3:12::/64');
  assert.equal(addressKey('2001:0db8:85a3:0012:ffff:ffff:ffff:ffff'), a, 'any interface ID in the /64');
  assert.equal(addressKey('2001:DB8:85A3:12:0:0:0:2'), a, 'case and zero compression');
  assert.equal(addressKey('2001:db8:85a3:12::1%en0'), a, 'zone ID');
  assert.notEqual(addressKey('2001:db8:85a3:13::1'), a, 'another /64');
  assert.equal(addressKey('::1'), 'ip6:0:0:0:0::/64');
  assert.deepEqual(expandIpv6('::ffff:192.0.2.1'), ['0', '0', '0', '0', '0', 'ffff', 'c000', '201']);
  assert.deepEqual(expandIpv6('64:ff9b::192.0.2.1'), ['64', 'ff9b', '0', '0', '0', '0', 'c000', '201']);
  assert.equal(expandIpv6('not-an-ip'), null);
  assert.equal(expandIpv6('198.51.100.7'), null);
});

test('rate limiter keeps at most maxKeys buckets, dropping the least recently used', () => {
  const limiter = new TokenBucketLimiter({ perMinute: 1, maxKeys: 3 });
  for (const k of ['a', 'b', 'c']) assert.equal(limiter.take(k, 0).allowed, true);
  assert.equal(limiter.take('a', 1).allowed, false, 'a is now the most recent');
  assert.equal(limiter.take('d', 2).allowed, true);
  assert.equal(limiter.size, 3);
  assert.equal(limiter.take('a', 3).allowed, false, 'a survived the eviction of b');
  assert.equal(limiter.take('b', 3).allowed, true, 'b was evicted, so it starts full');
});

test('rate limiter supports per-day rates', () => {
  const limiter = new TokenBucketLimiter({ perMinute: 2 / 1440, burst: 2 });
  assert.equal(limiter.take('ip', 0).allowed, true);
  assert.equal(limiter.take('ip', 0).allowed, true);
  const denied = limiter.take('ip', 0);
  assert.equal(denied.allowed, false);
  assert.ok(!denied.allowed && denied.retryAfterMs > 11 * 3600_000);
  assert.equal(limiter.take('ip', 12 * 3600_000 + 1).allowed, true);
});

const valid = (patch: Partial<ConfigInput> = {}): ConfigInput => ({ tenants: testTenants(), ...patch });

test('config: rate limits, app minimum levels and requireContext are validated', () => {
  assert.throws(() => buildConfig(valid({ rateLimits: { challengesPerMinutePerIp: -1 } })), /challengesPerMinutePerIp/);
  assert.throws(() => buildConfig(valid({ rateLimits: { verificationsPerMinutePerIp: 0 } })), /verificationsPerMinutePerIp must be > 0/);
  assert.equal(buildConfig(valid({ rateLimits: { challengesPerMinutePerClientKey: 0 } })).rateLimits.challengesPerMinutePerClientKey, 0, '0 turns the valve off');
  const tenants = testTenants();
  tenants[0]!.apps[0]!.minimumLevel = 'max' as never;
  assert.throws(() => buildConfig({ tenants }), /minimumLevel must be standard or high/);
  const t2 = testTenants();
  t2[0]!.requireContext = 'yes' as never;
  assert.throws(() => buildConfig({ tenants: t2 }), /requireContext must be a boolean/);
  assert.throws(() => buildConfig(valid({ server: { maxConnections: 0 } })), /maxConnections/);
  const defaults = buildConfig(valid());
  assert.equal(defaults.rateLimits.challengesPerMinutePerClientKey, 0);
  assert.equal(defaults.rateLimits.challengesPerMinutePerInstall, 10);
  assert.equal(defaults.server.maxConnections, 10_000);
  assert.equal(defaults.retention.attestedSubjectsMs, 90 * 24 * 3600_000);
});

test('production preflight refuses the development configuration', () => {
  const dev = loadConfig(fileURLToPath(new URL('../config/dev.json', import.meta.url)));
  const { problems, warnings } = productionPreflight(dev);
  const all = problems.join('\n');
  for (const expected of [/signingKeyPath/, /TLS/, /metricsEnabled/, /static/, /test client key pk_test_localdev/, /apple.environment "development"/, /certificateSha256Digests is empty/]) {
    assert.match(all, expected);
  }
  assert.ok(warnings.some((w) => /tenant demo: unattested "allow" at standard/.test(w)), 'a tenant may opt out of T1, but it is called out');
  assert.ok(warnings.some((w) => /tenant demo: requireContext is off/.test(w)));
});

test('production preflight passes a production-shaped configuration, with warnings only', () => {
  const tenants = testTenants().map((t) => ({
    ...t,
    clientKeys: t.clientKeys.map((k) => k.replace('pk_test_', 'pk_live_')),
    policyOverrides: {},
    apps: t.apps.map((a) => a.platform === 'ios'
      ? { ...a, apple: { ...a.apple!, environment: 'production' as const } }
      : { ...a, android: { certificateSha256Digests: ['AB:CD'] } }),
  }));
  const config = buildConfig({
    tenants,
    signingKeyPath: '/etc/geoverify/signing.pem',
    server: { trustedProxies: ['10.0.0.1'] },
    ipIntel: { provider: 'none' },
  });
  const { problems, warnings } = productionPreflight(config);
  assert.deepEqual(problems, []);
  assert.ok(warnings.some((w) => /network rules/.test(w)));
  assert.equal(warnings.some((w) => /unattested "allow"/.test(w)), false);
  assert.ok(warnings.some((w) => /in memory/.test(w)));
});

test('the verification record store stays bounded whatever the request rate (T17)', async () => {
  const store = new InMemoryVerificationStore({ retentionMs: 86_400_000, maxRecords: 3 });
  const record = (i: number) => ({
    id: `ver_${i}`, tenantId: 't', challengeId: `chl_${i}`, fingerprint: `f${i}`, platform: 'ios', appId: 'a', context: null, subject: null,
    score: 0, signals: [], attestationProvider: 'none', response: { evaluated_at_ms: i },
  }) as never;
  for (let i = 1; i <= 5; i++) await store.put(record(i));
  assert.equal(await store.get('ver_2'), null, 'oldest records go first');
  assert.equal(await store.byChallenge('chl_1'), null);
  assert.ok(await store.get('ver_5'));
  assert.ok(await store.byChallenge('chl_3'));
});
