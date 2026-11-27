import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { buildConfig, loadConfig, type TenantApp } from '../src/config.ts';
import type { LogFields } from '../src/observability/log.ts';
import { createServices } from '../src/services.ts';
import { testTenants } from './helpers/server.ts';

const withApple = (apple: Partial<NonNullable<TenantApp['apple']>>) => {
  const tenants = testTenants();
  const ios = tenants[0]!.apps.find((a) => a.platform === 'ios')!;
  ios.apple = { ...ios.apple!, ...apple };
  return tenants;
};

test('config: DeviceCheck key and flag are validated', () => {
  const ok = { deviceCheckKey: { keyId: 'KEY1234567', privateKeyPath: '/x.p8' } };
  assert.doesNotThrow(() => buildConfig({ tenants: withApple({ ...ok, deviceCheckFlag: { bit: 1, expireAfterMonths: 3 } }) }));
  assert.throws(() => buildConfig({ tenants: withApple({ deviceCheckKey: { keyId: 'short', privateKeyPath: '/x.p8' } }) }), /10-character keyId/);
  assert.throws(() => buildConfig({ tenants: withApple({ deviceCheckFlag: { bit: 0 } }) }), /requires apple.deviceCheckKey/);
  assert.throws(() => buildConfig({ tenants: withApple({ ...ok, deviceCheckFlag: { bit: 2 as 0 } }) }), /bit must be 0 or 1/);
  assert.throws(() => buildConfig({ tenants: withApple({ ...ok, deviceCheckFlag: { bit: 0, expireAfterMonths: 0 } }) }), /expireAfterMonths/);
});

test('config: key paths resolve against the config file; keys load at startup', () => {
  const dir = mkdtempSync(join(tmpdir(), 'geoverify-config-'));
  try {
    const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    writeFileSync(join(dir, 'AuthKey_KEY1234567.p8'), privateKey.export({ type: 'pkcs8', format: 'pem' }));
    const tenants = withApple({ deviceCheckKey: { keyId: 'KEY1234567', privateKeyPath: 'AuthKey_KEY1234567.p8' }, deviceCheckFlag: { bit: 0 } });
    writeFileSync(join(dir, 'config.json'), JSON.stringify({ tenants }));
    const config = loadConfig(join(dir, 'config.json'));
    const app = config.tenants[0]!.apps.find((a) => a.platform === 'ios')!;
    assert.equal(app.apple?.deviceCheckKey?.privateKeyPath, join(dir, 'AuthKey_KEY1234567.p8'));

    const warnings: [string, LogFields | undefined][] = [];
    const logger = { info() {}, error() {}, warn: (event: string, fields?: LogFields) => { warnings.push([event, fields]); } };
    const services = createServices(config, { logger, appleRootCa: null, playIntegrity: null });
    assert.ok(services.deviceCheck, 'DeviceCheck flags are on');
    assert.equal(services.riskMetric, null, 'no Apple Root CA - G3: no risk metric');
    assert.ok(warnings.some(([e]) => e === 'app_attest_risk_metric_disabled'));

    writeFileSync(join(dir, 'AuthKey_KEY1234567.p8'), 'not a key');
    assert.throws(() => createServices(loadConfig(join(dir, 'config.json')), { logger, appleRootCa: null, playIntegrity: null }), 'a bad key fails at startup');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
