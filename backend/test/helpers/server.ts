import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createHandler } from '../../src/app.ts';
import { buildConfig, type ConfigInput, type Tenant } from '../../src/config.ts';
import { silentLogger } from '../../src/observability/log.ts';
import { createServices, type ServiceOverrides } from '../../src/services.ts';
import { ManualClock } from './clock.ts';

export const T0 = 1_795_700_000_000;
export const CLIENT_KEY = 'pk_test_alpha';
export const OTHER_CLIENT_KEY = 'pk_test_beta';
export const GAMMA_CLIENT_KEY = 'pk_test_gamma';
export const SECRET_KEY = 'sk_test_alpha_secret';
export const BETA_SECRET_KEY = 'sk_test_beta_secret';
export const TEAM_ID = 'ABCDE12345';
export const APP_ID = 'com.example.geoapp';
/** Gamma's second iOS app, pinned to `high` (TenantApp.minimumLevel). */
export const HIGH_APP_ID = 'com.example.geoapp.vault';

export function testTenants(): Tenant[] {
  const hash = createHash('sha256').update(SECRET_KEY).digest('hex');
  const betaHash = createHash('sha256').update(BETA_SECRET_KEY).digest('hex');
  const apps: Tenant['apps'] = [
    { platform: 'ios', appId: APP_ID, apple: { teamId: TEAM_ID, environment: 'development' } },
    { platform: 'android', appId: APP_ID, android: { certificateSha256Digests: [] } },
  ];
  return [
    // The API tests submit without attestation (no Apple or Google here), so alpha allows unattested
    // results at standard. The default (T1) is covered by tenant gamma.
    { id: 'alpha', name: 'Alpha', clientKeys: [CLIENT_KEY], secretKeySha256: [hash], minimumLevel: 'standard', apps, policyOverrides: { standard: { unattested: 'allow' } } },
    { id: 'beta', name: 'Beta', clientKeys: [OTHER_CLIENT_KEY], secretKeySha256: [betaHash], minimumLevel: 'high', apps },
    // Default policies, a backend-issued context on every verification, and an app pinned to high.
    {
      id: 'gamma', name: 'Gamma', clientKeys: [GAMMA_CLIENT_KEY], secretKeySha256: [], minimumLevel: 'standard', requireContext: true,
      apps: [...apps, { platform: 'ios', appId: HIGH_APP_ID, apple: { teamId: TEAM_ID, environment: 'development' }, minimumLevel: 'high' }],
    },
  ];
}

export async function startTestServer(options: { overrides?: ServiceOverrides; config?: Partial<ConfigInput> } = {}) {
  const clock = new ManualClock(T0);
  const config = buildConfig({
    tenants: testTenants(),
    rateLimits: {
      challengesPerMinutePerIp: 1000, challengesPerMinutePerClientKey: 1000, challengesPerMinutePerInstall: 1000,
      verificationsPerMinutePerIp: 1000, appAttestRegistrationsPerDayPerIp: 1000,
    },
    ipIntel: { provider: 'static', ranges: [{ cidr: '127.0.0.1/32', country: 'VN', latitude: 21.03, longitude: 105.85, accuracyRadiusKm: 50, anonymizer: null }] },
    ...options.config,
  });
  const services = createServices(config, { clock, logger: silentLogger, appleRootCa: null, playIntegrity: null, ...options.overrides });
  const server = createServer(createHandler(services)).listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

  const call = async (method: string, path: string, body?: unknown, headers: Record<string, string> = { 'x-geoverify-client-key': CLIENT_KEY }) => {
    const res = await fetch(`${base}${path}`, {
      method,
      headers: { 'content-type': 'application/json', ...headers },
      body: body === undefined ? null : typeof body === 'string' ? body : JSON.stringify(body),
    });
    const text = await res.text();
    return { status: res.status, headers: res.headers, body: text ? JSON.parse(text) : null };
  };

  return {
    base, clock, services,
    post: (path: string, body: unknown, headers?: Record<string, string>) => call('POST', path, body, headers),
    get: (path: string, headers?: Record<string, string>) => call('GET', path, undefined, headers),
    async challenge(fields: Record<string, unknown> = {}, headers?: Record<string, string>) {
      return call('POST', '/v1/challenges', { platform: 'ios', app_id: APP_ID, install_id: '4f9c2b8e-3a51-4d0e-9a57-2f1b0c7d5e61', sdk_version: '0.1.0', ...fields }, headers);
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
