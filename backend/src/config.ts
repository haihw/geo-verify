import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import type { StaticRange } from './network/ip-intel.ts';
import type { Level, Platform } from './protocol/reasons.ts';
import type { PolicyOverrides } from './risk/policy.ts';

/**
 * Server configuration (camelCase JSON; see config/dev.json). Secrets are never stored here in
 * plain text: secret API keys are SHA-256 hashes, and key material is referenced by file path.
 */
export interface TenantApp {
  platform: Platform;
  /** iOS bundle ID or Android package name. */
  appId: string;
  apple?: { teamId: string; environment: 'development' | 'production' };
  android?: { certificateSha256Digests: string[] };
}

export interface Tenant {
  id: string;
  name: string;
  /** Publishable client keys (`pk_…`), shipped inside apps. Not secrets. */
  clientKeys: string[];
  /** SHA-256 hex of secret keys (`sk_…`) for server-to-server calls. */
  secretKeySha256: string[];
  /** Effective level = max(requested, minimumLevel): a client can raise it, never lower it. */
  minimumLevel: Level;
  apps: TenantApp[];
  policyOverrides?: Partial<Record<Level, PolicyOverrides>>;
}

export interface Config {
  server: { host: string; port: number; trustedProxies: string[]; maxBodyBytes: number; metricsEnabled: boolean; tls?: { certPath: string; keyPath: string } };
  challengeTtlMs: number;
  decisionTokenTtlSeconds: number;
  /** PEM, Ed25519 private key. Absent: an ephemeral key is generated (development only). */
  signingKeyPath?: string;
  /** PEM of the Apple App Attestation Root CA. Absent: App Attest registration is unavailable. */
  appleAppAttestRootCaPath?: string;
  /** Google service-account JSON with Play Integrity access. Absent: Play Integrity is unavailable. */
  playIntegrityServiceAccountPath?: string;
  retention: { historyMs: number; verificationRecordsMs: number };
  rateLimits: { challengesPerMinutePerIp: number; challengesPerMinutePerClientKey: number; verificationsPerMinutePerIp: number };
  ipIntel: { provider: 'none' } | { provider: 'static'; ranges: StaticRange[] };
  tenants: Tenant[];
}

export const DEFAULTS: Omit<Config, 'tenants'> = {
  server: { host: '127.0.0.1', port: 8080, trustedProxies: [], maxBodyBytes: 64 * 1024, metricsEnabled: false },
  challengeTtlMs: 120_000,
  decisionTokenTtlSeconds: 600,
  retention: { historyMs: 24 * 3600_000, verificationRecordsMs: 24 * 3600_000 },
  rateLimits: { challengesPerMinutePerIp: 30, challengesPerMinutePerClientKey: 600, verificationsPerMinutePerIp: 30 },
  ipIntel: { provider: 'none' },
};

export function buildConfig(input: Partial<Config> & { tenants: Tenant[] }): Config {
  const config: Config = {
    ...DEFAULTS,
    ...input,
    server: { ...DEFAULTS.server, ...input.server },
    retention: { ...DEFAULTS.retention, ...input.retention },
    rateLimits: { ...DEFAULTS.rateLimits, ...input.rateLimits },
  };
  validate(config);
  return config;
}

/** Loads a config file; relative paths inside it resolve against the file's directory. */
export function loadConfig(path: string): Config {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as Partial<Config> & { tenants: Tenant[] };
  const base = dirname(resolve(path));
  const rel = (p: string | undefined) => (p ? resolve(base, p) : undefined);
  const withPaths = {
    ...raw,
    signingKeyPath: rel(raw.signingKeyPath),
    appleAppAttestRootCaPath: rel(raw.appleAppAttestRootCaPath),
    playIntegrityServiceAccountPath: rel(raw.playIntegrityServiceAccountPath),
  };
  return buildConfig(withPaths);
}

function validate(config: Config): void {
  const problems: string[] = [];
  if (config.challengeTtlMs < 10_000 || config.challengeTtlMs > 600_000) problems.push('challengeTtlMs must be between 10 s and 10 min');
  if (!Array.isArray(config.tenants) || config.tenants.length === 0) problems.push('at least one tenant is required');
  const clientKeys = new Set<string>();
  for (const t of config.tenants ?? []) {
    if (!t.id) problems.push('tenant without id');
    for (const k of t.clientKeys ?? []) {
      if (!/^pk_[A-Za-z0-9_]{8,}$/.test(k)) problems.push(`tenant ${t.id}: client key ${k} must look like pk_…`);
      if (clientKeys.has(k)) problems.push(`client key ${k} is used by two tenants`);
      clientKeys.add(k);
    }
    for (const h of t.secretKeySha256 ?? []) if (!/^[0-9a-f]{64}$/.test(h)) problems.push(`tenant ${t.id}: secretKeySha256 entries must be 64 hex chars`);
    if (t.minimumLevel !== 'standard' && t.minimumLevel !== 'high') problems.push(`tenant ${t.id}: minimumLevel must be standard or high`);
    for (const app of t.apps ?? []) {
      if (app.platform === 'ios' && app.apple && !/^[A-Z0-9]{10}$/.test(app.apple.teamId)) problems.push(`tenant ${t.id}: apple.teamId must be a 10-character Team ID`);
    }
  }
  if (problems.length > 0) throw new Error(`invalid configuration:\n- ${problems.join('\n- ')}`);
}
