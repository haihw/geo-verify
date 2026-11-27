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
  apple?: {
    teamId: string;
    environment: 'development' | 'production';
    /**
     * A key from the developer account with DeviceCheck enabled (the `.p8` file, ES256). Enables
     * the App Attest fraud risk metric (with `appleRootCaG3Path`) and DeviceCheck calls.
     */
    deviceCheckKey?: { keyId: string; privateKeyPath: string };
    /**
     * Opt-in: remember devices rejected for hard fraud in one of the team's two DeviceCheck bits.
     * The bits are shared by every app of the team, so pick one no other system uses.
     */
    deviceCheckFlag?: {
      bit: 0 | 1;
      /** Rule IDs that set the flag when the decision is REJECTED. Default: location.simulated, integrity.hooking, integrity.tamper. */
      flagOnRules?: string[];
      /** A flag older than this (Apple's month of last update) no longer counts. Default 6. */
      expireAfterMonths?: number;
    };
  };
  android?: { certificateSha256Digests: string[] };
  /** Raises the level for this app above the tenant's `minimumLevel`; the client cannot lower it. */
  minimumLevel?: Level;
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
  /**
   * Every verification challenge must carry a `context` from the customer's backend (400
   * `context_required` otherwise), so no token exists that is not bound to a customer session.
   */
  requireContext?: boolean;
  apps: TenantApp[];
  policyOverrides?: Partial<Record<Level, PolicyOverrides>>;
}

export interface Config {
  server: {
    host: string; port: number; trustedProxies: string[]; maxBodyBytes: number; metricsEnabled: boolean;
    /** Concurrent connection cap of the listener. */
    maxConnections: number;
    tls?: { certPath: string; keyPath: string };
  };
  challengeTtlMs: number;
  decisionTokenTtlSeconds: number;
  /** PEM, Ed25519 private key. Absent: an ephemeral key is generated (development only). */
  signingKeyPath?: string;
  /** PEM of the Apple App Attestation Root CA. Absent: App Attest registration is unavailable. */
  appleAppAttestRootCaPath?: string;
  /**
   * Apple Root CA - G3 (PEM or DER), which signs App Attest receipts. Absent: the App Attest risk
   * metric is not collected.
   */
  appleRootCaG3Path?: string;
  /** Google service-account JSON with Play Integrity access. Absent: Play Integrity is unavailable. */
  playIntegrityServiceAccountPath?: string;
  /**
   * `attestedSubjectsMs`: how long an install or account that attested is remembered, so that a
   * later unattested request from it counts as a downgrade.
   */
  retention: { historyMs: number; verificationRecordsMs: number; attestedSubjectsMs: number };
  /**
   * Per-IP limits key IPv4 addresses as they are and IPv6 addresses by /64. `challengesPerMinutePerClientKey`
   * is a tenant-wide safety valve: every user of the tenant shares it, so one attacker can exhaust it
   * (docs/threat-model.md T4). 0 (default) turns it off; set it high, and alert on it.
   */
  rateLimits: {
    challengesPerMinutePerIp: number;
    challengesPerMinutePerClientKey: number;
    /** Per tenant and install ID: one install has no reason to ask for more. */
    challengesPerMinutePerInstall: number;
    verificationsPerMinutePerIp: number;
    /** App Attest key registrations per IP per day: caps key minting by device farms (T6). Mind carrier-grade NAT. */
    appAttestRegistrationsPerDayPerIp: number;
  };
  ipIntel: { provider: 'none' } | { provider: 'static'; ranges: StaticRange[] };
  tenants: Tenant[];
}

export const DEFAULTS: Omit<Config, 'tenants'> = {
  server: { host: '127.0.0.1', port: 8080, trustedProxies: [], maxBodyBytes: 64 * 1024, metricsEnabled: false, maxConnections: 10_000 },
  challengeTtlMs: 120_000,
  decisionTokenTtlSeconds: 600,
  retention: { historyMs: 24 * 3600_000, verificationRecordsMs: 24 * 3600_000, attestedSubjectsMs: 90 * 24 * 3600_000 },
  rateLimits: {
    challengesPerMinutePerIp: 30, challengesPerMinutePerClientKey: 0, challengesPerMinutePerInstall: 10,
    verificationsPerMinutePerIp: 30, appAttestRegistrationsPerDayPerIp: 50,
  },
  ipIntel: { provider: 'none' },
};

/** A config as written: nested sections may be partial; missing fields take DEFAULTS. */
export type ConfigInput = Omit<Partial<Config>, 'server' | 'retention' | 'rateLimits'> & {
  server?: Partial<Config['server']>;
  retention?: Partial<Config['retention']>;
  rateLimits?: Partial<Config['rateLimits']>;
  tenants: Tenant[];
};

export function buildConfig(input: ConfigInput): Config {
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
  const raw = JSON.parse(readFileSync(path, 'utf8')) as ConfigInput;
  const base = dirname(resolve(path));
  const rel = (p: string | undefined) => (p ? resolve(base, p) : undefined);
  const withPaths = {
    ...raw,
    signingKeyPath: rel(raw.signingKeyPath),
    appleAppAttestRootCaPath: rel(raw.appleAppAttestRootCaPath),
    appleRootCaG3Path: rel(raw.appleRootCaG3Path),
    playIntegrityServiceAccountPath: rel(raw.playIntegrityServiceAccountPath),
    tenants: (raw.tenants ?? []).map((t) => ({
      ...t,
      apps: (t.apps ?? []).map((app) => {
        const key = app.apple?.deviceCheckKey;
        return key && app.apple ? { ...app, apple: { ...app.apple, deviceCheckKey: { ...key, privateKeyPath: rel(key.privateKeyPath) ?? key.privateKeyPath } } } : app;
      }),
    })),
  };
  return buildConfig(withPaths);
}

function validate(config: Config): void {
  const problems: string[] = [];
  if (config.challengeTtlMs < 10_000 || config.challengeTtlMs > 600_000) problems.push('challengeTtlMs must be between 10 s and 10 min');
  if (!Array.isArray(config.tenants) || config.tenants.length === 0) problems.push('at least one tenant is required');
  for (const [name, value] of Object.entries(config.rateLimits)) {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) problems.push(`rateLimits.${name} must be a number ≥ 0`);
    else if (value === 0 && name !== 'challengesPerMinutePerClientKey') problems.push(`rateLimits.${name} must be > 0`);
  }
  if (!Number.isInteger(config.server.maxConnections) || config.server.maxConnections < 1) problems.push('server.maxConnections must be a positive integer');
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
    if (t.requireContext !== undefined && typeof t.requireContext !== 'boolean') problems.push(`tenant ${t.id}: requireContext must be a boolean`);
    for (const app of t.apps ?? []) {
      if (app.minimumLevel !== undefined && app.minimumLevel !== 'standard' && app.minimumLevel !== 'high') {
        problems.push(`tenant ${t.id} app ${app.appId}: minimumLevel must be standard or high`);
      }
      if (app.platform === 'ios' && app.apple && !/^[A-Z0-9]{10}$/.test(app.apple.teamId)) problems.push(`tenant ${t.id}: apple.teamId must be a 10-character Team ID`);
      const key = app.apple?.deviceCheckKey;
      if (key && (!/^[A-Z0-9]{10}$/.test(key.keyId) || typeof key.privateKeyPath !== 'string' || key.privateKeyPath.length === 0)) {
        problems.push(`tenant ${t.id}: apple.deviceCheckKey needs a 10-character keyId and a privateKeyPath`);
      }
      const flag = app.apple?.deviceCheckFlag;
      if (flag) {
        if (!key) problems.push(`tenant ${t.id}: apple.deviceCheckFlag requires apple.deviceCheckKey`);
        if (flag.bit !== 0 && flag.bit !== 1) problems.push(`tenant ${t.id}: apple.deviceCheckFlag.bit must be 0 or 1`);
        const months = flag.expireAfterMonths;
        if (months !== undefined && (!Number.isInteger(months) || months < 1 || months > 120)) problems.push(`tenant ${t.id}: apple.deviceCheckFlag.expireAfterMonths must be 1–120`);
        if (flag.flagOnRules !== undefined && (!Array.isArray(flag.flagOnRules) || flag.flagOnRules.some((r) => typeof r !== 'string'))) {
          problems.push(`tenant ${t.id}: apple.deviceCheckFlag.flagOnRules must be a list of rule IDs`);
        }
      }
    }
  }
  if (problems.length > 0) throw new Error(`invalid configuration:\n- ${problems.join('\n- ')}`);
}
