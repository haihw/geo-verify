import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import type { StaticRange } from './network/ip-intel.ts';
import type { StaticCellEntry, StaticWifiEntry } from './network/radio.ts';
import type { Level, Platform } from './protocol/reasons.ts';
import type { PolicyOverrides } from './risk/policy.ts';
import { validateModelSpec, type LinearModelSpec } from './risk/shadow.ts';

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
    /** `POST /v1/outcomes` requests per tenant per minute (each carries up to 100 outcomes). */
    outcomesPerMinutePerTenant: number;
    /** `POST /v1/verification-contexts` requests per tenant per minute (one per verification). */
    verificationContextsPerMinutePerTenant: number;
  };
  ipIntel: { provider: 'none' } | { provider: 'static'; ranges: StaticRange[] };
  /**
   * Where the visible Wi-Fi access points and cells are (docs/protocol.md §6.4). `none` (default)
   * also stops the SDKs collecting them. `static`: a table of known transmitters (the operator's own
   * sites, fixtures). `google`: the Google Geolocation API, which receives BSSIDs and cell IDs
   * (docs/privacy.md); `apiKeyPath` is a file holding the key.
   */
  radioLocator: RadioLocatorConfig;
  /**
   * The learning dataset (docs/backend.md "Data for learning"): a privacy-scrubbed event per
   * decision and the outcomes customers report. `memory` is lost on restart; `jsonl` writes one
   * file per UTC day to `directory`; `none` turns collection and `POST /v1/outcomes` off.
   */
  events: {
    store: 'none' | 'memory' | 'jsonl';
    directory?: string;
    /** Events and outcomes older than this are deleted. Cover your chargeback window. */
    retentionMs: number;
    /**
     * A file holding at least 32 secret bytes (e.g. `openssl rand -base64 48`), the HMAC key of the
     * install, account and network pseudonyms. Absent: a random key per process, so pseudonyms do
     * not join across restarts. Keep it as secret as the signing key; rotating it severs old joins.
     */
    pseudonymKeyPath?: string;
  };
  /** Candidate models evaluated beside the rules on live traffic; they never change a decision. */
  shadowModels: LinearModelSpec[];
  tenants: Tenant[];
}

export const DEFAULTS: Omit<Config, 'tenants'> = {
  server: { host: '127.0.0.1', port: 8080, trustedProxies: [], maxBodyBytes: 64 * 1024, metricsEnabled: false, maxConnections: 10_000 },
  challengeTtlMs: 120_000,
  decisionTokenTtlSeconds: 600,
  retention: { historyMs: 24 * 3600_000, verificationRecordsMs: 24 * 3600_000, attestedSubjectsMs: 90 * 24 * 3600_000 },
  rateLimits: {
    challengesPerMinutePerIp: 30, challengesPerMinutePerClientKey: 0, challengesPerMinutePerInstall: 10,
    verificationsPerMinutePerIp: 30, appAttestRegistrationsPerDayPerIp: 50, outcomesPerMinutePerTenant: 120, verificationContextsPerMinutePerTenant: 1200,
  },
  ipIntel: { provider: 'none' },
  radioLocator: { provider: 'none' },
  events: { store: 'memory', retentionMs: 90 * 24 * 3600_000 },
  shadowModels: [],
};

export type RadioLocatorConfig =
  | { provider: 'none' }
  | { provider: 'static'; wifi?: StaticWifiEntry[]; cells?: StaticCellEntry[] }
  | { provider: 'google'; apiKeyPath: string; timeoutMs?: number; endpoint?: string };

/** A config as written: nested sections may be partial; missing fields take DEFAULTS. */
export type ConfigInput = Omit<Partial<Config>, 'server' | 'retention' | 'rateLimits' | 'events'> & {
  server?: Partial<Config['server']>;
  retention?: Partial<Config['retention']>;
  rateLimits?: Partial<Config['rateLimits']>;
  events?: Partial<Config['events']>;
  tenants: Tenant[];
};

/** A config file: shadow models may also be `{ "path": "models/x.json" }`, relative to the file. */
type ConfigFile = Omit<ConfigInput, 'shadowModels'> & { shadowModels?: (LinearModelSpec | { path: string })[] };

export function buildConfig(input: ConfigInput): Config {
  const config: Config = {
    ...DEFAULTS,
    ...input,
    server: { ...DEFAULTS.server, ...input.server },
    retention: { ...DEFAULTS.retention, ...input.retention },
    rateLimits: { ...DEFAULTS.rateLimits, ...input.rateLimits },
    events: { ...DEFAULTS.events, ...input.events },
    radioLocator: input.radioLocator ?? DEFAULTS.radioLocator,
  };
  validate(config);
  return config;
}

/** Loads a config file; relative paths inside it resolve against the file's directory. */
export function loadConfig(path: string): Config {
  const raw = JSON.parse(readFileSync(path, 'utf8')) as ConfigFile;
  const base = dirname(resolve(path));
  const rel = (p: string | undefined) => (p ? resolve(base, p) : undefined);
  const withPaths = {
    ...raw,
    signingKeyPath: rel(raw.signingKeyPath),
    appleAppAttestRootCaPath: rel(raw.appleAppAttestRootCaPath),
    appleRootCaG3Path: rel(raw.appleRootCaG3Path),
    playIntegrityServiceAccountPath: rel(raw.playIntegrityServiceAccountPath),
    events: raw.events ? { ...raw.events, directory: rel(raw.events.directory), pseudonymKeyPath: rel(raw.events.pseudonymKeyPath) } : undefined,
    radioLocator: raw.radioLocator?.provider === 'google'
      ? { ...raw.radioLocator, apiKeyPath: rel(raw.radioLocator.apiKeyPath) ?? raw.radioLocator.apiKeyPath }
      : raw.radioLocator,
    shadowModels: (raw.shadowModels ?? []).map((m) =>
      'path' in m && typeof m.path === 'string' ? JSON.parse(readFileSync(resolve(base, m.path), 'utf8')) as LinearModelSpec : m as LinearModelSpec),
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
  const ev = config.events;
  if (ev.store !== 'none' && ev.store !== 'memory' && ev.store !== 'jsonl') problems.push('events.store must be none, memory or jsonl');
  if (ev.store === 'jsonl' && (typeof ev.directory !== 'string' || ev.directory.length === 0)) problems.push('events.store "jsonl" needs events.directory');
  if (typeof ev.retentionMs !== 'number' || !(ev.retentionMs >= 3600_000)) problems.push('events.retentionMs must be at least one hour');
  problems.push(...validateRadioLocator(config.radioLocator));
  if (!Array.isArray(config.shadowModels) || config.shadowModels.length > 10) problems.push('shadowModels must be a list of at most 10 models');
  const modelIds = new Set<string>();
  for (const [i, m] of (Array.isArray(config.shadowModels) ? config.shadowModels : []).entries()) {
    for (const p of validateModelSpec(m)) problems.push(`shadowModels[${i}]: ${p}`);
    if (modelIds.has(m?.id)) problems.push(`shadowModels[${i}]: duplicate id ${m.id}`);
    modelIds.add(m?.id);
  }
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

const BSSID_CONFIG = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/i;

function validateRadioLocator(rl: RadioLocatorConfig | undefined): string[] {
  if (!rl || typeof rl !== 'object') return ['radioLocator must be an object'];
  const problems: string[] = [];
  const place = (where: string, e: { latitude?: unknown; longitude?: unknown; accuracyM?: unknown }) => {
    if (typeof e.latitude !== 'number' || Math.abs(e.latitude) > 90) problems.push(`${where}: latitude must be in [-90, 90]`);
    if (typeof e.longitude !== 'number' || Math.abs(e.longitude) > 180) problems.push(`${where}: longitude must be in [-180, 180]`);
    if (typeof e.accuracyM !== 'number' || !(e.accuracyM > 0) || e.accuracyM > 100_000) problems.push(`${where}: accuracyM must be in (0, 100000]`);
  };
  switch (rl.provider) {
    case 'none':
      break;
    case 'static':
      for (const [i, w] of (rl.wifi ?? []).entries()) {
        if (typeof w.bssid !== 'string' || !BSSID_CONFIG.test(w.bssid)) problems.push(`radioLocator.wifi[${i}]: bssid must look like aa:bb:cc:dd:ee:ff`);
        place(`radioLocator.wifi[${i}]`, w);
      }
      for (const [i, c] of (rl.cells ?? []).entries()) {
        if (typeof c.mcc !== 'string' || !/^[0-9]{3}$/.test(c.mcc)) problems.push(`radioLocator.cells[${i}]: mcc must be a 3-digit string`);
        if (typeof c.mnc !== 'string' || !/^[0-9]{2,3}$/.test(c.mnc)) problems.push(`radioLocator.cells[${i}]: mnc must be a 2- or 3-digit string`);
        if (!Number.isSafeInteger(c.areaCode) || c.areaCode < 0) problems.push(`radioLocator.cells[${i}]: areaCode must be an integer ≥ 0`);
        if (!Number.isSafeInteger(c.cellId) || c.cellId < 0) problems.push(`radioLocator.cells[${i}]: cellId must be an integer ≥ 0`);
        place(`radioLocator.cells[${i}]`, c);
      }
      break;
    case 'google':
      if (typeof rl.apiKeyPath !== 'string' || rl.apiKeyPath.length === 0) problems.push('radioLocator "google" needs apiKeyPath');
      if (rl.timeoutMs !== undefined && (!Number.isInteger(rl.timeoutMs) || rl.timeoutMs < 100 || rl.timeoutMs > 10_000)) problems.push('radioLocator.timeoutMs must be 100–10000');
      if (rl.endpoint !== undefined && (typeof rl.endpoint !== 'string' || !rl.endpoint.startsWith('https://'))) problems.push('radioLocator.endpoint must be an https:// URL');
      break;
    default:
      problems.push('radioLocator.provider must be none, static or google');
  }
  return problems;
}
