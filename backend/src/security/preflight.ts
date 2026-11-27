import type { Config } from '../config.ts';
import { resolvePolicy } from '../risk/policy.ts';

/**
 * Settings that are fine for local development but unsafe in production (docs/threat-model.md T8).
 * `problems` refuse startup when `NODE_ENV=production`; `warnings` are logged.
 */
export function productionPreflight(config: Config): { problems: string[]; warnings: string[] } {
  const problems: string[] = [];
  const warnings: string[] = [];

  if (!config.signingKeyPath) {
    problems.push('signingKeyPath is required: an ephemeral key makes tokens unverifiable after a restart');
  }
  if (!config.server.tls && config.server.trustedProxies.length === 0) {
    problems.push('serve TLS (server.tls) or run behind a TLS-terminating proxy listed in server.trustedProxies');
  }
  if (config.server.metricsEnabled) {
    problems.push('server.metricsEnabled exposes /metrics on the public listener; scrape it through an internal-only proxy instead and keep it off here');
  }
  if (config.ipIntel.provider === 'static') {
    problems.push('ipIntel.provider "static" is a development table: use a real IP intelligence provider (or "none", which disables the network rules)');
  } else {
    warnings.push('ipIntel.provider is "none": the network rules (IP/GPS mismatch, VPN/proxy) are disabled');
  }

  for (const tenant of config.tenants) {
    for (const key of tenant.clientKeys) {
      if (key.startsWith('pk_test_')) problems.push(`tenant ${tenant.id}: test client key ${key} in production`);
    }
    for (const level of ['standard', 'high'] as const) {
      if (resolvePolicy(level, tenant.policyOverrides).unattested === 'allow' && resolvePolicy(level, tenant.policyOverrides).attestation === 'preferred') {
        warnings.push(`tenant ${tenant.id}: unattested "allow" at ${level}: fabricated evidence without attestation can be VERIFIED (assurance "unattested")`);
      }
    }
    if (!tenant.requireContext) {
      warnings.push(`tenant ${tenant.id}: requireContext is off: a token is bound to a customer session only when the app passes a context`);
    }
    for (const app of tenant.apps) {
      const name = `tenant ${tenant.id} app ${app.platform}:${app.appId}`;
      if (app.platform === 'ios' && app.apple?.environment === 'development') {
        problems.push(`${name}: apple.environment "development" accepts development-signed builds; use "production"`);
      }
      if (app.platform === 'android' && (app.android?.certificateSha256Digests.length ?? 0) === 0) {
        problems.push(`${name}: android.certificateSha256Digests is empty, so any signing certificate is accepted`);
      }
    }
  }
  if (config.tenants.some((t) => t.apps.some((a) => a.platform === 'ios')) && !config.appleAppAttestRootCaPath) {
    warnings.push('appleAppAttestRootCaPath is not set: iOS installs cannot register App Attest keys and stay unattested');
  }
  if (config.tenants.some((t) => t.apps.some((a) => a.platform === 'android')) && !config.playIntegrityServiceAccountPath) {
    warnings.push('playIntegrityServiceAccountPath is not set: Android verifications stay unattested');
  }
  if (config.events.store === 'memory') {
    warnings.push('events.store is "memory": verification events and reported outcomes are lost on restart; use "jsonl" or a warehouse-backed EventStore');
  }
  if (config.events.store !== 'none' && !config.events.pseudonymKeyPath) {
    warnings.push('events.pseudonymKeyPath is not set: install, account and network join keys change on every restart');
  }
  warnings.push(
    'challenge, App Attest key, history and verification stores are in memory: run a single instance, and back them with a shared store whose consume and counter updates are atomic before scaling out',
  );
  return { problems, warnings };
}
