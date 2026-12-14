import { createPrivateKey, X509Certificate, type KeyObject } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { DeviceCheckFlags } from './attestation/apple/device-check.ts';
import { InMemoryAppAttestKeyStore, type AppAttestKeyStore } from './attestation/apple/key-store.ts';
import { AppAttestRiskMetric, type AppleCredentials } from './attestation/apple/risk-metric.ts';
import { HttpAppleServerApi, type AppleServerApi, type AppleServerCredential } from './attestation/apple/server-api.ts';
import { GoogleApiPlayIntegrityDecoder, type PlayIntegrityDecoder } from './attestation/google/play-integrity.ts';
import { AttestationVerifier } from './attestation/verifier.ts';
import { InMemoryVerificationContextStore, VerificationContextService } from './challenge/contexts.ts';
import { ChallengeService } from './challenge/service.ts';
import { InMemoryChallengeStore } from './challenge/store.ts';
import type { Config, TenantApp } from './config.ts';
import { Pseudonymizer } from './events/features.ts';
import { OutcomeService } from './events/outcomes.ts';
import { InMemoryEventStore, JsonlEventStore, noEventStore, type EventStore } from './events/store.ts';
import { InMemoryAttestedStore } from './history/attested.ts';
import { InMemoryHistoryStore } from './history/store.ts';
import { noIpIntel, StaticIpIntelProvider, type IpIntelProvider } from './network/ip-intel.ts';
import { GoogleRadioLocator, noRadioLocator, StaticRadioLocator, type RadioLocator } from './network/radio.ts';
import { jsonLogger, type Logger } from './observability/log.ts';
import { Metrics } from './observability/metrics.ts';
import { TokenBucketLimiter } from './ratelimit/token-bucket.ts';
import { RiskEngine } from './risk/engine.ts';
import { LinearShadowModel, type ShadowModel } from './risk/shadow.ts';
import { DecisionSigner } from './token/signer.ts';
import { systemClock, type Clock } from './util/clock.ts';
import { InMemoryVerificationStore } from './verification/store.ts';
import { VerificationService } from './verification/service.ts';

/** Everything the HTTP layer needs. Built once at startup; tests override pieces. */
export interface Services {
  config: Config;
  clock: Clock;
  logger: Logger;
  metrics: Metrics;
  signer: DecisionSigner;
  challengeStore: InMemoryChallengeStore;
  challengeService: ChallengeService;
  contextStore: InMemoryVerificationContextStore;
  contextService: VerificationContextService;
  verificationStore: InMemoryVerificationStore;
  verificationService: VerificationService;
  appAttestKeys: AppAttestKeyStore;
  attestationDeps: ConstructorParameters<typeof AttestationVerifier>[0];
  history: InMemoryHistoryStore;
  attested: InMemoryAttestedStore;
  /** null unless a tenant app has a DeviceCheck key and Apple Root CA - G3 is configured. */
  riskMetric: AppAttestRiskMetric | null;
  /** null unless a tenant app opts into DeviceCheck flags. */
  deviceCheck: DeviceCheckFlags | null;
  /** Verification events and reported outcomes (the learning dataset). */
  events: EventStore;
  outcomeService: OutcomeService;
  shadowModels: ShadowModel[];
  radioLocator: RadioLocator;
  limits: {
    challengesPerIp: TokenBucketLimiter;
    /** null: the tenant-wide valve is off (`challengesPerMinutePerClientKey: 0`). */
    challengesPerClientKey: TokenBucketLimiter | null;
    challengesPerInstall: TokenBucketLimiter;
    verificationsPerIp: TokenBucketLimiter;
    appAttestRegistrationsPerIp: TokenBucketLimiter;
    outcomesPerTenant: TokenBucketLimiter;
    verificationContextsPerTenant: TokenBucketLimiter;
  };
  /** Periodic cleanup of expired in-memory state. */
  sweep(): void;
}

export interface ServiceOverrides {
  clock?: Clock;
  logger?: Logger;
  signer?: DecisionSigner;
  ipIntel?: IpIntelProvider;
  radioLocator?: RadioLocator;
  appleRootCa?: X509Certificate | null;
  playIntegrity?: PlayIntegrityDecoder | null;
  /** Apple Root CA - G3 for App Attest receipts. */
  appleRootCaG3?: X509Certificate | null;
  appleServerApi?: AppleServerApi;
  /** Replaces loading the tenant apps' `.p8` keys from disk. */
  appleCredentials?: AppleCredentials;
  events?: EventStore;
  pseudonymizer?: Pseudonymizer;
}

/** The pseudonym key from `events.pseudonymKeyPath` (a trailing newline is not part of it). */
function loadPseudonymizer(config: Config, logger: Logger): Pseudonymizer {
  const path = config.events.pseudonymKeyPath;
  if (path) {
    let key = readFileSync(path);
    while (key.length > 0 && (key[key.length - 1] === 0x0a || key[key.length - 1] === 0x0d)) key = key.subarray(0, -1);
    return new Pseudonymizer(key);
  }
  if (config.events.store !== 'none') logger.warn('ephemeral_pseudonym_key', { note: 'event join keys change on every restart; set events.pseudonymKeyPath' });
  return Pseudonymizer.ephemeral();
}

/** Loads each tenant app's DeviceCheck key once, at startup, so a bad path fails fast. */
function loadAppleCredentials(config: Config): AppleCredentials {
  const keys = new Map<string, KeyObject>();
  const byApp = new Map<TenantApp, AppleServerCredential>();
  for (const tenant of config.tenants) {
    for (const app of tenant.apps) {
      const k = app.apple?.deviceCheckKey;
      if (!k || !app.apple) continue;
      let privateKey = keys.get(k.privateKeyPath);
      if (!privateKey) {
        privateKey = createPrivateKey(readFileSync(k.privateKeyPath));
        if (privateKey.asymmetricKeyType !== 'ec') throw new Error(`tenant ${tenant.id}: ${k.privateKeyPath} is not an EC (ES256) key`);
        keys.set(k.privateKeyPath, privateKey);
      }
      byApp.set(app, { teamId: app.apple.teamId, keyId: k.keyId, privateKey });
    }
  }
  return (app) => byApp.get(app) ?? null;
}

export function createServices(config: Config, o: ServiceOverrides = {}): Services {
  const clock = o.clock ?? systemClock;
  const logger = o.logger ?? jsonLogger();
  const metrics = new Metrics();
  const signer = o.signer ?? (config.signingKeyPath ? DecisionSigner.fromPemFile(config.signingKeyPath) : DecisionSigner.ephemeral());
  if (!o.signer && !config.signingKeyPath) logger.warn('ephemeral_signing_key', { note: 'decision tokens will not verify after a restart; set signingKeyPath' });

  const appleRootCa = o.appleRootCa !== undefined ? o.appleRootCa
    : config.appleAppAttestRootCaPath ? new X509Certificate(readFileSync(config.appleAppAttestRootCaPath)) : null;
  const playIntegrity = o.playIntegrity !== undefined ? o.playIntegrity
    : config.playIntegrityServiceAccountPath ? new GoogleApiPlayIntegrityDecoder(JSON.parse(readFileSync(config.playIntegrityServiceAccountPath, 'utf8'))) : null;
  const ipIntel = o.ipIntel ?? (config.ipIntel.provider === 'static' ? new StaticIpIntelProvider(config.ipIntel.ranges) : noIpIntel);
  const radioLocator = o.radioLocator ?? buildRadioLocator(config);
  const appleRootCaG3 = o.appleRootCaG3 !== undefined ? o.appleRootCaG3
    : config.appleRootCaG3Path ? new X509Certificate(readFileSync(config.appleRootCaG3Path)) : null;
  const credentials = o.appleCredentials ?? loadAppleCredentials(config);
  const iosApps = config.tenants.flatMap((t) => t.apps).filter((a) => a.platform === 'ios');
  const withKey = iosApps.filter((a) => credentials(a) !== null);
  const appleApi = o.appleServerApi ?? new HttpAppleServerApi({ clock });

  const challengeStore = new InMemoryChallengeStore();
  const contextStore = new InMemoryVerificationContextStore();
  const verificationStore = new InMemoryVerificationStore({ retentionMs: config.retention.verificationRecordsMs });
  const history = new InMemoryHistoryStore({ retentionMs: config.retention.historyMs });
  const attested = new InMemoryAttestedStore({ retentionMs: config.retention.attestedSubjectsMs });
  const appAttestKeys = new InMemoryAppAttestKeyStore();
  if (withKey.length > 0 && !appleRootCaG3) logger.warn('app_attest_risk_metric_disabled', { note: 'set appleRootCaG3Path to verify App Attest receipts' });
  const riskMetric = withKey.length > 0 && appleRootCaG3
    ? new AppAttestRiskMetric({ clock, keys: appAttestKeys, api: appleApi, rootCa: appleRootCaG3, credentials, logger, metrics })
    : null;
  const deviceCheck = withKey.some((a) => a.apple?.deviceCheckFlag)
    ? new DeviceCheckFlags({ api: appleApi, credentials, clock, logger, metrics })
    : null;
  const events = o.events ?? (
    config.events.store === 'jsonl'
      ? new JsonlEventStore({ directory: config.events.directory!, retentionMs: config.events.retentionMs, nowMs: clock.nowMs(), logger, metrics })
      : config.events.store === 'memory' ? new InMemoryEventStore({ retentionMs: config.events.retentionMs }) : noEventStore);
  const pseudonymizer = o.pseudonymizer ?? loadPseudonymizer(config, logger);
  const shadowModels: ShadowModel[] = config.shadowModels.map((spec) => new LinearShadowModel(spec));
  const attestationDeps = { clock, appAttestKeys, appleRootCa, playIntegrity, maxTokenAgeMs: config.challengeTtlMs + 60_000, riskMetric, attested };
  const verificationService = new VerificationService({
    clock, challenges: challengeStore, verifications: verificationStore, attestation: new AttestationVerifier(attestationDeps),
    ipIntel, radio: radioLocator, history, attested, engine: new RiskEngine(), signer, metrics, logger, tokenTtlSeconds: config.decisionTokenTtlSeconds,
    deviceCheck, events, pseudonymizer, shadowModels,
  });
  const r = config.rateLimits;
  const limits = {
    challengesPerIp: new TokenBucketLimiter({ perMinute: r.challengesPerMinutePerIp }),
    challengesPerClientKey: r.challengesPerMinutePerClientKey > 0 ? new TokenBucketLimiter({ perMinute: r.challengesPerMinutePerClientKey }) : null,
    challengesPerInstall: new TokenBucketLimiter({ perMinute: r.challengesPerMinutePerInstall }),
    verificationsPerIp: new TokenBucketLimiter({ perMinute: r.verificationsPerMinutePerIp }),
    appAttestRegistrationsPerIp: new TokenBucketLimiter({ perMinute: r.appAttestRegistrationsPerDayPerIp / 1440, burst: r.appAttestRegistrationsPerDayPerIp }),
    outcomesPerTenant: new TokenBucketLimiter({ perMinute: r.outcomesPerMinutePerTenant }),
    verificationContextsPerTenant: new TokenBucketLimiter({ perMinute: r.verificationContextsPerMinutePerTenant }),
  };

  return {
    config, clock, logger, metrics, signer, challengeStore,
    challengeService: new ChallengeService({
      store: challengeStore, clock, ttlMs: config.challengeTtlMs, deviceCheckEnabled: (app) => deviceCheck?.enabledFor(app) ?? false,
      radioLocatorConfigured: radioLocator.provider !== 'none', contexts: contextStore,
    }),
    contextStore,
    contextService: new VerificationContextService({ store: contextStore, clock }),
    radioLocator,
    verificationStore, verificationService, appAttestKeys, attestationDeps, history, attested, riskMetric, deviceCheck, events, shadowModels, limits,
    outcomeService: new OutcomeService({ events, clock, metrics, logger }),
    sweep() {
      const now = clock.nowMs();
      challengeStore.sweep(now);
      contextStore.sweep(now);
      verificationStore.sweep(now);
      history.sweep(now);
      attested.sweep(now);
      events.sweep(now);
      for (const l of Object.values(limits)) l?.sweep(now);
    },
  };
}

function buildRadioLocator(config: Config): RadioLocator {
  const rl = config.radioLocator;
  switch (rl.provider) {
    case 'static': return new StaticRadioLocator({ wifi: rl.wifi ?? [], cells: rl.cells ?? [] });
    case 'google': return new GoogleRadioLocator({
      apiKey: readFileSync(rl.apiKeyPath, 'utf8').trim(),
      timeoutMs: rl.timeoutMs ?? 1500,
      ...(rl.endpoint ? { endpoint: rl.endpoint } : {}),
    });
    default: return noRadioLocator;
  }
}
