import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { InMemoryAppAttestKeyStore, type AppAttestKeyStore } from './attestation/apple/key-store.ts';
import { GoogleApiPlayIntegrityDecoder, type PlayIntegrityDecoder } from './attestation/google/play-integrity.ts';
import { AttestationVerifier } from './attestation/verifier.ts';
import { ChallengeService } from './challenge/service.ts';
import { InMemoryChallengeStore } from './challenge/store.ts';
import type { Config } from './config.ts';
import { InMemoryHistoryStore } from './history/store.ts';
import { noIpIntel, StaticIpIntelProvider, type IpIntelProvider } from './network/ip-intel.ts';
import { jsonLogger, type Logger } from './observability/log.ts';
import { Metrics } from './observability/metrics.ts';
import { TokenBucketLimiter } from './ratelimit/token-bucket.ts';
import { RiskEngine } from './risk/engine.ts';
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
  verificationStore: InMemoryVerificationStore;
  verificationService: VerificationService;
  appAttestKeys: AppAttestKeyStore;
  attestationDeps: ConstructorParameters<typeof AttestationVerifier>[0];
  history: InMemoryHistoryStore;
  limits: { challengesPerIp: TokenBucketLimiter; challengesPerClientKey: TokenBucketLimiter; verificationsPerIp: TokenBucketLimiter };
  /** Periodic cleanup of expired in-memory state. */
  sweep(): void;
}

export interface ServiceOverrides {
  clock?: Clock;
  logger?: Logger;
  signer?: DecisionSigner;
  ipIntel?: IpIntelProvider;
  appleRootCa?: X509Certificate | null;
  playIntegrity?: PlayIntegrityDecoder | null;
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

  const challengeStore = new InMemoryChallengeStore();
  const verificationStore = new InMemoryVerificationStore({ retentionMs: config.retention.verificationRecordsMs });
  const history = new InMemoryHistoryStore({ retentionMs: config.retention.historyMs });
  const appAttestKeys = new InMemoryAppAttestKeyStore();
  const attestationDeps = { clock, appAttestKeys, appleRootCa, playIntegrity, maxTokenAgeMs: config.challengeTtlMs + 60_000 };
  const verificationService = new VerificationService({
    clock, challenges: challengeStore, verifications: verificationStore, attestation: new AttestationVerifier(attestationDeps),
    ipIntel, history, engine: new RiskEngine(), signer, metrics, logger, tokenTtlSeconds: config.decisionTokenTtlSeconds,
  });
  const limits = {
    challengesPerIp: new TokenBucketLimiter({ perMinute: config.rateLimits.challengesPerMinutePerIp }),
    challengesPerClientKey: new TokenBucketLimiter({ perMinute: config.rateLimits.challengesPerMinutePerClientKey }),
    verificationsPerIp: new TokenBucketLimiter({ perMinute: config.rateLimits.verificationsPerMinutePerIp }),
  };

  return {
    config, clock, logger, metrics, signer, challengeStore,
    challengeService: new ChallengeService({ store: challengeStore, clock, ttlMs: config.challengeTtlMs }),
    verificationStore, verificationService, appAttestKeys, attestationDeps, history, limits,
    sweep() {
      const now = clock.nowMs();
      challengeStore.sweep(now);
      verificationStore.sweep(now);
      history.sweep(now);
      for (const l of Object.values(limits)) l.sweep(now);
    },
  };
}
