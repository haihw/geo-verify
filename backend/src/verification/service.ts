import type { Tenant } from '../config.ts';
import type { ChallengeRecord, ChallengeStore } from '../challenge/store.ts';
import { canonicalEnvelope, parseAttestationEnvelope, type AttestationEnvelope, type AttestationVerifier } from '../attestation/verifier.ts';
import { parseEvidence } from '../evidence/validate.ts';
import type { HistoryStore } from '../history/store.ts';
import { HttpError } from '../http/errors.ts';
import type { IpIntelProvider } from '../network/ip-intel.ts';
import type { Logger } from '../observability/log.ts';
import type { Metrics } from '../observability/metrics.ts';
import { requestHash, sha256 } from '../protocol/binding.ts';
import { Reason, type Decision } from '../protocol/reasons.ts';
import type { Signal } from '../risk/context.ts';
import type { RiskEngine } from '../risk/engine.ts';
import { resolvePolicy } from '../risk/policy.ts';
import type { DecisionSigner } from '../token/signer.ts';
import { fromB64url } from '../util/base64url.ts';
import type { Clock } from '../util/clock.ts';
import { CHALLENGE_ID_PATTERN, randomId } from '../util/ids.ts';
import { isObject } from '../util/json.ts';
import type { VerificationRecord, VerificationResponse, VerificationStore } from './store.ts';

export interface VerificationDeps {
  clock: Clock;
  challenges: ChallengeStore;
  verifications: VerificationStore;
  attestation: AttestationVerifier;
  ipIntel: IpIntelProvider;
  history: HistoryStore;
  engine: RiskEngine;
  signer: DecisionSigner;
  metrics: Metrics;
  logger: Logger;
  tokenTtlSeconds: number;
}

interface Submission {
  tenant: Tenant;
  challenge: ChallengeRecord;
  evidenceBytes: Buffer | null;
  requestHash: Buffer | null;
  envelope: AttestationEnvelope | null;
  fingerprint: string;
  clientIp: string | null;
  startedAtMs: number;
}

/**
 * The verification pipeline (docs/protocol.md §7, AGENT.md §9 steps 8–12): challenge freshness and
 * single use, binding, schema validation, attestation, IP intelligence, history, risk engine,
 * signed decision. Every path that names a challenge ends in a decision, never an exception.
 */
export class VerificationService {
  readonly #d: VerificationDeps;
  readonly #inflight = new Map<string, Promise<VerificationResponse>>();

  constructor(deps: VerificationDeps) {
    this.#d = deps;
  }

  async verify(tenant: Tenant, body: unknown, clientIp: string | null): Promise<VerificationResponse> {
    const startedAtMs = this.#d.clock.nowMs();
    if (!isObject(body)) throw new HttpError(400, 'invalid_request', 'body must be a JSON object');
    const challengeId = body['challenge_id'];
    if (typeof challengeId !== 'string' || !CHALLENGE_ID_PATTERN.test(challengeId)) {
      throw new HttpError(400, 'invalid_request', 'challenge_id is required');
    }

    const challenge = await this.#d.challenges.get(challengeId);
    if (!challenge || challenge.tenantId !== tenant.id || challenge.purpose !== 'verification') {
      // Not consumed: the challenge (if it exists) belongs to someone else.
      return this.#hardReject({ tenant, challengeId, platform: challenge?.platform ?? 'unknown', appId: challenge?.appId ?? 'unknown', fingerprint: null, startedAtMs },
        Reason.CHALLENGE_INVALID, 'freshness.challenge_unknown');
    }

    const evidenceText = body['evidence'];
    const evidenceBytes = typeof evidenceText === 'string' && evidenceText.length <= 96 * 1024 ? fromB64url(evidenceText) : null;
    const envelope = parseAttestationEnvelope(body['attestation']);
    const rh = evidenceBytes ? requestHash(challengeId, challenge.nonce, evidenceBytes) : null;
    const fingerprint = sha256(
      rh ?? Buffer.from(`malformed|${typeof evidenceText === 'string' ? evidenceText : ''}`),
      Buffer.from(envelope ? canonicalEnvelope(envelope) : `malformed|${JSON.stringify(body['attestation'] ?? null)}`),
    ).toString('hex');

    const consumed = await this.#d.challenges.consume(challengeId, fingerprint);
    if (!consumed.first) {
      if (consumed.fingerprint === fingerprint) {
        // Identical retry of a submission we already accepted: same answer (idempotency).
        const prior = await this.#d.verifications.byChallenge(challengeId);
        if (prior) return prior.response;
        const inflight = this.#inflight.get(challengeId);
        if (inflight) return inflight;
        // Still being evaluated elsewhere (another instance): ask the SDK to retry the same body.
        throw new HttpError(503, 'verification_in_progress', 'retry the identical request shortly', { 'retry-after': '1' });
      }
      this.#d.metrics.increment('geoverify_replays_total');
      return this.#hardReject({ tenant, challengeId, platform: challenge.platform, appId: challenge.appId, fingerprint: null, startedAtMs },
        Reason.REPLAY_DETECTED, 'freshness.replay');
    }

    const work = this.#evaluate({ tenant, challenge, evidenceBytes, requestHash: rh, envelope, fingerprint, clientIp, startedAtMs });
    this.#inflight.set(challengeId, work);
    try {
      return await work;
    } finally {
      this.#inflight.delete(challengeId);
    }
  }

  async #evaluate(s: Submission): Promise<VerificationResponse> {
    const { tenant, challenge } = s;
    const base = { tenant, challengeId: challenge.id, platform: challenge.platform, appId: challenge.appId, fingerprint: s.fingerprint, startedAtMs: s.startedAtMs };
    const now = this.#d.clock.nowMs();
    if (now > challenge.expiresAtMs) return this.#hardReject(base, Reason.CHALLENGE_EXPIRED, 'freshness.challenge_expired');
    if (!s.evidenceBytes || !s.requestHash || !s.envelope) return this.#hardReject(base, Reason.MALFORMED_EVIDENCE, 'evidence.envelope');

    const parsed = parseEvidence(s.evidenceBytes);
    if (!parsed.ok) {
      this.#d.logger.warn('evidence_rejected', { tenant: tenant.id, issues: parsed.issues.length, first_issue: parsed.issues[0] ?? null });
      return this.#hardReject(base, Reason.MALFORMED_EVIDENCE, 'evidence.schema');
    }
    const evidence = parsed.evidence;
    const app = tenant.apps.find((a) => a.platform === challenge.platform && a.appId === challenge.appId);
    if (
      !app || evidence.challengeId !== challenge.id || evidence.platform !== challenge.platform ||
      evidence.app.appId !== challenge.appId || evidence.device.installId.toLowerCase() !== challenge.installId
    ) {
      return this.#hardReject(base, Reason.CHALLENGE_INVALID, 'evidence.binding');
    }

    const subject = `${tenant.id}:${challenge.platform}:${challenge.appId}:${challenge.installId}`;
    const [attestation, ipIntel, history] = await Promise.all([
      this.#d.attestation.verify(s.envelope, challenge, app, s.requestHash),
      s.clientIp ? this.#d.ipIntel.lookup(s.clientIp).catch((): null => {
        this.#d.metrics.increment('geoverify_dependency_failures_total', { dependency: 'ip_intel' });
        return null;
      }) : Promise.resolve(null),
      this.#d.history.recent(subject, now),
    ]);
    this.#d.metrics.increment('geoverify_attestations_total', { provider: attestation.provider, status: attestation.status });

    const policy = resolvePolicy(challenge.level, tenant.policyOverrides);
    const assessment = this.#d.engine.assess({ evidence, level: challenge.level, policy, serverNowMs: now, attestation, ipIntel, history });
    const fix = assessment.selectedFix;
    if (assessment.decision === 'VERIFIED' && fix) {
      await this.#d.history.append(subject, { latitude: fix.latitude, longitude: fix.longitude, horizontalAccuracyM: fix.horizontalAccuracyM, observedAtMs: now });
    }
    const showLocation = fix && (assessment.decision === 'VERIFIED' || assessment.decision === 'SUSPICIOUS');
    return this.#finish(base, {
      decision: assessment.decision,
      reasons: assessment.reasons,
      assurance: assessment.assurance,
      location: showLocation ? { latitude: fix.latitude, longitude: fix.longitude, horizontal_accuracy_m: fix.horizontalAccuracyM, timestamp_ms: fix.timestampMs } : null,
      score: assessment.score,
      signals: assessment.signals,
      attestationProvider: attestation.provider,
      unknownAppAttestKey: attestation.status === 'unavailable' && attestation.reason === 'key_not_registered',
    });
  }

  #hardReject(base: FinishBase, reason: Reason, rule: string): Promise<VerificationResponse> {
    return this.#finish(base, {
      decision: 'REJECTED',
      reasons: [reason],
      assurance: 'unattested',
      location: null,
      score: null,
      signals: [{ rule, dimension: 'freshness', action: 'reject', weight: 100, reason }],
      attestationProvider: 'none',
    });
  }

  async #finish(base: FinishBase, outcome: Outcome): Promise<VerificationResponse> {
    const now = this.#d.clock.nowMs();
    const id = randomId('ver');
    const iat = Math.floor(now / 1000);
    const token = this.#d.signer.sign({
      iss: 'geoverify', aud: base.tenant.id, sub: id, jti: id, iat, exp: iat + this.#d.tokenTtlSeconds,
      chl: base.challengeId, dec: outcome.decision, rsn: outcome.reasons, asr: outcome.assurance,
      plt: base.platform, app: base.appId,
      loc: outcome.location ? { lat: outcome.location.latitude, lon: outcome.location.longitude, acc: outcome.location.horizontal_accuracy_m, ts: outcome.location.timestamp_ms } : null,
    });
    const response: VerificationResponse = {
      verification_id: id,
      challenge_id: base.challengeId,
      decision: outcome.decision,
      reasons: outcome.reasons,
      assurance: outcome.assurance,
      location: outcome.location,
      evaluated_at_ms: now,
      decision_token: token,
      ...(outcome.unknownAppAttestKey ? { attestation_key_registered: false as const } : {}),
    };
    const record: VerificationRecord = {
      id, tenantId: base.tenant.id, challengeId: base.challengeId, fingerprint: base.fingerprint,
      platform: base.platform, appId: base.appId, score: outcome.score, signals: outcome.signals,
      attestationProvider: outcome.attestationProvider, response,
    };
    await this.#d.verifications.put(record);

    const latency = now - base.startedAtMs;
    this.#d.metrics.increment('geoverify_verifications_total', { decision: outcome.decision, platform: base.platform });
    this.#d.metrics.observeLatency('geoverify_verification_latency_ms', latency);
    this.#d.logger.info('verification', {
      tenant: base.tenant.id, verification_id: id, decision: outcome.decision, reasons: outcome.reasons,
      rules: outcome.signals.map((sig) => sig.rule), score: outcome.score, assurance: outcome.assurance, latency_ms: latency,
    });
    return response;
  }
}

interface FinishBase {
  tenant: Tenant;
  challengeId: string;
  platform: string;
  appId: string;
  fingerprint: string | null;
  startedAtMs: number;
}

interface Outcome {
  decision: Decision;
  reasons: Reason[];
  assurance: 'attested' | 'unattested';
  location: VerificationResponse['location'];
  score: number | null;
  signals: Signal[];
  attestationProvider: string;
  unknownAppAttestKey?: boolean;
}
