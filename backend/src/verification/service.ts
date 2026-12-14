import type { Tenant } from '../config.ts';
import type { ChallengeRecord, ChallengeStore } from '../challenge/store.ts';
import type { DeviceCheckFlags, DeviceFlag } from '../attestation/apple/device-check.ts';
import { canonicalEnvelope, parseAttestationEnvelope, type AttestationEnvelope, type AttestationVerifier } from '../attestation/verifier.ts';
import type { Evidence, Fix } from '../evidence/model.ts';
import { parseEvidence } from '../evidence/validate.ts';
import { extractFeatures, type Pseudonymizer } from '../events/features.ts';
import type { Features, VerificationEvent } from '../events/model.ts';
import type { EventStore } from '../events/store.ts';
import type { AttestedStore } from '../history/attested.ts';
import type { HistoryEntry, HistoryStore } from '../history/store.ts';
import { accountSubject, installSubject } from '../history/subjects.ts';
import { HttpError } from '../http/errors.ts';
import type { IpIntelProvider } from '../network/ip-intel.ts';
import { radioQuery, type LocatedRadio, type RadioLocator } from '../network/radio.ts';
import type { Logger } from '../observability/log.ts';
import type { Metrics } from '../observability/metrics.ts';
import { requestHash, sha256 } from '../protocol/binding.ts';
import { Reason, type Decision, type Level } from '../protocol/reasons.ts';
import type { Signal } from '../risk/context.ts';
import type { RiskEngine } from '../risk/engine.ts';
import { resolvePolicy } from '../risk/policy.ts';
import { runShadowModels, type ShadowModel } from '../risk/shadow.ts';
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
  /** Locates the visible Wi-Fi and cells (docs/protocol.md §6.4). Absent: no radio check. */
  radio?: RadioLocator;
  history: HistoryStore;
  /** Installs and accounts that attested before (rule `attestation.downgrade`). */
  attested: AttestedStore;
  engine: RiskEngine;
  signer: DecisionSigner;
  metrics: Metrics;
  logger: Logger;
  tokenTtlSeconds: number;
  /** null when no tenant app uses DeviceCheck flags. */
  deviceCheck?: DeviceCheckFlags | null;
  /** Where each decision is recorded for learning; recording never affects the decision. */
  events: EventStore;
  pseudonymizer: Pseudonymizer;
  shadowModels: readonly ShadowModel[];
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
      // Not stored either: anyone with the public key can name made-up challenges, and keeping a
      // record and a dataset event for each would let them fill memory and disk (T17).
      return this.#hardReject({ tenant, challengeId, platform: challenge?.platform ?? 'unknown', appId: challenge?.appId ?? 'unknown', level: null, context: null, subject: null, installId: null, fingerprint: null, clientIp, startedAtMs, persist: false },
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
      // Counted, not stored: a used challenge can be resubmitted with new bodies until it expires.
      return this.#hardReject({ ...bindingOf(challenge), tenant, challengeId, fingerprint: null, clientIp, startedAtMs, persist: false },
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
    const base: FinishBase = { ...bindingOf(challenge), tenant, challengeId: challenge.id, fingerprint: s.fingerprint, clientIp: s.clientIp, startedAtMs: s.startedAtMs };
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

    // History and attestation state are kept per install and per customer account (`subject`), so
    // rotating the client-chosen install ID does not wipe them (docs/threat-model.md T5). App Attest
    // keys are bound to one install, so on iOS a new install ID also costs a new attested key.
    // Account state only for a subject the customer backend bound (registered context): anyone can
    // name someone else's handle in a challenge, and must not write that account's history (T5).
    const subjects = [installSubject(challenge), ...(challenge.subject && challenge.subjectBound ? [accountSubject(tenant.id, challenge.subject)] : [])];
    const deviceCheck = this.#d.deviceCheck?.enabledFor(app) ? this.#d.deviceCheck : null;
    const deviceToken = deviceCheck && evidence.deviceCheck.status === 'collected' ? evidence.deviceCheck.token : null;
    const policy = resolvePolicy(challenge.level, tenant.policyOverrides);
    const [attestation, ipIntel, histories, previouslyAttested, deviceFlag, radio] = await Promise.all([
      this.#d.attestation.verify(s.envelope, challenge, app, s.requestHash),
      s.clientIp ? this.#d.ipIntel.lookup(s.clientIp).catch((): null => {
        this.#d.metrics.increment('geoverify_dependency_failures_total', { dependency: 'ip_intel' });
        return null;
      }) : Promise.resolve(null),
      Promise.all(subjects.map((subject) => this.#d.history.recent(subject, now))),
      this.#d.attested.any(subjects, now),
      deviceCheck && deviceToken ? deviceCheck.query(app, deviceToken).catch((): DeviceFlag => {
        this.#d.metrics.increment('geoverify_dependency_failures_total', { dependency: 'device_check' });
        return { status: 'unavailable', reason: 'apple_unavailable' };
      }) : Promise.resolve(null),
      this.#locateRadio(evidence, policy.radioMaxObservationAgeMs),
    ]);
    this.#d.metrics.increment('geoverify_attestations_total', { provider: attestation.provider, status: attestation.status });
    const history: HistoryEntry[] = histories.flat();
    if (attestation.status === 'valid') await this.#d.attested.mark(subjects, now);

    const assessment = this.#d.engine.assess({
      evidence, level: challenge.level, policy, serverNowMs: now, attestation, ipIntel, history, deviceCheck: deviceFlag, previouslyAttested, radio,
    });
    const fix = assessment.selectedFix;
    let features: Features = {};
    try {
      features = extractFeatures({
        evidence, level: challenge.level, serverNowMs: now, attestation, ipIntel, history, deviceCheck: deviceFlag,
        previouslyAttested, selectedFix: fix, dimensionScores: assessment.dimensionScores, radio,
      });
    } catch (error) {
      // A feature bug costs a training row, never a decision.
      this.#d.logger.error('feature_extraction_failed', { message: error instanceof Error ? error.message : String(error) });
    }
    if (assessment.decision === 'VERIFIED' && fix) {
      const entry = { latitude: fix.latitude, longitude: fix.longitude, horizontalAccuracyM: fix.horizontalAccuracyM, observedAtMs: now };
      await Promise.all(subjects.map((subject) => this.#d.history.append(subject, entry)));
    }
    const showLocation = fix && (assessment.decision === 'VERIFIED' || assessment.decision === 'SUSPICIOUS');
    const response = await this.#finish(base, {
      decision: assessment.decision,
      reasons: assessment.reasons,
      assurance: assessment.assurance,
      location: showLocation ? { latitude: fix.latitude, longitude: fix.longitude, horizontal_accuracy_m: fix.horizontalAccuracyM, timestamp_ms: fix.timestampMs } : null,
      score: assessment.score,
      signals: assessment.signals,
      attestationProvider: attestation.provider,
      unknownAppAttestKey: attestation.status === 'unavailable' && attestation.reason === 'key_not_registered',
      features,
      fix,
    });
    if (deviceCheck && deviceToken && deviceCheck.shouldFlag(app, { decision: assessment.decision, signals: assessment.signals, attestation, current: deviceFlag })) {
      deviceCheck.flag(app, deviceToken, {
        tenant: tenant.id, verificationId: response.verification_id,
        ...(attestation.status === 'valid' && attestation.keyId ? { keyId: attestation.keyId } : {}),
      });
    }
    return response;
  }

  /** The radio estimate, or null: not collected, nothing usable, unknown to the locator, or the locator is down. */
  async #locateRadio(evidence: Evidence, maxObservationAgeMs: number): Promise<LocatedRadio | null> {
    const locator = this.#d.radio;
    if (!locator || locator.provider === 'none') return null;
    const query = radioQuery(evidence, maxObservationAgeMs);
    if (!query) return null;
    try {
      const estimate = await locator.locate(query);
      this.#d.metrics.increment('geoverify_radio_lookups_total', { provider: locator.provider, result: estimate ? estimate.source : 'not_found' });
      return estimate ? { ...estimate, maxAgeMs: query.maxAgeMs } : null;
    } catch {
      this.#d.metrics.increment('geoverify_radio_lookups_total', { provider: locator.provider, result: 'failed' });
      this.#d.metrics.increment('geoverify_dependency_failures_total', { dependency: 'radio_locator' });
      return null;
    }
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
      // Effective level (T2) and the customer's binding values (T3): null when absent.
      lvl: base.level, ctx: base.context, subj: base.subject,
      loc: outcome.location ? { lat: outcome.location.latitude, lon: outcome.location.longitude, acc: outcome.location.horizontal_accuracy_m, ts: outcome.location.timestamp_ms } : null,
    });
    const response: VerificationResponse = {
      verification_id: id,
      challenge_id: base.challengeId,
      decision: outcome.decision,
      reasons: outcome.reasons,
      assurance: outcome.assurance,
      verification_level: base.level,
      location: outcome.location,
      evaluated_at_ms: now,
      decision_token: token,
      ...(outcome.unknownAppAttestKey ? { attestation_key_registered: false as const } : {}),
    };
    const record: VerificationRecord = {
      id, tenantId: base.tenant.id, challengeId: base.challengeId, fingerprint: base.fingerprint,
      platform: base.platform, appId: base.appId, context: base.context, subject: base.subject, score: outcome.score, signals: outcome.signals,
      attestationProvider: outcome.attestationProvider, response,
    };
    if (base.persist !== false) await this.#d.verifications.put(record);

    const latency = now - base.startedAtMs;
    this.#d.metrics.increment('geoverify_verifications_total', { decision: outcome.decision, platform: base.platform });
    this.#d.metrics.observeLatency('geoverify_verification_latency_ms', latency);
    this.#d.logger.info('verification', {
      tenant: base.tenant.id, verification_id: id, decision: outcome.decision, reasons: outcome.reasons,
      rules: outcome.signals.map((sig) => sig.rule), score: outcome.score, assurance: outcome.assurance, latency_ms: latency,
    });
    if (base.persist !== false) this.#recordEvent(base, outcome, id, now);
    return response;
  }

  /** The learning dataset's row for this decision, with what each shadow model would have decided. */
  #recordEvent(base: FinishBase, outcome: Outcome, id: string, now: number): void {
    if (!this.#d.events.enabled) return;
    try {
      const features = outcome.features ?? {};
      const shadow = runShadowModels(this.#d.shadowModels, { features, signals: outcome.signals });
      for (const r of shadow) {
        this.#d.metrics.increment('geoverify_shadow_decisions_total', { model: r.model, agrees: String(r.decision === outcome.decision) });
      }
      const event: VerificationEvent = {
        type: 'verification', v: 1, id, tenant: base.tenant.id, at: now,
        platform: base.platform, app: base.appId, level: base.level,
        decision: outcome.decision, reasons: outcome.reasons, assurance: outcome.assurance, score: outcome.score,
        signals: outcome.signals, features,
        keys: this.#d.pseudonymizer.keys(base.tenant.id, { installId: base.installId, subject: base.subject, clientIp: base.clientIp, fix: outcome.fix ?? null }),
        shadow,
      };
      this.#d.events.recordVerification(event);
    } catch (error) {
      this.#d.metrics.increment('geoverify_event_write_failures_total', { type: 'verification' });
      this.#d.logger.error('event_record_failed', { message: error instanceof Error ? error.message : String(error) });
    }
  }
}

interface FinishBase {
  tenant: Tenant;
  /**
   * false: return the signed rejection but keep no record (`GET /v1/verifications/{id}` answers
   * 404) and no dataset event. Used when the challenge is unknown or another tenant's.
   */
  persist?: boolean;
  challengeId: string;
  platform: string;
  appId: string;
  /** null when the challenge is unknown. */
  level: Level | null;
  context: string | null;
  subject: string | null;
  /** Lower-case install ID of the challenge; null when the challenge is unknown. */
  installId: string | null;
  fingerprint: string | null;
  /** Only ever reduced to a pseudonymous /24 or /48 network key in the event store. */
  clientIp: string | null;
  startedAtMs: number;
}

/** What a decision about this challenge is bound to: app, level and the customer's values. */
function bindingOf(c: ChallengeRecord): Pick<FinishBase, 'platform' | 'appId' | 'level' | 'context' | 'subject' | 'installId'> {
  return { platform: c.platform, appId: c.appId, level: c.level, context: c.context, subject: c.subject, installId: c.installId };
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
  /** Absent when the request was refused before its evidence was read. */
  features?: Features;
  fix?: Fix | null;
}
