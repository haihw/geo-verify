import { createHash, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, RequestListener, ServerResponse } from 'node:http';
import { registerAppAttestKey } from './attestation/verifier.ts';
import type { Tenant } from './config.ts';
import { HttpError } from './http/errors.ts';
import { clientIp, readJson, sendJson } from './http/request.ts';
import { addressKey } from './ratelimit/keys.ts';
import type { TokenBucketLimiter } from './ratelimit/token-bucket.ts';
import { isObject } from './util/json.ts';
import type { Services } from './services.ts';
import { VERIFICATION_ID_PATTERN } from './util/ids.ts';

/**
 * HTTP routing (docs/protocol.md §4–§9). Device endpoints authenticate with the publishable
 * client key; server-to-server endpoints with a secret key. Bodies are size-limited JSON.
 */
export function createHandler(s: Services): RequestListener {
  const tenantsByClientKey = new Map<string, Tenant>();
  for (const t of s.config.tenants) for (const k of t.clientKeys) tenantsByClientKey.set(k, t);

  const clientTenant = (req: IncomingMessage): Tenant => {
    const key = req.headers['x-geoverify-client-key'];
    const tenant = typeof key === 'string' ? tenantsByClientKey.get(key) : undefined;
    if (!tenant) throw new HttpError(401, 'invalid_client_key', 'missing or unknown client key');
    return tenant;
  };

  const secretTenant = (req: IncomingMessage): Tenant => {
    const auth = req.headers['authorization'];
    const match = typeof auth === 'string' ? /^Bearer (sk_[A-Za-z0-9_]{8,})$/.exec(auth) : null;
    if (match) {
      const hash = createHash('sha256').update(match[1]!).digest();
      for (const t of s.config.tenants) {
        for (const h of t.secretKeySha256) if (timingSafeEqual(hash, Buffer.from(h, 'hex'))) return t;
      }
    }
    throw new HttpError(401, 'invalid_secret_key', 'missing or unknown secret key');
  };

  const limit = (limiter: TokenBucketLimiter, key: string, name: string) => {
    const r = limiter.take(key, s.clock.nowMs());
    if (!r.allowed) {
      s.metrics.increment('geoverify_rate_limited_total', { limit: name });
      throw new HttpError(429, 'rate_limited', 'too many requests', { 'retry-after': String(Math.ceil((r.retryAfterMs ?? 1000) / 1000)) });
    }
  };

  const route = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const path = url.pathname;
    const ip = clientIp(req, s.config.server.trustedProxies);
    const ipKey = addressKey(ip);
    const maxBytes = s.config.server.maxBodyBytes;

    if (req.method === 'GET' && path === '/healthz') return sendJson(res, 200, { status: 'ok' });
    if (req.method === 'GET' && path === '/v1/keys') return sendJson(res, 200, s.signer.jwks(), { 'cache-control': 'public, max-age=300' });
    if (req.method === 'GET' && path === '/metrics' && s.config.server.metricsEnabled) {
      const body = s.metrics.render();
      res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4', 'cache-control': 'no-store' });
      res.end(body);
      return;
    }

    if (req.method === 'POST' && path === '/v1/challenges') {
      const tenant = clientTenant(req);
      limit(s.limits.challengesPerIp, ipKey, 'challenges_per_ip');
      if (s.limits.challengesPerClientKey) {
        const r = s.limits.challengesPerClientKey.take(`tenant:${tenant.id}`, s.clock.nowMs());
        if (!r.allowed) {
          // Every user of the tenant is now locked out: page someone (docs/threat-model.md T4).
          s.logger.warn('tenant_challenge_valve_tripped', { tenant: tenant.id });
          s.metrics.increment('geoverify_rate_limited_total', { limit: 'challenges_per_client_key' });
          throw new HttpError(429, 'rate_limited', 'too many requests', { 'retry-after': String(Math.ceil(r.retryAfterMs / 1000)) });
        }
      }
      const body = await readJson(req, maxBytes);
      const installId = isObject(body) ? body['install_id'] : undefined;
      if (typeof installId === 'string' && installId.length <= 64) limit(s.limits.challengesPerInstall, `install:${tenant.id}:${installId.toLowerCase()}`, 'challenges_per_install');
      const response = await s.challengeService.issue(tenant, body);
      s.metrics.increment('geoverify_challenges_total');
      return sendJson(res, 201, response);
    }

    if (req.method === 'POST' && path === '/v1/attestations/apple') {
      const tenant = clientTenant(req);
      limit(s.limits.verificationsPerIp, ipKey, 'verifications_per_ip');
      limit(s.limits.appAttestRegistrationsPerIp, ipKey, 'app_attest_registrations_per_ip');
      const body = await readJson(req, maxBytes);
      try {
        const result = await registerAppAttestKey({ ...s.attestationDeps, challenges: s.challengeStore }, tenant, body);
        s.metrics.increment('geoverify_app_attest_registrations_total', { status: 'registered' });
        return sendJson(res, 201, result);
      } catch (error) {
        if (error instanceof HttpError) {
          s.metrics.increment('geoverify_app_attest_registrations_total', { status: error.code });
          s.logger.warn('app_attest_registration_failed', { tenant: tenant.id, code: error.code, detail: error.message });
        }
        throw error;
      }
    }

    if (req.method === 'POST' && path === '/v1/verifications') {
      const tenant = clientTenant(req);
      limit(s.limits.verificationsPerIp, ipKey, 'verifications_per_ip');
      const response = await s.verificationService.verify(tenant, await readJson(req, maxBytes), ip);
      return sendJson(res, 200, response);
    }

    if (req.method === 'POST' && path === '/v1/verification-contexts') {
      const tenant = secretTenant(req);
      limit(s.limits.verificationContextsPerTenant, `tenant:${tenant.id}`, 'verification_contexts_per_tenant');
      return sendJson(res, 201, await s.contextService.register(tenant, await readJson(req, maxBytes)));
    }

    if (req.method === 'POST' && path === '/v1/outcomes') {
      const tenant = secretTenant(req);
      if (!s.events.enabled) throw new HttpError(404, 'outcomes_disabled', 'outcome collection is off on this server (events.store is none)');
      limit(s.limits.outcomesPerTenant, `tenant:${tenant.id}`, 'outcomes_per_tenant');
      return sendJson(res, 200, await s.outcomeService.submit(tenant, await readJson(req, maxBytes)));
    }

    const lookup = /^\/v1\/verifications\/([^/]+)$/.exec(path);
    if (req.method === 'GET' && lookup) {
      const tenant = secretTenant(req);
      const id = lookup[1]!;
      const record = VERIFICATION_ID_PATTERN.test(id) ? await s.verificationStore.get(id) : null;
      if (!record || record.tenantId !== tenant.id) throw new HttpError(404, 'not_found', 'unknown verification');
      return sendJson(res, 200, {
        ...record.response,
        platform: record.platform,
        app_id: record.appId,
        context: record.context,
        subject: record.subject,
        risk_score: record.score,
        attestation_provider: record.attestationProvider,
        signals: record.signals.map((sig) => ({ rule: sig.rule, dimension: sig.dimension, action: sig.action, weight: sig.weight, reason: sig.reason, detail: sig.detail ?? null })),
      });
    }

    throw new HttpError(404, 'not_found', 'no such endpoint');
  };

  return (req, res) => {
    route(req, res).catch((error: unknown) => {
      if (error instanceof HttpError) {
        sendJson(res, error.status, { error: { code: error.code, message: error.message } }, error.headers);
        return;
      }
      s.logger.error('unhandled_error', { message: error instanceof Error ? error.message : String(error) });
      s.metrics.increment('geoverify_internal_errors_total');
      if (!res.headersSent) sendJson(res, 500, { error: { code: 'internal_error', message: 'internal error' } });
      else res.destroy();
    });
  };
}
