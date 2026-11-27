// End-to-end demo without a phone: starts the backend in-process, plays the SDK's part with the
// shared sample evidence (test-vectors/evidence), and prints each decision.
// Then reports outcomes for those verifications, as a customer backend would, so the event store
// under backend/var/events holds a small labelled dataset (npm run export-dataset -- --dir var/events).
// Usage: npm run demo
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createHandler } from '../src/app.ts';
import { loadConfig } from '../src/config.ts';
import { silentLogger } from '../src/observability/log.ts';
import { createServices } from '../src/services.ts';
import { verifyDecisionToken } from '../src/token/signer.ts';

const root = new URL('../../', import.meta.url);
const config = loadConfig(new URL('backend/config/dev.json', root).pathname);
const services = createServices(config, { logger: silentLogger });
const server = createServer(createHandler(services)).listen(0, '127.0.0.1');
await new Promise((r) => server.once('listening', r));
const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
const headers = { 'content-type': 'application/json', 'x-geoverify-client-key': 'pk_test_localdev' };

async function run(sample: string, level: 'standard' | 'high' = 'standard') {
  const evidence = JSON.parse(readFileSync(new URL(`test-vectors/evidence/${sample}`, root), 'utf8'));
  const challenge: any = await (await fetch(`${base}/v1/challenges`, {
    method: 'POST', headers,
    body: JSON.stringify({ platform: evidence.platform, app_id: evidence.app.app_id, install_id: evidence.device.install_id, sdk_version: '0.1.0', verification_level: level }),
  })).json();
  // Re-time the sample to "now" and bind it to the fresh challenge, as the SDK would.
  const shift = Date.now() - evidence.collected_at_ms;
  evidence.challenge_id = challenge.challenge_id;
  evidence.collected_at_ms += shift;
  for (const fix of evidence.location.fixes ?? []) fix.timestamp_ms += shift;
  const result: any = await (await fetch(`${base}/v1/verifications`, {
    method: 'POST', headers,
    body: JSON.stringify({
      challenge_id: challenge.challenge_id,
      evidence: Buffer.from(JSON.stringify(evidence)).toString('base64url'),
      attestation: { provider: 'none', unavailable_reason: 'unsupported' },
    }),
  })).json();
  const jwks: any = await (await fetch(`${base}/v1/keys`)).json();
  const claims = verifyDecisionToken(result.decision_token, jwks, Math.floor(Date.now() / 1000));
  console.log(`${sample.padEnd(32)} level=${level.padEnd(8)} → ${result.decision.padEnd(16)} ${JSON.stringify(result.reasons)}  token ${claims ? 'verified' : 'INVALID'}`);
  return result as { verification_id: string };
}

const results: { sample: string; id: string }[] = [];
for (const sample of ['ios-valid.json', 'android-valid.json', 'android-mock-location.json', 'ios-jailbroken.json', 'ios-permission-denied.json', 'ios-approximate-only.json', 'android-emulator-teleport.json']) {
  results.push({ sample, id: (await run(sample)).verification_id });
}
results.push({ sample: 'ios-valid.json', id: (await run('ios-valid.json', 'high')).verification_id });

// What the customer learned later (made up for the demo: the spoofing samples were fraud).
const spoofed = /mock-location|emulator-teleport/;
const outcomes: any = await (await fetch(`${base}/v1/outcomes`, {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: 'Bearer sk_test_localdev_only' },
  body: JSON.stringify({
    outcomes: results.map(({ sample, id }) => spoofed.test(sample)
      ? { verification_id: id, label: 'fraud', category: 'location_spoofing', source: 'manual_review' }
      : { verification_id: id, label: 'legitimate', source: 'manual_review' }),
  }),
})).json();
await services.events.flush();
console.log(`\noutcomes reported: ${outcomes.accepted} accepted, ${outcomes.rejected} rejected`);
if (config.events.store === 'jsonl') console.log(`events in ${config.events.directory}; export them with: npm run export-dataset -- --dir ${config.events.directory}`);
server.close();
