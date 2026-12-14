import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createTlsServer } from 'node:https';
import { createHandler } from './app.ts';
import { loadConfig } from './config.ts';
import { productionPreflight } from './security/preflight.ts';
import { createServices } from './services.ts';

/**
 * Entry point: `node src/main.ts` (config from GEOVERIFY_CONFIG, default config/dev.json).
 * Production must run behind TLS: either configure `server.tls` or terminate TLS at a proxy listed
 * in `server.trustedProxies`.
 */
const configPath = process.env['GEOVERIFY_CONFIG'] ?? new URL('../config/dev.json', import.meta.url).pathname;
const config = loadConfig(configPath);
const services = createServices(config);
if (process.env['NODE_ENV'] === 'production') {
  // Settings that are fine on a laptop and unsafe in production (docs/threat-model.md T8).
  const { problems, warnings } = productionPreflight(config);
  for (const warning of warnings) services.logger.warn('production_preflight', { warning });
  if (problems.length > 0) {
    for (const problem of problems) services.logger.error('production_preflight', { problem });
    console.error(`refusing to start in production:\n- ${problems.join('\n- ')}`);
    process.exit(1);
  }
}
const handler = createHandler(services);
const tls = config.server.tls;
const server = tls
  ? createTlsServer({ cert: readFileSync(tls.certPath), key: readFileSync(tls.keyPath) }, handler)
  : createServer(handler);

server.headersTimeout = 10_000;
server.requestTimeout = 15_000;
server.maxConnections = config.server.maxConnections;
const sweeper = setInterval(() => services.sweep(), 30_000);
sweeper.unref();

server.listen(config.server.port, config.server.host, () => {
  services.logger.info('listening', {
    host: config.server.host, port: config.server.port, tls: Boolean(tls), tenants: config.tenants.length,
    app_attest: Boolean(services.attestationDeps.appleRootCa), play_integrity: Boolean(services.attestationDeps.playIntegrity),
    app_attest_risk_metric: Boolean(services.riskMetric), device_check_flags: Boolean(services.deviceCheck),
    events: config.events.store, shadow_models: services.shadowModels.map((m) => m.id), radio_locator: services.radioLocator.provider,
  });
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    services.logger.info('shutting_down', { signal });
    // Let queued event writes land before exiting.
    server.close(() => void services.events.flush().finally(() => process.exit(0)));
    setTimeout(() => process.exit(1), 5000).unref();
  });
}
