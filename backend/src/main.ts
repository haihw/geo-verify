import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createTlsServer } from 'node:https';
import { createHandler } from './app.ts';
import { loadConfig } from './config.ts';
import { createServices } from './services.ts';

/**
 * Entry point: `node src/main.ts` (config from GEOVERIFY_CONFIG, default config/dev.json).
 * Production must run behind TLS: either configure `server.tls` or terminate TLS at a proxy listed
 * in `server.trustedProxies`.
 */
const configPath = process.env['GEOVERIFY_CONFIG'] ?? new URL('../config/dev.json', import.meta.url).pathname;
const config = loadConfig(configPath);
if (process.env['NODE_ENV'] === 'production' && !config.signingKeyPath) {
  console.error('refusing to start: signingKeyPath is required in production');
  process.exit(1);
}
const services = createServices(config);
const handler = createHandler(services);
const tls = config.server.tls;
const server = tls
  ? createTlsServer({ cert: readFileSync(tls.certPath), key: readFileSync(tls.keyPath) }, handler)
  : createServer(handler);

server.headersTimeout = 10_000;
server.requestTimeout = 15_000;
const sweeper = setInterval(() => services.sweep(), 30_000);
sweeper.unref();

server.listen(config.server.port, config.server.host, () => {
  services.logger.info('listening', {
    host: config.server.host, port: config.server.port, tls: Boolean(tls), tenants: config.tenants.length,
    app_attest: Boolean(services.attestationDeps.appleRootCa), play_integrity: Boolean(services.attestationDeps.playIntegrity),
  });
});

for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.on(signal, () => {
    services.logger.info('shutting_down', { signal });
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 5000).unref();
  });
}
