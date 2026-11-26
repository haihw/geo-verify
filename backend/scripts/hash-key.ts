// Prints the SHA-256 hex of a secret key, for tenants[].secretKeySha256 in the config.
// Usage: npm run hash-key -- sk_live_…
import { createHash } from 'node:crypto';

const key = process.argv[2];
if (!key || !/^sk_[A-Za-z0-9_]{8,}$/.test(key)) {
  console.error('usage: npm run hash-key -- sk_<at least 8 characters>');
  process.exit(2);
}
console.log(createHash('sha256').update(key).digest('hex'));
