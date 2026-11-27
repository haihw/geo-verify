import { isIP } from 'node:net';

/**
 * The rate-limit key for a client address. IPv4 addresses are keyed as they are. IPv6 addresses
 * are keyed by their /64 prefix: one subscriber or host is routinely given a whole /64, so keying
 * on the full address would hand an attacker 2^64 fresh buckets (docs/threat-model.md T4).
 */
export function addressKey(ip: string | null): string {
  if (!ip) return 'ip:unknown';
  if (isIP(ip) === 4) return `ip:${ip}`;
  const groups = expandIpv6(ip);
  return groups ? `ip6:${groups.slice(0, 4).join(':')}::/64` : `ip:${ip}`;
}

/** The eight 16-bit groups of an IPv6 address, lower-case hex without leading zeros; null if invalid. */
export function expandIpv6(ip: string): string[] | null {
  if (isIP(ip) !== 6) return null;
  let address = ip.split('%')[0]!.toLowerCase();
  // Embedded IPv4 tail (e.g. ::ffff:192.0.2.1, 64:ff9b::192.0.2.1): convert to two hex groups.
  const v4 = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(address);
  if (v4) {
    const [a, b, c, d] = v4.slice(1).map(Number) as [number, number, number, number];
    address = `${address.slice(0, v4.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head, tail] = address.includes('::') ? address.split('::') as [string, string] : [address, null];
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  const missing = 8 - left.length - right.length;
  if (tail === null ? missing !== 0 : missing < 1) return null;
  const groups = [...left, ...Array<string>(tail === null ? 0 : missing).fill('0'), ...right];
  return groups.map((g) => parseInt(g, 16).toString(16));
}
