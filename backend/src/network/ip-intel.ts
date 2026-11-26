import { BlockList, isIP } from 'node:net';

export type Anonymizer = 'vpn' | 'proxy' | 'tor' | 'hosting';

/** What IP intelligence knows about the connection's source address. Fields are null when unknown. */
export interface IpIntel {
  country: string | null;
  latitude: number | null;
  longitude: number | null;
  accuracyRadiusKm: number | null;
  anonymizer: Anonymizer | null;
}

/**
 * Pluggable IP intelligence (MaxMind, IPinfo, a Tor exit list, …). Implementations must never
 * throw for an unknown address; return null. A provider outage surfaces as a rejected promise and
 * the network dimension is then skipped (missing evidence, not fraud).
 */
export interface IpIntelProvider {
  lookup(ip: string): Promise<IpIntel | null>;
}

export const noIpIntel: IpIntelProvider = { lookup: async () => null };

export interface StaticRange extends IpIntel {
  cidr: string;
}

/** CIDR table from config. Good for development, tests and pinning known corporate egress ranges. */
export class StaticIpIntelProvider implements IpIntelProvider {
  readonly #ranges: { list: BlockList; intel: IpIntel }[];

  constructor(ranges: StaticRange[]) {
    this.#ranges = ranges.map(({ cidr, ...intel }) => {
      const [network, prefixText] = cidr.split('/');
      const family = isIP(network ?? '');
      const prefix = Number(prefixText);
      if (!network || family === 0 || !Number.isInteger(prefix)) throw new Error(`invalid CIDR in ip intel config: ${cidr}`);
      const list = new BlockList();
      list.addSubnet(network, prefix, family === 6 ? 'ipv6' : 'ipv4');
      return { list, intel };
    });
  }

  async lookup(ip: string): Promise<IpIntel | null> {
    const family = isIP(ip);
    if (family === 0) return null;
    const type = family === 6 ? 'ipv6' : 'ipv4';
    for (const { list, intel } of this.#ranges) if (list.check(ip, type)) return intel;
    return null;
  }
}
