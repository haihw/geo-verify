/**
 * Aggregated, privacy-preserving metrics (AGENT.md §16): counts and latency buckets only, labels
 * from small fixed sets (decision, platform, provider). Never coordinates, IPs or IDs.
 */
const LATENCY_BUCKETS_MS = [5, 10, 25, 50, 100, 250, 500, 1000, 2000, 5000];

export class Metrics {
  readonly #counters = new Map<string, number>();
  readonly #latency = new Map<string, { buckets: number[]; sum: number; count: number }>();

  increment(name: string, labels: Record<string, string> = {}): void {
    const key = seriesKey(name, labels);
    this.#counters.set(key, (this.#counters.get(key) ?? 0) + 1);
  }

  observeLatency(name: string, ms: number, labels: Record<string, string> = {}): void {
    const key = seriesKey(name, labels);
    const h = this.#latency.get(key) ?? { buckets: LATENCY_BUCKETS_MS.map(() => 0), sum: 0, count: 0 };
    LATENCY_BUCKETS_MS.forEach((le, i) => { if (ms <= le) h.buckets[i]! += 1; });
    h.sum += ms;
    h.count += 1;
    this.#latency.set(key, h);
  }

  counter(name: string, labels: Record<string, string> = {}): number {
    return this.#counters.get(seriesKey(name, labels)) ?? 0;
  }

  /** Prometheus text exposition format. */
  render(): string {
    const lines: string[] = [];
    for (const [key, value] of this.#counters) lines.push(`${key} ${value}`);
    for (const [key, h] of this.#latency) {
      const { name, labels } = splitKey(key);
      LATENCY_BUCKETS_MS.forEach((le, i) => lines.push(`${name}_bucket${joinLabels(labels, `le="${le}"`)} ${h.buckets[i]}`));
      lines.push(`${name}_bucket${joinLabels(labels, 'le="+Inf"')} ${h.count}`);
      lines.push(`${name}_sum${labels} ${h.sum}`);
      lines.push(`${name}_count${labels} ${h.count}`);
    }
    return lines.sort().join('\n') + '\n';
  }
}

function seriesKey(name: string, labels: Record<string, string>): string {
  const entries = Object.entries(labels).sort(([a], [b]) => a.localeCompare(b));
  return entries.length === 0 ? name : `${name}{${entries.map(([k, v]) => `${k}="${v.replace(/["\\\n]/g, '_')}"`).join(',')}}`;
}

function splitKey(key: string): { name: string; labels: string } {
  const i = key.indexOf('{');
  return i < 0 ? { name: key, labels: '' } : { name: key.slice(0, i), labels: key.slice(i) };
}

function joinLabels(labels: string, extra: string): string {
  return labels ? `${labels.slice(0, -1)},${extra}}` : `{${extra}}`;
}
