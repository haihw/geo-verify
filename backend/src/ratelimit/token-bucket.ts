/**
 * In-process token-bucket rate limiter. Use a shared store (Redis) when running several instances.
 * At most `maxKeys` buckets are kept; the least recently used is dropped first, so a flood of
 * distinct keys costs bounded memory (docs/threat-model.md T11).
 */
export class TokenBucketLimiter {
  readonly #capacity: number;
  readonly #refillPerMs: number;
  readonly #maxKeys: number;
  /** Insertion order = recency: a bucket is re-inserted on every take. */
  readonly #buckets = new Map<string, { tokens: number; updatedAtMs: number }>();

  /** `perMinute` may be fractional (e.g. 50 per day = 50 / 1440). `burst` defaults to `perMinute`. */
  constructor(options: { perMinute: number; burst?: number; maxKeys?: number }) {
    this.#capacity = options.burst ?? options.perMinute;
    this.#refillPerMs = options.perMinute / 60_000;
    this.#maxKeys = options.maxKeys ?? 100_000;
  }

  /** Takes one token. When none is left, returns how long until one is. */
  take(key: string, nowMs: number): { allowed: true } | { allowed: false; retryAfterMs: number } {
    const bucket = this.#buckets.get(key) ?? { tokens: this.#capacity, updatedAtMs: nowMs };
    bucket.tokens = Math.min(this.#capacity, bucket.tokens + (nowMs - bucket.updatedAtMs) * this.#refillPerMs);
    bucket.updatedAtMs = nowMs;
    this.#buckets.delete(key);
    this.#buckets.set(key, bucket);
    if (this.#buckets.size > this.#maxKeys) this.#buckets.delete(this.#buckets.keys().next().value!);
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return { allowed: true };
    }
    return { allowed: false, retryAfterMs: Math.ceil((1 - bucket.tokens) / this.#refillPerMs) };
  }

  get size(): number {
    return this.#buckets.size;
  }

  sweep(nowMs: number): void {
    for (const [key, b] of this.#buckets) {
      if (b.tokens + (nowMs - b.updatedAtMs) * this.#refillPerMs >= this.#capacity) this.#buckets.delete(key);
    }
  }
}
