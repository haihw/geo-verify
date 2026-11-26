/** In-process token-bucket rate limiter. Use a shared store (Redis) when running several instances. */
export class TokenBucketLimiter {
  readonly #capacity: number;
  readonly #refillPerMs: number;
  readonly #buckets = new Map<string, { tokens: number; updatedAtMs: number }>();

  constructor(options: { perMinute: number; burst?: number }) {
    this.#capacity = options.burst ?? options.perMinute;
    this.#refillPerMs = options.perMinute / 60_000;
  }

  /** Takes one token. When none is left, returns how long until one is. */
  take(key: string, nowMs: number): { allowed: true } | { allowed: false; retryAfterMs: number } {
    const bucket = this.#buckets.get(key) ?? { tokens: this.#capacity, updatedAtMs: nowMs };
    bucket.tokens = Math.min(this.#capacity, bucket.tokens + (nowMs - bucket.updatedAtMs) * this.#refillPerMs);
    bucket.updatedAtMs = nowMs;
    this.#buckets.set(key, bucket);
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      return { allowed: true };
    }
    return { allowed: false, retryAfterMs: Math.ceil((1 - bucket.tokens) / this.#refillPerMs) };
  }

  sweep(nowMs: number): void {
    for (const [key, b] of this.#buckets) {
      if (b.tokens + (nowMs - b.updatedAtMs) * this.#refillPerMs >= this.#capacity) this.#buckets.delete(key);
    }
  }
}
