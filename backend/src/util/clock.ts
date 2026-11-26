/** Source of server time. Injected everywhere so tests are deterministic. */
export interface Clock {
  nowMs(): number;
}

export const systemClock: Clock = { nowMs: () => Date.now() };
