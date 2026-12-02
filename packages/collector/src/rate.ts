/**
 * Messages per second per sender address: a token bucket that refills at `rate` per
 * second and holds at most one second of messages. Past it, messages are dropped and
 * counted; over UDP there is no way to slow a sender down, and over TCP dropping keeps one
 * noisy sender from filling the spool for everyone. At most `maxTracked` addresses are
 * remembered; the least recently seen is forgotten first.
 */

interface Bucket {
  tokens: number;
  at: number;
}

export class RateLimiter {
  private readonly buckets = new Map<string, Bucket>();

  constructor(
    private readonly now: () => number = Date.now,
    private readonly maxTracked = 10_000,
  ) {}

  /** Whether `key` may send one more message at `rate` per second. */
  take(key: string, rate: number): boolean {
    const now = this.now();
    let bucket = this.buckets.get(key);
    if (bucket === undefined) {
      if (this.buckets.size >= this.maxTracked) {
        const oldest = this.buckets.keys().next().value;
        if (oldest !== undefined) this.buckets.delete(oldest);
      }
      bucket = { tokens: rate, at: now };
    } else {
      // Re-insert, so the map's order is the order of last use.
      this.buckets.delete(key);
      const elapsed = Math.max(now - bucket.at, 0);
      bucket = { tokens: Math.min(rate, bucket.tokens + (elapsed * rate) / 1000), at: now };
    }
    this.buckets.set(key, bucket);
    if (bucket.tokens < 1) return false;
    bucket.tokens -= 1;
    return true;
  }
}
