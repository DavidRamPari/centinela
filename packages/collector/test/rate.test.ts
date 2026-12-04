import { describe, expect, it } from 'vitest';
import { RateLimiter } from '../src/rate.js';

describe('rate limiter', () => {
  it('lets a second of messages through, then refills at the rate', () => {
    let now = 0;
    const limiter = new RateLimiter(() => now);
    const passed = () =>
      Array.from({ length: 20 }, () => limiter.take('10.0.0.1', 10)).filter(Boolean).length;
    expect(passed()).toBe(10);
    now += 500;
    expect(passed()).toBe(5);
    now += 10_000;
    expect(passed()).toBe(10);
  });

  it('counts each address on its own', () => {
    const limiter = new RateLimiter(() => 0);
    for (let i = 0; i < 5; i += 1) limiter.take('a', 5);
    expect(limiter.take('a', 5)).toBe(false);
    expect(limiter.take('b', 5)).toBe(true);
  });

  it('forgets the least recently seen address past its bound', () => {
    let now = 0;
    const limiter = new RateLimiter(() => now, 2);
    expect(limiter.take('a', 1)).toBe(true);
    expect(limiter.take('b', 1)).toBe(true);
    expect(limiter.take('a', 1)).toBe(false);
    // `c` pushes out `b`, the least recently seen; `a` keeps its empty bucket.
    expect(limiter.take('c', 1)).toBe(true);
    expect(limiter.take('a', 1)).toBe(false);
    now += 1;
    expect(limiter.take('b', 1)).toBe(true);
  });
});
