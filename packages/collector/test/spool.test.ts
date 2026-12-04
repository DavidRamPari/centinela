/**
 * The disk spool: order, at-least-once commits, recovery after a restart or a crash in
 * the middle of a write, and the bound on its size.
 */
import { appendFileSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { Spool } from '../src/spool.js';
import { tempDir } from './helpers.js';

let dirs: Array<{ remove(): void }> = [];
afterEach(() => {
  for (const dir of dirs) dir.remove();
  dirs = [];
});

function spoolIn(maxBytes = 1024 * 1024, segmentBytes = 1024) {
  const dir = tempDir('spool-');
  dirs.push(dir);
  const dropped: Array<[string, number]> = [];
  const make = () => {
    const spool = new Spool({
      directory: dir.path,
      maxBytes,
      segmentBytes,
      onDrop: (sender, messages) => dropped.push([sender, messages]),
    });
    spool.open(['a', 'b']);
    return spool;
  };
  return { dir: dir.path, dropped, make };
}

const record = (n: number, pad = 0) =>
  JSON.stringify({ message: `<13>m${n}`, pad: 'x'.repeat(pad) });

/** Read and commit everything of `sender`, in batches. */
function drain(spool: Spool, sender: string, maxMessages = 1000): string[] {
  const out: string[] = [];
  for (;;) {
    const batch = spool.peek(sender, maxMessages, 64 * 1024);
    if (batch === undefined) return out;
    out.push(...batch.lines);
    spool.commit(batch);
  }
}

describe('spool', () => {
  it('gives back what was appended, in order, once', () => {
    const { make } = spoolIn();
    const spool = make();
    for (let n = 0; n < 100; n += 1) spool.append('a', record(n));
    expect(spool.peek('a', 10, 64 * 1024)).toBeUndefined();
    spool.flush();
    expect(drain(spool, 'a', 7)).toEqual(Array.from({ length: 100 }, (_, n) => record(n)));
    expect(drain(spool, 'a')).toEqual([]);
    expect(spool.stats()).toEqual({ bytes: 0, messages: 0 });
  });

  it('keeps senders apart', () => {
    const { make } = spoolIn();
    const spool = make();
    spool.append('a', record(1));
    spool.append('b', record(2));
    spool.flush();
    expect(drain(spool, 'b')).toEqual([record(2)]);
    expect(drain(spool, 'a')).toEqual([record(1)]);
  });

  it('sends a batch again when it was not committed', () => {
    const { make } = spoolIn();
    const spool = make();
    for (let n = 0; n < 5; n += 1) spool.append('a', record(n));
    spool.flush();
    const first = spool.peek('a', 3, 64 * 1024);
    if (first === undefined) throw new Error('no batch');
    spool.release(first);
    expect(spool.peek('a', 3, 64 * 1024)?.lines).toEqual(first.lines);
  });

  it('respects the byte limit of a batch, and sends a record larger than it alone', () => {
    const { make } = spoolIn(1024 * 1024, 64 * 1024);
    const spool = make();
    spool.append('a', record(1, 3000));
    spool.append('a', record(2, 10));
    spool.flush();
    const big = spool.peek('a', 1000, 1000);
    expect(big?.lines).toEqual([record(1, 3000)]);
    if (big) spool.commit(big);
    expect(spool.peek('a', 1000, 1000)?.lines).toEqual([record(2, 10)]);
  });

  it('resumes after a restart where the last commit left it', () => {
    const { make } = spoolIn();
    const first = make();
    for (let n = 0; n < 50; n += 1) first.append('a', record(n));
    first.flush();
    const batch = first.peek('a', 20, 64 * 1024);
    if (batch === undefined) throw new Error('no batch');
    first.commit(batch);
    // A batch read but never answered: the next run sends it again.
    first.peek('a', 10, 64 * 1024);
    const second = make();
    expect(second.stats().messages).toBe(30);
    expect(drain(second, 'a')).toEqual(Array.from({ length: 30 }, (_, n) => record(n + 20)));
  });

  it('drops half a record a crash left at the end of a segment', () => {
    const { dir, make } = spoolIn();
    const first = make();
    first.append('a', record(1));
    first.flush();
    const [segment] = readdirSync(join(dir, 'a')).filter((f) => f.endsWith('.ndjson'));
    if (segment === undefined) throw new Error('no segment');
    appendFileSync(join(dir, 'a', segment), '{"message":"<13>half');
    const second = make();
    expect(drain(second, 'a')).toEqual([record(1)]);
    expect(readFileSync(join(dir, 'a', segment), 'utf8').endsWith('\n')).toBe(true);
    // New records go to a new segment, after what was recovered.
    second.append('a', record(2));
    second.flush();
    expect(drain(second, 'a')).toEqual([record(2)]);
  });

  it('drops the oldest segment past its bound and counts its messages', () => {
    const size = Buffer.byteLength(record(0, 80)) + 1;
    const { make, dropped } = spoolIn(size * 40, size * 10);
    const spool = make();
    for (let n = 0; n < 100; n += 1) {
      spool.append(n % 2 === 0 ? 'a' : 'b', record(n, 80));
      spool.flush();
    }
    expect(spool.stats().bytes).toBeLessThanOrEqual(size * 40);
    const lost = dropped.reduce((sum, [, messages]) => sum + messages, 0);
    const kept = [...drain(spool, 'a'), ...drain(spool, 'b')];
    expect(lost + kept.length).toBe(100);
    expect(lost).toBeGreaterThan(0);
    // What is kept is the newest: nothing older than a dropped message survives.
    const numbers = kept.map((line) => Number(/m(\d+)/.exec(line)?.[1])).sort((x, y) => x - y);
    expect(numbers.at(-1)).toBe(99);
    expect(numbers[0]).toBeGreaterThanOrEqual(lost - 10);
  });

  it('never drops the batch being sent; drops the new message instead', () => {
    const size = Buffer.byteLength(record(0, 80)) + 1;
    const { make, dropped } = spoolIn(size * 3, size * 10);
    const spool = make();
    for (let n = 0; n < 3; n += 1) spool.append('a', record(n, 80));
    spool.flush();
    const batch = spool.peek('a', 1000, 64 * 1024);
    expect(spool.append('a', record(3, 80))).toBe(false);
    expect(dropped).toEqual([['a', 1]]);
    if (batch) spool.commit(batch);
    expect(spool.append('a', record(4, 80))).toBe(true);
  });

  it('numbers new segments after every cursor, so a restart never takes them for sent', () => {
    const size = Buffer.byteLength(record(0, 80)) + 1;
    const dir = tempDir('spool-');
    dirs.push(dir);
    const run = (senders: string[]) => {
      const spool = new Spool({ directory: dir.path, maxBytes: size * 20, segmentBytes: size * 4 });
      spool.open(senders);
      return spool;
    };
    const first = run(['a', 'b']);
    first.append('a', record(0, 80));
    first.flush();
    // b fills the spool: a's only segment is the oldest and goes, and a's cursor now names
    // the next segment number of this run.
    for (let n = 1; n <= 40; n += 1) {
      first.append('b', record(n, 80));
      first.flush();
    }
    expect(first.waiting('a')).toBe(0);
    // b leaves the configuration, so its segments no longer number the next run (S16-R06).
    const second = run(['a']);
    for (let n = 100; n < 103; n += 1) second.append('a', record(n, 80));
    second.flush();
    // Another restart before anything was delivered: nothing may be taken for sent.
    const third = run(['a']);
    expect(drain(third, 'a')).toEqual([100, 101, 102].map((n) => record(n, 80)));
  });

  it('counts the unsent part of a segment that was partly sent before it was dropped', () => {
    const size = Buffer.byteLength(record(0, 80)) + 1;
    const { make, dropped } = spoolIn(size * 6, size * 4);
    const spool = make();
    for (let n = 0; n < 4; n += 1) spool.append('a', record(n, 80));
    spool.flush();
    const batch = spool.peek('a', 1, 64 * 1024);
    if (batch) spool.commit(batch);
    // Room for 3 more: the fourth new message pushes out the old segment's 3 unsent.
    for (let n = 4; n < 8; n += 1) {
      spool.append('a', record(n, 80));
      spool.flush();
    }
    expect(dropped).toEqual([['a', 3]]);
    expect(drain(spool, 'a')).toEqual([4, 5, 6, 7].map((n) => record(n, 80)));
  });
});
