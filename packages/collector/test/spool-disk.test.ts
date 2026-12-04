/**
 * The spool when the disk fails: a write that a full disk cuts short (S16-R03), and
 * progress it cannot record (S16-R04). The real `appendFileSync` runs unless a test asks
 * the next call to write only part of its data and fail, as `write(2)` does when the disk
 * fills in the middle of a chunk; a test can also make cutting a file back, or deleting
 * one, fail. A directory where the cursor's temporary file goes makes saving it fail.
 */
import type * as fs from 'node:fs';
import { mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Spool } from '../src/spool.js';
import { tempDir } from './helpers.js';

const disk = vi.hoisted(() => ({
  cutNextAppendAt: undefined as number | undefined,
  cutBackFails: false,
  unlinkFails: false,
}));

vi.mock('node:fs', async (importOriginal) => {
  const actual = await importOriginal<typeof fs>();
  const appendFileSync: typeof actual.appendFileSync = (path, data, options) => {
    const cut = disk.cutNextAppendAt;
    if (cut === undefined) {
      actual.appendFileSync(path, data, options);
      return;
    }
    disk.cutNextAppendAt = undefined;
    actual.appendFileSync(path, String(data).slice(0, cut), options);
    throw Object.assign(new Error('ENOSPC: no space left on device, write'), { code: 'ENOSPC' });
  };
  const ioError = () => Object.assign(new Error('EIO: i/o error'), { code: 'EIO' });
  const truncateSync: typeof actual.truncateSync = (path, length) => {
    if (disk.cutBackFails) throw ioError();
    actual.truncateSync(path, length);
  };
  const rmSync: typeof actual.rmSync = (path, options) => {
    if (disk.cutBackFails) throw ioError();
    actual.rmSync(path, options);
  };
  const unlinkSync: typeof actual.unlinkSync = (path) => {
    if (disk.unlinkFails) throw ioError();
    actual.unlinkSync(path);
  };
  return { ...actual, appendFileSync, truncateSync, rmSync, unlinkSync };
});

let dirs: Array<{ remove(): void }> = [];
afterEach(() => {
  disk.cutNextAppendAt = undefined;
  disk.cutBackFails = false;
  disk.unlinkFails = false;
  for (const dir of dirs) dir.remove();
  dirs = [];
});

const record = (n: number) => JSON.stringify({ message: `<13>m${n}`, pad: 'x'.repeat(20) });
const SIZE = Buffer.byteLength(record(0)) + 1;

/** Read and commit everything of `sender`; fails instead of looping on a stuck spool. */
function drain(spool: Spool, sender: string): string[] {
  const out: string[] = [];
  for (let guard = 0; guard < 100; guard += 1) {
    const batch = spool.peek(sender, 1000, 64 * 1024);
    if (batch === undefined) return out;
    out.push(...batch.lines);
    spool.commit(batch);
  }
  throw new Error('the spool keeps handing out batches that do not move it forward');
}

describe('a write that a full disk cuts short', () => {
  it.each([
    // Five records fill a segment of five, so the second write starts a new one.
    ['into the open segment', SIZE * 100, false],
    ['into a new segment', SIZE * 5, false],
    ['into the open segment, which cannot be cut back', SIZE * 100, true],
    ['into a new segment, which cannot be removed', SIZE * 5, true],
  ])('%s: every record leaves once, whole (S16-R03)', (_name, segmentBytes, cutBackFails) => {
    const dir = tempDir('spool-disk-');
    dirs.push(dir);
    const make = () => {
      const spool = new Spool({ directory: dir.path, maxBytes: 1024 * 1024, segmentBytes });
      spool.open(['a']);
      return spool;
    };
    const spool = make();
    for (let n = 0; n < 5; n += 1) spool.append('a', record(n));
    spool.flush();
    for (let n = 5; n < 10; n += 1) spool.append('a', record(n));
    disk.cutNextAppendAt = 30;
    disk.cutBackFails = cutBackFails;
    expect(() => spool.flush()).toThrow(/ENOSPC/);
    disk.cutBackFails = false;
    // The disk has room again: the records that waited are written whole.
    spool.flush();
    expect(drain(spool, 'a')).toEqual(Array.from({ length: 10 }, (_, n) => record(n)));
    // After a restart nothing is garbled, and nothing comes back.
    expect(drain(make(), 'a')).toEqual([]);
  });
});

describe('progress the disk cannot record', () => {
  function spoolOf(segmentRecords: number, maxRecords: number) {
    const dir = tempDir('spool-disk-');
    dirs.push(dir);
    const dropped: Array<[string, number]> = [];
    const spool = new Spool({
      directory: dir.path,
      maxBytes: SIZE * maxRecords,
      segmentBytes: SIZE * segmentRecords,
      onDrop: (sender, messages) => dropped.push([sender, messages]),
    });
    spool.open(['a']);
    /** Every cursor save fails until the returned function is called. */
    const blockCursor = () => {
      const blocker = join(dir.path, 'a', 'cursor.json.tmp');
      mkdirSync(blocker);
      return () => rmSync(blocker, { recursive: true });
    };
    return { spool, dropped, blockCursor };
  }

  it('reads the next segment from its start when a sent one cannot be deleted (S16-R04)', () => {
    const { spool } = spoolOf(3, 100);
    for (let n = 0; n < 6; n += 1) spool.append('a', record(n));
    spool.flush();
    const first = spool.peek('a', 3, 64 * 1024);
    if (first === undefined) throw new Error('no batch');
    expect(first.lines).toEqual([0, 1, 2].map(record));
    disk.unlinkFails = true;
    expect(() => spool.commit(first)).toThrow(/EIO/);
    disk.unlinkFails = false;
    expect(drain(spool, 'a')).toEqual([3, 4, 5].map(record));
  });

  it('keeps its bound and its count when a drop cannot save the cursor (S16-R04)', () => {
    const { spool, dropped, blockCursor } = spoolOf(3, 6);
    for (let n = 0; n < 6; n += 1) {
      spool.append('a', record(n));
      spool.flush();
    }
    const unblock = blockCursor();
    // Full: the oldest segment goes, and saving the cursor after it fails.
    expect(() => spool.append('a', record(6))).toThrow(/EISDIR/);
    expect(dropped).toEqual([['a', 3]]);
    expect(spool.stats()).toEqual({ bytes: SIZE * 3, messages: 3 });
    unblock();
    expect(spool.append('a', record(7))).toBe(true);
    spool.flush();
    expect(drain(spool, 'a')).toEqual([3, 4, 5, 7].map(record));
  });
});
