/**
 * The spool (ARCHITECTURE §2.4): messages wait on disk until the server has stored them,
 * so a server that is down or busy loses nothing below the limit, and a collector that
 * restarts resumes where it stopped.
 *
 * One folder per sender, each a queue of segment files: append-only NDJSON, one envelope
 * per line, named by a sequence number shared by every sender, so the oldest segment of
 * the whole spool has the lowest number. `cursor.json` says how far the oldest segment of
 * the sender has been sent. A batch is read from the cursor and committed once the server
 * answered 200, so delivery is at least once: a crash between that answer and the commit
 * sends the batch again. Records are written in order and read in order, so each sender's
 * messages reach the server in the order they arrived.
 *
 * Bound: the bytes not yet sent, on disk and waiting to be written, stay under `maxBytes`.
 * Past it the oldest segment of any sender is deleted and its unsent messages are counted
 * as dropped; when nothing older can go (only the batch being sent remains), the new
 * message is dropped instead. Folders are created `0700` and files `0600`: they hold log
 * messages.
 */
import {
  appendFileSync,
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  renameSync,
  rmSync,
  truncateSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';

export interface Batch {
  sender: string;
  seq: number;
  /** Byte offsets of the batch in its segment. */
  start: number;
  end: number;
  lines: string[];
}

interface Segment {
  seq: number;
  /** Bytes written, always ending with LF. */
  size: number;
  /** Records written. */
  lines: number;
}

interface Queue {
  name: string;
  dir: string;
  /** Ascending sequence numbers; the oldest first. */
  segments: Segment[];
  /** How far `segments[0]` has been sent: bytes and records. */
  offset: number;
  sent: number;
  /** Records not written yet, with their size in bytes including the LF. */
  pending: Array<{ record: string; size: number }>;
  /** Whether new records may go to the last segment (not after a restart or a drop). */
  writable: boolean;
  /** The segment of a batch handed out and not committed or released. */
  inFlight: number | undefined;
}

export interface SpoolOptions {
  directory: string;
  maxBytes: number;
  /** Start a new segment past this size; default `maxBytes / 16`, from 64 KiB to 4 MiB. */
  segmentBytes?: number;
  /** Unsent messages removed to stay under `maxBytes`. */
  onDrop?: (sender: string, messages: number) => void;
}

export interface SpoolStats {
  bytes: number;
  messages: number;
}

const SEGMENT = /^(\d{16})\.ndjson$/;
const CURSOR = 'cursor.json';
const TEMPORARY = 'cursor.json.tmp';
const LF = 0x0a;

const segmentName = (seq: number) => `${String(seq).padStart(16, '0')}.ndjson`;

function countLines(bytes: Buffer): number {
  let count = 0;
  let at = bytes.indexOf(LF);
  while (at !== -1) {
    count += 1;
    at = bytes.indexOf(LF, at + 1);
  }
  return count;
}

function readCursor(path: string): { seq: number; offset: number; sent: number } | undefined {
  try {
    const value: unknown = JSON.parse(readFileSync(path, 'utf8'));
    if (typeof value !== 'object' || value === null) return undefined;
    const { seq, offset, sent } = value as Record<string, unknown>;
    const counts = [seq, offset, sent];
    if (!counts.every((n) => typeof n === 'number' && Number.isSafeInteger(n) && n >= 0)) {
      return undefined;
    }
    return { seq: seq as number, offset: offset as number, sent: sent as number };
  } catch {
    return undefined;
  }
}

export class Spool {
  private readonly queues = new Map<string, Queue>();
  private readonly segmentBytes: number;
  private nextSeq = 1;
  private bytes = 0;

  constructor(private readonly options: SpoolOptions) {
    this.segmentBytes =
      options.segmentBytes ??
      Math.min(4 * 1024 * 1024, Math.max(64 * 1024, Math.floor(options.maxBytes / 16)));
  }

  /** Open the queues of `senders`, with what an earlier run left in them. */
  open(senders: readonly string[]): void {
    mkdirSync(this.options.directory, { recursive: true, mode: 0o700 });
    for (const name of senders) this.queues.set(name, this.recover(name));
  }

  private recover(name: string): Queue {
    const dir = join(this.options.directory, name);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const segments: Segment[] = [];
    for (const file of readdirSync(dir)) {
      const match = SEGMENT.exec(file);
      if (match !== null) segments.push({ seq: Number(match[1]), size: 0, lines: 0 });
    }
    segments.sort((a, b) => a.seq - b.seq);
    const queue: Queue = {
      name,
      dir,
      segments: [],
      offset: 0,
      sent: 0,
      pending: [],
      writable: false,
      inFlight: undefined,
    };
    const cursor = readCursor(join(dir, CURSOR));
    // A queue that a drop emptied points its cursor at the next number of the run that
    // dropped it, which no segment may have now. New segments are numbered from there on:
    // below it, the next start would take them for sent and delete them (S16-R06).
    if (cursor !== undefined) this.nextSeq = Math.max(this.nextSeq, cursor.seq);
    for (const segment of segments) {
      const path = join(dir, segmentName(segment.seq));
      this.nextSeq = Math.max(this.nextSeq, segment.seq + 1);
      // Segments before the cursor's were sent; a crash kept them from being deleted.
      if (cursor !== undefined && segment.seq < cursor.seq) {
        unlinkSync(path);
        continue;
      }
      // A crash in the middle of an append leaves half a record: it was never stored.
      const bytes = readFileSync(path);
      const end = bytes.lastIndexOf(LF) + 1;
      if (end < bytes.length) truncateSync(path, end);
      if (end === 0) {
        unlinkSync(path);
        continue;
      }
      segment.size = end;
      segment.lines = countLines(bytes.subarray(0, end));
      queue.segments.push(segment);
    }
    const head = queue.segments[0];
    if (head !== undefined && cursor !== undefined && cursor.seq === head.seq) {
      queue.offset = Math.min(cursor.offset, head.size);
      queue.sent = Math.min(cursor.sent, head.lines);
    }
    for (const segment of queue.segments) this.bytes += segment.size;
    this.bytes -= queue.offset;
    return queue;
  }

  private queue(sender: string): Queue {
    const queue = this.queues.get(sender);
    if (queue === undefined) throw new Error(`no spool queue for sender ${sender}`);
    return queue;
  }

  private path(queue: Queue, seq: number): string {
    return join(queue.dir, segmentName(seq));
  }

  private saveCursor(queue: Queue): void {
    const head = queue.segments[0];
    const cursor = { seq: head?.seq ?? this.nextSeq, offset: queue.offset, sent: queue.sent };
    const temporary = join(queue.dir, TEMPORARY);
    writeFileSync(temporary, JSON.stringify(cursor), { mode: 0o600 });
    renameSync(temporary, join(queue.dir, CURSOR));
  }

  /**
   * Drop the head segment of `queue`, already sent or not, and point the cursor past it.
   * The queue changes before the disk does: when deleting the file or saving the cursor
   * fails, the error is thrown with the queue already past the segment, and only a
   * restart reads it again (at least once, S16-R04).
   */
  private removeHead(queue: Queue): void {
    const head = queue.segments.shift();
    if (head === undefined) return;
    if (queue.segments.length === 0) queue.writable = false;
    queue.offset = 0;
    queue.sent = 0;
    unlinkSync(this.path(queue, head.seq));
    this.saveCursor(queue);
  }

  /**
   * Delete the oldest segment that is not being sent, in any queue. Returns false when
   * there is none.
   */
  private dropOldest(): boolean {
    let victim: { queue: Queue; index: number; seq: number } | undefined;
    for (const queue of this.queues.values()) {
      const index = queue.segments.findIndex((segment) => segment.seq !== queue.inFlight);
      const segment = queue.segments[index];
      if (segment !== undefined && (victim === undefined || segment.seq < victim.seq)) {
        victim = { queue, index, seq: segment.seq };
      }
    }
    if (victim === undefined) return false;
    const { queue, index } = victim;
    const segment = queue.segments[index];
    if (segment === undefined) return false;
    const unsentBytes = index === 0 ? segment.size - queue.offset : segment.size;
    const unsentLines = index === 0 ? segment.lines - queue.sent : segment.lines;
    // Count first, then touch the disk: a disk error must leave neither the bound nor the
    // count of dropped messages wrong (S16-R04).
    this.bytes -= unsentBytes;
    if (unsentLines > 0) this.options.onDrop?.(queue.name, unsentLines);
    if (index === 0) {
      this.removeHead(queue);
    } else {
      queue.segments.splice(index, 1);
      if (index === queue.segments.length) queue.writable = false;
      unlinkSync(this.path(queue, segment.seq));
    }
    return true;
  }

  /**
   * Queue one record (an envelope, without its LF) for `sender`. Returns false when it was
   * dropped because the spool is full. Throws when the disk fails while older messages
   * are dropped to make room: they are gone and counted, this record is not queued.
   */
  append(sender: string, record: string): boolean {
    const queue = this.queue(sender);
    const size = Buffer.byteLength(record) + 1;
    if (this.bytes + size > this.options.maxBytes) {
      // Write what waits in memory first, so the oldest messages are in segments that can go.
      try {
        this.flush();
      } catch {
        // A full disk: drop what can be dropped below; the next flush tries again.
      }
      while (this.bytes + size > this.options.maxBytes) {
        if (!this.dropOldest()) {
          this.options.onDrop?.(sender, 1);
          return false;
        }
      }
    }
    queue.pending.push({ record, size });
    this.bytes += size;
    return true;
  }

  /**
   * Write every queued record to segments of at most `segmentBytes` (a larger record gets
   * one of its own). A failed write (a full disk) throws and keeps the records that were
   * not written queued, still counted against `maxBytes`, for the next flush; what it
   * wrote of them is undone first (`undoAppend`).
   */
  flush(): void {
    for (const queue of this.queues.values()) {
      while (queue.pending.length > 0) {
        const last = queue.segments[queue.segments.length - 1];
        // The segment of a batch being sent does not grow: it could not be dropped.
        const reuse =
          last !== undefined &&
          queue.writable &&
          last.size < this.segmentBytes &&
          last.seq !== queue.inFlight;
        const target = reuse ? last : { seq: this.nextSeq, size: 0, lines: 0 };
        const room = this.segmentBytes - target.size;
        let count = 0;
        let bytes = 0;
        for (const { size } of queue.pending) {
          if (count > 0 && bytes + size > room) break;
          bytes += size;
          count += 1;
        }
        const chunk = queue.pending.slice(0, count);
        try {
          appendFileSync(
            this.path(queue, target.seq),
            `${chunk.map(({ record }) => record).join('\n')}\n`,
            { mode: 0o600 },
          );
        } catch (err) {
          this.undoAppend(queue, target, reuse);
          throw err;
        }
        if (!reuse) {
          this.nextSeq += 1;
          if (queue.segments.length === 0) {
            queue.offset = 0;
            queue.sent = 0;
          }
          queue.segments.push(target);
          queue.writable = true;
        }
        target.size += bytes;
        target.lines += count;
        queue.pending.splice(0, count);
      }
    }
  }

  /**
   * A write that failed (a full disk) may have written part of its chunk. Offsets are
   * counted from the sizes the spool records, so the file is cut back to that size, or a
   * new segment removed, and the next flush writes the chunk whole (S16-R03). If even that
   * fails, nothing more goes to that file in this run: reads stop at the recorded size,
   * and a restart keeps its whole records, which may then be sent twice (at least once).
   */
  private undoAppend(queue: Queue, target: Segment, reused: boolean): void {
    const path = this.path(queue, target.seq);
    try {
      if (reused) truncateSync(path, target.size);
      else rmSync(path, { force: true });
    } catch {
      if (reused) queue.writable = false;
      else this.nextSeq += 1;
    }
  }

  /**
   * The next batch of `sender`: at most `maxMessages` records and, unless one record is
   * larger on its own, at most `maxBytes`. Only written records are read: call `flush`
   * first. Returns undefined when everything written has been sent.
   */
  peek(sender: string, maxMessages: number, maxBytes: number): Batch | undefined {
    const queue = this.queue(sender);
    for (;;) {
      const head = queue.segments[0];
      if (head === undefined) return undefined;
      if (queue.offset < head.size) break;
      // Sent to the end: the last segment may still grow, an older one is done.
      if (queue.segments.length === 1) return undefined;
      this.removeHead(queue);
    }
    const head = queue.segments[0];
    if (head === undefined) return undefined;
    const start = queue.offset;
    const available = head.size - start;
    const fd = openSync(this.path(queue, head.seq), 'r');
    let chunk: Buffer;
    try {
      let buffer = Buffer.alloc(Math.min(available, maxBytes));
      readSync(fd, buffer, 0, buffer.length, start);
      if (buffer.lastIndexOf(LF) === -1) {
        // One record larger than maxBytes: it goes alone.
        buffer = Buffer.alloc(available);
        readSync(fd, buffer, 0, buffer.length, start);
        chunk = buffer.subarray(0, buffer.indexOf(LF) + 1);
      } else {
        chunk = buffer.subarray(0, buffer.lastIndexOf(LF) + 1);
      }
    } finally {
      closeSync(fd);
    }
    let lines = chunk.toString('utf8').split('\n');
    lines.pop();
    let end = start + chunk.length;
    if (lines.length > maxMessages) {
      lines = lines.slice(0, maxMessages);
      end = start + Buffer.byteLength(`${lines.join('\n')}\n`);
    }
    queue.inFlight = head.seq;
    return { sender, seq: head.seq, start, end, lines };
  }

  /**
   * The server stored `batch`: move the cursor past it. When the disk refuses the new
   * cursor this throws, with the spool already past the batch: it is not read again in this
   * run, and a restart sends it again (at least once).
   */
  commit(batch: Batch): void {
    const queue = this.queue(batch.sender);
    queue.inFlight = undefined;
    const head = queue.segments[0];
    if (head === undefined || head.seq !== batch.seq || queue.offset !== batch.start) return;
    queue.offset = batch.end;
    queue.sent += batch.lines.length;
    this.bytes -= batch.end - batch.start;
    if (queue.offset >= head.size && queue.segments.length > 1) this.removeHead(queue);
    else this.saveCursor(queue);
  }

  /** `batch` was not stored and will be read again. */
  release(batch: Batch): void {
    this.queue(batch.sender).inFlight = undefined;
  }

  stats(): SpoolStats {
    let messages = 0;
    for (const queue of this.queues.values()) {
      for (const segment of queue.segments) messages += segment.lines;
      messages += queue.pending.length - queue.sent;
    }
    return { bytes: this.bytes, messages };
  }

  /** Messages of `sender` not sent yet, written or not. */
  waiting(sender: string): number {
    const queue = this.queue(sender);
    const written = queue.segments.reduce((sum, segment) => sum + segment.lines, 0);
    return written - queue.sent + queue.pending.length;
  }
}
