/**
 * Forwarding (ARCHITECTURE §2.4): each sender's spooled messages go to
 * `POST <server>/api/ingest?source=...&host=...&tz=...&ack=stored` as gzip NDJSON, one
 * request per batch, with the collector's token. One loop per sender, so a sender the
 * server refuses does not hold the others back.
 *
 * - `200`: the batch is stored; the spool moves past it.
 * - `429`, `503` (with `Retry-After`), any other `5xx`, a timeout or a network error: the
 *   same batch is sent again after the server's wait, or after a backoff that doubles
 *   from one second to thirty.
 * - `400`, `401`, `403`, `413`, `415`: a configuration problem (a token outside its scope,
 *   a host the server refuses). The batch stays in the spool and is tried again every
 *   minute, so fixing the configuration loses nothing; the spool's bound applies meanwhile.
 */
import { request as httpRequest, type IncomingMessage } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { gzipSync } from 'node:zlib';
import { z } from 'zod';
import type { CollectorSource } from './config.js';
import type { Logger } from './log.js';
import type { Batch, Spool } from './spool.js';

export interface Destination {
  source: CollectorSource;
  host: string;
  timezone: string;
}

export interface ForwarderOptions {
  /** The server's base URL; requests go to `api/ingest` below it. */
  url: string;
  token: string;
  /** PEM of a CA to trust for the server's certificate. */
  ca?: Buffer | undefined;
  destinations: ReadonlyMap<string, Destination>;
  spool: Spool;
  maxMessages: number;
  maxBytes: number;
  /** How often a sender with nothing to send looks again. */
  idleMs: number;
  log: Logger;
  timeoutMs?: number;
  /** Waits between attempts; tests replace it. */
  sleep?: (ms: number, signal: AbortSignal) => Promise<void>;
  onSent?: (sender: string, messages: number, rejected: number) => void;
  onFailure?: (sender: string, reason: string) => void;
}

export type PostResult =
  | { kind: 'stored'; accepted: number; rejected: number; reasons: Record<string, number> }
  | { kind: 'retry'; waitMs: number | undefined; reason: string }
  | { kind: 'refused'; status: number; reason: string };

/**
 * The server's summary. It lists its first 20 rejected lines, each with one of its own
 * fixed reasons; they are only for the log, so a list this collector cannot read must not
 * cost it the counts.
 */
const summarySchema = z
  .object({
    accepted: z.number(),
    rejected: z.number(),
    rejections: z
      .array(z.object({ reason: z.string() }).loose())
      .optional()
      .catch(undefined),
  })
  .loose();
const MAX_LOGGED_REJECTIONS = 20;
const MAX_REASON_LENGTH = 120;

/** How many of the listed rejections gave each reason, for the log. */
function countReasons(rejections: ReadonlyArray<{ reason: string }> = []): Record<string, number> {
  const counts = new Map<string, number>();
  for (const { reason } of rejections.slice(0, MAX_LOGGED_REJECTIONS)) {
    const key = reason.slice(0, MAX_REASON_LENGTH);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return Object.fromEntries(counts);
}
const MAX_RESPONSE_BYTES = 64 * 1024;
const BACKOFF_START_MS = 1000;
const BACKOFF_MAX_MS = 30_000;
const REFUSED_WAIT_MS = 60_000;
const REFUSED = new Set([400, 401, 403, 413, 415]);

/** `Retry-After` in seconds (the server sends seconds), capped at five minutes. */
export function retryAfterMs(header: string | string[] | undefined): number | undefined {
  const value = Array.isArray(header) ? header[0] : header;
  if (value === undefined || !/^\d{1,6}$/.test(value.trim())) return undefined;
  return Math.min(Number(value.trim()) * 1000, 300_000);
}

function sleepFor(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const timer = setTimeout(done, ms);
    function done() {
      clearTimeout(timer);
      signal.removeEventListener('abort', done);
      resolve();
    }
    signal.addEventListener('abort', done, { once: true });
  });
}

export class Forwarder {
  private readonly controller = new AbortController();
  private loops: Array<Promise<void>> = [];
  private readonly base: URL;

  constructor(private readonly options: ForwarderOptions) {
    const url = new URL(options.url);
    if (!url.pathname.endsWith('/')) url.pathname = `${url.pathname}/`;
    this.base = url;
  }

  start(): void {
    for (const sender of this.options.destinations.keys()) {
      this.loops.push(this.loop(sender));
    }
  }

  /** Stop after the requests in progress; their batches stay in the spool if unanswered. */
  async stop(): Promise<void> {
    this.controller.abort();
    await Promise.all(this.loops);
    this.loops = [];
  }

  private sleep(ms: number): Promise<void> {
    const sleep = this.options.sleep ?? sleepFor;
    return sleep(ms, this.controller.signal);
  }

  private async loop(sender: string): Promise<void> {
    const { spool, maxMessages, maxBytes, idleMs, log } = this.options;
    let backoff = BACKOFF_START_MS;
    while (!this.controller.signal.aborted) {
      let batch: Batch | undefined;
      try {
        batch = spool.peek(sender, maxMessages, maxBytes);
      } catch (err) {
        log.error('could not read the spool', { sender, error: String(err) });
        await this.sleep(BACKOFF_MAX_MS);
        continue;
      }
      if (batch === undefined) {
        await this.sleep(idleMs);
        continue;
      }
      const result = await this.post(sender, batch);
      if (result.kind === 'stored') {
        try {
          spool.commit(batch);
        } catch (err) {
          // The spool is past the batch already; only a restart would send it again. An
          // error thrown here would end this loop, and the process with it (S16-R04).
          log.error('could not record a delivered batch in the spool', {
            sender,
            error: String(err),
          });
        }
        backoff = BACKOFF_START_MS;
        this.options.onSent?.(sender, batch.lines.length, result.rejected);
        if (result.rejected > 0) {
          // Not sent again: the server would reject them again. The reasons say why, for
          // the first of them: a host outside the sender's `hosts`, a line it cannot read.
          log.warn('the server rejected some messages', {
            sender,
            rejected: result.rejected,
            reasons: result.reasons,
          });
        }
        continue;
      }
      spool.release(batch);
      this.options.onFailure?.(sender, result.reason);
      if (result.kind === 'refused') {
        log.error('the server refused a batch; check the token and the sender', {
          sender,
          status: result.status,
          reason: result.reason,
        });
        await this.sleep(REFUSED_WAIT_MS);
      } else {
        log.warn('could not deliver a batch; trying again', { sender, reason: result.reason });
        // Never sooner than a second, even if a server says `Retry-After: 0`.
        await this.sleep(Math.max(result.waitMs ?? backoff, BACKOFF_START_MS));
        backoff = Math.min(backoff * 2, BACKOFF_MAX_MS);
      }
    }
  }

  /** Send one batch and say what the server did with it. */
  post(sender: string, batch: Batch): Promise<PostResult> {
    const destination = this.options.destinations.get(sender);
    if (destination === undefined) {
      return Promise.resolve({ kind: 'refused', status: 0, reason: 'unknown sender' });
    }
    const url = new URL('api/ingest', this.base);
    url.searchParams.set('source', destination.source);
    url.searchParams.set('host', destination.host);
    url.searchParams.set('tz', destination.timezone);
    url.searchParams.set('ack', 'stored');
    const body = gzipSync(`${batch.lines.join('\n')}\n`);
    const send = url.protocol === 'https:' ? httpsRequest : httpRequest;
    return new Promise<PostResult>((resolve) => {
      let response: IncomingMessage | undefined;
      const req = send(
        url,
        {
          method: 'POST',
          headers: {
            authorization: `Bearer ${this.options.token}`,
            'content-type': 'application/x-ndjson',
            'content-encoding': 'gzip',
            'content-length': String(body.length),
            'user-agent': 'centinela-collector/0.1.0',
          },
          timeout: this.options.timeoutMs ?? 30_000,
          ...(this.options.ca === undefined ? {} : { ca: this.options.ca }),
        },
        (res) => {
          response = res;
          // The status decides, also when the body after it is cut off: a 200 means the
          // batch is stored, and sending it again would store it twice (S16-R05).
          readBody(res).then(
            (text) => resolve(interpret(res, text)),
            () => resolve(interpret(res, '')),
          );
        },
      );
      req.on('timeout', () => req.destroy(new Error('request timed out')));
      req.on('error', (err) =>
        resolve(
          response === undefined
            ? { kind: 'retry', waitMs: undefined, reason: err.message }
            : interpret(response, ''),
        ),
      );
      req.end(body);
    });
  }
}

function readBody(res: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    res.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size <= MAX_RESPONSE_BYTES) chunks.push(chunk);
    });
    res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    res.on('error', reject);
  });
}

function interpret(res: IncomingMessage, text: string): PostResult {
  const status = res.statusCode ?? 0;
  if (status === 200) {
    // Stored either way: sending it again would store it twice.
    try {
      const summary = summarySchema.parse(JSON.parse(text));
      return {
        kind: 'stored',
        accepted: summary.accepted,
        rejected: summary.rejected,
        reasons: countReasons(summary.rejections),
      };
    } catch {
      return { kind: 'stored', accepted: 0, rejected: 0, reasons: {} };
    }
  }
  if (REFUSED.has(status)) return { kind: 'refused', status, reason: `HTTP ${status}` };
  return {
    kind: 'retry',
    waitMs: status === 429 || status === 503 ? retryAfterMs(res.headers['retry-after']) : undefined,
    reason: `HTTP ${status}`,
  };
}
