/**
 * Outbound HTTP for connectors (S17-07): what a source answers is untrusted input. Every
 * request has a deadline, every body a size limit, and errors carry Centinela's own words
 * with the source's codes after they are checked, never the source's free text, a URL's
 * query or anything a credential could be in.
 */
import type { ConnectorErrorCode } from '@centinela/shared';

/**
 * The part of `fetch` connectors use, so tests replay recorded pages without a network.
 * `redirect` is always `manual`: a redirect is handed back, never followed (`send`).
 */
export type Fetch = (
  url: string,
  init: {
    method: 'GET' | 'POST';
    headers: Record<string, string>;
    body?: string;
    signal: AbortSignal;
    redirect: 'manual';
  },
) => Promise<Response>;

/** A request to a source failed; `code` says how, `message` in Centinela's words. */
export class SourceError extends Error {
  constructor(
    readonly code: ConnectorErrorCode,
    message: string,
    /** The source asked to wait this long (HTTP 429 with `Retry-After`). */
    readonly retryAfterMs?: number,
  ) {
    super(message);
    this.name = 'SourceError';
  }
}

/** An HTTP date in RFC 9110's fixed format: `Mon, 07 Dec 2026 12:00:00 GMT`. */
const HTTP_DATE = /^[A-Za-z]{3}, \d{2} [A-Za-z]{3} \d{4} \d{2}:\d{2}:\d{2} GMT$/;

/** The longest `Retry-After` honoured; a source asking for more is asked again after this. */
export const MAX_RETRY_AFTER_MS = 60 * 60_000;

/**
 * `Retry-After` in seconds or as an HTTP date (RFC 9110), as milliseconds from `now`,
 * between one second and an hour; undefined when absent or unreadable.
 */
export function retryAfterMs(header: string | null, now: Date): number | undefined {
  if (header === null) return undefined;
  const text = header.trim();
  let ms: number;
  if (/^\d{1,9}$/.test(text)) {
    ms = Number(text) * 1000;
  } else if (HTTP_DATE.test(text)) {
    const at = Date.parse(text);
    if (Number.isNaN(at)) return undefined;
    ms = at - now.getTime();
  } else {
    return undefined;
  }
  return Math.min(Math.max(ms, 1000), MAX_RETRY_AFTER_MS);
}

/**
 * The `Date` header of an answer (RFC 9110's fixed format only) as epoch milliseconds:
 * the source's own clock when it answered. Undefined when absent or written any other way.
 */
export function serverDateMs(header: string | null): number | undefined {
  if (header === null) return undefined;
  const text = header.trim();
  if (!HTTP_DATE.test(text)) return undefined;
  const at = Date.parse(text);
  return Number.isNaN(at) ? undefined : at;
}

/** A network failure's code (`ECONNRESET`, `ENOTFOUND`), checked; never its message. */
function networkCode(err: unknown): string {
  if (err instanceof Error && err.name === 'TimeoutError') return 'timeout';
  if (err instanceof Error && err.name === 'AbortError') return 'aborted';
  const cause = err instanceof Error ? (err.cause as { code?: unknown } | undefined) : undefined;
  const code = cause?.code;
  return typeof code === 'string' && /^[A-Z][A-Z0-9_]{1,40}$/.test(code) ? code : 'network error';
}

export interface SendOptions {
  fetch: Fetch;
  /** What the request is, for messages: `token request`, `content listing`, ... */
  what: string;
  method: 'GET' | 'POST';
  url: string;
  headers: Record<string, string>;
  body?: string;
  timeoutMs: number;
  /** Aborts the request when the scheduler stops. */
  signal?: AbortSignal | undefined;
}

/**
 * Send a request; a network failure or a timeout becomes `SourceError('unavailable')`.
 *
 * A redirect is never followed (S17-R01). Followed, a `307` or `308` repeats the request
 * with its body at whatever address the answer names, so one forged or mistaken answer to
 * the token request would post the client secret to another host; any redirect would make
 * the connector ask a host nobody checked, with the bearer token when it is the same host,
 * and take that host's answer for the source's. The sources connectors read do not
 * redirect these requests: an answer that does is refused.
 */
export async function send(options: SendOptions): Promise<Response> {
  const timeout = AbortSignal.timeout(options.timeoutMs);
  const signal =
    options.signal === undefined ? timeout : AbortSignal.any([timeout, options.signal]);
  let response: Response;
  try {
    response = await options.fetch(options.url, {
      method: options.method,
      headers: options.headers,
      ...(options.body === undefined ? {} : { body: options.body }),
      signal,
      redirect: 'manual',
    });
  } catch (err) {
    throw new SourceError('unavailable', `${options.what} failed: ${networkCode(err)}`);
  }
  // Node hands a redirect back with its status; a browser's fetch would hide it as status 0.
  const redirected =
    response.type === 'opaqueredirect' || (response.status >= 300 && response.status < 400);
  if (redirected) {
    await response.body?.cancel().catch(() => undefined);
    const status = response.status >= 300 ? ` (HTTP ${response.status})` : '';
    throw new SourceError(
      'invalid_response',
      `${options.what}: answered with a redirect${status}, which is never followed`,
    );
  }
  return response;
}

/**
 * The body as text, refusing more than `maxBytes`: the declared length first, then what
 * actually arrives, so a source cannot make Centinela hold an endless answer.
 */
export async function readText(
  response: Response,
  maxBytes: number,
  what: string,
): Promise<string> {
  const tooLarge = () =>
    new SourceError('invalid_response', `${what}: the answer is larger than ${maxBytes} bytes`);
  const declared = response.headers.get('content-length');
  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  if (response.body === null) return '';
  // Leaving the loop early, by a throw, cancels the stream: nothing more is read.
  const stream: AsyncIterable<unknown> = response.body;
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for await (const chunk of stream) {
      if (!(chunk instanceof Uint8Array)) {
        throw new SourceError('invalid_response', `${what}: the answer is not bytes`);
      }
      total += chunk.byteLength;
      if (total > maxBytes) throw tooLarge();
      chunks.push(chunk);
    }
  } catch (err) {
    if (err instanceof SourceError) throw err;
    throw new SourceError('unavailable', `${what}: the answer was cut off (${networkCode(err)})`);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** The body as JSON, or `SourceError('invalid_response')`. */
export async function readJson(
  response: Response,
  maxBytes: number,
  what: string,
): Promise<unknown> {
  const text = await readText(response, maxBytes, what);
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new SourceError('invalid_response', `${what}: the answer is not JSON`);
  }
}
