/**
 * Microsoft 365's side of the connector (S17-01, S17-02, S17-07): an access token from the
 * Microsoft identity platform with the client credentials grant, then the Office 365
 * Management Activity API (`https://manage.office.com/api/v1.0/{tenant}/activity/feed/`).
 *
 * - Token: `POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token` with
 *   `client_id`, `scope=https://manage.office.com/.default`, `client_secret` and
 *   `grant_type=client_credentials`, form-encoded. Kept until five minutes before it ends.
 * - Subscriptions: `GET subscriptions/list`, and `POST subscriptions/start?contentType=` for
 *   a content type that is not enabled. Centinela never stops a subscription.
 * - Content: `GET subscriptions/content?contentType=&startTime=&endTime=`, following the
 *   `NextPageUri` header, then `GET` each blob's `contentUri`: a JSON array of records.
 * - Every request carries `PublisherIdentifier`, the tenant's own id: the reference asks
 *   for the publisher's tenant to get a dedicated quota, and an installation of Centinela
 *   is its own publisher (S17-06).
 *
 * Every answer is untrusted: checked with zod, size-limited, and a URL it hands back
 * (`NextPageUri`, `contentUri`) gets the token only when it is `https` on
 * `manage.office.com` under this tenant's feed. Errors say what failed with the codes
 * Microsoft documents (`AF10001`, `AADSTS7000215`), checked by pattern, never its text.
 */
import type { M365ContentType, M365Credentials, M365Settings } from '@centinela/shared';
import { z } from 'zod';
import { toWellFormed } from '../../parsers/common.js';
import {
  SourceError,
  readJson,
  readText,
  retryAfterMs,
  send,
  serverDateMs,
  type Fetch,
} from '../http.js';

export const LOGIN_HOST = 'login.microsoftonline.com';
export const MANAGE_HOST = 'manage.office.com';
/** The resource of the Management Activity API, with the `.default` scope of the v2 endpoint. */
export const MANAGE_SCOPE = `https://${MANAGE_HOST}/.default`;

export const REQUEST_TIMEOUT_MS = 60_000;
/** Largest answer to a token, subscription or listing request. */
export const MAX_LISTING_BYTES = 8 * 1024 * 1024;
/** Largest content blob; a larger one is passed over and counted as lost. */
export const MAX_BLOB_BYTES = 64 * 1024 * 1024;
/**
 * Most values a content blob may hold: every array, object and member of one counts. The
 * byte limit bounds the text, not what parsing makes of it: 64 MiB of `{},` is twenty
 * million objects, more than the heap holds, and running out of heap ends the process,
 * again after every restart (S17-R03). 64 MiB of records as Microsoft documents them hold
 * about as many values as this allows; an answer that holds more is passed over and
 * counted as lost, like one that is too large.
 */
export const MAX_BLOB_VALUES = 4_000_000;
/** Most pages one listing follows; more means a loop, not content. */
export const MAX_LISTING_PAGES = 500;
/** A token is renewed this long before it expires. */
const TOKEN_MARGIN_MS = 5 * 60_000;

const tokenSchema = z.object({
  token_type: z.string().regex(/^bearer$/i),
  expires_in: z.union([z.number().int().positive(), z.string().regex(/^\d{1,9}$/)]),
  // Printable and without spaces: it goes into a header.
  access_token: z
    .string()
    .min(1)
    .max(16_384)
    .regex(/^[\x21-\x7e]+$/),
});

const tokenErrorSchema = z.object({
  error: z.string().regex(/^[a-z_]{1,64}$/),
  error_codes: z.array(z.number().int().nonnegative()).max(10).optional(),
});

const feedErrorSchema = z.object({
  error: z.object({ code: z.string().regex(/^AF\d{3,5}$/) }),
});

const subscriptionSchema = z.object({
  contentType: z.string().min(1).max(64),
  status: z.string().max(64).nullish(),
});

/**
 * A content id is kept in the position, which is jsonb: PostgreSQL takes neither a NUL
 * nor half a surrogate pair there, and an id with one would fail every write of the
 * position, as a storage error, until the blob expired (S17-R06).
 */
const storable = (text: string) => !text.includes('\u0000') && toWellFormed(text) === text;

const contentSchema = z.object({
  contentType: z.string().min(1).max(64),
  contentId: z.string().min(1).max(512),
  contentUri: z.string().min(1).max(4096),
  contentCreated: z.string().min(1).max(64),
});

export interface ContentBlob {
  id: string;
  uri: string;
  /** `contentCreated` as ISO 8601 UTC with milliseconds. */
  created: string;
}

/**
 * A blob that can never be read: gone (Microsoft says it expired after seven days, or
 * never existed), larger than `MAX_BLOB_BYTES` or holding more than `MAX_BLOB_VALUES`.
 * Trying again would fail the same way forever, so the connector passes it and counts it
 * as lost (S17-05).
 */
export class ContentLostError extends SourceError {
  constructor(reason: string) {
    super('invalid_response', reason);
    this.name = 'ContentLostError';
  }
}

/**
 * A blob answered with `200` and something that is not a list of records. It may be the
 * blob; it may be what stood in its place for a moment, such as a proxy's page. One
 * such moment while a backlog is read would pass every blob asked for during it, for
 * good (S17-R07), so the connector asks again for a while before it passes one (`run.ts`).
 */
export class ContentUnreadableError extends SourceError {
  constructor(reason: string) {
    super('invalid_response', reason);
    this.name = 'ContentUnreadableError';
  }
}

/** `AF20051`: content older than seven days; `AF20050`: content that does not exist. */
const GONE_CODES: ReadonlySet<string> = new Set(['AF20050', 'AF20051']);
/**
 * `AF429`: too many requests. The reference lists the code; the troubleshooting page shows
 * it answered with HTTP 403, not 429 (S17-R08).
 */
const THROTTLED_CODE = 'AF429';
/** `AF20022`: no subscription for the content type; `AF20023`: the subscription was disabled. */
const SUBSCRIPTION_CODES: ReadonlySet<string> = new Set(['AF20022', 'AF20023']);

/** `contentCreated` (`2015-05-23T17:35:00.000Z`) as ISO 8601 UTC, or undefined. */
function createdOf(text: string): string | undefined {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?Z?$/.test(text)) return undefined;
  const ms = Date.parse(text.endsWith('Z') ? text : `${text}Z`);
  return Number.isNaN(ms) ? undefined : new Date(ms).toISOString();
}

/**
 * Whether a JSON text holds more than `limit` values, read once from left to right and
 * without parsing it: outside strings, every value follows a `[`, a `{` or a `,`. For a
 * text that is not JSON the count means nothing and parsing refuses it afterwards.
 */
export function holdsMoreValuesThan(text: string, limit: number): boolean {
  // A value takes at least one character: a shorter text cannot hold more.
  if (text.length <= limit) return false;
  let count = 0;
  let inString = false;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (inString) {
      // A backslash escapes the next character, a quote included.
      if (code === 0x5c) i += 1;
      else if (code === 0x22) inString = false;
    } else if (code === 0x22) {
      inString = true;
    } else if (code === 0x5b || code === 0x7b || code === 0x2c) {
      count += 1;
      if (count > limit) return true;
    }
  }
  return false;
}

/** `startTime` and `endTime` as the reference writes them: `YYYY-MM-DDTHH:MM:SS`, UTC. */
export function feedTime(at: Date): string {
  return at.toISOString().slice(0, 19);
}

/**
 * A URL the API handed back, accepted only as `https://manage.office.com/api/v1.0/<this
 * tenant>/activity/feed/...` (the reference's `NextPageUri` example writes `/api/v1/`), with
 * no user, port or fragment. Anything else would get the bearer token: refused.
 */
export function checkFeedUrl(text: string, tenantId: string): URL {
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw new SourceError('invalid_response', 'the API handed back a URL that cannot be read');
  }
  const prefix = /^\/api\/v1(?:\.0)?\/([0-9A-Fa-f-]{36})\/activity\/feed\//.exec(url.pathname);
  const ok =
    url.protocol === 'https:' &&
    url.hostname === MANAGE_HOST &&
    url.port === '' &&
    url.username === '' &&
    url.password === '' &&
    url.hash === '' &&
    prefix?.[1]?.toLowerCase() === tenantId.toLowerCase();
  if (!ok) {
    throw new SourceError(
      'invalid_response',
      `the API handed back a URL outside this tenant's feed on ${MANAGE_HOST}`,
    );
  }
  if (!url.searchParams.has('PublisherIdentifier')) {
    url.searchParams.set('PublisherIdentifier', tenantId);
  }
  return url;
}

export interface M365ClientOptions {
  settings: M365Settings;
  credentials: M365Credentials;
  fetch: Fetch;
  now: () => Date;
  signal?: AbortSignal | undefined;
  /** A token kept from an earlier run of the same connector and credentials. */
  token?: { value: string; expiresAt: number } | undefined;
}

export interface M365Client {
  /** An access token, from the cache when it has five minutes left. */
  token(): Promise<{ value: string; expiresAt: number }>;
  /** Content types whose subscription is enabled for this application. */
  enabledSubscriptions(): Promise<string[]>;
  startSubscription(contentType: M365ContentType): Promise<void>;
  /** Every blob made available in `[start, end)`, following the pages. */
  listContent(contentType: M365ContentType, start: Date, end: Date): Promise<ContentBlob[]>;
  /**
   * The records of a blob: the JSON objects of its array. `ContentLostError` for a blob
   * that can never be read, `ContentUnreadableError` for one that could not be this time.
   */
  fetchContent(uri: string): Promise<{ records: Array<Record<string, unknown>>; skipped: number }>;
  /** The token held now, to keep for the next run of the same credentials. */
  cachedToken(): { value: string; expiresAt: number } | undefined;
  /**
   * The feed's own clock now, from the `Date` header of its last answer; undefined until
   * an answer carried one. Content is listed by the time on that clock (S17-R02).
   */
  serverNow(): Date | undefined;
}

export function createM365Client(options: M365ClientOptions): M365Client {
  const { settings, credentials } = options;
  const tenant = settings.tenantId;
  const root = `https://${MANAGE_HOST}/api/v1.0/${tenant}/activity/feed`;
  let cached = options.token;
  /** The feed's clock minus this machine's, when the feed last told the time. */
  let clockOffsetMs: number | undefined;

  async function token(): Promise<{ value: string; expiresAt: number }> {
    const now = options.now().getTime();
    if (cached !== undefined && cached.expiresAt - TOKEN_MARGIN_MS > now) return cached;
    const body = new URLSearchParams({
      client_id: settings.clientId,
      scope: MANAGE_SCOPE,
      client_secret: credentials.clientSecret,
      grant_type: 'client_credentials',
    }).toString();
    const response = await send({
      fetch: options.fetch,
      what: 'token request',
      method: 'POST',
      url: `https://${LOGIN_HOST}/${tenant}/oauth2/v2.0/token`,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body,
      timeoutMs: REQUEST_TIMEOUT_MS,
      signal: options.signal,
    });
    if (response.status === 429) {
      throw new SourceError(
        'throttled',
        'token request throttled (HTTP 429)',
        retryAfterMs(response.headers.get('retry-after'), options.now()),
      );
    }
    if (response.status >= 500) {
      throw new SourceError('unavailable', `token request failed (HTTP ${response.status})`);
    }
    const json = await readJson(response, MAX_LISTING_BYTES, 'token request').catch(() => null);
    if (response.status !== 200) {
      const error = tokenErrorSchema.safeParse(json);
      const detail = error.success
        ? ` ${error.data.error}${error.data.error_codes?.length ? ` (AADSTS${error.data.error_codes.join(', AADSTS')})` : ''}`
        : '';
      throw new SourceError(
        'auth_failed',
        `token request refused (HTTP ${response.status})${detail}`,
      );
    }
    const parsed = tokenSchema.safeParse(json);
    if (!parsed.success) {
      throw new SourceError('invalid_response', 'token request: the answer is not a token');
    }
    cached = {
      value: parsed.data.access_token,
      expiresAt: now + Number(parsed.data.expires_in) * 1000,
    };
    return cached;
  }

  /** A request to the feed with the token; errors mapped to codes (module comment). */
  async function feed(what: string, method: 'GET' | 'POST', url: URL): Promise<Response> {
    const { value } = await token();
    const response = await send({
      fetch: options.fetch,
      what,
      method,
      url: url.toString(),
      headers: { Authorization: `Bearer ${value}`, Accept: 'application/json' },
      timeoutMs: REQUEST_TIMEOUT_MS,
      signal: options.signal,
    });
    const date = serverDateMs(response.headers.get('date'));
    if (date !== undefined) clockOffsetMs = date - options.now().getTime();
    if (response.status === 200) return response;
    const json = await readJson(response, MAX_LISTING_BYTES, what).catch(() => null);
    const parsed = feedErrorSchema.safeParse(json);
    const code = parsed.success ? parsed.data.error.code : undefined;
    const detail = code === undefined ? '' : ` ${code}`;
    if (response.status === 429 || code === THROTTLED_CODE) {
      throw new SourceError(
        'throttled',
        `${what} throttled (HTTP ${response.status}${detail})`,
        retryAfterMs(response.headers.get('retry-after'), options.now()),
      );
    }
    if (response.status === 401) {
      // The token may have been revoked: the next run asks for a new one.
      cached = undefined;
      throw new SourceError('forbidden', `${what} refused (HTTP 401${detail})`);
    }
    if (response.status === 403) {
      throw new SourceError('forbidden', `${what} refused (HTTP 403${detail})`);
    }
    if (code !== undefined && GONE_CODES.has(code)) {
      throw new ContentLostError(`content listed earlier is no longer available (${code})`);
    }
    if (code !== undefined && SUBSCRIPTION_CODES.has(code)) {
      throw new SourceError('subscription', `${what} refused (HTTP ${response.status}${detail})`);
    }
    if (response.status >= 500) {
      throw new SourceError('unavailable', `${what} failed (HTTP ${response.status}${detail})`);
    }
    throw new SourceError('invalid_response', `${what} refused (HTTP ${response.status}${detail})`);
  }

  function rootUrl(path: string, query: Record<string, string>): URL {
    const url = new URL(`${root}/${path}`);
    for (const [key, value] of Object.entries(query)) url.searchParams.set(key, value);
    url.searchParams.set('PublisherIdentifier', tenant);
    return url;
  }

  return {
    token,
    cachedToken: () => cached,
    serverNow: () =>
      clockOffsetMs === undefined ? undefined : new Date(options.now().getTime() + clockOffsetMs),

    async enabledSubscriptions() {
      const response = await feed('subscription list', 'GET', rootUrl('subscriptions/list', {}));
      const parsed = z
        .array(subscriptionSchema)
        .max(64)
        .safeParse(await readJson(response, MAX_LISTING_BYTES, 'subscription list'));
      if (!parsed.success) {
        throw new SourceError('invalid_response', 'subscription list: unexpected answer');
      }
      return parsed.data
        .filter((s) => s.status?.toLowerCase() === 'enabled')
        .map((s) => s.contentType);
    },

    async startSubscription(contentType) {
      const response = await feed(
        `subscription start for ${contentType}`,
        'POST',
        rootUrl('subscriptions/start', { contentType }),
      );
      await response.body?.cancel().catch(() => undefined);
    },

    async listContent(contentType, start, end) {
      const blobs: ContentBlob[] = [];
      const seen = new Set<string>();
      let url: URL | undefined = rootUrl('subscriptions/content', {
        contentType,
        startTime: feedTime(start),
        endTime: feedTime(end),
      });
      for (let page = 0; url !== undefined; page += 1) {
        if (page >= MAX_LISTING_PAGES || seen.has(url.toString())) {
          throw new SourceError('invalid_response', 'content listing: the pages do not end');
        }
        seen.add(url.toString());
        const response = await feed('content listing', 'GET', url);
        // `NextPageUri` in the reference, `NextPageUrl` in the troubleshooting page: a page
        // whose header went unread would be content never listed, without a word (S17-R09).
        const next = response.headers.get('nextpageuri') ?? response.headers.get('nextpageurl');
        const parsed = z
          .array(contentSchema)
          .safeParse(await readJson(response, MAX_LISTING_BYTES, 'content listing'));
        if (!parsed.success) {
          throw new SourceError('invalid_response', 'content listing: unexpected answer');
        }
        for (const entry of parsed.data) {
          const created = createdOf(entry.contentCreated);
          if (
            created === undefined ||
            entry.contentType !== contentType ||
            !storable(entry.contentId)
          ) {
            throw new SourceError('invalid_response', 'content listing: unexpected entry');
          }
          blobs.push({
            id: entry.contentId,
            uri: checkFeedUrl(entry.contentUri, tenant).toString(),
            created,
          });
        }
        url = next === null || next.trim() === '' ? undefined : checkFeedUrl(next.trim(), tenant);
      }
      return blobs;
    },

    async fetchContent(uri) {
      const response = await feed('content', 'GET', checkFeedUrl(uri, tenant));
      let text: string;
      try {
        text = await readText(response, MAX_BLOB_BYTES, 'content');
      } catch (err) {
        // Too large: the same blob fails the same way every time.
        if (err instanceof SourceError && err.code === 'invalid_response') {
          throw new ContentLostError(err.message);
        }
        throw err;
      }
      if (holdsMoreValuesThan(text, MAX_BLOB_VALUES)) {
        throw new ContentLostError(`content: the answer holds more than ${MAX_BLOB_VALUES} values`);
      }
      let json: unknown;
      try {
        json = JSON.parse(text) as unknown;
      } catch {
        throw new ContentUnreadableError('content: the answer is not JSON');
      }
      if (!Array.isArray(json)) {
        throw new ContentUnreadableError('content: the answer is not a list');
      }
      const records: Array<Record<string, unknown>> = [];
      let skipped = 0;
      for (const entry of json as unknown[]) {
        if (typeof entry === 'object' && entry !== null && !Array.isArray(entry)) {
          records.push(entry as Record<string, unknown>);
        } else {
          skipped += 1;
        }
      }
      return { records, skipped };
    },
  };
}
