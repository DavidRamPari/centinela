/**
 * The Microsoft 365 client (S17-02, S17-07) against answers built from Microsoft's
 * documentation, and against hostile ones: what it sends, what it accepts, and that no
 * error carries the secret, the token or Microsoft's free text.
 */
import { describe, expect, it } from 'vitest';
import { SourceError, retryAfterMs, serverDateMs, type Fetch } from '../../src/connectors/http.js';
import {
  ContentLostError,
  ContentUnreadableError,
  MAX_BLOB_BYTES,
  MAX_BLOB_VALUES,
  checkFeedUrl,
  createM365Client,
  feedTime,
  holdsMoreValuesThan,
} from '../../src/connectors/m365/client.js';
import { ACCESS_TOKEN, CLIENT_SECRET } from './fake-m365.js';
import { CLIENT_ID, DOMAINS, TENANT_ID } from './m365-records.js';

const NOW = new Date('2026-12-07T12:00:00Z');
const settings = {
  tenantId: TENANT_ID,
  clientId: CLIENT_ID,
  contentTypes: ['Audit.AzureActiveDirectory' as const],
  domains: DOMAINS,
  pollSeconds: 300,
};
const FEED = `https://manage.office.com/api/v1.0/${TENANT_ID}/activity/feed`;

type Handler = (url: URL, init: Parameters<Fetch>[1]) => Response | Promise<Response>;

function json(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  });
}

const token = () =>
  json(200, { token_type: 'Bearer', expires_in: 3599, access_token: ACCESS_TOKEN });

function client(handler: Handler, now: () => Date = () => NOW) {
  const seen: Array<{ url: URL; init: Parameters<Fetch>[1] }> = [];
  const fetch: Fetch = async (url, init) => {
    const parsed = new URL(url);
    seen.push({ url: parsed, init });
    return handler(parsed, init);
  };
  return {
    seen,
    m365: createM365Client({ settings, credentials: { clientSecret: CLIENT_SECRET }, fetch, now }),
  };
}

async function failure(promise: Promise<unknown>): Promise<SourceError> {
  try {
    await promise;
  } catch (err) {
    expect(err).toBeInstanceOf(SourceError);
    const message = String(err);
    expect(message).not.toContain(CLIENT_SECRET);
    expect(message).not.toContain(ACCESS_TOKEN);
    return err as SourceError;
  }
  throw new Error('expected a failure');
}

describe('Microsoft 365 client', () => {
  it('asks for a token with the client credentials grant, and keeps it', async () => {
    let clock = NOW;
    const { m365, seen } = client(
      () => token(),
      () => clock,
    );
    expect((await m365.token()).value).toBe(ACCESS_TOKEN);
    expect(seen).toHaveLength(1);
    const [request] = seen;
    expect(request?.url.toString()).toBe(
      `https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token`,
    );
    expect(request?.init.method).toBe('POST');
    expect(request?.init.headers['Content-Type']).toBe('application/x-www-form-urlencoded');
    expect(Object.fromEntries(new URLSearchParams(request?.init.body))).toEqual({
      client_id: CLIENT_ID,
      scope: 'https://manage.office.com/.default',
      client_secret: CLIENT_SECRET,
      grant_type: 'client_credentials',
    });
    // Kept until five minutes before it expires.
    clock = new Date(NOW.getTime() + 54 * 60_000);
    await m365.token();
    expect(seen).toHaveLength(1);
    clock = new Date(NOW.getTime() + 55 * 60_000);
    await m365.token();
    expect(seen).toHaveLength(2);
  });

  it('reports a refused token with its codes, never Microsoft text or the secret', async () => {
    const { m365 } = client(() =>
      json(401, {
        error: 'invalid_client',
        error_description: `AADSTS7000215: Invalid client secret provided. ${CLIENT_SECRET} <script>`,
        error_codes: [7000215],
      }),
    );
    const error = await failure(m365.token());
    expect(error.code).toBe('auth_failed');
    expect(error.message).toBe('token request refused (HTTP 401) invalid_client (AADSTS7000215)');
    const odd = client(() => json(400, { error: 'Bad <b>', error_codes: ['x'] }));
    expect((await failure(odd.m365.token())).message).toBe('token request refused (HTTP 400)');
  });

  it('refuses a token it could not put in a header safely', async () => {
    for (const access_token of ['two words', 'line\r\nX-Injected: 1', '', 'é']) {
      const { m365 } = client(() =>
        json(200, { token_type: 'Bearer', expires_in: 3599, access_token }),
      );
      expect((await failure(m365.token())).code).toBe('invalid_response');
    }
    const wrongType = client(() =>
      json(200, { token_type: 'mac', expires_in: 1, access_token: 'x' }),
    );
    expect((await failure(wrongType.m365.token())).code).toBe('invalid_response');
  });

  it('reads the enabled subscriptions and starts one without a body', async () => {
    const { m365, seen } = client((url) => {
      if (url.hostname === 'login.microsoftonline.com') return token();
      if (url.pathname.endsWith('/subscriptions/list')) {
        return json(200, [
          { contentType: 'Audit.SharePoint', status: 'enabled', webhook: null },
          { contentType: 'Audit.Exchange', webhook: null },
          { contentType: 'Audit.General', status: 'disabled', webhook: null },
        ]);
      }
      return json(200, { contentType: 'Audit.Exchange', status: 'enabled', webhook: null });
    });
    expect(await m365.enabledSubscriptions()).toEqual(['Audit.SharePoint']);
    await m365.startSubscription('Audit.Exchange');
    const start = seen.at(-1);
    expect(start?.init.method).toBe('POST');
    expect(start?.init.body).toBeUndefined();
    expect(start?.url.searchParams.get('contentType')).toBe('Audit.Exchange');
    expect(start?.url.searchParams.get('PublisherIdentifier')).toBe(TENANT_ID);
    expect(start?.init.headers['Authorization']).toBe(`Bearer ${ACCESS_TOKEN}`);
  });

  it('maps the API errors it documents to what the dashboard explains', async () => {
    const cases: Array<[number, unknown, Record<string, string>, string, string]> = [
      [
        403,
        { error: { code: 'AF10001' } },
        {},
        'forbidden',
        'subscription list refused (HTTP 403 AF10001)',
      ],
      [
        401,
        { error: { code: 'AF20010' } },
        {},
        'forbidden',
        'subscription list refused (HTTP 401 AF20010)',
      ],
      [
        400,
        { error: { code: 'AF20022' } },
        {},
        'subscription',
        'subscription list refused (HTTP 400 AF20022)',
      ],
      [
        429,
        { error: { code: 'AF429' } },
        { 'Retry-After': '30' },
        'throttled',
        'subscription list throttled (HTTP 429 AF429)',
      ],
      // Microsoft's troubleshooting page shows throttling answered as 403 with AF429 (S17-R08).
      [
        403,
        { error: { code: 'AF429', message: 'Too many requests. Method=GetBlob, PublisherId=x' } },
        {},
        'throttled',
        'subscription list throttled (HTTP 403 AF429)',
      ],
      [
        500,
        { error: { code: 'AF50000' } },
        {},
        'unavailable',
        'subscription list failed (HTTP 500 AF50000)',
      ],
      [
        400,
        { error: { code: 'not <a> code' } },
        {},
        'invalid_response',
        'subscription list refused (HTTP 400)',
      ],
      [404, 'not json', {}, 'invalid_response', 'subscription list refused (HTTP 404)'],
    ];
    for (const [status, body, headers, code, message] of cases) {
      const { m365 } = client((url) =>
        url.hostname === 'login.microsoftonline.com' ? token() : json(status, body, headers),
      );
      const error = await failure(m365.enabledSubscriptions());
      expect([error.code, error.message], message).toEqual([code, message]);
      if (status === 429) expect(error.retryAfterMs).toBe(30_000);
    }
  });

  it('reads Retry-After in seconds or as a date, within a second and an hour', () => {
    expect(retryAfterMs('120', NOW)).toBe(120_000);
    expect(retryAfterMs('0', NOW)).toBe(1000);
    expect(retryAfterMs('999999', NOW)).toBe(3_600_000);
    expect(retryAfterMs('Mon, 07 Dec 2026 12:02:00 GMT', NOW)).toBe(120_000);
    for (const bad of [null, '', '-5', '1.5', 'soon', '12e3'])
      expect(retryAfterMs(bad, NOW)).toBeUndefined();
  });

  it('turns a network failure or a timeout into an unavailable source', async () => {
    const reset = client(() => {
      throw new TypeError('fetch failed', { cause: { code: 'ECONNRESET', secret: CLIENT_SECRET } });
    });
    expect((await failure(reset.m365.token())).message).toBe('token request failed: ECONNRESET');
    const timeout = client(() => {
      throw new DOMException('The operation was aborted due to timeout', 'TimeoutError');
    });
    expect((await failure(timeout.m365.token())).message).toBe('token request failed: timeout');
  });

  it('accepts only URLs in this tenant feed, and adds the publisher', () => {
    expect(
      checkFeedUrl(`${FEED}/audit/abc$def`, TENANT_ID).searchParams.get('PublisherIdentifier'),
    ).toBe(TENANT_ID);
    expect(
      checkFeedUrl(
        `https://manage.office.com/api/v1/${TENANT_ID.toUpperCase()}/activity/feed/subscriptions/content?nextPage=2`,
        TENANT_ID,
      ).searchParams.get('nextPage'),
    ).toBe('2');
    for (const bad of [
      'not a url',
      `http://manage.office.com/api/v1.0/${TENANT_ID}/activity/feed/x`,
      `https://manage.office.com.evil.example/api/v1.0/${TENANT_ID}/activity/feed/x`,
      `https://evil.example/api/v1.0/${TENANT_ID}/activity/feed/x`,
      `https://manage.office.com:443@evil.example/api/v1.0/${TENANT_ID}/activity/feed/x`,
      `https://manage.office.com/api/v1.0/00000000-0000-4000-8000-00000000ffff/activity/feed/x`,
      `https://manage.office.com/api/v2.0/${TENANT_ID}/activity/feed/x`,
      `https://manage.office.com/api/v1.0/${TENANT_ID}/other/x`,
      `https://manage.office.com/api/v1.0/${TENANT_ID}/activity/feed/x#frag`,
      `https://a:b@manage.office.com/api/v1.0/${TENANT_ID}/activity/feed/x`,
    ]) {
      expect(() => checkFeedUrl(bad, TENANT_ID), bad).toThrow(SourceError);
    }
  });

  it('follows the listing pages and stops pages that loop', async () => {
    const entry = (n: number) => ({
      contentType: 'Audit.AzureActiveDirectory',
      contentId: `c${n}`,
      contentUri: `${FEED}/audit/c${n}`,
      contentCreated: '2026-12-07T11:00:00.000Z',
      contentExpiration: '2026-12-14T11:00:00.000Z',
    });
    const paged = client((url) => {
      if (url.hostname === 'login.microsoftonline.com') return token();
      const page = url.searchParams.get('nextPage');
      return page === null
        ? json(200, [entry(1)], {
            NextPageUri: `https://manage.office.com/api/v1/${TENANT_ID}/activity/feed/subscriptions/content?nextPage=2`,
          })
        : json(200, [entry(2)]);
    });
    const blobs = await paged.m365.listContent(
      'Audit.AzureActiveDirectory',
      new Date('2026-12-07T10:00:00Z'),
      new Date('2026-12-07T12:00:00Z'),
    );
    expect(blobs.map((b) => b.id)).toEqual(['c1', 'c2']);
    expect(paged.seen[1]?.url.searchParams.get('startTime')).toBe('2026-12-07T10:00:00');
    expect(paged.seen[1]?.url.searchParams.get('endTime')).toBe('2026-12-07T12:00:00');

    // Microsoft's troubleshooting page calls the header NextPageUrl; the reference,
    // NextPageUri. Whichever a tenant sends, its pages are followed (S17-R09).
    const renamed = client((url) => {
      if (url.hostname === 'login.microsoftonline.com') return token();
      return url.searchParams.get('nextPage') === null
        ? json(200, [entry(1)], {
            NextPageUrl: `${FEED}/subscriptions/content?nextPage=2`,
          })
        : json(200, [entry(2)]);
    });
    expect(
      (
        await renamed.m365.listContent(
          'Audit.AzureActiveDirectory',
          new Date('2026-12-07T10:00:00Z'),
          new Date('2026-12-07T12:00:00Z'),
        )
      ).map((b) => b.id),
    ).toEqual(['c1', 'c2']);

    const looping = client((url) =>
      url.hostname === 'login.microsoftonline.com'
        ? token()
        : json(200, [], {
            NextPageUri: `${FEED}/subscriptions/content?nextPage=1&PublisherIdentifier=${TENANT_ID}`,
          }),
    );
    const error = await failure(
      looping.m365.listContent('Audit.AzureActiveDirectory', new Date(0), new Date(1000)),
    );
    expect(error.message).toBe('content listing: the pages do not end');

    const foreign = client((url) =>
      url.hostname === 'login.microsoftonline.com'
        ? token()
        : json(200, [{ ...entry(1), contentType: 'Audit.Exchange' }]),
    );
    expect(
      (
        await failure(
          foreign.m365.listContent('Audit.AzureActiveDirectory', new Date(0), new Date(1000)),
        )
      ).code,
    ).toBe('invalid_response');
  });

  it('refuses a content id the position could not be stored with (S17-R06)', async () => {
    // PostgreSQL's jsonb takes neither a NUL nor half a surrogate pair, and the id of a
    // blob goes into the position: listed, such an id would fail every write of it. The
    // ids are JSON escapes in the answer, as text can carry them.
    for (const contentId of [
      String.raw`nul-\u0000-id`,
      String.raw`half-\ud83d-pair`,
      String.raw`\udc00`,
    ]) {
      const body = `[{"contentType":"Audit.AzureActiveDirectory","contentId":"${contentId}","contentUri":"${FEED}/audit/c1","contentCreated":"2026-12-07T11:00:00.000Z"}]`;
      const { m365 } = client((url) =>
        url.hostname === 'login.microsoftonline.com'
          ? token()
          : new Response(body, { status: 200, headers: { 'Content-Type': 'application/json' } }),
      );
      const error = await failure(
        m365.listContent(
          'Audit.AzureActiveDirectory',
          new Date('2026-12-07T10:00:00Z'),
          new Date('2026-12-07T12:00:00Z'),
        ),
      );
      expect([error.code, error.message]).toEqual([
        'invalid_response',
        'content listing: unexpected entry',
      ]);
    }
  });

  it('tells a blob it can never read (too large) from one it could not read this time', async () => {
    const answers: Array<[() => Response, typeof SourceError, string]> = [
      [
        () =>
          new Response('[]', {
            status: 200,
            headers: { 'Content-Length': String(MAX_BLOB_BYTES + 1) },
          }),
        ContentLostError,
        `content: the answer is larger than ${MAX_BLOB_BYTES} bytes`,
      ],
      [
        () =>
          new Response(
            new ReadableStream({
              pull(controller) {
                controller.enqueue(new Uint8Array(16 * 1024 * 1024));
              },
            }),
            { status: 200 },
          ),
        ContentLostError,
        `content: the answer is larger than ${MAX_BLOB_BYTES} bytes`,
      ],
      // A 200 that is not records may be a moment's answer in the blob's place (S17-R07).
      [
        () => new Response('[{"Id": 1', { status: 200 }),
        ContentUnreadableError,
        'content: the answer is not JSON',
      ],
      [
        () => new Response('<html>Sign in to continue</html>', { status: 200 }),
        ContentUnreadableError,
        'content: the answer is not JSON',
      ],
      [
        () => json(200, { records: [] }),
        ContentUnreadableError,
        'content: the answer is not a list',
      ],
    ];
    for (const [answer, kind, message] of answers) {
      const { m365 } = client((url) =>
        url.hostname === 'login.microsoftonline.com' ? token() : answer(),
      );
      const error = await failure(m365.fetchContent(`${FEED}/audit/c1`));
      expect(error).toBeInstanceOf(kind);
      expect([error.code, error.message]).toEqual(['invalid_response', message]);
    }
    const mixed = client((url) =>
      url.hostname === 'login.microsoftonline.com'
        ? token()
        : json(200, [{ Id: 'a' }, 7, null, [1], { Id: 'b' }]),
    );
    expect(await mixed.m365.fetchContent(`${FEED}/audit/c1`)).toEqual({
      records: [{ Id: 'a' }, { Id: 'b' }],
      skipped: 3,
    });
  });

  it('passes a blob that holds more values than the heap should be asked for (S17-R03)', async () => {
    // Eight megabytes of text that would become four million and one numbers; 64 MiB of
    // `{},` would become twenty million objects and end the process.
    const tiny = `[${'0,'.repeat(MAX_BLOB_VALUES)}0]`;
    const { m365 } = client((url) =>
      url.hostname === 'login.microsoftonline.com' ? token() : new Response(tiny, { status: 200 }),
    );
    const error = await failure(m365.fetchContent(`${FEED}/audit/c1`));
    expect(error).toBeInstanceOf(ContentLostError);
    expect(error.message).toBe(`content: the answer holds more than ${MAX_BLOB_VALUES} values`);

    // As many values as allowed are read: the array, the numbers and the record.
    const most = `[${'0,'.repeat(MAX_BLOB_VALUES - 2)}{"Id":"a"}]`;
    const full = client((url) =>
      url.hostname === 'login.microsoftonline.com' ? token() : new Response(most, { status: 200 }),
    );
    expect(await full.m365.fetchContent(`${FEED}/audit/c1`)).toEqual({
      records: [{ Id: 'a' }],
      skipped: MAX_BLOB_VALUES - 2,
    });
  });

  it('counts the values of a JSON text without parsing it', () => {
    const over = (text: string, limit: number) => holdsMoreValuesThan(text.padEnd(64, ' '), limit);
    // What is counted: each `[`, `{` and `,` outside a string, one per array, object or member.
    expect(over('[1,2,3]', 3)).toBe(false);
    expect(over('[1,2,3]', 2)).toBe(true);
    expect(over('[{"a":1,"b":[2,3]},{}]', 7)).toBe(false);
    expect(over('[{"a":1,"b":[2,3]},{}]', 6)).toBe(true);
    // What looks like structure inside a string is text, whatever is escaped in it.
    const strings = String.raw`["[,{,[,{,", "a\\", "\"[,[,[,", "\\\"[,[,"]`;
    expect(JSON.parse(strings)).toHaveLength(4);
    expect(over(strings, 4)).toBe(false);
    expect(over(strings, 3)).toBe(true);
    // A text shorter than the limit cannot hold more values, and is not read.
    expect(holdsMoreValuesThan('[[[[[[[[', 8)).toBe(false);
    // Text that is not JSON is counted the same way; parsing refuses it afterwards.
    expect(over('[[[[[[[[', 7)).toBe(true);
    expect(over('"never closed [,[,[,[,', 1)).toBe(false);
    // Linear: 64 MiB of commas is counted in well under the time the answer took to arrive.
    const started = performance.now();
    expect(holdsMoreValuesThan(' '.repeat(32 * 1024 * 1024), 1_000_000)).toBe(false);
    expect(performance.now() - started).toBeLessThan(2_000);
  });

  it("tells Microsoft's time from the Date of its last answer, in HTTP's fixed format only", async () => {
    let clock = NOW;
    let date: string | undefined = 'Mon, 07 Dec 2026 10:00:00 GMT';
    const { m365 } = client(
      (url) =>
        url.hostname === 'login.microsoftonline.com'
          ? token()
          : json(200, [], date === undefined ? {} : { Date: date }),
      () => clock,
    );
    expect(m365.serverNow()).toBeUndefined();
    await m365.enabledSubscriptions();
    // This machine's clock is two hours ahead; a minute later it still is.
    expect(m365.serverNow()).toEqual(new Date('2026-12-07T10:00:00Z'));
    clock = new Date(NOW.getTime() + 60_000);
    expect(m365.serverNow()).toEqual(new Date('2026-12-07T10:01:00Z'));
    // A date written any other way, or none, changes nothing.
    for (const other of [
      '2026-12-07T09:00:00Z',
      'Monday, 07-Dec-26 09:00:00 GMT',
      '0',
      '',
      undefined,
    ]) {
      date = other;
      await m365.enabledSubscriptions();
      expect(m365.serverNow(), String(other)).toEqual(new Date('2026-12-07T10:01:00Z'));
    }
    expect(serverDateMs('Mon, 07 Dec 2026 10:00:00 GMT')).toBe(Date.parse('2026-12-07T10:00:00Z'));
    expect(serverDateMs(null)).toBeUndefined();
  });

  it('writes listing times as the reference does', () => {
    expect(feedTime(new Date('2026-12-07T11:22:33.456Z'))).toBe('2026-12-07T11:22:33');
  });
});
