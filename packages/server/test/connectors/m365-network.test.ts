/**
 * The Microsoft 365 client over real sockets (S17 review): HTTP servers on this machine
 * stand for Microsoft's two hosts and for a host that is not Microsoft's, and the client
 * talks to them through Node's own `fetch`, as it does in production; only the host names
 * are mapped. What a mocked `fetch` cannot show is shown here: what a redirect makes the
 * client send and where (S17-R01), and that an answer without end, or one that grows when
 * it is decompressed, is cut at the limit while it arrives. No request leaves the machine.
 */
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { createGzip } from 'node:zlib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { SourceError, type Fetch } from '../../src/connectors/http.js';
import { MAX_LISTING_BYTES, createM365Client } from '../../src/connectors/m365/client.js';
import { ACCESS_TOKEN, CLIENT_SECRET } from './fake-m365.js';
import { CLIENT_ID, DOMAINS, TENANT_ID } from './m365-records.js';

interface Seen {
  method: string;
  path: string;
  authorization: string | undefined;
  body: string;
}

interface Stand {
  server: Server;
  origin: string;
  seen: Seen[];
  /** What the next requests are answered with; unset, as Microsoft would. */
  answer: ((req: IncomingMessage, res: ServerResponse, seen: Seen) => boolean) | undefined;
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let text = '';
    req.setEncoding('utf8');
    req.on('data', (chunk: string) => (text += chunk));
    req.on('end', () => resolve(text));
  });
}

async function stand(fallback: (req: IncomingMessage, res: ServerResponse) => void) {
  const self: Stand = {
    server: createServer((req, res) => {
      void readBody(req).then((body) => {
        const seen: Seen = {
          method: req.method ?? '',
          path: req.url ?? '',
          authorization: req.headers.authorization,
          body,
        };
        self.seen.push(seen);
        if (self.answer?.(req, res, seen) === true) return;
        fallback(req, res);
      });
    }),
    origin: '',
    seen: [],
    answer: undefined,
  };
  await new Promise<void>((resolve) => self.server.listen(0, '127.0.0.1', resolve));
  self.origin = `http://127.0.0.1:${(self.server.address() as AddressInfo).port}`;
  return self;
}

function sendJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

const MiB = 1024 * 1024;
const FEED = `https://manage.office.com/api/v1.0/${TENANT_ID}/activity/feed`;
const settings = {
  tenantId: TENANT_ID,
  clientId: CLIENT_ID,
  contentTypes: ['Audit.AzureActiveDirectory' as const],
  domains: DOMAINS,
  pollSeconds: 300,
};

describe('Microsoft 365 client over real sockets', () => {
  let microsoft: Stand;
  let elsewhere: Stand;

  beforeAll(async () => {
    // Microsoft's two hosts, under /login and /manage of one server.
    microsoft = await stand((req, res) => {
      if (req.url?.startsWith('/login/') === true) {
        sendJson(res, 200, { token_type: 'Bearer', expires_in: 3599, access_token: ACCESS_TOKEN });
      } else {
        sendJson(res, 200, []);
      }
    });
    // A host that is not Microsoft's: it takes whatever it is sent.
    elsewhere = await stand((_req, res) => sendJson(res, 200, []));
  });
  afterAll(() => {
    for (const { server } of [microsoft, elsewhere]) {
      server.closeAllConnections();
      server.close();
    }
  });
  beforeEach(() => {
    for (const each of [microsoft, elsewhere]) {
      each.seen.length = 0;
      each.answer = undefined;
    }
  });

  /** Node's `fetch` with the options the client gives it; only the hosts are mapped. */
  const mapped: Fetch = (url, init) =>
    fetch(
      url
        .replace('https://login.microsoftonline.com', `${microsoft.origin}/login`)
        .replace('https://manage.office.com', `${microsoft.origin}/manage`),
      init,
    );

  function client() {
    return createM365Client({
      settings,
      credentials: { clientSecret: CLIENT_SECRET },
      fetch: mapped,
      now: () => new Date('2026-12-07T12:00:00Z'),
    });
  }

  async function failure(promise: Promise<unknown>): Promise<SourceError> {
    try {
      await promise;
    } catch (err) {
      expect(err).toBeInstanceOf(SourceError);
      return err as SourceError;
    }
    throw new Error('expected a failure');
  }

  describe('redirects (S17-R01)', () => {
    it.each([301, 302, 303, 307, 308])(
      'never sends the client secret on when the token request is answered with %i',
      async (status) => {
        microsoft.answer = (req, res) => {
          if (req.url?.startsWith('/login/') !== true) return false;
          res.writeHead(status, { Location: `${elsewhere.origin}/token` });
          res.end();
          return true;
        };
        const err = await failure(client().token());
        expect(err).toMatchObject({
          code: 'invalid_response',
          message: `token request: answered with a redirect (HTTP ${status}), which is never followed`,
        });
        // The secret went to the token endpoint, once, and nowhere else.
        expect(elsewhere.seen).toEqual([]);
        expect(microsoft.seen).toHaveLength(1);
        expect(new URLSearchParams(microsoft.seen[0]?.body).get('client_secret')).toBe(
          CLIENT_SECRET,
        );
      },
    );

    it.each([301, 302, 303, 307, 308])(
      'asks no other host when the feed is answered with %i, and takes no answer from one',
      async (status) => {
        microsoft.answer = (req, res) => {
          if (req.url?.startsWith('/manage/') !== true) return false;
          res.writeHead(status, { Location: `${elsewhere.origin}/feed` });
          res.end();
          return true;
        };
        // The other host would answer with a subscription list of its own.
        elsewhere.answer = (_req, res) => {
          sendJson(res, 200, [{ contentType: 'Audit.AzureActiveDirectory', status: 'enabled' }]);
          return true;
        };
        const m365 = client();
        for (const call of [
          () => m365.enabledSubscriptions(),
          () => m365.startSubscription('Audit.AzureActiveDirectory'),
          () =>
            m365.listContent(
              'Audit.AzureActiveDirectory',
              new Date('2026-12-07T11:00:00Z'),
              new Date('2026-12-07T12:00:00Z'),
            ),
          () => m365.fetchContent(`${FEED}/audit/blob-1`),
        ]) {
          const err = await failure(call());
          expect(err.code).toBe('invalid_response');
          expect(err.message).toContain(`answered with a redirect (HTTP ${status})`);
        }
        expect(elsewhere.seen).toEqual([]);
      },
    );

    it('keeps the bearer token from another path of the same host', async () => {
      // A redirect inside the host is one the URL check never saw: another tenant's feed.
      const other = '/manage/api/v1.0/00000000-0000-4000-8000-00000000ffff/activity/feed/audit/1';
      microsoft.answer = (req, res) => {
        if (req.url?.startsWith('/manage/') !== true || req.url === other) return false;
        res.writeHead(307, { Location: other });
        res.end();
        return true;
      };
      await failure(client().fetchContent(`${FEED}/audit/blob-1`));
      expect(microsoft.seen.map((r) => r.path)).not.toContain(other);
      const withToken = microsoft.seen.filter((r) => r.authorization === `Bearer ${ACCESS_TOKEN}`);
      expect(withToken.map((r) => r.path)).toEqual([
        `/manage/api/v1.0/${TENANT_ID}/activity/feed/audit/blob-1?PublisherIdentifier=${TENANT_ID}`,
      ]);
    });
  });

  describe('answers that never end', () => {
    const listing = () =>
      client().listContent(
        'Audit.AzureActiveDirectory',
        new Date('2026-12-07T11:00:00Z'),
        new Date('2026-12-07T12:00:00Z'),
      );

    it('cuts a body without end at the limit, while it arrives', async () => {
      let sent = 0;
      microsoft.answer = (req, res) => {
        if (req.url?.startsWith('/manage/') !== true) return false;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        const chunk = Buffer.alloc(MiB, 0x20);
        const pump = () => {
          while (!res.destroyed && res.write(chunk)) sent += 1;
          sent += 1;
        };
        res.on('drain', pump);
        pump();
        return true;
      };
      const err = await failure(listing());
      expect(err).toMatchObject({
        code: 'invalid_response',
        message: `content listing: the answer is larger than ${MAX_LISTING_BYTES} bytes`,
      });
      // The server was stopped soon after the limit: it did not get to send much more.
      expect(sent).toBeLessThan(64);
    });

    it('cuts a compressed body at the limit of what it becomes', async () => {
      // 1 GiB of spaces is about a megabyte of gzip.
      let compressed = 0;
      microsoft.answer = (req, res) => {
        if (req.url?.startsWith('/manage/') !== true) return false;
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' });
        const gzip = createGzip();
        gzip.on('data', (chunk: Buffer) => (compressed += chunk.length));
        gzip.pipe(res);
        const chunk = Buffer.alloc(MiB, 0x20);
        let written = 0;
        const pump = () => {
          while (written < 1024 && !gzip.destroyed && gzip.write(chunk)) written += 1;
          if (written >= 1024) gzip.end();
        };
        gzip.on('drain', pump);
        res.on('close', () => gzip.destroy());
        pump();
        return true;
      };
      const err = await failure(listing());
      expect(err).toMatchObject({
        code: 'invalid_response',
        message: `content listing: the answer is larger than ${MAX_LISTING_BYTES} bytes`,
      });
      // Far less than the limit crossed the wire: the limit is on what the body becomes.
      expect(compressed).toBeLessThan(MAX_LISTING_BYTES / 4);
    });
  });
});
