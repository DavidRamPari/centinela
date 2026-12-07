/**
 * A stand-in for Microsoft's side, for replaying pages through the connector without a
 * network (S17): the identity platform's token endpoint and the Office 365 Management
 * Activity API, answering as their documentation shows (token response, subscription
 * list and start, content listing with `NextPageUri`, content blobs, `{"error":{"code"}}`
 * errors). Pages are built from records in the documented format with placeholders; none
 * was recorded from a tenant.
 *
 * It keeps every request it receives, so tests can check where the bearer token went, and
 * takes failures to inject: a status with a body and headers, or a network error, for the
 * next requests that match.
 */
import { CLIENT_ID, TENANT_ID, type AuditRecordJson } from './m365-records.js';

export const CLIENT_SECRET = 'Fake~Secret.For-Tests_0123456789abcdefghij';
export const ACCESS_TOKEN = 'fake-access-token.eyJ0eXAiOiJKV1QifQ.placeholder';
const LOGIN = `https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token`;
const ROOT = `https://manage.office.com/api/v1.0/${TENANT_ID}/activity/feed`;

export interface Blob {
  contentType: string;
  id: string;
  created: Date;
  records: AuditRecordJson[];
  /** Answer with this body instead of the records (a broken blob). */
  body?: string;
}

export interface Planned {
  status?: number;
  body?: unknown;
  headers?: Record<string, string>;
  /** Fail as the network does (`fetch` rejects). */
  network?: boolean;
  /** Wait for this before answering (a slow source). */
  hold?: Promise<void>;
}

export interface SeenRequest {
  method: string;
  url: URL;
  authorization: string | undefined;
  body: string | undefined;
}

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers },
  });
}

export class FakeM365 {
  readonly requests: SeenRequest[] = [];
  readonly enabled = new Set<string>();
  blobs: Blob[] = [];
  /** Entries per listing page; more pages follow with `NextPageUri`. */
  pageSize = 2;
  /** The secret the application really has. */
  secret = CLIENT_SECRET;
  /**
   * Microsoft's own clock. Set, every answer carries it in a `Date` header, as HTTP
   * answers do; unset, answers carry none and the connector has its own clock only.
   */
  clock: (() => Date) | undefined;
  private readonly plans: Array<{ match: (req: SeenRequest) => boolean; plan: Planned }> = [];
  private tokens = 0;

  /** Answer the next request that matches with `plan`, once. */
  fail(match: (req: SeenRequest) => boolean, plan: Planned): void {
    this.plans.push({ match, plan });
  }

  /** Requests to a path below the feed (`subscriptions/content`, `audit/`). */
  seen(path: string): SeenRequest[] {
    return this.requests.filter((r) => r.url.pathname.includes(`/activity/feed/${path}`));
  }

  get tokenRequests(): number {
    return this.tokens;
  }

  readonly fetch = async (
    url: string,
    init: { method: string; headers: Record<string, string>; body?: string; signal: AbortSignal },
  ): Promise<Response> => {
    const request: SeenRequest = {
      method: init.method,
      url: new URL(url),
      authorization: init.headers['Authorization'],
      body: init.body,
    };
    this.requests.push(request);
    const index = this.plans.findIndex((p) => p.match(request));
    const planned = index === -1 ? undefined : this.plans.splice(index, 1)[0]?.plan;
    if (planned !== undefined) {
      if (planned.hold) await planned.hold;
      if (init.signal.aborted) throw new DOMException('aborted', 'AbortError');
      if (planned.network) throw new TypeError('fetch failed', { cause: { code: 'ECONNRESET' } });
      if (planned.status !== undefined) {
        return this.dated(json(planned.status, planned.body ?? {}, planned.headers));
      }
    }
    return this.dated(this.answer(request));
  };

  private dated(response: Response): Response {
    if (this.clock !== undefined && !response.headers.has('Date')) {
      response.headers.set('Date', this.clock().toUTCString());
    }
    return response;
  }

  private answer(request: SeenRequest): Response {
    const { url } = request;
    if (url.toString() === LOGIN) {
      this.tokens += 1;
      const form = new URLSearchParams(request.body ?? '');
      const valid =
        request.method === 'POST' &&
        form.get('client_id') === CLIENT_ID &&
        form.get('client_secret') === this.secret &&
        form.get('scope') === 'https://manage.office.com/.default' &&
        form.get('grant_type') === 'client_credentials';
      return valid
        ? json(200, { token_type: 'Bearer', expires_in: 3599, access_token: ACCESS_TOKEN })
        : json(401, {
            error: 'invalid_client',
            // Microsoft's text can be anything; the connector must not repeat it.
            error_description: `AADSTS7000215: Invalid client secret provided. ${request.body ?? ''}`,
            error_codes: [7000215],
          });
    }
    if (request.authorization !== `Bearer ${ACCESS_TOKEN}`) {
      return json(401, { error: { code: 'AF10001', message: 'permission missing' } });
    }
    const path = url.pathname;
    if (path === `/api/v1.0/${TENANT_ID}/activity/feed/subscriptions/list`) {
      return json(
        200,
        [...this.enabled].map((contentType) => ({ contentType, status: 'enabled', webhook: null })),
      );
    }
    if (path === `/api/v1.0/${TENANT_ID}/activity/feed/subscriptions/start`) {
      const contentType = url.searchParams.get('contentType') ?? '';
      this.enabled.add(contentType);
      return json(200, { contentType, status: 'enabled', webhook: null });
    }
    if (/^\/api\/v1(\.0)?\/[^/]+\/activity\/feed\/subscriptions\/content$/.test(path)) {
      return this.listing(url);
    }
    const blobId = /\/activity\/feed\/audit\/(.+)$/.exec(path)?.[1];
    if (blobId !== undefined) {
      const blob = this.blobs.find((b) => b.id === decodeURIComponent(blobId));
      if (!blob) return json(400, { error: { code: 'AF20050', message: 'does not exist' } });
      return blob.body !== undefined
        ? new Response(blob.body, { status: 200 })
        : json(200, blob.records);
    }
    return json(404, { error: { code: 'AF20000', message: 'unknown' } });
  }

  private listing(url: URL): Response {
    const contentType = url.searchParams.get('contentType') ?? '';
    if (!this.enabled.has(contentType)) {
      return json(400, { error: { code: 'AF20022', message: 'no subscription' } });
    }
    const start = Date.parse(`${url.searchParams.get('startTime') ?? ''}Z`);
    const end = Date.parse(`${url.searchParams.get('endTime') ?? ''}Z`);
    if (Number.isNaN(start) || Number.isNaN(end) || end - start > 24 * 3600_000 || end <= start) {
      return json(400, { error: { code: 'AF20055', message: 'bad window' } });
    }
    const matching = this.blobs.filter(
      (b) =>
        b.contentType === contentType && b.created.getTime() >= start && b.created.getTime() < end,
    );
    const page = Number(url.searchParams.get('nextPage') ?? '0');
    const entries = matching.slice(page * this.pageSize, (page + 1) * this.pageSize);
    const headers: Record<string, string> = {};
    if ((page + 1) * this.pageSize < matching.length) {
      // As the reference's example writes it: `/api/v1/` and no PublisherIdentifier.
      headers['NextPageUri'] =
        `https://manage.office.com/api/v1/${TENANT_ID}/activity/feed/subscriptions/content` +
        `?contentType=${contentType}&startTime=${url.searchParams.get('startTime') ?? ''}` +
        `&endTime=${url.searchParams.get('endTime') ?? ''}&nextPage=${page + 1}`;
    }
    return json(
      200,
      entries.map((b) => ({
        contentType: b.contentType,
        contentId: b.id,
        contentUri: `${ROOT}/audit/${b.id}`,
        contentCreated: b.created.toISOString(),
        contentExpiration: new Date(b.created.getTime() + 7 * 86_400_000).toISOString(),
      })),
      headers,
    );
  }
}

/** A content id in the shape of the reference's examples (`<digits>$<digits>$<hex>...$04`). */
export function blobId(n: number): string {
  return `${String(492638008000 + n)}$${String(492638008000 + n)}$00000000000040008000000000aaaaspo2026120700$${n.toString(16).padStart(32, '0')}$04`;
}
