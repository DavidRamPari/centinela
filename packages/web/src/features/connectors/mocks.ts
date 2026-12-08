/**
 * MSW handlers for the connectors page (S17), used in tests and with VITE_USE_MOCKS=true.
 * Bodies are validated with the shared schemas, as the server does. Like the server, the
 * mock never keeps a secret and never answers with one: it only notes that one was set.
 */
import {
  MAX_CONNECTORS,
  connectorCreateBodySchema,
  connectorPatchBodySchema,
  uuidParamsSchema,
  type ConnectorSummary,
  type ConnectorTestResult,
  type UnreadableConnector,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { HOSTILE } from '../../mocks/fixtures/build';
import { MOCK_USERNAME, audit, mockSignedIn } from '../auth/mocks';

const MINUTE = 60_000;
const TENANT_ID = '00000000-0000-4000-8000-00000000aaaa';

function initialConnectors(now = Date.now()): ConnectorSummary[] {
  const at = (minutesAgo: number) => new Date(now - minutesAgo * MINUTE).toISOString();
  const settings = {
    tenantId: TENANT_ID,
    clientId: '00000000-0000-4000-8000-00000000bbbb',
    contentTypes: [
      'Audit.AzureActiveDirectory',
      'Audit.Exchange',
    ] as ConnectorSummary['settings']['contentTypes'],
    domains: ['example.org', 'example.onmicrosoft.com'],
    pollSeconds: 300,
  };
  return [
    {
      id: '01930f6e-8a4b-7c2d-9e1f-00000000c001',
      kind: 'm365',
      name: 'm365-andes',
      enabled: true,
      settings,
      status: 'ok',
      lastRunAt: at(2),
      lastSuccessAt: at(2),
      nextRunAt: at(-3),
      failures: 0,
      lastError: null,
      progress: [
        { contentType: 'Audit.AzureActiveDirectory', readThrough: at(2) },
        { contentType: 'Audit.Exchange', readThrough: at(2) },
      ],
      contentLost: 0,
      eventsStored: 18_420,
      createdAt: at(9 * 24 * 60),
      updatedAt: at(9 * 24 * 60),
    },
    {
      id: '01930f6e-8a4b-7c2d-9e1f-00000000c002',
      kind: 'm365',
      name: 'm365-sucursal',
      enabled: true,
      settings: { ...settings, contentTypes: ['Audit.AzureActiveDirectory'], pollSeconds: 900 },
      status: 'failing',
      lastRunAt: at(4),
      lastSuccessAt: at(3 * 24 * 60),
      nextRunAt: at(-28),
      failures: 6,
      // Server text, rendered as text: it holds no markup Centinela would ever write.
      lastError: {
        code: 'auth_failed',
        message: `token request refused (HTTP 401) invalid_client (AADSTS7000215) ${HOSTILE.script}`,
        at: at(4),
      },
      progress: [{ contentType: 'Audit.AzureActiveDirectory', readThrough: at(3 * 24 * 60) }],
      contentLost: 1,
      eventsStored: 2_310,
      createdAt: at(20 * 24 * 60),
      updatedAt: at(20 * 24 * 60),
    },
  ];
}

let connectors = initialConnectors();
let unreadable: UnreadableConnector[] = [];
let available = true;

export function resetConnectorsMock(): void {
  connectors = initialConnectors();
  unreadable = [];
  available = true;
}

/** Tests add a stored connector the server cannot read, as another version leaves one. */
export function setUnreadableConnectors(value: readonly UnreadableConnector[]): void {
  unreadable = [...value];
}

/** Tests turn connectors off, as a server without CONNECTOR_SECRET_KEY does. */
export function setConnectorsAvailable(value: boolean): void {
  available = value;
}

export function mockConnectors(): readonly ConnectorSummary[] {
  return connectors;
}

function problem(status: number, title: string, detail: string) {
  return HttpResponse.json(
    { type: 'about:blank', title, status, detail },
    { status, headers: { 'Content-Type': 'application/problem+json' } },
  );
}

const unauthorized = () => problem(401, 'Unauthorized', 'Sign in to continue');
const keyMissing = () =>
  problem(
    503,
    'Service Unavailable',
    'Connectors are off on this server: set CONNECTOR_SECRET_KEY and restart',
  );
const cannotBeRead = () =>
  problem(
    409,
    'Conflict',
    'This version of Centinela cannot read this connector as it is stored; remove it and add it again',
  );

async function jsonBody(request: Request): Promise<unknown> {
  try {
    return (await request.json()) as unknown;
  } catch {
    return undefined;
  }
}

let nextId = 100;

export function createConnectorsHandlers() {
  return [
    http.get('/api/connectors', () =>
      mockSignedIn()
        ? HttpResponse.json({
            items: [...connectors]
              .sort((a, b) => a.name.localeCompare(b.name))
              .map((c) => (available ? c : { ...c, status: 'unavailable' as const })),
            unreadable,
            available,
          })
        : unauthorized(),
    ),

    http.post('/api/connectors', async ({ request }) => {
      if (!mockSignedIn()) return unauthorized();
      const body = connectorCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return problem(400, 'Bad Request', 'Invalid body');
      if (!available) return keyMissing();
      if (connectors.length >= MAX_CONNECTORS) {
        return problem(409, 'Conflict', `At most ${MAX_CONNECTORS} connectors; remove one first`);
      }
      if (connectors.some((c) => c.name === body.data.name)) {
        return problem(409, 'Conflict', 'A connector with this name exists');
      }
      nextId += 1;
      const now = new Date().toISOString();
      const created: ConnectorSummary = {
        id: `01930f6e-8a4b-7c2d-9e1f-${nextId.toString(16).padStart(12, '0')}`,
        kind: body.data.kind,
        name: body.data.name,
        enabled: true,
        settings: body.data.settings,
        status: 'waiting',
        lastRunAt: null,
        lastSuccessAt: null,
        nextRunAt: null,
        failures: 0,
        lastError: null,
        progress: body.data.settings.contentTypes.map((contentType) => ({
          contentType,
          readThrough: null,
        })),
        contentLost: 0,
        eventsStored: 0,
        createdAt: now,
        updatedAt: now,
      };
      connectors.push(created);
      audit({
        actor: MOCK_USERNAME,
        action: 'connector.create',
        target: created.id,
        details: { kind: created.kind, name: created.name },
      });
      return HttpResponse.json(created, { status: 201 });
    }),

    http.patch('/api/connectors/:id', async ({ params, request }) => {
      if (!mockSignedIn()) return unauthorized();
      const id = uuidParamsSchema.safeParse(params);
      const body = connectorPatchBodySchema.safeParse(await jsonBody(request));
      if (!id.success || !body.success) return problem(400, 'Bad Request', 'Invalid body');
      if (body.data.credentials !== undefined && !available) return keyMissing();
      if (unreadable.some((c) => c.id === id.data.id)) return cannotBeRead();
      const found = connectors.find((c) => c.id === id.data.id);
      if (!found) return problem(404, 'Not Found', 'Connector not found');
      if (body.data.enabled !== undefined) found.enabled = body.data.enabled;
      if (body.data.settings !== undefined) found.settings = body.data.settings;
      found.failures = 0;
      found.nextRunAt = null;
      found.status = !found.enabled
        ? 'disabled'
        : found.lastRunAt === null
          ? 'waiting'
          : found.status;
      found.updatedAt = new Date().toISOString();
      audit({
        actor: MOCK_USERNAME,
        action: 'connector.update',
        target: found.id,
        details: {
          name: found.name,
          ...(body.data.enabled === undefined ? {} : { enabled: body.data.enabled }),
          ...(body.data.credentials === undefined ? {} : { credentials: 'replaced' }),
        },
      });
      return HttpResponse.json(found);
    }),

    http.delete('/api/connectors/:id', ({ params }) => {
      if (!mockSignedIn()) return unauthorized();
      const id = uuidParamsSchema.safeParse(params);
      const found = id.success
        ? (connectors.find((c) => c.id === id.data.id) ??
          unreadable.find((c) => c.id === id.data.id))
        : undefined;
      if (!found) return problem(404, 'Not Found', 'Connector not found');
      connectors = connectors.filter((c) => c !== found);
      unreadable = unreadable.filter((c) => c !== found);
      audit({
        actor: MOCK_USERNAME,
        action: 'connector.delete',
        target: found.id,
        details: { kind: found.kind, name: found.name },
      });
      return new HttpResponse(null, { status: 204 });
    }),

    http.post('/api/connectors/:id/test', ({ params }) => {
      if (!mockSignedIn()) return unauthorized();
      if (!available) return keyMissing();
      const id = uuidParamsSchema.safeParse(params);
      if (id.success && unreadable.some((c) => c.id === id.data.id)) return cannotBeRead();
      const found = id.success ? connectors.find((c) => c.id === id.data.id) : undefined;
      if (!found) return problem(404, 'Not Found', 'Connector not found');
      const checkedAt = new Date().toISOString();
      const result: ConnectorTestResult =
        found.lastError?.code === 'auth_failed'
          ? {
              ok: false,
              error: { ...found.lastError, at: checkedAt },
              subscriptions: [],
              checkedAt,
            }
          : { ok: true, error: null, subscriptions: found.settings.contentTypes, checkedAt };
      return HttpResponse.json(result);
    }),
  ];
}
