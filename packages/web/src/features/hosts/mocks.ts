/**
 * MSW handlers for the hosts page (S14), used in tests and with VITE_USE_MOCKS=true.
 * Bodies are validated with the shared schemas, as the server does. Adding a host creates
 * a token through the auth mock, so the Security page lists it, and answers with a
 * shortened configuration: the real one is made by the server (`shippers/fluent-bit.ts`).
 */
import {
  DEFAULT_SILENT_AFTER_SECONDS,
  fluentBitCommands,
  hostCreateBodySchema,
  hostNameSchema,
  hostPatchBodySchema,
  type HostCreated,
  type HostSummary,
} from '@centinela/shared';
import { http, HttpResponse } from 'msw';
import { HOSTILE, SILENT_HOST, SILENT_HOST_MINUTES } from '../../mocks/fixtures/build';
import { MOCK_USERNAME, addMockToken, audit, mockSignedIn } from '../auth/mocks';

const MINUTE = 60_000;

function host(overrides: Partial<HostSummary> & { name: string }): HostSummary {
  return {
    sources: [],
    firstSeenAt: null,
    lastSeenAt: null,
    lastEventAt: null,
    lagSeconds: null,
    eventsLast24h: 0,
    linesRejected: 0,
    silentAfterSeconds: DEFAULT_SILENT_AFTER_SECONDS,
    note: null,
    declared: false,
    status: 'ok',
    ...overrides,
  };
}

function initialHosts(now = Date.now()): HostSummary[] {
  const at = (minutesAgo: number) => new Date(now - minutesAgo * MINUTE).toISOString();
  return [
    host({
      name: 'bastion-01',
      sources: ['linux_auth'],
      firstSeenAt: at(9 * 24 * 60),
      lastSeenAt: at(1),
      lastEventAt: at(1.05),
      lagSeconds: 3,
      eventsLast24h: 1210,
    }),
    // Silent for longer than its limit: the system alert of the alerts fixtures is its own.
    host({
      name: SILENT_HOST,
      sources: ['linux_auth'],
      firstSeenAt: at(30 * 24 * 60),
      lastSeenAt: at(SILENT_HOST_MINUTES),
      lastEventAt: at(SILENT_HOST_MINUTES + 1),
      lagSeconds: 60,
      declared: true,
      // Analysts type notes; they render as text like log content.
      note: `Standby database ${HOSTILE.script}`,
      status: 'silent',
    }),
    host({
      name: 'laptop-07',
      sources: ['windows_event'],
      firstSeenAt: at(20 * 24 * 60),
      lastSeenAt: at(3 * 24 * 60),
      lastEventAt: at(3 * 24 * 60 + 2),
      lagSeconds: 120,
      silentAfterSeconds: null,
      declared: true,
      note: 'Comes and goes',
    }),
    host({ name: 'new-host-01', declared: true, status: 'waiting' }),
    host({
      name: 'web-01',
      sources: ['linux_auth', 'nginx_access'],
      firstSeenAt: at(9 * 24 * 60),
      lastSeenAt: at(2),
      lastEventAt: at(2.2),
      lagSeconds: 12,
      eventsLast24h: 8450,
      silentAfterSeconds: 3600,
      declared: true,
    }),
    host({
      name: 'WS-0187',
      sources: ['windows_event'],
      firstSeenAt: at(6 * 24 * 60),
      lastSeenAt: at(6),
      lastEventAt: at(6.5),
      lagSeconds: 30,
      eventsLast24h: 412,
      linesRejected: 3,
    }),
  ];
}

let hosts = initialHosts();

export function resetHostsMock(): void {
  hosts = initialHosts();
}

/** The hosts the mock lists now (tests read it). */
export function mockHosts(): readonly HostSummary[] {
  return hosts;
}

function problem(status: number, title: string, detail: string) {
  return HttpResponse.json(
    { type: 'about:blank', title, status, detail },
    { status, headers: { 'Content-Type': 'application/problem+json' } },
  );
}

async function jsonBody(request: Request): Promise<unknown> {
  try {
    return (await request.json()) as unknown;
  } catch {
    return undefined;
  }
}

function mockConfig(created: Omit<HostCreated, 'config'>, system: 'linux' | 'windows'): string {
  const commands = fluentBitCommands(system);
  return [
    `# Fluent Bit configuration for ${created.host.name}, made by Centinela (mock).`,
    `#    ${commands.protect}`,
    'pipeline:',
    '  outputs:',
    ...created.token.sources.map((source) =>
      [
        '    - name: http',
        `      uri: "/api/ingest?source=${source}&host=${created.host.name}&ack=stored"`,
        `      header: "Authorization Bearer ${created.secret}"`,
      ].join('\n'),
    ),
    '',
  ].join('\n');
}

export function createHostsHandlers() {
  return [
    http.get('/api/hosts', () =>
      mockSignedIn()
        ? HttpResponse.json({ items: [...hosts].sort((a, b) => a.name.localeCompare(b.name)) })
        : problem(401, 'Unauthorized', 'Sign in to continue'),
    ),

    http.patch('/api/hosts/:name', async ({ params, request }) => {
      if (!mockSignedIn()) return problem(401, 'Unauthorized', 'Sign in to continue');
      const name = hostNameSchema.safeParse(params.name);
      const body = hostPatchBodySchema.safeParse(await jsonBody(request));
      if (!name.success || !body.success) return problem(400, 'Bad Request', 'Invalid body');
      const found = hosts.find((h) => h.name === name.data);
      if (!found) return problem(404, 'Not Found', 'Host not found');
      if (body.data.silentAfterSeconds !== undefined) {
        found.silentAfterSeconds = body.data.silentAfterSeconds;
      }
      if (body.data.note !== undefined) found.note = body.data.note;
      found.declared = true;
      audit({
        actor: MOCK_USERNAME,
        action: 'host.update',
        target: found.name,
        details: { ...body.data },
      });
      return HttpResponse.json(found);
    }),

    http.post('/api/hosts', async ({ request }) => {
      if (!mockSignedIn()) return problem(401, 'Unauthorized', 'Sign in to continue');
      const body = hostCreateBodySchema.safeParse(await jsonBody(request));
      if (!body.success) return problem(400, 'Bad Request', 'Invalid body');
      const { name, system, sources } = body.data;
      let added = hosts.find((h) => h.name === name);
      if (!added) {
        added = host({ name, declared: true, status: 'waiting' });
        hosts.push(added);
      }
      const { token, secret } = addMockToken({
        label: `host ${name}`.slice(0, 100),
        sources,
        // Its exact name, lower-cased, and no other (S14-R08).
        hosts: [name.replace(/[A-Z]+/g, (run) => run.toLowerCase())],
      });
      audit({
        actor: MOCK_USERNAME,
        action: 'host.create',
        target: name,
        details: { system, sources, token: token.id },
      });
      const partial = { host: added, token, secret };
      const created: HostCreated = {
        ...partial,
        config: { filename: 'fluent-bit.yaml', text: mockConfig(partial, system) },
      };
      return HttpResponse.json(created, { status: 201 });
    }),
  ];
}
