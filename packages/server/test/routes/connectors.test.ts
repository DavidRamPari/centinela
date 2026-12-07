/**
 * Connectors API (S17, ARCHITECTURE §9): adding, changing, testing and removing a
 * connector, with the audit log; and the tests that try to leak its credentials through
 * an answer, a validation error, the audit log, the stored bytes, a run's error or the
 * server's own log. Without CONNECTOR_SECRET_KEY nothing can be added, tested or run, and
 * the answers and the start-up log say why. No request reaches Microsoft: the connectors
 * talk to `FakeM365`.
 */
import { PassThrough } from 'node:stream';
import {
  MAX_CONNECTORS,
  connectorListSchema,
  connectorSummarySchema,
  connectorTestResultSchema,
  problemSchema,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createConnectors } from '../../src/connectors/index.js';
import { insertConnector } from '../../src/connectors/store.js';
import { createPipeline } from '../../src/pipeline/index.js';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { ACCESS_TOKEN, CLIENT_SECRET, FakeM365, blobId } from '../connectors/fake-m365.js';
import { CLIENT_ID, DOMAINS, TENANT_ID, signin } from '../connectors/m365-records.js';

const KEY_TEXT = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 41 + 5) % 256)).toString(
  'base64',
);
const NOW = new Date('2026-12-07T12:00:00Z');
const NEW_SECRET = 'Replaced~Secret.9876543210-zyxwvutsrqponmlkji';

const body = (overrides: Record<string, unknown> = {}) => ({
  kind: 'm365',
  name: 'm365-andes',
  settings: {
    tenantId: TENANT_ID.toUpperCase(),
    clientId: CLIENT_ID,
    contentTypes: ['Audit.AzureActiveDirectory'],
    domains: DOMAINS,
  },
  credentials: { clientSecret: CLIENT_SECRET },
  ...overrides,
});

/** Everything a secret could hide in, as text. */
function expectNoSecret(text: string, where: string) {
  for (const secret of [CLIENT_SECRET, NEW_SECRET, ACCESS_TOKEN, KEY_TEXT]) {
    expect(text.includes(secret), `${where} holds a secret`).toBe(false);
  }
}

describe('connectors API', () => {
  let db: TestDatabase;
  let fake: FakeM365;
  let logs: string[];
  let app: ReturnType<typeof createTestApp>['app'];
  let deps: ReturnType<typeof createTestApp>['deps'];

  beforeAll(async () => {
    db = await createTestDatabase();
    fake = new FakeM365();
    logs = [];
    const stream = new PassThrough();
    stream.on('data', (chunk: Buffer) => logs.push(chunk.toString('utf8')));
    ({ app, deps } = createTestApp({
      pool: db.pool,
      env: { CONNECTOR_SECRET_KEY: KEY_TEXT, LOG_LEVEL: 'trace' },
      connectorFetch: fake.fetch,
      connectorNow: () => NOW,
      logStream: stream,
    }));
  });
  afterAll(async () => {
    await deps.connectors?.stop();
    deps.pipeline.stop();
    // Last: nothing this file did wrote a credential to the server's log.
    expectNoSecret(logs.join(''), 'the server log');
    expect(logs.join('')).toContain('connector run failed');
    await db.cleanup();
  });
  beforeEach(async () => {
    fake.secret = CLIENT_SECRET;
    fake.blobs = [];
    await db.pool.query('DELETE FROM connectors');
    await db.pool.query('DELETE FROM audit_log');
  });

  async function create(overrides: Record<string, unknown> = {}) {
    const res = await request(app).post('/api/connectors').send(body(overrides)).expect(201);
    expectNoSecret(JSON.stringify(res.body), 'the answer');
    return connectorSummarySchema.parse(res.body);
  }

  async function auditRows() {
    const { rows } = await db.pool.query<{
      action: string;
      actor: string;
      target: string;
      details: unknown;
    }>('SELECT action, actor, target, details FROM audit_log ORDER BY seq');
    expectNoSecret(JSON.stringify(rows), 'the audit log');
    return rows;
  }

  it('adds a connector, sealed, and lists it without its credentials', async () => {
    const created = await create();
    expect(created).toMatchObject({
      kind: 'm365',
      name: 'm365-andes',
      enabled: true,
      status: 'waiting',
      settings: {
        tenantId: TENANT_ID,
        clientId: CLIENT_ID,
        contentTypes: ['Audit.AzureActiveDirectory'],
        domains: DOMAINS,
        pollSeconds: 300,
      },
      lastError: null,
      progress: [{ contentType: 'Audit.AzureActiveDirectory', readThrough: null }],
      contentLost: 0,
      eventsStored: 0,
    });
    expect(Object.keys(created)).not.toContain('credentials');

    const list = await request(app).get('/api/connectors').expect(200);
    expectNoSecret(JSON.stringify(list.body), 'the list');
    expect(connectorListSchema.parse(list.body)).toMatchObject({
      available: true,
      items: [{ id: created.id }],
    });

    const { rows } = await db.pool.query<{ credentials: Buffer; settings: unknown }>(
      'SELECT credentials, settings FROM connectors',
    );
    const [row] = rows;
    expect(row?.credentials.includes(Buffer.from(CLIENT_SECRET))).toBe(false);
    expectNoSecret(row?.credentials.toString('latin1') ?? '', 'the stored credentials');
    expectNoSecret(JSON.stringify(row?.settings), 'the stored settings');

    expect(await auditRows()).toEqual([
      {
        action: 'connector.create',
        actor: TEST_USERNAME,
        target: created.id,
        details: {
          kind: 'm365',
          name: 'm365-andes',
          settings: {
            tenantId: TENANT_ID,
            clientId: CLIENT_ID,
            contentTypes: ['Audit.AzureActiveDirectory'],
            domains: DOMAINS,
            pollSeconds: 300,
          },
        },
      },
    ]);
  });

  it('refuses a bad body without repeating the secret, a taken name and one too many', async () => {
    const cases = [
      body({ credentials: { clientSecret: `${CLIENT_SECRET} with a space` } }),
      body({ credentials: { clientSecret: `${CLIENT_SECRET}\u0000` } }),
      body({ name: `<b>${CLIENT_SECRET}</b>` }),
      body({ settings: { tenantId: CLIENT_SECRET } }),
      body({ credentials: { clientSecret: CLIENT_SECRET, extra: CLIENT_SECRET } }),
      body({ kind: 'gws' }),
    ];
    for (const sent of cases) {
      const res = await request(app).post('/api/connectors').send(sent).expect(400);
      problemSchema.parse(res.body);
      expectNoSecret(JSON.stringify(res.body), 'a validation error');
    }
    await create();
    const taken = await request(app).post('/api/connectors').send(body()).expect(409);
    expect(problemSchema.parse(taken.body).detail).toBe('A connector with this name exists');
    for (let i = 1; i < MAX_CONNECTORS; i += 1) await create({ name: `m365-${i}` });
    const full = await request(app)
      .post('/api/connectors')
      .send(body({ name: 'm365-extra' }))
      .expect(409);
    expect(problemSchema.parse(full.body).detail).toBe(
      `At most ${MAX_CONNECTORS} connectors; remove one first`,
    );
    const { rows } = await db.pool.query('SELECT 1 FROM connectors');
    expect(rows).toHaveLength(MAX_CONNECTORS);
  });

  it('changes a connector, replaces its secret, and audits that it did, not what', async () => {
    const created = await create();
    const off = await request(app)
      .patch(`/api/connectors/${created.id}`)
      .send({ enabled: false })
      .expect(200);
    expect(connectorSummarySchema.parse(off.body)).toMatchObject({
      enabled: false,
      status: 'disabled',
      nextRunAt: null,
    });
    const replaced = await request(app)
      .patch(`/api/connectors/${created.id}`)
      .send({
        enabled: true,
        credentials: { clientSecret: NEW_SECRET },
        settings: { ...body().settings, pollSeconds: 600 },
      })
      .expect(200);
    expectNoSecret(JSON.stringify(replaced.body), 'the answer');
    expect(connectorSummarySchema.parse(replaced.body)).toMatchObject({
      enabled: true,
      settings: { pollSeconds: 600 },
    });
    const rows = await auditRows();
    expect(rows.slice(1).map((r) => r.details)).toEqual([
      { name: 'm365-andes', enabled: false },
      {
        name: 'm365-andes',
        enabled: true,
        settings: expect.objectContaining({ pollSeconds: 600 }) as unknown,
        credentials: 'replaced',
      },
    ]);
    // The new secret is the one used now.
    fake.secret = NEW_SECRET;
    const test = await request(app).post(`/api/connectors/${created.id}/test`).expect(200);
    expect(connectorTestResultSchema.parse(test.body).ok).toBe(true);
  });

  it('refuses changes to a connector that does not exist, that say nothing or that move it to another tenant', async () => {
    const created = await create();
    const unknown = '01930f6e-8a4b-7c2d-9e1f-0000000000ff';
    await request(app).patch(`/api/connectors/${unknown}`).send({ enabled: false }).expect(404);
    await request(app).delete(`/api/connectors/${unknown}`).expect(404);
    await request(app).post(`/api/connectors/${unknown}/test`).expect(404);
    await request(app).patch(`/api/connectors/${created.id}`).send({}).expect(400);
    await request(app).patch(`/api/connectors/${created.id}`).send({ name: 'renamed' }).expect(400);
    await request(app).patch('/api/connectors/not-a-uuid').send({ enabled: false }).expect(400);
    // Another tenant is another source: its position would skip that tenant's last day.
    const otherTenant = '00000000-0000-4000-8000-00000000cccc';
    const moved = await request(app)
      .patch(`/api/connectors/${created.id}`)
      .send({ settings: { ...body().settings, tenantId: otherTenant } })
      .expect(409);
    expect(problemSchema.parse(moved.body).detail).toBe(
      'The tenant of a connector cannot change; add another connector for the other tenant',
    );
    // The same tenant written in capitals is the same tenant.
    await request(app)
      .patch(`/api/connectors/${created.id}`)
      .send({ settings: { ...body().settings, tenantId: TENANT_ID.toUpperCase() } })
      .expect(200);
    const { rows } = await db.pool.query<{ tenant: string }>(
      "SELECT settings->>'tenantId' AS tenant FROM connectors",
    );
    expect(rows).toEqual([{ tenant: TENANT_ID }]);
    expect((await auditRows()).map((r) => r.action)).toEqual([
      'connector.create',
      'connector.update',
    ]);
  });

  it('removes a connector and audits it; its events stay', async () => {
    const created = await create();
    await request(app).delete(`/api/connectors/${created.id}`).expect(204);
    await request(app).delete(`/api/connectors/${created.id}`).expect(404);
    expect((await auditRows()).map((r) => [r.action, r.details])).toEqual([
      ['connector.create', expect.anything() as unknown],
      ['connector.delete', { kind: 'm365', name: 'm365-andes' }],
    ]);
  });

  it('lists a connector it cannot read apart, refuses to change or test it, and removes it (S17-R16)', async () => {
    const good = await create();
    const broken = await create({ name: 'm365-otro' });
    // As another version would have left it: settings this one does not accept.
    await db.pool.query(
      `UPDATE connectors SET settings = settings || '{"pollSeconds": "often"}' WHERE id = $1`,
      [broken.id],
    );

    const list = await request(app).get('/api/connectors').expect(200);
    expectNoSecret(JSON.stringify(list.body), 'the list');
    const parsed = connectorListSchema.parse(list.body);
    expect(parsed.items.map((item) => item.id)).toEqual([good.id]);
    expect(parsed.unreadable).toEqual([
      { id: broken.id, name: 'm365-otro', kind: 'm365', updatedAt: expect.any(String) as string },
    ]);
    // What names it and nothing else: none of what is stored for it.
    expect(Object.keys((list.body as { unreadable: object[] }).unreadable[0] ?? {}).sort()).toEqual(
      ['id', 'kind', 'name', 'updatedAt'],
    );

    const message =
      'This version of Centinela cannot read this connector as it is stored; remove it and add it again';
    const tokensAsked = fake.tokenRequests;
    for (const refused of [
      await request(app).patch(`/api/connectors/${broken.id}`).send({ enabled: false }),
      await request(app)
        .patch(`/api/connectors/${broken.id}`)
        .send({ credentials: { clientSecret: NEW_SECRET } }),
      await request(app).post(`/api/connectors/${broken.id}/test`),
    ]) {
      expect(refused.status).toBe(409);
      expect(problemSchema.parse(refused.body)).toMatchObject({ status: 409, detail: message });
      expectNoSecret(JSON.stringify(refused.body), 'the refusal');
    }
    expect(fake.tokenRequests).toBe(tokensAsked);

    await request(app).delete(`/api/connectors/${broken.id}`).expect(204);
    const after = connectorListSchema.parse(
      (await request(app).get('/api/connectors').expect(200)).body,
    );
    expect(after).toMatchObject({ items: [{ id: good.id }], unreadable: [] });
    expect((await auditRows()).map((r) => [r.action, r.target, r.details])).toEqual([
      ['connector.create', good.id, expect.anything() as unknown],
      ['connector.create', broken.id, expect.anything() as unknown],
      ['connector.delete', broken.id, { kind: 'm365', name: 'm365-otro' }],
    ]);
  });

  it('lists a connector of a kind this version does not know, and removes it (S17-R16)', async () => {
    const created = await create();
    // A later version added a kind and its check; this one finds the row.
    await db.pool.query('ALTER TABLE connectors DROP CONSTRAINT connectors_kind_check');
    try {
      await db.pool.query(`UPDATE connectors SET kind = $2 WHERE id = $1`, [
        created.id,
        `gws-${'x'.repeat(100)}`,
      ]);
      const list = connectorListSchema.parse(
        (await request(app).get('/api/connectors').expect(200)).body,
      );
      expect(list.items).toEqual([]);
      expect(list.unreadable).toMatchObject([{ id: created.id, name: 'm365-andes' }]);
      expect(list.unreadable[0]?.kind).toBe(`gws-${'x'.repeat(60)}`);
      await request(app).delete(`/api/connectors/${created.id}`).expect(204);
      expect((await auditRows()).at(-1)).toMatchObject({
        action: 'connector.delete',
        details: { kind: `gws-${'x'.repeat(60)}`, name: 'm365-andes' },
      });
    } finally {
      await db.pool.query('DELETE FROM connectors');
      await db.pool.query(
        `ALTER TABLE connectors ADD CONSTRAINT connectors_kind_check CHECK (kind IN ('m365'))`,
      );
    }
  });

  it('tests a connector: a token and the subscriptions, or why not, without Microsoft text', async () => {
    const created = await create();
    fake.enabled.add('Audit.AzureActiveDirectory');
    const ok = connectorTestResultSchema.parse(
      (await request(app).post(`/api/connectors/${created.id}/test`).expect(200)).body,
    );
    expect(ok).toMatchObject({
      ok: true,
      error: null,
      subscriptions: ['Audit.AzureActiveDirectory'],
    });

    // Microsoft's answer to a wrong secret quotes what it was sent: it must not reach us.
    fake.secret = 'the-secret-microsoft-has';
    const refused = await request(app).post(`/api/connectors/${created.id}/test`).expect(200);
    expectNoSecret(JSON.stringify(refused.body), 'the test result');
    expect(connectorTestResultSchema.parse(refused.body)).toMatchObject({
      ok: false,
      error: {
        code: 'auth_failed',
        message: 'token request refused (HTTP 401) invalid_client (AADSTS7000215)',
      },
      subscriptions: [],
    });
    // Testing changes nothing.
    const list = connectorListSchema.parse((await request(app).get('/api/connectors')).body);
    expect(list.items[0]).toMatchObject({ status: 'waiting', lastError: null, failures: 0 });
  });

  it('runs one test of a connector at a time', async () => {
    const created = await create();
    let release = () => undefined as void;
    const hold = new Promise<void>((resolve) => {
      release = resolve;
    });
    fake.fail((r) => r.url.hostname === 'login.microsoftonline.com', { hold, status: 503 });
    // Earlier tests asked for tokens too: only a request made after this point counts.
    const seen = fake.requests.length;
    const first = request(app)
      .post(`/api/connectors/${created.id}/test`)
      .then((res) => res);
    // Wait until the first test is at Microsoft's door.
    while (!fake.requests.slice(seen).some((r) => r.url.hostname === 'login.microsoftonline.com')) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    await request(app).post(`/api/connectors/${created.id}/test`).expect(409);
    release();
    expect(connectorTestResultSchema.parse((await first).body)).toMatchObject({
      ok: false,
      error: { code: 'unavailable', message: 'token request failed (HTTP 503)' },
    });
  });

  it('shows a failed run with its error and backoff, and never the secret', async () => {
    const created = await create();
    fake.secret = 'the-secret-microsoft-has';
    await deps.connectors?.runNow(created.id);
    const res = await request(app).get('/api/connectors').expect(200);
    expectNoSecret(JSON.stringify(res.body), 'the list');
    expect(connectorListSchema.parse(res.body).items[0]).toMatchObject({
      status: 'failing',
      failures: 1,
      lastRunAt: NOW.toISOString(),
      nextRunAt: new Date(NOW.getTime() + 60_000).toISOString(),
      lastError: {
        code: 'auth_failed',
        message: 'token request refused (HTTP 401) invalid_client (AADSTS7000215)',
        at: NOW.toISOString(),
      },
    });
    // A new secret makes it due at once, its failures forgotten.
    const fixed = await request(app)
      .patch(`/api/connectors/${created.id}`)
      .send({ credentials: { clientSecret: CLIENT_SECRET } })
      .expect(200);
    expect(connectorSummarySchema.parse(fixed.body)).toMatchObject({
      failures: 0,
      nextRunAt: null,
    });
    fake.secret = CLIENT_SECRET;
    fake.blobs = [
      {
        contentType: 'Audit.AzureActiveDirectory',
        id: blobId(1),
        created: new Date('2026-12-07T11:00:00Z'),
        records: [
          signin({
            at: new Date('2026-12-07T10:59:00Z'),
            user: 'ana@example.org',
            ip: '203.0.113.5',
            failed: false,
          }),
        ],
      },
    ];
    await deps.connectors?.runNow(created.id);
    await deps.pipeline.drain();
    const after = connectorListSchema.parse((await request(app).get('/api/connectors')).body);
    expect(after.items[0]).toMatchObject({
      status: 'ok',
      lastError: null,
      eventsStored: 1,
      progress: [{ contentType: 'Audit.AzureActiveDirectory', readThrough: NOW.toISOString() }],
    });
  });
});

describe('connectors API without CONNECTOR_SECRET_KEY', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let deps: ReturnType<typeof createTestApp>['deps'];

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app, deps } = createTestApp({ pool: db.pool }));
  });
  afterAll(async () => {
    deps.pipeline.stop();
    await db.cleanup();
  });

  it('says connectors are off, and adds, tests and seals nothing', async () => {
    const list = connectorListSchema.parse(
      (await request(app).get('/api/connectors').expect(200)).body,
    );
    expect(list).toEqual({ items: [], unreadable: [], available: false });
    const refused = await request(app).post('/api/connectors').send(body()).expect(503);
    expect(problemSchema.parse(refused.body).detail).toBe(
      'Connectors are off on this server: set CONNECTOR_SECRET_KEY and restart',
    );
    expect((await db.pool.query('SELECT 1 FROM connectors')).rowCount).toBe(0);

    // A connector added while a key was set: listed as unavailable, never run or tested.
    const id = '01930f6e-8a4b-7c2d-9e1f-0000000000e1';
    await insertConnector(db.pool, {
      id,
      kind: 'm365',
      name: 'm365-old',
      settings: {
        tenantId: TENANT_ID,
        clientId: CLIENT_ID,
        contentTypes: ['Audit.AzureActiveDirectory'],
        domains: DOMAINS,
        pollSeconds: 300,
      },
      credentials: Buffer.alloc(60, 3),
      at: NOW,
    });
    const listed = connectorListSchema.parse((await request(app).get('/api/connectors')).body);
    expect(listed.items[0]).toMatchObject({ name: 'm365-old', status: 'unavailable' });
    await request(app).post(`/api/connectors/${id}/test`).expect(503);
    await request(app)
      .patch(`/api/connectors/${id}`)
      .send({ credentials: { clientSecret: CLIENT_SECRET } })
      .expect(503);
    await request(app).patch(`/api/connectors/${id}`).send({ enabled: false }).expect(200);
    await deps.connectors?.runDue();
    const { rows } = await db.pool.query<{ last_run_at: Date | null }>(
      'SELECT last_run_at FROM connectors',
    );
    expect(rows).toEqual([{ last_run_at: null }]);
  });

  it('says why when the server starts: an error in production when connectors exist', async () => {
    const seen: Array<{ level: string; details: Record<string, unknown>; message: string }> = [];
    const log = {
      info: (details: Record<string, unknown>, message: string) =>
        seen.push({ level: 'info', details, message }),
      warn: (details: Record<string, unknown>, message: string) =>
        seen.push({ level: 'warn', details, message }),
      error: (details: Record<string, unknown>, message: string) =>
        seen.push({ level: 'error', details, message }),
    };
    const pipeline = createPipeline({ pool: db.pool });
    const make = (isProduction: boolean) =>
      createConnectors({ pool: db.pool, pipeline, secretKey: null, log, isProduction });
    await make(false).start();
    await make(true).start();
    await db.pool.query('DELETE FROM connectors');
    await make(true).start();
    pipeline.stop();
    expect(seen.map((s) => [s.level, s.details])).toEqual([
      ['warn', { variable: 'CONNECTOR_SECRET_KEY', connectors: 1 }],
      ['error', { variable: 'CONNECTOR_SECRET_KEY', connectors: 1 }],
      ['warn', { variable: 'CONNECTOR_SECRET_KEY', connectors: 0 }],
    ]);
    for (const { message } of seen) {
      expect(message).toBe(
        'connectors are off: CONNECTOR_SECRET_KEY is not set (openssl rand -base64 32)',
      );
    }
  });
});
