/**
 * The Microsoft 365 connector end to end (S17, PLAN acceptance): pages built from the
 * documented format, replayed through the connector, the real pipeline and PostgreSQL.
 * Every record is stored once, across a restart in the middle and across a page that
 * fails and is retried; a throttled or failing API backs off and shows its error; and it
 * never holds back the rest of the pipeline. The clock is injected and nothing waits for
 * real; no request leaves the process (`FakeM365`).
 */
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createConnectors, describeFailure, type Connectors } from '../../src/connectors/index.js';
import { readPosition } from '../../src/connectors/m365/run.js';
import {
  ConnectorUnreadableError,
  getConnector,
  insertConnector,
} from '../../src/connectors/store.js';
import { createDetector } from '../../src/detection/index.js';
import { createPipeline, type Detector, type Pipeline } from '../../src/pipeline/index.js';
import { repoRoot } from '../../src/paths.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { ACCESS_TOKEN, CLIENT_SECRET, FakeM365, blobId, type Blob } from './fake-m365.js';
import {
  CLIENT_ID,
  DOMAINS,
  TENANT_ID,
  directoryChange,
  forwardingRule,
  roleGranted,
  signin,
} from './m365-records.js';

const KEY = Buffer.from(Array.from({ length: 32 }, (_, i) => (i * 29 + 3) % 256));
const CONNECTOR_ID = '01930f6e-8a4b-7c2d-9e1f-00000000c001';
const NOW = new Date('2026-12-07T12:00:00Z');
const at = (time: string) => new Date(`2026-12-07T${time}Z`);

const noDetection: Detector = { process: () => [], flush: () => [] };

/** The recorded pages: four blobs of Entra ID and one of Exchange, 2,519 records. */
function recordedBlobs(): Blob[] {
  const attack = [
    ...Array.from({ length: 12 }, (_, i) =>
      signin({
        at: new Date(at('10:55:00').getTime() + i * 15_000),
        user: i % 3 === 0 ? 'ANA@example.org' : 'ana@example.org',
        ip: `203.0.113.${20 + (i % 4)}`,
        failed: true,
      }),
    ),
    signin({ at: at('10:59:30'), user: 'ana@example.org', ip: '203.0.113.99', failed: false }),
    signin({ at: at('10:40:00'), user: 'luis@example.org', ip: '198.51.100.7', failed: false }),
  ];
  // Microsoft does not promise the order of records in a blob.
  attack.reverse();
  const changes = [
    roleGranted(at('11:12:00'), 'ana@example.org', 'mallory@example.org', 'Global Administrator'),
    directoryChange({
      at: at('11:13:00'),
      operation: 'Disable Strong Authentication.',
      actor: 'ana@example.org',
      target: 'mallory@example.org',
    }),
  ];
  const routine = Array.from({ length: 2500 }, (_, i) =>
    signin({
      at: new Date(at('11:00:00').getTime() + i * 700),
      user: `user${i % 40}@example.org`,
      ip: `198.51.100.${(i % 50) + 1}`,
      failed: false,
    }),
  );
  const mail = [
    forwardingRule(at('11:25:00'), 'ana@example.org', 'SMTP:drop@example.net'),
    forwardingRule(at('11:26:00'), 'luis@example.org', 'maria@example.org'),
  ];
  return [
    {
      contentType: 'Audit.AzureActiveDirectory',
      id: blobId(1),
      created: at('11:10:00'),
      records: attack,
    },
    {
      contentType: 'Audit.AzureActiveDirectory',
      id: blobId(2),
      created: at('11:20:00'),
      records: changes,
    },
    {
      contentType: 'Audit.AzureActiveDirectory',
      id: blobId(3),
      created: at('11:40:00'),
      records: routine,
    },
    {
      contentType: 'Audit.AzureActiveDirectory',
      id: blobId(4),
      created: at('11:41:00'),
      records: [],
    },
    { contentType: 'Audit.Exchange', id: blobId(5), created: at('11:30:00'), records: mail },
  ];
}

const TOTAL = 14 + 2 + 2500 + 2;

describe('Microsoft 365 connector', () => {
  let db: TestDatabase;
  let clock: Date;
  let fake: FakeM365;
  let pipelines: Pipeline[];
  let services: Connectors[];

  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  beforeEach(async () => {
    clock = NOW;
    fake = new FakeM365();
    fake.blobs = recordedBlobs();
    pipelines = [];
    services = [];
    await db.pool.query('DELETE FROM events');
    await db.pool.query('DELETE FROM alerts');
    await db.pool.query('DELETE FROM ingest_streams');
    await db.pool.query('DELETE FROM connectors');
    await db.pool.query('DROP TRIGGER IF EXISTS fail_chunk ON connectors');
  });
  afterEach(async () => {
    for (const service of services) await service.stop();
    for (const pipeline of pipelines) pipeline.stop();
  });

  /** A server process: its own pipeline and connector service on the same database. */
  function process(options: { detector?: Detector; wrap?: (p: Pipeline) => Pipeline } = {}) {
    const pipeline = createPipeline({ pool: db.pool, detector: options.detector ?? noDetection });
    pipelines.push(pipeline);
    const connectors = createConnectors({
      pool: db.pool,
      pipeline: options.wrap ? options.wrap(pipeline) : pipeline,
      secretKey: KEY,
      fetch: fake.fetch,
      now: () => clock,
    });
    services.push(connectors);
    return { pipeline, connectors };
  }

  async function addConnector(
    connectors: Connectors,
    contentTypes = ['Audit.AzureActiveDirectory', 'Audit.Exchange'],
  ) {
    await insertConnector(db.pool, {
      id: CONNECTOR_ID,
      kind: 'm365',
      name: 'm365-andes',
      settings: {
        tenantId: TENANT_ID,
        clientId: CLIENT_ID,
        contentTypes: contentTypes as Array<'Audit.AzureActiveDirectory' | 'Audit.Exchange'>,
        domains: DOMAINS,
        pollSeconds: 300,
      },
      credentials: connectors.seal(
        { id: CONNECTOR_ID, kind: 'm365' },
        { clientSecret: CLIENT_SECRET },
      ),
      at: NOW,
    });
  }

  /** How many times each record id was stored. */
  async function storedCounts(): Promise<Map<string, number>> {
    const { rows } = await db.pool.query<{ id: string; count: string }>(
      `SELECT fields->>'Id' AS id, count(*) AS count FROM events
        WHERE source = 'm365_audit' GROUP BY 1`,
    );
    return new Map(rows.map((row) => [row.id, Number(row.count)]));
  }

  async function expectEachOnce(expected = TOTAL) {
    const counts = await storedCounts();
    expect(counts.size).toBe(expected);
    expect([...counts.values()].every((n) => n === 1)).toBe(true);
  }

  async function state() {
    const connector = await getConnector(db.pool, CONNECTOR_ID);
    if (!connector) throw new Error('connector missing');
    return connector;
  }

  it('replays the recorded pages: every record stored once, and the alerts they raise', async () => {
    const { connectors, pipeline } = process({
      detector: createDetector({ rulesDir: join(repoRoot, 'rules') }),
    });
    await addConnector(connectors);
    await connectors.runDue();
    await pipeline.drain();
    await expectEachOnce();

    const connector = await state();
    expect(connector).toMatchObject({ failures: 0, lastError: null });
    expect(connector.lastSuccessAt).toEqual(NOW);
    expect(connector.nextRunAt).toEqual(new Date(NOW.getTime() + 300_000));
    const position = readPosition(connector.position);
    expect(position.types['Audit.AzureActiveDirectory']).toMatchObject({
      listedTo: NOW.toISOString(),
      current: null,
    });
    expect(position.types['Audit.AzureActiveDirectory']?.done.map((d) => d.id)).toEqual([
      blobId(1),
      blobId(2),
      blobId(3),
      blobId(4),
    ]);

    // Both subscriptions were started, the listing followed its pages, and the token went
    // only to Microsoft's two hosts.
    expect([...fake.enabled].sort()).toEqual(['Audit.AzureActiveDirectory', 'Audit.Exchange']);
    expect(fake.seen('subscriptions/content').length).toBeGreaterThanOrEqual(3);
    for (const request of fake.requests) {
      expect(['login.microsoftonline.com', 'manage.office.com']).toContain(request.url.hostname);
      if (request.url.hostname === 'manage.office.com') {
        expect(request.url.searchParams.get('PublisherIdentifier')).toBe(TENANT_ID);
      }
    }

    const { rows: streams } = await db.pool.query<{ kind: string; host: string; accepted: string }>(
      `SELECT kind, host, accepted FROM ingest_streams`,
    );
    expect(streams).toEqual([{ kind: 'connector', host: 'm365-andes', accepted: String(TOTAL) }]);

    const { rows: alerts } = await db.pool.query<{ rule_title: string; host: string }>(
      'SELECT rule_title, host FROM alerts ORDER BY rule_title',
    );
    expect(alerts.map((a) => a.rule_title)).toEqual([
      'Many failed Microsoft 365 sign-ins for one account',
      'Microsoft 365 administrator role granted',
      'Microsoft 365 mail forwarded outside the organization',
      'Microsoft 365 second factor turned off or removed',
      'Microsoft 365 sign-in after many failures for the account',
    ]);
    expect(new Set(alerts.map((a) => a.host))).toEqual(new Set(['m365-andes']));
  });

  it('stores nothing twice when the next run lists the last hour again', async () => {
    const { connectors } = process();
    await addConnector(connectors);
    await connectors.runDue();
    clock = new Date(NOW.getTime() + 300_000);
    // A blob made available since: the overlap lists the old ones again with it.
    fake.blobs.push({
      contentType: 'Audit.AzureActiveDirectory',
      id: blobId(6),
      created: new Date(NOW.getTime() + 60_000),
      records: [
        signin({ at: at('12:00:30'), user: 'ana@example.org', ip: '198.51.100.9', failed: false }),
      ],
    });
    const listings = fake.seen('subscriptions/content').length;
    await connectors.runDue();
    await expectEachOnce(TOTAL + 1);
    const relisted = fake.seen('subscriptions/content').slice(listings);
    expect(relisted[0]?.url.searchParams.get('startTime')).toBe('2026-12-07T11:00:00');
    expect(
      fake.seen('audit/').filter((r) => r.url.pathname.endsWith(encodeURI(blobId(1)))),
    ).toHaveLength(1);
  });

  it('a restart after any chunk stores every record once', async () => {
    for (const crashAfter of [1, 2, 3, 4, 5]) {
      await db.pool.query('DELETE FROM events');
      await db.pool.query('DELETE FROM connectors');
      clock = NOW;
      let calls = 0;
      const first = process({
        wrap: (pipeline) => ({
          ...pipeline,
          // The process dies right after this chunk and its position were committed.
          ingest: async (lines, ctx) => {
            const summary = await pipeline.ingest(lines, ctx);
            calls += 1;
            if (calls === crashAfter) throw new Error('the process died here');
            return summary;
          },
        }),
      });
      await addConnector(first.connectors);
      await first.connectors.runDue();
      expect((await storedCounts()).size, `crash after ${crashAfter}`).toBeLessThan(TOTAL);
      await first.connectors.stop();

      // A new process on the same database goes on from the stored position.
      const second = process();
      clock = new Date(NOW.getTime() + 60 * 60_000);
      await second.connectors.runNow(CONNECTOR_ID);
      await expectEachOnce();
    }
  });

  it('stores neither the chunk nor its position when their transaction fails', async () => {
    await db.pool.query(`
      CREATE OR REPLACE FUNCTION fail_chunk() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF NEW.position::text LIKE '%"stored": 2000%' THEN
          RAISE EXCEPTION 'could not extend file' USING ERRCODE = '53100';
        END IF;
        RETURN NEW;
      END $$`);
    await db.pool.query(
      'CREATE TRIGGER fail_chunk BEFORE UPDATE OF position ON connectors FOR EACH ROW EXECUTE FUNCTION fail_chunk()',
    );
    const { connectors } = process();
    await addConnector(connectors);
    await connectors.runDue();
    // Blobs 1 and 2 and the first 1,000 records of blob 3: the second chunk rolled back.
    expect((await storedCounts()).size).toBe(14 + 2 + 1000);
    const failed = await state();
    expect(failed.lastError).toMatchObject({
      code: 'storage',
      message: 'storing the records failed (SQLSTATE 53100)',
    });
    expect(
      readPosition(failed.position).types['Audit.AzureActiveDirectory']?.current,
    ).toMatchObject({
      id: blobId(3),
      stored: 1000,
    });

    await db.pool.query('DROP TRIGGER fail_chunk ON connectors');
    clock = new Date(NOW.getTime() + 60_000);
    await connectors.runDue();
    await expectEachOnce();
  });

  it('loses its connection between the insert and the commit: nothing of the chunk stays, and the process goes on', async () => {
    // The backend that writes the second chunk of the 2,500-record blob is ended inside
    // the transaction, after the events were inserted and before the commit.
    await db.pool.query(`
      CREATE OR REPLACE FUNCTION end_backend() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF NEW.position::text LIKE '%"stored": 2000%'
           AND NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = 'backend_was_ended') THEN
          PERFORM pg_terminate_backend(pg_backend_pid());
        END IF;
        RETURN NEW;
      END $$`);
    await db.pool.query(
      'CREATE TRIGGER end_backend BEFORE UPDATE OF position ON connectors FOR EACH ROW EXECUTE FUNCTION end_backend()',
    );
    const uncaught: unknown[] = [];
    const listener = (err: unknown) => uncaught.push(err);
    globalThis.process.on('uncaughtException', listener);
    try {
      const { connectors } = process();
      await addConnector(connectors, ['Audit.AzureActiveDirectory']);
      await connectors.runDue();
      const failed = await state();
      expect(failed.lastError).toMatchObject({
        code: 'storage',
        message: 'storing the records failed (SQLSTATE 57P01)',
      });
      expect((await storedCounts()).size).toBe(14 + 2 + 1000);
      expect(
        readPosition(failed.position).types['Audit.AzureActiveDirectory']?.current,
      ).toMatchObject({ id: blobId(3), stored: 1000 });

      await db.pool.query('CREATE TABLE backend_was_ended ()');
      clock = failed.nextRunAt ?? clock;
      await connectors.runDue();
      expect(await state()).toMatchObject({ failures: 0, lastError: null });
      await expectEachOnce(14 + 2 + 2500);
      expect(uncaught).toEqual([]);
    } finally {
      globalThis.process.off('uncaughtException', listener);
      await db.pool.query('DROP TRIGGER IF EXISTS end_backend ON connectors');
      await db.pool.query('DROP TABLE IF EXISTS backend_was_ended');
    }
  });

  it('retries a page that failed: the run fails, waits, and the next one stores the rest once', async () => {
    const { connectors } = process();
    await addConnector(connectors);
    // The second listing page and one blob fail once each.
    fake.fail((r) => r.url.searchParams.get('nextPage') === '1', {
      status: 500,
      body: { error: { code: 'AF50000' } },
    });
    fake.fail((r) => r.url.pathname.endsWith(encodeURI(blobId(5))), { network: true });

    await connectors.runDue();
    let connector = await state();
    expect(connector.failures).toBe(1);
    expect(connector.lastError).toMatchObject({
      code: 'unavailable',
      message: 'content listing failed (HTTP 500 AF50000)',
    });
    expect(connector.nextRunAt).toEqual(new Date(NOW.getTime() + 60_000));
    const partial = (await storedCounts()).size;

    // Not due yet: nothing is asked.
    clock = new Date(NOW.getTime() + 30_000);
    const asked = fake.requests.length;
    await connectors.runDue();
    expect(fake.requests.length).toBe(asked);

    clock = new Date(NOW.getTime() + 60_000);
    await connectors.runDue();
    connector = await state();
    expect(connector.lastError).toMatchObject({
      code: 'unavailable',
      message: 'content failed: ECONNRESET',
    });
    expect(connector.failures).toBe(2);
    expect(connector.nextRunAt).toEqual(new Date(clock.getTime() + 120_000));
    expect((await storedCounts()).size).toBeGreaterThanOrEqual(partial);

    clock = new Date(clock.getTime() + 120_000);
    await connectors.runDue();
    connector = await state();
    expect(connector).toMatchObject({ failures: 0, lastError: null });
    await expectEachOnce();
  });

  it('waits as long as a throttled API asks, then reads', async () => {
    const { connectors } = process();
    await addConnector(connectors);
    fake.fail((r) => r.url.pathname.endsWith('subscriptions/content'), {
      status: 429,
      body: { error: { code: 'AF429', message: 'Too many requests' } },
      headers: { 'Retry-After': '120' },
    });
    await connectors.runDue();
    const connector = await state();
    expect(connector.lastError).toMatchObject({
      code: 'throttled',
      message: 'content listing throttled (HTTP 429 AF429)',
    });
    expect(connector.nextRunAt).toEqual(new Date(NOW.getTime() + 120_000));

    clock = new Date(NOW.getTime() + 119_000);
    const asked = fake.requests.length;
    await connectors.runDue();
    expect(fake.requests.length).toBe(asked);
    clock = new Date(NOW.getTime() + 120_000);
    await connectors.runDue();
    await expectEachOnce();
  });

  it('backs off one, two, four ... up to sixty minutes while the API keeps failing', async () => {
    const { connectors } = process();
    await addConnector(connectors);
    const waits: number[] = [];
    for (let i = 0; i < 9; i += 1) {
      fake.fail((r) => r.url.hostname === 'login.microsoftonline.com', { status: 503 });
      await connectors.runDue();
      const connector = await state();
      const next = connector.nextRunAt?.getTime() ?? 0;
      waits.push((next - clock.getTime()) / 60_000);
      expect(connector.lastError).toMatchObject({
        code: 'unavailable',
        message: 'token request failed (HTTP 503)',
      });
      clock = new Date(next);
    }
    expect(waits).toEqual([1, 2, 4, 8, 16, 32, 60, 60, 60]);
    // Fixed: the next run reads everything and forgets the failures.
    await connectors.runDue();
    expect(await state()).toMatchObject({ failures: 0, lastError: null });
    await expectEachOnce();
  });

  it('never holds back the rest of the pipeline while the API is slow', async () => {
    const { connectors, pipeline } = process();
    await addConnector(connectors);
    let release = () => undefined as void;
    const hold = new Promise<void>((resolve) => {
      release = resolve;
    });
    fake.fail((r) => r.url.pathname.endsWith(encodeURI(blobId(3))), { hold });
    const run = connectors.runDue();
    // While the connector waits for Microsoft, a shipper's lines go through.
    const summary = await pipeline.ingest(
      [
        '2026-12-07T11:59:00.000000-05:00 bastion-01 sshd[811]: Failed password for root from 203.0.113.45 port 40001 ssh2',
      ],
      { source: 'linux_auth', host: 'bastion-01', receivedAt: NOW, timezone: 'UTC' },
    );
    expect(summary.accepted).toBe(1);
    release();
    await run;
    await expectEachOnce();
  });

  it('passes content that is gone at once, and content it cannot read after an hour of asking', async () => {
    const { connectors } = process();
    await addConnector(connectors);
    fake.fail((r) => r.url.pathname.endsWith(encodeURI(blobId(2))), {
      status: 400,
      body: { error: { code: 'AF20051', message: 'expired' } },
    });
    const broken = fake.blobs.find((b) => b.id === blobId(5));
    if (broken) broken.body = '{"not":"a list"}';
    await connectors.runDue();
    // Microsoft said the first is gone: passed and counted. The second answered 200 with
    // something that is not records: asked for again, the run fails and says why.
    let connector = await state();
    expect(connector).toMatchObject({
      failures: 1,
      lastError: { code: 'invalid_response', message: 'content: the answer is not a list' },
    });
    expect(readPosition(connector.position)).toMatchObject({
      lost: 1,
      types: {
        'Audit.Exchange': {
          current: { id: blobId(5), stored: 0, unreadableSince: NOW.toISOString() },
        },
      },
    });
    await expectEachOnce(14 + 2500);

    // It stays unreadable: asked for after 1, 2, 4, 8, 16 and 32 minutes, and passed by
    // the first run that finds it so an hour after the first.
    const asked: number[] = [];
    while (connector.lastError !== null) {
      clock = connector.nextRunAt ?? clock;
      await connectors.runDue();
      asked.push((clock.getTime() - NOW.getTime()) / 60_000);
      connector = await state();
      expect(asked.length).toBeLessThan(10);
    }
    expect(asked).toEqual([1, 3, 7, 15, 31, 63]);
    expect(connector.failures).toBe(0);
    expect(readPosition(connector.position)).toMatchObject({
      lost: 2,
      types: { 'Audit.Exchange': { current: null, listedTo: clock.toISOString() } },
    });
    await expectEachOnce(14 + 2500);
  });

  it('loses nothing to a page that answers in place of the content for a moment (S17-R07)', async () => {
    const { connectors } = process();
    await addConnector(connectors);
    // A proxy's sign-in page, with 200, for the blobs asked for during one bad moment:
    // each of the five once.
    for (const n of [1, 2, 3, 4, 5]) {
      fake.fail((r) => r.url.pathname.endsWith(encodeURI(blobId(n))), {
        status: 200,
        body: '<html><body>Sign in to continue</body></html>',
      });
    }
    await connectors.runDue();
    let connector = await state();
    expect(connector.lastError).toMatchObject({
      code: 'invalid_response',
      message: 'content: the answer is not a list',
    });
    expect(readPosition(connector.position).lost).toBe(0);
    expect((await storedCounts()).size).toBe(0);

    // The page is gone a minute later. Each run reads on until the next blob it answered
    // for; none of them is passed over.
    for (let run = 0; run < 6 && connector.lastError !== null; run += 1) {
      clock = connector.nextRunAt ?? clock;
      await connectors.runDue();
      connector = await state();
    }
    expect(connector).toMatchObject({ failures: 0, lastError: null });
    expect(readPosition(connector.position).lost).toBe(0);
    await expectEachOnce();
  });

  it('reads on in a blob that was unreadable for a while in the middle of it', async () => {
    let calls = 0;
    const first = process({
      wrap: (pipeline) => ({
        ...pipeline,
        ingest: async (lines, ctx) => {
          const summary = await pipeline.ingest(lines, ctx);
          calls += 1;
          // The process dies after the first chunk of the 2,500-record blob.
          if (calls === 3) throw new Error('the process died here');
          return summary;
        },
      }),
    });
    await addConnector(first.connectors, ['Audit.AzureActiveDirectory']);
    await first.connectors.runDue();
    await first.connectors.stop();
    expect(
      readPosition((await state()).position).types['Audit.AzureActiveDirectory']?.current,
    ).toMatchObject({ id: blobId(3), stored: 1000 });

    const second = process();
    fake.fail((r) => r.url.pathname.endsWith(encodeURI(blobId(3))), {
      status: 200,
      body: 'Service unavailable',
    });
    clock = new Date(NOW.getTime() + 60_000);
    await second.connectors.runNow(CONNECTOR_ID);
    expect(
      readPosition((await state()).position).types['Audit.AzureActiveDirectory']?.current,
    ).toMatchObject({ id: blobId(3), stored: 1000, unreadableSince: clock.toISOString() });
    clock = new Date(NOW.getTime() + 120_000);
    await second.connectors.runNow(CONNECTOR_ID);
    expect(await state()).toMatchObject({ failures: 0, lastError: null });
    expect(
      readPosition((await state()).position).types['Audit.AzureActiveDirectory']?.current,
    ).toBeNull();
    await expectEachOnce(14 + 2 + 2500);
  });

  it('stores a record nested too deep to write whole, and the records around it (S17-R04)', async () => {
    const { connectors } = process();
    await addConnector(connectors, ['Audit.AzureActiveDirectory']);
    const good = Array.from({ length: 4 }, (_, i) =>
      signin({
        at: new Date(at('10:00:00').getTime() + i * 1000),
        user: 'ana@example.org',
        ip: '203.0.113.9',
        failed: false,
      }),
    );
    // Parsing takes any depth; writing a value 20,000 levels deep uses up the stack.
    const deep = `{"CreationTime":"2026-12-07T10:10:00","Id":"deep-1","Operation":"UserLoggedIn","RecordType":15,"UserId":"ana@example.org","Deep":${'['.repeat(20_000)}${']'.repeat(20_000)}}`;
    // The same record twice in one blob, as Microsoft's feed can hold it, and as deep.
    const body = `[${good.map((record) => JSON.stringify(record)).join(',')},${deep},${deep}]`;
    fake.blobs = [
      {
        contentType: 'Audit.AzureActiveDirectory',
        id: blobId(1),
        created: at('11:10:00'),
        records: [],
        body,
      },
      {
        contentType: 'Audit.AzureActiveDirectory',
        id: blobId(2),
        created: at('11:20:00'),
        records: [
          signin({
            at: at('11:00:00'),
            user: 'luis@example.org',
            ip: '203.0.113.9',
            failed: false,
          }),
        ],
      },
    ];
    await connectors.runDue();
    expect(await state()).toMatchObject({ failures: 0, lastError: null });
    const counts = await storedCounts();
    expect(counts.get('deep-1')).toBe(2);
    expect(counts.size).toBe(4 + 1 + 1);
    const { rows } = await db.pool.query<{ deep: string | null; action: string }>(
      `SELECT fields->>'Deep' AS deep, action FROM events WHERE fields->>'Id' = 'deep-1'`,
    );
    // The part no parser reads is gone; the record is the sign-in it says it is.
    expect(rows).toEqual([
      { deep: null, action: 'm365_signin' },
      { deep: null, action: 'm365_signin' },
    ]);
  });

  it('leaves out entries of a blob that cannot be records, and counts them', async () => {
    const seen: Array<Record<string, unknown>> = [];
    const pipeline = createPipeline({ pool: db.pool, detector: noDetection });
    pipelines.push(pipeline);
    const connectors = createConnectors({
      pool: db.pool,
      pipeline,
      secretKey: KEY,
      fetch: fake.fetch,
      now: () => clock,
      log: {
        info: (details) => seen.push(details),
        warn: () => undefined,
        error: () => undefined,
      },
    });
    services.push(connectors);
    await addConnector(connectors, ['Audit.AzureActiveDirectory']);
    const record = signin({
      at: at('11:00:00'),
      user: 'ana@example.org',
      ip: '203.0.113.9',
      failed: false,
    });
    fake.blobs = [
      {
        contentType: 'Audit.AzureActiveDirectory',
        id: blobId(1),
        created: at('11:10:00'),
        records: [],
        body: `[{}, {"Id":"no-time"}, {"CreationTime":"2026-12-07T10:00:00"}, {"Id":7,"CreationTime":8}, 5, null, ${JSON.stringify(record)}]`,
      },
    ];
    await connectors.runDue();
    await expectEachOnce(1);
    expect(seen).toEqual([
      expect.objectContaining({ connector: 'm365-andes', records: 1, skippedEntries: 6 }),
    ]);
    // None of them reached the pipeline: the stream counts one line, accepted.
    const { rows } = await db.pool.query<{ accepted: string; rejected: string }>(
      'SELECT accepted, rejected FROM ingest_streams',
    );
    expect(rows).toEqual([{ accepted: '1', rejected: '0' }]);
  });

  it('starts no run from a row read before the last run ended (S17-R05)', async () => {
    // The scheduler's next tick asks which connectors are due while a run is going. Here
    // PostgreSQL answers at once and the answer reaches the scheduler late, after that run
    // has ended: the row it carries has the position from the middle of the run.
    let dueQueries = 0;
    let deliver = () => undefined as void;
    const late = new Promise<void>((resolve) => {
      deliver = resolve;
    });
    const pool = new Proxy(db.pool, {
      get(target, property, receiver) {
        if (property !== 'query') return Reflect.get(target, property, receiver) as unknown;
        return async (...args: unknown[]) => {
          const query = target.query.bind(target) as (...a: unknown[]) => Promise<unknown>;
          const result = await query(...args);
          if (typeof args[0] === 'string' && args[0].includes('next_run_at IS NULL OR')) {
            dueQueries += 1;
            if (dueQueries === 2) await late;
          }
          return result;
        };
      },
    });
    const pipeline = createPipeline({ pool: db.pool, detector: noDetection });
    pipelines.push(pipeline);
    const connectors = createConnectors({
      pool,
      pipeline,
      secretKey: KEY,
      fetch: fake.fetch,
      now: () => clock,
    });
    services.push(connectors);
    await addConnector(connectors, ['Audit.AzureActiveDirectory']);

    let release = () => undefined as void;
    const hold = new Promise<void>((resolve) => {
      release = resolve;
    });
    // The first run waits for the blob of 2,500 records, after it stored two blobs.
    fake.fail((r) => r.url.pathname.endsWith(encodeURI(blobId(3))), { hold });
    const first = connectors.runDue();
    while (!fake.seen('audit/').some((r) => r.url.pathname.endsWith(encodeURI(blobId(3))))) {
      await new Promise((resolve) => setImmediate(resolve));
    }
    const second = connectors.runDue();
    while (dueQueries < 2) await new Promise((resolve) => setImmediate(resolve));
    release();
    await first;
    deliver();
    await second;

    await expectEachOnce(14 + 2 + 2500);
    expect(
      fake.seen('audit/').filter((r) => r.url.pathname.endsWith(encodeURI(blobId(3)))),
    ).toHaveLength(1);
    // The run that ended decided when the next one is due; the late answer changed nothing.
    expect(await state()).toMatchObject({
      failures: 0,
      lastError: null,
      nextRunAt: new Date(NOW.getTime() + 300_000),
    });
  });

  it('stores content once that a listing names twice (S17-R06)', async () => {
    const { connectors } = process();
    await addConnector(connectors, ['Audit.AzureActiveDirectory']);
    fake.enabled.add('Audit.AzureActiveDirectory');
    const feed = `https://manage.office.com/api/v1.0/${TENANT_ID}/activity/feed`;
    const entry = (contentId: string, blob: number, contentCreated: string) => ({
      contentType: 'Audit.AzureActiveDirectory',
      contentId,
      contentUri: `${feed}/audit/${blobId(blob)}`,
      contentCreated,
    });
    // Blob 1 twice with two times, with blob 2 between them, and once more under another id.
    fake.fail((r) => r.url.pathname.endsWith('subscriptions/content'), {
      status: 200,
      body: [
        entry(blobId(1), 1, '2026-12-07T11:10:00.000Z'),
        entry(blobId(2), 2, '2026-12-07T11:20:00.000Z'),
        entry(blobId(1), 1, '2026-12-07T11:30:00.000Z'),
        entry('another-id-for-the-same-address', 1, '2026-12-07T11:40:00.000Z'),
      ],
    });
    await connectors.runDue();
    expect(await state()).toMatchObject({ failures: 0, lastError: null });
    await expectEachOnce(14 + 2);
    expect(fake.seen('audit/')).toHaveLength(2);
  });

  it('never sends the token to a URL outside the tenant feed', async () => {
    const { connectors } = process();
    await addConnector(connectors);
    for (const uri of [
      'https://attacker.example/api/v1.0/x/activity/feed/audit/1',
      `https://manage.office.com.attacker.example/api/v1.0/${TENANT_ID}/activity/feed/audit/1`,
      `http://manage.office.com/api/v1.0/${TENANT_ID}/activity/feed/audit/1`,
      `https://manage.office.com/api/v1.0/00000000-0000-4000-8000-00000000ffff/activity/feed/audit/1`,
      `https://user:pw@manage.office.com/api/v1.0/${TENANT_ID}/activity/feed/audit/1`,
      `https://manage.office.com:8443/api/v1.0/${TENANT_ID}/activity/feed/audit/1`,
    ]) {
      fake.fail((r) => r.url.pathname.endsWith('subscriptions/content'), {
        status: 200,
        body: [
          {
            contentType: 'Audit.AzureActiveDirectory',
            contentId: 'x',
            contentUri: uri,
            contentCreated: '2026-12-07T11:00:00.000Z',
            contentExpiration: '2026-12-14T11:00:00.000Z',
          },
        ],
      });
      await connectors.runNow(CONNECTOR_ID);
      expect((await state()).lastError?.code, uri).toBe('invalid_response');
    }
    for (const request of fake.requests) {
      expect(['login.microsoftonline.com', 'manage.office.com']).toContain(request.url.hostname);
      expect(request.url.protocol).toBe('https:');
      expect(request.url.port).toBe('');
    }
  });

  it('reads the gap of a long outage as lost, and starts within the seven days Microsoft keeps', async () => {
    const { connectors } = process();
    await addConnector(connectors, ['Audit.Exchange']);
    await connectors.runDue();
    clock = new Date(NOW.getTime() + 9 * 86_400_000);
    await connectors.runDue();
    const connector = await state();
    expect(connector.lastError).toBeNull();
    expect(readPosition(connector.position).lost).toBe(1);
    const first = fake.seen('subscriptions/content').at(-7)?.url.searchParams.get('startTime');
    expect(Date.parse(`${first ?? ''}Z`)).toBeGreaterThan(clock.getTime() - 7 * 86_400_000);
  });

  describe('clocks (S17-R02)', () => {
    const MINUTE = 60_000;
    const AAD = 'Audit.AzureActiveDirectory';
    let made: string[];

    /** One blob of one record, made available at Microsoft's time `real`. */
    function makeBlob(real: number) {
      const record = signin({
        at: new Date(real - 90 * MINUTE),
        user: 'ana@example.org',
        ip: '203.0.113.9',
        failed: false,
      });
      made.push(record['Id'] as string);
      fake.blobs.push({
        contentType: AAD,
        id: blobId(1000 + made.length),
        created: new Date(real - 30_000),
        records: [record],
      });
    }

    beforeEach(() => {
      fake.blobs = [];
      made = [];
    });

    it("reads everything while this machine's clock runs two hours ahead of Microsoft's", async () => {
      const { connectors } = process();
      await addConnector(connectors, [AAD]);
      let real = NOW.getTime();
      fake.clock = () => new Date(real);
      // Six hours, a blob every ten minutes of Microsoft's time, a run every five.
      for (; real <= NOW.getTime() + 360 * MINUTE; real += 5 * MINUTE) {
        if ((real - NOW.getTime()) % (10 * MINUTE) === 0) makeBlob(real);
        clock = new Date(real + 120 * MINUTE);
        await connectors.runDue();
      }
      expect(await state()).toMatchObject({ failures: 0, lastError: null });
      const counts = await storedCounts();
      expect(made.filter((id) => counts.get(id) !== 1)).toEqual([]);
      expect(counts.size).toBe(37);
      // The position is a time on Microsoft's clock, not on this machine's.
      expect(readPosition((await state()).position).types[AAD]?.listedTo).toBe(
        new Date(real - 5 * MINUTE).toISOString(),
      );
    });

    it('leaves no gap when the clock jumps two days ahead for one run and is set right', async () => {
      const { connectors } = process();
      await addConnector(connectors, [AAD]);
      let real = NOW.getTime();
      fake.clock = () => new Date(real);
      const tick = async (ahead: number) => {
        makeBlob(real);
        clock = new Date(real + ahead);
        await connectors.runDue();
      };
      await tick(0);
      real += 5 * MINUTE;
      await tick(2 * 86_400_000);
      // Set right: the next run was written two days ahead, and is due now all the same.
      for (real += 5 * MINUTE; real <= NOW.getTime() + 180 * MINUTE; real += 5 * MINUTE) {
        await tick(0);
      }
      expect(await state()).toMatchObject({ failures: 0, lastError: null });
      const counts = await storedCounts();
      expect(made.filter((id) => counts.get(id) !== 1)).toEqual([]);
      expect(counts.size).toBe(made.length);
    });

    it('runs at once after the clock is set back, instead of waiting for a next run it wrote ahead', async () => {
      const { connectors } = process();
      await addConnector(connectors, [AAD]);
      await connectors.runDue();
      expect((await state()).nextRunAt).toEqual(new Date(NOW.getTime() + 5 * MINUTE));
      // An hour back is within what a wait can be: the connector waits.
      clock = new Date(NOW.getTime() - 60 * MINUTE);
      const asked = fake.requests.length;
      await connectors.runDue();
      expect(fake.requests.length).toBe(asked);
      // A day back is not: no wait is that long.
      clock = new Date(NOW.getTime() - 86_400_000);
      await connectors.runDue();
      expect(fake.requests.length).toBeGreaterThan(asked);
      expect(await state()).toMatchObject({
        failures: 0,
        lastError: null,
        nextRunAt: new Date(clock.getTime() + 5 * MINUTE),
      });
    });

    it('lets a wrong Date hold reading back, never move the position ahead', async () => {
      const { connectors } = process();
      await addConnector(connectors, [AAD]);
      let real = NOW.getTime();
      // Answers dated a year ahead: listings still end at this machine's time.
      fake.clock = () => new Date(real + 365 * 86_400_000);
      makeBlob(real);
      await connectors.runDue();
      expect(readPosition((await state()).position).types[AAD]?.listedTo).toBe(NOW.toISOString());
      // Answers dated a year back: nothing is listed, and the position stays.
      real += 5 * MINUTE;
      clock = new Date(real);
      fake.clock = () => new Date(real - 365 * 86_400_000);
      makeBlob(real);
      const listings = fake.seen('subscriptions/content').length;
      await connectors.runDue();
      expect(fake.seen('subscriptions/content').length).toBe(listings);
      expect(readPosition((await state()).position)).toMatchObject({
        lost: 0,
        types: { [AAD]: { listedTo: NOW.toISOString() } },
      });
      // Dated right again: everything is read, once.
      real += 5 * MINUTE;
      clock = new Date(real);
      fake.clock = () => new Date(real);
      await connectors.runDue();
      const counts = await storedCounts();
      expect(made.map((id) => counts.get(id))).toEqual([1, 1]);
    });
  });

  it('runs the other connectors when the row of one cannot be read (S17-R13)', async () => {
    const seen: Array<{ level: string; details: Record<string, unknown>; message: string }> = [];
    const pipeline = createPipeline({ pool: db.pool, detector: noDetection });
    pipelines.push(pipeline);
    const connectors = createConnectors({
      pool: db.pool,
      pipeline,
      secretKey: KEY,
      fetch: fake.fetch,
      now: () => clock,
      log: {
        info: () => undefined,
        warn: () => undefined,
        error: (details, message) => seen.push({ level: 'error', details, message }),
      },
    });
    services.push(connectors);
    await addConnector(connectors);
    // A second connector whose settings this version does not read: written by another
    // version, or by hand.
    const other = '01930f6e-8a4b-7c2d-9e1f-00000000c002';
    await db.pool.query(
      `INSERT INTO connectors (id, kind, name, settings, credentials)
       SELECT $1, kind, 'm365-otro', settings || '{"pollSeconds": 5}', credentials
         FROM connectors WHERE id = $2`,
      [other, CONNECTOR_ID],
    );
    await connectors.runDue();
    await expectEachOnce();
    expect(await state()).toMatchObject({ failures: 0, lastError: null });
    // Said once, however many times the scheduler comes by.
    clock = new Date(NOW.getTime() + 15_000);
    await connectors.runDue();
    expect(seen).toEqual([
      {
        level: 'error',
        details: { connector: 'm365-otro', id: other },
        message: 'connector skipped: this version cannot read its stored settings',
      },
    ]);

    // Read on its own, such a row says what it is (S17-R16), and a run that finds its row
    // turned into one says what to do about it.
    const unreadable = await getConnector(db.pool, other).catch((err: unknown) => err);
    expect(unreadable).toBeInstanceOf(ConnectorUnreadableError);
    expect((unreadable as ConnectorUnreadableError).connector).toEqual({
      id: other,
      name: 'm365-otro',
    });
    expect(describeFailure(unreadable)).toEqual({
      code: 'internal',
      message: 'this version cannot read the connector as stored; remove it and add it again',
    });
  });

  it('keeps the token for the next run, and asks again for new credentials', async () => {
    const { connectors } = process();
    await addConnector(connectors);
    await connectors.runDue();
    expect(fake.tokenRequests).toBe(1);
    clock = new Date(NOW.getTime() + 600_000);
    await connectors.runDue();
    expect(fake.tokenRequests).toBe(1);
    // An hour later the token has expired.
    clock = new Date(NOW.getTime() + 3600_000);
    await connectors.runDue();
    expect(fake.tokenRequests).toBe(2);
    expect(fake.requests.some((r) => r.authorization === `Bearer ${ACCESS_TOKEN}`)).toBe(true);
  });

  describe("records Microsoft's feed holds more than once (S17-R15)", () => {
    const failures = (ids: string[]) =>
      ids.map((id, i) =>
        signin({
          at: new Date(at('10:55:00').getTime() + i * 15_000),
          user: 'ana@example.org',
          ip: `203.0.113.${20 + i}`,
          failed: true,
          id,
        }),
      );
    const guid = (n: number) => `0f1e2d3c-4b5a-4687-9a0b-${n.toString(16).padStart(12, '0')}`;

    async function remembered(): Promise<string[]> {
      const { rows } = await db.pool.query<{ record_id: string }>(
        'SELECT record_id FROM connector_records WHERE connector_id = $1 ORDER BY record_id',
        [CONNECTOR_ID],
      );
      return rows.map((row) => row.record_id);
    }

    it('raises no brute-force alert for five failed sign-ins the feed repeats in a second blob', async () => {
      const { connectors, pipeline } = process({
        detector: createDetector({ rulesDir: join(repoRoot, 'rules') }),
      });
      await addConnector(connectors, ['Audit.AzureActiveDirectory']);
      const five = failures([1, 2, 3, 4, 5].map(guid));
      fake.blobs = [
        {
          contentType: 'Audit.AzureActiveDirectory',
          id: blobId(1),
          created: at('11:10:00'),
          records: five,
        },
        // The same five records, as the feed repeats them: other content, another address.
        {
          contentType: 'Audit.AzureActiveDirectory',
          id: blobId(2),
          created: at('11:20:00'),
          records: five.map((record) => ({ ...record })),
        },
      ];
      await connectors.runDue();
      await pipeline.drain();
      expect(await state()).toMatchObject({ failures: 0, lastError: null });
      await expectEachOnce(5);
      // Ten events would reach the rule's threshold; the organization saw five failures.
      const { rows: alerts } = await db.pool.query<{ rule_title: string }>(
        'SELECT rule_title FROM alerts',
      );
      expect(alerts).toEqual([]);
      // Both blobs are read through: the repeats count as read.
      expect(
        readPosition((await state()).position).types['Audit.AzureActiveDirectory']?.done.map(
          (d) => d.id,
        ),
      ).toEqual([blobId(1), blobId(2)]);
    });

    it('still raises it for ten different failures, five in each blob', async () => {
      const { connectors, pipeline } = process({
        detector: createDetector({ rulesDir: join(repoRoot, 'rules') }),
      });
      await addConnector(connectors, ['Audit.AzureActiveDirectory']);
      const ten = failures(Array.from({ length: 10 }, (_, i) => guid(i + 1)));
      fake.blobs = [
        {
          contentType: 'Audit.AzureActiveDirectory',
          id: blobId(1),
          created: at('11:10:00'),
          records: ten.slice(0, 5),
        },
        {
          contentType: 'Audit.AzureActiveDirectory',
          id: blobId(2),
          created: at('11:20:00'),
          records: ten.slice(5),
        },
      ];
      await connectors.runDue();
      await pipeline.drain();
      await expectEachOnce(10);
      const { rows: alerts } = await db.pool.query<{ rule_title: string }>(
        'SELECT rule_title FROM alerts',
      );
      expect(alerts).toEqual([
        { rule_title: 'Many failed Microsoft 365 sign-ins for one account' },
      ]);
    });

    it('stores once a record repeated in a blob, in a later run and with its id in upper case', async () => {
      const logged: Array<Record<string, unknown>> = [];
      const pipeline = createPipeline({ pool: db.pool, detector: noDetection });
      pipelines.push(pipeline);
      const connectors = createConnectors({
        pool: db.pool,
        pipeline,
        secretKey: KEY,
        fetch: fake.fetch,
        now: () => clock,
        log: {
          info: (details) => logged.push(details),
          warn: () => undefined,
          error: () => undefined,
        },
      });
      services.push(connectors);
      await addConnector(connectors, ['Audit.AzureActiveDirectory']);
      const [first, second, third] = failures([guid(1), guid(2), guid(3)]);
      if (!first || !second || !third) throw new Error('three records');
      fake.blobs = [
        {
          contentType: 'Audit.AzureActiveDirectory',
          id: blobId(1),
          created: at('11:10:00'),
          // Twice in one blob.
          records: [first, second, { ...first }],
        },
      ];
      await connectors.runDue();
      await expectEachOnce(2);
      expect(logged.at(-1)).toMatchObject({ records: 3, repeats: 1 });
      expect(await remembered()).toEqual([guid(1), guid(2)]);

      // Five minutes later the feed has a blob with one of them again, in upper case, and
      // a new one.
      clock = new Date(NOW.getTime() + 300_000);
      fake.blobs.push({
        contentType: 'Audit.AzureActiveDirectory',
        id: blobId(2),
        created: new Date(NOW.getTime() + 60_000),
        records: [{ ...second, Id: guid(2).toUpperCase() }, third],
      });
      await connectors.runDue();
      await expectEachOnce(3);
      expect(logged.at(-1)).toMatchObject({ records: 2, repeats: 1 });
      const { rows: streams } = await db.pool.query<{ accepted: string }>(
        'SELECT accepted FROM ingest_streams',
      );
      expect(streams).toEqual([{ accepted: '3' }]);
    });

    it('stores once a record repeated across the chunks of one blob, and across a restart between them', async () => {
      let calls = 0;
      const first = process({
        wrap: (pipeline) => ({
          ...pipeline,
          // The process dies right after the first chunk and its position were committed.
          ingest: async (lines, ctx) => {
            const summary = await pipeline.ingest(lines, ctx);
            calls += 1;
            if (calls === 1) throw new Error('the process died here');
            return summary;
          },
        }),
      });
      await addConnector(first.connectors, ['Audit.AzureActiveDirectory']);
      const records = Array.from({ length: 1500 }, (_, i) =>
        signin({
          at: new Date(at('11:00:00').getTime() + i * 1000),
          user: `user${i % 40}@example.org`,
          ip: '198.51.100.7',
          failed: false,
          id: guid(i + 1),
        }),
      );
      // The feed repeats the first 300 records with a later time: they sort into the
      // second chunk, after the 1,000 records the first one stores.
      const repeated = records
        .slice(0, 300)
        .map((record) => ({ ...record, CreationTime: '2026-12-07T11:59:00' }));
      fake.blobs = [
        {
          contentType: 'Audit.AzureActiveDirectory',
          id: blobId(1),
          created: at('11:40:00'),
          records: [...records, ...repeated],
        },
      ];
      await first.connectors.runDue();
      expect((await storedCounts()).size).toBe(1000);
      await first.connectors.stop();

      const second = process();
      clock = new Date(NOW.getTime() + 60 * 60_000);
      await second.connectors.runNow(CONNECTOR_ID);
      expect(await state()).toMatchObject({ failures: 0, lastError: null });
      await expectEachOnce(1500);
    });

    it('never takes a record for a repeat when its id is not a GUID', async () => {
      const { connectors } = process();
      await addConnector(connectors, ['Audit.AzureActiveDirectory']);
      const [first, second] = failures(['not-a-guid', 'not-a-guid']);
      if (!first || !second) throw new Error('two records');
      fake.blobs = [
        {
          contentType: 'Audit.AzureActiveDirectory',
          id: blobId(1),
          created: at('11:10:00'),
          records: [first, second],
        },
      ];
      await connectors.runDue();
      expect((await storedCounts()).get('not-a-guid')).toBe(2);
      expect(await remembered()).toEqual([]);
    });

    it('remembers nothing of a chunk whose transaction fails, and stores it on the next run', async () => {
      await db.pool.query(`
        CREATE OR REPLACE FUNCTION fail_chunk() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
          RAISE EXCEPTION 'could not extend file' USING ERRCODE = '53100';
        END $$`);
      await db.pool.query(
        'CREATE TRIGGER fail_chunk BEFORE UPDATE OF position ON connectors FOR EACH ROW EXECUTE FUNCTION fail_chunk()',
      );
      const { connectors } = process();
      await addConnector(connectors, ['Audit.AzureActiveDirectory']);
      fake.blobs = [
        {
          contentType: 'Audit.AzureActiveDirectory',
          id: blobId(1),
          created: at('11:10:00'),
          records: failures([guid(1), guid(2)]),
        },
      ];
      await connectors.runDue();
      expect((await state()).lastError).toMatchObject({ code: 'storage' });
      expect((await storedCounts()).size).toBe(0);
      expect(await remembered()).toEqual([]);

      await db.pool.query('DROP TRIGGER fail_chunk ON connectors');
      clock = new Date(NOW.getTime() + 60_000);
      await connectors.runDue();
      await expectEachOnce(2);
      expect(await remembered()).toEqual([guid(1), guid(2)]);
    });

    it('forgets an id after nine days, and with its connector', async () => {
      const { connectors } = process();
      await addConnector(connectors, ['Audit.AzureActiveDirectory']);
      fake.blobs = [
        {
          contentType: 'Audit.AzureActiveDirectory',
          id: blobId(1),
          created: at('11:10:00'),
          records: failures([guid(1)]),
        },
      ];
      await connectors.runDue();
      expect(await remembered()).toEqual([guid(1)]);

      // Eight days later it is still known: Microsoft keeps content for seven.
      const day = 24 * 60 * 60_000;
      fake.blobs = [];
      clock = new Date(NOW.getTime() + 8 * day);
      await connectors.runDue();
      expect(await state()).toMatchObject({ failures: 0 });
      expect(await remembered()).toEqual([guid(1)]);

      clock = new Date(NOW.getTime() + 9 * day + 60_000);
      await connectors.runDue();
      expect(await state()).toMatchObject({ failures: 0 });
      expect(await remembered()).toEqual([]);

      fake.blobs = [
        {
          contentType: 'Audit.AzureActiveDirectory',
          id: blobId(2),
          created: new Date(clock.getTime() - 60_000),
          records: failures([guid(2)]),
        },
      ];
      clock = new Date(clock.getTime() + 300_000);
      await connectors.runDue();
      expect(await remembered()).toEqual([guid(2)]);
      await db.pool.query('DELETE FROM connectors WHERE id = $1', [CONNECTOR_ID]);
      expect(await remembered()).toEqual([]);
    });
  });
});
