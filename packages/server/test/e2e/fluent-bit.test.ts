/**
 * Fluent Bit end to end (S14): loggen's Windows workstation `ws-0142`, rewritten in the
 * shape Fluent Bit's `winevtlog` input gives each event, is sent the way the host's
 * generated configuration says, and raises the same alerts as the same events sent in
 * their nested shape. Linux: loggen's `bastion-01` auth log, wrapped as Fluent Bit's tail
 * records, raises the same alerts as the plain lines.
 */
import { gzipSync } from 'node:zlib';
import { generate, type GeneratedFile } from '@centinela/loggen';
import { hostCreatedSchema, ingestSummarySchema } from '@centinela/shared';
import request from 'supertest';
import { beforeAll, describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const nestedSchema = z.object({
  Event: z.object({
    System: z.object({
      Provider: z.object({
        '#attributes': z.object({ Name: z.string(), Guid: z.string().optional() }),
      }),
      EventID: z.number(),
      Version: z.number().optional(),
      Level: z.number().optional(),
      Task: z.number().optional(),
      Opcode: z.number().optional(),
      Keywords: z.string().optional(),
      TimeCreated: z.object({ '#attributes': z.object({ SystemTime: z.string() }) }),
      EventRecordID: z.number().optional(),
      Execution: z
        .object({ '#attributes': z.object({ ProcessID: z.number(), ThreadID: z.number() }) })
        .optional(),
      Channel: z.string(),
      Computer: z.string(),
    }),
    EventData: z.record(z.string(), z.unknown()).nullish(),
    UserData: z.record(z.string(), z.unknown()).nullish(),
  }),
});

/** `2026-10-21T06:42:04.6395470Z` as Fluent Bit writes it on a machine in Lima. */
function limaTime(systemTime: string): string {
  const local = new Date(Date.parse(systemTime) - 5 * 3600 * 1000).toISOString();
  return `${local.slice(0, 10)} ${local.slice(11, 19)} -0500`;
}

/**
 * The record Fluent Bit writes for a nested event (`pack.c`). `UserData` (event 1102) is
 * put under `EventData` by its children's names, until a recorded capture shows how
 * Fluent Bit names them; rules match 1102 by its provider and ID.
 */
function toFluentBit(line: string): string {
  const { System, EventData, UserData } = nestedSchema.parse(JSON.parse(line)).Event;
  const userData = Object.values(UserData ?? {}).find(
    (value): value is Record<string, unknown> => typeof value === 'object' && value !== null,
  );
  return JSON.stringify({
    ProviderName: System.Provider['#attributes'].Name,
    ProviderGuid: System.Provider['#attributes'].Guid ?? '',
    Qualifiers: '',
    EventID: System.EventID,
    Version: System.Version ?? 0,
    Level: System.Level ?? 0,
    Task: System.Task ?? 0,
    Opcode: System.Opcode ?? 0,
    Keywords: System.Keywords ?? '0x8000000000000000',
    TimeCreated: limaTime(System.TimeCreated['#attributes'].SystemTime),
    EventRecordID: System.EventRecordID ?? 0,
    ActivityID: '',
    RelatedActivityID: '',
    ProcessID: System.Execution?.['#attributes'].ProcessID ?? 0,
    ThreadID: System.Execution?.['#attributes'].ThreadID ?? 0,
    Channel: System.Channel,
    Computer: System.Computer,
    UserID: 'NT AUTHORITY\\SYSTEM',
    Message: '',
    EventData: EventData ?? userData ?? {},
  });
}

const outputSchema = z.object({ match: z.string(), uri: z.string(), header: z.string() });
const configSchema = z.object({ pipeline: z.object({ outputs: z.array(outputSchema) }) });

describe('Fluent Bit end to end', () => {
  let files: GeneratedFile[];

  beforeAll(() => {
    files = generate({
      seed: 42,
      days: 3,
      startMs: Date.parse('2026-10-20T00:00:00Z'),
      small: true,
    }).files;
  });

  const file = (path: string) => {
    const found = files.find((f) => f.path === path);
    if (!found) throw new Error(`loggen wrote no ${path}`);
    return found;
  };
  const linesOf = (content: string) => content.split('\n').filter((line) => line !== '');

  /** Alert titles after sending `requests` to a fresh database. */
  async function alertsAfter(
    requests: (app: ReturnType<typeof createTestApp>['app']) => Promise<void>,
  ): Promise<string[]> {
    const db: TestDatabase = await createTestDatabase();
    try {
      const { app, deps } = createTestApp({ pool: db.pool });
      await requests(app);
      await deps.pipeline.drain();
      const { rows } = await db.pool.query<{ rule_title: string; count: string }>(
        `SELECT rule_title, count(*) AS count FROM alerts GROUP BY rule_title ORDER BY rule_title`,
      );
      return rows.map((row) => `${row.rule_title} ×${row.count}`);
    } finally {
      await db.cleanup();
    }
  }

  async function addHost(
    app: ReturnType<typeof createTestApp>['app'],
    body: Record<string, unknown>,
    source: string,
  ) {
    const created = hostCreatedSchema.parse(
      (await request(app).post('/api/hosts').send(body).expect(201)).body,
    );
    const output = configSchema
      .parse(parse(created.config.text))
      .pipeline.outputs.find((o) => o.match === `centinela.${source}`);
    if (!output) throw new Error(`no output for ${source}`);
    const cut = output.header.indexOf(' ');
    return {
      send: async (records: readonly string[]) => {
        const res = await request(app)
          .post(output.uri)
          .set(output.header.slice(0, cut), output.header.slice(cut + 1))
          .set('Content-Type', 'application/x-ndjson')
          .set('Content-Encoding', 'gzip')
          .send(gzipSync(records.map((r) => `${r}\n`).join('')))
          .expect(200);
        return ingestSummarySchema.parse(res.body);
      },
    };
  }

  it('raises the same alerts from Windows events in Fluent Bit shape as in their nested shape', async () => {
    const security = file('ws-0142/security.jsonl');
    const sysmon = file('ws-0142/sysmon.jsonl');
    const nested = await alertsAfter(async (app) => {
      for (const f of [security, sysmon]) {
        await request(app)
          .post(`/api/ingest?source=${f.source}&host=ws-0142&ack=stored`)
          .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
          .set('Content-Type', 'application/x-ndjson')
          .send(f.content)
          .expect(200);
      }
    });
    const fromFluentBit = await alertsAfter(async (app) => {
      const host = await addHost(
        app,
        {
          name: 'ws-0142',
          system: 'windows',
          sources: ['windows_event'],
          channels: ['security', 'sysmon'],
          serverUrl: 'https://siem.example.org',
        },
        'windows_event',
      );
      // One request per channel, as Fluent Bit flushes each channel's chunk on its own.
      for (const f of [security, sysmon]) {
        const records = linesOf(f.content).map(toFluentBit);
        expect(await host.send(records)).toMatchObject({ accepted: records.length, rejected: 0 });
      }
    });
    expect(nested.length).toBeGreaterThan(3);
    expect(fromFluentBit).toEqual(nested);
  }, 60_000);

  it('raises the same alerts from Fluent Bit tail records as from plain auth log lines', async () => {
    const auth = file('bastion-01/auth.log');
    const plain = await alertsAfter(async (app) => {
      await request(app)
        .post('/api/ingest?source=linux_auth&host=bastion-01&ack=stored')
        .set('Authorization', `Bearer ${DEV_INGEST_TOKEN}`)
        .type('text/plain')
        .send(auth.content)
        .expect(200);
    });
    const fromFluentBit = await alertsAfter(async (app) => {
      const host = await addHost(
        app,
        {
          name: 'bastion-01',
          system: 'linux',
          sources: ['linux_auth'],
          serverUrl: 'https://siem.example.org',
        },
        'linux_auth',
      );
      const records = linesOf(auth.content).map((line) => JSON.stringify({ message: line }));
      expect(await host.send(records)).toMatchObject({ accepted: records.length, rejected: 0 });
    });
    expect(plain.length).toBeGreaterThan(2);
    expect(fromFluentBit).toEqual(plain);
  }, 60_000);
});
