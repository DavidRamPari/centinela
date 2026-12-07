import { runner } from 'node-pg-migrate';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { MIGRATIONS_TABLE, migrationsDir, runMigrations } from '../../src/db/migrate.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe('migrations', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  async function columns(table: string): Promise<Record<string, string>> {
    const { rows } = await db.pool.query<{ column_name: string; data_type: string }>(
      `SELECT column_name, data_type FROM information_schema.columns
        WHERE table_schema = $1 AND table_name = $2`,
      [db.schema, table],
    );
    return Object.fromEntries(rows.map((r) => [r.column_name, r.data_type]));
  }

  it('creates every table from ARCHITECTURE §8 (and S6) in the target schema', async () => {
    const { rows } = await db.pool.query<{ table_name: string }>(
      `SELECT table_name FROM information_schema.tables WHERE table_schema = $1 ORDER BY table_name`,
      [db.schema],
    );
    expect(rows.map((r) => r.table_name)).toEqual([
      'admin_sessions',
      'alert_events',
      'alerts',
      'audit_log',
      'connector_records',
      'connectors',
      'detector_checkpoints',
      'events',
      'hosts',
      'ingest_streams',
      'ingest_tokens',
      'pgmigrations',
      'rule_state',
      'tenants',
    ]);
  });

  it('creates the expected columns and types', async () => {
    expect(await columns('events')).toEqual({
      id: 'uuid',
      ts: 'timestamp with time zone',
      ingested_at: 'timestamp with time zone',
      source: 'text',
      host: 'text',
      category: 'text',
      action: 'text',
      outcome: 'text',
      user_name: 'text',
      src_ip: 'inet',
      src_port: 'integer',
      message: 'text',
      fields: 'jsonb',
      stream_id: 'uuid',
    });
    expect(Object.keys(await columns('alerts')).sort()).toEqual(
      [
        'id',
        'rule_id',
        'rule_title',
        'rule_type',
        'level',
        'status',
        'resolution',
        'note',
        'dedup_key',
        'group_key',
        'host',
        'techniques',
        'tactics',
        'entities',
        'first_seen',
        'last_seen',
        'count',
        'author',
        'rule_url',
        'license',
        'created_at',
        'updated_at',
      ].sort(),
    );
    expect(await columns('alert_events')).toEqual({ alert_id: 'uuid', event_id: 'uuid' });
    expect(await columns('rule_state')).toEqual({
      rule_id: 'text',
      enabled: 'boolean',
      updated_at: 'timestamp with time zone',
    });
  });

  it('creates the tables of live detection with one default organization (S12)', async () => {
    expect(await columns('tenants')).toEqual({
      id: 'uuid',
      slug: 'text',
      name: 'text',
      created_at: 'timestamp with time zone',
    });
    const { rows } = await db.pool.query<{ id: string; slug: string }>(
      'SELECT id, slug FROM tenants',
    );
    expect(rows).toEqual([{ id: '00000000-0000-7000-8000-000000000001', slug: 'default' }]);
    expect(await columns('ingest_streams')).toEqual({
      id: 'uuid',
      tenant_id: 'uuid',
      kind: 'text',
      token_id: 'uuid',
      source: 'text',
      host: 'text',
      first_seen_at: 'timestamp with time zone',
      last_seen_at: 'timestamp with time zone',
      last_event_ts: 'timestamp with time zone',
      accepted: 'bigint',
      rejected: 'bigint',
      late: 'bigint',
    });
    expect(await columns('detector_checkpoints')).toEqual({
      tenant_id: 'uuid',
      name: 'text',
      position: 'uuid',
      state: 'bytea',
      state_version: 'integer',
      updated_at: 'timestamp with time zone',
    });
    // Migration 005 (S11): the scope of a token.
    expect(await columns('ingest_tokens')).toMatchObject({
      allowed_sources: 'ARRAY',
      allowed_hosts: 'ARRAY',
    });
  });

  it('gives tokens created before migration 005 an empty scope, which allows everything', async () => {
    await db.pool.query(
      `INSERT INTO ingest_tokens (id, label, token_hash, prefix, created_by)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000a1', 'old', '\\x00', 'cnt_old', 'admin')`,
    );
    const { rows } = await db.pool.query<{ allowed_sources: string[]; allowed_hosts: string[] }>(
      `SELECT allowed_sources, allowed_hosts FROM ingest_tokens WHERE label = 'old'`,
    );
    expect(rows).toEqual([{ allowed_sources: [], allowed_hosts: [] }]);
    await db.pool.query(`DELETE FROM ingest_tokens WHERE label = 'old'`);
  });

  it('keeps one stream per delivery path, also without a token', async () => {
    const insert = (id: string, kind: string) =>
      db.pool.query(
        `INSERT INTO ingest_streams (id, kind, source, host) VALUES ($1, $2, 'linux_auth', 'web-01')`,
        [id, kind],
      );
    await insert('01930f6e-8a4b-7c2d-9e1f-000000000001', 'token');
    // token_id is null in both rows: NULLS NOT DISTINCT makes them the same path.
    await expect(insert('01930f6e-8a4b-7c2d-9e1f-000000000002', 'token')).rejects.toThrow(
      /ingest_streams_path_idx/,
    );
    await insert('01930f6e-8a4b-7c2d-9e1f-000000000003', 'upload');
    await expect(insert('01930f6e-8a4b-7c2d-9e1f-000000000004', 'agent')).rejects.toThrow(
      /check constraint/,
    );
    await db.pool.query('DELETE FROM ingest_streams');
  });

  it('creates the connectors table with its checks (S17)', async () => {
    expect(await columns('connectors')).toEqual({
      tenant_id: 'uuid',
      id: 'uuid',
      kind: 'text',
      name: 'text',
      settings: 'jsonb',
      credentials: 'bytea',
      enabled: 'boolean',
      position: 'jsonb',
      last_run_at: 'timestamp with time zone',
      last_success_at: 'timestamp with time zone',
      last_error_code: 'text',
      last_error: 'text',
      last_error_at: 'timestamp with time zone',
      failures: 'integer',
      next_run_at: 'timestamp with time zone',
      created_at: 'timestamp with time zone',
      updated_at: 'timestamp with time zone',
    });
    const insert = (id: string, kind: string, name: string, credentials = Buffer.alloc(40, 1)) =>
      db.pool.query(
        `INSERT INTO connectors (id, kind, name, settings, credentials) VALUES ($1, $2, $3, '{}', $4)`,
        [id, kind, name, credentials],
      );
    await insert('01930f6e-8a4b-7c2d-9e1f-0000000000c1', 'm365', 'm365-andes');
    await expect(
      insert('01930f6e-8a4b-7c2d-9e1f-0000000000c2', 'm365', 'm365-andes'),
    ).rejects.toThrow(/connectors_tenant_id_name_key/);
    for (const [kind, name, size] of [
      ['gws', 'x', 40],
      ['m365', 'Upper', 40],
      ['m365', '-x', 40],
      ['m365', 'x', 10],
    ] as const) {
      await expect(
        insert('01930f6e-8a4b-7c2d-9e1f-0000000000c3', kind, name, Buffer.alloc(size, 1)),
      ).rejects.toThrow(/check constraint/);
    }
    await db.pool.query('DELETE FROM connectors');
  });

  it('creates the table of the records a connector stored (S17-R15)', async () => {
    expect(await columns('connector_records')).toEqual({
      tenant_id: 'uuid',
      connector_id: 'uuid',
      record_id: 'uuid',
      stored_at: 'timestamp with time zone',
    });
    const connector = '01930f6e-8a4b-7c2d-9e1f-0000000000e1';
    const record = '0f1e2d3c-4b5a-4687-9a0b-000000000001';
    const remember = (connectorId: string, recordId: string) =>
      db.pool.query(
        'INSERT INTO connector_records (connector_id, record_id, stored_at) VALUES ($1, $2, now())',
        [connectorId, recordId],
      );
    // A row belongs to a connector that exists.
    await expect(remember(connector, record)).rejects.toThrow(/foreign key/);
    await db.pool.query(
      `INSERT INTO connectors (id, kind, name, settings, credentials) VALUES ($1, 'm365', 'm365-andes', '{}', $2)`,
      [connector, Buffer.alloc(40, 1)],
    );
    await remember(connector, record);
    // Once for each record of a connector, and only a GUID.
    await expect(remember(connector, record)).rejects.toThrow(/connector_records_pkey/);
    await expect(remember(connector, 'not-a-guid')).rejects.toThrow(/invalid input syntax/);
    // The rows go with their connector.
    await db.pool.query('DELETE FROM connectors');
    expect((await db.pool.query('SELECT 1 FROM connector_records')).rowCount).toBe(0);
  });

  it('creates the hosts an analyst states, and accepts system alerts (S14)', async () => {
    expect(await columns('hosts')).toEqual({
      tenant_id: 'uuid',
      name: 'text',
      silent_after_seconds: 'integer',
      note: 'text',
      created_at: 'timestamp with time zone',
      updated_at: 'timestamp with time zone',
    });
    await db.pool.query(`INSERT INTO hosts (name) VALUES ('web-01')`);
    const { rows } = await db.pool.query<{ silent_after_seconds: number; tenant_id: string }>(
      `SELECT silent_after_seconds, tenant_id FROM hosts WHERE name = 'web-01'`,
    );
    expect(rows).toEqual([
      { silent_after_seconds: 86_400, tenant_id: '00000000-0000-7000-8000-000000000001' },
    ]);
    await expect(db.pool.query(`INSERT INTO hosts (name) VALUES ('web-01')`)).rejects.toThrow(
      /hosts_pkey/,
    );
    for (const seconds of [59, 31_536_001]) {
      await expect(
        db.pool.query(`INSERT INTO hosts (name, silent_after_seconds) VALUES ('x', $1)`, [seconds]),
      ).rejects.toThrow(/check constraint/);
    }
    await db.pool.query(`INSERT INTO hosts (name, silent_after_seconds) VALUES ('laptop', NULL)`);
    await expect(
      db.pool.query(`INSERT INTO hosts (name, note) VALUES ('y', $1)`, ['n'.repeat(1001)]),
    ).rejects.toThrow(/check constraint/);
    await db.pool.query('DELETE FROM hosts');

    const alert = (id: string, type: string) =>
      db.pool.query(
        `INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, dedup_key, first_seen, last_seen)
         VALUES ($1, 'centinela-host-silent', 't', $2, 'medium', 'k', now(), now())`,
        [id, type],
      );
    await alert('01930f6e-8a4b-7c2d-9e1f-0000000000b1', 'system');
    await expect(alert('01930f6e-8a4b-7c2d-9e1f-0000000000b2', 'monitor')).rejects.toThrow(
      /check constraint/,
    );
    await db.pool.query('DELETE FROM alerts');
  });

  it('creates the indexes', async () => {
    const { rows } = await db.pool.query<{ indexname: string }>(
      `SELECT indexname FROM pg_indexes WHERE schemaname = $1`,
      [db.schema],
    );
    const names = rows.map((r) => r.indexname);
    expect(names).toEqual(
      expect.arrayContaining([
        'events_ts_idx',
        'events_source_ts_idx',
        'events_host_ts_idx',
        'events_src_ip_ts_idx',
        'events_user_ts_idx',
        'events_action_ts_idx',
        'events_message_fts',
        'alerts_last_seen_idx',
        'alerts_status_level_idx',
        'alerts_rule_idx',
        'alerts_dedup_open_idx',
        'alerts_techniques_idx',
      ]),
    );
  });

  it('enforces the CHECK constraints', async () => {
    await expect(
      db.pool.query(
        `INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, dedup_key, first_seen, last_seen)
         VALUES ($1, 'r', 't', 'sigma', 'severe', 'k', now(), now())`,
        ['01930f6e-8a4b-7c2d-9e1f-0a1b2c3d4e5f'],
      ),
    ).rejects.toThrow(/check constraint/);
  });

  it('is a no-op when run again', async () => {
    expect(await runMigrations({ databaseUrl: db.databaseUrl, schema: db.schema })).toEqual([]);
  });
});

describe('migrations 006 (S14) and 007 (S17)', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  const migrate = (direction: 'up' | 'down') =>
    runner({
      databaseUrl: db.databaseUrl,
      dir: migrationsDir,
      direction,
      count: 1,
      migrationsTable: MIGRATIONS_TABLE,
      schema: db.schema,
      checkOrder: true,
      singleTransaction: true,
      log: () => undefined,
    });

  it('goes down, removing hosts and system alerts, and up again', async () => {
    await db.pool.query(`INSERT INTO hosts (name) VALUES ('web-01')`);
    await db.pool.query(
      `INSERT INTO alerts (id, rule_id, rule_title, rule_type, level, dedup_key, first_seen, last_seen)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000c1', 'centinela-host-silent', 't', 'system',
               'medium', 'k', now(), now()),
              ('01930f6e-8a4b-7c2d-9e1f-0000000000c2', 'r', 't', 'sigma', 'medium', 'k', now(), now())`,
    );
    // Migrations 007 (S17) and 008 (S17-R15) came after it and go down first.
    expect((await migrate('down')).map((m) => m.name)).toEqual(['008_connector-records']);
    expect((await migrate('down')).map((m) => m.name)).toEqual(['007_connectors']);
    expect((await migrate('down')).map((m) => m.name)).toEqual(['006_hosts']);
    const { rows } = await db.pool.query<{ rule_type: string }>('SELECT rule_type FROM alerts');
    expect(rows).toEqual([{ rule_type: 'sigma' }]);
    await expect(db.pool.query('SELECT 1 FROM hosts')).rejects.toThrow(/does not exist/);
    expect((await migrate('up')).map((m) => m.name)).toEqual(['006_hosts']);
    expect((await migrate('up')).map((m) => m.name)).toEqual(['007_connectors']);
    expect((await migrate('up')).map((m) => m.name)).toEqual(['008_connector-records']);
    await db.pool.query(`INSERT INTO hosts (name) VALUES ('web-01')`);
  });

  it('008 (S17-R15) goes down keeping the connector and what it stored, and up again', async () => {
    const connector = '01930f6e-8a4b-7c2d-9e1f-0000000000f1';
    await db.pool.query(
      `INSERT INTO connectors (id, kind, name, settings, credentials, position)
       VALUES ($1, 'm365', 'm365-andes', '{}', $2, '{"version": 1}')`,
      [connector, Buffer.alloc(40, 1)],
    );
    await db.pool.query(
      `INSERT INTO connector_records (connector_id, record_id, stored_at)
       VALUES ($1, '0f1e2d3c-4b5a-4687-9a0b-000000000001', now())`,
      [connector],
    );
    await db.pool.query(
      `INSERT INTO events (id, ts, source, host, category, action, outcome, message, fields)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000f2', now(), 'm365_audit', 'm365-andes',
               'authentication', 'm365_signin', 'failure', 'm',
               '{"Id": "0f1e2d3c-4b5a-4687-9a0b-000000000001"}')`,
    );
    expect((await migrate('down')).map((m) => m.name)).toEqual(['008_connector-records']);
    await expect(db.pool.query('SELECT 1 FROM connector_records')).rejects.toThrow(
      /does not exist/,
    );
    const kept = await db.pool.query<{ position: unknown }>('SELECT position FROM connectors');
    expect(kept.rows).toEqual([{ position: { version: 1 } }]);
    expect((await db.pool.query(`SELECT 1 FROM events WHERE source = 'm365_audit'`)).rowCount).toBe(
      1,
    );
    expect((await migrate('up')).map((m) => m.name)).toEqual(['008_connector-records']);
    expect((await db.pool.query('SELECT 1 FROM connector_records')).rowCount).toBe(0);
    await db.pool.query(`DELETE FROM events WHERE source = 'm365_audit'`);
    await db.pool.query('DELETE FROM connectors');
  });

  it('007 (S17) goes down keeping what connectors stored and the audit log, and up again', async () => {
    await db.pool.query(
      `INSERT INTO connectors (id, kind, name, settings, credentials)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000d1', 'm365', 'm365-andes', '{}', $1)`,
      [Buffer.alloc(40, 1)],
    );
    await db.pool.query(
      `INSERT INTO ingest_streams (id, kind, source, host)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000d2', 'connector', 'm365_audit', 'm365-andes')`,
    );
    await db.pool.query(
      `INSERT INTO audit_log (id, at, actor, action, target, details)
       VALUES ('01930f6e-8a4b-7c2d-9e1f-0000000000d3', now(), 'analyst', 'connector.create', 'x', '{}')`,
    );
    expect((await migrate('down')).map((m) => m.name)).toEqual(['008_connector-records']);
    expect((await migrate('down')).map((m) => m.name)).toEqual(['007_connectors']);
    await expect(db.pool.query('SELECT 1 FROM connectors')).rejects.toThrow(/does not exist/);
    const streams = await db.pool.query(`SELECT 1 FROM ingest_streams WHERE kind = 'connector'`);
    const audit = await db.pool.query(`SELECT 1 FROM audit_log WHERE action = 'connector.create'`);
    expect([streams.rowCount, audit.rowCount]).toEqual([1, 1]);
    expect((await migrate('up')).map((m) => m.name)).toEqual(['007_connectors']);
    expect((await migrate('up')).map((m) => m.name)).toEqual(['008_connector-records']);
    expect((await db.pool.query('SELECT 1 FROM connectors')).rowCount).toBe(0);
  });
});
