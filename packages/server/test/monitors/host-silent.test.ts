/**
 * `centinela-host-silent` (S14, ARCHITECTURE §7.1) with an injected clock: a host past its
 * limit raises one alert, a host with no limit never does, a host that returns stops being
 * silent and raises again only after a new silence.
 */
import { alertDetailResponseSchema, alertsPageSchema, type Alert } from '@centinela/shared';
import request from 'supertest';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createPgAlertSink } from '../../src/db/alert-sink.js';
import { hostStates, listHosts, updateHost, type HostState } from '../../src/db/hosts.js';
import {
  HOST_SILENT,
  hostSilentDedupKey,
  silentHostCandidates,
} from '../../src/monitors/host-silent.js';
import { createMonitorRunner, monitorMeta, MONITORS } from '../../src/monitors/index.js';
import type { AlertPublisher } from '../../src/pipeline/types.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { HOUR, MINUTE } from '../helpers/seed.js';

const T0 = Date.parse('2026-11-30T12:00:00.000Z');
const at = (ms: number) => new Date(T0 + ms);

interface StreamOptions {
  kind?: 'token' | 'upload' | 'cli' | 'collector';
  source?: string;
  lastEventTs?: Date;
  rejected?: number;
}

describe('centinela-host-silent: candidates', () => {
  const state = (overrides: Partial<HostState>): HostState => ({
    name: 'web-01',
    lastSeenAt: at(0).toISOString(),
    silentAfterSeconds: 86_400,
    status: 'silent',
    ...overrides,
  });

  it('raises for a silent host that has no alert for this silence yet', () => {
    const now = at(25 * HOUR);
    const [candidate, ...rest] = silentHostCandidates([state({})], new Map(), now);
    expect(rest).toEqual([]);
    expect(candidate).toEqual({
      rule: {
        id: 'centinela-host-silent',
        title: 'A host stopped sending events',
        type: 'system',
        level: 'medium',
        techniques: ['T1685'],
        tactics: ['defense-impairment'],
        author: 'Centinela',
        url: null,
        license: 'MIT',
      },
      dedupKey: 'centinela-host-silent|web-01',
      groupKey: 'web-01',
      eventIds: [],
      firstSeen: at(0).toISOString(),
      lastSeen: now.toISOString(),
      host: 'web-01',
      entities: { ips: [], users: [], hosts: ['web-01'] },
    });
  });

  it('skips hosts that are not silent, and silences already raised', () => {
    const now = at(25 * HOUR);
    const hosts = [
      state({ name: 'ok', status: 'ok' }),
      state({ name: 'waiting', status: 'waiting', lastSeenAt: null }),
      state({ name: 'raised' }),
      state({ name: 'raised-before', lastSeenAt: at(2 * HOUR).toISOString() }),
    ];
    const raised = new Map([
      [hostSilentDedupKey('raised'), at(24 * HOUR + MINUTE)],
      // Raised for an earlier silence: the host came back at 2 h and is quiet again.
      [hostSilentDedupKey('raised-before'), at(HOUR)],
    ]);
    expect(silentHostCandidates(hosts, raised, now).map((c) => c.host)).toEqual(['raised-before']);
  });

  it('describes the monitor in both languages, with tactics from ATT&CK', () => {
    expect(MONITORS).toEqual([HOST_SILENT]);
    expect(monitorMeta('centinela-host-silent')).toBe(HOST_SILENT);
    expect(monitorMeta('constructor')).toBeUndefined();
    expect(HOST_SILENT.tactics).toEqual(['defense-impairment']);
    expect(HOST_SILENT.title.es).toBe('Un host dejó de enviar eventos');
    expect(HOST_SILENT.description.es.length).toBeGreaterThan(50);
  });
});

describe('centinela-host-silent: with the database and an injected clock', () => {
  let db: TestDatabase;
  let clock = at(0);
  const published: Array<{ type: string; alert: Alert }> = [];
  const publisher: AlertPublisher = { publish: (message) => published.push(message) };

  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());
  beforeEach(async () => {
    await db.pool.query('DELETE FROM alerts');
    await db.pool.query('DELETE FROM ingest_streams');
    await db.pool.query('DELETE FROM hosts');
    published.length = 0;
  });

  function runner() {
    return createMonitorRunner({
      pool: db.pool,
      sink: createPgAlertSink(db.pool, { now: () => clock }),
      publisher,
      now: () => clock,
    });
  }

  async function stream(host: string, lastSeen: Date, options: StreamOptions = {}) {
    await db.pool.query(
      `INSERT INTO ingest_streams
         (id, kind, source, host, first_seen_at, last_seen_at, last_event_ts, rejected)
       VALUES ($1, $2, $3, $4, $5, $5, $6, $7)`,
      [
        uuidv7(),
        options.kind ?? 'token',
        options.source ?? 'linux_auth',
        host,
        lastSeen,
        options.lastEventTs ?? null,
        options.rejected ?? 0,
      ],
    );
  }

  async function signal(host: string, lastSeen: Date) {
    await db.pool.query('UPDATE ingest_streams SET last_seen_at = $2 WHERE host = $1', [
      host,
      lastSeen,
    ]);
  }

  async function alertsOf(host: string) {
    const { rows } = await db.pool.query<{
      rule_id: string;
      rule_type: string;
      dedup_key: string;
      first_seen: Date;
      last_seen: Date;
      count: number;
      techniques: string[];
      tactics: string[];
    }>(
      `SELECT rule_id, rule_type, dedup_key, first_seen, last_seen, count, techniques, tactics
         FROM alerts WHERE host = $1 ORDER BY created_at, id`,
      [host],
    );
    return rows;
  }

  it('raises one alert for a host past its limit, and only one while it stays silent', async () => {
    await stream('web-01', at(0));
    const monitor = runner();
    clock = at(24 * HOUR);
    expect(await monitor.runOnce()).toBe(0);
    clock = at(24 * HOUR + MINUTE);
    expect(await monitor.runOnce()).toBe(1);
    clock = at(30 * HOUR);
    expect(await monitor.runOnce()).toBe(0);
    expect(await alertsOf('web-01')).toEqual([
      {
        rule_id: 'centinela-host-silent',
        rule_type: 'system',
        dedup_key: 'centinela-host-silent|web-01',
        first_seen: at(0),
        last_seen: at(24 * HOUR + MINUTE),
        count: 1,
        techniques: ['T1685'],
        tactics: ['defense-impairment'],
      },
    ]);
    expect(published.map((m) => [m.type, m.alert.host])).toEqual([['alert.created', 'web-01']]);
  });

  it('never raises for a host stated to have no limit', async () => {
    await stream('laptop-07', at(0));
    await updateHost(db.pool, 'laptop-07', { silentAfterSeconds: null });
    clock = at(400 * 24 * HOUR);
    expect(await runner().runOnce()).toBe(0);
    expect(await alertsOf('laptop-07')).toEqual([]);
    const [host] = await hostStates(db.pool, clock);
    expect(host).toEqual({
      name: 'laptop-07',
      lastSeenAt: at(0).toISOString(),
      silentAfterSeconds: null,
      status: 'ok',
    });
  });

  it('follows a stated limit', async () => {
    await stream('db-01', at(0));
    await updateHost(db.pool, 'db-01', { silentAfterSeconds: 3600 });
    const monitor = runner();
    clock = at(HOUR);
    expect(await monitor.runOnce()).toBe(0);
    clock = at(HOUR + 1000);
    expect(await monitor.runOnce()).toBe(1);
  });

  it('stops calling a host silent when it returns, and raises again after a new silence', async () => {
    await stream('web-02', at(0));
    const monitor = runner();
    clock = at(25 * HOUR);
    expect(await monitor.runOnce()).toBe(1);

    await signal('web-02', at(26 * HOUR));
    clock = at(26 * HOUR + MINUTE);
    expect(await monitor.runOnce()).toBe(0);
    expect((await hostStates(db.pool, clock))[0]?.status).toBe('ok');

    clock = at(50 * HOUR + MINUTE);
    expect(await monitor.runOnce()).toBe(1);
    const alerts = await alertsOf('web-02');
    expect(alerts.map((a) => [a.first_seen, a.last_seen, a.count])).toEqual([
      [at(0), at(25 * HOUR), 1],
      [at(26 * HOUR), at(50 * HOUR + MINUTE), 1],
    ]);
  });

  it('adds to the open alert when the host was back for less than the suppression window', async () => {
    await stream('web-03', at(0));
    const monitor = runner();
    clock = at(25 * HOUR);
    expect(await monitor.runOnce()).toBe(1);
    // Back for one call five minutes after the alert, then quiet for a day again.
    await signal('web-03', at(25 * HOUR + 5 * MINUTE));
    clock = at(49 * HOUR + 6 * MINUTE);
    expect(await monitor.runOnce()).toBe(0);
    expect((await alertsOf('web-03')).map((a) => [a.first_seen, a.last_seen, a.count])).toEqual([
      [at(0), at(49 * HOUR + 6 * MINUTE), 2],
    ]);
    // Folded once: the next runs see the alert's new last sighting and add nothing.
    clock = at(60 * HOUR);
    expect(await monitor.runOnce()).toBe(0);
    expect((await alertsOf('web-03'))[0]?.count).toBe(2);
    expect(published.map((m) => m.type)).toEqual(['alert.created', 'alert.updated']);
  });

  it('does not count uploads or the command line as the host sending', async () => {
    await stream('ws-0142', at(0));
    await stream('ws-0142', at(30 * HOUR), { kind: 'upload', source: 'sysmon' });
    await stream('ws-0142', at(30 * HOUR), { kind: 'cli', source: 'windows_event' });
    await stream('archive-01', at(30 * HOUR), { kind: 'upload' });
    clock = at(30 * HOUR + MINUTE);
    expect(await runner().runOnce()).toBe(1);
    expect((await hostStates(db.pool, clock)).map((h) => h.name)).toEqual(['ws-0142']);
  });

  it('waits for a host added but never heard from, without raising', async () => {
    await updateHost(db.pool, 'new-01', { note: 'added today' });
    clock = at(400 * 24 * HOUR);
    expect(await runner().runOnce()).toBe(0);
    expect(await hostStates(db.pool, clock)).toEqual([
      { name: 'new-01', lastSeenAt: null, silentAfterSeconds: 86_400, status: 'waiting' },
    ]);
  });

  it('runs one check at a time', async () => {
    await stream('web-04', at(0));
    clock = at(25 * HOUR);
    const monitor = runner();
    const [first, second] = await Promise.all([monitor.runOnce(), monitor.runOnce()]);
    expect(first).toBe(1);
    expect(second).toBe(1);
    expect(await alertsOf('web-04')).toHaveLength(1);
  });

  it('shows a system alert with its monitor instead of a rule, through the API', async () => {
    await stream('web-06', at(0));
    clock = at(25 * HOUR);
    expect(await runner().runOnce()).toBe(1);
    const [created] = published;
    if (!created) throw new Error('no alert published');
    const { app } = createTestApp({ pool: db.pool });
    const res = await request(app).get(`/api/alerts/${created.alert.id}`).expect(200);
    const detail = alertDetailResponseSchema.parse(res.body);
    expect(detail).toEqual({ alert: created.alert, rule: null, monitor: HOST_SILENT, events: [] });
    expect(detail.alert).toMatchObject({
      ruleType: 'system',
      ruleTitle: 'A host stopped sending events',
      author: 'Centinela',
      license: 'MIT',
      ruleUrl: null,
    });
    const list = await request(app)
      .get('/api/alerts?from=2026-11-30T00:00:00Z&to=2026-12-02T00:00:00Z')
      .expect(200);
    expect(alertsPageSchema.parse(list.body).items).toEqual([created.alert]);
  });

  it('runs on its interval once started, and stop waits for the run in progress', async () => {
    await stream('web-07', at(0));
    clock = at(25 * HOUR);
    const errors: unknown[] = [];
    const monitor = createMonitorRunner({
      pool: db.pool,
      sink: createPgAlertSink(db.pool, { now: () => clock }),
      now: () => clock,
      intervalMs: 20,
      onError: (err) => errors.push(err),
    });
    monitor.start();
    monitor.start();
    await vi.waitFor(async () => expect(await alertsOf('web-07')).toHaveLength(1));
    await monitor.stop();
    await db.pool.query('DELETE FROM alerts');
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(await alertsOf('web-07')).toEqual([]);
    expect(errors).toEqual([]);
  });

  it('lists each host with its sources, lag, rejected lines and events of the last day', async () => {
    await stream('web-05', at(10 * MINUTE), {
      source: 'nginx_access',
      lastEventTs: at(7 * MINUTE),
      rejected: 3,
    });
    await stream('web-05', at(5 * MINUTE), {
      source: 'linux_auth',
      kind: 'collector',
      rejected: 2,
    });
    clock = at(11 * MINUTE);
    const [host] = await listHosts(db.pool, clock);
    expect(host).toEqual({
      name: 'web-05',
      sources: ['linux_auth', 'nginx_access'],
      firstSeenAt: at(5 * MINUTE).toISOString(),
      lastSeenAt: at(10 * MINUTE).toISOString(),
      lastEventAt: at(7 * MINUTE).toISOString(),
      lagSeconds: 180,
      eventsLast24h: 0,
      linesRejected: 5,
      silentAfterSeconds: 86_400,
      note: null,
      declared: false,
      status: 'ok',
    });
  });
});
