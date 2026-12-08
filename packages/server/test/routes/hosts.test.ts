/**
 * Hosts API (S14, ARCHITECTURE §9): the list, stating a limit or a note, and adding a host
 * with its scoped token and Fluent Bit configuration, which is then used exactly as
 * Fluent Bit would use it.
 */
import { gzipSync } from 'node:zlib';
import {
  hostCreatedSchema,
  hostListSchema,
  hostSummarySchema,
  ingestSummarySchema,
  problemSchema,
} from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { z } from 'zod';
import { createTestApp } from '../helpers/app.js';
import { TEST_USERNAME } from '../helpers/auth.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import { fluentBitOwnEntries, passesFilters } from '../helpers/fluent-bit.js';
import { MAX_ACTIVE_TOKENS, createToken } from '../../src/auth/ingest-tokens.js';
import { hostTokenLabel, hostTokenScope } from '../../src/routes/hosts.js';

const outputSchema = z.object({ uri: z.string(), header: z.string(), match: z.string() });
const configSchema = z.object({ pipeline: z.object({ outputs: z.array(outputSchema) }) });

const LINUX_BODY = {
  name: 'Web-01',
  system: 'linux',
  sources: ['linux_auth', 'nginx_access'],
  serverUrl: 'https://siem.example.org',
} as const;

/** auth.log lines as rsyslog writes them on web-01, one of them for another host. */
const AUTH_LINES = [
  '2026-11-30T09:00:01.000000-05:00 web-01 sshd[811]: Failed password for root from 203.0.113.45 port 40001 ssh2',
  '2026-11-30T09:00:02.000000-05:00 web-01 sshd[811]: Failed password for root from 203.0.113.45 port 40002 ssh2',
  '2026-11-30T09:00:03.000000-05:00 db-01 sshd[811]: Failed password for root from 203.0.113.45 port 40003 ssh2',
];

/** A failed sign-in (4625) as Fluent Bit's winevtlog input writes it, on `computer`. */
function failedLogon(computer: string, second: number): string {
  return JSON.stringify({
    ProviderName: 'Microsoft-Windows-Security-Auditing',
    ProviderGuid: '{54849625-5478-4994-A5BA-3E3B0328C30D}',
    EventID: 4625,
    Keywords: '0x8010000000000000',
    TimeCreated: `2026-11-30 10:15:${String(second).padStart(2, '0')} -0500`,
    EventRecordID: 18_230 + second,
    Channel: 'Security',
    Computer: computer,
    EventData: { TargetUserName: 'user01', LogonType: 3, IpAddress: '198.51.100.77' },
  });
}

describe('hosts API', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
  });
  afterAll(() => db.cleanup());
  beforeEach(async () => {
    await db.pool.query('DELETE FROM ingest_streams');
    await db.pool.query('DELETE FROM hosts');
    await db.pool.query('DELETE FROM audit_log');
  });

  async function auditRows(action: string) {
    const { rows } = await db.pool.query<{ actor: string; target: string; details: unknown }>(
      'SELECT actor, target, details FROM audit_log WHERE action = $1 ORDER BY seq',
      [action],
    );
    return rows;
  }

  async function tokenCount(): Promise<number> {
    const { rows } = await db.pool.query<{ count: string }>(
      'SELECT count(*) AS count FROM ingest_tokens',
    );
    return Number(rows[0]?.count ?? 0);
  }

  async function seen(host: string, lastSeen: Date, kind = 'token') {
    await db.pool.query(
      `INSERT INTO ingest_streams (id, kind, source, host, first_seen_at, last_seen_at)
       VALUES (gen_random_uuid(), $1, 'linux_auth', $2, $3, $3)`,
      [kind, host, lastSeen],
    );
  }

  /** Add a host, and send records the way its configuration's output for `source` says. */
  async function addHost(body: Record<string, unknown>, source: string) {
    const created = hostCreatedSchema.parse(
      (await request(app).post('/api/hosts').send(body).expect(201)).body,
    );
    const output = configSchema
      .parse(parse(created.config.text))
      .pipeline.outputs.find((o) => o.match === `centinela.${source}`);
    if (!output) throw new Error(`no ${source} output`);
    const header = [output.header.slice(0, 13), output.header.slice(14)] as const;
    return {
      created,
      header,
      send: async (records: readonly string[]) => {
        const res = await request(app)
          .post(output.uri)
          .set(...header)
          .set('Content-Type', 'application/x-ndjson')
          .set('Content-Encoding', 'gzip')
          .send(gzipSync(records.map((record) => `${record}\n`).join('')))
          .expect(200);
        return ingestSummarySchema.parse(res.body);
      },
    };
  }

  async function hostNamed(name: string) {
    const { items } = hostListSchema.parse((await request(app).get('/api/hosts')).body);
    return items.find((h) => h.name === name);
  }

  it('lists hosts seen sending and hosts added, by name', async () => {
    await seen('web-02', new Date(Date.now() - 2 * 86_400_000));
    await seen('web-01', new Date());
    await seen('laptop', new Date(), 'upload');
    await request(app).patch('/api/hosts/web-02').send({ note: 'old web server' }).expect(200);
    const res = await request(app).get('/api/hosts').expect(200);
    const { items } = hostListSchema.parse(res.body);
    expect(items.map((h) => [h.name, h.status, h.declared, h.note])).toEqual([
      ['web-01', 'ok', false, null],
      ['web-02', 'silent', true, 'old web server'],
    ]);
  });

  describe('PATCH /api/hosts/:name', () => {
    it('states a limit or a note, declares the host and audits the change', async () => {
      await seen('db-01', new Date());
      const res = await request(app)
        .patch('/api/hosts/db-01')
        .send({ silentAfterSeconds: 3600, note: 'primary database' })
        .expect(200);
      expect(hostSummarySchema.parse(res.body)).toMatchObject({
        name: 'db-01',
        declared: true,
        silentAfterSeconds: 3600,
        note: 'primary database',
        status: 'ok',
      });
      const never = await request(app)
        .patch('/api/hosts/db-01')
        .send({ silentAfterSeconds: null })
        .expect(200);
      expect(hostSummarySchema.parse(never.body)).toMatchObject({
        silentAfterSeconds: null,
        note: 'primary database',
      });
      expect(await auditRows('host.update')).toEqual([
        {
          actor: TEST_USERNAME,
          target: 'db-01',
          details: { silentAfterSeconds: 3600, note: 'primary database' },
        },
        { actor: TEST_USERNAME, target: 'db-01', details: { silentAfterSeconds: null } },
      ]);
    });

    it('answers 404 for a host Centinela does not know, and adds nothing', async () => {
      const res = await request(app).patch('/api/hosts/nobody').send({ note: 'x' }).expect(404);
      expect(problemSchema.parse(res.body).detail).toBe('Host not found');
      expect(hostListSchema.parse((await request(app).get('/api/hosts')).body).items).toEqual([]);
      expect(await auditRows('host.update')).toEqual([]);
    });

    it.each([
      ['an empty body', {}],
      ['an unknown key', { note: 'x', admin: true }],
      ['a limit under a minute', { silentAfterSeconds: 59 }],
      ['a limit over a year', { silentAfterSeconds: 31_536_001 }],
      ['a fractional limit', { silentAfterSeconds: 90.5 }],
      ['a note too long', { note: 'n'.repeat(1001) }],
    ])('refuses %s', async (_name, body) => {
      await seen('db-01', new Date());
      const res = await request(app).patch('/api/hosts/db-01').send(body).expect(400);
      expect(problemSchema.parse(res.body).status).toBe(400);
    });

    it('refuses a name the ingest endpoint would refuse', async () => {
      await request(app).patch('/api/hosts/a%20b').send({ note: 'x' }).expect(400);
      await request(app)
        .patch(`/api/hosts/${'x'.repeat(256)}`)
        .send({ note: 'x' })
        .expect(400);
    });
  });

  describe('POST /api/hosts', () => {
    it('adds a host with a scoped token and its configuration, shown once', async () => {
      const res = await request(app).post('/api/hosts').send(LINUX_BODY).expect(201);
      const created = hostCreatedSchema.parse(res.body);
      expect(created.host).toMatchObject({
        name: 'Web-01',
        declared: true,
        status: 'waiting',
        lastSeenAt: null,
        silentAfterSeconds: 86_400,
      });
      expect(created.token).toMatchObject({
        label: 'host Web-01',
        sources: ['linux_auth', 'nginx_access'],
        hosts: ['web-01'],
        revokedAt: null,
      });
      expect(created.secret).toMatch(/^cnt_[A-Za-z0-9_-]{43}$/);
      expect(created.config.filename).toBe('fluent-bit.yaml');
      expect(created.config.text).toContain(`Authorization Bearer ${created.secret}`);
      expect(created.config.text).toContain('host=Web-01&ack=stored');

      const tokens = await request(app).get('/api/tokens').expect(200);
      expect(JSON.stringify(tokens.body)).not.toContain(created.secret);
      expect(await auditRows('host.create')).toEqual([
        {
          actor: TEST_USERNAME,
          target: 'Web-01',
          details: {
            system: 'linux',
            sources: ['linux_auth', 'nginx_access'],
            token: created.token.id,
          },
        },
      ]);
      expect(await auditRows('token.create')).toEqual([
        {
          actor: TEST_USERNAME,
          target: created.token.id,
          details: {
            label: 'host Web-01',
            prefix: created.token.prefix,
            sources: ['linux_auth', 'nginx_access'],
            hosts: ['web-01'],
          },
        },
      ]);
    });

    it('works as Fluent Bit sends with it: gzip NDJSON, ack=stored, only its host', async () => {
      const created = hostCreatedSchema.parse(
        (await request(app).post('/api/hosts').send(LINUX_BODY).expect(201)).body,
      );
      const config = configSchema.parse(parse(created.config.text));
      const output = config.pipeline.outputs.find((o) => o.match === 'centinela.linux_auth');
      if (!output) throw new Error('no linux_auth output');
      const [name, value] = [output.header.slice(0, 13), output.header.slice(14)];
      expect(name).toBe('Authorization');
      const body = gzipSync(
        AUTH_LINES.map((line) => `${JSON.stringify({ message: line })}\n`).join(''),
      );
      const res = await request(app)
        .post(output.uri)
        .set(name, value)
        .set('Content-Type', 'application/x-ndjson')
        .set('Content-Encoding', 'gzip')
        .send(body)
        .expect(200);
      expect(ingestSummarySchema.parse(res.body)).toMatchObject({
        accepted: 2,
        rejected: 1,
        rejections: [{ line: 3, reason: 'host not allowed for this token' }],
      });
      const [host] = hostListSchema.parse((await request(app).get('/api/hosts')).body).items;
      expect(host).toMatchObject({
        name: 'Web-01',
        sources: ['linux_auth'],
        status: 'ok',
        eventsLast24h: 2,
        linesRejected: 1,
      });

      // Another source or another host is outside the token's scope.
      await request(app)
        .post('/api/ingest?source=apache_access&host=Web-01')
        .set(name, value)
        .type('text/plain')
        .send('x')
        .expect(403);
      await request(app)
        .post('/api/ingest?source=linux_auth&host=db-01')
        .set(name, value)
        .type('text/plain')
        .send('x')
        .expect(403);
    });

    it('gives a token that writes for its own host, not for one whose name extends it (S14-R08)', async () => {
      const web = await addHost(
        { ...LINUX_BODY, name: 'web', sources: ['linux_auth'] },
        'linux_auth',
      );
      await addHost({ ...LINUX_BODY, name: 'web.dmz', sources: ['linux_auth'] }, 'linux_auth');
      expect(web.created.token.hosts).toEqual(['web']);

      // A request in the other host's name is refused before its body is read.
      await request(app)
        .post('/api/ingest?source=linux_auth&host=web.dmz&ack=stored')
        .set(...web.header)
        .type('text/plain')
        .send('x')
        .expect(403);
      // So is a line that names it inside one of its own requests.
      const line = (host: string, second: number) =>
        JSON.stringify({
          message: `2026-11-30T09:00:0${second}.000000-05:00 ${host} sshd[811]: Failed password for root from 203.0.113.45 port 4000${second} ssh2`,
        });
      expect(await web.send([line('web', 1), line('web.dmz', 2), line('WEB', 3)])).toMatchObject({
        accepted: 2,
        rejected: 1,
        rejections: [{ line: 2, reason: 'host not allowed for this token' }],
      });
      expect(await hostNamed('web')).toMatchObject({ status: 'ok', eventsLast24h: 2 });
      // Nothing was heard from the other host: it still waits for its first event.
      expect(await hostNamed('web.dmz')).toMatchObject({
        status: 'waiting',
        lastSeenAt: null,
        eventsLast24h: 0,
        linesRejected: 0,
      });
    });

    it('adds a host that sends its systemd journal: each entry at the time the journal gave it', async () => {
      const app01 = await addHost(
        { ...LINUX_BODY, name: 'app-01', sources: ['journald'] },
        'journald',
      );
      expect(app01.created.token).toMatchObject({ sources: ['journald'], hosts: ['app-01'] });
      expect(app01.created.config.text).toContain('name: systemd');

      // A record as Fluent Bit's systemd input and the configuration's output give it: the
      // fields of the entry, without the journal's `__` ones, and the record's time.
      const entry = (host: string, second: number) =>
        JSON.stringify({
          _TRANSPORT: 'syslog',
          PRIORITY: '6',
          SYSLOG_FACILITY: '4',
          SYSLOG_IDENTIFIER: 'sshd',
          SYSLOG_PID: '811',
          MESSAGE: `Failed password for root from 203.0.113.45 port 4000${second} ssh2`,
          _PID: '811',
          _UID: '0',
          _COMM: 'sshd',
          _HOSTNAME: host,
          date: `2026-11-30T14:00:0${second}.250000Z`,
        });
      expect(
        await app01.send([entry('app-01', 1), entry('db-01', 2), entry('APP-01', 3)]),
      ).toMatchObject({
        accepted: 2,
        rejected: 1,
        rejections: [{ line: 2, reason: 'host not allowed for this token' }],
      });
      // Not the time they arrived: a backlog sent after an outage keeps its order.
      const { rows } = await db.pool.query<{ ts: Date; action: string; outcome: string }>(
        `SELECT ts, action, outcome FROM events WHERE source = 'journald' ORDER BY ts`,
      );
      expect(rows).toEqual([
        { ts: new Date('2026-11-30T14:00:01.250Z'), action: 'ssh_login', outcome: 'failure' },
        { ts: new Date('2026-11-30T14:00:03.250Z'), action: 'ssh_login', outcome: 'failure' },
      ]);
      expect(await hostNamed('app-01')).toMatchObject({ sources: ['journald'], linesRejected: 1 });

      // The token is the journal's: the auth log of the same host is outside its scope.
      await request(app)
        .post('/api/ingest?source=linux_auth&host=app-01')
        .set(...app01.header)
        .type('text/plain')
        .send('x')
        .expect(403);
      await db.pool.query(`DELETE FROM events WHERE source = 'journald'`);
    });

    it("gives a journal host a configuration that leaves Fluent Bit's own messages out (S14b-R01)", async () => {
      const app01 = await addHost(
        { ...LINUX_BODY, name: 'app-01', sources: ['journald'] },
        'journald',
      );
      // After a delivery Fluent Bit writes its status and the answer's body, and as a
      // service it writes them to the journal. Centinela takes them like any entry and
      // answers with a body again, so sending them would make two more, every flush.
      const own = fluentBitOwnEntries('app-01', '2026-11-30T14:00:05.250000Z');
      const answer = await app01.send(own.map((entry) => JSON.stringify(entry)));
      expect(answer).toMatchObject({ accepted: 2, rejected: 0 });
      expect(JSON.stringify(answer)).not.toBe('');

      // So the file tells Fluent Bit to leave its own entries out, and only those.
      const sshd = {
        SYSLOG_IDENTIFIER: 'sshd',
        MESSAGE: 'Failed password for root from 203.0.113.45 port 40001 ssh2',
        _COMM: 'sshd',
        _EXE: '/usr/sbin/sshd',
        _HOSTNAME: 'app-01',
      };
      const sent = [...own, sshd].filter((record) =>
        passesFilters(app01.created.config.text, 'centinela.journald', record),
      );
      expect(sent).toEqual([sshd]);
      await db.pool.query(`DELETE FROM events WHERE source = 'journald'`);
    });

    it('refuses a host that would send the auth log and the journal: each sign-in twice', async () => {
      const before = await tokenCount();
      const res = await request(app)
        .post('/api/hosts')
        .send({ ...LINUX_BODY, sources: ['journald', 'linux_auth'] })
        .expect(400);
      expect(JSON.stringify(res.body)).toContain(
        'linux_auth and journald carry the same events: choose one',
      );
      expect(await hostNamed('Web-01')).toBeUndefined();
      expect(await tokenCount()).toBe(before);
      expect(await auditRows('host.create')).toEqual([]);
    });

    it('takes a Windows computer by the full name in its events, in any letter case (S14-R08)', async () => {
      const windows = {
        system: 'windows',
        sources: ['windows_event'],
        channels: ['security'],
        serverUrl: 'https://siem.example.org',
      };
      // Added by its short name, the events of a computer in a domain are refused.
      const short = await addHost({ ...windows, name: 'pc-07' }, 'windows_event');
      expect(
        await short.send([failedLogon('PC-07.corp.example', 1), failedLogon('pc-07', 2)]),
      ).toMatchObject({
        accepted: 1,
        rejected: 1,
        rejections: [{ line: 1, reason: 'host not allowed for this token' }],
      });
      // Added by the name its events carry, they are stored.
      const full = await addHost({ ...windows, name: 'PC-07.corp.example' }, 'windows_event');
      expect(full.created.token.hosts).toEqual(['pc-07.corp.example']);
      expect(
        await full.send([
          failedLogon('PC-07.corp.example', 3),
          failedLogon('pc-07.CORP.example', 4),
        ]),
      ).toMatchObject({ accepted: 2, rejected: 0 });
    });

    it('adds a Windows host reading the channels chosen', async () => {
      const res = await request(app)
        .post('/api/hosts')
        .send({
          name: 'ws-0187',
          system: 'windows',
          sources: ['windows_event'],
          channels: ['security', 'sysmon'],
          serverUrl: 'https://siem.example.org/centinela',
        })
        .expect(201);
      const created = hostCreatedSchema.parse(res.body);
      expect(created.token.sources).toEqual(['windows_event']);
      expect(created.config.text).toContain('Security,Microsoft-Windows-Sysmon/Operational');
      expect(created.config.text).toContain(
        '"/centinela/api/ingest?source=windows_event&host=ws-0187&ack=stored"',
      );
    });

    it.each([
      ['a server over plain HTTP', { serverUrl: 'http://siem.example.org' }],
      ['a server address with a line break', { serverUrl: 'https://siem.example.org/\nx: y' }],
      ['a server address with a password', { serverUrl: 'https://a:b@siem.example.org' }],
    ])('refuses %s before storing anything', async (_name, change) => {
      const before = await tokenCount();
      const res = await request(app)
        .post('/api/hosts')
        .send({ ...LINUX_BODY, ...change })
        .expect(400);
      expect(problemSchema.parse(res.body).errors?.[0]?.path).toBe('serverUrl');
      expect(await tokenCount()).toBe(before);
      expect(hostListSchema.parse((await request(app).get('/api/hosts')).body).items).toEqual([]);
      expect(await auditRows('host.create')).toEqual([]);
    });

    it('refuses a host when the active tokens are used up, and declares and audits nothing', async () => {
      const { rows } = await db.pool.query<{ count: string }>(
        'SELECT count(*) AS count FROM ingest_tokens WHERE revoked_at IS NULL',
      );
      for (let active = Number(rows[0]?.count ?? 0); active < MAX_ACTIVE_TOKENS; active += 1) {
        const filler = await createToken(db.pool, { label: 'filler', createdBy: TEST_USERNAME });
        expect(filler.ok).toBe(true);
      }
      try {
        const res = await request(app)
          .post('/api/hosts')
          .send({ ...LINUX_BODY, name: 'web-09' })
          .expect(409);
        expect(problemSchema.parse(res.body).detail).toMatch(/active tokens/);
        expect(hostListSchema.parse((await request(app).get('/api/hosts')).body).items).toEqual([]);
        expect(await auditRows('host.create')).toEqual([]);
        expect(await auditRows('token.create')).toEqual([]);
      } finally {
        await db.pool.query(`UPDATE ingest_tokens SET revoked_at = now() WHERE label = 'filler'`);
      }
    });

    it.each([
      ['a host name with a space', { name: 'web 01' }],
      ['a host name with a line break', { name: 'web-01\nservice:' }],
      ['a host name with a quote', { name: 'web-01"' }],
      ['a Windows source on Linux', { sources: ['windows_event'] }],
      ['a source twice', { sources: ['linux_auth', 'linux_auth'] }],
      ['no source', { sources: [] }],
      ['channels on Linux', { channels: ['security'] }],
      ['Windows without channels', { system: 'windows', sources: ['windows_event'] }],
      ['an unknown key', { token: 'cnt_mine' }],
    ])('refuses %s', async (_name, change) => {
      const before = await tokenCount();
      await request(app)
        .post('/api/hosts')
        .send({ ...LINUX_BODY, ...change })
        .expect(400);
      expect(await tokenCount()).toBe(before);
    });
  });

  it('names and scopes a host token', () => {
    expect(hostTokenLabel('web-01')).toBe('host web-01');
    const long = hostTokenLabel('x'.repeat(255));
    expect(long).toHaveLength(100);
    expect(long.endsWith('…')).toBe(true);
    // Its own name and no other: no `pc-07.*` (S14-R08).
    expect(hostTokenScope('PC-07')).toEqual(['pc-07']);
    expect(hostTokenScope('PC-07.Corp.Example')).toEqual(['pc-07.corp.example']);
  });
});
