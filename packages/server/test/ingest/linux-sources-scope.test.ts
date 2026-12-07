/**
 * S15 through the ingest API, written by the review: the two new sources take their host
 * from the event (Sysmon's `Computer`, journald's `_HOSTNAME`), and a scoped token is held
 * to it. A token for one host cannot write a Sysmon event or a journal entry under
 * another's name, by either source, and a journal entry forged with Sysmon's identifier by
 * an ordinary user is stored as a message, not as a process.
 */
import { ingestSummarySchema, ingestTokenCreatedSchema } from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';
import {
  journalEntry,
  processCreate,
  sysmonJournalEntry,
  sysmonXml,
} from '../parsers/sysmon-linux-samples.js';

describe('a scoped token and the host a Sysmon or journal event names (S15 review)', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  let secret: string;

  beforeAll(async () => {
    db = await createTestDatabase();
    ({ app } = createTestApp({ pool: db.pool }));
    const created = await request(app)
      .post('/api/tokens')
      .send({ label: 'app-01', sources: ['sysmon_linux', 'journald'], hosts: ['app-01'] })
      .expect(201);
    ({ secret } = ingestTokenCreatedSchema.parse(created.body));
  });
  afterAll(() => db.cleanup());

  /** Sysmon's time is the event's, so it must be recent for the server to take it. */
  const now = () => new Date(Date.now() - 60_000);
  const utcTime = () => now().toISOString().replace('T', ' ').replace('Z', '');
  const event = (computer: string, image: string) =>
    sysmonXml(1, processCreate({ UtcTime: utcTime(), Image: image }), { computer });
  const realtime = () => String(now().getTime() * 1000);

  const send = (source: string, type: string, lines: string[]) =>
    request(app)
      .post(`/api/ingest?source=${source}&host=app-01&ack=stored`)
      .set('Authorization', `Bearer ${secret}`)
      .type(type)
      .send(`${lines.join('\n')}\n`);

  async function images(host: string): Promise<string[]> {
    const { rows } = await db.pool.query<{ image: string }>(
      `SELECT fields->>'Image' AS image FROM events WHERE host = $1 AND fields ? 'Image' ORDER BY 1`,
      [host],
    );
    return rows.map((row) => row.image);
  }

  it('rejects a Sysmon line whose Computer is another host', async () => {
    const header = `${now().toISOString()} app-01 sysmon: `;
    const res = await send('sysmon_linux', 'text/plain', [
      `${header}${event('app-01', '/usr/bin/id')}`,
      // The syslog header names the token's host; the event names another.
      `${header}${event('db-02', '/usr/bin/whoami')}`,
      event('DB-02', '/usr/bin/uname'),
    ]).expect(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({
      accepted: 1,
      rejected: 2,
      rejections: [
        { line: 2, reason: 'host not allowed for this token' },
        { line: 3, reason: 'host not allowed for this token' },
      ],
    });
    expect(await images('app-01')).toEqual(['/usr/bin/id']);
    expect(await images('db-02')).toEqual([]);
  });

  it('rejects a journal entry of another host, by _HOSTNAME or by Computer', async () => {
    const res = await send('journald', 'application/x-ndjson', [
      sysmonJournalEntry(event('app-01', '/usr/bin/ls'), {}).replace(
        '"1792609392131204"',
        `"${realtime()}"`,
      ),
      // journald says app-01; the Sysmon event inside says db-02.
      sysmonJournalEntry(event('db-02', '/usr/bin/cat'), { _HOSTNAME: 'app-01' }),
      journalEntry({
        _HOSTNAME: 'db-02',
        __REALTIME_TIMESTAMP: realtime(),
        _SOURCE_REALTIME_TIMESTAMP: realtime(),
      }),
    ]).expect(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({
      accepted: 1,
      rejected: 2,
      rejections: [
        { line: 2, reason: 'host not allowed for this token' },
        { line: 3, reason: 'host not allowed for this token' },
      ],
    });
    expect(await images('app-01')).toEqual(['/usr/bin/id', '/usr/bin/ls']);
    const { rows } = await db.pool.query(`SELECT 1 FROM events WHERE host ILIKE 'db-02'`);
    expect(rows).toEqual([]);
  });

  it("stores an entry an ordinary user logged with Sysmon's identifier as a message, not a process", async () => {
    const forged = sysmonJournalEntry(event('app-01', '/usr/bin/forged'), {
      _HOSTNAME: 'app-01',
      _UID: '1001',
      _COMM: 'logger',
      __REALTIME_TIMESTAMP: realtime(),
      _SOURCE_REALTIME_TIMESTAMP: realtime(),
    });
    const res = await send('journald', 'application/x-ndjson', [forged]).expect(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({ accepted: 1, rejected: 0 });
    expect(await images('app-01')).not.toContain('/usr/bin/forged');
    const { rows } = await db.pool.query<{ category: string; action: string; uid: string }>(
      `SELECT category, action, fields->>'journald.uid' AS uid FROM events
        WHERE host = 'app-01' AND message LIKE '%/usr/bin/forged%'`,
    );
    expect(rows).toEqual([{ category: 'other', action: 'other', uid: '1001' }]);
  });
});
