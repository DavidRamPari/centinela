/**
 * S16-R09 through the ingest API, on PostgreSQL: a batch with one event the database
 * refuses answers 200, stores the others and rejects that one with its reason, so no
 * shipper sends the batch again; a failure that is not about the data still answers 500
 * and stores nothing of the batch.
 *
 * PostgreSQL itself refuses here. The parsers cut the two inputs known to have done this
 * (S16-R01, S16-R11), so this file gives its own schema a btree index on `message`, which
 * refuses an entry over 2,704 bytes exactly as `events_user_ts_idx` refused long user
 * names, and a trigger that fails an insert the way a full disk does.
 */
import { randomBytes } from 'node:crypto';
import { ingestSummarySchema, problemSchema } from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import type { EventWriteFailure } from '../../src/pipeline/orchestrator.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const AUTH = `Bearer ${DEV_INGEST_TOKEN}`;
const REFUSED = 'refused by the database: program limit exceeded (SQLSTATE 54000)';
const ATTACKER = '203.0.113.45';
/** The trigger fails the insert of a message about this user, as a full disk would. */
const DISK_FULL = 'no-space-left';

/** An auth.log line as rsyslog writes it, dated `secondsAgo` before now. */
function failedPassword(host: string, secondsAgo: number, user = 'root'): string {
  const at = new Date(Date.now() - secondsAgo * 1000).toISOString();
  return `${at} ${host} sshd[4100]: Failed password for ${user} from ${ATTACKER} port 50000 ssh2`;
}

/** A message the index on `message` cannot hold: 4,000 random characters do not compress. */
function tooLong(host: string, secondsAgo: number): string {
  return `${failedPassword(host, secondsAgo)} ${randomBytes(3000).toString('base64url')}`;
}

describe('a batch with an event the database refuses (S16-R09)', () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  const failures: EventWriteFailure[] = [];

  beforeAll(async () => {
    db = await createTestDatabase();
    await db.pool.query('CREATE INDEX events_message_test_idx ON events (message)');
    await db.pool.query(`
      CREATE FUNCTION fail_like_a_full_disk() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF position('${DISK_FULL}' in NEW.message) > 0 THEN
          RAISE EXCEPTION 'could not extend file: No space left on device' USING ERRCODE = '53100';
        END IF;
        RETURN NEW;
      END $$`);
    await db.pool.query(`CREATE TRIGGER fail_like_a_full_disk BEFORE INSERT ON events
      FOR EACH ROW EXECUTE FUNCTION fail_like_a_full_disk()`);
    ({ app } = createTestApp({
      pool: db.pool,
      // Evaluate on arrival: the tests look at alerts right after the answer.
      pipeline: {
        reorder: { windowMs: 0 },
        onEventWriteError: (failure) => failures.push(failure),
      },
    }));
  });
  afterAll(() => db.cleanup());

  const ingest = (query: string, lines: string[], type = 'text/plain') =>
    request(app)
      .post(`/api/ingest?${query}`)
      .set('Authorization', AUTH)
      .type(type)
      .send(`${lines.join('\n')}\n`);

  async function users(host: string): Promise<string[]> {
    const { rows } = await db.pool.query<{ user_name: string }>(
      'SELECT user_name FROM events WHERE host = $1 ORDER BY user_name',
      [host],
    );
    return rows.map((row) => row.user_name);
  }

  it('answers 200, stores the others and rejects that one with its reason', async () => {
    const host = 'refused-01';
    const res = await ingest('source=linux_auth&host=sender-01', [
      failedPassword(host, 60, 'alice'),
      tooLong(host, 59),
      failedPassword(host, 58, 'bob'),
    ]).expect(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({
      accepted: 2,
      rejected: 1,
      rejections: [{ line: 2, reason: REFUSED }],
      pending: 0,
    });
    expect(await users(host)).toEqual(['alice', 'bob']);
    const { rows } = await db.pool.query<{ accepted: string; rejected: string }>(
      `SELECT accepted, rejected FROM ingest_streams WHERE host = 'sender-01'`,
    );
    expect(rows).toEqual([{ accepted: '2', rejected: '1' }]);
    // The server hears what PostgreSQL said, with the index that refused the event.
    expect(failures.at(-1)).toMatchObject({
      error: { code: '54000' },
      refused: [{ line: 2, reason: REFUSED }],
    });
    expect(String((failures.at(-1)?.error as Error).message)).toContain('events_message_test_idx');
  });

  it('does the same for the envelopes a collector sends with ack=stored', async () => {
    const host = 'refused-02';
    const envelope = (line: string) =>
      JSON.stringify({
        message: `<86>${line}`,
        product: 'linux',
        transport: 'tls',
        peer: '192.0.2.7',
      });
    const res = await ingest(
      'source=syslog&host=sender-02&ack=stored',
      [
        envelope(tooLong(host, 60)),
        envelope(failedPassword(host, 59, 'carol')),
        envelope(tooLong(host, 58)),
      ],
      'application/x-ndjson',
    ).expect(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({
      accepted: 1,
      rejected: 2,
      rejections: [
        { line: 1, reason: REFUSED },
        { line: 3, reason: REFUSED },
      ],
    });
    expect(await users(host)).toEqual(['carol']);
  });

  it('never evaluates the refused event: nine failures and a refused tenth raise no alert', async () => {
    const host = 'refused-03';
    // "SSH brute force from a single source" needs ten failed logins in five minutes.
    const nine = Array.from({ length: 9 }, (_, i) => failedPassword(host, 120 - i * 2));
    const res = await ingest('source=linux_auth&host=sender-03', [...nine, tooLong(host, 100)]);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({
      accepted: 9,
      rejected: 1,
      alertsCreated: 0,
    });
    // The tenth that PostgreSQL does store completes the count.
    const tenth = await ingest('source=linux_auth&host=sender-03', [failedPassword(host, 90)]);
    expect(ingestSummarySchema.parse(tenth.body)).toMatchObject({ accepted: 1, alertsCreated: 1 });
    const { rows } = await db.pool.query<{ linked: string; stored: string }>(
      `SELECT count(*) AS linked, count(e.id) AS stored
         FROM alerts a JOIN alert_events ae ON ae.alert_id = a.id
         LEFT JOIN events e ON e.id = ae.event_id
        WHERE a.host = $1`,
      [host],
    );
    expect(rows).toEqual([{ linked: '10', stored: '10' }]);
  });

  it('answers 500 for a failure that is not about the data, stores nothing, and takes the batch again', async () => {
    const host = 'refused-04';
    const batch = [
      failedPassword(host, 60, 'dave'),
      tooLong(host, 59),
      failedPassword(host, 58, 'erin'),
      failedPassword(host, 57, DISK_FULL),
      failedPassword(host, 56, 'grace'),
    ];
    // The refused event comes first, so dave and erin were stored inside the transaction
    // by the time the disk is full: all of it is rolled back.
    const res = await ingest('source=linux_auth&host=sender-04', batch);
    expect(res.status).toBe(500);
    expect(problemSchema.parse(res.body).detail).toBe('An unexpected error occurred');
    expect(await users(host)).toEqual([]);

    // The disk has room again and the shipper sends the same batch: every event is stored
    // once, and the one PostgreSQL refuses is rejected again.
    await db.pool.query('DROP TRIGGER fail_like_a_full_disk ON events');
    const again = await ingest('source=linux_auth&host=sender-04', batch).expect(200);
    expect(ingestSummarySchema.parse(again.body)).toMatchObject({
      accepted: 4,
      rejected: 1,
      rejections: [{ line: 2, reason: REFUSED }],
    });
    expect(await users(host)).toEqual(['dave', 'erin', 'grace', DISK_FULL]);
  });
});
