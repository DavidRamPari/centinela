/**
 * S16-R15 through the ingest API, on PostgreSQL: when adding a request's counts to its
 * stream fails, as on a full disk, the request still answers 200 with its summary, so no
 * shipper sends its events again. It used to answer 500 with the events stored, and the
 * same request sent again stored them a second time.
 *
 * A trigger in this file's schema fails the update of `ingest_streams` for one stream the
 * way a full disk does. Finding the stream is an insert and is not touched.
 */
import { ingestSummarySchema } from '@centinela/shared';
import request from 'supertest';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { DEV_INGEST_TOKEN } from '../../src/config.js';
import type { BackgroundWork } from '../../src/pipeline/index.js';
import { createTestApp } from '../helpers/app.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

const AUTH = `Bearer ${DEV_INGEST_TOKEN}`;
/** The trigger fails the update of this stream's counters. */
const FULL = 'counters-full';

/** An auth.log line as rsyslog writes it, dated `secondsAgo` before now. */
function failedPassword(host: string, secondsAgo: number, user: string): string {
  const at = new Date(Date.now() - secondsAgo * 1000).toISOString();
  return `${at} ${host} sshd[4100]: Failed password for ${user} from 203.0.113.45 port 50000 ssh2`;
}

describe("a request whose stream's counters cannot be written (S16-R15)", () => {
  let db: TestDatabase;
  let app: ReturnType<typeof createTestApp>['app'];
  const background: Array<[unknown, BackgroundWork]> = [];

  beforeAll(async () => {
    db = await createTestDatabase();
    await db.pool.query(`
      CREATE FUNCTION fail_counters_like_a_full_disk() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF NEW.host = '${FULL}' THEN
          RAISE EXCEPTION 'could not extend file: No space left on device' USING ERRCODE = '53100';
        END IF;
        RETURN NEW;
      END $$`);
    await db.pool.query(
      `CREATE TRIGGER fail_counters_like_a_full_disk BEFORE UPDATE ON ingest_streams
        FOR EACH ROW EXECUTE FUNCTION fail_counters_like_a_full_disk()`,
    );
    ({ app } = createTestApp({
      pool: db.pool,
      pipeline: {
        // Evaluate on arrival: nothing waits in the buffer after the answer.
        reorder: { windowMs: 0 },
        onBackgroundError: (err, work) => background.push([err, work]),
      },
    }));
  });
  afterAll(() => db.cleanup());

  const ingest = (query: string, lines: string[]) =>
    request(app)
      .post(`/api/ingest?${query}`)
      .set('Authorization', AUTH)
      .type('text/plain')
      .send(`${lines.join('\n')}\n`);

  async function users(host: string): Promise<string[]> {
    const { rows } = await db.pool.query<{ user_name: string }>(
      'SELECT user_name FROM events WHERE host = $1 ORDER BY user_name',
      [host],
    );
    return rows.map((row) => row.user_name);
  }

  async function accepted(streamHost: string): Promise<string[]> {
    const { rows } = await db.pool.query<{ accepted: string }>(
      'SELECT accepted FROM ingest_streams WHERE host = $1',
      [streamHost],
    );
    return rows.map((row) => row.accepted);
  }

  it('answers 200 with its summary, and its events are stored once', async () => {
    const lines = [failedPassword('web-07', 60, 'alice'), failedPassword('web-07', 59, 'bob')];
    const res = await ingest(`source=linux_auth&host=${FULL}&ack=stored`, lines).expect(200);
    expect(ingestSummarySchema.parse(res.body)).toMatchObject({ accepted: 2, rejected: 0 });
    expect(await users('web-07')).toEqual(['alice', 'bob']);
    // The server hears of it; the stream exists without this request's numbers.
    expect(background.map(([err, work]) => [work, (err as { code?: unknown }).code])).toEqual([
      ['stream-counters', '53100'],
    ]);
    expect(await accepted(FULL)).toEqual(['0']);
  });

  it('counts the requests of other streams as before', async () => {
    const heard = background.length;
    const lines = [failedPassword('web-08', 30, 'carol')];
    await ingest('source=linux_auth&host=counters-ok&ack=stored', lines).expect(200);
    expect(await users('web-08')).toEqual(['carol']);
    expect(await accepted('counters-ok')).toEqual(['1']);
    expect(background).toHaveLength(heard);
  });
});
