import { randomBytes } from 'node:crypto';
import type { NormalizedEvent } from '@centinela/shared';
import pg from 'pg';
import { v7 as uuidv7 } from 'uuid';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  createEventStore,
  INSERT_CHUNK_SIZE,
  SMALL_GROUP,
  splitGroup,
} from '../../src/db/events-write.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

function event(i: number, overrides: Partial<NormalizedEvent> = {}): NormalizedEvent {
  return {
    id: uuidv7(),
    ts: new Date(Date.UTC(2026, 9, 21, 3, 12, 0, i)).toISOString(),
    ingestedAt: '2026-10-26T12:00:00.000Z',
    source: 'linux_auth',
    host: 'bastion-01',
    logsources: [{ product: 'linux', service: 'sshd' }],
    category: 'authentication',
    action: 'ssh_login',
    outcome: 'failure',
    user: 'root',
    srcIp: '203.0.113.45',
    srcPort: 40000 + (i % 1000),
    message: `Failed password for root from 203.0.113.45 port ${40000 + (i % 1000)} ssh2`,
    fields: { 'event.action': 'ssh_login', 'source.port': 40000 + (i % 1000), n: i },
    ...overrides,
  };
}

describe('PostgreSQL event store', () => {
  let db: TestDatabase;
  beforeAll(async () => {
    db = await createTestDatabase();
  });
  afterAll(() => db.cleanup());

  it('inserts events with every column and the fields as jsonb', async () => {
    const e = event(1, {
      srcIp: '2001:db8::1',
      message: 'it\'s "quoted" \\ and \' OR 1=1-- <script>',
      fields: { 'event.action': 'ssh_login', nested: 'a"b\\c', flag: true, none: null, n: 1.5 },
    });
    await createEventStore(db.pool).insertMany([e]);
    const { rows } = await db.pool.query<Record<string, unknown>>(
      `SELECT id, ts, ingested_at, source, host, category, action, outcome, user_name,
              host(src_ip) AS src_ip, src_port, message, fields
         FROM events WHERE id = $1`,
      [e.id],
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]).toEqual({
      id: e.id,
      ts: new Date(e.ts),
      ingested_at: new Date(e.ingestedAt),
      source: 'linux_auth',
      host: 'bastion-01',
      category: 'authentication',
      action: 'ssh_login',
      outcome: 'failure',
      user_name: 'root',
      src_ip: '2001:db8::1',
      src_port: e.srcPort,
      message: e.message,
      fields: e.fields,
    });
  });

  it('stores absent user, IP and port as NULL', async () => {
    const e = event(2);
    delete e.user;
    delete e.srcIp;
    delete e.srcPort;
    await createEventStore(db.pool).insertMany([e]);
    const { rows } = await db.pool.query(
      'SELECT user_name, src_ip, src_port FROM events WHERE id = $1',
      [e.id],
    );
    expect(rows[0]).toEqual({ user_name: null, src_ip: null, src_port: null });
  });

  it('writes 2,500 events in three round trips (at most 1,000 per statement)', async () => {
    const pool = db.pool;
    const spy = vi.spyOn(pool, 'query');
    const events = Array.from({ length: 2500 }, (_, i) => event(i, { host: 'bulk-host' }));
    await createEventStore(pool).insertMany(events);
    expect(spy).toHaveBeenCalledTimes(Math.ceil(2500 / INSERT_CHUNK_SIZE));
    spy.mockRestore();
    const { rows } = await pool.query<{ count: string }>(
      "SELECT count(*) FROM events WHERE host = 'bulk-host'",
    );
    expect(Number(rows[0]?.count)).toBe(2500);
  });

  it('does nothing for an empty batch and needs no pool for it', async () => {
    await expect(createEventStore().insertMany([])).resolves.toBeUndefined();
  });

  it('fails clearly without a pool', async () => {
    await expect(createEventStore().insertMany([event(3)])).rejects.toThrow(
      'no database pool configured',
    );
  });
});

/**
 * S16-R09: one event the database can never store failed the insert of its whole batch,
 * and a shipper that sends the batch again failed again, forever. The store now keeps the
 * rest of the batch and returns the events PostgreSQL refuses.
 *
 * Every refusal here is PostgreSQL's own. No parser lets such an event through today (the
 * two that did are S16-R01 and S16-R11), so the test's schema gets what a later migration
 * or a parser bug would bring: a btree index on `message`, which refuses an entry over
 * 2,704 bytes as `events_user_ts_idx` refused long user names, a trigger that fails an
 * insert the way a full disk does, and one that ends the connection of the insert, as a
 * restart of PostgreSQL does.
 */
describe('when PostgreSQL refuses the data of an event (S16-R09)', () => {
  let db: TestDatabase;
  /** Text an index entry cannot hold: random, so it does not compress. */
  const tooLong = () => randomBytes(3000).toString('base64url');
  /** Every statement a client of this process sent since the last test. */
  let querySpy: { mock: { calls: unknown[][] }; mockClear(): unknown; mockRestore(): unknown };
  const statements = () => querySpy.mock.calls.map((call) => String(call[0]));
  const inserts = () => statements().filter((text) => text.includes('INSERT INTO events')).length;

  beforeAll(async () => {
    db = await createTestDatabase();
    await db.pool.query('CREATE INDEX events_message_test_idx ON events (message)');
    await db.pool.query(`
      CREATE FUNCTION fail_like_a_full_disk() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF NEW.action = 'disk_full' THEN
          RAISE EXCEPTION 'could not extend file: No space left on device' USING ERRCODE = '53100';
        END IF;
        RETURN NEW;
      END $$`);
    await db.pool.query(`CREATE TRIGGER fail_like_a_full_disk BEFORE INSERT ON events
      FOR EACH ROW EXECUTE FUNCTION fail_like_a_full_disk()`);
    // A backend may end itself; the sleep is where it notices that it was told to.
    await db.pool.query(`
      CREATE FUNCTION lose_the_connection() RETURNS trigger LANGUAGE plpgsql AS $$
      BEGIN
        IF NEW.action = 'connection_lost' THEN
          PERFORM pg_terminate_backend(pg_backend_pid());
          PERFORM pg_sleep(30);
        END IF;
        RETURN NEW;
      END $$`);
    await db.pool.query(`CREATE TRIGGER lose_the_connection BEFORE INSERT ON events
      FOR EACH ROW EXECUTE FUNCTION lose_the_connection()`);
    // The server's pool logs the errors of clients it holds (`createPool`).
    db.pool.on('error', () => undefined);
    querySpy = vi.spyOn(pg.Client.prototype, 'query');
  });
  afterEach(() => querySpy.mockClear());
  afterAll(async () => {
    querySpy.mockRestore();
    await db.cleanup();
  });

  async function stored(host: string): Promise<number[]> {
    const { rows } = await db.pool.query<{ n: number }>(
      `SELECT (fields->>'n')::int AS n FROM events WHERE host = $1 ORDER BY n`,
      [host],
    );
    return rows.map((row) => row.n);
  }

  it('stores the others and returns the event, with what PostgreSQL said', async () => {
    const events = Array.from({ length: 10 }, (_, i) => event(i, { host: 'one-refused' }));
    const bad = event(3, { host: 'one-refused', message: tooLong() });
    events[3] = bad;
    const refused = await createEventStore(db.pool).insertMany(events);
    expect(refused).toMatchObject([{ id: bad.id, error: { code: '54000' } }]);
    expect(await stored('one-refused')).toEqual([0, 1, 2, 4, 5, 6, 7, 8, 9]);
  });

  it('refuses text jsonb does not take, and a second event with the id of the first', async () => {
    const half = event(1, { host: 'other-classes', fields: { n: 1, msgid: 'x\ud83d' } });
    const first = event(2, { host: 'other-classes' });
    const again = event(3, { host: 'other-classes', id: first.id });
    const refused = await createEventStore(db.pool).insertMany([half, first, again]);
    expect(refused).toMatchObject([
      { id: half.id, error: { code: '22P02' } },
      { id: again.id, error: { code: '23505' } },
    ]);
    expect(await stored('other-classes')).toEqual([2]);
  });

  it('stays on one statement per chunk when nothing is refused', async () => {
    const events = Array.from({ length: 1000 }, (_, i) => event(i, { host: 'fast-path' }));
    expect(await createEventStore(db.pool).insertMany(events)).toBeUndefined();
    expect(inserts()).toBe(1);
    expect(statements()).not.toContain('BEGIN');
  });

  it('finds one refused event among a thousand in about twenty statements', async () => {
    const events = Array.from({ length: 1000 }, (_, i) => event(i, { host: 'one-in-1000' }));
    const bad = event(617, { host: 'one-in-1000', message: tooLong() });
    events[617] = bad;
    const refused = await createEventStore(db.pool).insertMany(events);
    expect(refused?.map((r) => r.id)).toEqual([bad.id]);
    expect((await stored('one-in-1000')).length).toBe(999);
    // The chunk, then a refused group and its stored sibling at each of seven halvings,
    // then the last group one event at a time: 23 statements.
    expect(inserts()).toBeLessThanOrEqual(1 + 2 * 7 + SMALL_GROUP);
  });

  it('spends little more than one statement on each event when every one is refused', async () => {
    // A hostile chunk: the cost must grow with its size, not with its square.
    const events = Array.from({ length: 1000 }, (_, i) =>
      event(i, { host: 'all-refused', fields: { n: i, half: '\udc00' } }),
    );
    const started = performance.now();
    const refused = await createEventStore(db.pool).insertMany(events);
    expect(refused?.map((r) => r.id)).toEqual(events.map((e) => e.id));
    expect(await stored('all-refused')).toEqual([]);
    // 1,255: the chunk, 254 groups down to eight events, and each event once.
    expect(inserts()).toBeLessThanOrEqual(1300);
    expect(performance.now() - started).toBeLessThan(15_000);
  }, 30_000);

  it('spends no more on one refused event in every eight than on a chunk refused whole', async () => {
    // The pattern that defeats halving: every group down to the last holds a refused event.
    const events = Array.from({ length: 1000 }, (_, i) =>
      event(i, { host: 'every-eighth', ...(i % 8 === 7 ? { message: tooLong() } : {}) }),
    );
    const refused = await createEventStore(db.pool).insertMany(events);
    expect(refused?.map((r) => r.id)).toEqual(
      events.filter((_, i) => i % 8 === 7).map((e) => e.id),
    );
    expect((await stored('every-eighth')).length).toBe(875);
    // The chunk, its 254 groups and each event once at most: 1,255 for any chunk.
    expect(inserts()).toBeLessThanOrEqual(1255);
    expect(inserts()).toBeGreaterThan(1000);
  }, 30_000);

  it('stores nothing when another error follows a refused event, and throws it', async () => {
    const events = Array.from({ length: 17 }, (_, i) => event(i, { host: 'not-the-data' }));
    events[5] = event(5, { host: 'not-the-data', message: tooLong() });
    events[11] = event(11, { host: 'not-the-data', action: 'disk_full' });
    // The refused event comes first, so the groups before the full disk were stored inside
    // the transaction by the time it fails.
    await expect(createEventStore(db.pool).insertMany(events)).rejects.toMatchObject({
      code: '53100',
    });
    expect(await stored('not-the-data')).toEqual([]);
    expect(statements()).toContain('ROLLBACK');
  });

  it('fails the call, stores nothing and keeps the process when the connection is lost during the search (S16-R12)', async () => {
    const events = Array.from({ length: 17 }, (_, i) => event(i, { host: 'lost-connection' }));
    const bad = event(5, { host: 'lost-connection', message: tooLong() });
    events[5] = bad;
    events[11] = event(11, { host: 'lost-connection', action: 'connection_lost' });
    // What would have ended the process: an `error` event of the transaction's client.
    const faults: unknown[] = [];
    const record = (fault: unknown) => faults.push(fault);
    process.on('uncaughtException', record);
    try {
      // The refused event comes first and starts the search, so the connection is lost
      // inside the transaction, with the groups before it already stored there.
      await expect(createEventStore(db.pool).insertMany(events)).rejects.toMatchObject({
        code: '57P01',
      });
      // The rollback finds the connection gone; its `error` event comes with that.
      await new Promise((resolve) => setTimeout(resolve, 200));
      expect(faults).toEqual([]);
    } finally {
      process.off('uncaughtException', record);
    }
    expect(statements()).toContain('BEGIN');
    expect(await stored('lost-connection')).toEqual([]);

    // PostgreSQL is back and the shipper sends the batch again, over a new connection:
    // every event is stored once and the refused one is refused again.
    await db.pool.query('DROP TRIGGER lose_the_connection ON events');
    const refused = await createEventStore(db.pool).insertMany(events);
    expect(refused?.map((r) => r.id)).toEqual([bad.id]);
    expect(await stored('lost-connection')).toEqual(
      Array.from({ length: 17 }, (_, i) => i).filter((i) => i !== 5),
    );
  });

  it('does not look for a refused event after an error that is not about the data', async () => {
    const events = [event(1, { host: 'full-disk' }), event(2, { host: 'full-disk' })];
    events[1] = event(2, { host: 'full-disk', action: 'disk_full' });
    await expect(createEventStore(db.pool).insertMany(events)).rejects.toMatchObject({
      code: '53100',
    });
    expect(inserts()).toBe(1);
    expect(await stored('full-disk')).toEqual([]);
  });

  it('splits a refused group in halves, and a small one into its events', () => {
    expect(splitGroup([1, 2, 3, 4, 5, 6, 7, 8, 9]).map((part) => part.length)).toEqual([5, 4]);
    expect(splitGroup([1, 2, 3])).toEqual([[1], [2], [3]]);
    expect(splitGroup(Array.from({ length: SMALL_GROUP }, (_, i) => i))).toHaveLength(SMALL_GROUP);
  });
});
