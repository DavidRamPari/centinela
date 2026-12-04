/**
 * `withTransaction` on PostgreSQL when the connection of its transaction is lost
 * (S16-R12). While a client is checked out of the pool nobody listens for its `error`
 * event, and Node ends a process on an `error` event nobody listens for: a restart of
 * PostgreSQL in the middle of a transaction took the server with it. The helper now
 * listens while it holds the client, so the loss fails the call and nothing else.
 */
import pg from 'pg';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { withTransaction } from '../../src/db/sql.js';
import { createTestDatabase, type TestDatabase } from '../helpers/db.js';

describe('withTransaction when its connection is lost (S16-R12)', () => {
  let db: TestDatabase;
  /** A second connection, to end the first one's backend as an administrator would. */
  let admin: pg.Client;
  /** What would have ended the process. */
  const faults: unknown[] = [];
  const record = (fault: unknown) => faults.push(fault);

  beforeAll(async () => {
    db = await createTestDatabase();
    // The server's pool logs the errors of clients it holds (`createPool`).
    db.pool.on('error', () => undefined);
    admin = new pg.Client({ connectionString: db.databaseUrl });
    await admin.connect();
  });
  afterAll(async () => {
    await admin.end();
    await db.cleanup();
  });
  beforeEach(() => {
    faults.length = 0;
    process.on('uncaughtException', record);
  });
  afterEach(() => {
    process.off('uncaughtException', record);
  });

  const backendOf = async (client: pg.PoolClient): Promise<number> => {
    const { rows } = await client.query<{ pid: number }>('SELECT pg_backend_pid() AS pid');
    return rows[0]?.pid ?? 0;
  };
  /** The connection has ended, or two seconds have passed. */
  const ended = (client: pg.PoolClient) =>
    Promise.race([
      new Promise((resolve) => client.once('end', resolve)),
      new Promise((resolve) => setTimeout(resolve, 2000)),
    ]);
  const flags = async (): Promise<string[]> => {
    const { rows } = await db.pool.query<{ rule_id: string }>(
      'SELECT rule_id FROM rule_state ORDER BY rule_id',
    );
    return rows.map((row) => row.rule_id);
  };

  it('fails the call, and not the process, when the connection ends between two statements', async () => {
    const work = withTransaction(db.pool, async (client) => {
      await client.query(`INSERT INTO rule_state (rule_id, enabled) VALUES ('between', true)`);
      await admin.query('SELECT pg_terminate_backend($1)', [await backendOf(client)]);
      // No statement is waiting: only the client's `error` event tells of the loss.
      await ended(client);
      await client.query(`INSERT INTO rule_state (rule_id, enabled) VALUES ('after', true)`);
    });
    await expect(work).rejects.toThrow(/connection/i);
    expect(faults).toEqual([]);
    // PostgreSQL rolled the transaction back with its connection; the pool opens another.
    expect(await flags()).toEqual([]);
  });

  it('fails the call, and not the process, when the connection ends during a statement', async () => {
    const work = withTransaction(db.pool, async (client) => {
      await client.query(`INSERT INTO rule_state (rule_id, enabled) VALUES ('during', true)`);
      const pid = await backendOf(client);
      const sleeping = client.query('SELECT pg_sleep(30)');
      // It can fail before `await sleeping` below: a handler now keeps that failure from
      // being unhandled, and the await still throws it.
      sleeping.catch(() => undefined);
      // Wait until PostgreSQL runs the statement, so it is the one that fails.
      for (;;) {
        const { rows } = await admin.query<{ state: string }>(
          'SELECT state FROM pg_stat_activity WHERE pid = $1',
          [pid],
        );
        if (rows[0]?.state === 'active') break;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      // The two connections answer in either order. Waiting before this one answers makes
      // the statement fail first, the order that left its failure unhandled (S16-R12).
      await admin.query('SELECT pg_terminate_backend($1), pg_sleep(0.2)', [pid]);
      await sleeping;
    });
    await expect(work).rejects.toMatchObject({ code: '57P01' });
    // The rollback finds the connection gone; its `error` event comes with that.
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(faults).toEqual([]);
    expect(await flags()).toEqual([]);
  });

  it('still commits, rolls back and gives the client back when nothing is lost', async () => {
    await expect(
      withTransaction(db.pool, async (client) => {
        await client.query(`INSERT INTO rule_state (rule_id, enabled) VALUES ('kept', true)`);
        return 'done';
      }),
    ).resolves.toBe('done');
    await expect(
      withTransaction(db.pool, async (client) => {
        await client.query(`INSERT INTO rule_state (rule_id, enabled) VALUES ('undone', true)`);
        throw new Error('changed my mind');
      }),
    ).rejects.toThrow('changed my mind');
    expect(await flags()).toEqual(['kept']);
    // Each call gave its client back without a listener left on it.
    expect(db.pool.idleCount).toBe(db.pool.totalCount);
    const client = await db.pool.connect();
    expect(client.listenerCount('error')).toBe(0);
    client.release();
  });
});
