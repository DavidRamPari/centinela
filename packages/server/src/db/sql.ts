/**
 * Small helpers for hand-written, parameterized SQL (D-002). Values always travel as
 * parameters; only fixed SQL fragments written in this folder are concatenated.
 */
import type { Pool, PoolClient } from 'pg';

/** Collects positional parameters: `params.add(value)` returns its placeholder (`$n`). */
export class SqlParams {
  readonly values: unknown[] = [];

  add(value: unknown): string {
    this.values.push(value);
    return `$${this.values.length}`;
  }
}

/** `WHERE a AND b ...`, or an empty string without conditions. */
export function whereClause(conditions: readonly string[]): string {
  return conditions.length === 0 ? '' : `WHERE ${conditions.join(' AND ')}`;
}

/** The loss of a connection reaches the caller through the statement that finds it gone. */
const ignoreClientError = (): void => undefined;

/**
 * Run `fn` inside a transaction on one client; roll back and rethrow on error.
 *
 * A client checked out of the pool has no listener for its `error` event, which pg emits
 * when the connection is lost, and Node ends the process on an `error` event nobody
 * listens for: PostgreSQL restarting in the middle of a transaction took the server down
 * with it (S16-R12). The helper listens for as long as it holds the client. Nothing is
 * hidden by that: the statement in progress, or the next one, rejects, the transaction
 * died with its connection, and the pool discards a client it can no longer query.
 */
export async function withTransaction<T>(
  pool: Pool,
  fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  client.on('error', ignoreClientError);
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => undefined);
    throw err;
  } finally {
    client.off('error', ignoreClientError);
    client.release();
  }
}

/** `count(*)` arrives as a string (bigint); counts here always fit in a JS number. */
export function toCount(value: string | number | null | undefined): number {
  return value === null || value === undefined ? 0 : Number(value);
}
