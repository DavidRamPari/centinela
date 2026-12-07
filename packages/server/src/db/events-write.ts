/**
 * PostgreSQL `EventStore` (ARCHITECTURE §2.3, §8). Events are written with one
 * `INSERT ... SELECT FROM unnest(...)` statement per chunk of at most 1,000 events: one
 * round trip per chunk, a fixed number of parameters (one array per column, plus the
 * stream that delivered the chunk) whatever the chunk size, and no SQL built from event
 * content.
 *
 * When PostgreSQL refuses the data of a chunk (a value an index cannot hold, text jsonb
 * does not take), the events it refuses are found and returned and the others are stored
 * (S16-R09): one event the database can never store must not fail its batch, which every
 * shipper would then send again without end. The chunk is stored again in one transaction,
 * as a group behind a savepoint; a group PostgreSQL refuses is rolled back and stored as
 * two halves, and so on down to the events it refuses on their own. Any other error (a
 * lost connection, a deadlock, a full disk) rolls the transaction back and is thrown, so
 * a chunk is stored without its refused events or not at all.
 */
import type { NormalizedEvent } from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { isTransientWriteError } from '../pipeline/orchestrator.js';
import type { EventStore, RefusedEvent } from '../pipeline/types.js';
import { withTransaction } from './sql.js';

/** Events per INSERT statement (ARCHITECTURE §12: at most one round trip per 1,000). */
export const INSERT_CHUNK_SIZE = 1000;

const INSERT_EVENTS = `
INSERT INTO events (
  id, ts, ingested_at, source, host, category, action, outcome,
  user_name, src_ip, src_port, message, fields, stream_id
)
SELECT u.*, $14::uuid FROM unnest(
  $1::uuid[], $2::timestamptz[], $3::timestamptz[], $4::text[], $5::text[], $6::text[],
  $7::text[], $8::text[], $9::text[], $10::inet[], $11::integer[], $12::text[], $13::jsonb[]
) AS u`;

/** Column arrays for one chunk, in the order of the `unnest` parameters. */
export function toColumns(events: readonly NormalizedEvent[]): unknown[][] {
  const columns: unknown[][] = Array.from({ length: 13 }, () => new Array<unknown>(events.length));
  events.forEach((e, i) => {
    const values = [
      e.id,
      e.ts,
      e.ingestedAt,
      e.source,
      e.host,
      e.category,
      e.action,
      e.outcome,
      e.user ?? null,
      e.srcIp ?? null,
      e.srcPort ?? null,
      e.message,
      JSON.stringify(e.fields),
    ];
    values.forEach((value, column) => {
      (columns[column] as unknown[])[i] = value;
    });
  });
  return columns;
}

/**
 * A refused group of at most this many events is stored one event at a time instead of
 * in halves. Halving finds one refused event among a thousand in about twenty statements;
 * at the bottom it only adds statements, and a chunk in which every event is refused
 * would take two per event instead of little more than one.
 */
export const SMALL_GROUP = 8;

/** The parts a refused group is stored as: halves, or single events for a small one. */
export function splitGroup<T>(group: readonly T[]): T[][] {
  if (group.length <= SMALL_GROUP) return group.map((event) => [event]);
  const half = Math.ceil(group.length / 2);
  return [group.slice(0, half), group.slice(half)];
}

/**
 * Store a group inside the caller's transaction, behind a savepoint. When PostgreSQL
 * refuses its data the group is undone and its parts are stored instead; a single event
 * it refuses is added to `refused`. Any other error is thrown with the savepoint open:
 * the caller rolls the whole transaction back.
 *
 * The work grows with the number of refused events, never with its square: one refused
 * event among 1,000 takes 23 inserts, and 1,000 refused events take 1,255, each a failed
 * statement that stores nothing (`test/db/events-write.test.ts`). The transaction covers
 * one chunk and holds no lock another insert waits for.
 */
async function storeGroup(
  client: PoolClient,
  group: readonly NormalizedEvent[],
  streamId: string | null,
  refused: RefusedEvent[],
): Promise<void> {
  await client.query('SAVEPOINT events_group');
  try {
    await client.query(INSERT_EVENTS, [...toColumns(group), streamId]);
  } catch (err) {
    if (isTransientWriteError(err)) throw err;
    // `ROLLBACK TO` undoes the group and keeps the savepoint; `RELEASE` ends it.
    await client.query('ROLLBACK TO SAVEPOINT events_group; RELEASE SAVEPOINT events_group');
    const [only] = group;
    if (group.length === 1 && only !== undefined) refused.push({ id: only.id, error: err });
    else for (const part of splitGroup(group)) await storeGroup(client, part, streamId, refused);
    return;
  }
  await client.query('RELEASE SAVEPOINT events_group');
}

/**
 * Store events inside the caller's transaction (S17): a connector's position commits with
 * them, or neither does. Returns the events PostgreSQL refuses, which are not stored, as
 * `insertMany` does; any other error is thrown and the caller rolls back.
 */
export async function insertEventsInTransaction(
  client: PoolClient,
  events: readonly NormalizedEvent[],
  streamId: string | null,
): Promise<RefusedEvent[]> {
  const refused: RefusedEvent[] = [];
  for (let start = 0; start < events.length; start += INSERT_CHUNK_SIZE) {
    await storeGroup(client, events.slice(start, start + INSERT_CHUNK_SIZE), streamId, refused);
  }
  return refused;
}

export function createEventStore(pool?: Pool): EventStore {
  return {
    async insertMany(events, meta) {
      if (events.length === 0) return;
      if (!pool) throw new Error('event store: no database pool configured');
      const streamId = meta?.streamId ?? null;
      const refused: RefusedEvent[] = [];
      for (let start = 0; start < events.length; start += INSERT_CHUNK_SIZE) {
        const chunk = events.slice(start, start + INSERT_CHUNK_SIZE);
        try {
          // The fast path: one statement, which stores the chunk or nothing.
          await pool.query(INSERT_EVENTS, [...toColumns(chunk), streamId]);
        } catch (err) {
          if (isTransientWriteError(err)) throw err;
          await withTransaction(pool, async (client) => {
            for (const part of splitGroup(chunk)) await storeGroup(client, part, streamId, refused);
          });
        }
      }
      return refused.length === 0 ? undefined : refused;
    },
  };
}
