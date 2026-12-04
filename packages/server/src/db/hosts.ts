/**
 * Hosts (S14, ARCHITECTURE §8.3): what Centinela observes about each machine, from its
 * delivery streams (`ingest_streams`), joined with what an analyst stated (`hosts`).
 *
 * Uploads and the command line are not the host sending, so their streams are left out:
 * an old file uploaded today must not make a silent machine look alive. Events of the last
 * 24 hours are counted by arrival, through the event id: ids are UUIDv7 and follow the
 * server's clock, so the primary key finds them without reading the rest of the table.
 */
import {
  DEFAULT_SILENT_AFTER_SECONDS,
  DEFAULT_TENANT_ID,
  SOURCE_TYPES,
  type HostStatus,
  type HostSummary,
  type SourceType,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { toCount } from './sql.js';

type Queryable = Pool | PoolClient;

/** The page lists at most this many hosts, by name. */
export const MAX_LISTED_HOSTS = 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

/** The smallest UUIDv7 of a millisecond: every id created from then on sorts after it. */
export function uuidv7LowerBound(ms: number): string {
  const hex = Math.max(0, Math.floor(ms)).toString(16).padStart(12, '0').slice(-12);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-7000-8000-000000000000`;
}

interface HostRow {
  name: string;
  declared: boolean;
  silent_after_seconds: number | null;
  note: string | null;
  sources: string[] | null;
  first_seen_at: Date | null;
  last_seen_at: Date | null;
  last_event_ts: Date | null;
  rejected: string | null;
  events_24h: string | null;
}

/**
 * Declared hosts joined with observed ones. `$1` tenant, `$2` one host's name or null for
 * all, `$3` a limit or null for none and, with `counts`, `$4` the smallest event id of the
 * last 24 hours. Without `counts`, those events are not counted: the monitor, every
 * minute, needs only the last signal.
 */
function hostsSql(counts: boolean): string {
  return `
WITH declared AS (
  SELECT name, silent_after_seconds, note FROM hosts WHERE tenant_id = $1
), observed AS (
  SELECT host,
         array_agg(DISTINCT source ORDER BY source) AS sources,
         min(first_seen_at) AS first_seen_at,
         max(last_seen_at) AS last_seen_at,
         max(last_event_ts) AS last_event_ts,
         sum(rejected) AS rejected
    FROM ingest_streams
   WHERE tenant_id = $1 AND kind NOT IN ('upload', 'cli')
   GROUP BY host
)${
    counts
      ? `, recent AS (
  SELECT s.host, count(*) AS events_24h
    FROM events e
    JOIN ingest_streams s ON s.id = e.stream_id
   WHERE e.id >= $4::uuid AND s.tenant_id = $1 AND s.kind NOT IN ('upload', 'cli')
   GROUP BY s.host
)`
      : ''
  }
SELECT coalesce(d.name, o.host) AS name,
       d.name IS NOT NULL AS declared,
       CASE WHEN d.name IS NULL THEN ${DEFAULT_SILENT_AFTER_SECONDS} ELSE d.silent_after_seconds END
         AS silent_after_seconds,
       d.note,
       o.sources, o.first_seen_at, o.last_seen_at, o.last_event_ts, o.rejected,
       ${counts ? 'r.events_24h' : 'NULL::bigint AS events_24h'}
  FROM declared d
  FULL OUTER JOIN observed o ON o.host = d.name
  ${counts ? 'LEFT JOIN recent r ON r.host = coalesce(d.name, o.host)' : ''}
 WHERE ($2::text IS NULL OR coalesce(d.name, o.host) = $2)
 ORDER BY 1
 LIMIT $3`;
}

const HOSTS_WITH_COUNTS = hostsSql(true);
const HOSTS_WITHOUT_COUNTS = hostsSql(false);

const KNOWN_SOURCES: ReadonlySet<string> = new Set(SOURCE_TYPES);

/** `silent` past the limit, `waiting` before the first signal; null limit: never silent. */
export function hostStatus(
  lastSeenAt: Date | null,
  silentAfterSeconds: number | null,
  now: Date,
): HostStatus {
  if (lastSeenAt === null) return 'waiting';
  if (silentAfterSeconds === null) return 'ok';
  return now.getTime() - lastSeenAt.getTime() > silentAfterSeconds * 1000 ? 'silent' : 'ok';
}

function summary(row: HostRow, now: Date): HostSummary {
  const lag =
    row.last_seen_at !== null && row.last_event_ts !== null
      ? Math.round((row.last_seen_at.getTime() - row.last_event_ts.getTime()) / 1000)
      : null;
  return {
    name: row.name,
    sources: (row.sources ?? []).filter((s): s is SourceType => KNOWN_SOURCES.has(s)),
    firstSeenAt: row.first_seen_at?.toISOString() ?? null,
    lastSeenAt: row.last_seen_at?.toISOString() ?? null,
    lastEventAt: row.last_event_ts?.toISOString() ?? null,
    lagSeconds: lag,
    eventsLast24h: toCount(row.events_24h ?? '0'),
    linesRejected: toCount(row.rejected ?? '0'),
    silentAfterSeconds: row.silent_after_seconds,
    note: row.note,
    declared: row.declared,
    status: hostStatus(row.last_seen_at, row.silent_after_seconds, now),
  };
}

interface HostQuery {
  name: string | null;
  limit: number | null;
  counts: boolean;
}

async function queryHosts(db: Queryable, now: Date, query: HostQuery): Promise<HostSummary[]> {
  const params: unknown[] = [DEFAULT_TENANT_ID, query.name, query.limit];
  const { rows } = query.counts
    ? await db.query<HostRow>(HOSTS_WITH_COUNTS, [
        ...params,
        uuidv7LowerBound(now.getTime() - DAY_MS),
      ])
    : await db.query<HostRow>(HOSTS_WITHOUT_COUNTS, params);
  return rows.map((row) => summary(row, now));
}

/** The hosts page: at most `MAX_LISTED_HOSTS`, by name. */
export function listHosts(db: Queryable, now: Date): Promise<HostSummary[]> {
  return queryHosts(db, now, { name: null, limit: MAX_LISTED_HOSTS, counts: true });
}

/** What the monitor needs to know of a host. */
export type HostState = Pick<HostSummary, 'name' | 'lastSeenAt' | 'silentAfterSeconds' | 'status'>;

/** Every host with its status, without the counts of the last 24 hours (the monitor). */
export async function hostStates(db: Queryable, now: Date): Promise<HostState[]> {
  const hosts = await queryHosts(db, now, { name: null, limit: null, counts: false });
  return hosts.map(({ name, lastSeenAt, silentAfterSeconds, status }) => ({
    name,
    lastSeenAt,
    silentAfterSeconds,
    status,
  }));
}

export async function getHost(
  db: Queryable,
  name: string,
  now: Date,
): Promise<HostSummary | undefined> {
  return (await queryHosts(db, now, { name, limit: 1, counts: true }))[0];
}

/** Add a host an analyst named, if it is not there yet. */
export async function declareHost(client: Queryable, name: string): Promise<void> {
  await client.query(
    `INSERT INTO hosts (tenant_id, name) VALUES ($1, $2) ON CONFLICT (tenant_id, name) DO NOTHING`,
    [DEFAULT_TENANT_ID, name],
  );
}

/** State a limit or a note for a host; a host only seen so far becomes declared. */
export async function updateHost(
  client: Queryable,
  name: string,
  patch: { silentAfterSeconds?: number | null | undefined; note?: string | null | undefined },
): Promise<void> {
  await declareHost(client, name);
  if (patch.silentAfterSeconds !== undefined) {
    await client.query(
      `UPDATE hosts SET silent_after_seconds = $3, updated_at = now() WHERE tenant_id = $1 AND name = $2`,
      [DEFAULT_TENANT_ID, name, patch.silentAfterSeconds],
    );
  }
  if (patch.note !== undefined) {
    await client.query(
      `UPDATE hosts SET note = $3, updated_at = now() WHERE tenant_id = $1 AND name = $2`,
      [DEFAULT_TENANT_ID, name, patch.note],
    );
  }
}
