/**
 * The `connectors` table (S17, ARCHITECTURE §8.4): parameterized SQL only (D-002). Rows
 * are read back through zod like any other input; credentials stay sealed bytes here and
 * are opened only by the scheduler and the test route (`secrets.ts`).
 */
import {
  DEFAULT_TENANT_ID,
  connectorErrorCodeSchema,
  connectorKindSchema,
  m365SettingsSchema,
  type ConnectorError,
  type ConnectorErrorCode,
  type ConnectorKind,
  type M365Settings,
} from '@centinela/shared';
import type { Pool, PoolClient } from 'pg';
import { ZodError } from 'zod';
import { toCount } from '../db/sql.js';

export type Queryable = Pool | PoolClient;

export interface StoredConnector {
  id: string;
  kind: ConnectorKind;
  name: string;
  settings: M365Settings;
  /** Sealed (`secrets.ts`); never sent anywhere. */
  credentials: Buffer;
  enabled: boolean;
  /** The kind's own position, as stored; each kind validates it before use. */
  position: unknown;
  lastRunAt: Date | null;
  lastSuccessAt: Date | null;
  lastError: ConnectorError | null;
  failures: number;
  nextRunAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

interface ConnectorRow {
  id: string;
  kind: string;
  name: string;
  settings: unknown;
  credentials: Buffer;
  enabled: boolean;
  position: unknown;
  last_run_at: Date | null;
  last_success_at: Date | null;
  last_error_code: string | null;
  last_error: string | null;
  last_error_at: Date | null;
  failures: number;
  next_run_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

const COLUMNS = `id, kind, name, settings, credentials, enabled, position, last_run_at,
  last_success_at, last_error_code, last_error, last_error_at, failures, next_run_at,
  created_at, updated_at`;

/**
 * A row this version cannot read: its kind or its settings do not validate, because
 * another version wrote them or someone did by hand (S17-R13, S17-R16). It never runs; the
 * API lists it apart and lets it be removed.
 */
export class ConnectorUnreadableError extends Error {
  constructor(readonly connector: { id: string; name: string }) {
    super('this version cannot read the connector as it is stored');
    this.name = 'ConnectorUnreadableError';
  }
}

/** What is shown of a row that cannot be read: what names it, as stored. */
export interface UnreadableRow {
  id: string;
  kind: string;
  name: string;
  updatedAt: Date;
}

/** A connector was deleted while it ran: its position has nowhere to go. */
export class ConnectorGoneError extends Error {
  constructor() {
    super('the connector no longer exists');
    this.name = 'ConnectorGoneError';
  }
}

function lastErrorOf(row: ConnectorRow): ConnectorError | null {
  if (row.last_error_code === null || row.last_error_at === null) return null;
  const code = connectorErrorCodeSchema.safeParse(row.last_error_code);
  return {
    code: code.success ? code.data : 'internal',
    message: row.last_error ?? '',
    at: row.last_error_at.toISOString(),
  };
}

function fromRow(row: ConnectorRow): StoredConnector {
  let kind: ConnectorKind;
  let settings: M365Settings;
  try {
    kind = connectorKindSchema.parse(row.kind);
    settings = m365SettingsSchema.parse(row.settings);
  } catch (err) {
    if (!(err instanceof ZodError)) throw err;
    throw new ConnectorUnreadableError({ id: row.id, name: row.name });
  }
  return {
    id: row.id,
    kind,
    name: row.name,
    settings,
    credentials: row.credentials,
    enabled: row.enabled,
    position: row.position,
    lastRunAt: row.last_run_at,
    lastSuccessAt: row.last_success_at,
    lastError: lastErrorOf(row),
    failures: row.failures,
    nextRunAt: row.next_run_at,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Every connector, by name. A row that cannot be read is listed apart instead of failing
 * the list: it has to be seen to be removed (S17-R16).
 */
export async function listConnectors(
  db: Queryable,
): Promise<{ connectors: StoredConnector[]; unreadable: UnreadableRow[] }> {
  const { rows } = await db.query<ConnectorRow>(
    `SELECT ${COLUMNS} FROM connectors WHERE tenant_id = $1 ORDER BY name`,
    [DEFAULT_TENANT_ID],
  );
  const connectors: StoredConnector[] = [];
  const unreadable: UnreadableRow[] = [];
  for (const row of rows) {
    try {
      connectors.push(fromRow(row));
    } catch (err) {
      if (!(err instanceof ConnectorUnreadableError)) throw err;
      unreadable.push({ id: row.id, kind: row.kind, name: row.name, updatedAt: row.updated_at });
    }
  }
  return { connectors, unreadable };
}

/**
 * What names a connector, read without its settings: enough to remove one whose row
 * cannot be read, and to say in the audit log what was removed.
 */
export async function connectorIdentity(
  db: Queryable,
  id: string,
): Promise<{ id: string; kind: string; name: string } | undefined> {
  const { rows } = await db.query<{ id: string; kind: string; name: string }>(
    'SELECT id, kind, name FROM connectors WHERE tenant_id = $1 AND id = $2',
    [DEFAULT_TENANT_ID, id],
  );
  return rows[0];
}

/** One connector; throws `ConnectorUnreadableError` for a row that cannot be read. */
export async function getConnector(
  db: Queryable,
  id: string,
): Promise<StoredConnector | undefined> {
  const { rows } = await db.query<ConnectorRow>(
    `SELECT ${COLUMNS} FROM connectors WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id],
  );
  const [row] = rows;
  return row === undefined ? undefined : fromRow(row);
}

export async function countConnectors(db: Queryable): Promise<number> {
  const { rows } = await db.query<{ count: string }>(
    'SELECT count(*) AS count FROM connectors WHERE tenant_id = $1',
    [DEFAULT_TENANT_ID],
  );
  return toCount(rows[0]?.count);
}

export async function connectorNameTaken(db: Queryable, name: string): Promise<boolean> {
  const { rows } = await db.query<{ id: string }>(
    'SELECT id FROM connectors WHERE tenant_id = $1 AND name = $2',
    [DEFAULT_TENANT_ID, name],
  );
  return rows.length > 0;
}

export async function insertConnector(
  db: Queryable,
  input: {
    id: string;
    kind: ConnectorKind;
    name: string;
    settings: M365Settings;
    credentials: Buffer;
    at: Date;
  },
): Promise<void> {
  await db.query(
    `INSERT INTO connectors (tenant_id, id, kind, name, settings, credentials, created_at, updated_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $7)`,
    [
      DEFAULT_TENANT_ID,
      input.id,
      input.kind,
      input.name,
      JSON.stringify(input.settings),
      input.credentials,
      input.at,
    ],
  );
}

/**
 * Apply an analyst's change. Any change makes the connector due at once, with its backoff
 * forgotten: a fixed secret or setting should not wait out the failures of the old one.
 */
export async function updateConnector(
  db: Queryable,
  id: string,
  change: { enabled?: boolean; settings?: M365Settings; credentials?: Buffer; at: Date },
): Promise<boolean> {
  const { rowCount } = await db.query(
    `UPDATE connectors
        SET enabled = COALESCE($3, enabled),
            settings = COALESCE($4::jsonb, settings),
            credentials = COALESCE($5, credentials),
            failures = 0,
            next_run_at = NULL,
            updated_at = $6
      WHERE tenant_id = $1 AND id = $2`,
    [
      DEFAULT_TENANT_ID,
      id,
      change.enabled ?? null,
      change.settings === undefined ? null : JSON.stringify(change.settings),
      change.credentials ?? null,
      change.at,
    ],
  );
  return rowCount === 1;
}

export async function deleteConnector(db: Queryable, id: string): Promise<boolean> {
  const { rowCount } = await db.query('DELETE FROM connectors WHERE tenant_id = $1 AND id = $2', [
    DEFAULT_TENANT_ID,
    id,
  ]);
  return rowCount === 1;
}

/**
 * Enabled connectors whose next run is due, the longest waiting first. A next run later
 * than `tooFar` is due too: no wait is that long, so the clock it was set by was ahead of
 * this one (it was set back since), and waiting for it would be waiting for nothing.
 */
export async function dueConnectors(
  db: Queryable,
  now: Date,
  tooFar: Date,
  /** Told of a due row whose kind or settings do not validate; that row is left out. */
  onUnreadable?: (row: { id: string; name: string }) => void,
): Promise<StoredConnector[]> {
  const { rows } = await db.query<ConnectorRow>(
    `SELECT ${COLUMNS} FROM connectors
      WHERE tenant_id = $1 AND enabled
        AND (next_run_at IS NULL OR next_run_at <= $2 OR next_run_at > $3)
      ORDER BY next_run_at NULLS FIRST, name`,
    [DEFAULT_TENANT_ID, now, tooFar],
  );
  const due: StoredConnector[] = [];
  for (const row of rows) {
    // One row another version wrote, or someone by hand, must not keep the scheduler
    // from every other connector (S17-R13).
    try {
      due.push(fromRow(row));
    } catch (err) {
      if (!(err instanceof ConnectorUnreadableError)) throw err;
      onUnreadable?.(err.connector);
    }
  }
  return due;
}

/**
 * Write the position. The connector runs it inside the transaction that stores the events
 * it covers; a connector deleted meanwhile rolls that transaction back.
 */
export async function savePosition(db: Queryable, id: string, position: unknown): Promise<void> {
  const { rowCount } = await db.query(
    'UPDATE connectors SET position = $3 WHERE tenant_id = $1 AND id = $2',
    [DEFAULT_TENANT_ID, id, JSON.stringify(position)],
  );
  if (rowCount !== 1) throw new ConnectorGoneError();
}

export async function recordSuccess(
  db: Queryable,
  id: string,
  run: { at: Date; nextRunAt: Date },
): Promise<void> {
  await db.query(
    `UPDATE connectors
        SET last_run_at = $3, last_success_at = $3, failures = 0, last_error_code = NULL,
            last_error = NULL, last_error_at = NULL, next_run_at = $4
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, run.at, run.nextRunAt],
  );
}

export async function recordFailure(
  db: Queryable,
  id: string,
  run: { at: Date; code: ConnectorErrorCode; message: string; nextRunAt: Date },
): Promise<void> {
  await db.query(
    `UPDATE connectors
        SET last_run_at = $3, failures = failures + 1, last_error_code = $4, last_error = $5,
            last_error_at = $3, next_run_at = $6
      WHERE tenant_id = $1 AND id = $2`,
    [DEFAULT_TENANT_ID, id, run.at, run.code, run.message.slice(0, 500), run.nextRunAt],
  );
}

/**
 * How long the id of a stored record is kept (S17-R15): longer than Microsoft keeps
 * content, seven days, so a record the feed repeats while it can still be read is known.
 */
export const RECORD_MEMORY_MS = 9 * 24 * 60 * 60_000;

/** Which of these record ids (GUIDs in lower case) the connector stored before. */
export async function storedRecordIds(
  db: Queryable,
  connectorId: string,
  ids: readonly string[],
): Promise<Set<string>> {
  if (ids.length === 0) return new Set();
  const { rows } = await db.query<{ record_id: string }>(
    `SELECT record_id FROM connector_records
      WHERE tenant_id = $1 AND connector_id = $2 AND record_id = ANY($3::uuid[])`,
    [DEFAULT_TENANT_ID, connectorId, ids],
  );
  return new Set(rows.map((row) => row.record_id));
}

/**
 * Remember the records a chunk stores. The connector runs it in the chunk's transaction,
 * after the position, so the ids are kept exactly when the events are.
 */
export async function rememberRecords(
  db: Queryable,
  connectorId: string,
  ids: readonly string[],
  at: Date,
): Promise<void> {
  if (ids.length === 0) return;
  await db.query(
    `INSERT INTO connector_records (tenant_id, connector_id, record_id, stored_at)
     SELECT $1, $2, record_id, $4 FROM unnest($3::uuid[]) AS record_id
     ON CONFLICT DO NOTHING`,
    [DEFAULT_TENANT_ID, connectorId, ids, at],
  );
}

/** Forget the records a connector stored before `before`; answers how many. */
export async function forgetRecords(
  db: Queryable,
  connectorId: string,
  before: Date,
): Promise<number> {
  const { rowCount } = await db.query(
    `DELETE FROM connector_records
      WHERE tenant_id = $1 AND connector_id = $2 AND stored_at < $3`,
    [DEFAULT_TENANT_ID, connectorId, before],
  );
  return rowCount ?? 0;
}

/** Events each connector stored, by name, as its delivery streams count them. */
export async function eventsStoredByName(db: Queryable): Promise<Map<string, number>> {
  const { rows } = await db.query<{ host: string; accepted: string }>(
    `SELECT host, sum(accepted) AS accepted FROM ingest_streams
      WHERE tenant_id = $1 AND kind = 'connector' GROUP BY host`,
    [DEFAULT_TENANT_ID],
  );
  return new Map(rows.map((row) => [row.host, toCount(row.accepted)]));
}
