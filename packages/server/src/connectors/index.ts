/**
 * Connectors (S17, ARCHITECTURE §2.6): sources Centinela polls itself. This module holds
 * the framework: credentials sealed with `CONNECTOR_SECRET_KEY`, the scheduler, and the
 * write that stores a chunk of records with the position that covers it.
 *
 * The scheduler runs on the wall clock, like the monitors and unlike detection: every
 * `intervalMs` it runs each enabled connector whose next run is due, one run per connector
 * at a time. A run that succeeds is due again after the connector's poll interval; one
 * that fails waits one minute, then two, four, and so on up to an hour, or as long as the
 * source's `Retry-After` asks. The network work happens outside the pipeline's queue, which
 * only receives records already fetched, so a source that is slow, throttled or down never
 * holds back the shippers or the rest of the pipeline. Tests inject the clock and the
 * network (`fetch`) and call `runDue()` themselves.
 *
 * Without `CONNECTOR_SECRET_KEY` nothing runs and nothing can be added (`available` is
 * false), and the server says so when it starts.
 */
import { createHash } from 'node:crypto';
import {
  DEFAULT_TENANT_ID,
  m365CredentialsSchema,
  type ConnectorErrorCode,
  type ConnectorKind,
  type ConnectorStatus,
  type ConnectorSummary,
  type ConnectorTestResult,
  type M365Credentials,
} from '@centinela/shared';
import type { Pool } from 'pg';
import { insertEventsInTransaction } from '../db/events-write.js';
import { withTransaction } from '../db/sql.js';
import type { Pipeline } from '../pipeline/orchestrator.js';
import type { EventStore } from '../pipeline/types.js';
import { SourceError, type Fetch } from './http.js';
import { createM365Client } from './m365/client.js';
import { envelopeLine } from './m365/envelope.js';
import { recordKeys, withoutRepeats } from './m365/repeats.js';
import { readPosition, runM365, type AuditRecordJson, type M365Position } from './m365/run.js';
import {
  CredentialsError,
  credentialsKey,
  openCredentials,
  sealCredentials,
  type CredentialsBinding,
} from './secrets.js';
import {
  ConnectorGoneError,
  ConnectorUnreadableError,
  RECORD_MEMORY_MS,
  countConnectors,
  dueConnectors,
  forgetRecords,
  getConnector,
  recordFailure,
  recordSuccess,
  rememberRecords,
  savePosition,
  storedRecordIds,
  type StoredConnector,
} from './store.js';

/** How often the scheduler looks for due connectors. */
export const SCHEDULER_INTERVAL_MS = 15_000;
/** The first wait after a failed run; it doubles with each failure in a row. */
export const BACKOFF_BASE_MS = 60_000;
/** The longest wait after failed runs. */
export const BACKOFF_MAX_MS = 60 * 60_000;

/**
 * No run is ever set further ahead than this: the longest poll interval, backoff and
 * `Retry-After` are an hour. A next run beyond it was written by a clock that has been
 * set back since, and is due now (S17-R02).
 */
export const LONGEST_WAIT_MS = 2 * 60 * 60_000;
/** A difference between this machine's clock and the source's worth a line in the log. */
export const CLOCK_SKEW_WARN_MS = 5 * 60_000;

/** The wait after `failures` failed runs in a row (1 for the first): 1, 2, 4 ... 60 minutes. */
export function backoffMs(failures: number): number {
  const doublings = Math.min(Math.max(failures, 1) - 1, 20);
  return Math.min(BACKOFF_BASE_MS * 2 ** doublings, BACKOFF_MAX_MS);
}

/** The pino-style logger the scheduler reports to; never handed a credential. */
export interface ConnectorLog {
  info(details: Record<string, unknown>, message: string): void;
  warn(details: Record<string, unknown>, message: string): void;
  error(details: Record<string, unknown>, message: string): void;
}

const silent: ConnectorLog = {
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
};

export interface Failure {
  code: ConnectorErrorCode;
  message: string;
  retryAfterMs?: number | undefined;
}

/** The SQLSTATE of an error PostgreSQL answered with. */
function sqlState(err: unknown): string | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const { code, severity } = err as { code?: unknown; severity?: unknown };
  return typeof severity === 'string' && typeof code === 'string' && /^[0-9A-Z]{5}$/.test(code)
    ? code
    : undefined;
}

/**
 * What a failed run or test shows: Centinela's words and checked codes only. An error
 * that is none of the known ones says to read the server's log, where it is logged whole.
 */
export function describeFailure(err: unknown): Failure {
  if (err instanceof SourceError) {
    return { code: err.code, message: err.message, retryAfterMs: err.retryAfterMs };
  }
  if (err instanceof CredentialsError) {
    return {
      code: 'credentials_unreadable',
      message: 'the stored secret cannot be read with this CONNECTOR_SECRET_KEY; enter it again',
    };
  }
  if (err instanceof ConnectorUnreadableError) {
    return {
      code: 'internal',
      message: 'this version cannot read the connector as stored; remove it and add it again',
    };
  }
  const state = sqlState(err);
  if (state !== undefined) {
    return { code: 'storage', message: `storing the records failed (SQLSTATE ${state})` };
  }
  return { code: 'internal', message: 'unexpected error; the server log has the details' };
}

/** The state a connector is shown in (`ConnectorStatus`). */
export function connectorStatus(connector: StoredConnector, available: boolean): ConnectorStatus {
  if (!available) return 'unavailable';
  if (!connector.enabled) return 'disabled';
  if (connector.lastError?.code === 'credentials_unreadable') return 'unavailable';
  if (connector.lastRunAt === null) return 'waiting';
  if (connector.failures > 0)
    return connector.lastError?.code === 'throttled' ? 'throttled' : 'failing';
  return 'ok';
}

/** What the API shows of a connector: never its credentials. */
export function toSummary(
  connector: StoredConnector,
  options: { available: boolean; eventsStored: number },
): ConnectorSummary {
  let position: M365Position | undefined;
  try {
    position = readPosition(connector.position);
  } catch {
    position = undefined;
  }
  return {
    id: connector.id,
    kind: connector.kind,
    name: connector.name,
    enabled: connector.enabled,
    settings: connector.settings,
    status: connectorStatus(connector, options.available),
    lastRunAt: connector.lastRunAt?.toISOString() ?? null,
    lastSuccessAt: connector.lastSuccessAt?.toISOString() ?? null,
    nextRunAt: connector.enabled ? (connector.nextRunAt?.toISOString() ?? null) : null,
    failures: connector.failures,
    lastError: connector.lastError,
    progress: connector.settings.contentTypes.map((contentType) => ({
      contentType,
      readThrough: position?.types[contentType]?.listedTo ?? null,
    })),
    contentLost: position?.lost ?? 0,
    eventsStored: options.eventsStored,
    createdAt: connector.createdAt.toISOString(),
    updatedAt: connector.updatedAt.toISOString(),
  };
}

/** A second test of a connector while one runs. */
export class TestInProgressError extends Error {
  constructor() {
    super('a test of this connector is already running');
    this.name = 'TestInProgressError';
  }
}

export interface ConnectorsOptions {
  pool: Pool;
  pipeline: Pipeline;
  secretKey: Buffer | null;
  /** The network; tests pass recorded pages and never reach Microsoft. */
  fetch?: Fetch;
  now?: () => Date;
  intervalMs?: number;
  log?: ConnectorLog;
  /** Production logs a missing key as an error when connectors exist. */
  isProduction?: boolean;
}

export interface Connectors {
  /** `CONNECTOR_SECRET_KEY` is set: connectors run and can be added. */
  readonly available: boolean;
  /** Seal a connector's credentials for its row; throws without the key. */
  seal(connector: { id: string; kind: ConnectorKind }, credentials: M365Credentials): Buffer;
  /** Ask for a token and the subscriptions with the stored credentials; changes nothing. */
  test(connector: StoredConnector): Promise<ConnectorTestResult>;
  /** Run every due connector once; resolves when those runs end. */
  runDue(): Promise<void>;
  /** Run one connector now, due or not (tests). */
  runNow(id: string): Promise<void>;
  /** Run `runDue` every `intervalMs` until stopped (nothing without the key). */
  start(): Promise<void>;
  /** No more runs; runs in progress are cancelled and awaited. */
  stop(): Promise<void>;
}

function bindingOf(connector: { id: string; kind: ConnectorKind }): CredentialsBinding {
  return { tenantId: DEFAULT_TENANT_ID, connectorId: connector.id, kind: connector.kind };
}

export function createConnectors(options: ConnectorsOptions): Connectors {
  const { pool, pipeline } = options;
  const now = options.now ?? (() => new Date());
  const log = options.log ?? silent;
  const fetchImpl: Fetch = options.fetch ?? ((url, init) => globalThis.fetch(url, init));
  const key = options.secretKey === null ? null : credentialsKey(options.secretKey);
  const running = new Map<string, Promise<void>>();
  const testing = new Set<string>();
  /** Tokens kept between runs, by connector, for the credentials they were issued for. */
  const tokens = new Map<
    string,
    { fingerprint: string; token: { value: string; expiresAt: number } }
  >();
  /** Rows the scheduler could not read and has said so about. */
  const unreadable = new Set<string>();
  const controller = new AbortController();
  let timer: NodeJS.Timeout | undefined;
  let stopping = false;

  function credentialsOf(connector: StoredConnector): M365Credentials {
    if (key === null) throw new SourceError('missing_key', 'CONNECTOR_SECRET_KEY is not set');
    const text = openCredentials(key, connector.credentials, bindingOf(connector));
    let json: unknown;
    try {
      json = JSON.parse(text);
    } catch {
      throw new CredentialsError();
    }
    const parsed = m365CredentialsSchema.safeParse(json);
    if (!parsed.success) throw new CredentialsError();
    return parsed.data;
  }

  /** What a cached token is tied to: the sealed credentials and the application. */
  function fingerprintOf(connector: StoredConnector): string {
    return createHash('sha256')
      .update(connector.credentials)
      .update(`\0${connector.settings.tenantId}\0${connector.settings.clientId}`)
      .digest('hex');
  }

  /**
   * Store a chunk's events and write the position that counts them, in one transaction
   * (S17-04). The pipeline hands the chunk to this call's own store; when no record of the
   * chunk is stored (all rejected, or all stored before), the position is written on its
   * own.
   *
   * Records the connector stored before are left out, here and not in the store, so that
   * detection never sees them either (S17-R15). Their ids are read before the chunk goes
   * to the pipeline and written in the chunk's transaction: one run of a connector at a
   * time is all that writes them, so nothing can come between the two.
   */
  async function ingestChunk(
    connector: StoredConnector,
    records: readonly AuditRecordJson[],
    position: M365Position,
  ): Promise<{ repeats: number }> {
    const known = await storedRecordIds(pool, connector.id, recordKeys(records));
    const chunk = withoutRepeats(records, known);
    const receivedAt = now();
    let stored = false;
    const store: EventStore = {
      async insertMany(events, meta) {
        if (stored) throw new Error('a connector chunk spans more than one pipeline batch');
        stored = true;
        return withTransaction(pool, async (client) => {
          const refused = await insertEventsInTransaction(client, events, meta?.streamId ?? null);
          // The position first: it says so when the connector is gone.
          await savePosition(client, connector.id, position);
          await rememberRecords(client, connector.id, chunk.keys, receivedAt);
          return refused;
        });
      },
    };
    if (chunk.records.length > 0) {
      await pipeline.ingest(
        chunk.records.map((record) => envelopeLine(record, connector.settings.domains)),
        {
          source: 'm365_audit',
          host: connector.name,
          receivedAt,
          timezone: 'UTC',
          stream: { kind: 'connector', tokenId: null },
          ack: 'stored',
          store,
        },
      );
    }
    if (!stored) await savePosition(pool, connector.id, position);
    return { repeats: chunk.repeats };
  }

  /** Enabled, and its next run not in the future, or further in it than any wait goes. */
  function isDue(connector: StoredConnector, at: Date): boolean {
    if (!connector.enabled) return false;
    if (connector.nextRunAt === null) return true;
    const next = connector.nextRunAt.getTime();
    return next <= at.getTime() || next > at.getTime() + LONGEST_WAIT_MS;
  }

  /**
   * One run of a connector. `listed` is the row as the scheduler read it, and it can be
   * older than the end of the connector's last run: the scheduler asks which connectors
   * are due while runs are going, and an answer that arrives after a run ended still
   * carries the position from the middle of it. A run that started from that row would
   * store again what the last one stored after it (S17-R05). So the row is read again
   * here, where this run already holds the connector's place and no other run of it can
   * be writing, and `onlyIfDue` drops the run when the row is not due any more.
   */
  async function run(listed: StoredConnector, onlyIfDue: boolean): Promise<void> {
    const started = now();
    let connector = listed;
    try {
      const current = await getConnector(pool, listed.id);
      if (current === undefined) {
        tokens.delete(listed.id);
        return;
      }
      if (onlyIfDue && !isDue(current, started)) return;
      connector = current;
      const fingerprint = fingerprintOf(connector);
      const kept = tokens.get(connector.id);
      const client = createM365Client({
        settings: connector.settings,
        credentials: credentialsOf(connector),
        fetch: fetchImpl,
        now,
        signal: controller.signal,
        token: kept?.fingerprint === fingerprint ? kept.token : undefined,
      });
      try {
        const stats = await runM365({
          settings: connector.settings,
          position: readPosition(connector.position),
          client,
          now,
          ingestChunk: (records, position) => ingestChunk(connector, records, position),
          savePosition: (position) => savePosition(pool, connector.id, position),
          onGap: (contentType, from, to) =>
            log.warn(
              {
                connector: connector.name,
                contentType,
                from: from.toISOString(),
                to: to.toISOString(),
              },
              'connector content expired before it could be read',
            ),
        });
        const finished = now();
        const theirs = client.serverNow();
        if (
          theirs !== undefined &&
          Math.abs(finished.getTime() - theirs.getTime()) >= CLOCK_SKEW_WARN_MS
        ) {
          // Reading goes by the source's clock and loses nothing (`run.ts`); the rest of
          // Centinela goes by this machine's, so say that it is off.
          log.warn(
            {
              connector: connector.name,
              aheadSeconds: Math.round((finished.getTime() - theirs.getTime()) / 1000),
            },
            "this machine's clock differs from the source's",
          );
        }
        await recordSuccess(pool, connector.id, {
          at: finished,
          nextRunAt: new Date(finished.getTime() + connector.settings.pollSeconds * 1000),
        });
        // An id older than the source keeps content cannot come again (S17-R15). The run
        // succeeded whether or not its old ids could be removed: the next one tries again.
        await forgetRecords(
          pool,
          connector.id,
          new Date(finished.getTime() - RECORD_MEMORY_MS),
        ).catch((forgetErr: unknown) =>
          log.warn(
            { connector: connector.name, err: forgetErr },
            'old record ids were not removed',
          ),
        );
        log.info(
          { connector: connector.name, ...stats, ms: finished.getTime() - started.getTime() },
          'connector run finished',
        );
      } finally {
        const token = client.cachedToken();
        if (token === undefined) tokens.delete(connector.id);
        else tokens.set(connector.id, { fingerprint, token });
      }
    } catch (err) {
      if (err instanceof ConnectorGoneError || (stopping && controller.signal.aborted)) return;
      const failure = describeFailure(err);
      const failures = connector.failures + 1;
      const failed = now();
      const waitMs = failure.retryAfterMs ?? backoffMs(failures);
      await recordFailure(pool, connector.id, {
        at: failed,
        code: failure.code,
        message: failure.message,
        nextRunAt: new Date(failed.getTime() + waitMs),
      }).catch((recordErr: unknown) =>
        log.error({ connector: connector.name, err: recordErr }, 'connector failure not recorded'),
      );
      const details = {
        connector: connector.name,
        code: failure.code,
        reason: failure.message,
        failures,
        waitSeconds: Math.round(waitMs / 1000),
      };
      if (failure.code === 'internal' || failure.code === 'storage') {
        log.error({ ...details, err }, 'connector run failed');
      } else {
        log.warn(details, 'connector run failed');
      }
    }
  }

  /** One run per connector at a time: a run still going is waited for, not doubled. */
  function launch(connector: StoredConnector, onlyIfDue: boolean): Promise<void> {
    const existing = running.get(connector.id);
    if (existing !== undefined) return existing;
    const promise = run(connector, onlyIfDue).finally(() => running.delete(connector.id));
    running.set(connector.id, promise);
    return promise;
  }

  async function runDue(): Promise<void> {
    if (key === null || stopping) return;
    const at = now();
    const due = await dueConnectors(pool, at, new Date(at.getTime() + LONGEST_WAIT_MS), (row) => {
      // Said once for each row, not every fifteen seconds.
      if (unreadable.has(row.id)) return;
      unreadable.add(row.id);
      log.error(
        { connector: row.name, id: row.id },
        'connector skipped: this version cannot read its stored settings',
      );
    });
    await Promise.allSettled(due.map((connector) => launch(connector, true)));
  }

  return {
    available: key !== null,

    seal(connector, credentials) {
      if (key === null) throw new SourceError('missing_key', 'CONNECTOR_SECRET_KEY is not set');
      return sealCredentials(key, JSON.stringify(credentials), bindingOf(connector));
    },

    async test(connector) {
      const checkedAt = now().toISOString();
      if (testing.has(connector.id)) throw new TestInProgressError();
      testing.add(connector.id);
      try {
        const client = createM365Client({
          settings: connector.settings,
          credentials: credentialsOf(connector),
          fetch: fetchImpl,
          now,
          signal: controller.signal,
        });
        await client.token();
        const subscriptions = await client.enabledSubscriptions();
        return { ok: true, error: null, subscriptions, checkedAt };
      } catch (err) {
        const failure = describeFailure(err);
        if (failure.code === 'internal')
          log.error({ connector: connector.name, err }, 'connector test failed');
        return {
          ok: false,
          error: { code: failure.code, message: failure.message, at: checkedAt },
          subscriptions: [],
          checkedAt,
        };
      } finally {
        testing.delete(connector.id);
      }
    },

    runDue,

    async runNow(id) {
      const connector = await getConnector(pool, id);
      if (connector !== undefined) await launch(connector, false);
    },

    async start() {
      if (key === null) {
        const count = await countConnectors(pool).catch(() => 0);
        const details = { variable: 'CONNECTOR_SECRET_KEY', connectors: count };
        const message =
          'connectors are off: CONNECTOR_SECRET_KEY is not set (openssl rand -base64 32)';
        if (options.isProduction === true && count > 0) log.error(details, message);
        else log.warn(details, message);
        return;
      }
      if (timer !== undefined) return;
      timer = setInterval(() => {
        runDue().catch((err: unknown) => log.error({ err }, 'connector scheduler failed'));
      }, options.intervalMs ?? SCHEDULER_INTERVAL_MS);
      timer.unref();
    },

    async stop() {
      stopping = true;
      clearInterval(timer);
      timer = undefined;
      controller.abort();
      await Promise.allSettled([...running.values()]);
    },
  };
}
