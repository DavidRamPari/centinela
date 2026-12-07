/**
 * Ingest orchestrator (ARCHITECTURE §2.3, §6.2, §6.3). Per batch of up to 1,000 lines:
 * parse → reject timestamps that cannot be stored or lie too far in the future → assign
 * UUIDv7 ids and ingestedAt →
 * store, and reject the lines of the events the database refuses (S16-R09) → hand the
 * stored ones to the reorder buffer → evaluate what the buffer releases (detect → upsert
 * alerts → publish). Events wait in the buffer until the horizon passes them, so several
 * machines sending at once are evaluated in the order things happened.
 *
 * Every operation that touches the detector or the buffer (ingest calls, idle release,
 * drain, checkpoint, restore) runs on one queue, one at a time.
 *
 * The wall clock appears in three places and never in a rule: `ingestedAt` (record
 * keeping), the receive time that bounds timestamps from the future, and the idle timer
 * that decides when to stop waiting for older events.
 */
import { performance } from 'node:perf_hooks';
import type { Alert, NormalizedEvent } from '@centinela/shared';
import { v7 as uuidv7 } from 'uuid';
import { z } from 'zod';
import { ReorderBuffer, type Buffered } from './reorder.js';
import type {
  AlertCandidate,
  AlertPublisher,
  AlertSink,
  CheckpointStore,
  Detector,
  EventReader,
  EventStore,
  IngestContext,
  IngestSummary,
  ParserRegistry,
  StreamRegistry,
} from './types.js';

export const BATCH_SIZE = 1000;
export const MAX_REJECTION_SAMPLES = 20;

/** Defaults of `REORDER_WINDOW_SECONDS`, `REORDER_IDLE_MS` and `REORDER_MAX_EVENTS`. */
export const DEFAULT_REORDER_WINDOW_MS = 10_000;
export const DEFAULT_REORDER_IDLE_MS = 5_000;
export const DEFAULT_REORDER_MAX_EVENTS = 100_000;
/** Default of `MAX_FUTURE_SKEW_SECONDS`: the day RFC 3164 timestamps already tolerate. */
export const DEFAULT_MAX_FUTURE_SKEW_MS = 24 * 60 * 60 * 1000;
/** Events read per query when the detector catches up after a restart. */
export const RECOVERY_PAGE_SIZE = 1000;

export const FUTURE_TIMESTAMP_REASON = 'timestamp too far in the future';
export const INVALID_TIMESTAMP_REASON = 'invalid timestamp';
/** A parsed event names a host its token may not send for (S11, `IngestContext.acceptsHost`). */
export const HOST_NOT_ALLOWED_REASON = 'host not allowed for this token';
/** Alerts kept for a later write when writing them fails (S11, S12-R08); past it, the oldest go. */
export const MAX_HELD_ALERTS = 10_000;

/**
 * SQLSTATE classes in which PostgreSQL refuses the data itself, with its name for each:
 * data exception (22: an invalid value, an untranslatable character), integrity constraint
 * violation (23) and program limit exceeded (54: a value too large for an index).
 */
const DATA_ERROR_CLASSES: ReadonlyMap<string, string> = new Map([
  ['22', 'data exception'],
  ['23', 'integrity constraint violation'],
  ['54', 'program limit exceeded'],
]);

/** The SQLSTATE of an error PostgreSQL answered with; undefined for any other error. */
function sqlStateOf(err: unknown): string | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const { code, severity } = err as { code?: unknown; severity?: unknown };
  const fromDatabase =
    typeof severity === 'string' && typeof code === 'string' && /^[0-9A-Z]{5}$/.test(code);
  return fromDatabase ? code : undefined;
}

/**
 * Whether a failed write is worth repeating with the same data: everything but PostgreSQL
 * refusing the data itself. A dropped connection, a pool timeout, a deadlock, a read-only
 * standby during a failover, a lock timeout or a refused password say nothing about the
 * data, which is written once the database is back (S11-R02). Alert writes (S11) and event
 * writes (S16-R09) decide with it.
 */
export function isTransientWriteError(err: unknown): boolean {
  const code = sqlStateOf(err);
  return code === undefined || !DATA_ERROR_CLASSES.has(code.slice(0, 2));
}

/**
 * The reason a line is rejected with when the database refuses its event (S16-R09):
 * PostgreSQL's name for the class of the error and its SQLSTATE. Never its message, which
 * can quote the value it refuses, and that value is the sender's text.
 */
export function eventRefusedReason(err: unknown): string {
  const code = sqlStateOf(err);
  const name = code === undefined ? undefined : DATA_ERROR_CLASSES.get(code.slice(0, 2));
  return name === undefined
    ? 'refused by the database'
    : `refused by the database: ${name} (SQLSTATE ${code})`;
}

/** What `onEventWriteError` hears when the database refused events of a batch. */
export interface EventWriteFailure {
  /** What the database answered for the first of them. */
  error: unknown;
  /** The rejected lines, with the reason each is reported with. */
  refused: Array<{ line: number; reason: string }>;
}

/** What `onAlertWriteError` hears after a failed write. */
export interface AlertWriteFailure {
  error: unknown;
  /** Alerts waiting for the next write, oldest first. */
  held: number;
  /** Alerts given up: the database refuses them, or more than `MAX_HELD_ALERTS` waited. */
  dropped: Array<{ ruleId: string; dedupKey: string }>;
}

/** Alerts could not be written and are still waiting (thrown by `drain()`). */
export class AlertWriteError extends Error {
  constructor(
    readonly held: number,
    override readonly cause: unknown,
  ) {
    super(`${held} alert(s) could not be written`);
    this.name = 'AlertWriteError';
  }
}
/**
 * The earliest event time that is stored. JavaScript reads `0000-06-01T00:00:00Z` as a
 * date; PostgreSQL has no year 0 and refuses it, which would fail the insert of the whole
 * batch and with it the call.
 */
export const MIN_EVENT_TIME_MS = Date.parse('0001-01-01T00:00:00Z');

/** Version of the saved state; a checkpoint with another version is not restored. */
export const SNAPSHOT_VERSION = 1;

/**
 * A detection time in a saved state. The state is input: a number no `Date` can hold
 * would make the detector throw when it dates the event, in the middle of an ingest call.
 */
const MAX_DATE_MS = 8_640_000_000_000_000;
const savedTimeSchema = z.number().min(-MAX_DATE_MS).max(MAX_DATE_MS);

const orderKeySchema = z.object({
  time: savedTimeSchema,
  host: z.string(),
  source: z.string(),
  id: z.string(),
});

/** What `checkpoint()` saves: the detector's own snapshot and the buffer's. */
export const pipelineSnapshotSchema = z.object({
  engine: z.unknown(),
  buffer: z.object({
    newest: savedTimeSchema.nullable(),
    lastReleased: orderKeySchema.nullable(),
    events: z.array(z.object({ id: z.string(), time: savedTimeSchema })),
  }),
});
export type PipelineSnapshot = z.infer<typeof pipelineSnapshotSchema>;

export interface PipelineComponents {
  parsers: ParserRegistry;
  eventStore: EventStore;
  detector: Detector;
  alertSink: AlertSink;
  publisher: AlertPublisher;
  /** Delivery streams: provenance of every event and counters per stream. */
  streams?: StreamRegistry;
  /** Where the detector's state is saved; only the server passes one. */
  checkpoints?: CheckpointStore;
  /** Reads stored events back when restoring a checkpoint. */
  eventReader?: EventReader;
}

export interface RestoreSummary {
  /** A saved state was found and loaded. */
  restored: boolean;
  /** Correlation rules whose windows were restored, and dropped because the rule changed. */
  rules: { restored: number; dropped: number };
  /** Events put back into the reorder buffer. */
  buffered: number;
  /** Events stored after the checkpoint and handed to the buffer again. */
  replayed: number;
  /** Why a saved state was ignored, if it was. */
  ignored?: string;
}

export interface PipelineStats {
  /** Events waiting in the reorder buffer. */
  buffered: number;
  evaluated: number;
  /** Events evaluated out of order because they arrived behind the last released one. */
  late: number;
  /** Events released before the horizon because the buffer was full. */
  early: number;
  /** Alerts waiting to be written after a failed write (S12-R08). */
  heldAlerts: number;
}

export interface Pipeline {
  readonly components: PipelineComponents;
  /**
   * Run lines through the pipeline. Blank lines are skipped and not counted; a trailing
   * `\r` is removed. Calls are serialized, so concurrent requests never interleave batches
   * inside the detector.
   */
  ingest(
    lines: Iterable<string> | AsyncIterable<string>,
    ctx: IngestContext,
  ): Promise<IngestSummary>;
  /**
   * Evaluate everything still waiting in the reorder buffer (the end of a bounded input).
   * Rejects with `AlertWriteError` when alerts could not be written and are still held.
   */
  drain(): Promise<void>;
  /**
   * Save the detector's state. Resolves to false when there is no checkpoint store,
   * nothing changed since the last save, or alerts are held after a failed write.
   */
  checkpoint(): Promise<boolean>;
  /**
   * Load the saved state and evaluate what was stored after it. Runs once; `ingest` waits
   * for it, so no event is evaluated against a state that is still loading.
   */
  restore(): Promise<RestoreSummary>;
  /** Cancel the idle timer (shutdown and tests). Buffered events stay buffered. */
  stop(): void;
  stats(): PipelineStats;
}

export interface Timers {
  set(callback: () => void, ms: number): unknown;
  clear(handle: unknown): void;
}

const defaultTimers: Timers = {
  set(callback, ms) {
    const handle = setTimeout(callback, ms);
    // A waiting buffer must not keep a command-line run alive.
    handle.unref();
    return handle;
  },
  clear(handle) {
    clearTimeout(handle as NodeJS.Timeout);
  },
};

export interface OrchestratorOptions {
  batchSize?: number;
  /** Wall clock for `ingestedAt` (record keeping only; detection uses event time). */
  now?: () => Date;
  newId?: () => string;
  /**
   * Awaited before every run, before any line is read (for example, loading persisted rule
   * flags into the detector). It must be cheap after its first success.
   */
  prepare?: () => Promise<void>;
  reorder?: {
    /** Default 10 s; 0 evaluates on arrival; `Infinity` holds everything until `drain()`. */
    windowMs?: number;
    /** Default 5 s; `Infinity` never releases on idleness. */
    idleMs?: number;
    /** Default 100,000. */
    maxEvents?: number;
  };
  /** Events dated further ahead of the receive time than this are rejected (default 24 h). */
  maxFutureSkewMs?: number;
  timers?: Timers;
  /**
   * Called when work fails that no request waits for, or that must not fail a call whose
   * events are stored: `work` says which (see `BackgroundWork`).
   */
  onBackgroundError?: (err: unknown, work: BackgroundWork) => void;
  /**
   * Called when writing alerts fails (S12-R08). The alerts are held and written with the
   * next write, in order; an ingest call whose events were stored does not fail for it.
   */
  onAlertWriteError?: (failure: AlertWriteFailure) => void;
  /**
   * Called when the database refused events of a batch for what they are (S16-R09). Their
   * lines are rejected in the summary and the rest of the batch is stored; the server
   * logs the error, which names the index or the constraint that refused them. If it
   * throws, `onBackgroundError` hears that and the call goes on.
   */
  onEventWriteError?: (failure: EventWriteFailure) => void;
}

/**
 * Work whose failure goes to `onBackgroundError` instead of failing an ingest call:
 * - `idle-release`: evaluating buffered events when no call is running (S12);
 * - `alert-publish`: telling the live view of alerts that are written (S11 review);
 * - `event-refusal-report`: telling `onEventWriteError` of refused events, when the rest
 *   of the batch is stored (S16-R17);
 * - `stream-counters`: adding a call's counts to its stream, after its events are stored
 *   (S16-R15). The stream then lacks that call's numbers, as it lacks those of every
 *   call that failed.
 */
export type BackgroundWork =
  'idle-release' | 'alert-publish' | 'event-refusal-report' | 'stream-counters';

/** What the server's log says for each `BackgroundWork` that failed. */
export const BACKGROUND_WORK_FAILED: Readonly<Record<BackgroundWork, string>> = {
  'idle-release': 'evaluating buffered events failed',
  'alert-publish': 'telling the live view of written alerts failed',
  'event-refusal-report': 'reporting the events the database refused failed',
  'stream-counters': "adding a call's counts to its stream failed; its events are stored",
};

interface PendingLine {
  lineNumber: number;
  text: string;
}

/** The counters evaluation adds to; an `IngestSummary` is one. */
interface AlertCounts {
  alertsCreated: number;
  alertsUpdated: number;
}

export function createOrchestrator(
  components: PipelineComponents,
  options: OrchestratorOptions = {},
): Pipeline {
  const batchSize = options.batchSize ?? BATCH_SIZE;
  const now = options.now ?? (() => new Date());
  const newId = options.newId ?? (() => uuidv7());
  const timers = options.timers ?? defaultTimers;
  const idleMs = options.reorder?.idleMs ?? DEFAULT_REORDER_IDLE_MS;
  const maxFutureSkewMs = options.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
  const { parsers, eventStore, detector, alertSink, publisher, streams, checkpoints, eventReader } =
    components;

  const buffer = new ReorderBuffer({
    windowMs: options.reorder?.windowMs ?? DEFAULT_REORDER_WINDOW_MS,
    maxEvents: options.reorder?.maxEvents ?? DEFAULT_REORDER_MAX_EVENTS,
  });
  const totals = { evaluated: 0, late: 0, early: 0 };
  /** Sequence number of the current ingest call (0: events read back at start). */
  let callNumber = 0;
  /** Id of the last event handed to the buffer: the checkpoint's position. */
  let position: string | null = null;
  /** Something changed since the last checkpoint. */
  let dirty = false;
  /** Newest detection time evaluated since the last detector flush. */
  let evaluatedNewest: number | undefined;
  let idleTimer: unknown;
  let stopped = false;

  /**
   * Alerts whose write failed, oldest first (S12-R08). Their events were stored and the
   * detector has counted them, so nothing would raise these alerts again: they are written
   * before any newer one, by the next write, and no checkpoint is saved while they wait.
   */
  let held: AlertCandidate[] = [];
  /** The error of the last failed write, for `drain()`. */
  let heldError: unknown;
  /** Sequence number of the queued task running now, and of the last one a write failed in. */
  let taskSeq = 0;
  let failedInTask = -1;

  /**
   * Count written alerts and publish them. Publishing never throws from here: the alerts
   * are written, so a failure to tell the live view must not look like a failed write,
   * which would write them again (S11 review). The live view shows them on its next load.
   */
  function record(written: { created: Alert[]; updated: Alert[] }, counts: AlertCounts) {
    counts.alertsCreated += written.created.length;
    counts.alertsUpdated += written.updated.length;
    const events = [
      ...written.created.map((alert) => ({ type: 'alert.created' as const, alert })),
      ...written.updated.map((alert) => ({ type: 'alert.updated' as const, alert })),
    ];
    for (const event of events) {
      try {
        publisher.publish(event);
      } catch (err) {
        options.onBackgroundError?.(err, 'alert-publish');
      }
    }
  }

  /**
   * Write the held alerts and then `candidates`, in one transaction. A write that fails
   * does not fail the caller: when the database refuses the data itself, the alerts are
   * written one at a time and those it refuses are dropped, so one bad alert cannot block
   * every later one; anything else is held for the next write.
   */
  async function sinkAndPublish(candidates: AlertCandidate[], counts: AlertCounts) {
    // Held alerts alone are tried once per task: a write that just failed is not repeated
    // within the same request, idle release, drain or checkpoint.
    if (candidates.length === 0 && (held.length === 0 || failedInTask === taskSeq)) return;
    const batch = held.length === 0 ? candidates : [...held, ...candidates];
    held = [];
    try {
      record(await alertSink.upsert(batch), counts);
      heldError = undefined;
      return;
    } catch (err) {
      heldError = err;
      failedInTask = taskSeq;
    }
    const dropped: AlertCandidate[] = [];
    let waiting = batch;
    if (!isTransientWriteError(heldError)) {
      // The database refuses something in the batch for what it is. One at a time, so a
      // candidate it always refuses is dropped instead of blocking every later alert.
      waiting = [];
      if (batch.length === 1) dropped.push(...batch);
      else {
        for (const [index, candidate] of batch.entries()) {
          try {
            record(await alertSink.upsert([candidate]), counts);
          } catch (err) {
            heldError = err;
            if (isTransientWriteError(err)) {
              waiting = batch.slice(index);
              break;
            }
            dropped.push(candidate);
          }
        }
      }
    }
    if (waiting.length > MAX_HELD_ALERTS) {
      dropped.push(...waiting.slice(0, waiting.length - MAX_HELD_ALERTS));
      waiting = waiting.slice(waiting.length - MAX_HELD_ALERTS);
    }
    held = waiting;
    const error = heldError;
    if (held.length === 0) heldError = undefined;
    options.onAlertWriteError?.({
      error,
      held: held.length,
      dropped: dropped.map((candidate) => ({
        ruleId: candidate.rule.id,
        dedupKey: candidate.dedupKey,
      })),
    });
  }

  /** Detect on events that left the buffer, in the order given, and write their alerts. */
  async function evaluate(items: readonly Buffered[], counts: AlertCounts): Promise<void> {
    if (items.length === 0) return;
    const candidates: AlertCandidate[] = [];
    for (const item of items) {
      for (const candidate of detector.process(item.event, item.time)) candidates.push(candidate);
      if (evaluatedNewest === undefined || item.time > evaluatedNewest) evaluatedNewest = item.time;
    }
    totals.evaluated += items.length;
    dirty = true;
    await sinkAndPublish(candidates, counts);
  }

  /** Let the detector drop expired state at the newest time evaluated since the last flush. */
  async function flushDetector(counts: AlertCounts): Promise<void> {
    if (evaluatedNewest === undefined) return;
    const at = new Date(evaluatedNewest);
    evaluatedNewest = undefined;
    await sinkAndPublish(detector.flush(at), counts);
  }

  /** Hand stored events to the buffer and evaluate what it gives back: late ones first. */
  async function admit(items: readonly Buffered[], counts: AlertCounts): Promise<Buffered[]> {
    for (const item of items) {
      if (position === null || item.event.id > position) position = item.event.id;
    }
    const { late, released, early } = buffer.push(items);
    totals.late += late.length;
    totals.early += early;
    dirty = true;
    await evaluate(late, counts);
    await evaluate(released, counts);
    return late;
  }

  function reject(summary: IngestSummary, lineNumber: number, reason: string) {
    summary.rejected += 1;
    if (summary.rejections.length < MAX_REJECTION_SAMPLES) {
      summary.rejections.push({ line: lineNumber, reason });
    }
  }

  /** Counters of one ingest call beyond what the summary holds. */
  interface CallState {
    call: number;
    streamId: string | null;
    /** Newest detection time accepted in the call. */
    newest: number | undefined;
    /** Newest event time accepted in the call (for the stream's last signal). */
    newestEventTime: number | undefined;
  }

  async function processBatch(
    batch: PendingLine[],
    ctx: IngestContext,
    summary: IngestSummary,
    state: CallState,
  ): Promise<void> {
    const parser = parsers.get(ctx.source);
    const ingestedAt = now().toISOString();
    const receivedAt = ctx.receivedAt.getTime();
    /** The batch's rejected lines, in line order until the database adds its own. */
    const rejected: Array<{ line: number; reason: string }> = [];
    const parsed: Array<{ item: Buffered; line: number; eventTime: number }> = [];
    for (const { lineNumber, text } of batch) {
      if (!parser) {
        rejected.push({ line: lineNumber, reason: 'unknown source' });
        continue;
      }
      let result;
      try {
        result = parser.parse(text, ctx);
      } catch {
        rejected.push({ line: lineNumber, reason: 'parser error' });
        continue;
      }
      if (!result.ok) {
        rejected.push({ line: lineNumber, reason: result.reason });
        continue;
      }
      if (ctx.acceptsHost !== undefined && !ctx.acceptsHost(result.event.host)) {
        rejected.push({ line: lineNumber, reason: HOST_NOT_ALLOWED_REASON });
        continue;
      }
      const eventTime = Date.parse(result.event.ts);
      if (Number.isNaN(eventTime) || eventTime < MIN_EVENT_TIME_MS) {
        rejected.push({ line: lineNumber, reason: INVALID_TIMESTAMP_REASON });
        continue;
      }
      if (eventTime - receivedAt > maxFutureSkewMs) {
        rejected.push({ line: lineNumber, reason: FUTURE_TIMESTAMP_REASON });
        continue;
      }
      const event: NormalizedEvent = { ...result.event, id: newId(), ingestedAt };
      // An event cannot have happened after it was received: detection never runs on a
      // time ahead of the server's clock, whatever the log line claims.
      const item = { event, time: Math.min(eventTime, receivedAt), call: state.call };
      parsed.push({ item, line: lineNumber, eventTime });
    }

    let kept = parsed;
    if (parsed.length > 0) {
      // Array.prototype.sort is stable, so equal timestamps keep their line order.
      const stored = [...parsed].sort((a, b) => a.item.time - b.item.time);
      // A connector stores its events with its position, in one transaction (S17).
      const refused = await (ctx.store ?? eventStore).insertMany(
        stored.map(({ item }) => item.event),
        { streamId: state.streamId },
      );
      if (refused !== undefined && refused.length > 0) {
        // The database refuses these events for what they are, and would refuse them
        // again: their lines are rejected and the rest of the batch goes on (S16-R09).
        // They are not stored, so nothing below, and no restart, ever evaluates them.
        const reasons = new Map(refused.map(({ id, error }) => [id, eventRefusedReason(error)]));
        const lines: EventWriteFailure['refused'] = [];
        kept = [];
        for (const entry of parsed) {
          const reason = reasons.get(entry.item.event.id);
          if (reason === undefined) kept.push(entry);
          else lines.push({ line: entry.line, reason });
        }
        rejected.push(...lines);
        rejected.sort((a, b) => a.line - b.line);
        // Telling of it never fails the call. The rest of the batch is stored by now: a
        // call that failed here would leave those events stored and never evaluated.
        try {
          options.onEventWriteError?.({ error: refused[0]?.error, refused: lines });
        } catch (err) {
          options.onBackgroundError?.(err, 'event-refusal-report');
        }
      }
    }
    for (const { line, reason } of rejected) reject(summary, line, reason);
    if (kept.length === 0) return;

    summary.accepted += kept.length;
    for (const { item, eventTime } of kept) {
      if (state.newest === undefined || item.time > state.newest) state.newest = item.time;
      if (state.newestEventTime === undefined || eventTime > state.newestEventTime) {
        state.newestEventTime = eventTime;
      }
    }

    const late = await admit(
      kept.map(({ item }) => item),
      summary,
    );
    summary.late += late.length;
  }

  async function run(
    lines: Iterable<string> | AsyncIterable<string>,
    ctx: IngestContext,
  ): Promise<IngestSummary> {
    await options.prepare?.();
    await restoreOnce();
    const started = performance.now();
    const summary: IngestSummary = {
      accepted: 0,
      rejected: 0,
      rejections: [],
      alertsCreated: 0,
      alertsUpdated: 0,
      durationMs: 0,
      pending: 0,
      late: 0,
    };
    callNumber += 1;
    const state: CallState = {
      call: callNumber,
      streamId: null,
      newest: undefined,
      newestEventTime: undefined,
    };
    if (streams) {
      state.streamId = await streams.resolve({
        kind: ctx.stream?.kind ?? 'cli',
        tokenId: ctx.stream?.tokenId ?? null,
        source: ctx.source,
        host: ctx.host,
      });
    }

    let batch: PendingLine[] = [];
    let lineNumber = 0;
    const processPending = async () => {
      const current = batch;
      batch = [];
      await processBatch(current, ctx, summary, state);
    };
    for await (const raw of lines) {
      lineNumber += 1;
      const text = raw.endsWith('\r') ? raw.slice(0, -1) : raw;
      if (text.trim() === '') continue;
      batch.push({ lineNumber, text });
      if (batch.length >= batchSize) await processPending();
    }
    if (batch.length > 0) await processPending();

    if ((ctx.ack ?? 'evaluated') === 'evaluated' && state.newest !== undefined) {
      // The caller wants final counts: evaluate everything up to its newest event now.
      await evaluate(buffer.releaseThrough(state.newest), summary);
    } else {
      summary.pending = buffer.countOfCall(state.call);
    }
    await flushDetector(summary);
    // Alerts held after an earlier failed write, when this call wrote nothing.
    await sinkAndPublish([], summary);

    if (streams && state.streamId !== null) {
      // Every event of this call is stored and in the buffer by now. A call that failed
      // here would be sent again, and its events stored and evaluated twice (S16-R15).
      try {
        await streams.record(state.streamId, {
          accepted: summary.accepted,
          rejected: summary.rejected,
          late: summary.late,
          lastEventTs: state.newestEventTime === undefined ? null : new Date(state.newestEventTime),
          at: ctx.receivedAt,
        });
      } catch (err) {
        options.onBackgroundError?.(err, 'stream-counters');
      }
    }
    summary.durationMs = Math.round((performance.now() - started) * 100) / 100;
    return summary;
  }

  // ---- idle release ------------------------------------------------------------------

  function armIdleTimer(): void {
    if (idleTimer !== undefined) {
      timers.clear(idleTimer);
      idleTimer = undefined;
    }
    if (stopped || (buffer.size === 0 && held.length === 0) || !Number.isFinite(idleMs)) return;
    idleTimer = timers.set(() => {
      idleTimer = undefined;
      enqueue(async () => {
        // This task waited behind whatever was running when the timer fired. If that was
        // an ingest call, it has armed a new timer by now: batches were still arriving,
        // so the system was not idle and the new timer decides.
        if (stopped || idleTimer !== undefined) return;
        const counts = { alertsCreated: 0, alertsUpdated: 0 };
        await evaluate(buffer.releaseAll(), counts);
        await flushDetector(counts);
        // Alerts held after a failed write are tried again here when nothing else writes.
        await sinkAndPublish([], counts);
        armIdleTimer();
      }).catch((err: unknown) => options.onBackgroundError?.(err, 'idle-release'));
    }, idleMs);
  }

  // ---- checkpoint and restore ----------------------------------------------------------

  async function saveCheckpoint(): Promise<boolean> {
    if (!checkpoints || !dirty) return false;
    // The alerts of held candidates exist nowhere but here. The last checkpoint is still
    // before the events that raised them, so after a restart they are evaluated again.
    if (held.length > 0) await sinkAndPublish([], { alertsCreated: 0, alertsUpdated: 0 });
    if (held.length > 0) return false;
    const snapshot: PipelineSnapshot = {
      engine: detector.snapshot?.() ?? null,
      buffer: buffer.snapshot(),
    };
    await checkpoints.save({ position, version: SNAPSHOT_VERSION, state: snapshot });
    dirty = false;
    return true;
  }

  let restoring: Promise<RestoreSummary> | undefined;
  /** The detector's state before anything was restored into it. */
  let pristine: unknown;

  /**
   * Forget what a restore that failed half way left behind. The next attempt reads the
   * same checkpoint and the same events again; on top of what this one already put into
   * the buffer and the detector, they would be evaluated twice.
   */
  function forgetRestore(): void {
    buffer.restore({ newest: null, lastReleased: null, items: [] });
    evaluatedNewest = undefined;
    if (pristine !== undefined && pristine !== null) detector.restore?.(pristine);
  }

  async function loadCheckpoint(): Promise<RestoreSummary> {
    const summary: RestoreSummary = {
      restored: false,
      rules: { restored: 0, dropped: 0 },
      buffered: 0,
      replayed: 0,
    };
    if (!checkpoints || !eventReader) return summary;
    // Stored events are evaluated below. Whoever asked for the restore (a checkpoint on
    // the timer can be the first), the detector needs its persisted rule flags by then.
    await options.prepare?.();
    pristine ??= detector.snapshot?.();
    const saved = await checkpoints.load();
    if (saved === null) {
      // First start on this database: everything already stored was evaluated by whoever
      // stored it. Mark the place, so a crash before the first timed checkpoint only
      // repeats what arrives from now on.
      position = await eventReader.newestId();
      dirty = true;
      await saveCheckpoint();
      return summary;
    }
    position = saved.position;
    const parsed =
      saved.version === SNAPSHOT_VERSION ? pipelineSnapshotSchema.safeParse(saved.state) : null;
    if (parsed === null) {
      summary.ignored = `saved state has version ${saved.version}, this server reads ${SNAPSHOT_VERSION}`;
    } else if (!parsed.success) {
      summary.ignored = 'saved state is malformed';
    } else {
      const snapshot = parsed.data;
      // Reading the buffered events back is the database's work. A failure here says
      // nothing about the saved state, so it is not caught: the restore fails as a whole,
      // the checkpoint stays as it is and the next call tries again.
      const times = new Map(snapshot.buffer.events.map((e) => [e.id, e.time]));
      const items: Buffered[] = [];
      const ids = [...times.keys()];
      for (let start = 0; start < ids.length; start += RECOVERY_PAGE_SIZE) {
        const events = await eventReader.byIds(ids.slice(start, start + RECOVERY_PAGE_SIZE));
        for (const event of events) {
          const time = times.get(event.id);
          if (time !== undefined) items.push({ event, time, call: 0 });
        }
      }
      let usable = true;
      if (snapshot.engine !== null && detector.restore) {
        try {
          // Throws on a snapshot it cannot trust and then leaves the detector as it was.
          summary.rules = detector.restore(snapshot.engine);
        } catch {
          usable = false;
          summary.ignored = 'saved state is malformed';
        }
      }
      if (usable) {
        buffer.restore({
          newest: snapshot.buffer.newest,
          lastReleased: snapshot.buffer.lastReleased,
          items,
        });
        summary.restored = true;
        summary.buffered = items.length;
      }
    }

    // What was stored after the checkpoint: evaluated after it and lost with the process,
    // or stored and never evaluated. Either way it goes through the buffer again.
    const counts = { alertsCreated: 0, alertsUpdated: 0 };
    for (;;) {
      const page = await eventReader.after(position, RECOVERY_PAGE_SIZE);
      if (page.length === 0) break;
      const items: Buffered[] = [];
      for (const event of page) {
        const eventTime = Date.parse(event.ts);
        const received = Date.parse(event.ingestedAt);
        if (Number.isNaN(eventTime)) continue;
        const time = Number.isNaN(received) ? eventTime : Math.min(eventTime, received);
        items.push({ event, time, call: 0 });
      }
      const last = page[page.length - 1];
      await admit(items, counts);
      // `admit` moves the position to the newest id it saw; an unreadable page still advances.
      if (last !== undefined && (position === null || last.id > position)) position = last.id;
      summary.replayed += items.length;
    }
    await flushDetector(counts);
    if (summary.replayed > 0 || summary.ignored !== undefined) {
      dirty = true;
      await saveCheckpoint();
    } else {
      dirty = false;
    }
    armIdleTimer();
    return summary;
  }

  /** Runs inside a queued task. */
  function restoreOnce(): Promise<RestoreSummary> {
    restoring ??= loadCheckpoint().catch((err: unknown) => {
      // Let the next call try again (the database may have been down), from a clean start.
      restoring = undefined;
      forgetRestore();
      throw err;
    });
    return restoring;
  }

  // ---- the queue -----------------------------------------------------------------------

  let queue: Promise<unknown> = Promise.resolve();
  function enqueue<T>(task: () => Promise<T>): Promise<T> {
    const result = queue.then(() => {
      taskSeq += 1;
      return task();
    });
    queue = result.catch(() => undefined);
    return result;
  }

  return {
    components,
    ingest(lines, ctx) {
      return enqueue(async () => {
        try {
          return await run(lines, ctx);
        } finally {
          armIdleTimer();
        }
      });
    },
    drain() {
      return enqueue(async () => {
        const counts = { alertsCreated: 0, alertsUpdated: 0 };
        await evaluate(buffer.releaseAll(), counts);
        await flushDetector(counts);
        await sinkAndPublish([], counts);
        armIdleTimer();
        if (held.length > 0) throw new AlertWriteError(held.length, heldError);
      });
    },
    checkpoint() {
      return enqueue(async () => {
        await restoreOnce();
        return saveCheckpoint();
      });
    },
    restore() {
      return enqueue(async () => {
        await options.prepare?.();
        return restoreOnce();
      });
    },
    stop() {
      stopped = true;
      if (idleTimer !== undefined) {
        timers.clear(idleTimer);
        idleTimer = undefined;
      }
    },
    stats() {
      return { buffered: buffer.size, ...totals, heldAlerts: held.length };
    },
  };
}
