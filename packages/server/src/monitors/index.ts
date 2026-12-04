/**
 * Monitors (S14, ARCHITECTURE §7.1): checks on Centinela's own inputs that raise `system`
 * alerts through the alert sink, like rules do. They read the wall clock, unlike the
 * detection engine: a silence is the absence of events, which event time cannot measure.
 * So they are outside the engine and outside its determinism guarantee, and tests run
 * them with an injected clock.
 *
 * A monitor must not take Centinela's own absence for a host's: the runner raises nothing
 * until its runs have followed each other for `MONITOR_GRACE_MS` since it started, since
 * a gap between two runs or since a run failed (S14-R09).
 */
import type { MonitorMeta } from '@centinela/shared';
import type { Pool } from 'pg';
import { hostStates } from '../db/hosts.js';
import type { AlertPublisher, AlertSink } from '../pipeline/types.js';
import { HOST_SILENT, silentHostCandidates } from './host-silent.js';

export { HOST_SILENT } from './host-silent.js';

export const MONITORS: readonly MonitorMeta[] = [HOST_SILENT];

const BY_ID: ReadonlyMap<string, MonitorMeta> = new Map(MONITORS.map((m) => [m.id, m]));

export function monitorMeta(id: string): MonitorMeta | undefined {
  return BY_ID.get(id);
}

/** How often the monitors run. */
export const MONITOR_INTERVAL_MS = 60_000;

/**
 * How long the monitors must have run without a break before they raise anything
 * (S14-R09). While Centinela is stopped, its database is down or its machine is suspended,
 * hosts cannot deliver: their shippers keep the logs and try again, Fluent Bit after a
 * wait of up to 2,000 seconds (its `scheduler.cap`). Without this wait the first run
 * after an outage would call every host silent for Centinela's own silence. 45 minutes
 * covers that longest wait with room for the delivery itself.
 */
export const MONITOR_GRACE_MS = 45 * 60_000;

/**
 * Two runs further apart than this were not consecutive: the process was suspended with
 * its machine, or the clock jumped ahead. The wait starts again, as after a restart.
 */
export const MONITOR_MAX_GAP_MS = 5 * MONITOR_INTERVAL_MS;

export interface MonitorRunner {
  /** Run every monitor once; returns the alerts created. */
  runOnce(): Promise<number>;
  /** Run every `intervalMs` until stopped. */
  start(): void;
  /** No more runs; settles once a run in progress has finished. */
  stop(): Promise<void>;
}

export interface MonitorRunnerOptions {
  pool: Pool;
  sink: AlertSink;
  publisher?: AlertPublisher;
  now?: () => Date;
  intervalMs?: number;
  /** Default `MONITOR_GRACE_MS`; 0 raises from the first run. */
  graceMs?: number;
  /** Default `MONITOR_MAX_GAP_MS`. */
  maxGapMs?: number;
  onError?: (err: unknown) => void;
  /** Two runs were `gapMs` apart, more than `maxGapMs`: the wait starts again. */
  onGap?: (gapMs: number) => void;
}

/**
 * When each dedup key of a monitor last raised or added to an alert: its alerts' newest
 * `last_seen`, which a monitor sets to the wall clock of the run that raised it.
 */
export async function lastRaised(pool: Pool, monitorId: string): Promise<Map<string, Date>> {
  const { rows } = await pool.query<{ dedup_key: string; last_seen: Date }>(
    `SELECT dedup_key, max(last_seen) AS last_seen FROM alerts
      WHERE rule_id = $1 AND rule_type = 'system' GROUP BY dedup_key`,
    [monitorId],
  );
  return new Map(rows.map((row) => [row.dedup_key, row.last_seen]));
}

export function createMonitorRunner(options: MonitorRunnerOptions): MonitorRunner {
  const now = options.now ?? (() => new Date());
  const graceMs = options.graceMs ?? MONITOR_GRACE_MS;
  const maxGapMs = options.maxGapMs ?? MONITOR_MAX_GAP_MS;
  let timer: NodeJS.Timeout | undefined;
  let running: Promise<number> | undefined;
  /** The clock at the last run, or when the runner was made. */
  let lastRunAt = now().getTime();
  /** How long the runs have followed each other without a break or a failure. */
  let watchedMs = 0;

  /**
   * Count the time since the last run as watched, unless the runs were too far apart. A
   * clock set back adds nothing and takes nothing away.
   */
  function watch(at: Date): void {
    const gapMs = at.getTime() - lastRunAt;
    lastRunAt = at.getTime();
    if (gapMs > maxGapMs) {
      watchedMs = 0;
      options.onGap?.(gapMs);
    } else if (gapMs > 0) {
      watchedMs += gapMs;
    }
  }

  async function check(at: Date): Promise<number> {
    // Read even while waiting: a database that cannot answer starts the wait again.
    const hosts = await hostStates(options.pool, at);
    const raised = await lastRaised(options.pool, HOST_SILENT.id);
    if (watchedMs < graceMs) return 0;
    const candidates = silentHostCandidates(hosts, raised, at);
    if (candidates.length === 0) return 0;
    const { created, updated } = await options.sink.upsert(candidates);
    for (const alert of created) options.publisher?.publish({ type: 'alert.created', alert });
    for (const alert of updated) options.publisher?.publish({ type: 'alert.updated', alert });
    return created.length;
  }

  async function run(): Promise<number> {
    const at = now();
    watch(at);
    try {
      return await check(at);
    } catch (err) {
      // While the database fails, ingest fails with it and hosts cannot deliver either.
      watchedMs = 0;
      throw err;
    }
  }

  // One run at a time: a slow database must not stack runs on top of each other.
  const runOnce = (): Promise<number> => {
    running ??= run().finally(() => {
      running = undefined;
    });
    return running;
  };

  return {
    runOnce,
    start() {
      if (timer !== undefined) return;
      timer = setInterval(() => {
        runOnce().catch((err: unknown) => options.onError?.(err));
      }, options.intervalMs ?? MONITOR_INTERVAL_MS);
      timer.unref();
    },
    async stop() {
      clearInterval(timer);
      timer = undefined;
      await running?.catch(() => undefined);
    },
  };
}
