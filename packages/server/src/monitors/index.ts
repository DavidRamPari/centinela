/**
 * Monitors (S14, ARCHITECTURE §7.1): checks on Centinela's own inputs that raise `system`
 * alerts through the alert sink, like rules do. They read the wall clock, unlike the
 * detection engine: a silence is the absence of events, which event time cannot measure.
 * So they are outside the engine and outside its determinism guarantee, and tests run
 * them with an injected clock.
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
  onError?: (err: unknown) => void;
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
  let timer: NodeJS.Timeout | undefined;
  let running: Promise<number> | undefined;

  async function run(): Promise<number> {
    const at = now();
    const hosts = await hostStates(options.pool, at);
    const candidates = silentHostCandidates(
      hosts,
      await lastRaised(options.pool, HOST_SILENT.id),
      at,
    );
    if (candidates.length === 0) return 0;
    const { created, updated } = await options.sink.upsert(candidates);
    for (const alert of created) options.publisher?.publish({ type: 'alert.created', alert });
    for (const alert of updated) options.publisher?.publish({ type: 'alert.updated', alert });
    return created.length;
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
