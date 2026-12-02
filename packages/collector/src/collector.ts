/**
 * The collector (ARCHITECTURE §2.4): listeners → envelope → disk spool → forwarder → the
 * server's ingest API. `main.ts` runs it as a process; tests run it in-process.
 */
import { readFileSync } from 'node:fs';
import type { LoadedConfig } from './config.js';
import { Forwarder } from './forwarder.js';
import {
  newCounters,
  SenderRouter,
  startListener,
  type Arrival,
  type Counters,
  type RunningListener,
} from './listeners.js';
import { silentLogger, type Logger } from './log.js';
import { RateLimiter } from './rate.js';
import { Spool } from './spool.js';

/** How often accepted messages are written to the spool. */
export const SPOOL_FLUSH_MS = 50;
const STATS_INTERVAL_MS = 60_000;

export interface CollectorOptions {
  log?: Logger;
  now?: () => Date;
  /** Every minute by default; 0 turns the periodic line off. */
  statsIntervalMs?: number;
}

export interface Collector {
  start(): Promise<void>;
  /** Stop listening, write what is queued and stop forwarding. Spooled messages stay. */
  stop(): Promise<void>;
  /** Where each listener listens (a configured port 0 is resolved). */
  listeners(): ReadonlyArray<Pick<RunningListener, 'protocol' | 'host' | 'port'>>;
  readonly counters: Counters;
  readonly spool: Spool;
}

/**
 * The envelope the server's `syslog` and `fortigate` parsers read (ARCHITECTURE §4.5):
 * the message as received, and what only the collector knows about it. `hosts` is the
 * sender's list from the configuration: the server rejects a message that names a host
 * outside it (S16-R08). The message is one JSON string among the keys, so nothing a
 * sender writes in it can add a key or change one.
 */
export function envelopeOf(arrival: Arrival): string {
  return JSON.stringify({
    message: arrival.text,
    ...(arrival.sender.product === undefined ? {} : { product: arrival.sender.product }),
    transport: arrival.transport,
    peer: arrival.peer,
    received: arrival.received.toISOString(),
    hosts: arrival.sender.hosts,
  });
}

export function createCollector(loaded: LoadedConfig, options: CollectorOptions = {}): Collector {
  const { config, token } = loaded;
  const log = options.log ?? silentLogger;
  const now = options.now ?? (() => new Date());
  const counters = newCounters();
  const spool = new Spool({
    directory: config.spool.directory,
    maxBytes: config.spool.max_bytes,
    onDrop: (_sender, messages) => {
      counters.spoolDropped += messages;
    },
  });
  const forwarder = new Forwarder({
    url: config.server.url,
    token,
    ca: config.server.ca_file === undefined ? undefined : readFileSync(config.server.ca_file),
    destinations: new Map(
      config.senders.map((sender) => [
        sender.name,
        { source: sender.source, host: sender.host, timezone: sender.timezone },
      ]),
    ),
    spool,
    maxMessages: config.batch.max_messages,
    maxBytes: config.batch.max_bytes,
    idleMs: config.batch.flush_ms,
    log,
    onSent: (_sender, messages, rejected) => {
      counters.sent += messages;
      counters.rejectedByServer += rejected;
    },
    onFailure: () => {
      counters.postFailures += 1;
    },
  });
  const rate = new RateLimiter(() => now().getTime());
  const router = new SenderRouter(config.senders);
  let running: RunningListener[] = [];
  let flushTimer: NodeJS.Timeout | undefined;
  let statsTimer: NodeJS.Timeout | undefined;

  const flush = () => {
    try {
      spool.flush();
    } catch (err) {
      log.error('could not write the spool; messages wait in memory', { error: String(err) });
    }
  };
  const logStats = () => log.info('collector stats', { ...counters, spool: spool.stats() });

  return {
    counters,
    spool,
    listeners: () => running.map(({ protocol, host, port }) => ({ protocol, host, port })),
    async start() {
      spool.open(config.senders.map((sender) => sender.name));
      const waiting = spool.stats();
      if (waiting.messages > 0) log.info('spool has messages from before', { ...waiting });
      try {
        for (const listener of config.listeners) {
          running.push(
            await startListener(listener, {
              router,
              limits: config.limits,
              rate,
              counters,
              log,
              now,
              onMessage: (arrival) => {
                try {
                  if (spool.append(arrival.sender.name, envelopeOf(arrival))) counters.spooled += 1;
                } catch (err) {
                  // The disk failed while older messages were dropped to make room. Thrown
                  // from a socket's handler, this would end the process (S16-R04).
                  counters.spoolDropped += 1;
                  log.error('could not make room in the spool; a message was dropped', {
                    error: String(err),
                  });
                }
              },
            }),
          );
        }
      } catch (err) {
        await Promise.all(running.map((listener) => listener.close()));
        running = [];
        throw err;
      }
      flushTimer = setInterval(flush, SPOOL_FLUSH_MS);
      forwarder.start();
      const interval = options.statsIntervalMs ?? STATS_INTERVAL_MS;
      if (interval > 0) statsTimer = setInterval(logStats, interval);
      for (const { protocol, host, port } of running) {
        log.info('listening', { protocol, host, port });
      }
    },
    async stop() {
      await Promise.all(running.map((listener) => listener.close()));
      running = [];
      clearInterval(flushTimer);
      clearInterval(statsTimer);
      flush();
      await forwarder.stop();
      logStats();
    },
  };
}
