/** Server entry point: configuration, database pool, pipeline, HTTP server, signals. */
import { createApp } from './app.js';
import { isDevPassword } from './auth/password.js';
import { ConfigError, DEV_ADMIN_PASSWORD, loadConfig, type Config } from './config.js';
import { createConnectors } from './connectors/index.js';
import { loadContentPack } from './content/pack.js';
import { createPgAlertSink } from './db/alert-sink.js';
import { createPool } from './db/pool.js';
import { createDetector } from './detection/index.js';
import { loadDotEnv } from './env.js';
import { createLogger } from './logger.js';
import { MONITOR_GRACE_MS, createMonitorRunner } from './monitors/index.js';
import { BACKGROUND_WORK_FAILED, createPipeline } from './pipeline/index.js';
import { createRuleCatalog } from './pipeline/rule-catalog.js';
import { createSseHub } from './realtime/hub.js';
import { createShutdown } from './shutdown.js';
import { version } from './version.js';

function readConfig(): Config {
  try {
    loadDotEnv();
    return loadConfig();
  } catch (err) {
    console.error(err instanceof ConfigError ? err.message : err);
    process.exit(1);
  }
}

const config = readConfig();
const logger = createLogger(config);

// The configuration refuses the development hash itself; this also catches the development
// password hashed again with another salt (checking a password needs async argon2).
if (config.isProduction && (await isDevPassword(config.admin.passwordHash))) {
  console.error(
    'Invalid configuration:\n  - ADMIN_PASSWORD_HASH: must not hash the development password in production',
  );
  process.exit(1);
}
if (config.admin.usingDevPassword) {
  logger.warn(
    { username: config.admin.username, password: DEV_ADMIN_PASSWORD },
    'development sign-in in use; set ADMIN_PASSWORD_HASH (npm run hash-password) outside local development',
  );
}
const pool = createPool(config.databaseUrl, logger);
const detector = createDetector({ rulesDir: config.rulesDir });
const rules = createRuleCatalog({ engine: detector, pool });
const hub = createSseHub({ logger });
const pipeline = createPipeline({
  pool,
  detector,
  rules,
  publisher: hub,
  checkpoint: true,
  reorder: {
    windowMs: config.detection.reorderWindowMs,
    idleMs: config.detection.reorderIdleMs,
    maxEvents: config.detection.reorderMaxEvents,
  },
  maxFutureSkewMs: config.detection.maxFutureSkewMs,
  onBackgroundError: (err, work) => logger.error({ err, work }, BACKGROUND_WORK_FAILED[work]),
  // The alerts are held and written with the next write (S12-R08); dropped ones are lost.
  onAlertWriteError: ({ error, held, dropped }) =>
    logger.error({ err: error, held, dropped }, 'writing alerts failed'),
  // Their lines were rejected and the rest of the batch stored (S16-R09). The error names
  // the index or the constraint that refused them: a parser lets through what it should cut.
  onEventWriteError: ({ error, refused }) =>
    logger.warn({ err: error, refused: refused.length }, 'the database refused events'),
});
// Connectors (S17): sources Centinela polls itself, such as Microsoft 365. Without
// CONNECTOR_SECRET_KEY none runs and none can be added; `start` says why, as an error in
// production when connectors exist.
const connectors = createConnectors({
  pool,
  pipeline,
  secretKey: config.connectors.secretKey,
  log: logger,
  isProduction: config.isProduction,
});
const app = createApp({ config, logger, pool, pipeline, rules, hub, connectors });

// Compile the rules and load their persisted flags now rather than on the first request.
rules.ready().then(
  () => logger.info({ rules: rules.list().length }, 'rules loaded'),
  (err: unknown) => logger.warn({ err }, 'rule flags not loaded yet; retrying on first use'),
);

// Correlation windows and buffered events of the last run (ARCHITECTURE §6.3). `ingest`
// waits for this, so a request that arrives first is not evaluated against empty state.
pipeline.restore().then(
  (summary) => logger.info(summary, 'detector state restored'),
  (err: unknown) => logger.warn({ err }, 'detector state not restored yet; retrying on first use'),
);
const checkpointTimer = setInterval(() => {
  pipeline.checkpoint().catch((err: unknown) => logger.error({ err }, 'checkpoint failed'));
}, config.detection.checkpointMs);
checkpointTimer.unref();

// Monitors (ARCHITECTURE §7.1): checks on Centinela's own inputs, such as a host that
// stopped sending, which raise `system` alerts on the wall clock, once a minute. They wait
// before they raise anything, so hosts can deliver what they kept while Centinela was down.
const monitors = createMonitorRunner({
  pool,
  sink: createPgAlertSink(pool),
  publisher: hub,
  onError: (err) => logger.error({ err }, 'monitor run failed; monitors wait again'),
  onGap: (gapMs) =>
    logger.warn(
      { gapSeconds: Math.round(gapMs / 1000), waitMinutes: MONITOR_GRACE_MS / 60_000 },
      'monitors did not run for a while (suspended machine or clock change); they wait again',
    ),
});
monitors.start();
logger.info(
  { waitMinutes: MONITOR_GRACE_MS / 60_000 },
  'monitors started; they raise alerts after the wait',
);
await connectors.start();

// Content-pack playbooks (optional): read once now, served from memory.
const content = loadContentPack(config.contentDir);
logger.info({ playbooks: content.size, skipped: content.errors.length }, 'content pack loaded');

const server = app.listen(config.port, (err?: Error) => {
  if (err) {
    logger.fatal({ err }, 'could not start the HTTP server');
    process.exit(1);
  }
  logger.info({ port: config.port, env: config.nodeEnv, version }, 'centinela server listening');
});

const shutdown = createShutdown({
  server,
  pool,
  logger,
  // A clean stop saves the detector exactly as it is: nothing is evaluated early, and the
  // next start continues from here.
  beforeClose: async () => {
    clearInterval(checkpointTimer);
    await connectors.stop();
    await monitors.stop();
    pipeline.stop();
    if (await pipeline.checkpoint()) logger.info('detector state saved');
  },
});
for (const signal of ['SIGINT', 'SIGTERM'] as const) {
  process.once(signal, () => {
    // Live streams never end on their own; close them so the server can drain.
    hub.close();
    shutdown(signal).then(
      () => process.exit(0),
      (err: unknown) => {
        logger.error({ err }, 'shutdown failed');
        process.exit(1);
      },
    );
  });
}
