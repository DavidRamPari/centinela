#!/usr/bin/env node
/**
 * `centinela-collector --config collector.yml`: run the syslog collector until SIGTERM or
 * SIGINT. The path can also come from `COLLECTOR_CONFIG`; the token from `COLLECTOR_TOKEN`
 * or the file `server.token_file` names.
 */
import { createCollector } from './collector.js';
import { ConfigError, loadConfig } from './config.js';
import { createLogger, type LogLevel } from './log.js';

const LEVELS: readonly LogLevel[] = ['debug', 'info', 'warn', 'error'];

function configPath(argv: readonly string[]): string {
  const index = argv.indexOf('--config');
  if (index !== -1 && argv[index + 1] !== undefined) return argv[index + 1] ?? '';
  return process.env.COLLECTOR_CONFIG ?? 'collector.yml';
}

async function main(): Promise<void> {
  const requested = process.env.COLLECTOR_LOG_LEVEL ?? 'info';
  const level = LEVELS.find((candidate) => candidate === requested) ?? 'info';
  const log = createLogger(level);
  const path = configPath(process.argv.slice(2));
  let collector;
  try {
    collector = createCollector(loadConfig(path), { log });
    await collector.start();
  } catch (err) {
    log.error(err instanceof ConfigError ? err.message : 'could not start the collector', {
      config: path,
      ...(err instanceof ConfigError ? {} : { error: String(err) }),
    });
    process.exitCode = 1;
    return;
  }
  const running = collector;
  let stopping = false;
  const stop = (signal: string) => {
    if (stopping) return;
    stopping = true;
    log.info('stopping', { signal });
    running.stop().then(
      () => process.exit(0),
      (err: unknown) => {
        log.error('error while stopping', { error: String(err) });
        process.exit(1);
      },
    );
  };
  process.on('SIGTERM', () => stop('SIGTERM'));
  process.on('SIGINT', () => stop('SIGINT'));
}

void main();
