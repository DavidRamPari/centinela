/** The collector as a library, for tests and for embedding (ARCHITECTURE §2.4). */
export { createCollector, envelopeOf, type Collector, type CollectorOptions } from './collector.js';
export {
  COLLECTOR_SOURCES,
  ConfigError,
  loadConfig,
  validateConfig,
  type CollectorConfig,
  type LoadedConfig,
} from './config.js';
export { createLogger, silentLogger, type Logger } from './log.js';
export type { Counters } from './listeners.js';
