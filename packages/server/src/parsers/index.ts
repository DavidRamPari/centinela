/**
 * Parser registry (ARCHITECTURE §2.3, §4): `linux_auth`, `nginx_access`, `apache_access`,
 * `sysmon`, `windows_event`, `syslog`, `fortigate` and `m365_audit`. Sources without a parser are
 * rejected by the orchestrator with `unknown source`.
 */
import type { SourceType } from '@centinela/shared';
import type { Parser, ParserInput, ParserRegistry } from '../pipeline/types.js';
import { fortigateParser } from './fortigate/index.js';
import { linuxAuthParser } from './linux-auth.js';
import { m365AuditParser } from './m365/index.js';
import { syslogParser } from './syslog/index.js';
import { sysmonParser, windowsEventParser } from './windows/index.js';
import { apacheAccessParser, nginxAccessParser } from './web-access.js';

export { fortigateLogsources } from './fortigate/index.js';
export { linuxAuthLogsources } from './linux-auth.js';
export { m365Logsources } from './m365/index.js';
export { syslogLogsources } from './syslog/index.js';
export { windowsLogsources } from './windows/index.js';
export { MAX_LINE_LENGTH } from './common.js';

export function createParserRegistry(): ParserRegistry {
  const parsers: Parser[] = [
    linuxAuthParser,
    nginxAccessParser,
    apacheAccessParser,
    sysmonParser,
    windowsEventParser,
    syslogParser,
    fortigateParser,
    m365AuditParser,
  ];
  return new Map(parsers.map((parser) => [parser.source, parser]));
}

const registry = createParserRegistry();

/** What the source's parser reads; `line` for a source without one (it is rejected anyway). */
export function parserInputOf(source: SourceType): ParserInput {
  return registry.get(source)?.input ?? 'line';
}
