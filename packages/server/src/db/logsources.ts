/**
 * The `events` table stores no `logsources` (S1-06): they are a pure function of the
 * source and, for some sources, a field. This module rebuilds them when events are read
 * back, following ARCHITECTURE §4.
 */
import type { FieldValue, LogSource, SourceType } from '@centinela/shared';
import { linuxAuthLogsources, windowsLogsources } from '../parsers/index.js';

export function logsourcesFor(
  source: SourceType,
  action: string,
  fields: Readonly<Record<string, FieldValue>>,
): LogSource[] {
  switch (source) {
    case 'linux_auth': {
      const program = fields['process.name'];
      return linuxAuthLogsources(typeof program === 'string' ? program : undefined);
    }
    case 'nginx_access':
      return [{ category: 'webserver' }, { service: 'nginx' }];
    case 'apache_access':
      return [{ category: 'webserver' }, { service: 'apache' }];
    case 'sysmon':
    case 'windows_event':
      return windowsLogsources(source, action, fields);
  }
}
