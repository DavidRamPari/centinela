/**
 * The `events` table stores no `logsources` (S1-06): they are a pure function of the
 * source and, for some sources, a field. This module rebuilds them when events are read
 * back, following ARCHITECTURE §4.
 */
import type { FieldValue, LogSource, SourceType } from '@centinela/shared';
import {
  fortigateLogsources,
  journaldLogsources,
  linuxAuthLogsources,
  m365Logsources,
  syslogLogsources,
  sysmonLinuxLogsources,
  windowsLogsources,
} from '../parsers/index.js';

const text = (value: FieldValue | undefined) => (typeof value === 'string' ? value : undefined);
const integer = (value: FieldValue | undefined) =>
  typeof value === 'number' && Number.isInteger(value) ? value : undefined;

export function logsourcesFor(
  source: SourceType,
  action: string,
  fields: Readonly<Record<string, FieldValue>>,
): LogSource[] {
  switch (source) {
    case 'linux_auth':
      return linuxAuthLogsources(text(fields['process.name']));
    case 'nginx_access':
      return [{ category: 'webserver' }, { service: 'nginx' }];
    case 'apache_access':
      return [{ category: 'webserver' }, { service: 'apache' }];
    case 'sysmon':
    case 'windows_event':
      return windowsLogsources(source, action, fields);
    case 'syslog':
      return syslogLogsources(
        text(fields['syslog.product']),
        text(fields['process.name']),
        integer(fields['log.syslog.facility.code']),
        action !== 'other',
      );
    case 'fortigate':
      return fortigateLogsources(text(fields.type));
    case 'sysmon_linux':
      return sysmonLinuxLogsources(fields);
    case 'journald':
      return journaldLogsources(action, fields);
    case 'm365_audit':
      return m365Logsources();
  }
}
