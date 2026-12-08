/**
 * What Fluent Bit's `grep` filter does with a record, for the tests of a host's
 * configuration. Read from `plugins/filter_grep/grep.c` and Fluent Bit's manual on
 * 2026-12-07: a rule is `KEY REGEX`, split at the first space; in the default mode a
 * record is dropped when an `exclude` rule matches the text under its key, and kept when
 * it has no such key. Fluent Bit's expressions are Ruby's, where `^` is the start of a
 * line, hence the `m` flag.
 */
import { parse } from 'yaml';
import { z } from 'zod';

const filterSchema = z.object({
  name: z.string(),
  match: z.string(),
  exclude: z.union([z.string(), z.array(z.string())]).optional(),
});
const configSchema = z.object({
  pipeline: z.object({ filters: z.array(filterSchema).optional() }),
});

/** Whether the filters of the configuration `text` let a record with `tag` through. */
export function passesFilters(
  text: string,
  tag: string,
  record: Readonly<Record<string, unknown>>,
): boolean {
  const filters = configSchema.parse(parse(text)).pipeline.filters ?? [];
  for (const filter of filters) {
    if (filter.name !== 'grep' || filter.match !== tag) continue;
    for (const rule of [filter.exclude ?? []].flat()) {
      const at = rule.indexOf(' ');
      if (at <= 0) throw new Error(`not a grep rule: ${rule}`);
      const value = record[rule.slice(0, at)];
      if (typeof value === 'string' && new RegExp(rule.slice(at + 1), 'm').test(value)) {
        return false;
      }
    }
  }
  return true;
}

/**
 * The journal entries of the two lines Fluent Bit's `http` output writes after a delivery
 * that worked (`plugins/out_http/http.c`: the status, then the answer's body), as journald
 * stores what a service writes to its standard error, here Fluent Bit run by its package's
 * unit on `host`. Their only time is the journal's, which the output sends as `date`.
 */
export function fluentBitOwnEntries(host: string, date: string): Array<Record<string, string>> {
  const entry = (message: string): Record<string, string> => ({
    date,
    _TRANSPORT: 'stdout',
    PRIORITY: '6',
    SYSLOG_FACILITY: '3',
    SYSLOG_IDENTIFIER: 'fluent-bit',
    MESSAGE: message,
    _PID: '702',
    _UID: '0',
    _GID: '0',
    _COMM: 'fluent-bit',
    _EXE: '/opt/fluent-bit/bin/fluent-bit',
    _CMDLINE: '/opt/fluent-bit/bin/fluent-bit -c /etc/fluent-bit/fluent-bit.yaml',
    _SYSTEMD_CGROUP: '/system.slice/fluent-bit.service',
    _SYSTEMD_UNIT: 'fluent-bit.service',
    _HOSTNAME: host,
  });
  return [
    entry(
      '[2026/11/30 14:00:05] [ info] [output:http:http.0] siem.example.org:443, HTTP status=200',
    ),
    entry('{"accepted":2,"rejected":0,"pending":0}'),
  ];
}
