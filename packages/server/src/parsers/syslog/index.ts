/**
 * `syslog` parser (ARCHITECTURE §4.5): one syslog message per line, from the collector
 * (`packages/collector`, in its envelope) or from a file or shipper (as text).
 *
 * - Time and host come from the header when it carries them; otherwise the receive time
 *   (the collector's, from the envelope) and the request's host. A header that names a
 *   host outside the hosts its sender may name (the envelope's `hosts`) rejects the
 *   message (S16-R08).
 * - Logsources: `{product, service: <program>}`, with the product configured for the
 *   sender in the collector. For `linux`, messages of the `auth` and `authpriv`
 *   facilities also get `{product: linux, service: auth}`, as `/var/log/auth.log` does,
 *   and every other message `{product: linux, service: syslog}`. A Linux message is
 *   classified like a line of auth.log (§4.1), so an SSH brute force sent over syslog
 *   raises the same alerts as the same lines read from the file.
 * - Keyword rules search `message`, the syslog message as received.
 */
import type { FieldValue, LogSource } from '@centinela/shared';
import type { IngestContext, Parser, ParseResult } from '../../pipeline/types.js';
import { buildEvent, reject } from '../common.js';
import { classifyAuthMessage, SSHD_PROGRAMS, type Classified } from '../linux-auth-messages.js';
import {
  HOST_NOT_ALLOWED_FOR_SENDER_REASON,
  readSyslogInput,
  senderMayName,
  type SyslogMeta,
} from './envelope.js';
import {
  FACILITY_NAMES,
  SEVERITY_NAMES,
  isAuthFacility,
  readSyslogHeader,
  type SyslogHeader,
} from './header.js';

export {
  HOST_NOT_ALLOWED_FOR_SENDER_REASON,
  readSyslogInput,
  senderMayName,
  type SyslogInput,
  type SyslogMeta,
} from './envelope.js';
export { readSyslogHeader, type SyslogHeader } from './header.js';

const LINUX = 'linux';

/** Programs whose Sigma service has another name. Keys are lower-case. */
const SERVICE_OF_PROGRAM: ReadonlyMap<string, string> = new Map([
  ...[...SSHD_PROGRAMS].map((program): [string, string] => [program, 'sshd']),
  ['cron', 'cron'],
  ['crond', 'cron'],
  ['anacron', 'cron'],
  // crontab logs `(user) REPLACE (user)` when a crontab is replaced, which SigmaHQ's cron
  // rule looks for under the cron service (S15).
  ['crontab', 'cron'],
  ['clamd', 'clamav'],
  ['freshclam', 'clamav'],
  ['clamav-milter', 'clamav'],
  ['guacd', 'guacamole'],
]);

/** A program name that can stand as a Sigma service. */
const SERVICE_NAME = /^[a-z0-9][a-z0-9_.-]{0,47}$/;

/** The Sigma service of a program, lower-case: `CRON` is `cron`, `sshd-session` is `sshd`. */
export function serviceOfProgram(program: string | undefined): string | undefined {
  if (program === undefined) return undefined;
  const name = program.toLowerCase();
  const service = SERVICE_OF_PROGRAM.get(name) ?? name;
  return SERVICE_NAME.test(service) ? service : undefined;
}

/**
 * Logsources of a `syslog` event, primary first. `classified` says whether the message
 * was recognized as an auth.log message; it decides between `auth` and `syslog` when the
 * facility is unknown (a file line has no priority). Exported for `db/logsources.ts`.
 */
export function syslogLogsources(
  product: string | undefined,
  program: string | undefined,
  facility: number | undefined,
  classified: boolean,
): LogSource[] {
  const service = serviceOfProgram(program);
  if (product === undefined) return service === undefined ? [] : [{ service }];
  const logsources: LogSource[] = [service === undefined ? { product } : { product, service }];
  if (product === LINUX) {
    const auth = facility === undefined ? classified : isAuthFacility(facility);
    const general = auth ? 'auth' : 'syslog';
    if (service !== general) logsources.push({ product, service: general });
  }
  return logsources;
}

/** `log.syslog.*` (ECS) and Centinela's `syslog.*` fields of a message. */
export function syslogFields(
  header: SyslogHeader,
  meta: SyslogMeta,
): Record<string, FieldValue | undefined> {
  const { facility, severity } = header;
  return {
    'log.syslog.priority': header.priority,
    'log.syslog.facility.code': facility,
    'log.syslog.facility.name': facility === undefined ? undefined : FACILITY_NAMES[facility],
    'log.syslog.severity.code': severity,
    'log.syslog.severity.name': severity === undefined ? undefined : SEVERITY_NAMES[severity],
    'log.syslog.version': header.version,
    'log.syslog.hostname': header.hostname,
    'log.syslog.appname': header.appName,
    'log.syslog.procid': header.procId,
    'log.syslog.msgid': header.msgId,
    'log.syslog.structured_data': header.structuredData,
    'syslog.product': meta.product,
    'syslog.transport': meta.transport,
    'syslog.peer': meta.peer,
  };
}

const OTHER: Classified = { action: 'other', outcome: 'unknown', category: 'other' };

export function parseSyslog(raw: string, ctx: IngestContext): ParseResult {
  const input = readSyslogInput(raw);
  if (typeof input === 'string') return reject(input);
  const { text, meta } = input;
  const reference = meta.received ?? ctx.receivedAt;
  const header = readSyslogHeader(text, {
    zone: ctx.timezone,
    reference,
    defaultYear: ctx.defaultYear,
  });
  if (typeof header === 'string') return reject(header);
  if (header.invalidTime === true) return reject('invalid timestamp');
  // Rejected, not rewritten: an event under the sender's own host would hide the attempt.
  if (header.hostname !== undefined && !senderMayName(meta, header.hostname)) {
    return reject(HOST_NOT_ALLOWED_FOR_SENDER_REASON);
  }

  const program = header.appName;
  const product = meta.product;
  // sudo indents its messages (`sudo:    deploy : TTY=...`).
  const classified =
    (product === LINUX ? classifyAuthMessage(program, header.msg.trimStart()) : undefined) ?? OTHER;
  const pid = header.procId !== undefined && /^\d{1,10}$/.test(header.procId);

  return buildEvent({
    ts: header.ts ?? reference.getTime(),
    source: 'syslog',
    host: header.hostname ?? ctx.host,
    logsources: syslogLogsources(product, program, header.facility, classified !== OTHER),
    category: classified.category,
    action: classified.action,
    outcome: classified.outcome,
    user: classified.user,
    srcIp: classified.srcIp,
    srcPort: classified.srcPort,
    message: text,
    fields: {
      'process.name': program,
      'process.pid': pid ? Number(header.procId) : undefined,
      ...syslogFields(header, meta),
      ...classified.fields,
    },
  });
}

/**
 * `object`: an envelope reaches the parser whole (an NDJSON object), and a plain line is
 * read as text (ARCHITECTURE §9).
 */
export const syslogParser: Parser = {
  source: 'syslog',
  input: 'object',
  parse: parseSyslog,
};
