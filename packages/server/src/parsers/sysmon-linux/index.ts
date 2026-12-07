/**
 * `sysmon_linux` parser (ARCHITECTURE §4.7): the line Sysmon for Linux writes to syslog,
 * as rsyslog stores it in `/var/log/syslog` or a file of its own:
 *
 *   2026-10-21T14:03:12.130871-05:00 host01 sysmon: <Event><System>...</System>
 *   <EventData>...</EventData></Event>
 *
 * Sysmon opens syslog as `sysmon` with the `user` facility and no pid, and writes one XML
 * event per message (`outputxml.cpp`). The header is read like any syslog line (RFC 3164,
 * the RFC 3339 time rsyslog writes in its place, or RFC 5424, with or without `<PRI>`); a
 * line can also be the bare `<Event>` XML. A header whose program is not `sysmon` is not a
 * Sysmon line and is rejected, as is XML that `xml.ts` does not accept.
 *
 * An event that ends early is read up to the cut and marked `log.flags: truncated`, the
 * mark Filebeat gives a line it cut (S15-R01): rsyslog cuts a message at its size limit,
 * 8 KB by default, and this parser reads `MAX_LINE_LENGTH` characters of a line. The rules
 * then see the fields before the cut, the last of them possibly in part, and none of the
 * fields after it.
 *
 * Time is Sysmon's `UtcTime`, else `SystemTime`, else the syslog header's; the host is the
 * event's `Computer`, else the header's, else the request's.
 */
import type { IngestContext, Parser, ParseResult } from '../../pipeline/types.js';
import { buildEvent, reject, sanitizeLine } from '../common.js';
import { readSyslogHeader } from '../syslog/header.js';
import { asciiLower } from '../windows/channels.js';
import { parseWindowsTime } from '../windows/index.js';
import { isSysmonLinuxProvider, sysmonLinuxParts, type SysmonLinuxParts } from './event.js';
import { readSysmonXml, type SysmonXmlEvent } from './xml.js';

export {
  SYSMON_LINUX_CHANNEL,
  SYSMON_LINUX_PROVIDER,
  sysmonLinuxKind,
  sysmonLinuxLogsources,
  sysmonLinuxParts,
  type SysmonLinuxEnvelope,
  type SysmonLinuxParts,
} from './event.js';
export { readSysmonXml, type SysmonXmlEvent } from './xml.js';

/** The program name Sysmon for Linux opens syslog with (`openlog("sysmon", ...)`). */
export const SYSMON_LINUX_PROGRAM = 'sysmon';

export const NOT_SYSMON_LINE_REASON = 'not a Sysmon for Linux line';
/** The field and the value that mark an event read up to a cut (S15-R01). */
export const LOG_FLAGS_FIELD = 'log.flags';
export const TRUNCATED_FLAG = 'truncated';
export const OTHER_PROVIDER_REASON = 'not a Sysmon for Linux event (another provider)';

export interface SysmonLinuxEvent {
  xml: SysmonXmlEvent;
  parts: SysmonLinuxParts;
  /** Sysmon's time of the event, `UtcTime` else `SystemTime`; undefined when neither parses. */
  ts: number | undefined;
  /** True when the event names a time that is not one. */
  invalidTime: boolean;
  /** `Computer`, when the event names it. */
  computer: string | undefined;
}

/** A non-empty text, trimmed and made storable. */
function nonEmpty(text: string | undefined): string | undefined {
  const trimmed = text?.trim();
  return trimmed === undefined || trimmed === '' ? undefined : sanitizeLine(trimmed);
}

/**
 * One Sysmon for Linux event from its XML: the reader, the provider check and the mapping
 * of its data. Returns the reason when the XML is not such an event. Shared by this parser
 * and `journald`.
 */
export function readSysmonLinuxEvent(text: string): SysmonLinuxEvent | string {
  const read = readSysmonXml(text.trim());
  if (!read.ok) return read.reason;
  const xml = read.event;
  if (xml.provider !== undefined && !isSysmonLinuxProvider(xml.provider)) {
    return OTHER_PROVIDER_REASON;
  }
  const computer = nonEmpty(xml.computer);
  const parts = sysmonLinuxParts(
    {
      eventId: xml.eventId,
      provider: nonEmpty(xml.provider),
      channel: nonEmpty(xml.channel),
      computer,
    },
    xml.data,
  );
  const times = [parts.utcTime, nonEmpty(xml.systemTime)].filter(
    (time): time is string => time !== undefined,
  );
  const ts = times.map(parseWindowsTime).find((time) => time !== undefined);
  if (xml.cut) parts.fields[LOG_FLAGS_FIELD] = TRUNCATED_FLAG;
  return { xml, parts, ts, invalidTime: ts === undefined && times.length > 0, computer };
}

export function parseSysmonLinux(raw: string, ctx: IngestContext): ParseResult {
  // A longer line is cut at `MAX_LINE_LENGTH` here, and its event read up to the cut.
  const line = sanitizeLine(raw);
  const header = readSyslogHeader(line, {
    zone: ctx.timezone,
    reference: ctx.receivedAt,
    defaultYear: ctx.defaultYear,
  });
  if (typeof header === 'string') return reject(header);
  if (
    header.format !== 'none' &&
    (header.appName === undefined || asciiLower(header.appName) !== SYSMON_LINUX_PROGRAM)
  ) {
    return reject(NOT_SYSMON_LINE_REASON);
  }

  const event = readSysmonLinuxEvent(header.msg);
  if (typeof event === 'string') return reject(event);
  const ts = event.ts ?? (header.invalidTime === true ? undefined : header.ts);
  if (ts === undefined) {
    return reject(
      event.invalidTime || header.invalidTime === true ? 'invalid timestamp' : 'missing timestamp',
    );
  }

  const { parts } = event;
  return buildEvent({
    ts,
    source: 'sysmon_linux',
    host: event.computer ?? header.hostname ?? ctx.host,
    logsources: parts.logsources,
    category: parts.kind.category,
    action: parts.kind.action,
    outcome: parts.kind.outcome,
    user: parts.user,
    srcIp: parts.srcIp,
    srcPort: parts.srcPort,
    message: line,
    fields: parts.fields,
  });
}

/** `line`: a syslog line, also the `message` of an NDJSON object (Fluent Bit's `tail`). */
export const sysmonLinuxParser: Parser = {
  source: 'sysmon_linux',
  input: 'line',
  parse: parseSysmonLinux,
};
