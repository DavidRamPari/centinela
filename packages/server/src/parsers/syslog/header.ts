/**
 * Syslog headers (ARCHITECTURE §4.5). A message starts with its priority, `<PRI>`, then
 * one of two headers:
 *
 * - RFC 5424: `1 2026-10-21T14:03:12.123Z host app procid msgid [sd] msg`, where `-` stands
 *   for a missing part and `[sd]` is structured data, kept as its raw text.
 * - RFC 3164: `Oct 21 14:03:12 host tag[pid]: msg`. rsyslog writes an RFC 3339 timestamp
 *   in the same place (`2026-10-21T14:03:12.123456-05:00 host tag: msg`); some devices
 *   leave the host out (`Oct 21 14:03:12 tag: msg`).
 *
 * A line without a priority is read as a line of a log file, with the same two RFC 3164
 * shapes. A header that is not recognized leaves the whole text as the message, so a
 * device with its own format still gets in; the parser then uses the receive time.
 *
 * Every pattern is anchored and has no nested quantifiers, so reading stays linear in the
 * length of the line. Nothing here evaluates what it reads.
 */
import { parseRfc3164Time, parseRfc3339Time } from '../time.js';

export interface SyslogHeader {
  /** `<PRI>`: facility × 8 + severity. Absent for a file line. */
  priority?: number;
  facility?: number;
  severity?: number;
  format: 'rfc5424' | 'rfc3164' | 'none';
  /** Epoch milliseconds, when the header carries a valid timestamp. */
  ts?: number;
  /** The header has a timestamp, but it is not a valid date. */
  invalidTime?: boolean;
  hostname?: string;
  /** RFC 5424 `APP-NAME`, or the program of an RFC 3164 tag. */
  appName?: string;
  /** RFC 5424 `PROCID`, or the pid of an RFC 3164 tag. */
  procId?: string;
  msgId?: string;
  version?: number;
  /** RFC 5424 structured data, as written. */
  structuredData?: string;
  /** Everything after the header; the whole text when no header was recognized. */
  msg: string;
}

export interface HeaderContext {
  /** IANA zone for timestamps without an offset. */
  zone: string;
  /** When the message was received: RFC 3164 timestamps take their year from it. */
  reference: Date;
  defaultYear?: number | undefined;
}

/** The largest priority: facility 23 (`local7`), severity 7 (`debug`). */
export const MAX_PRIORITY = 191;

const PRIORITY = /^<(\d{1,3})>/;
/**
 * The `u` flag makes `\S` a character, not half of one. MSGID is the one part that may end
 * without a space, so a longer one is cut at its limit: counted in UTF-16 units, the cut
 * fell inside a surrogate pair, the field kept half a character, and PostgreSQL's jsonb
 * refuses that (S16-R11).
 */
const RFC5424_START = /^([1-9]\d{0,2}) (\S{1,64}) (\S{1,255}) (\S{1,48}) (\S{1,128}) (\S{1,32}) ?/u;
const RFC3164_TIME = /^([A-Z][a-z]{2} [ \d]\d \d{2}:\d{2}:\d{2}) /;
const RFC3339_TIME =
  /^(\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})?) /;
/** A host name, an IPv4 address or an IPv6 address. */
const HOSTNAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,254}$/;
/** `prog[pid]: message` or `prog: message`; the program has no space, bracket or colon. */
const TAG = /^([^\s[\]:]{1,64})(?:\[([^\s\]]{1,32})\])?: ?/;
/** A tag right after the timestamp, followed by a space: the host was left out. */
const TAG_WITHOUT_HOST = /^[^\s[\]:]{1,64}(?:\[[^\s\]]{1,32}\])?:(?: |$)/;
const NIL = '-';

/**
 * Read the header of one syslog message. Returns the reason when the line is not syslog
 * at all: a priority beyond 191.
 */
export function readSyslogHeader(text: string, ctx: HeaderContext): SyslogHeader | string {
  const pri = PRIORITY.exec(text);
  if (pri === null) return readFileLine(text, ctx);
  const priority = Number(pri[1]);
  if (priority > MAX_PRIORITY) return 'invalid syslog priority';
  const rest = text.slice(pri[0].length);
  const parts = { priority, facility: priority >> 3, severity: priority & 7 };
  const rfc5424 = readRfc5424(rest, ctx);
  if (rfc5424 !== undefined) return { ...parts, ...rfc5424 };
  return { ...parts, ...readRfc3164(rest, ctx) };
}

/** A log file line: RFC 3164 shapes only, since files have no priority. */
function readFileLine(text: string, ctx: HeaderContext): SyslogHeader {
  return readRfc3164(text, ctx);
}

function readRfc5424(
  text: string,
  ctx: HeaderContext,
): Omit<SyslogHeader, 'priority' | 'facility' | 'severity'> | undefined {
  const m = RFC5424_START.exec(text);
  if (m === null) return undefined;
  const [whole, version, time, hostname, appName, procId, msgId] = m;
  if (time === undefined || hostname === undefined) return undefined;
  // The timestamp decides: `1 Oct 21 ...` is not RFC 5424, `1 2026-...` or `1 - ...` is.
  if (time !== NIL && !/^\d{4}-/.test(time)) return undefined;
  const header: SyslogHeader = { format: 'rfc5424', version: Number(version), msg: '' };
  if (time !== NIL) {
    const ts = parseRfc3339Time(time, ctx.zone);
    if (ts === undefined) header.invalidTime = true;
    else header.ts = ts;
  }
  if (hostname !== NIL && HOSTNAME.test(hostname)) header.hostname = hostname;
  if (appName !== undefined && appName !== NIL) header.appName = appName;
  if (procId !== undefined && procId !== NIL) header.procId = procId;
  if (msgId !== undefined && msgId !== NIL) header.msgId = msgId;
  const after = text.slice(whole.length);
  const data = splitStructuredData(after);
  if (data.structuredData !== undefined) header.structuredData = data.structuredData;
  header.msg = stripBom(data.msg);
  return header;
}

/**
 * Structured data is `-` or one or more `[id param="value" ...]` elements. Inside a value a
 * backslash escapes `"`, `\` and `]`. Text that does not close is left in the message.
 */
export function splitStructuredData(text: string): { structuredData?: string; msg: string } {
  if (text === NIL) return { msg: '' };
  if (text.startsWith(`${NIL} `)) return { msg: text.slice(2) };
  if (!text.startsWith('[')) return { msg: text };
  let i = 0;
  while (i < text.length && text[i] === '[') {
    const end = elementEnd(text, i);
    if (end === -1) return { msg: text };
    i = end + 1;
  }
  const structuredData = text.slice(0, i);
  if (i === text.length) return { structuredData, msg: '' };
  if (text[i] !== ' ') return { msg: text };
  return { structuredData, msg: text.slice(i + 1) };
}

/** Index of the `]` that closes the element opened at `start`, or -1. */
function elementEnd(text: string, start: number): number {
  let quoted = false;
  for (let i = start + 1; i < text.length; i += 1) {
    const ch = text[i];
    if (quoted) {
      if (ch === '\\') i += 1;
      else if (ch === '"') quoted = false;
    } else if (ch === '"') {
      quoted = true;
    } else if (ch === ']') {
      return i;
    }
  }
  return -1;
}

function readRfc3164(text: string, ctx: HeaderContext): SyslogHeader {
  let ts: number | undefined;
  let rest: string;
  const classic = RFC3164_TIME.exec(text);
  if (classic !== null) {
    ts = parseRfc3164Time(classic[1] ?? '', ctx.zone, ctx.reference, ctx.defaultYear);
    rest = text.slice(classic[0].length);
  } else {
    const rfc3339 = RFC3339_TIME.exec(text);
    if (rfc3339 === null) return { format: 'none', msg: text };
    ts = parseRfc3339Time(rfc3339[1] ?? '', ctx.zone);
    rest = text.slice(rfc3339[0].length);
  }
  const header: SyslogHeader = { format: 'rfc3164', msg: '' };
  if (ts === undefined) header.invalidTime = true;
  else header.ts = ts;

  // `host tag: msg`, or `tag: msg` from a device that leaves its host out.
  if (!TAG_WITHOUT_HOST.test(rest)) {
    const space = rest.indexOf(' ');
    const first = space === -1 ? rest : rest.slice(0, space);
    if (HOSTNAME.test(first)) {
      header.hostname = first;
      rest = space === -1 ? '' : rest.slice(space + 1);
    }
  }
  const tag = TAG.exec(rest);
  if (tag !== null) {
    header.appName = tag[1];
    if (tag[2] !== undefined) header.procId = tag[2];
    rest = rest.slice(tag[0].length);
  }
  header.msg = rest;
  return header;
}

function stripBom(text: string): string {
  return text.startsWith('﻿') ? text.slice(1) : text;
}

/** RFC 5424 facility keywords, by code. */
export const FACILITY_NAMES: readonly string[] = [
  'kern',
  'user',
  'mail',
  'daemon',
  'auth',
  'syslog',
  'lpr',
  'news',
  'uucp',
  'cron',
  'authpriv',
  'ftp',
  'ntp',
  'security',
  'console',
  'solaris-cron',
  'local0',
  'local1',
  'local2',
  'local3',
  'local4',
  'local5',
  'local6',
  'local7',
];

/** RFC 5424 severity keywords, by code. */
export const SEVERITY_NAMES: readonly string[] = [
  'emergency',
  'alert',
  'critical',
  'error',
  'warning',
  'notice',
  'informational',
  'debug',
];

/** Facilities whose messages Linux writes to the auth log: `auth` (4) and `authpriv` (10). */
export function isAuthFacility(facility: number | undefined): boolean {
  return facility === 4 || facility === 10;
}
