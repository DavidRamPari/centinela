/**
 * `journald` parser (ARCHITECTURE §4.8): one journal entry as JSON, as `journalctl -o json`
 * writes it and as Fluent Bit's `systemd` input sends it (keys as journald names them, its
 * `Lowercase` and `Strip_Underscores` options off, which is their default).
 *
 *   {"__REALTIME_TIMESTAMP":"1792609392130871","_HOSTNAME":"host01","SYSLOG_IDENTIFIER":
 *    "sshd","SYSLOG_FACILITY":"4","PRIORITY":"6","MESSAGE":"Failed password for root ...",
 *    "_PID":"4123","_COMM":"sshd",...}
 *
 * An entry is routed by `SYSLOG_IDENTIFIER` (else the trusted `_COMM`):
 *
 * - `sysmon`, with XML in MESSAGE: a Sysmon for Linux event, read and mapped exactly as the
 *   `sysmon_linux` parser does (`sysmon-linux/`), an event that ends early included: it is
 *   read up to the cut and marked `log.flags: truncated`. Only when journald's trusted `_COMM` is
 *   `sysmon` or absent and `_UID` is 0 or absent: any local user can log with that
 *   identifier (`logger -t sysmon`), and such an entry stays an ordinary message.
 * - anything else: classified like a line of auth.log (§4.1) with the syslog logsources of
 *   a `linux` sender (§4.5): `{product: linux, service: <program>}`, then `auth` for the
 *   `auth` and `authpriv` facilities and `syslog` for the others. An sshd or sudo entry
 *   gives the event its auth.log line gives, with journald's own fields added.
 *
 * Values are text, or arrays of bytes when journald holds data that is not printable UTF-8,
 * or arrays when an entry repeats a field (the first value is used). `journalctl` writes
 * null for a field over 4,096 bytes unless it runs with `--all`: such a MESSAGE rejects the
 * entry with a reason that says so.
 *
 * An entry may be longer than a line: it holds its message inside JSON, as text or as one
 * number per byte, and Sysmon writes events longer than a line (its README: "particularly
 * large events (e.g. >64KB)"). Entries up to `MAX_JOURNAL_ENTRY_LENGTH` are read, and the
 * message of each is cut at `MAX_LINE_LENGTH` like every line (S15-R01).
 *
 * Time: Sysmon's own time for its events; else `_SOURCE_REALTIME_TIMESTAMP` (when the
 * message was sent), `__REALTIME_TIMESTAMP` (when journald received it), the shipper's
 * `date`, the syslog timestamp (`SYSLOG_TIMESTAMP`, read like an RFC 3164 time), and the
 * receive time. `date` is how Fluent Bit sends the journal's time of an entry: its
 * `systemd` input gives the fields of the entry, which do not include
 * `__REALTIME_TIMESTAMP`, and keeps that time as the record's, which the http output of a
 * host's configuration writes under `date` (ISO 8601, UTC; seconds or milliseconds since
 * the epoch are read too). No journal field can be named `date`. Host:
 * Sysmon's `Computer` for its events, else `_HOSTNAME`, else the request's. `message` is
 * the decoded MESSAGE: what the program logged, which keyword rules search as they search
 * an auth.log line; journald's trusted fields about the program that logged it go to
 * `journald.*` and `systemd.*`.
 */
import type { FieldValue, LogSource } from '@centinela/shared';
import { z } from 'zod';
import type { IngestContext, Parser, ParseResult } from '../pipeline/types.js';
import { buildEvent, MAX_LINE_LENGTH, parseCount, reject, sanitizeLine } from './common.js';
import { classifyAuthMessage, type Classified } from './linux-auth-messages.js';
import {
  readSysmonLinuxEvent,
  SYSMON_LINUX_PROGRAM,
  sysmonLinuxLogsources,
} from './sysmon-linux/index.js';
import { FACILITY_NAMES, SEVERITY_NAMES } from './syslog/header.js';
import { syslogLogsources } from './syslog/index.js';
import { parseRfc3164Time } from './time.js';
import { asciiLower } from './windows/channels.js';

const LINUX = 'linux';

/** journald's value of a field: text, raw bytes, or null when journalctl left it out. */
const journalScalarSchema = z.union([
  z.string(),
  z.array(z.number().int().min(0).max(255)),
  z.null(),
]);
/** A field the entry repeats is a list of its values. */
const journalFieldSchema = z.union([
  journalScalarSchema,
  z.array(journalScalarSchema).min(1).max(64),
]);
type JournalScalar = z.infer<typeof journalScalarSchema>;
type JournalField = z.infer<typeof journalFieldSchema>;

/** The fields Centinela reads; others are ignored. */
const journalEntrySchema = z.object({
  MESSAGE: journalFieldSchema.optional(),
  SYSLOG_IDENTIFIER: journalFieldSchema.optional(),
  SYSLOG_PID: journalFieldSchema.optional(),
  SYSLOG_FACILITY: journalFieldSchema.optional(),
  SYSLOG_TIMESTAMP: journalFieldSchema.optional(),
  PRIORITY: journalFieldSchema.optional(),
  __CURSOR: journalFieldSchema.optional(),
  __REALTIME_TIMESTAMP: journalFieldSchema.optional(),
  _SOURCE_REALTIME_TIMESTAMP: journalFieldSchema.optional(),
  /** Not a journal field: the record's time as the shipper's output writes it. */
  date: z.union([z.string(), z.number()]).optional(),
  _HOSTNAME: journalFieldSchema.optional(),
  _PID: journalFieldSchema.optional(),
  _UID: journalFieldSchema.optional(),
  _GID: journalFieldSchema.optional(),
  _COMM: journalFieldSchema.optional(),
  _EXE: journalFieldSchema.optional(),
  _CMDLINE: journalFieldSchema.optional(),
  _SYSTEMD_UNIT: journalFieldSchema.optional(),
  _TRANSPORT: journalFieldSchema.optional(),
});
type JournalEntry = z.infer<typeof journalEntrySchema>;

export const MESSAGE_OMITTED_REASON =
  'journald MESSAGE left out by journalctl (over 4,096 bytes: export with --all)';

function isBytes(field: JournalField): field is number[] {
  return Array.isArray(field) && field.every((item) => typeof item === 'number');
}

/** The value of a field: the first of a repeated one, bytes decoded as UTF-8. */
function valueOf(field: JournalField | undefined): string | null | undefined {
  if (field === undefined) return undefined;
  let scalar: JournalScalar;
  if (field === null || typeof field === 'string' || isBytes(field)) scalar = field;
  else scalar = field[0] ?? null;
  if (scalar === null || typeof scalar === 'string') return scalar;
  return Buffer.from(scalar).toString('utf8');
}

/** A field's text, trimmed, storable and non-empty, or undefined. */
function textOf(field: JournalField | undefined): string | undefined {
  const value = valueOf(field)?.trim();
  return value === undefined || value === '' ? undefined : sanitizeLine(value);
}

function integerOf(field: JournalField | undefined, max: number): number | undefined {
  const value = parseCount(textOf(field));
  return value !== undefined && value <= max ? value : undefined;
}

/** Microseconds since the epoch, as journald writes its timestamps, in milliseconds. */
function microsecondsOf(field: JournalField | undefined): number | undefined | 'invalid' {
  const text = textOf(field);
  if (text === undefined) return undefined;
  if (!/^\d{1,16}$/.test(text)) return 'invalid';
  return Math.floor(Number(text) / 1000);
}

const ISO_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/;
/** Below it a number of seconds, from it on one of milliseconds (the year 5138 in seconds). */
const SECONDS_LIMIT = 1e11;
const MILLISECONDS_LIMIT = 1e14;

/**
 * The record's time as a shipper's output writes it: Fluent Bit's `iso8601` (UTC, with a
 * fraction), or a number of seconds (`double`, `epoch`) or of milliseconds (`epoch_ms`).
 */
function shipperTime(value: string | number | undefined): number | undefined | 'invalid' {
  if (value === undefined) return undefined;
  if (typeof value === 'string') {
    const text = value.trim();
    if (!ISO_UTC.test(text)) return 'invalid';
    const ms = Date.parse(text);
    // A day the month does not have (`02-31`) is read as a later one: not a time anyone wrote.
    if (!Number.isFinite(ms) || new Date(ms).toISOString().slice(0, 19) !== text.slice(0, 19)) {
      return 'invalid';
    }
    return ms;
  }
  if (!Number.isFinite(value) || value <= 0 || value >= MILLISECONDS_LIMIT) return 'invalid';
  return Math.floor(value < SECONDS_LIMIT ? value * 1000 : value);
}

/** The entry's own time, in the order the module comment gives; 'invalid' when it names none that parses. */
function entryTime(entry: JournalEntry, ctx: IngestContext): number | 'invalid' {
  let named = false;
  for (const field of [entry._SOURCE_REALTIME_TIMESTAMP, entry.__REALTIME_TIMESTAMP]) {
    const ms = microsecondsOf(field);
    if (typeof ms === 'number') return ms;
    if (ms === 'invalid') named = true;
  }
  const shipped = shipperTime(entry.date);
  if (typeof shipped === 'number') return shipped;
  if (shipped === 'invalid') named = true;
  const syslogTime = textOf(entry.SYSLOG_TIMESTAMP);
  if (syslogTime !== undefined) {
    const ms = parseRfc3164Time(syslogTime, ctx.timezone, ctx.receivedAt, ctx.defaultYear);
    if (ms !== undefined) return ms;
    named = true;
  }
  return named ? 'invalid' : ctx.receivedAt.getTime();
}

/** journald's trusted fields about the program that logged, and the syslog priority parts. */
function journalFields(entry: JournalEntry): Record<string, FieldValue | undefined> {
  const facility = integerOf(entry.SYSLOG_FACILITY, 23);
  const severity = integerOf(entry.PRIORITY, 7);
  return {
    'log.syslog.facility.code': facility,
    'log.syslog.facility.name': facility === undefined ? undefined : FACILITY_NAMES[facility],
    'log.syslog.severity.code': severity,
    'log.syslog.severity.name': severity === undefined ? undefined : SEVERITY_NAMES[severity],
    'journald.cursor': textOf(entry.__CURSOR),
    'journald.pid': integerOf(entry._PID, 0xffffffff),
    'journald.uid': integerOf(entry._UID, 0xffffffff),
    'journald.gid': integerOf(entry._GID, 0xffffffff),
    'journald.process.name': textOf(entry._COMM),
    'journald.process.executable': textOf(entry._EXE),
    'journald.process.command_line': textOf(entry._CMDLINE),
    'systemd.unit': textOf(entry._SYSTEMD_UNIT),
    'systemd.transport': textOf(entry._TRANSPORT),
  };
}

const OTHER: Classified = { action: 'other', outcome: 'unknown', category: 'other' };

/**
 * The logsources of a stored event (`db/logsources.ts`): a Sysmon event's from its
 * `event.code` (no other journald event has one), any other's from its program, facility
 * and action, as the parser gave them.
 */
export function journaldLogsources(
  action: string,
  fields: Readonly<Record<string, FieldValue>>,
): LogSource[] {
  if (typeof fields['event.code'] === 'string') return sysmonLinuxLogsources(fields);
  const program = fields['process.name'];
  const facility = fields['log.syslog.facility.code'];
  return syslogLogsources(
    LINUX,
    typeof program === 'string' ? program : undefined,
    typeof facility === 'number' ? facility : undefined,
    action !== 'other',
  );
}

/**
 * Sysmon's process, by what journald knows of the sender: the identifier, and the trusted
 * `_COMM` and `_UID` when the entry carries them. Any local user can log with the identifier
 * (`logger -t sysmon`); journald reads `_COMM` from `/proc`, which a sender that exited at
 * once no longer has, but `_UID` comes from the kernel with the message, and Sysmon runs as
 * root.
 */
function isSysmonEntry(program: string | undefined, entry: JournalEntry, message: string): boolean {
  if (program === undefined || asciiLower(program) !== SYSMON_LINUX_PROGRAM) return false;
  const comm = textOf(entry._COMM);
  if (comm !== undefined && asciiLower(comm) !== SYSMON_LINUX_PROGRAM) return false;
  const uid = textOf(entry._UID);
  if (uid !== undefined && uid !== '0') return false;
  return message.trimStart().startsWith('<');
}

/**
 * The longest entry read: sixteen lines' worth, 1 MiB. A syslog datagram carries about
 * 200 KB, so no entry Sysmon's message can make is longer, also when journald writes the
 * message as one number per byte. A longer entry is rejected, not cut: cut JSON is not JSON.
 */
export const MAX_JOURNAL_ENTRY_LENGTH = 16 * MAX_LINE_LENGTH;

export function parseJournald(raw: string, ctx: IngestContext): ParseResult {
  if (raw.length > MAX_JOURNAL_ENTRY_LENGTH) return reject('line too long');
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return reject('invalid JSON');
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return reject('not a JSON object');
  }
  const parsed = journalEntrySchema.safeParse(value);
  if (!parsed.success) return reject('not a journald entry (a field of an unexpected type)');
  const entry = parsed.data;
  const decoded = valueOf(entry.MESSAGE);
  if (decoded === undefined) return reject('not a journald entry (no MESSAGE)');
  if (decoded === null) return reject(MESSAGE_OMITTED_REASON);
  const message = sanitizeLine(decoded);
  const program = textOf(entry.SYSLOG_IDENTIFIER) ?? textOf(entry._COMM);
  const hostname = textOf(entry._HOSTNAME);
  const extra = journalFields(entry);

  if (isSysmonEntry(program, entry, message)) {
    const event = readSysmonLinuxEvent(message);
    if (typeof event === 'string') return reject(event);
    const fallback = entryTime(entry, ctx);
    const ts = event.ts ?? (fallback === 'invalid' || event.invalidTime ? undefined : fallback);
    if (ts === undefined) return reject('invalid timestamp');
    const { parts } = event;
    return buildEvent({
      ts,
      source: 'journald',
      host: event.computer ?? hostname ?? ctx.host,
      logsources: parts.logsources,
      category: parts.kind.category,
      action: parts.kind.action,
      outcome: parts.kind.outcome,
      user: parts.user,
      srcIp: parts.srcIp,
      srcPort: parts.srcPort,
      message,
      fields: { ...parts.fields, ...extra },
    });
  }

  const ts = entryTime(entry, ctx);
  if (ts === 'invalid') return reject('invalid timestamp');
  // sudo indents its messages (`   deploy : TTY=...`), as in auth.log.
  const classified = classifyAuthMessage(program, message.trimStart()) ?? OTHER;
  const facility = extra['log.syslog.facility.code'];
  return buildEvent({
    ts,
    source: 'journald',
    host: hostname ?? ctx.host,
    logsources: syslogLogsources(
      LINUX,
      program,
      typeof facility === 'number' ? facility : undefined,
      classified !== OTHER,
    ),
    category: classified.category,
    action: classified.action,
    outcome: classified.outcome,
    user: classified.user,
    srcIp: classified.srcIp,
    srcPort: classified.srcPort,
    message,
    fields: {
      'process.name': program,
      'process.pid': integerOf(entry.SYSLOG_PID, 0xffffffff) ?? integerOf(entry._PID, 0xffffffff),
      ...extra,
      ...classified.fields,
    },
  });
}

/** `object`: the JSON text of one journal entry (an NDJSON object, ARCHITECTURE §9). */
export const journaldParser: Parser = {
  source: 'journald',
  input: 'object',
  parse: parseJournald,
};
