/**
 * `windows_event` and `sysmon` parsers (ARCHITECTURE §4.4): one Windows event per line, as
 * JSON, in the nested `Event.System` / `Event.EventData` shape, the flat shape,
 * Winlogbeat's (`winlog.*`) or Fluent Bit's (flat, data under `EventData`), see
 * `schema.ts`.
 *
 * The provider and the event ID say what the event is (`classify.ts`): Sysmon
 * (`sysmon.ts`), the Security log (`security.ts`), PowerShell's script blocks, or any
 * other channel by its Sigma service. `sysmon` is the same parser restricted to Sysmon:
 * another provider's event keeps its data but becomes `other` with `{product: windows}`,
 * so another provider's event 1 is never read as a process start.
 *
 * Event data keys become fields as Windows names them, without spaces (`New Value` →
 * `NewValue`); `UserData` children are added as data. From the envelope, `EventID`,
 * `Provider_Name` and `Computer` are added under their Sigma names, `Channel` when the
 * data has none (event 104 names the cleared log in its own `Channel`), and
 * `event.code`, `event.provider` and `winlog.channel` keep the envelope for
 * `db/logsources.ts`.
 */
import type { FieldValue, LogSource, Outcome } from '@centinela/shared';
import type { IngestContext, Parser, ParseResult } from '../../pipeline/types.js';
import {
  buildEvent,
  MAX_LINE_LENGTH,
  normalizeIp,
  parsePort,
  reject,
  sanitizeLine,
} from '../common.js';
import { parseRfc3339Time } from '../time.js';
import { classify, envelopeFromFields, type Envelope, type WindowsSource } from './classify.js';
import { dataFields, splitAccount, textOf } from './fields.js';
import {
  dataSchema,
  flatEnvelopeSchema,
  fluentBitEventSchema,
  isFluentBitRecord,
  nestedEventSchema,
  winlogbeatEventSchema,
} from './schema.js';
import { auditFieldAliases, securityParts } from './security.js';
import { sysmonEcsFields } from './sysmon.js';

export { SECURITY_EVENT_IDS } from './security.js';
export { SYSMON_EVENT_IDS } from './sysmon.js';

/** The parts of a line the three shapes reduce to. */
interface WindowsRecord {
  eventId: number;
  provider: string | undefined;
  channel: string | undefined;
  computer: string | undefined;
  /** Timestamps in order of preference: event data `UtcTime`, then the envelope's. */
  times: string[];
  /** The audit result the envelope's keywords state, if any. */
  audit: Outcome | undefined;
  fields: Record<string, FieldValue>;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** A non-empty envelope string, made storable (JSON escapes can produce NUL characters). */
function stringOf(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() !== '' ? sanitizeLine(value.trim()) : undefined;
}

const AUDIT_SUCCESS = 0x0020000000000000n;
const AUDIT_FAILURE = 0x0010000000000000n;

/** The audit result of a keyword mask such as `0x8010000000000000`. */
export function auditOfMask(mask: string | undefined): Outcome | undefined {
  if (mask === undefined || !/^0x[0-9a-f]{1,16}$/i.test(mask.trim())) return undefined;
  const bits = BigInt(mask.trim());
  if ((bits & AUDIT_FAILURE) !== 0n) return 'failure';
  if ((bits & AUDIT_SUCCESS) !== 0n) return 'success';
  return undefined;
}

/** The audit result of Winlogbeat's keyword names (`["Audit Failure"]`). */
export function auditOfNames(names: readonly string[] | undefined): Outcome | undefined {
  const lower = (names ?? []).map((name) => name.trim().toLowerCase());
  if (lower.includes('audit failure')) return 'failure';
  if (lower.includes('audit success')) return 'success';
  return undefined;
}

function present(times: Array<string | undefined>): string[] {
  return times.filter((t): t is string => t !== undefined);
}

function readNested(value: Record<string, unknown>, label: string): WindowsRecord | string {
  const parsed = nestedEventSchema.safeParse(value);
  if (!parsed.success) {
    return `not a ${label} event (invalid Event.System, Event.EventData or Event.UserData)`;
  }
  const { System, EventData, UserData } = parsed.data.Event;
  const fields = dataFields(EventData, UserData);
  return {
    eventId: System.EventID,
    provider: stringOf(System.Provider?.['#attributes']?.Name),
    channel: stringOf(System.Channel),
    computer: stringOf(System.Computer),
    times: present([textOf(fields, 'UtcTime'), System.TimeCreated?.['#attributes']?.SystemTime]),
    audit: auditOfMask(System.Keywords),
    fields,
  };
}

function readFlat(value: Record<string, unknown>, label: string): WindowsRecord | string {
  const envelope = flatEnvelopeSchema.safeParse(value);
  if (!envelope.success) return `not a ${label} event (EventID missing or invalid)`;
  const fields = dataFields(dataSchema.parse(value));
  const { EventID, Computer, TimeCreated, ProviderName, Channel, Keywords } = envelope.data;
  return {
    eventId: EventID,
    provider: stringOf(ProviderName),
    channel: stringOf(Channel),
    computer: stringOf(Computer),
    times: present([textOf(fields, 'UtcTime'), TimeCreated]),
    audit: auditOfMask(Keywords),
    fields,
  };
}

/**
 * Fluent Bit's record. Only `EventData` holds the event's data: the envelope's other keys
 * (`Message`, `UserID`, `Qualifiers`, ...) describe the record, not the event, and stay in
 * the raw line. `StringInserts` are the data without their names, which no rule can
 * match; the configuration Centinela makes asks for `EventData` instead.
 */
function readFluentBit(value: Record<string, unknown>, label: string): WindowsRecord | string {
  const parsed = fluentBitEventSchema.safeParse(value);
  if (!parsed.success) return `not a ${label} event (EventID or EventData missing or invalid)`;
  const { EventID, Computer, TimeCreated, ProviderName, Channel, Keywords, EventData } =
    parsed.data;
  const fields = dataFields(EventData);
  return {
    eventId: EventID,
    provider: stringOf(ProviderName),
    channel: stringOf(Channel),
    computer: stringOf(Computer),
    times: present([textOf(fields, 'UtcTime'), TimeCreated]),
    audit: auditOfMask(Keywords),
    fields,
  };
}

function readWinlogbeat(value: Record<string, unknown>, label: string): WindowsRecord | string {
  const parsed = winlogbeatEventSchema.safeParse(value);
  if (!parsed.success) return `not a ${label} event (invalid winlog)`;
  const { winlog } = parsed.data;
  const fields = dataFields(winlog.event_data, winlog.user_data);
  return {
    eventId: winlog.event_id,
    provider: stringOf(winlog.provider_name),
    channel: stringOf(winlog.channel),
    computer: stringOf(winlog.computer_name),
    times: present([textOf(fields, 'UtcTime'), parsed.data['@timestamp'], winlog.time_created]),
    audit: auditOfNames(winlog.keywords),
    fields,
  };
}

/** Fluent Bit's `TimeCreated`: local time and its offset, `2026-10-21 09:03:12 -0500`. */
const SPACED_OFFSET =
  /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?) ([+-])(\d{2})(\d{2})$/;

/**
 * Sysmon's `UtcTime` (`2026-10-21 14:03:12.123`, always UTC), an ISO 8601 time such as
 * `SystemTime` (`2026-10-21T14:03:12.1234567Z`) or Fluent Bit's `TimeCreated`
 * (`2026-10-21 09:03:12 -0500`). Times without an offset are UTC.
 */
export function parseWindowsTime(text: string): number | undefined {
  const trimmed = text.trim();
  const spaced = SPACED_OFFSET.exec(trimmed);
  if (spaced) {
    const [, date, time, sign, hours, minutes] = spaced;
    return parseRfc3339Time(`${date}T${time}${sign}${hours}:${minutes}`, 'UTC');
  }
  return parseRfc3339Time(trimmed.replace(' ', 'T'), 'UTC');
}

function eventTypeOf(fields: Readonly<Record<string, FieldValue>>): string | undefined {
  const value = fields.EventType;
  return typeof value === 'string' ? value : undefined;
}

export function parseWindowsEvent(
  raw: string,
  ctx: IngestContext,
  source: WindowsSource,
): ParseResult {
  if (raw.length > MAX_LINE_LENGTH) return reject('line too long');
  const line = sanitizeLine(raw);
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return reject('invalid JSON');
  }
  if (!isRecord(value)) return reject('not a JSON object');

  const label = source === 'sysmon' ? 'Sysmon' : 'Windows';
  const record = isRecord(value.Event)
    ? readNested(value, label)
    : isRecord(value.winlog)
      ? readWinlogbeat(value, label)
      : isFluentBitRecord(value)
        ? readFluentBit(value, label)
        : readFlat(value, label);
  if (typeof record === 'string') return reject(record);

  if (record.times.length === 0) return reject('missing timestamp');
  const ts = record.times.map(parseWindowsTime).find((t) => t !== undefined);
  if (ts === undefined) return reject('invalid timestamp');

  const envelope: Envelope = {
    eventId: record.eventId,
    provider: record.provider,
    channel: record.channel,
    eventType: eventTypeOf(record.fields),
  };
  const { family, kind, security, logsources } = classify(source, envelope);
  const outcome = family === 'security' ? (record.audit ?? kind.outcome) : kind.outcome;

  const fields: Record<string, FieldValue | undefined> = { ...record.fields };
  let user: string | undefined;
  let srcIp: string | undefined;
  let srcPort: number | undefined;
  if (family === 'sysmon' || family === 'foreign') {
    // A foreign event sent as `sysmon` keeps what the S5 parser read from any event.
    Object.assign(fields, sysmonEcsFields(kind.action, record.fields));
    const account = textOf(record.fields, 'User');
    const split = account === undefined ? undefined : splitAccount(account);
    user = split?.name;
    fields['user.domain'] = split?.domain;
    if (kind.action === 'network_connection') {
      const sourceIp = textOf(record.fields, 'SourceIp');
      srcIp = sourceIp === undefined ? undefined : normalizeIp(sourceIp);
      srcPort = parsePort(textOf(record.fields, 'SourcePort'));
    }
  } else if (family === 'security') {
    const parts = securityParts(security, record.fields);
    Object.assign(fields, parts.ecs, auditFieldAliases(record.fields));
    user = parts.user;
    srcIp = parts.srcIp;
    srcPort = parts.srcPort;
  }

  // The envelope's values win over data keys of the same name, except `Channel` (above).
  fields.EventID = record.eventId;
  if (record.provider !== undefined) fields.Provider_Name = record.provider;
  if (record.channel !== undefined) fields.Channel ??= record.channel;
  if (record.computer !== undefined) fields.Computer ??= record.computer;
  Object.assign(fields, {
    'event.code': String(record.eventId),
    'event.provider': record.provider,
    'winlog.channel': record.channel,
  });

  return buildEvent({
    ts,
    source,
    host: record.computer ?? ctx.host,
    logsources,
    category: kind.category,
    action: kind.action,
    outcome,
    user,
    srcIp,
    srcPort,
    message: line,
    fields,
  });
}

/**
 * The logsources of a stored event (`db/logsources.ts`). Events stored before S13 carry
 * no `event.code`; their logsources are what the S5 parser gave them.
 */
export function windowsLogsources(
  source: WindowsSource,
  action: string,
  fields: Readonly<Record<string, FieldValue>>,
): LogSource[] {
  const envelope = envelopeFromFields(fields);
  if (envelope === undefined) return legacySysmonLogsources(action);
  return classify(source, envelope).logsources;
}

const LEGACY_CATEGORIES: ReadonlyMap<string, string> = new Map([
  ['process_start', 'process_creation'],
  ['network_connection', 'network_connection'],
  ['file_create', 'file_event'],
]);

function legacySysmonLogsources(action: string): LogSource[] {
  const category = LEGACY_CATEGORIES.get(action);
  return [category === undefined ? { product: 'windows' } : { product: 'windows', category }];
}

export const windowsEventParser: Parser = {
  source: 'windows_event',
  input: 'object',
  parse: (raw, ctx) => parseWindowsEvent(raw, ctx, 'windows_event'),
};

export const sysmonParser: Parser = {
  source: 'sysmon',
  input: 'object',
  parse: (raw, ctx) => parseWindowsEvent(raw, ctx, 'sysmon'),
};
